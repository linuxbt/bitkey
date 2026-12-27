import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleAdminDeleteUser, handleAdminSetUserStatus } from '../src/handlers/admin';
import { handleRegister } from '../src/handlers/accounts';
import {
  handleGetBackupPublicKeyExport,
  handleGetBackupSignerPublicKey,
  handleListTrustedBackupSignerKeys,
} from '../src/handlers/backup';
import { handleCiphersImport } from '../src/handlers/import';
import { validateRecoveryPassphrase } from '../src/crypto/backup-v4/passphrase-policy';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import {
  hasArithmeticProgressionPattern,
  isLowEntropyServerKey,
  isNearArithmeticProgression,
} from '../src/config/known-dummy-secrets';
import { buildAuditLog, resetAuditSamplingForTests } from '../src/services/audit-events';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  BACKUP_SETTINGS_LOCK_KEY,
  withBackupSettingsLock,
} from '../src/services/backup-config';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { liveDomainSettingsError } from '../src/services/domain-rules';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env, User } from '../src/types';

// deep127440 batch A (server):
// 1. buildBackupArchive runs restore validation before
//    encrypt/sign/upload/prune (orphan attachment etc. fail).
// 2. Equivalent-domain pure case variants are a 400, canonical
//    camel/Pascal (proof fields included) pass.
// 3. Import folder name variant keys conflicting with the
//    canonical name land in skippedFolders; echoes pass.
// 4. Recovery passphrase distinct-char floor >= 8 and
//    near-periodic single-deviation rejection (creation only);
//    server-key near-progression single-deviation rejection.
// 5. Audit truncation flag, ban/unban primary reads, self-delete
//    continuity precheck before proof, invite rollback warn,
//    sampled audit on the three backup public-key reads.
// 6. Backup-settings lock assert CAS-renews; retire re-asserts
//    after disabling schedules.

const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const wrappedKey = () =>
  `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(80, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const state = {
    sessionConstraints: [] as string[],
    failInviteRevert: false,
  };
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (state.failInviteRevert
        && sql.startsWith("UPDATE invites SET status = 'active'")) {
        return { success: true, meta: { changes: 0 } };
      }
      const before = Number(
        (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number(
          (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number(
        (sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({
      success: true, results: sqlite.prepare(sql).all(...values),
    }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession(constraint: string) {
      state.sessionConstraints.push(constraint);
      return { prepare, batch: db.batch, getBookmark: () => null };
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('admin1','owner@example.test','hash','key','7.AA==',1,6,256,4,'stamp','admin','active',?,?)`
  ).run(now, now);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    ATTACHMENTS_KV: {
      put: async (key: string, value: ArrayBuffer) => {
        blobs.set(key, new Uint8Array(value));
      },
      getWithMetadata: async (key: string) => {
        const bytes = blobs.get(key);
        return bytes
          ? { value: bytes.buffer.slice(0), metadata: { contentType: 'application/octet-stream' } }
          : { value: null, metadata: null };
      },
      delete: async (key: string) => { blobs.delete(key); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/x', method = 'POST') =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: {
        'CF-Connecting-IP': '203.0.113.10',
        'Content-Type': 'application/json',
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const adminUser = {
    id: 'admin1', email: 'owner@example.test', role: 'admin',
    status: 'active', masterPasswordHash: 'hash', securityStamp: 'stamp',
  } as unknown as User;
  const rows = (table: string) =>
    sqlite.prepare(`SELECT * FROM ${table}`).all() as any[];
  return { sqlite, db, env, req, adminUser, rows, blobs, state };
}

// ---- 1. backup build restore validation ----

test('A1: orphan attachment / unknown-folder cipher fail the build; valid builds', async (ctx) => {
  const f = await fixture(ctx);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    f.env,
    (await exportPublicKey({
      publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
    })).json,
    'admin1'
  );
  const ok = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  assert.ok(ok.signerKeyId);

  // Completed attachment whose cipher does not exist: the blob is
  // present, so only restore validation can catch it.
  f.blobs.set('missing-cipher/att1', new Uint8Array([1, 2, 3]));
  f.sqlite.prepare(
    `INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending)
     VALUES('att1','missing-cipher','f.bin',3,'3 B',NULL,0)`
  ).run();
  await assert.rejects(
    buildBackupArchive(f.env, new Date(), {}),
    /invalid attachment row/);
  f.sqlite.prepare("DELETE FROM attachments WHERE id = 'att1'").run();

  // Cipher filed under a folder that does not exist.
  const now = new Date().toISOString();
  f.sqlite.prepare(
    `INSERT INTO ciphers(id,user_id,type,folder_id,name,data,created_at,updated_at)
     VALUES('c1','admin1',1,'missing-folder',?,'{}',?,?)`
  ).run(enc(1), now, now);
  await assert.rejects(
    buildBackupArchive(f.env, new Date(), { includeAttachments: false }),
    /unknown folder/);
});

// ---- 2. domain case variants ----

test('A2: pure case variants 400; canonical camel/Pascal incl. proof pass', () => {
  const bad = (payload: any) => liveDomainSettingsError(payload);
  for (const payload of [
    { EQUIVALENTDOMAINS: [] },
    { equivalentdomains: [] },
    { Equivalentdomains: [] },
    { CUSTOMEQUIVALENTDOMAINS: [] },
    { customEquivalentdomains: [] },
    { excludedglobalequivalentdomains: [] },
    { MASTERPASSWORDHASH: 'x' },
    { masterpasswordhash: 'x' },
    { CURRENTTOTPTOKEN: '123456' },
    { RECOVERYCODE: 'x' },
    { customEquivalentDomains: [{ DOMAINS: ['a.example', 'b.example'] }] },
    { customEquivalentDomains: [{ domains: ['a.example', 'b.example'], EXCLUDED: false }] },
    { customEquivalentDomains: [{ domains: ['a.example', 'b.example'], ID: 'r1' }] },
    { globalEquivalentDomains: [{ TYPE: 1, excluded: true }] },
    { equivalent_domains: [] },
  ]) {
    assert.match(bad(payload) || '', /Unsupported field/, JSON.stringify(payload));
  }
  for (const payload of [
    {},
    { equivalentDomains: [], masterPasswordHash: 'x' },
    { EquivalentDomains: [], MasterPasswordHash: 'x' },
    { currentTotpToken: '123456', recoveryCode: 'x' },
    { CurrentTotpToken: '123456', TotpToken: '123456', RecoveryCode: 'x' },
    {
      customEquivalentDomains: [{
        id: 'r1', domains: ['a.example', 'b.example'], excluded: false,
      }],
    },
    {
      CustomEquivalentDomains: [{
        Id: 'r1', Domains: ['a.example', 'b.example'], Excluded: false,
      }],
    },
    { globalEquivalentDomains: [{ type: 1, excluded: true }] },
    { GlobalEquivalentDomains: [{ Type: 1, Excluded: true }] },
    { object: 'domains', somethingUnknown: true },
  ]) {
    assert.equal(bad(payload), null, JSON.stringify(payload));
  }
});

// ---- 3. import folder name variants ----

test('A3: folder name variant conflict skipped+reported; echo passes', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleCiphersImport(
    f.req({
      folders: [
        { name: enc(1), NAME: enc(1) },
        { name: enc(2), NAME: enc(3) },
        { Name: enc(4), 'na-me': enc(5) },
        { name: enc(6) },
      ],
      ciphers: [],
      folderRelationships: [],
    }, '/api/ciphers/import?returnCipherMap=1'),
    f.env,
    'admin1'
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Import-Skipped-Folders'), '2');
  const body = await res.json() as any;
  assert.deepEqual(body.skippedFolders.map((s: any) => s.index), [1, 2]);
  assert.match(body.skippedFolders[0].reason, /Conflicting values for folder name/);
  assert.equal(f.rows('folders').length, 2);
});

// ---- 4. passphrase + server key ----

test('A4: recovery passphrase distinct floor + near-periodic', () => {
  // Near-periodic single deviation (previously passed).
  assert.match(validateRecoveryPassphrase('Abcd123!Abcd124!') || '',
    /repeated pattern/);
  assert.match(validateRecoveryPassphrase('Zbcd123!Abcd123!') || '',
    /repeated pattern/);
  // Distinct-char floor: 16 chars, all classes, only 7 distinct,
  // and not near-periodic.
  const lowDistinct = 'Ab1!cdAa1!dcbAac';
  assert.equal(new Set(lowDistinct).size, 7);
  assert.match(validateRecoveryPassphrase(lowDistinct) || '',
    /at least 8 distinct characters/);
  // A genuinely varied passphrase still passes, and a long one
  // past the near-periodic bound is judged by the exact check.
  assert.equal(validateRecoveryPassphrase('Correct-Horse-Battery-42'), null);
  assert.equal(validateRecoveryPassphrase('Tr7!vQ9#zLmP2xKd'), null);
});

test('A4: server-key near-progression single deviation', () => {
  assert.equal(hasArithmeticProgressionPattern('abcdefghijklmnox'), true);
  assert.equal(isLowEntropyServerKey('abcdefghijklmnox'), true);
  // Two deviations are not a near-progression.
  assert.equal(isNearArithmeticProgression(
    Array.from('abcdefghijklmnoxx', (c) => c.charCodeAt(0))), false);
  assert.equal(hasArithmeticProgressionPattern('abcdefghijklmnoxx'), false);
  // Alphabet-index spelling with one nudged index.
  const standard =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const progression = Array.from(
    { length: 43 }, (_, i) => standard[(2 + i * 5) % standard.length]).join('');
  const miss = progression.slice(0, 10)
    + standard[(standard.indexOf(progression[10]) + 1) % standard.length]
    + progression.slice(11);
  assert.equal(hasArithmeticProgressionPattern(`${miss}=`), true);
  assert.equal(isLowEntropyServerKey(`${miss}=`), true);
  // Random keys unaffected.
  assert.equal(isLowEntropyServerKey(randomBytes(32).toString('base64')), false);
});

// ---- 5. admin low group ----

test('A5: audit truncation flag for metadata string and targetId', () => {
  const longTarget = buildAuditLog({
    action: 'admin.test', category: 'security',
    targetType: 'user', targetId: 'x'.repeat(200),
    metadata: { reason: 'ok' },
  });
  assert.equal(longTarget.targetId?.length, 128);
  assert.equal(JSON.parse(longTarget.metadata).truncated, true);

  const longMeta = buildAuditLog({
    action: 'admin.test', category: 'security',
    targetType: 'user', targetId: 'u1',
    metadata: { reason: 'y'.repeat(300) },
  });
  const meta = JSON.parse(longMeta.metadata);
  assert.equal(meta.reason.length, 256);
  assert.equal(meta.truncated, true);

  const clean = buildAuditLog({
    action: 'admin.test', category: 'security',
    targetType: 'user', targetId: 'u1',
    metadata: { reason: 'ok' },
  });
  assert.equal(JSON.parse(clean.metadata).truncated, undefined);
});

test('A5: ban/unban target read anchors to primary', async (ctx) => {
  const f = await fixture(ctx);
  const now = new Date().toISOString();
  f.sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('u2','u2@example.test','hash','key',1,6,256,4,'stamp','user','banned',?,?)`
  ).run(now, now);
  f.state.sessionConstraints.length = 0;
  // Already banned: no-op path, no proof burned.
  const res = await handleAdminSetUserStatus(
    f.req({ status: 'banned' }, '/api/admin/users/u2/status', 'PUT'),
    f.env, f.adminUser, 'u2');
  assert.equal(res.status, 200);
  assert.ok(f.state.sessionConstraints.includes('first-primary'),
    'target read used a primary session');
});

test('A5: self-delete continuity precheck runs before proof', async (ctx) => {
  const f = await fixture(ctx);
  const now = new Date().toISOString();
  f.sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('u2','u2@example.test','hash','key',1,6,256,4,'stamp','user','active',?,?)`
  ).run(now, now);
  // No masterPasswordHash: precheck refusal (409) must win over
  // the proof requirement (400 masterPasswordHash is required).
  const res = await handleAdminDeleteUser(
    f.req({
      confirmSelfDelete: true,
      confirmEmail: 'owner@example.test',
    }, '/api/admin/users/admin1', 'DELETE'),
    f.env, f.adminUser, 'admin1');
  assert.equal(res.status, 409);
  assert.match(await res.text(), /only administrator/);
});

test('A5: invite rollback failure warns (no code) and returns as usual', async (ctx) => {
  const f = await fixture(ctx);
  (globalThis as any).__BITKEY_ENABLE_INVITES__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_INVITES__; });
  const code = 'a'.repeat(40);
  const codeHash = createHash('sha256').update(code).digest('hex');
  f.sqlite.prepare(
    `INSERT INTO invites(code,created_by,status,expires_at,created_at,updated_at)
     VALUES(?,'admin1','active','2999-01-01','now','now')`
  ).run(codeHash);
  f.state.failInviteRevert = true;
  const warnings: string[] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    warnings.push(args.map((a) => JSON.stringify(a)).join(' '));
  };
  ctx.after(() => { console.warn = originalWarn; });
  // Duplicate email: createInvitedUser refuses/throws after the
  // invite mark, so the rollback path runs.
  const res = await handleRegister(
    f.req({
      email: 'owner@example.test',
      masterPasswordHash: `${'A'.repeat(43)}=`,
      key: wrappedKey(),
      keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
      inviteCode: code,
    }, '/api/accounts/register'),
    f.env);
  assert.equal(res.status, 409, await res.clone().text());
  const rollbackWarnings = warnings.filter(
    (line) => line.includes('Invite rollback'));
  assert.equal(rollbackWarnings.length, 1);
  assert.ok(!rollbackWarnings[0].includes(code), 'warn carries no invite code');
});

test('A5: three backup public-key reads leave sampled audit, no key material', async (ctx) => {
  const f = await fixture(ctx);
  resetAuditSamplingForTests();
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    f.env,
    (await exportPublicKey({
      publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
    })).json,
    'admin1'
  );
  await buildBackupArchive(f.env, new Date(), { includeAttachments: false });

  const pub = await handleGetBackupPublicKeyExport(
    f.req(undefined, '/api/admin/backup/public-key', 'GET'), f.env, f.adminUser);
  assert.equal(pub.status, 200);
  const pubBody = await pub.json() as any;
  const signer = await handleGetBackupSignerPublicKey(
    f.req(undefined, '/api/admin/backup/signer-public-key', 'GET'), f.env, f.adminUser);
  assert.equal(signer.status, 200);
  const signerBody = await signer.json() as any;
  const trusted = await handleListTrustedBackupSignerKeys(
    f.req(undefined, '/api/admin/backup/trusted-signer-keys', 'GET'), f.env, f.adminUser);
  assert.equal(trusted.status, 200);

  const audits = f.rows('audit_logs').filter(
    (row) => String(row.action).startsWith('admin.backup.')
      && String(row.action).endsWith('.read'));
  assert.deepEqual(
    audits.map((row) => row.action).sort(),
    [
      'admin.backup.public_key.read',
      'admin.backup.signer_public_key.read',
      'admin.backup.trusted_signer_keys.read',
    ]);
  for (const row of audits) {
    assert.equal(row.target_id, null);
    assert.ok(!String(row.metadata).includes(pubBody.keyId));
    assert.ok(!String(row.metadata).includes(signerBody.keyId));
    assert.ok(!String(row.metadata).includes('publicKey'));
  }
});

// ---- 6. settings lock renewal ----

test('A6: assertLockHeld CAS-renews; stolen lock throws; retire re-asserts', async (ctx) => {
  const f = await fixture(ctx);
  await withBackupSettingsLock(f.env, async (assertLockHeld) => {
    const readLock = () => JSON.parse(
      (f.sqlite.prepare('SELECT value FROM config WHERE key = ?')
        .get(BACKUP_SETTINGS_LOCK_KEY) as any).value);
    const before = readLock();
    // Lease lapses but nobody steals: assert renews it.
    f.sqlite.prepare('UPDATE config SET value = ? WHERE key = ?').run(
      JSON.stringify({ token: before.token, expiresAt: Date.now() - 1000 }),
      BACKUP_SETTINGS_LOCK_KEY);
    await assertLockHeld();
    const renewed = readLock();
    assert.equal(renewed.token, before.token);
    assert.ok(renewed.expiresAt > Date.now() + 20_000,
      'renewed lease carries a full margin');
    // Stolen row: assert refuses.
    f.sqlite.prepare('UPDATE config SET value = ? WHERE key = ?').run(
      JSON.stringify({ token: 'other', expiresAt: Date.now() + 30_000 }),
      BACKUP_SETTINGS_LOCK_KEY);
    await assert.rejects(assertLockHeld(), /lock was lost/);
    // Restore our row so the release path cleans up quietly.
    f.sqlite.prepare('UPDATE config SET value = ? WHERE key = ?').run(
      JSON.stringify(renewed), BACKUP_SETTINGS_LOCK_KEY);
  });
  assert.equal(
    f.sqlite.prepare('SELECT value FROM config WHERE key = ?')
      .get(BACKUP_SETTINGS_LOCK_KEY), undefined);

  // Retire path: assert again between disable and retire.
  const handler = readFileSync(
    new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const retire = handler.slice(
    handler.indexOf('export async function handleRetireBackupPublicKey'));
  const disableAt = retire.indexOf('disableAllRemoteBackupSchedules(env)');
  const assertAt = retire.indexOf('await assertLockHeld();', disableAt);
  const retireAt = retire.indexOf('retireBackupPublicKey(env, keyId');
  assert.ok(disableAt > 0 && assertAt > disableAt && retireAt > assertAt);
});
