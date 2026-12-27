import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { handleGetTotpRecoveryCode, handleRegister } from '../src/handlers/accounts';
import { loadRemoteAttachmentIndex, saveRemoteAttachmentIndex } from '../src/handlers/backup';
import { handleCreateCipher } from '../src/handlers/ciphers';
import { handleUpdateFolder } from '../src/handlers/folders';
import { handleRevocation } from '../src/handlers/identity';
import { handleCiphersImport } from '../src/handlers/import';
import { handleCreateFileSendV2, handleUpdateSend } from '../src/handlers/sends-private';
import { buildAuditLog, resetAuditSamplingForTests } from '../src/services/audit-events';
import { AuthService } from '../src/services/auth';
import { ensureBackupSignerKey } from '../src/services/backup-v4';
import { listRemoteBackupEntries, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { StorageService } from '../src/services/storage';
import { retryAttachmentUpload } from '../src/services/storage-attachment-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { runWithRotatedRecoveryCodeTracking, type TwoFactorStepUpResult } from '../src/services/two-factor-step-up';
import type { Env, User } from '../src/types';

// deep25440 G4: registration probes the RSA SPKI for real; fixture
// must be a genuine RSA-2048 public key, not shape-only filler.
const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';

// deep14640 batch 1 (server A+B+C): setup gate on the three 32-byte
// keys + ACCOUNT_ENCRYPTION_KEY required at first registration;
// recovery-code mint recorded; login-success 2FA audit metadata;
// revocation audit; attachment retry only from claimed; import
// state/creation alias resolution + nested scalar/date reporting;
// live uris.match / secureNote.type integers; folder no-op on an
// invalid stored name is 404; Send fileName double-source conflict;
// instance-usage AFTER triggers clamp like the reconcile; remote
// index anti-rollback requires recorded state at generation or
// generation+1; remote listers skip backslash/control entries and
// encoded separators; gitignore anchors for separator-less zips.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const diverseKey = (step: number, offset: number) =>
  createHash('sha256').update(`diverse-${step}-${offset}`).digest().toString('base64'); // arithmetic progression is low-entropy now
const loginPayload = (seed: number, extra: any = {}) => ({
  type: 1,
  name: enc(seed),
  login: { username: enc(seed + 1), password: enc(seed + 2), uris: [] },
  ...extra,
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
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
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'deep14640-test-jwt-secret-with-32-plus-chars',
    ACCOUNT_ENCRYPTION_KEY: diverseKey(7, 1),
    BACKUP_SETTINGS_ENCRYPTION_KEY: diverseKey(11, 3),
    ATTACHMENTS_KV: {
      put: async () => {},
      getWithMetadata: async () => ({ value: null, metadata: null }),
      delete: async () => {},
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/ciphers', method = 'POST') => new Request(
    `https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const rows = (table: string) => sqlite.prepare(`SELECT * FROM ${table}`).all() as any[];
  return { sqlite, env, req, storage, rows };
}

test('deep14640 A1: setup gate requires canonical diverse 32-byte keys', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'getUserCount', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createFirstUser', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => 'server-verifier');
  const setupKey = randomBytes(32).toString('hex');
  const base: Partial<Env> = {
    JWT_SECRET: randomBytes(32).toString('hex'),
    ADMIN_SETUP_KEY: setupKey,
    ACCOUNT_ENCRYPTION_KEY: diverseKey(7, 1),
  };
  const register = (env: Partial<Env>) => handleRegister(new Request(
    'https://vault.test/api/accounts/register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'owner@example.test',
        masterPasswordHash: `${'A'.repeat(43)}=`,
        key: `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(80, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`,
        keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
        adminSetupKey: setupKey,
      }),
    }), { DB: {}, ...env } as unknown as Env);

  const cases: Array<[string, Partial<Env>, RegExp]> = [
    ['account key missing', { ...base, ACCOUNT_ENCRYPTION_KEY: undefined },
      /ACCOUNT_ENCRYPTION_KEY must be set/],
    ['account key passphrase', { ...base, ACCOUNT_ENCRYPTION_KEY: 'correct horse battery staple 42!' },
      /ACCOUNT_ENCRYPTION_KEY must be an independent random 32-byte key/],
    ['account key constant byte', { ...base, ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') },
      /ACCOUNT_ENCRYPTION_KEY must be an independent random 32-byte key/],
    ['account key non-canonical pad bits',
      { ...base, ACCOUNT_ENCRYPTION_KEY: `${diverseKey(7, 1).slice(0, 42)}B=` },
      /ACCOUNT_ENCRYPTION_KEY must be an independent random 32-byte key/],
    ['backup settings key invalid', { ...base, BACKUP_SETTINGS_ENCRYPTION_KEY: 'placeholder' },
      /BACKUP_SETTINGS_ENCRYPTION_KEY must be an independent random 32-byte key/],
    ['backup key constant byte', { ...base, BACKUP_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64') },
      /BACKUP_ENCRYPTION_KEY must be an independent random 32-byte key/],
  ];
  for (const [label, env, pattern] of cases) {
    const res = await register(env);
    assert.equal(res.status, 403, label);
    assert.match(await res.text(), pattern, label);
  }

  // All three keys canonical + diverse passes; backup keys absent passes.
  assert.equal((await register({
    ...base,
    BACKUP_SETTINGS_ENCRYPTION_KEY: diverseKey(11, 3),
    BACKUP_ENCRYPTION_KEY: diverseKey(13, 5),
  })).status, 200);
  assert.equal((await register(base)).status, 200);
});

test('deep14640 A2: recovery code minted on disclose is recorded for tracking', async (ctx) => {
  const f = await fixture(ctx);
  const secret = 'JBSWY3DPEHPK3PXP';
  const user = {
    id: OWNER, email: 'owner@example.test', masterPasswordHash: 'hash',
    totpSecret: secret, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null,
    yubikeyKey4: null, yubikeyKey5: null, yubikeyNfc: false,
    securityStamp: 'stamp', status: 'active', updatedAt: 'now',
  } as unknown as User;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);

  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0; let value = 0; const secretBytes: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char); bits += 5;
    if (bits >= 8) { secretBytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', Buffer.from(secretBytes)).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const token = String(((digest[offset] & 0x7f) << 24 | digest[offset + 1] << 16
    | digest[offset + 2] << 8 | digest[offset + 3]) % 1000000).padStart(6, '0');

  const sink: TwoFactorStepUpResult = {};
  const res = await runWithRotatedRecoveryCodeTracking(sink, () => handleGetTotpRecoveryCode(
    f.req({ masterPasswordHash: 'hash', currentTotpToken: token },
      '/api/accounts/totp/recovery-code'), f.env, OWNER));
  assert.equal(res.status, 200);
  const body = await res.json() as any;
  assert.ok(body.code);
  assert.equal(sink.newRecoveryCode, body.code,
    'minted code is in the tracked sink if a later step throws');
});

test('deep14640 A3/A4: login-success metadata survives audit sanitize; revocation audits hits only', async (ctx) => {
  const f = await fixture(ctx);
  // A3: the new metadata keys are whitelisted (booleans enforced).
  const log = buildAuditLog({
    actorUserId: OWNER, action: 'auth.login.success', category: 'auth', level: 'info',
    targetType: 'user', targetId: OWNER,
    metadata: {
      grantType: 'password', twoFactorProvider: '0',
      passedByRememberToken: false, rememberTokenPending: true,
    },
  });
  assert.deepEqual(JSON.parse(log.metadata), {
    grantType: 'password', twoFactorProvider: '0',
    passedByRememberToken: false, rememberTokenPending: true,
  });
  const identity = readFileSync(new URL('../src/handlers/identity.ts', import.meta.url), 'utf8');
  assert.match(identity, /twoFactorProvider: loginTwoFactorProvider,\s+passedByRememberToken,\s+rememberTokenPending,/);

  // A4: a hit writes auth.token.revoked; an unknown token does not;
  // both answer 200.
  resetAuditSamplingForTests();
  let record: any = { userId: OWNER, deviceIdentifier: 'device-1' };
  ctx.mock.method(StorageService.prototype, 'getRefreshTokenRecord', async () => record);
  ctx.mock.method(StorageService.prototype, 'getSpentRefreshTokenRecord', async () => null);
  ctx.mock.method(StorageService.prototype, 'deleteRefreshToken', async () => {});
  ctx.mock.method(StorageService.prototype, 'rotateDeviceSessionStamp', async () => {});
  const revoke = () => handleRevocation(
    f.req({ token: 'refresh-token-value' }, '/identity/connect/revocation'), f.env);
  assert.equal((await revoke()).status, 200);
  let audit = f.rows('audit_logs').filter((row) => row.action === 'auth.token.revoked');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].actor_user_id, OWNER);
  assert.equal(JSON.parse(audit[0].metadata).deviceIdentifier, 'device-1');

  record = null;
  assert.equal((await revoke()).status, 200);
  audit = f.rows('audit_logs').filter((row) => row.action === 'auth.token.revoked');
  assert.equal(audit.length, 1, 'unknown token writes no revocation audit');
});

test('deep14640 B1: attachment retry only releases claimed rows', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  const insert = f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)');
  for (const [id, state] of [['a0', 0], ['a1', 1], ['a2', 2]] as const) {
    insert.run(id, 'c1', 'a.bin', 5, '5', '7.AA==', state, Date.now());
    await retryAttachmentUpload(f.env.DB,
      { id, cipherId: 'c1', size: 5 } as any, OWNER);
  }
  const states = Object.fromEntries(
    f.rows('attachments').map((row) => [row.id, row.upload_pending]));
  assert.deepEqual(states, { a0: 0, a1: 1, a2: 1 },
    'completed stays completed, pending stays, claimed releases');
});

test('deep14640 B2/B4: import alias resolution and nested reporting', async (ctx) => {
  const f = await fixture(ctx);
  const day = 86400_000;
  const deleted = new Date(Date.now() - day).toISOString();
  const archived = new Date(Date.now() - 2 * day).toISOString();
  const res = await handleCiphersImport(f.req({
    folders: [],
    ciphers: [
      // Null first spellings must not shadow real later ones.
      loginPayload(10, {
        deletedDate: null, DeletedDate: deleted,
        archivedDate: null, ArchivedAt: archived,
        creationDate: null, CreatedAt: '2024-01-02T03:04:05.000Z',
      }),
      // Several non-null spellings, different instants: first wins,
      // the rest are reported.
      loginPayload(13, {
        deletedDate: deleted,
        deletedAt: new Date(Date.now() - 3 * day).toISOString(),
        creationDate: '2024-01-02T03:04:05.000Z',
        createdAt: '2023-01-02T03:04:05.000Z',
      }),
      // creationDate neither string nor number is malformed.
      loginPayload(16, { creationDate: true }),
      loginPayload(19, { creationDate: { at: 1 } }),
      // Non-integer / out-of-int32 scalars report as coerced.
      loginPayload(22, {
        fields: [{ name: enc(1), value: enc(2), type: 1.5, linkedId: 2147483648 }],
        login: {
          username: enc(23), password: enc(24),
          uris: [{ uri: enc(25), match: -2147483649 }],
        },
        secureNote: { type: 0.5 },
      }),
      // Malformed nested plaintext dates report.
      loginPayload(28, {
        login: {
          username: enc(29), password: enc(30), uris: [],
          passwordRevisionDate: 'not-a-date',
          fido2Credentials: [{
            credentialId: enc(31), keyValue: enc(32), rpId: enc(33),
            creationDate: 'also-not-a-date',
          }],
        },
        passwordHistory: [{ password: enc(34), lastUsedDate: 12345 }],
      }),
    ],
    folderRelationships: [],
  }, '/api/ciphers/import?returnCipherMap=1'), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.cipherMap.length, 6, 'every item still imports');
  const byIndex = new Map(body.skippedNested.map((entry: any) => [entry.index, entry.reason]));
  assert.equal(byIndex.has(0), false, 'null-shadow aliases resolve cleanly');
  assert.match(byIndex.get(1), /conflicting deletedDate, creationDate alias/);
  assert.match(byIndex.get(2), /malformed creationDate/);
  assert.match(byIndex.get(3), /malformed creationDate/);
  assert.match(byIndex.get(4), /scalar value\(s\) coerced: fields\.type, fields\.linkedId, login\.uris\.match, secureNote\.type/);
  assert.match(byIndex.get(5), /malformed login\.passwordRevisionDate, login\.fido2Credentials\.creationDate, passwordHistory\.lastUsedDate/);

  const byName = new Map(f.rows('ciphers').map((row) => [row.name, row]));
  assert.equal(byName.get(enc(10)).deleted_at, deleted);
  assert.equal(byName.get(enc(10)).archived_at, archived);
  assert.equal(byName.get(enc(10)).created_at, '2024-01-02T03:04:05.000Z');
  assert.equal(byName.get(enc(13)).deleted_at, deleted, 'first non-null spelling wins');
  assert.equal(byName.get(enc(13)).created_at, '2024-01-02T03:04:05.000Z');
});

test('deep14640 B3: live uris.match and secureNote.type are integer-or-null', async (ctx) => {
  const f = await fixture(ctx);
  const cases: Array<[string, any]> = [
    ['match string', loginPayload(10, {
      login: { username: enc(11), uris: [{ uri: enc(12), match: '1' }] } })],
    ['match float', loginPayload(13, {
      login: { username: enc(14), uris: [{ uri: enc(15), Match: 1.5 }] } })],
    ['match bool', loginPayload(16, {
      login: { username: enc(17), uris: [{ uri: enc(18), match: true }] } })],
    ['secureNote type string', {
      type: 2, name: enc(19), secureNote: { type: '0' } }],
    ['secureNote Type float', {
      type: 2, name: enc(20), SecureNote: { Type: 0.5 } }],
  ];
  for (const [label, payload] of cases) {
    const res = await handleCreateCipher(f.req(payload), f.env, OWNER);
    assert.equal(res.status, 400, label);
  }
  assert.equal(f.rows('ciphers').length, 0);
  const okLogin = await handleCreateCipher(f.req(loginPayload(22, {
    login: {
      username: enc(23),
      uris: [{ uri: enc(24), match: 1 }, { uri: enc(25), match: null }],
    },
  })), f.env, OWNER);
  assert.equal(okLogin.status, 200);
  const okNote = await handleCreateCipher(f.req({
    type: 2, name: enc(26), secureNote: { type: null },
  }), f.env, OWNER);
  assert.equal(okNote.status, 200);
});

test('deep14640 B6: folder no-op on invalid stored name is 404, rename repairs', async (ctx) => {
  const f = await fixture(ctx);
  const insert = f.sqlite.prepare(
    'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)');
  insert.run('legacy', OWNER, 'plaintext-name', 'now', 'now');
  insert.run('good', OWNER, enc(1), 'now', 'now');
  const update = (id: string, body: unknown) => handleUpdateFolder(
    f.req(body, `/api/folders/${id}`, 'PUT'), f.env, OWNER, id);

  assert.equal((await update('legacy', {})).status, 404, 'absent name no-op');
  assert.equal((await update('legacy', { name: 'plaintext-name' })).status, 404,
    'identical name no-op');
  assert.equal((await update('legacy', { name: enc(2) })).status, 200,
    'rename to a valid EncString repairs');
  assert.equal(f.rows('folders').find((row) => row.id === 'legacy').name, enc(2));
  assert.equal((await update('good', {})).status, 200, 'valid no-op unchanged');
});

test('deep14640 B7: Send fileName double source must agree', async (ctx) => {
  const f = await fixture(ctx);
  const future = new Date(Date.now() + 7 * 86400_000).toISOString();
  const create = (extra: any) => handleCreateFileSendV2(f.req({
    type: 1, name: enc(1), key: enc(2), file: { fileName: enc(3) },
    fileLength: 3, deletionDate: future, ...extra,
  }, '/api/sends/file/v2'), f.env, OWNER);

  assert.equal((await create({ fileName: enc(4) })).status, 400, 'create conflict');
  assert.equal(f.rows('sends').length, 0);
  const created = await create({ fileName: enc(3) });
  assert.equal(created.status, 200, 'create agreeing sources');
  const send = (await created.json() as any).sendResponse;

  const update = (body: any) => handleUpdateSend(
    f.req(body, `/api/sends/${send.id}`, 'PUT'), f.env, OWNER, send.id);
  assert.equal((await update({
    type: 1, file: { fileName: enc(5) }, fileName: enc(6),
  })).status, 400, 'update conflict');
  assert.equal((await update({
    type: 1, file: { fileName: enc(5) }, fileName: enc(5),
  })).status, 200, 'update agreeing sources renames');
  assert.equal(JSON.parse(f.rows('sends')[0].data).fileName, enc(5));
});

test('deep14640 B8: instance-usage AFTER triggers clamp legacy sizes', async (ctx) => {
  const f = await fixture(ctx);
  const usage = () => f.sqlite.prepare(
    'SELECT bytes, objects FROM instance_file_usage WHERE id = 1').get() as any;
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES('a1','c1','a.bin',100,'100','7.AA==',0)"
  ).run();
  assert.deepEqual({ ...usage() }, { bytes: 100, objects: 1 });

  // Legacy negative size (BEFORE trigger dropped to simulate a
  // pre-validation row): the AFTER delta must clamp like the
  // reconcile, not mint negative quota.
  f.sqlite.exec('DROP TRIGGER quota_attachments_update');
  f.sqlite.prepare("UPDATE attachments SET size = -50 WHERE id = 'a1'").run();
  assert.deepEqual({ ...usage() }, { bytes: 0, objects: 1 });
  f.sqlite.prepare("DELETE FROM attachments WHERE id = 'a1'").run();
  assert.deepEqual({ ...usage() }, { bytes: 0, objects: 0 });

  // Same for a file Send whose stored size is negative/text.
  f.sqlite.exec('DROP TRIGGER quota_sends_insert');
  f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('s1',?,1,?,?,?,'now','now','2099-01-01')"
  ).run(OWNER, enc(2), JSON.stringify({ size: -30 }), enc(3));
  assert.deepEqual({ ...usage() }, { bytes: 0, objects: 1 });
  f.sqlite.prepare("DELETE FROM sends WHERE id = 's1'").run();
  assert.deepEqual({ ...usage() }, { bytes: 0, objects: 0 });

  const storage = readFileSync(new URL('../src/services/storage.ts', import.meta.url), 'utf8');
  assert.match(storage, /STORAGE_SCHEMA_VERSION = '2026-12-27-deep115440'/, // bumped past deep21840
    'schema bump reinstalls the triggers on existing DBs');
});

test('deep14640 C1: present index requires recorded state at generation or +1', async (ctx) => {
  const f = await fixture(ctx);
  await ensureBackupSignerKey(f.env);
  let stored: Uint8Array | null = null;
  const session: any = {
    download: async () => {
      if (!stored) throw new Error('WebDAV download failed: 404');
      return { bytes: stored };
    },
    exists: async () => !!stored,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    putFile: async (_path: string, bytes: Uint8Array) => { stored = bytes; },
  };
  const index: any = {
    blobs: new Map([['c1/a1', { sizeBytes: 10, sha256Hex: 'a'.repeat(64) }]]),
    archives: new Map([['bitkey_backup_x.zip', ['c1/a1']]]),
    archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
  await saveRemoteAttachmentIndex(session, index, f.env, 'destination-A');
  const gen1 = stored!;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // State row lost: the present signed index is unauthenticated
  // (rebuild path), not trusted on signature alone.
  f.sqlite.exec("DELETE FROM config WHERE key LIKE 'backup.remote-attachment-index-state.v1.%'");
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, false,
    'no recorded state -> unauthenticated');

  // Saving the rebuilt index records fresh state and re-authenticates.
  const rebuilt = await loadRemoteAttachmentIndex(session, f.env, 'destination-A');
  await saveRemoteAttachmentIndex(session, rebuilt, f.env, 'destination-A');
  const gen2 = stored!;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);

  // Crash window: state still at generation 1, index at 2 (+1).
  const stateRow = f.sqlite.prepare(
    "SELECT key FROM config WHERE key LIKE 'backup.remote-attachment-index-state.v1.%'").get() as any;
  const setState = (generation: number, bytes: Uint8Array) => f.sqlite.prepare(
    'UPDATE config SET value = ? WHERE key = ?').run(JSON.stringify({
      generation,
      payloadHash: createHash('sha256').update(bytes).digest('hex'),
    }), stateRow.key);
  const gen2Number = JSON.parse(new TextDecoder().decode(gen2)).generation;
  setState(gen2Number - 1, gen1); // generation floored at Date.now() now
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true,
    'exactly one generation ahead authenticates');
  // A jump further ahead does not.
  setState(gen2Number - 2, gen1);
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, false,
    'generation jump -> unauthenticated');
  // Same generation, wrong payload hash does not.
  setState(gen2Number, gen1);
  stored = gen2;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, false,
    'hash mismatch at recorded generation -> unauthenticated');
});

test('deep14640 C2: listers skip backslash/control entries and encoded separators', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));

  const webdav = createBackupDestinationRecord('webdav', 0);
  webdav.destination = {
    baseUrl: 'https://backup.example.test/dav', username: 'user',
    password: 'test', remotePath: '',
  } as any;
  const entry = (href: string) =>
    `<response><href>${href}</href><propstat><prop><resourcetype/>` +
    '<getcontentlength>3</getcontentlength></prop></propstat></response>';
  ctx.mock.method(globalThis, 'fetch', async () => new Response(
    '<?xml version="1.0"?><multistatus xmlns="DAV:">' +
    entry('/dav/good.zip') +
    entry('/dav/bad%2fslash.zip') +
    entry('/dav/bad%5cslash.zip') +
    entry('/dav/back\\slash.zip') +
    entry('/dav/bad%01control.zip') +
    '</multistatus>'));
  const listed = await listRemoteBackupEntries(webdav, '', 'backup.example.test');
  assert.deepEqual(listed.items.map((item) => item.path), ['good.zip']);

  const s3 = createBackupDestinationRecord('s3', 0);
  s3.destination = {
    endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path',
    region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: '',
  } as any;
  ctx.mock.method(globalThis, 'fetch', async () => new Response(
    '<?xml version="1.0" encoding="UTF-8"?>' +
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
    '<Name>backup</Name><IsTruncated>false</IsTruncated>' +
    '<Contents><Key>good.zip</Key><Size>3</Size></Contents>' +
    '<Contents><Key>back\\slash.zip</Key><Size>3</Size></Contents>' +
    '<CommonPrefixes><Prefix>bad\\dir/</Prefix></CommonPrefixes>' +
    '</ListBucketResult>'));
  const listedS3 = await listRemoteBackupEntries(s3, '', 's3.example.test');
  assert.deepEqual(listedS3.items.map((item) => item.path), ['good.zip']);
});

test('deep14640 C3: gitignore anchors cover separator-less zips and local wrangler config', () => {
  const root = new URL('..', import.meta.url).pathname;
  for (const path of [
    'backup20261226.zip', 'nested/backup20261226.zip',
    'export20261226.zip', 'nested/export20261226.zip',
    'vault20261226.zip', 'nested/vault20261226.zip',
    'wrangler.toml.local', 'nested/wrangler.toml.local',
  ]) {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', path], { cwd: root });
  }
  const validate = readFileSync(
    new URL('../scripts/validate-supply-chain.mjs', import.meta.url), 'utf8');
  for (const anchor of [
    "'backup20261226.zip'", "'export20261226.zip'",
    "'vault20261226.zip'", "'wrangler.toml.local'",
  ]) {
    assert.ok(validate.includes(anchor), `MUST_IGNORE anchor ${anchor}`);
  }
});
