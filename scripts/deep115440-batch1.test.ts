import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import {
  backupDestinationPrecheckError,
  backupInnerKeyEncryptGateError,
  backupSettingsKeyGateError,
  handleDeleteAdminRemoteBackup,
  handleDownloadAdminRemoteBackup,
  handleGetAdminBackupSettings,
  handleUpdateAdminBackupSettings,
} from '../src/handlers/backup';
import {
  hasRemainingTrustMaterial,
  hasRemainingTrustedTokens,
} from '../src/handlers/devices';
import { handleUpdateDomains } from '../src/handlers/domains';
import {
  handleAccessSendFile,
  handleAccessSendFileV2,
  issueSendAccessToken,
} from '../src/handlers/sends-public';
import {
  inspectBackupArchiveFileNameChecksum,
  readBackupArchiveManifest,
} from '../src/services/backup-archive';
import { saveBackupSettings } from '../src/services/backup-config';
import { AuthService } from '../src/services/auth';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { verifyBackupFileIntegrity } from '../webapp/src/lib/api/backup';
import type { Env, User } from '../src/types';

// deep115440 batch 1:
// 1. Admin backup settings session-only read leaves a sampled
//    audit row (request metadata only).
// 2. File Send mint validates the stored size with the download
//    verdict; malformed size is 404 before accessCount is spent
//    (legacy + V2).
// 3. Equivalent-domain partial update merges omitted fields from
//    the latest settings after proof, recomputes equivalent
//    domains, and re-checks quota.
// 4. Device residue checks bind userId + one json_each JSON value
//    (100 devices stay within D1 variable limits).
// 5. Backup deterministic failures refuse before step-up: inner
//    key malformed, download/delete destination + allowed hosts,
//    settings-save settings key; inspect exportedAt over 64 chars
//    reads as missing (server + web), malformed attachmentBlobs
//    does not 409 the whole inspect, DO batch zip is level 0.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  let maxBinds = 0;
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => {
      maxBinds = Math.max(maxBinds, args.length);
      return prepare(sql, args);
    },
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) {
        results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
          ? await statement.all()
          : await statement.run());
      }
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  // Legacy malformed Send rows predate the quota trigger; drop it
  // in the fixture so those rows can be seeded at all.
  sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
  sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_update');
  const now = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active',?,?)"
  ).run(OWNER, now, now);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET: 'jwt-secret-for-deep115440-tests-only',
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_ALLOWED_HOSTS: 'dav.example.test',
    ATTACHMENTS_KV: {
      get: async (key: string) => blobs.get(key) ?? null,
      getWithMetadata: async (key: string) => ({
        value: blobs.get(key)?.buffer ?? null,
        metadata: null,
      }),
      put: async (key: string, value: Uint8Array) => { blobs.set(key, value); },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...blobs.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
        cursor: '',
      }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async () => new Response(
          JSON.stringify({ error: 'busy' }), { status: 409 }),
      }),
    },
  } as unknown as Env;
  const actor = {
    id: OWNER,
    email: 'owner@example.test',
    role: 'admin',
    status: 'active',
    masterPasswordHash: 'hash',
    securityStamp: 'stamp',
  } as unknown as User;
  const req = (body?: unknown, headers: Record<string, string> = {}, method?: string) =>
    new Request('https://vault.test/api/admin/backup/settings', {
      method: method ?? (body === undefined ? 'GET' : 'POST'),
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', 'User-Agent': 'test-agent', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const seedSend = (id: string, fileId: string, data: Record<string, unknown>) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, 1, enc(1), null,
      JSON.stringify({ fileName: enc(4), id: fileId, sizeName: '3 Bytes', ...data }),
      enc(3), null, null, null, 2, null, 1, 0, 0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, inDays(7), 0, null
    );
    blobs.set(`sends/${id}/${fileId}`, new Uint8Array([1, 2, 3]));
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return {
    sqlite, db, env, actor, req, seedSend, one, blobs,
    bindStats: () => maxBinds,
    resetBindStats: () => { maxBinds = 0; },
  };
}

test('1: backup settings read is sampled-audited, metadata is request-only', async (ctx) => {
  const f = await fixture(ctx);
  resetAuditSamplingForTests();
  const first = await handleGetAdminBackupSettings(f.req(), f.env, f.actor);
  assert.equal(first.status, 200, await first.clone().text());
  const second = await handleGetAdminBackupSettings(f.req(), f.env, f.actor);
  assert.equal(second.status, 200);
  const rows = f.sqlite.prepare(
    "SELECT action, category, level, target_type, target_id, metadata FROM audit_logs WHERE action = 'admin.backup.settings.read'"
  ).all() as any[];
  assert.equal(rows.length, 1, 'second read inside the window is sampled away');
  assert.equal(rows[0].category, 'security');
  assert.equal(rows[0].target_type, 'backup');
  assert.equal(rows[0].target_id, null);
  const metadata = JSON.parse(rows[0].metadata);
  assert.deepEqual(Object.keys(metadata).sort(), ['ip', 'method', 'path', 'userAgent']);
  assert.equal(metadata.method, 'GET');
  assert.equal(metadata.path, '/api/admin/backup/settings');

  const nonAdmin = { ...f.actor, role: 'user' } as unknown as User;
  const denied = await handleGetAdminBackupSettings(f.req(), f.env, nonAdmin);
  assert.equal(denied.status, 403);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM audit_logs').n, 1);
});

test('2: malformed stored Send size is 404 at mint, accessCount unspent', async (ctx) => {
  const f = await fixture(ctx);
  const malformed: unknown[] = ['abc', -1, 1.5, true, { bytes: 3 }, '999999999999999999999'];
  for (let i = 0; i < malformed.length; i += 1) {
    const sendId = `11111111-1111-4111-8111-${String(i).padStart(12, '0')}`;
    const fileId = `22222222-2222-4222-8222-${String(i).padStart(12, '0')}`;
    f.seedSend(sendId, fileId, { size: malformed[i] });
    const res = await handleAccessSendFile(f.req({}), f.env, sendId, fileId);
    assert.equal(res.status, 404, `legacy size ${JSON.stringify(malformed[i])}`);
    assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', sendId).n, 0);
  }

  // V2 path, same verdict.
  const v2Send = '33333333-3333-4333-8333-333333333333';
  const v2File = '44444444-4444-4444-8444-444444444444';
  f.seedSend(v2Send, v2File, { size: 'abc' });
  const issued = await issueSendAccessToken(f.env, v2Send);
  assert.ok('token' in issued);
  const v2Res = await handleAccessSendFileV2(
    f.req(undefined, { Authorization: `Bearer ${issued.token}` }), f.env, v2File);
  assert.equal(v2Res.status, 404);
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', v2Send).n, 0);

  // Valid string size and legacy missing size still mint.
  const okSend = '55555555-5555-4555-8555-555555555555';
  const okFile = '66666666-6666-4666-8666-666666666666';
  f.seedSend(okSend, okFile, { size: '3' });
  const ok = await handleAccessSendFile(f.req({}), f.env, okSend, okFile);
  assert.equal(ok.status, 200, await ok.clone().text());
  assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', okSend).n, 1);

  const legacySend = '77777777-7777-4777-8777-777777777777';
  const legacyFile = '88888888-8888-4888-8888-888888888888';
  f.seedSend(legacySend, legacyFile, {});
  const legacy = await handleAccessSendFile(f.req({}), f.env, legacySend, legacyFile);
  assert.equal(legacy.status, 200, await legacy.clone().text());
});

test('3: domains partial update merges omitted fields from latest, re-checks quota', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const now = new Date().toISOString();
  const rule1 = { id: 'r1', domains: ['alpha-one.com', 'beta-two.com'], excluded: false };
  const rule2 = { id: 'r2', domains: ['gamma-three.org', 'delta-four.org'], excluded: false };
  f.sqlite.prepare(
    'INSERT INTO domain_settings(user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at) VALUES(?,?,?,?,?)'
  ).run(OWNER, JSON.stringify([rule1.domains]), JSON.stringify([rule1]), JSON.stringify([0]), now);
  f.sqlite.prepare('INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)').run(OWNER, now);

  // Concurrent update during proof: custom rules move to rule2
  // after the pre-proof snapshot is read.
  const original = StorageService.prototype.getUserDomainSettings;
  let firstRead = true;
  ctx.mock.method(StorageService.prototype, 'getUserDomainSettings',
    async function (this: StorageService, ...args: any[]) {
      const result = await (original as any).apply(this, args);
      if (firstRead) {
        firstRead = false;
        f.sqlite.prepare(
          'UPDATE domain_settings SET equivalent_domains=?, custom_equivalent_domains=? WHERE user_id=?'
        ).run(JSON.stringify([rule2.domains]), JSON.stringify([rule2]), OWNER);
      }
      return result;
    });
  const put = (body: unknown) => handleUpdateDomains(
    f.req(body, {}, 'PUT'), f.env, OWNER);
  const res = await put({ masterPasswordHash: 'proof', excludedGlobalEquivalentDomains: [1] });
  assert.equal(res.status, 200, await res.clone().text());
  const stored = f.one(
    'SELECT equivalent_domains AS eq, custom_equivalent_domains AS custom, excluded_global_equivalent_domains AS excl FROM domain_settings WHERE user_id=?',
    OWNER);
  assert.deepEqual(JSON.parse(stored.custom), [rule2], 'omitted custom rules come from latest');
  assert.deepEqual(JSON.parse(stored.excl), [1], 'provided field still wins');
  assert.deepEqual(JSON.parse(stored.eq), [[...rule2.domains].sort()], 'equivalentDomains recomputed');

  // Quota re-check: the merged (omitted) custom set grew past the
  // single-row cap during proof; the write is refused 413 and the
  // stored row is untouched.
  let reads = 0;
  const hugeRule = {
    id: 'big',
    domains: Array.from({ length: 60_000 }, (_, i) => `d${i}.example.test`),
    excluded: false,
  };
  ctx.mock.method(StorageService.prototype, 'getUserDomainSettings',
    async function (this: StorageService, ...args: any[]) {
      reads += 1;
      if (reads === 2) {
        return {
          equivalentDomains: [],
          customEquivalentDomains: [hugeRule],
          excludedGlobalEquivalentDomains: [1],
        };
      }
      return (original as any).apply(this, args);
    });
  const quotaRes = await put({ masterPasswordHash: 'proof', excludedGlobalEquivalentDomains: [2] });
  assert.equal(quotaRes.status, 413, await quotaRes.clone().text());
  const after = f.one(
    'SELECT excluded_global_equivalent_domains AS excl FROM domain_settings WHERE user_id=?', OWNER);
  assert.deepEqual(JSON.parse(after.excl), [1], 'over-quota merged write did not land');
});

test('4: device residue checks bind userId + json_each only, 100 devices', async (ctx) => {
  const f = await fixture(ctx);
  const ids = Array.from({ length: 100 }, (_, i) => `device-${i}`);
  const now = new Date().toISOString();
  for (const id of ids) {
    f.sqlite.prepare(
      'INSERT INTO devices(user_id, device_identifier, name, type, encrypted_user_key, created_at, updated_at) VALUES(?,?,?,?,?,?,?)'
    ).run(OWNER, id, 'dev', 1, id === 'device-99' ? 'sealed' : null, now, now);
  }
  f.resetBindStats();
  assert.equal(await hasRemainingTrustMaterial(f.env, OWNER, ids), true);
  assert.ok(f.bindStats() <= 2, `binds per statement: ${f.bindStats()}`);

  f.sqlite.prepare('UPDATE devices SET encrypted_user_key=NULL WHERE user_id=?').run(OWNER);
  f.resetBindStats();
  assert.equal(await hasRemainingTrustMaterial(f.env, OWNER, ids), false);
  assert.ok(f.bindStats() <= 2);

  f.sqlite.prepare(
    'INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at) VALUES(?,?,?,?)'
  ).run('token-99', OWNER, 'device-99', Date.now() + 60_000);
  f.resetBindStats();
  assert.equal(await hasRemainingTrustMaterial(f.env, OWNER, ids), true);
  assert.equal(await hasRemainingTrustedTokens(f.env, OWNER, ids), true);
  assert.equal(await hasRemainingTrustedTokens(f.env, OWNER), true);
  assert.equal(await hasRemainingTrustedTokens(f.env, OWNER, ['device-0']), false);
  assert.equal(await hasRemainingTrustedTokens(f.env, OWNER, []), false);
  assert.equal(await hasRemainingTrustMaterial(f.env, OWNER, []), false);
  assert.ok(f.bindStats() <= 2, `binds per statement: ${f.bindStats()}`);
});

function webdavRecord(baseUrl: string, password = 'pass') {
  const record = createBackupDestinationRecord('webdav', 0, { id: 'dest-1' });
  record.destination = { baseUrl, username: 'user', password, remotePath: 'backups' };
  record.schedule.enabled = false;
  return record;
}

test('5: backup deterministic failures refuse before step-up', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  // Inner key (encrypt side): unset allowed, malformed and
  // low-entropy refused, valid passes.
  assert.equal(backupInnerKeyEncryptGateError(f.env), null);
  assert.match(
    backupInnerKeyEncryptGateError({ ...f.env, BACKUP_ENCRYPTION_KEY: 'not-a-key' } as Env) || '',
    /BACKUP_ENCRYPTION_KEY/);
  assert.match(
    backupInnerKeyEncryptGateError(
      { ...f.env, BACKUP_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64') } as Env) || '',
    /BACKUP_ENCRYPTION_KEY/);
  assert.equal(
    backupInnerKeyEncryptGateError(
      { ...f.env, BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') } as Env),
    null);

  // Destination + allowed hosts.
  assert.equal(
    backupDestinationPrecheckError(f.env, webdavRecord('https://dav.example.test')), null);
  assert.match(
    backupDestinationPrecheckError(f.env, webdavRecord('https://other.example.test')) || '',
    /BACKUP_ALLOWED_HOSTS/);
  assert.match(
    backupDestinationPrecheckError(f.env, webdavRecord('https://dav.example.test', '')) || '',
    /WebDAV password is required/);

  // Settings key gate.
  assert.equal(await backupSettingsKeyGateError(f.env), null);
  assert.match(
    await backupSettingsKeyGateError(
      { ...f.env, BACKUP_SETTINGS_ENCRYPTION_KEY: 'not-a-key' } as Env) || '',
    /BACKUP_SETTINGS_ENCRYPTION_KEY/);

  // Settings save with a malformed settings key: 409 naming the
  // key, before step-up (source order below).
  const saveRes = await handleUpdateAdminBackupSettings(
    f.req({ destinations: [], masterPasswordHash: 'proof' }),
    { ...f.env, BACKUP_SETTINGS_ENCRYPTION_KEY: 'not-a-key' } as Env,
    f.actor);
  assert.equal(saveRes.status, 409, await saveRes.clone().text());
  assert.match(await saveRes.text(), /BACKUP_SETTINGS_ENCRYPTION_KEY/);

  // Download/delete against a disallowed host: 409 naming
  // BACKUP_ALLOWED_HOSTS without reaching step-up or the lease.
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  await saveBackupSettings(storage, f.env, {
    destinations: [webdavRecord('https://other.example.test')],
  } as any);
  const body = {
    destinationId: 'dest-1',
    path: 'backups/bitkey_backup_x.zip',
    masterPasswordHash: 'proof',
  };
  const downloadRes = await handleDownloadAdminRemoteBackup(f.req(body), f.env, f.actor);
  assert.equal(downloadRes.status, 409, await downloadRes.clone().text());
  assert.match(await downloadRes.text(), /BACKUP_ALLOWED_HOSTS/);
  const deleteRes = await handleDeleteAdminRemoteBackup(f.req(body), f.env, f.actor);
  assert.equal(deleteRes.status, 409, await deleteRes.clone().text());
  assert.match(await deleteRes.text(), /BACKUP_ALLOWED_HOSTS/);

  // Ordering: every gate sits before its step-up proof.
  const handler = read('src/handlers/backup.ts');
  const sliceFrom = (marker: string) => handler.slice(handler.indexOf(marker));
  const runPrecheck = sliceFrom('export async function backupRunPrecheckError');
  assert.ok(runPrecheck.indexOf('backupInnerKeyEncryptGateError(env)') > 0);
  assert.ok(runPrecheck.indexOf('backupDestinationPrecheckError(env, destination)') > 0);
  const update = sliceFrom('export async function handleUpdateAdminBackupSettings');
  assert.ok(update.indexOf('backupSettingsKeyGateError(env)') > 0
    && update.indexOf('backupSettingsKeyGateError(env)')
      < update.indexOf('requireStepUpProof('));
  const download = sliceFrom('export async function handleDownloadAdminRemoteBackup');
  assert.ok(download.indexOf('backupDestinationPrecheckError(env, destination)') > 0
    && download.indexOf('backupDestinationPrecheckError(env, destination)')
      < download.indexOf('requireStepUpProof('));
  const del = sliceFrom('export async function handleDeleteAdminRemoteBackup');
  assert.ok(del.indexOf('backupDestinationPrecheckError(env, destination)') > 0
    && del.indexOf('backupDestinationPrecheckError(env, destination)')
      < del.indexOf('acquireBackupMaintenanceLease(env)')
    && del.indexOf('backupDestinationPrecheckError(env, destination)')
      < del.indexOf('requireStepUpProof('));
});

test('5b: inspect exportedAt over 64 chars is missing; attachmentBlobs shape guarded', async () => {
  const iso = new Date().toISOString();
  const overLong = iso + ' '.repeat(50);
  assert.ok(overLong.length > 64);
  const archive = zipSync({
    'manifest.json': strToU8(JSON.stringify({
      exportedAt: overLong,
      attachmentStorage: 'external',
      attachmentBlobs: 'nope',
    })),
    'signature.json': strToU8(JSON.stringify({
      signedFields: { exportedAt: overLong },
    })),
  });
  const integrity = await inspectBackupArchiveFileNameChecksum(archive, 'bitkey_backup_x.zip');
  assert.equal(integrity.exportedAt, null);
  assert.equal(integrity.signedExportedAt, null);
  assert.equal(integrity.manifestExportedAt, null);
  assert.equal(integrity.exportedAtStale, true);

  const web = await verifyBackupFileIntegrity(archive, 'bitkey_backup_x.zip');
  assert.equal(web.exportedAt, null);
  assert.equal(web.exportedAtStale, true);

  // Malformed attachmentBlobs degrades instead of throwing.
  const manifest = readBackupArchiveManifest(archive);
  assert.deepEqual(manifest?.attachmentBlobs, []);
  const mixed = zipSync({
    'manifest.json': strToU8(JSON.stringify({
      exportedAt: iso,
      attachmentStorage: 'external',
      attachmentBlobs: [null, 'x', 42, { blobName: 'a/b', sha256Hex: 'abc' }],
    })),
  });
  const mixedManifest = readBackupArchiveManifest(mixed);
  assert.equal(mixedManifest?.attachmentBlobs?.length, 1);
  assert.equal(mixedManifest?.attachmentBlobs?.[0].blobName, 'a/b');
  const nonObject = zipSync({ 'manifest.json': strToU8('"just-a-string"') });
  assert.equal(readBackupArchiveManifest(nonObject), null);

  // A normal exportedAt still reads through, server and web.
  const normal = zipSync({
    'manifest.json': strToU8(JSON.stringify({ exportedAt: iso })),
  });
  const normalIntegrity = await inspectBackupArchiveFileNameChecksum(
    normal, 'bitkey_backup_x.zip');
  assert.equal(normalIntegrity.exportedAt, iso);
  assert.equal(normalIntegrity.exportedAtStale, false);
  const normalWeb = await verifyBackupFileIntegrity(normal, 'bitkey_backup_x.zip');
  assert.equal(normalWeb.exportedAt, iso);

  // DO batch zip stores entries (level 0).
  const runner = read('src/durable/backup-transfer-runner.ts');
  assert.ok(runner.indexOf('zipSync(files, { level: 0 })') > 0);
});
