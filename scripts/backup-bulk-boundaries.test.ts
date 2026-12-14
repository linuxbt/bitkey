import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { BACKUP_SETTINGS_CONFIG_KEY, normalizeImportedBackupSettingsValue, loadBackupSettings, saveBackupSettings, repairBackupSettings } from '../src/services/backup-config';
import { encryptBackupSettingsEnvelope, decryptBackupSettingsRuntime } from '../src/services/backup-settings-crypto';
import { parseBulkIds } from '../src/utils/bulk-ids';
import { decryptBackupDatabase, encryptBackupDatabase } from '../src/services/backup-crypto';
import { LIMITS } from '../src/config/limits';
import * as handlers from '../src/handlers/ciphers';
import { handleBulkDeleteFolders } from '../src/handlers/folders';
import * as web from '../webapp/src/lib/api/vault';
import type { Env } from '../src/types';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() { return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const env = { DB: db, JWT_SECRET: 'backup-boundary-test-secret-more-than-32-characters', BACKUP_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') } as Env;
  return { sqlite, env, storage: new StorageService(db) };
}

const backupSettings = () => ({ destinations: [{
  id: 'backup', name: 'Untrusted restored destination', type: 'webdav' as const, includeAttachments: false,
  destination: { baseUrl: 'https://backup.example.test', username: 'user', password: 'provider-secret', remotePath: 'vault' },
  schedule: { enabled: true, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
  runtime: { lastAttemptAt: null, lastAttemptLocalDate: null, lastSuccessAt: null, lastErrorAt: null, lastErrorMessage: null,
    lastUploadedFileName: null, lastUploadedSizeBytes: null, lastUploadedDestination: null },
}] });

test('2.0 passkey rows survive schema upgrade and direct unlock survives backup restore', async ctx => {
  const { env, sqlite, storage } = await fixture(ctx);
  sqlite.exec(`ALTER TABLE webauthn_credentials DROP COLUMN encrypted_direct_user_key;
    INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('user','user@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin','now','now');
    INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,encrypted_user_key,supports_prf,created_at,updated_at)
    VALUES ('id','user','name','public','credential','4.legacy',1,'now','now')`);
  await ensureStorageSchema(env.DB);
  const read = () => storage.getAccountPasskeyCredentialByCredentialId('credential');
  const old = await read();
  assert.equal(old?.encryptedUserKey, '4.legacy');
  assert.equal(old?.encryptedDirectUserKey, null);
  assert.ok(await storage.updateAccountPasskeyEncryption('user', 'credential', null, null, null, '7.AA=='));
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  sqlite.exec('DELETE FROM webauthn_credentials');
  await importBackupArchiveBytes(archive.bytes, env, 'user', true);
  const restored = await read();
  assert.equal(restored?.encryptedDirectUserKey, '7.AA==');
  assert.equal(restored?.encryptedUserKey, null);
});

test('only restored backup schedules are disabled, including current-instance encrypted settings', async (ctx) => {
  const { env } = await fixture(ctx);
  const plain = JSON.stringify(backupSettings());
  const encrypted = await encryptBackupSettingsEnvelope(plain, env, []);
  for (const raw of [plain, encrypted]) {
    const restored = await normalizeImportedBackupSettingsValue(raw, env, [], 'UTC', true);
    const settings = JSON.parse(await decryptBackupSettingsRuntime(restored!, env));
    assert.equal(settings.destinations[0].schedule.enabled, false);
    assert.equal(settings.destinations[0].destination.password, 'provider-secret');
    const ordinary = await normalizeImportedBackupSettingsValue(raw, env, []);
    assert.equal(JSON.parse(await decryptBackupSettingsRuntime(ordinary!, env)).destinations[0].schedule.enabled, true);
  }
});

test('automatic portable-settings repair cannot reactivate a restored outbound schedule', async ctx => {
  const { env, storage } = await fixture(ctx);
  const settings = backupSettings();
  await repairBackupSettings(storage, env, settings);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, false);
  settings.destinations[0].schedule.enabled = true;
  await saveBackupSettings(storage, env, settings);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, true);
});

test('export excludes provider credentials and unknown config; restoring portable settings still requires activation', async (ctx) => {
  const { env, storage, sqlite } = await fixture(ctx);
  for (const key of ['push.installation.id', 'push.installation.key', 'globalSettings__yubico__clientId', 'globalSettings__yubico__key', 'unknown.secret', 'backup.runner.lock.v1', 'backup.runtime.v1']) {
    await storage.setConfigValue(key, 'sensitive-value');
  }
  await storage.setConfigValue('registered', 'true');
  await storage.setConfigValue('audit.logs.settings.v1', '{"enabled":true}');
  await saveBackupSettings(storage, env, backupSettings());
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const parsed = await parseBackupArchive(archive.bytes, env);
  assert.deepEqual(parsed.payload.db.config.map(row => row.key).sort(), ['audit.logs.settings.v1', BACKUP_SETTINGS_CONFIG_KEY, 'registered']);
  assert.equal(JSON.stringify(parsed.payload.db.config).includes('sensitive-value'), false);
  await importBackupArchiveBytes(archive.bytes, env, 'admin', true);
  assert.deepEqual(sqlite.prepare('SELECT key FROM config ORDER BY key').all().map((row: any) => row.key), ['audit.logs.settings.v1', BACKUP_SETTINGS_CONFIG_KEY, 'registered']);
  await assert.rejects(loadBackupSettings(storage, env), /administrator reactivation/);
});

test('restore discards injected provider/unknown config and disables imported plaintext schedules', async (ctx) => {
  const { env, storage, sqlite } = await fixture(ctx);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const db = JSON.parse(new TextDecoder().decode(await decryptBackupDatabase(files['db.enc'], files['manifest.json'], env)));
  db.config = [
    { key: BACKUP_SETTINGS_CONFIG_KEY, value: JSON.stringify(backupSettings()) },
    { key: 'audit.logs.settings.v1', value: '{"enabled":true}' },
    ...['push.installation.key', 'globalSettings__yubico__key', 'unknown.secret'].map(key => ({ key, value: 'injected-secret' })),
  ];
  files['db.enc'] = await encryptBackupDatabase(new TextEncoder().encode(JSON.stringify(db)), files['manifest.json'], env);
  await importBackupArchiveBytes(zipSync(files, { level: 0 }), env, 'admin', true);
  const keys = sqlite.prepare('SELECT key FROM config ORDER BY key').all().map((row: any) => row.key);
  assert.deepEqual(keys, ['audit.logs.settings.v1', BACKUP_SETTINGS_CONFIG_KEY, 'registered']);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, false);
});

test('bulk IDs enforce raw count, type and length before storage work in every cipher/folder route', async () => {
  const invalid = [null, { ids: [17] }, { ids: [''] }, { ids: ['x'.repeat(129)] }, { ids: Array(5001).fill('duplicate') }];
  const routes = [handlers.handleBulkMoveCiphers, handlers.handleBulkDeleteCiphers, handlers.handleBulkRestoreCiphers,
    handlers.handleBulkPermanentDeleteCiphers, handlers.handleBulkArchiveCiphers, handlers.handleBulkUnarchiveCiphers, handleBulkDeleteFolders];
  let storageTouched = false;
  const env = { DB: { prepare() { storageTouched = true; throw new Error('Invalid input reached storage'); } } } as unknown as Env;
  for (const route of routes) {
    for (const body of invalid) {
      const response = await route(new Request('https://vault.example.test/api/ciphers/bulk', { method: 'POST', body: JSON.stringify(body) }), env, 'owner');
      assert.equal(response.status, 400, route.name);
    }
  }
  assert.equal(storageTouched, false);
  assert.equal(parseBulkIds(Array.from({ length: LIMITS.performance.importItemLimit }, (_, i) => `id-${i}`))?.length, 5000);
  assert.deepEqual(parseBulkIds([' a ', 'a']), ['a']);
});

test('Web bulk APIs already split large vault operations into bounded requests without losing IDs', async () => {
  const ids = Array.from({ length: 5001 }, (_, index) => `id-${index}`);
  const operations = [web.bulkDeleteCiphers, web.bulkArchiveCiphers, web.bulkRestoreCiphers, web.bulkUnarchiveCiphers, web.bulkPermanentDeleteCiphers,
    (fetcher: any, values: string[]) => web.bulkMoveCiphers(fetcher, values, null), web.bulkDeleteFolders];
  for (const operation of operations) {
    const received: string[] = [];
    await operation(async (_input: any, init: any) => {
      const body = JSON.parse(init.body);
      assert.ok(body.ids.length > 0 && body.ids.length <= LIMITS.performance.importItemLimit);
      received.push(...body.ids);
      return new Response(null, { status: 204 });
    }, ids);
    assert.deepEqual(received, ids);
  }
});
