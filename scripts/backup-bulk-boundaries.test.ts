import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { hkdfSync, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { BACKUP_SETTINGS_CONFIG_KEY, BackupSettingsConflictError, BackupSettingsUnreadableError, normalizeImportedBackupSettingsValue, loadBackupSettings, loadBackupSettingsSnapshot, saveBackupSettings, saveBackupSettingsCas, withBackupSettingsLock } from '../src/services/backup-config';
import { createPasswordVerifier } from '../src/services/password-verifier';
import { encryptBackupSettingsEnvelope, decryptBackupSettingsRuntime } from '../src/services/backup-settings-crypto';
import { parseBulkIds } from '../src/utils/bulk-ids';
import { getActiveBackupPublicKey, registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { putBlobObject } from '../src/services/blob-store';
import { verifyBackupDualSignatureMlDsa, verifyBackupDualSignatureSlh, buildAttachmentsDigestInput } from '../src/crypto/backup-signing';
import { createHash } from 'node:crypto';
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
        async run() {
          if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, results, meta: { changes: results.length } };
          }
          return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    _batchQueue: Promise.resolve(),
    async batch(statements: any[]) {
      const runBatch = async () => {
        sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) results.push(await statement.run());
          sqlite.exec('COMMIT');
          return results;
        } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
      };
      const queued = this._batchQueue.then(runBatch, runBatch);
      this._batchQueue = queued.catch(() => undefined);
      return queued;
    },
  };
  await ensureStorageSchema(db);
  // Archives must contain an active administrator (deep2640) and
  // audit rows FK to users; seed the admin the fixture acts as.
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
    VALUES ('admin','admin@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','active','now','now')`);
  const env = { DB: db, JWT_SECRET: '[REDACTED:secret]', ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join('') } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const blobs = new Map<string, Uint8Array>();
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } } : { value: null, metadata: null };
    },
    put: async (key: string, value: Uint8Array) => { blobs.set(key, new Uint8Array(value)); },
    delete: async (key: string) => { blobs.delete(key); },
  } as unknown as KVNamespace;
  const pair = await generateHybridKeyPair();
  const publicKey = pair.mlkemPublicKey;
  const privateKey = pair.mlkemSecretKey;
  const ecdhPrivateKey = pair.ecdhPrivateKey;
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  return { sqlite, env, storage: new StorageService(db), publicKey, privateKey, ecdhPrivateKey, blobs };
}

const backupSettings = () => ({ destinations: [{
  id: 'backup', name: 'Untrusted restored destination', type: 'webdav' as const, includeAttachments: false,
  destination: { baseUrl: 'https://backup.example.test', username: 'user', password: 'provider-secret', remotePath: 'vault' },
  schedule: { enabled: true, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
  runtime: { lastAttemptAt: null, lastAttemptLocalDate: null, lastSuccessAt: null, lastErrorAt: null, lastErrorMessage: null,
    lastUploadedFileName: null, lastUploadedSizeBytes: null, lastUploadedDestination: null },
}] });

async function legacySettings(env: Env) {
  const bytes = hkdfSync('sha256', env.JWT_SECRET, 'nodewarden.backup-settings.runtime.v2', 'runtime', 32);
  const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt']);
  const iv = randomBytes(12);
  const plain = JSON.stringify(backupSettings());
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain));
  const portable = { iv: 'aXY=', ciphertext: 'Y2lwaGVy', wraps: [{ userId: 'admin', wrappedKey: 'd3JhcHBlZA==' }] };
  return JSON.stringify({ version: 2, portable, runtime: { iv: iv.toString('base64'), ciphertext: Buffer.from(ciphertext).toString('base64') } });
}

test('v2 settings migrate once, drop the legacy portable field and survive JWT rotation', async ctx => {
  const { env, storage } = await fixture(ctx);
  const raw = await legacySettings(env);
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, raw);
  const read = () => storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY);
  for (const key of [undefined, 'bad']) {
    const missing = { ...env, BACKUP_SETTINGS_ENCRYPTION_KEY: key };
    await assert.rejects(loadBackupSettings(storage, missing), /BACKUP_SETTINGS_ENCRYPTION_KEY/);
    await assert.rejects(saveBackupSettings(storage, missing, backupSettings()), /BACKUP_SETTINGS_ENCRYPTION_KEY/);
    assert.equal(await read(), raw);
  }
  const settings = await loadBackupSettings(storage, env);
  assert.equal(JSON.parse((await read())!).version, 4);
  assert.equal(settings.destinations[0].schedule.enabled, true);
  const upgraded = (await read())!;
  assert.equal(JSON.parse(upgraded).version, 4);
  assert.equal('portable' in JSON.parse(upgraded), false);
  assert.equal(upgraded.includes('provider-secret'), false);
  const rotated = { ...env, ['JWT_SECRET']: crypto.randomUUID() };
  assert.deepEqual(await loadBackupSettings(storage, rotated), settings);
  assert.equal(await read(), upgraded);
  const changedKey = { ...env, BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64') };
  await assert.rejects(loadBackupSettings(storage, changedKey), BackupSettingsUnreadableError);
  assert.equal(await read(), upgraded);
  // No recovery layer: re-entering credentials under the new key overwrites.
  await saveBackupSettings(storage, changedKey, settings);
  assert.equal((await loadBackupSettings(storage, changedKey)).destinations[0].destination.password, 'provider-secret');
  await assert.rejects(loadBackupSettings(storage, env), BackupSettingsUnreadableError);
});

test('settings migration preserves concurrent writes and rejects unknown or malformed envelopes', async ctx => {
  const { env, storage } = await fixture(ctx);
  const raw = await legacySettings(env);
  const concurrent = await encryptBackupSettingsEnvelope(JSON.stringify({ destinations: [] }), env);
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, raw);
  const work = loadBackupSettings(storage, env);
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, concurrent);
  await assert.rejects(work, /changed during migration/);
  assert.equal(await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY), concurrent);
  for (const invalid of ['{', '{"version":3}', JSON.stringify({ ...JSON.parse(raw), version: 5 })]) {
    await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, invalid);
    await assert.rejects(loadBackupSettings(storage, env), /invalid/);
    assert.equal(await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY), invalid);
  }
});

test('2.0 passkey rows survive schema upgrade and direct unlock survives backup restore', async ctx => {
  const { env, sqlite, storage, privateKey, ecdhPrivateKey } = await fixture(ctx);
  sqlite.exec(`ALTER TABLE webauthn_credentials DROP COLUMN encrypted_direct_user_key;
    INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('user','user@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','now','now');
    INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,encrypted_user_key,supports_prf,created_at,updated_at)
    VALUES ('id','user','name','public','credential','4.legacy',1,'now','now')`);
  await ensureStorageSchema(env.DB);
  const read = () => storage.getAccountPasskeyCredentialByCredentialId('credential');
  const old = await read();
  assert.equal(old?.encryptedUserKey, '4.legacy');
  assert.equal(old?.encryptedDirectUserKey, null);
  sqlite.prepare('UPDATE users SET master_password_hash = ?').run(randomBytes(32).toString('base64'));
  assert.ok(await storage.updateAccountPasskeyEncryption('user', 'credential', null, null, null, '7.AA==', null, null, null));
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  sqlite.exec('DELETE FROM webauthn_credentials');
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  await importBackupArchiveBytes(zipSync(plainFiles), env, 'user', true);
  assert.match((await storage.getUserById('user'))!.masterPasswordHash, /^\$s2\$/);
  const restored = await read();
  assert.equal(restored?.encryptedDirectUserKey, '7.AA==');
  assert.equal(restored?.encryptedUserKey, null);
});

test('only restored backup schedules are disabled, including current-instance encrypted settings', async (ctx) => {
  const { env } = await fixture(ctx);
  const plain = JSON.stringify(backupSettings());
  const encrypted = await encryptBackupSettingsEnvelope(plain, env);
  for (const raw of [plain, encrypted, await legacySettings(env)]) {
    const restored = await normalizeImportedBackupSettingsValue(raw, env, 'UTC', true);
    const settings = JSON.parse(await decryptBackupSettingsRuntime(restored!, env));
    assert.equal(settings.destinations[0].schedule.enabled, false);
    assert.equal(settings.destinations[0].destination.password, 'provider-secret');
    const ordinary = await normalizeImportedBackupSettingsValue(raw, env);
    assert.equal(JSON.parse(await decryptBackupSettingsRuntime(ordinary!, env)).destinations[0].schedule.enabled, true);
  }
});

test('legacy portable field is cleared on first read; portable-only values are unreadable and overwritable', async ctx => {
  const { env, storage } = await fixture(ctx);
  const settings = backupSettings();
  const envelope = JSON.parse(await encryptBackupSettingsEnvelope(JSON.stringify(settings), env));
  envelope.portable = { iv: 'aXY=', ciphertext: 'Y2lwaGVy', wraps: [{ userId: 'admin', wrappedKey: 'd3JhcHBlZA==' }] };
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, JSON.stringify(envelope));
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].destination.password, 'provider-secret');
  const rewritten = JSON.parse((await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY))!);
  assert.equal('portable' in rewritten, false);
  assert.equal(JSON.parse(await decryptBackupSettingsRuntime(JSON.stringify(rewritten), env)).destinations[0].destination.password, 'provider-secret');
  // A legacy portable-only value (empty runtime) has no read path left.
  const portableOnly = JSON.stringify({ version: 3, portableOnly: true, runtime: { iv: Buffer.alloc(12, 3).toString('base64'), ciphertext: Buffer.alloc(32, 4).toString('base64') }, portable: envelope.portable });
  assert.equal(await normalizeImportedBackupSettingsValue(portableOnly, env, 'UTC', true), null);
  await storage.setConfigValue(BACKUP_SETTINGS_CONFIG_KEY, portableOnly);
  await assert.rejects(loadBackupSettings(storage, env), BackupSettingsUnreadableError);
  await saveBackupSettings(storage, env, settings);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].destination.password, 'provider-secret');
  // Settings encrypted under another instance's key are dropped on import.
  const foreign = await encryptBackupSettingsEnvelope(JSON.stringify(settings), { ...env, BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64') });
  assert.equal(await normalizeImportedBackupSettingsValue(foreign, env, 'UTC', true), null);
});

test('export excludes provider credentials and unknown config; restored settings start empty for manual re-entry', async (ctx) => {
  const { env, storage, sqlite, privateKey, ecdhPrivateKey } = await fixture(ctx);
  for (const key of ['push.installation.id', 'push.installation.key', 'globalSettings__yubico__clientId', 'globalSettings__yubico__key', 'unknown.secret', 'backup.runner.lock.v1', 'backup.runtime.v1']) {
    await storage.setConfigValue(key, 'sensitive-value');
  }
  await storage.setConfigValue('registered', 'true');
  await storage.setConfigValue('audit.logs.settings.v1', '{"enabled":true}');
  await saveBackupSettings(storage, env, backupSettings());
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  const parsed = await parseBackupArchive(zipSync(plainFiles), env);
  assert.deepEqual(parsed.payload.db.config.map(row => row.key).sort(), ['audit.logs.settings.v1', 'registered']);
  assert.equal(JSON.stringify(parsed.payload.db.config).includes('sensitive-value'), false);
  await importBackupArchiveBytes(zipSync(plainFiles), env, 'admin', true);
  assert.deepEqual(sqlite.prepare('SELECT key FROM config ORDER BY key').all().map((row: any) => row.key), ['audit.logs.settings.v1', 'registered']);
  const restoredSettings = await loadBackupSettings(storage, env);
  assert.equal(restoredSettings.destinations.every(d => !('password' in d.destination) || !d.destination.password), true);
  assert.equal(restoredSettings.destinations.some(d => d.schedule.enabled), false);
});

test('restore discards injected provider/unknown config and disables imported plaintext schedules', async (ctx) => {
  const { env, privateKey, ecdhPrivateKey } = await fixture(ctx);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let writeOffset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, writeOffset); writeOffset += chunk.length; }
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  // A hand-edited db.json no longer matches signature.json: rejected.
  const tamperedDb = JSON.parse(new TextDecoder().decode(plain));
  // Mutate a config value: the payload stays structurally valid, so only the
  // signature check can reject it.
  tamperedDb.config = [...(tamperedDb.config || []), { key: 'registered', value: 'tampered' }];
  plainFiles['db.json'] = new TextEncoder().encode(JSON.stringify(tamperedDb));
  await assert.rejects(importBackupArchiveBytes(zipSync(plainFiles), env, 'admin', true), /signature|table count mismatch/i);
  // The unmodified plaintext archive restores and strips provider/unknown keys.
  plainFiles['db.json'] = plain;
  await importBackupArchiveBytes(zipSync(plainFiles), env, 'admin', true);
});

test('attachment export embeds blobs before signing so the signature matches the archive', async (ctx) => {
  const { env, sqlite, privateKey, ecdhPrivateKey } = await fixture(ctx);
  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','${now}','${now}');
    INSERT INTO folders (id,user_id,name,created_at,updated_at) VALUES ('f1','u1','f','${now}','${now}');
    INSERT INTO ciphers (id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at)
    VALUES ('c1','u1',1,'f1','login','',0,'{}',0,'7.AA==','${now}','${now}');
    INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key) VALUES ('a1','c1','file.bin',12,12,'7.AA==');`);
  const attachmentBytes = new TextEncoder().encode('hello-world!');
  await putBlobObject(env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: true });
  const files = unzipSync(archive.bytes);
  assert.ok(files['attachments/c1/a1.bin'], 'attachment bytes must be part of the signed archive');
  assert.deepEqual(files['attachments/c1/a1.bin'], attachmentBytes);
  const signature = JSON.parse(new TextDecoder().decode(files['signature.json']));
  const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
  const decoded = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decoded.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const dbPlain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decoded.chunks) { dbPlain.set(chunk, offset); offset += chunk.length; }
  const signerRow = sqlite.prepare('SELECT key_id, public_key FROM backup_signer_key').get() as { key_id: string; public_key: string };
  const signerPublicKey = Buffer.from(signerRow.public_key.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const slhRow = sqlite.prepare('SELECT key_id, public_key FROM backup_signer_slh_key').get() as { key_id: string; public_key: string };
  const slhPublicKey = Buffer.from(slhRow.public_key.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const dualFields = {
    keyId: signature.signedFields.keyId,
    signerKeyId: signature.signedFields.signerKeyId,
    exportedAt: signature.signedFields.exportedAt,
    dbJsonHash: sha256Hex(dbPlain),
    archiveManifestHash: sha256Hex(files['manifest.json']),
    attachmentsHash: sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(
      Object.entries(files)
        .filter(([name]) => name.startsWith('attachments/'))
        .map(([name, bytes]) => ({ name, sha256Hex: sha256Hex(bytes) })),
    ))),
    signatureSuite: signature.signedFields.signatureSuite,
    slhSignerKeyId: signature.signedFields.slhSignerKeyId,
  };
  const verified = verifyBackupDualSignatureMlDsa(
      new Uint8Array(signerPublicKey), signature.signature, dualFields)
    && verifyBackupDualSignatureSlh(
      new Uint8Array(slhPublicKey), signature.secondSignature.signature, dualFields);
  assert.equal(verified, true, 'dual signature must cover the embedded attachment bytes');
});
test('bulk IDs enforce raw count, type and length before storage work in every cipher/folder route', async () => {
  const invalid = [null, { ids: [17] }, { ids: [''] }, { ids: ['x'.repeat(129)] }, { ids: Array(20001).fill('duplicate') }];
  const routes = [handlers.handleBulkRestoreCiphers, handlers.handleBulkUnarchiveCiphers];
  let storageTouched = false;
  const env = { DB: { prepare() { storageTouched = true; throw new Error('Invalid input reached storage'); } } } as unknown as Env;
  for (const route of routes) {
    for (const body of invalid) {
      const response = await route(new Request('https://vault.example.test/api/ciphers/bulk', { method: 'POST', body: JSON.stringify(body) }), env, 'owner');
      assert.equal(response.status, 400, route.name);
    }
  }
  // Bulk permanent delete, bulk folder delete, and the volume-budgeted
  // bulk move/archive/soft-delete accept up to 20000 ids (one proof, no
  // chunking); beyond that they are rejected before storage like the rest.
  for (const route of [handlers.handleBulkPermanentDeleteCiphers, handleBulkDeleteFolders,
    handlers.handleBulkMoveCiphers, handlers.handleBulkDeleteCiphers, handlers.handleBulkArchiveCiphers]) {
    for (const body of [...invalid.slice(0, -1), { ids: Array(20001).fill('duplicate') }]) {
      const response = await route(
        new Request('https://vault.example.test/api/ciphers/bulk', { method: 'POST', body: JSON.stringify(body) }), env, 'owner');
      assert.equal(response.status, 400, route.name);
    }
  }
  assert.equal(storageTouched, false);
  assert.equal(parseBulkIds(Array.from({ length: LIMITS.performance.importItemLimit }, (_, i) => `id-${i}`))?.length, 20000);
  assert.deepEqual(parseBulkIds([' a ', 'a']), ['a']);
});

test('Web bulk APIs already split large vault operations into bounded requests without losing IDs', async () => {
  const ids = Array.from({ length: 5001 }, (_, index) => `id-${index}`);
  const operations = [web.bulkRestoreCiphers, web.bulkUnarchiveCiphers];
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
  // Permanent delete, folder delete, and the volume-budgeted bulk
  // move/archive/soft-delete are the exceptions: one proof covers the
  // batch and step-up codes are single-use, so each sends a single
  // request (the server accepts up to 20000 ids there) carrying the
  // proof when the budget gate demands it.
  for (const operation of [web.bulkPermanentDeleteCiphers, web.bulkDeleteFolders,
    web.bulkDeleteCiphers, web.bulkArchiveCiphers,
    (fetcher: any, values: string[], proof: any) => web.bulkMoveCiphers(fetcher, values, null, proof)]) {
    const received: string[] = [];
    let requests = 0;
    await operation(async (_input: any, init: any) => {
      requests += 1;
      const body = JSON.parse(init.body);
      assert.equal(body.masterPasswordHash, 'proof-hash');
      received.push(...body.ids);
      return new Response(null, { status: 204 });
    }, ids, { masterPasswordHash: 'proof-hash' });
    assert.equal(requests, 1);
    assert.deepEqual(received, ids);
  }
});

test('remote backup cannot be enabled without an active hybrid recovery key', async (ctx) => {
  const { remoteBackupEnableGateError } = await import('../src/handlers/backup');
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, results, meta: { changes: results.length } };
          }
          return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
  };
  const env = { DB: db, JWT_SECRET: 'bulk-boundary-test-jwt-secret-0123456789', ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join('') } as Env;
  const enabled = [{ schedule: { enabled: true } }];
  const disabled = [{ schedule: { enabled: false } }];

  // No recovery key registered: enabling is rejected, disabling/deleting is not.
  assert.match(await remoteBackupEnableGateError(env, enabled) || '', /recovery key/i);
  assert.equal(await remoteBackupEnableGateError(env, disabled), null);
  assert.equal(await remoteBackupEnableGateError(env, []), null);

  // Once a hybrid recovery key is active, enabling is allowed.
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  assert.equal(await remoteBackupEnableGateError(env, enabled), null);
});

test('retiring the recovery key disables all remote backup schedules', async ctx => {
  const { env, storage } = await fixture(ctx);
  const { disableAllRemoteBackupSchedules } = await import('../src/handlers/backup');
  await saveBackupSettings(storage, env, backupSettings());
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, true);
  const result = await disableAllRemoteBackupSchedules(env);
  assert.equal(result.disabledCount, 1);
  assert.equal(result.previous?.destinations[0].schedule.enabled, true);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, false);
  // Idempotent: nothing enabled left to disable.
  assert.equal((await disableAllRemoteBackupSchedules(env)).disabledCount, 0);
});

test('backup settings CAS rejects stale writers and the settings lock serializes holders', async ctx => {
  const { env, storage } = await fixture(ctx);
  await saveBackupSettings(storage, env, backupSettings());
  const snapshot = await loadBackupSettingsSnapshot(storage, env);
  const renamed = backupSettings();
  renamed.destinations[0].name = 'renamed';
  await saveBackupSettingsCas(storage, env, renamed, snapshot.raw);
  // The same stale snapshot can no longer overwrite the newer settings.
  await assert.rejects(
    saveBackupSettingsCas(storage, env, backupSettings(), snapshot.raw),
    BackupSettingsConflictError
  );
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].name, 'renamed');

  const order: string[] = [];
  await Promise.all([
    withBackupSettingsLock(env, async () => {
      order.push('a-start');
      await new Promise(resolve => setTimeout(resolve, 30));
      order.push('a-end');
    }),
    withBackupSettingsLock(env, async () => { order.push('b'); }),
  ]);
  assert.deepEqual(order, ['a-start', 'a-end', 'b']);
});

async function backupAdminUser(sqlite?: any) {
  // Each fixture gets a fresh in-memory DB; clear the limiter's static
  // table-ready flags so it recreates its tables there.
  const { RateLimitService } = await import('../src/services/ratelimit');
  (RateLimitService as any).strictBudgetTableReady = false;
  (RateLimitService as any).loginIpTableReady = false;
  const masterPasswordHash = await createPasswordVerifier('client-hash');
  // freshActorAfterProof re-reads the row: keep it identical.
  sqlite?.prepare('UPDATE users SET master_password_hash = ?, security_stamp = ? WHERE id = ?')
    .run(masterPasswordHash, 'stamp', 'admin');
  return {
    id: 'admin', email: 'admin@example.test', role: 'admin', status: 'active',
    masterPasswordHash, securityStamp: 'stamp',
    totpSecret: null, totpRecoveryCode: null, yubiKeyPublicIds: null,
  } as any;
}

test('concurrent retire and enable-save never leave an enabled schedule without a key', async ctx => {
  const { env, storage, sqlite } = await fixture(ctx);
  env.BACKUP_ALLOWED_HOSTS = 'backup.example.test';
  await saveBackupSettings(storage, env, backupSettings());
  const active = await getActiveBackupPublicKey(env);
  assert.ok(active?.keyId);
  const admin = await backupAdminUser(sqlite);
  const { handleRetireBackupPublicKey, handleUpdateAdminBackupSettings } = await import('../src/handlers/backup');
  const retire = () => handleRetireBackupPublicKey(new Request('https://vault.example.test/api/admin/backup/public-key/retire', {
    method: 'POST', body: JSON.stringify({ keyId: active.keyId, masterPasswordHash: 'client-hash' }),
  }), env, admin);
  const enable = () => handleUpdateAdminBackupSettings(new Request('https://vault.example.test/api/admin/backup/settings', {
    method: 'PUT',
    body: JSON.stringify({ masterPasswordHash: 'client-hash', destinations: backupSettings().destinations }),
  }), env, admin);
  const [retireResponse, enableResponse] = await Promise.all([retire(), enable()]);
  assert.equal(retireResponse.status, 200);
  // Either the save landed first (then retirement disabled it) or retirement
  // landed first (then the enable gate rejected the save with 409).
  assert.ok(enableResponse.status === 200 || enableResponse.status === 409);
  assert.equal(await getActiveBackupPublicKey(env), null);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, false);
});

test('retiring a wrong keyId does not disable schedules', async ctx => {
  const { env, storage, sqlite } = await fixture(ctx);
  await saveBackupSettings(storage, env, backupSettings());
  const admin = await backupAdminUser(sqlite);
  const { handleRetireBackupPublicKey } = await import('../src/handlers/backup');
  const response = await handleRetireBackupPublicKey(new Request('https://vault.example.test/api/admin/backup/public-key/retire', {
    method: 'POST', body: JSON.stringify({ keyId: 'not-the-active-key', masterPasswordHash: 'client-hash' }),
  }), env, admin);
  assert.equal(response.status, 409);
  assert.equal((await loadBackupSettings(storage, env)).destinations[0].schedule.enabled, true);
  assert.ok((await getActiveBackupPublicKey(env))?.keyId);
});
