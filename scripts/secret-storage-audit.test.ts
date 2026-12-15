import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync } from 'fflate';
import { sealAccountSecret, openAccountSecret, migrateAccountCredentials } from '../src/services/account-secret-crypto';
import { verifyApiKey } from '../src/utils/api-key';
import { encryptBackupDatabase, decryptBackupDatabase } from '../src/services/backup-crypto';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { UserWriteConflictError } from '../src/services/storage-user-repo';
import worker from '../src/index';
import type { Env, User } from '../src/types';

const key = Buffer.alloc(32, 23).toString('base64');

test('account secrets require a key and cannot move between fields or users', async () => {
  const sealed = await sealAccountSecret('TOTP-secret', key, 'user', 'totp_secret');
  assert.ok(sealed && !sealed.includes('TOTP-secret'));
  assert.equal(await openAccountSecret(sealed, key, 'user', 'totp_secret'), 'TOTP-secret');
  await assert.rejects(openAccountSecret(sealed, undefined, 'user', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, Buffer.alloc(32, 42).toString('base64'), 'user', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, key, 'other', 'totp_secret'));
  await assert.rejects(openAccountSecret(sealed, key, 'user', 'totp_recovery_code'));
  await assert.rejects(openAccountSecret('plaintext', key, 'user', 'totp_secret'));
  await assert.rejects(sealAccountSecret('secret', undefined, 'user', 'totp_secret'));
});

test('backup encryption authenticates database and manifest and requires an independent key', async () => {
  const env = { BACKUP_ENCRYPTION_KEY: key };
  const manifest = new TextEncoder().encode('manifest');
  const bytes = new TextEncoder().encode('database-secret');
  const encrypted = await encryptBackupDatabase(bytes, manifest, env);
  assert.deepEqual(await decryptBackupDatabase(encrypted, manifest, env), bytes);
  assert.equal(new TextDecoder().decode(encrypted).includes('database-secret'), false);
  const tampered = encrypted.slice(); tampered[15] ^= 1;
  await assert.rejects(decryptBackupDatabase(tampered, manifest, env), /authentication failed/);
  await assert.rejects(decryptBackupDatabase(encrypted, new Uint8Array([1]), env), /authentication failed/);
  await assert.rejects(decryptBackupDatabase(encrypted, manifest, { BACKUP_ENCRYPTION_KEY: Buffer.alloc(32, 99).toString('base64') }), /authentication failed/);
  await assert.rejects(encryptBackupDatabase(bytes, manifest, {}), /BACKUP_ENCRYPTION_KEY/);
});

test('storage encrypts TOTP and recovery fields, retaining stale-write protection and encrypted backups', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  const db: any = { prepare(sql: string) {
    let values: any[] = []; const stmt = { bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() { return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; } }; return stmt;
  }, async batch(statements: any[]) {
    sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      sqlite.exec('COMMIT'); return results;
    } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
  } };
  await ensureStorageSchema(db);
  const env = { DB: db, ACCOUNT_ENCRYPTION_KEY: key, BACKUP_ENCRYPTION_KEY: key } as Env;
  const storage = new StorageService(db, key);
  const user = { id: 'owner', email: 'owner@example.test', masterPasswordHash: 'verifier', key: '2.a|b|c', privateKey: '7.ZA==',
    kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4, securityStamp: 'stamp', role: 'user', status: 'active', totpSecret: 'TOTP-secret', totpRecoveryCode: 'recovery-code', createdAt: '2026-12-13', updatedAt: '2026-12-13' } as User;
  const encoded = Buffer.alloc(1350, 1).toString('base64');
  user.accountSignatures = { wrappedSigningKey: '7.' + encoded, verifyingKey: encoded, signedPublicKey: encoded, securityState: encoded };
  await storage.createUser(user);
  const raw = sqlite.prepare('SELECT totp_secret,totp_recovery_code FROM users').get()!;
  assert.match(String(raw.totp_secret), /^aesgcm:v1:/); assert.match(String(raw.totp_recovery_code), /^aesgcm:v1:/);
  const first = (await storage.getUserById(user.id))!; const stale = (await storage.getUserById(user.id))!;
  first.name = 'changed'; await storage.saveUser(first);
  assert.deepEqual(sqlite.prepare('SELECT totp_secret,totp_recovery_code FROM users').get(), raw);
  first.totpSecret = 'new-TOTP'; await storage.saveUser(first);
  assert.equal((await storage.getUserById(user.id))!.totpSecret, 'new-TOTP');
  stale.name = 'stale'; await assert.rejects(storage.saveUser(stale), UserWriteConflictError);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes); assert.equal(files['db.json'], undefined); assert.ok(files['db.enc']);
  assert.equal((await parseBackupArchive(archive.bytes, env)).payload.db.users.length, 1);
  const payload = JSON.parse(new TextDecoder().decode(await decryptBackupDatabase(files['db.enc'], files['manifest.json'], env)));
  for (const legacy of [{ kdf_type: 0, kdf_iterations: 600000 }, { private_key: '2.a|b|c' },
    { kdf_iterations: 2 }, { kdf_memory: 31 }, { kdf_parallelism: 2 }, { kdf_memory: 64 }]) {
    const data = { ...payload, users: [{ ...payload.users[0], ...legacy }] };
    const encrypted = await encryptBackupDatabase(new TextEncoder().encode(JSON.stringify(data)), files['manifest.json'], env);
    await assert.rejects(importBackupArchiveBytes(zipSync({ ...files, 'db.enc': encrypted }), env, user.id, true), /Argon2id/);
    assert.equal((await storage.getUserById(user.id))!.securityStamp, user.securityStamp);
  }
  const replacementKey = Buffer.alloc(32, 61).toString('base64');
  await importBackupArchiveBytes(archive.bytes, { ...env, ACCOUNT_ENCRYPTION_KEY: replacementKey }, user.id, true);
  const restored = (await new StorageService(db, replacementKey).getUserById(user.id))!;
  assert.equal(restored.totpSecret, 'new-TOTP');
  assert.equal(restored.totpRecoveryCode, 'recovery-code');
  assert.deepEqual(restored.accountSignatures, user.accountSignatures);
  assert.notEqual(restored.securityStamp, user.securityStamp, 'restore cannot revive access tokens from the archived stamp');
  await assert.rejects(new StorageService(db, key).getUserById(user.id));
  const manifest = files['manifest.json'].slice(); manifest[1] ^= 1;
  await assert.rejects(parseBackupArchive(zipSync({ ...files, 'manifest.json': manifest }), env), /authentication failed/);
  await assert.rejects(parseBackupArchive(zipSync({ 'manifest.json': files['manifest.json'], 'db.json': new TextEncoder().encode('{}') }), env));
});

test('upgrading plaintext 2FA and API credentials preserves them and migration is idempotent', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE users(id TEXT PRIMARY KEY, totp_secret TEXT, totp_recovery_code TEXT, api_key TEXT)');
  sqlite.prepare('INSERT INTO users VALUES(?, ?, ?, ?)').run('old-user', 'old-TOTP', 'old-recovery', 'old-api-key');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    all: async () => ({ results: sqlite.prepare(sql).all(...values) }),
    run: async () => ({ meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }),
  });
  const db = { prepare } as unknown as D1Database;
  await assert.rejects(migrateAccountCredentials(db), /ACCOUNT_ENCRYPTION_KEY/);
  assert.equal(sqlite.prepare('SELECT totp_secret FROM users').get()!.totp_secret, 'old-TOTP');
  await migrateAccountCredentials(db, key);
  const encrypted = sqlite.prepare('SELECT * FROM users').get()!;
  assert.equal(await openAccountSecret(String(encrypted.totp_secret), key, 'old-user', 'totp_secret'), 'old-TOTP');
  assert.equal(await openAccountSecret(String(encrypted.totp_recovery_code), key, 'old-user', 'totp_recovery_code'), 'old-recovery');
  assert.equal(await verifyApiKey('old-api-key', String(encrypted.api_key)), true);
  await migrateAccountCredentials(db, key);
  assert.deepEqual(sqlite.prepare('SELECT * FROM users').get(), encrypted);
});

test('HTTP is rejected before asset serving or database access', async () => {
  for (const path of ['/', '/api/sync', '/identity/connect/token', '/api/admin/backup/export']) {
    const response = await worker.fetch(new Request('http://vault.example.test' + path), {} as Env, {} as ExecutionContext);
    assert.equal(response.status, 403);
    assert.equal(await response.text(), 'HTTPS is required');
  }
});
