import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import {
  MAX_BACKUP_DB_ENC_BYTES as ARCHIVE_MAX_DB_ENC,
  buildBackupArchive,
  parseBackupArchive,
} from '../src/services/backup-archive';
import { importBackupArchiveBytes, RESTORE_QUIESCE_CONFIG_KEY } from '../src/services/backup-import';
import { isBackupInnerContainer } from '../src/services/backup-inner-crypto';
import {
  MAX_BACKUP_DB_ENC_BYTES,
  MAX_BACKUP_DB_JSON_BYTES,
  backupV4ContainerOverheadBytes,
  registerBackupPublicKey,
} from '../src/services/backup-v4';
import {
  importAndAuditRemoteBackupFile,
  backupDestinationBindingIdentity,
  stashRemoteRestoreConfirmation,
  handleAdminExportBackup,
} from '../src/handlers/backup';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { decryptBackupArchive } from './bitkey-recovery.js';
import type { Env, User } from '../src/types';

// Regression tests for the backup-restore hardening group:
// 1. whole-instance restore clears live devices/invites/auth_requests
//    (a pre-restore invite code must not register into the restored
//    instance), and the result explicitly marks the user key preserved
//    (restore is not a key rotation);
// 2. remote restore re-verifies the confirmed exportedAt (and exact
//    archive hash) against the bytes the durable runner re-downloaded,
//    closing the swap-between-downloads TOCTOU;
// 3. the recovery CLI shares the server db.enc cap formula instead of
//    its old private db.json-limit + 28 B cap.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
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
  const env = {
    DB: db,
    JWT_SECRET: 'x'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join(''),
  } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const blobs = new Map<string, Uint8Array>();
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      const bytes = value instanceof ReadableStream
        ? new Uint8Array(await new Response(value).arrayBuffer())
        : new Uint8Array(value);
      blobs.set(key, bytes);
    },
    delete: async (key: string) => { blobs.delete(key); },
  } as unknown as KVNamespace;
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  return { sqlite, env, pair, storage: new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY) };
}

/** Build a signed backup and return its plaintext restore-archive form. */
async function plainArchive(
  f: Awaited<ReturnType<typeof fixture>>,
  date: Date
): Promise<{ bytes: Uint8Array; exportedAt: string }> {
  const archive = await buildBackupArchive(f.env, date, { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({
    privateKey: f.pair.mlkemSecretKey,
    ecdhPrivateKey: f.pair.ecdhPrivateKey,
    container: files['db.enc'],
  });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  const manifest = JSON.parse(new TextDecoder().decode(files['manifest.json']));
  return { bytes: zipSync(plainFiles), exportedAt: manifest.exportedAt };
}

const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const count = (sqlite: DatabaseSync, table: string) =>
  (sqlite.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as any).n as number;

test('1. restore clears live devices/invites/auth_requests and marks user key preserved', async (ctx) => {
  const f = await fixture(ctx);
  const archive = await plainArchive(f, new Date());

  // Pre-restore runtime authentication state on the live instance.
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
  f.sqlite.exec(
    `INSERT INTO devices (user_id,device_identifier,name,type,encrypted_user_key,created_at,updated_at)
       VALUES ('u1','dev-1','phone',0,'7.AA==','${now}','${now}');
     INSERT INTO invites (code,created_by,expires_at,status,created_at,updated_at)
       VALUES ('invite-code-1','u1','${future}','active','${now}','${now}');
     INSERT INTO auth_requests (id,user_id,type,request_device_identifier,request_device_type,access_code,public_key,key,creation_date)
       VALUES ('ar-1','u1',0,'dev-2',0,'access','pub','7.AA==','${now}');`
  );
  assert.equal(count(f.sqlite, 'devices'), 1);
  assert.equal(count(f.sqlite, 'invites'), 1);
  assert.equal(count(f.sqlite, 'auth_requests'), 1);

  const result = await importBackupArchiveBytes(archive.bytes, f.env, 'u1', true);
  assert.equal(result.result.userKeyPreserved, true);
  assert.equal(count(f.sqlite, 'devices'), 0, 'devices cleared by restore swap');
  assert.equal(count(f.sqlite, 'invites'), 0, 'old invite code cannot register after restore');
  assert.equal(count(f.sqlite, 'auth_requests'), 0, 'pending auth request not approvable after restore');
  assert.equal(count(f.sqlite, 'users'), 1, 'restored user present');
});

test('2. remote restore re-verifies confirmed exportedAt and archive hash after re-download', async (ctx) => {
  const f = await fixture(ctx);
  const confirmed = await plainArchive(f, new Date(Date.now() - 60_000));
  const swapped = await plainArchive(f, new Date());
  assert.notEqual(confirmed.exportedAt, swapped.exportedAt);
  const destination = { id: 'dest-1', name: 'remote', type: 'webdav', destination: {} } as any;
  const remoteFile = (bytes: Uint8Array) => ({
    bytes, fileName: 'bitkey_backup.zip', contentType: 'application/zip',
  }) as any;
  const attempt = (bytes: Uint8Array) => importAndAuditRemoteBackupFile(
    f.env, f.storage, 'u1', remoteFile(bytes), destination,
    'backups/bitkey_backup.zip', true, false
  );

  // No stash at all: fail closed.
  await assert.rejects(attempt(confirmed.bytes), /Restore confirmation is missing/);

  // Admin confirmed archive A; the runner re-downloaded archive B
  // (object swapped between the handler download and the DO download).
  await stashRemoteRestoreConfirmation(f.storage, {
    actorUserId: 'u1',
    destinationId: 'dest-1',
    destinationBinding: backupDestinationBindingIdentity({ ...destination, type: 'webdav', destination: {} } as any),
    path: 'backups/bitkey_backup.zip',
    confirmedExportedAt: confirmed.exportedAt,
    archiveSha256Hex: sha256Hex(confirmed.bytes),
  });
  await assert.rejects(attempt(swapped.bytes), /Restore confirmation does not match/);
  // Single-use: the consumed stash cannot be replayed for archive A.
  await assert.rejects(attempt(confirmed.bytes), /Restore confirmation is missing/);

  // Same exportedAt but different bytes than the handler verified:
  // the exact-hash binding rejects it.
  await stashRemoteRestoreConfirmation(f.storage, {
    actorUserId: 'u1',
    destinationId: 'dest-1',
    destinationBinding: backupDestinationBindingIdentity({ ...destination, type: 'webdav', destination: {} } as any),
    path: 'backups/bitkey_backup.zip',
    confirmedExportedAt: swapped.exportedAt,
    archiveSha256Hex: sha256Hex(confirmed.bytes),
  });
  await assert.rejects(attempt(swapped.bytes), /changed after confirmation/);

  // Exact confirmed archive passes the gate and imports.
  await stashRemoteRestoreConfirmation(f.storage, {
    actorUserId: 'u1',
    destinationId: 'dest-1',
    destinationBinding: backupDestinationBindingIdentity({ ...destination, type: 'webdav', destination: {} } as any),
    path: 'backups/bitkey_backup.zip',
    confirmedExportedAt: swapped.exportedAt,
    archiveSha256Hex: sha256Hex(swapped.bytes),
  });
  const result = await attempt(swapped.bytes);
  assert.equal(result.result.userKeyPreserved, true);
  assert.equal(result.result.imported.users, 1);
});

test('3. recovery CLI db.enc cap is the shared server formula', async () => {
  // One definition, re-exported by backup-archive for existing importers.
  assert.equal(ARCHIVE_MAX_DB_ENC, MAX_BACKUP_DB_ENC_BYTES);
  assert.equal(
    MAX_BACKUP_DB_ENC_BYTES,
    MAX_BACKUP_DB_JSON_BYTES + backupV4ContainerOverheadBytes(MAX_BACKUP_DB_JSON_BYTES)
  );
  assert.ok(MAX_BACKUP_DB_ENC_BYTES > MAX_BACKUP_DB_JSON_BYTES + 28,
    'cap exceeds the old CLI private allowance');

  const manifest = new TextEncoder().encode(JSON.stringify({ formatVersion: 4 }));
  // Near-limit db.enc: above the old CLI cap (limit + 28 B), within the
  // shared formula cap. The CLI must get past the size gate (it then
  // fails on the garbage recovery file, proving size was accepted).
  const nearLimit = zipSync({
    'manifest.json': manifest,
    'db.enc': new Uint8Array(MAX_BACKUP_DB_JSON_BYTES + 4000),
  }, { level: 0 });
  await assert.rejects(
    decryptBackupArchive({ backupFile: nearLimit, recoveryFile: '{}', passphrase: 'x' }),
    (error: Error) => !/database payload is too large/.test(error.message)
  );
  // Beyond the shared cap it is a size rejection again.
  const overLimit = zipSync({
    'manifest.json': manifest,
    'db.enc': new Uint8Array(MAX_BACKUP_DB_ENC_BYTES + 1),
  }, { level: 0 });
  await assert.rejects(
    decryptBackupArchive({ backupFile: overLimit, recoveryFile: '{}', passphrase: 'x' }),
    /database payload is too large/
  );
});


// --- deep6480 batch 2 ---
async function innerArchiveFiles(f: Awaited<ReturnType<typeof fixture>>) {
  f.sqlite.exec('UPDATE users SET kdf_memory = 256');
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({
    privateKey: f.pair.mlkemSecretKey,
    ecdhPrivateKey: f.pair.ecdhPrivateKey,
    container: files['db.enc'],
  });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const payload = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { payload.set(chunk, offset); offset += chunk.length; }
  assert.ok(isBackupInnerContainer(payload));
  return {
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    'db.inner': payload,
  } as Record<string, Uint8Array>;
}

test('batch2: inner decryption happens only after signature verification', async (ctx) => {
  const f = await fixture(ctx);
  const restored = await innerArchiveFiles(f);
  const tampered = { ...restored, 'db.inner': Uint8Array.from(restored['db.inner']) };
  tampered['db.inner'][tampered['db.inner'].length - 1] ^= 1;
  await assert.rejects(parseBackupArchive(zipSync(tampered), f.env), /signature does not match/);
});

test('batch2: restore progress callback failure does not mask original error or cleanup', async (ctx) => {
  const f = await fixture(ctx);
  const restored = await innerArchiveFiles(f);
  const progress = async (event: { step: string }) => {
    throw new Error(`progress-boom-${event.step}`);
  };
  await assert.rejects(
    importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true, progress as any),
    /progress-boom-local_create_shadow/
  );
  const shadows = f.sqlite.prepare(
    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%shadow%'").all() as any[];
  assert.equal(shadows.length, 0);
});

test('batch2: local backup export is fenced during a restore', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare('INSERT INTO config (key, value) VALUES (?, ?)')
    .run(RESTORE_QUIESCE_CONFIG_KEY, `token:${Date.now() + 60_000}`);
  const actor = { id: 'u1', role: 'admin', status: 'active' } as User;
  const response = await handleAdminExportBackup(
    new Request('https://example.test/api/admin/backup/export', { method: 'POST' }), f.env, actor);
  assert.equal(response.status, 409);
});

test('batch2: restore-success audit best-effort; ru pCloud domain; docs mention inner key', () => {
  const handlers = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  assert.equal((handlers.match(/writeRestoreAuditLogBestEffort\(storage/g) || []).length, 3);
  const ru = readFileSync(new URL('../webapp/src/lib/i18n/locales/ru.ts', import.meta.url), 'utf8');
  const ruHosts = [...ru.matchAll(/https?:\/\/([^\s'"`]+)/g)].map((m) => new URL(`https://${m[1]}`).hostname);
  assert.ok(ruHosts.some((host) => host === 'webdav.pcloud.com'));
  assert.ok(!ruHosts.some((host) => host === 'ploud.com'));
  for (const doc of ['../README.md', '../README_ZH.md', '../SECURITY.md',
    '../Bitkey-Beginners-Guide.md', '../Bitkey-新手部署教程.md']) {
    const text = readFileSync(new URL(doc, import.meta.url), 'utf8');
    assert.ok(text.includes('BACKUP_ENCRYPTION_KEY'), `${doc} must document BACKUP_ENCRYPTION_KEY`);
  }
});
