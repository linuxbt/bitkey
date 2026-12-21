import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  importBackupArchiveBytes,
  isRestoreQuiesceActive,
  renewRestoreQuiesce,
  RESTORE_QUIESCE_CONFIG_KEY,
} from '../src/services/backup-import';
import { hasBackupSlotBetween, isBackupDueNow } from '../src/services/backup-config';
import {
  cleanupExpiredPendingAttachments,
  PENDING_ATTACHMENT_TTL_MS,
} from '../src/services/storage-attachment-repo';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { putBlobObject } from '../src/services/blob-store';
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
  const env = { DB: db, JWT_SECRET: 'test-jwt-secret', ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString('base64') } as Env;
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
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  return { sqlite, env, blobs, privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey };
}

async function decryptDbJson(f: Awaited<ReturnType<typeof fixture>>, archiveBytes: Uint8Array) {
  const files = unzipSync(archiveBytes);
  const decrypted = await decryptBackup({ privateKey: f.privateKey, ecdhPrivateKey: f.ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  return { files, plain, db: JSON.parse(new TextDecoder().decode(plain)) };
}

function insertUserAndCipher(sqlite: DatabaseSync) {
  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin','${now}','${now}');
    INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
    VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');`);
}

test('a failed scheduled attempt consumes its slot; the next slot still runs', () => {
  const destination = (runtime: Record<string, unknown>, intervalHours = 24) => ({
    id: 'dest',
    schedule: { enabled: true, intervalHours, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    runtime: {
      lastAttemptAt: null, lastAttemptLocalDate: null, lastSuccessAt: null,
      lastErrorAt: null, lastErrorMessage: null, lastUploadedFileName: null,
      lastUploadedSizeBytes: null, lastUploadedDestination: null,
      ...runtime,
    },
  }) as any;

  const slotDay = '2026-12-21T03:00:00.000Z';
  // No attempt yet: due inside the window.
  assert.equal(isBackupDueNow(destination({}), new Date('2026-12-21T03:02:00Z'), 5), true);
  // Attempt before the slot does not consume it.
  assert.equal(isBackupDueNow(
    destination({ lastAttemptAt: '2026-12-21T02:59:00.000Z' }),
    new Date('2026-12-21T03:02:00Z'), 5
  ), true);
  // Failed attempt at/after the slot start consumes the whole slot:
  // no retry on later scheduler ticks inside the window.
  const failed = destination({
    lastAttemptAt: '2026-12-21T03:01:00.000Z',
    lastErrorAt: '2026-12-21T03:01:30.000Z',
    lastErrorMessage: 'boom',
  });
  assert.equal(isBackupDueNow(failed, new Date('2026-12-21T03:02:00Z'), 5), false);
  assert.equal(isBackupDueNow(failed, new Date('2026-12-21T03:04:59Z'), 5), false);
  assert.equal(hasBackupSlotBetween(failed, new Date(slotDay), new Date('2026-12-21T03:05:00Z')), false);
  // The next day's slot is unaffected.
  assert.equal(isBackupDueNow(failed, new Date('2026-12-22T03:01:00Z'), 5), true);
  assert.equal(hasBackupSlotBetween(failed, new Date('2026-12-22T02:00:00Z'), new Date('2026-12-22T03:30:00Z')), true);
  // Success still consumes its slot, and an hourly schedule's next slot runs.
  assert.equal(isBackupDueNow(
    destination({ lastSuccessAt: '2026-12-21T03:01:00.000Z' }),
    new Date('2026-12-21T03:02:00Z'), 5
  ), false);
  assert.equal(isBackupDueNow(
    destination({ lastAttemptAt: '2026-12-21T03:01:00.000Z', lastErrorAt: '2026-12-21T03:01:30.000Z' }, 1),
    new Date('2026-12-21T04:01:00Z'), 5
  ), true);
});

test('pending attachments are skipped with a warning and expired ones cleaned, completed ones kept', async ctx => {
  const f = await fixture(ctx);
  insertUserAndCipher(f.sqlite);
  const nowMs = Date.now();
  const insert = f.sqlite.prepare(
    'INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES (?,?,?,?,?,?,?,?)'
  );
  insert.run('a-done', 'c1', 'done.bin', 5, '5', '7.AA==', 0, null);
  insert.run('b-old-done', 'c1', 'old.bin', 5, '5', '7.AA==', 0, nowMs - 100 * 60 * 60 * 1000);
  insert.run('c-pending-fresh', 'c1', 'fresh.bin', 5, '5', '7.AA==', 1, nowMs);
  insert.run('d-pending-null', 'c1', 'null.bin', 5, '5', '7.AA==', 1, null);
  insert.run('e-pending-expired', 'c1', 'expired.bin', 5, '5', '7.AA==', 1, nowMs - PENDING_ATTACHMENT_TTL_MS - 1000);
  await putBlobObject(f.env, 'c1/a-done', new TextEncoder().encode('done!'), { size: 5 });
  await putBlobObject(f.env, 'c1/b-old-done', new TextEncoder().encode('old!!'), { size: 5 });

  const warnings: unknown[][] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => { warnings.push(args); };
  let archive;
  try {
    archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });
  } finally {
    console.warn = originalWarn;
  }

  assert.equal(archive.manifest.skippedPendingAttachments, 2);
  assert.equal(archive.manifest.tableCounts.attachments, 2);
  assert.ok(warnings.some(([message]) => String(message).includes('skipped pending attachment')));
  assert.ok(warnings.some(([message]) => String(message).includes('expired pending attachment')));

  const { files, db } = await decryptDbJson(f, archive.bytes);
  assert.deepEqual(db.attachments.map((row: any) => row.id).sort(), ['a-done', 'b-old-done']);
  assert.ok(files['attachments/c1/a-done.bin']);
  assert.equal(files['attachments/c1/c-pending-fresh.bin'], undefined);

  // Expired pending row is gone; fresh/null pending and completed rows stay.
  const remaining = f.sqlite.prepare('SELECT id FROM attachments ORDER BY id').all().map((row: any) => row.id);
  assert.deepEqual(remaining, ['a-done', 'b-old-done', 'c-pending-fresh', 'd-pending-null']);

  // TTL boundary: exactly at the cutoff is expired, just inside is kept,
  // and a completed row is never deleted however old its timestamp is.
  const boundary = nowMs + 60_000;
  insert.run('f-pending-boundary', 'c1', 'boundary.bin', 5, '5', '7.AA==', 1, boundary - PENDING_ATTACHMENT_TTL_MS);
  insert.run('g-pending-inside', 'c1', 'inside.bin', 5, '5', '7.AA==', 1, boundary - PENDING_ATTACHMENT_TTL_MS + 1);
  assert.equal(await cleanupExpiredPendingAttachments(f.env.DB, boundary), 1);
  const afterCleanup = f.sqlite.prepare('SELECT id FROM attachments ORDER BY id').all().map((row: any) => row.id);
  assert.ok(!afterCleanup.includes('f-pending-boundary'));
  assert.ok(afterCleanup.includes('g-pending-inside'));
  assert.ok(afterCleanup.includes('b-old-done'));
  assert.ok(afterCleanup.includes('d-pending-null'));

  // A completed row whose blob is really missing still fails closed.
  await f.env.ATTACHMENTS_KV!.delete('c1/a-done');
  await assert.rejects(
    buildBackupArchive(f.env, new Date(), { includeAttachments: true }),
    /attachment blob is missing/i
  );
});

test('account passkey ML-KEM columns round-trip through backup export and restore', async ctx => {
  const f = await fixture(ctx);
  insertUserAndCipher(f.sqlite);
  const now = new Date().toISOString();
  f.sqlite.prepare(
    `INSERT INTO webauthn_credentials
       (id,user_id,purpose,name,public_key,credential_id,counter,type,aa_guid,transports,
        encrypted_user_key,encrypted_public_key,encrypted_private_key,encrypted_direct_user_key,
        mlkem_public_key,mlkem_encrypted_private_key,mlkem_encrypted_user_key,supports_prf,created_at,updated_at)
     VALUES ('pk1','u1','login','key','public','cred1',3,'public-key',NULL,'["internal"]',
        NULL,NULL,NULL,'7.direct','mlkem-pub','mlkem-enc-priv','mlkem-enc-user',1,'${now}','${now}')`
  ).run();

  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  const { files, plain, db } = await decryptDbJson(f, archive.bytes);
  assert.equal(db.webauthn_credentials.length, 1);
  assert.equal(db.webauthn_credentials[0].mlkem_public_key, 'mlkem-pub');
  assert.equal(db.webauthn_credentials[0].mlkem_encrypted_private_key, 'mlkem-enc-priv');
  assert.equal(db.webauthn_credentials[0].mlkem_encrypted_user_key, 'mlkem-enc-user');

  f.sqlite.exec('DELETE FROM webauthn_credentials');
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];
  await importBackupArchiveBytes(zipSync(plainFiles), f.env, 'u1', true);

  const restored = f.sqlite.prepare(
    'SELECT mlkem_public_key, mlkem_encrypted_private_key, mlkem_encrypted_user_key, encrypted_direct_user_key FROM webauthn_credentials WHERE id = ?'
  ).get('pk1') as any;
  assert.equal(restored.mlkem_public_key, 'mlkem-pub');
  assert.equal(restored.mlkem_encrypted_private_key, 'mlkem-enc-priv');
  assert.equal(restored.mlkem_encrypted_user_key, 'mlkem-enc-user');
  assert.equal(restored.encrypted_direct_user_key, '7.direct');
});

test('an expired restore quiesce lease cannot be silently renewed', async ctx => {
  const f = await fixture(ctx);
  const setLease = (value: string) => f.sqlite.prepare(
    'INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).run(RESTORE_QUIESCE_CONFIG_KEY, value);
  const readLease = () => (f.sqlite.prepare('SELECT value FROM config WHERE key = ?').get(RESTORE_QUIESCE_CONFIG_KEY) as any).value as string;

  // Expired but unclaimed: renewal must abort instead of extending.
  const expired = `token-a:${Date.now() - 1000}`;
  setLease(expired);
  await assert.rejects(
    renewRestoreQuiesce(f.env.DB, { token: 'token-a', stagingPrefix: 'restore-staging/token-a/', lastRenewedAt: 0 }, true),
    /lease was lost/
  );
  assert.equal(readLease(), expired);
  assert.equal(await isRestoreQuiesceActive(f.env.DB), false);

  // Live lease renews and extends; a foreign token still cannot renew.
  const liveExpiry = Date.now() + 60_000;
  setLease(`token-b:${liveExpiry}`);
  await assert.rejects(
    renewRestoreQuiesce(f.env.DB, { token: 'token-a', stagingPrefix: 'restore-staging/token-a/', lastRenewedAt: 0 }, true),
    /lease was lost/
  );
  const quiesce = { token: 'token-b', stagingPrefix: 'restore-staging/token-b/', lastRenewedAt: 0 };
  await renewRestoreQuiesce(f.env.DB, quiesce, true);
  const renewedExpiry = Number(readLease().split(':').pop());
  assert.ok(renewedExpiry > liveExpiry);
  assert.equal(await isRestoreQuiesceActive(f.env.DB), true);
});
