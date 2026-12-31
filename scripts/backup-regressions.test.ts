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
  ATTACHMENT_UPLOAD_CLAIMED,
  ATTACHMENT_UPLOAD_COMPLETED,
  ATTACHMENT_UPLOAD_PENDING,
  claimAttachmentUpload,
  cleanupExpiredPendingAttachments,
  retryAttachmentUpload,
  PENDING_ATTACHMENT_TTL_MS,
} from '../src/services/storage-attachment-repo';
import { pruneRemoteBackupArchives, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { createBackupDestinationRecord } from '../shared/backup-schema';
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
        async run() { if (/^\s*SELECT\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }; return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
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
  const env = { DB: db, JWT_SECRET: 'test-jwt-secret', ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join('') } as Env;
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
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','${now}','${now}');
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
  // No attempt yet: due from the slot start until the next slot.
  assert.equal(isBackupDueNow(destination({}), new Date('2026-12-21T03:02:00Z')), true);
  // Attempt before the slot does not consume it.
  assert.equal(isBackupDueNow(
    destination({ lastAttemptAt: '2026-12-21T02:59:00.000Z' }),
    new Date('2026-12-21T03:02:00Z')
  ), true);
  // Failed attempt at/after the slot start consumes the whole slot:
  // no retry on later scheduler ticks for the same slot.
  const failed = destination({
    lastAttemptAt: '2026-12-21T03:01:00.000Z',
    lastErrorAt: '2026-12-21T03:01:30.000Z',
    lastErrorMessage: 'boom',
  });
  assert.equal(isBackupDueNow(failed, new Date('2026-12-21T03:02:00Z')), false);
  assert.equal(isBackupDueNow(failed, new Date('2026-12-21T03:04:59Z')), false);
  assert.equal(hasBackupSlotBetween(failed, new Date(slotDay), new Date('2026-12-21T03:05:00Z')), false);
  // The next day's slot is unaffected.
  assert.equal(isBackupDueNow(failed, new Date('2026-12-22T03:01:00Z')), true);
  assert.equal(hasBackupSlotBetween(failed, new Date('2026-12-22T02:00:00Z'), new Date('2026-12-22T03:30:00Z')), true);
  // Success still consumes its slot, and an hourly schedule's next slot runs.
  assert.equal(isBackupDueNow(
    destination({ lastSuccessAt: '2026-12-21T03:01:00.000Z' }),
    new Date('2026-12-21T03:02:00Z')
  ), false);
  assert.equal(isBackupDueNow(
    destination({ lastAttemptAt: '2026-12-21T03:01:00.000Z', lastErrorAt: '2026-12-21T03:01:30.000Z' }, 1),
    new Date('2026-12-21T04:01:00Z')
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
  // isRestoreQuiesceActive caches per-db for 1s; the earlier false
  // answer is still cached, so wait it out before re-reading.
  await new Promise((resolve) => setTimeout(resolve, 1100));
  assert.equal(await isRestoreQuiesceActive(f.env.DB), true);
});

test('attachment claim is two-phase: death before blob write cannot poison backup export', async ctx => {
  const f = await fixture(ctx);
  insertUserAndCipher(f.sqlite);
  const nowMs = Date.now();
  const insert = f.sqlite.prepare(
    'INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES (?,?,?,?,?,?,?,?)'
  );
  const stateOf = (id: string) => (f.sqlite.prepare('SELECT upload_pending FROM attachments WHERE id = ?').get(id) as any)?.upload_pending;

  // Claim moves pending -> claimed, never straight to completed, and the
  // claim is a CAS: a second claim on the same row loses.
  insert.run('a-claimed-blob', 'c1', 'a.bin', 5, '5', '7.AA==', ATTACHMENT_UPLOAD_PENDING, nowMs);
  const attA = { id: 'a-claimed-blob', cipherId: 'c1', fileName: 'a.bin', size: 5, sizeName: '5', key: '7.AA==' } as any;
  assert.equal(await claimAttachmentUpload(f.env.DB, attA, 'u1'), true);
  assert.equal(stateOf('a-claimed-blob'), ATTACHMENT_UPLOAD_CLAIMED);
  assert.equal(await claimAttachmentUpload(f.env.DB, attA, 'u1'), false);

  // Retry releases the claim back to pending; claiming again works.
  await retryAttachmentUpload(f.env.DB, attA, 'u1');
  assert.equal(stateOf('a-claimed-blob'), ATTACHMENT_UPLOAD_PENDING);
  assert.equal(await claimAttachmentUpload(f.env.DB, attA, 'u1'), true);
  await putBlobObject(f.env, 'c1/a-claimed-blob', new TextEncoder().encode('aaaaa'), { size: 5 });

  // Claimed but blob never arrived (process died after claim): fresh claim
  // is skipped, expired claim is deleted; neither fails the export.
  insert.run('b-claimed-noblob-fresh', 'c1', 'b.bin', 5, '5', '7.AA==', ATTACHMENT_UPLOAD_CLAIMED, nowMs);
  insert.run('c-claimed-noblob-expired', 'c1', 'c.bin', 5, '5', '7.AA==', ATTACHMENT_UPLOAD_CLAIMED, nowMs - PENDING_ATTACHMENT_TTL_MS - 1000);
  // Claimed with a size-mismatched blob is not promoted either.
  insert.run('d-claimed-wrong-size', 'c1', 'd.bin', 5, '5', '7.AA==', ATTACHMENT_UPLOAD_CLAIMED, nowMs);
  await putBlobObject(f.env, 'c1/d-claimed-wrong-size', new TextEncoder().encode('ddd'), { size: 3 });

  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });
  const { files, db } = await decryptDbJson(f, archive.bytes);
  assert.deepEqual(db.attachments.map((row: any) => row.id), ['a-claimed-blob']);
  assert.ok(files['attachments/c1/a-claimed-blob.bin']);
  assert.equal(archive.manifest.skippedPendingAttachments, 3);
  // Verified claimed row is promoted; expired blob-less claim is gone;
  // fresh/wrong-size claims stay claimed for a later reconciliation.
  assert.equal(stateOf('a-claimed-blob'), ATTACHMENT_UPLOAD_COMPLETED);
  assert.equal(stateOf('c-claimed-noblob-expired'), undefined);
  assert.equal(stateOf('b-claimed-noblob-fresh'), ATTACHMENT_UPLOAD_CLAIMED);
  assert.equal(stateOf('d-claimed-wrong-size'), ATTACHMENT_UPLOAD_CLAIMED);
});

test('backup export reads all eight tables in one D1 batch snapshot', async ctx => {
  const f = await fixture(ctx);
  insertUserAndCipher(f.sqlite);
  const batchCalls: number[] = [];
  const originalBatch = f.env.DB.batch.bind(f.env.DB);
  f.env.DB.batch = async (statements: any[]) => {
    batchCalls.push(statements.length);
    return originalBatch(statements);
  };
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  assert.equal(archive.manifest.tableCounts.users, 1);
  assert.equal(archive.manifest.tableCounts.ciphers, 1);
  // Exactly one batch, carrying all eight export-table SELECTs.
  assert.deepEqual(batchCalls, [8]);
});

test('retention pruning deletes only bitkey_backup_*.zip, never unrelated zips', async ctx => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const entries: Array<[string, string]> = [
    ['bitkey_backup_20261221_030000_abc12.zip', 'Mon, 21 Dec 2026 03:00:00 GMT'],
    ['bitkey_backup_20261220_030000_def34.zip', 'Sun, 20 Dec 2026 03:00:00 GMT'],
    ['bitkey_backup_20261219_030000_98765.zip', 'Sat, 19 Dec 2026 03:00:00 GMT'],
    ['family-photos.zip', 'Fri, 18 Dec 2026 03:00:00 GMT'],
    ['BITKEY_BACKUP_20261218_030000_11111.ZIP', 'Thu, 17 Dec 2026 03:00:00 GMT'],
    ['bitkey_backup_20261217_030000_anc00.zip', 'Thu, 17 Dec 2026 03:00:00 GMT'],
    ['bitkey_backup_notes.txt', 'Wed, 16 Dec 2026 03:00:00 GMT'],
  ];
  const deleted: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const url = String(input);
    if (init.method === 'PROPFIND') {
      const responses = entries.map(([name, modified]) =>
        `<response><href>/${name}</href><propstat><prop><resourcetype/><getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified></prop></propstat></response>`
      ).join('');
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${responses}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      const name = decodeURIComponent(new URL(url).pathname.slice(1));
      deleted.push(name);
      const index = entries.findIndex(([entry]) => entry === name);
      if (index >= 0) entries.splice(index, 1);
      return new Response(null, { status: 204 });
    }
    if (init.method === 'HEAD') {
      // deep4320 stat recheck: a deleted archive must read as gone.
      const name = decodeURIComponent(new URL(url).pathname.slice(1));
      return new Response(null, { status: entries.some(([entry]) => entry === name) ? 200 : 404 });
    }
    return new Response(null, { status: 405 });
  });
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  // Retention 2 over 5 matching archives deletes the 2 middle ones:
  // the oldest (20261217) is the grandfather anchor, retained on top
  // of retention; family-photos.zip and the .txt are never candidates.
  const pruned = await pruneRemoteBackupArchives(record, 2, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip');
  assert.equal(pruned, 2);
  assert.deepEqual(deleted.sort(), [
    'BITKEY_BACKUP_20261218_030000_11111.ZIP',
    'bitkey_backup_20261219_030000_98765.zip',
  ]);
});
