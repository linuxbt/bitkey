import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import {
  assertRestoreQuiesceInactive,
  readPendingPromotion,
  startRestoreQuiesceHeartbeat,
  writePendingPromotion,
  RESTORE_QUIESCE_CONFIG_KEY,
} from '../src/services/backup-import';
import { getDefaultBackupSettings, saveBackupSettings } from '../src/services/backup-config';
import {
  compareBackupItemsByRecency,
  pruneRemoteBackupArchives,
  setBackupDnsResolverForTests,
} from '../src/services/backup-uploader';
import {
  backupDestinationIdentity,
  loadRemoteAttachmentIndex,
  saveRemoteAttachmentIndex,
} from '../src/handlers/backup';
import {
  addTrustedBackupSignerKey,
  assertPlaintextRestoreSignature,
  encryptBackupV4Payload,
  ensureBackupSignerKey,
  getActiveBackupPublicKey,
  listTrustedBackupSignerKeys,
  registerBackupPublicKey,
} from '../src/services/backup-v4';
import { putBlobObject } from '../src/services/blob-store';
import { StorageService } from '../src/services/storage';
import { BackupTransferRunner, SCHEDULED_BACKUP_PASSES_PER_INVOCATION } from '../src/durable/backup-transfer-runner';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey, decryptBackup, encryptHybridPrivateKeyFile, serializeRecoveryFile } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { buildAttachmentsDigestInput, signBackupDigest, BACKUP_SIGNATURE_SCHEME } from '../src/crypto/backup-signing';
import { decryptBackupArchive } from './bitkey-recovery';
import type { Env } from '../src/types';

// deep360 group 1 (backup/restore) regressions:
// MH2 external-blob V4 complete restore path (CLI merge + warnings,
//     merged archive importable, unmerged rejected with guidance);
// 3   attachment index destination binding + anti-rollback generation,
//     sync-skip stat-verifies blob existence;
// 4   prune ordering by registration/file-name time, never remote mtime;
// 5   attachment chunk fencing revalidates before writes;
// 6   quiesce heartbeat renews during long steps;
// 7/8 pending-promotion sharding/merge/no swallowed write errors;
// 9   assertRestoreQuiesceInactive for purge callers;
// 10  scheduled backups single pass per invocation;
// 34  signer pin MAC authentication (injected/legacy pins untrusted).

const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const enc = new TextEncoder();
const dec = new TextDecoder();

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
    JWT_SECRET: 'test-jwt-secret-for-deep360-backup',
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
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
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'admin'
  );
  return { sqlite, env, pair, blobs };
}

async function plainArchiveWithAttachment(f: Awaited<ReturnType<typeof fixture>>) {
  const now = new Date().toISOString();
  const attachmentBytes = enc.encode('hello-attachment');
  f.sqlite.exec(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
       VALUES ('a1','c1','a.bin',${attachmentBytes.byteLength},'${attachmentBytes.byteLength}','7.AA==',0);`
  );
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });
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
  return { plainFiles, attachmentBytes };
}

/** Re-sign plainFiles as an external-attachment archive (new or legacy hash form). */
async function asExternalArchive(
  f: Awaited<ReturnType<typeof fixture>>,
  plainFiles: Record<string, Uint8Array>,
  attachmentBytes: Uint8Array,
  form: 'manifest-bound' | 'legacy-empty',
  merged: boolean
) {
  const manifest = JSON.parse(dec.decode(plainFiles['manifest.json']));
  manifest.attachmentStorage = 'external';
  manifest.attachmentBlobs = [{
    cipherId: 'c1', attachmentId: 'a1', blobName: 'c1/a1',
    sizeBytes: attachmentBytes.byteLength, sha256Hex: sha256Hex(attachmentBytes),
  }];
  const manifestBytes = enc.encode(JSON.stringify(manifest, null, 2));
  const signer = await ensureBackupSignerKey(f.env);
  const activeKey = await getActiveBackupPublicKey(f.env);
  const entries = form === 'manifest-bound'
    ? [{ name: 'attachments/c1/a1.bin', sha256Hex: sha256Hex(attachmentBytes) }]
    : [];
  const signedFields = {
    keyId: activeKey!.keyId,
    signerKeyId: signer.keyId,
    exportedAt: manifest.exportedAt,
    dbJsonHash: sha256Hex(plainFiles['db.json']),
    archiveManifestHash: sha256Hex(manifestBytes),
    attachmentsHash: sha256Hex(enc.encode(buildAttachmentsDigestInput(entries))),
  };
  const files: Record<string, Uint8Array> = {
    'manifest.json': manifestBytes,
    'db.json': plainFiles['db.json'],
    'signature.json': enc.encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME, alg: signer.alg, signerKeyId: signer.keyId,
      signature: signBackupDigest(signer.privateKey, signedFields, signer.alg), signedFields,
    })),
  };
  if (merged) files['attachments/c1/a1.bin'] = attachmentBytes;
  return files;
}

test('MH2: merged external archive imports; unmerged rejected with complete guidance; both signature forms verify', async (ctx) => {
  const f = await fixture(ctx);
  const { plainFiles, attachmentBytes } = await plainArchiveWithAttachment(f);
  for (const form of ['manifest-bound', 'legacy-empty'] as const) {
    const mergedFiles = await asExternalArchive(f, plainFiles, attachmentBytes, form, true);
    const parsed = await parseBackupArchive(zipSync(mergedFiles), f.env);
    assert.equal(parsed.payload.manifest.attachmentStorage, 'external');
    await assertPlaintextRestoreSignature(f.env, mergedFiles);

    const unmergedFiles = await asExternalArchive(f, plainFiles, attachmentBytes, form, false);
    await assert.rejects(
      parseBackupArchive(zipSync(unmergedFiles), f.env),
      /external blobs.*--external-blobs-dir|destination selected/s,
      `${form}: unmerged external archive rejected with guidance, not fake success`);
    // Remote-fetch form (no inline blobs) still verifies signature.
    await assertPlaintextRestoreSignature(f.env, unmergedFiles);
  }
  // Tampered merged blob fails signature/manifest binding.
  const tampered = await asExternalArchive(f, plainFiles, attachmentBytes, 'manifest-bound', true);
  tampered['attachments/c1/a1.bin'] = enc.encode('hello-attachmenX');
  await assert.rejects(assertPlaintextRestoreSignature(f.env, tampered), /does not match/);
});

test('MH2 CLI: decrypt warns when external blobs missing, merges verified blobs, rejects wrong blob', async (ctx) => {
  const f = await fixture(ctx);
  const { plainFiles, attachmentBytes } = await plainArchiveWithAttachment(f);
  const externalFiles = await asExternalArchive(f, plainFiles, attachmentBytes, 'manifest-bound', false);
  const manifestBytes = externalFiles['manifest.json'];
  const dbEnc = await encryptBackupV4Payload(
    plainFiles['db.json'], manifestBytes, f.pair.mlkemPublicKey, f.pair.ecdhPublicKey);
  const v4 = zipSync({
    'manifest.json': manifestBytes,
    'db.enc': dbEnc,
    'signature.json': externalFiles['signature.json'],
  });
  const signer = await ensureBackupSignerKey(f.env);
  const { bytesToBase64Url } = await import('../src/crypto/backup-v4/base64.js');
  const signerKeyJson = JSON.stringify({ keyId: signer.keyId, publicKey: bytesToBase64Url(signer.publicKey) });
  const recoveryFile = serializeRecoveryFile(await encryptHybridPrivateKeyFile({
    mlkemPrivateKey: f.pair.mlkemSecretKey,
    ecdhPrivateKey: f.pair.ecdhPrivateKey,
    ecdhPublicKey: f.pair.ecdhPublicKey,
  }, 'Correct horse battery staple 42!'));

  const unmerged = await decryptBackupArchive({
    backupFile: v4, recoveryFile, passphrase: 'Correct horse battery staple 42!', signerKeyJson,
  });
  assert.equal(unmerged.externalAttachments, true);
  assert.equal(unmerged.importableAlone, false, 'unmerged external archive is not importable alone');
  assert.match(unmerged.warnings.join(' '), /does NOT contain them/);

  const merged = await decryptBackupArchive({
    backupFile: v4, recoveryFile, passphrase: 'Correct horse battery staple 42!', signerKeyJson,
    externalBlobs: new Map([['c1/a1', attachmentBytes]]),
  });
  assert.equal(merged.mergedExternalBlobs, true);
  assert.equal(merged.importableAlone, true);
  assert.deepEqual(
    [...unzipSync(merged.restoreArchive)['attachments/c1/a1.bin']],
    [...attachmentBytes]);
  // Merged CLI product is accepted by the server parser + signature.
  await parseBackupArchive(merged.restoreArchive, f.env);
  await assertPlaintextRestoreSignature(f.env, unzipSync(merged.restoreArchive));

  await assert.rejects(decryptBackupArchive({
    backupFile: v4, recoveryFile, passphrase: 'Correct horse battery staple 42!', signerKeyJson,
    externalBlobs: new Map([['c1/a1', enc.encode('hello-attachmenX')]]),
  }), /does not match the signed manifest/);
  await assert.rejects(decryptBackupArchive({
    backupFile: v4, recoveryFile, passphrase: 'Correct horse battery staple 42!', signerKeyJson,
    externalBlobs: new Map(),
  }), /missing from --external-blobs-dir/);
});

test('3: index destination binding and generation anti-rollback', async (ctx) => {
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
    archives: new Map([['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']]]),
    archiveRegisteredAt: new Map([['bitkey_backup_20261221_030000_abc12.zip', '2026-12-21T03:00:00.000Z']]),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
  await saveRemoteAttachmentIndex(session, index, f.env, 'destination-A');
  const firstGenerationBytes = stored!;
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);
  assert.equal(
    (await loadRemoteAttachmentIndex(session, f.env, 'destination-B')).authenticated, false,
    'index from another destination never authenticates');

  await saveRemoteAttachmentIndex(session, index, f.env, 'destination-A');
  assert.equal((await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, true);
  stored = firstGenerationBytes; // replay the older signed index
  assert.equal(
    (await loadRemoteAttachmentIndex(session, f.env, 'destination-A')).authenticated, false,
    'replayed older generation is unauthenticated');
});

test('4: prune ordering ignores remote mtime (touch cannot evict newer history)', async (ctx) => {
  const item = (name: string, modifiedAt: string): any => ({
    name, path: name, isDirectory: false, size: 10, modifiedAt,
  });
  const old = item('bitkey_backup_20261201_030000_old99.zip', '2027-06-01T00:00:00.000Z'); // touched future
  const mid = item('bitkey_backup_20261215_030000_mid99.zip', '2026-12-15T03:00:00.000Z');
  const newest = item('bitkey_backup_20261221_030000_new99.zip', '2026-12-21T03:00:00.000Z');
  const sorted = [old, mid, newest].sort((a, b) => compareBackupItemsByRecency(a, b));
  assert.deepEqual(sorted.map((i) => i.name), [newest.name, mid.name, old.name]);

  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  const entry = (href: string, modified: string) =>
    `<response><href>${href}</href><propstat><prop><resourcetype/>`
    + `<getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified>`
    + `</prop></propstat></response>`;
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      const body = [
        entry('/bitkey_backup_20261201_030000_old99.zip', 'Wed, 01 Jun 2027 00:00:00 GMT'),
        entry('/bitkey_backup_20261101_030000_anc99.zip', 'Sun, 01 Nov 2026 03:00:00 GMT'),
        entry('/bitkey_backup_20261215_030000_mid99.zip', 'Tue, 15 Dec 2026 03:00:00 GMT'),
        entry('/bitkey_backup_20261221_030000_new99.zip', 'Mon, 21 Dec 2026 03:00:00 GMT'),
      ].join('');
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') { deleted.push(pathname.slice(1)); return new Response(null, { status: 204 }); }
    if (init.method === 'HEAD') {
      return deleted.includes(pathname.slice(1))
        ? new Response(null, { status: 404 })
        : new Response(null, { status: 200, headers: { 'Content-Length': '10' } });
    }
    return new Response(null, { status: 405 });
  });
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  const pruned = await pruneRemoteBackupArchives(record, 2, 'backup.example.test', newest.name, {
    registeredArchiveNames: new Set([old.name, mid.name, newest.name, 'bitkey_backup_20261101_030000_anc99.zip']),
  });
  assert.equal(pruned, 1);
  assert.deepEqual(deleted, [old.name], 'touched old archive is pruned, newer history kept');
});

test('3+5: chunk stat-verifies sync-skip and fencing blocks writes after destination change', async (ctx) => {
  const f = await fixture(ctx);
  const signer = await ensureBackupSignerKey(f.env);
  const activeKey = await getActiveBackupPublicKey(f.env);
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  destination.includeAttachments = true;
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const settings = getDefaultBackupSettings('UTC');
  settings.destinations = [destination];
  await saveBackupSettings(storage, f.env, settings);
  f.env.BACKUP_ALLOWED_HOSTS = 'backup.example.test';
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const attachmentBytes = enc.encode('hello-attachment');
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });

  const calls: string[] = [];
  let headStatus = 404;
  let storedBlob: Uint8Array | null = null;
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    calls.push(`${init.method} ${new URL(String(input)).pathname}`);
    if (init.method === 'HEAD') {
      return new Response(null, {
        status: headStatus,
        headers: headStatus === 200 ? { 'Content-Length': String(attachmentBytes.byteLength) } : {},
      });
    }
    if (init.method === 'PUT') {
      storedBlob = new Uint8Array(await new Response(init.body as any).arrayBuffer());
      return new Response(null, { status: 201 });
    }
    if (init.method === 'GET') {
      // Content-hash sync-skip + upload read-back (deep480 #3).
      return storedBlob
        ? new Response(storedBlob as BodyInit, { status: 200 })
        : new Response(null, { status: 404 });
    }
    if (init.method === 'MKCOL') return new Response(null, { status: 201 });
    return new Response(null, { status: 405 });
  });

  const doStorage: any = { get: async () => undefined, put: async () => {}, delete: async () => {} };
  doStorage.transaction = async (fn: any) => fn(doStorage);
  const state: any = { storage: doStorage };
  const runner = new BackupTransferRunner(state, f.env);
  const fencing = {
    destinationId: destination.id,
    destinationIdentity: backupDestinationIdentity(destination),
    trigger: 'manual' as const,
    archiveKeyId: activeKey!.keyId,
    signerKeyId: signer.keyId,
  };
  const item = {
    blobName: 'c1/a1', sizeBytes: attachmentBytes.byteLength,
    sha256Hex: sha256Hex(attachmentBytes),
    indexSizeBytes: attachmentBytes.byteLength,
    indexSha256Hex: sha256Hex(attachmentBytes),
  };
  const chunk = (fencingOverride: any) => runner.fetch(new Request(
    'https://backup-transfer/internal/upload-attachment-chunk',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ destination, attachments: [item], fencing: fencingOverride }),
    }));

  // Index says present but blob is gone on destination: must re-upload.
  let response = await chunk(fencing);
  assert.equal(response.status, 200);
  assert.equal((await response.json() as any).uploaded, 1, 'missing blob re-uploaded despite index skip entry');
  assert.ok(calls.some((call) => call.startsWith('PUT')), 'PUT happened');

  // Blob present at declared size + index match: skip, no PUT.
  calls.length = 0;
  headStatus = 200;
  response = await chunk(fencing);
  assert.equal(response.status, 200);
  assert.equal((await response.json() as any).skipped, 1);
  assert.ok(!calls.some((call) => call.startsWith('PUT')), 'no PUT on verified skip');

  // Destination changed after snapshot: fencing blocks the write.
  calls.length = 0;
  headStatus = 404;
  const changed = getDefaultBackupSettings('UTC');
  const changedDestination = { ...destination, destination: { ...destination.destination, remotePath: 'elsewhere' } };
  changed.destinations = [changedDestination as any];
  await saveBackupSettings(storage, f.env, changed);
  response = await chunk(fencing);
  assert.equal(response.status, 409, 'stale fencing rejected');
  assert.ok(!calls.some((call) => call.startsWith('PUT')), 'no write to old destination after change');

  // Missing fencing is rejected outright.
  response = await runner.fetch(new Request(
    'https://backup-transfer/internal/upload-attachment-chunk',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ destination, attachments: [item] }),
    }));
  assert.equal(response.status, 400);
});

test('6+9: quiesce heartbeat renews during long steps; purge guard throws while active', async (ctx) => {
  const f = await fixture(ctx);
  const token = 'heartbeat-token';
  f.sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?)')
    .run(RESTORE_QUIESCE_CONFIG_KEY, `${token}:${Date.now() + 90}`);
  const quiesce: any = { token, stagingPrefix: `restore-staging/${token}/`, lastRenewedAt: 0 };
  const stop = startRestoreQuiesceHeartbeat(f.env.DB, quiesce, 20);
  try {
    await new Promise((resolve) => setTimeout(resolve, 160));
    const row = f.sqlite.prepare('SELECT value FROM config WHERE key = ?')
      .get(RESTORE_QUIESCE_CONFIG_KEY) as any;
    const expiresAt = Number(String(row.value).split(':').pop());
    assert.ok(expiresAt > Date.now() + 60_000, 'heartbeat extended the lease during the long step');
    await assert.rejects(assertRestoreQuiesceInactive(f.env.DB, 'trash purge'), /restore in progress/i);
  } finally {
    stop();
  }
});

test('8: pending-promotion record shards past 10000, merges previous, surfaces write errors', async (ctx) => {
  const f = await fixture(ctx);
  const quiesce: any = { token: 'tok-a', stagingPrefix: 'restore-staging/tok-a/', lastRenewedAt: 0 };
  const blobs = Array.from({ length: 10_001 }, (_, i) => ({
    stagedKey: `restore-staging/tok-a/c${i}/a${i}`, liveKey: `c${i}/a${i}`, size: 1,
  }));
  assert.equal(await writePendingPromotion(f.env.DB, quiesce, blobs), null);
  const read = await readPendingPromotion(f.env.DB);
  assert.equal(read?.stagedBlobs.length, 10_001, 'record survives past the old 10000 void limit');

  const quiesce2: any = { token: 'tok-b', stagingPrefix: 'restore-staging/tok-b/', lastRenewedAt: 0 };
  assert.equal(await writePendingPromotion(f.env.DB, quiesce2, [
    { stagedKey: 'restore-staging/tok-b/cx/ax', liveKey: 'cx/ax', size: 2 },
  ], read), null);
  const merged = await readPendingPromotion(f.env.DB);
  assert.equal(merged?.stagedBlobs.length, 10_002, 'second failure merges instead of overwriting');

  const brokenDb: any = {
    prepare: () => ({ bind: () => ({ run: async () => { throw new Error('D1 down'); } }) }),
  };
  const error = await writePendingPromotion(brokenDb, quiesce, blobs.slice(0, 1));
  assert.match(String(error), /could not be written.*restore-staging\/tok-a\//,
    'write failure is surfaced with the staging prefix, never swallowed');
});

test('10: scheduled backups are capped to one pass per invocation', () => {
  assert.equal(SCHEDULED_BACKUP_PASSES_PER_INVOCATION, 1);
});

test('34: signer pins require MAC; injected/legacy pins untrusted; re-pin restores trust', async (ctx) => {
  const f = await fixture(ctx);
  const signer = await ensureBackupSignerKey(f.env);
  const { bytesToBase64Url } = await import('../src/crypto/backup-v4/base64.js');
  await addTrustedBackupSignerKey(f.env, signer.keyId, bytesToBase64Url(signer.publicKey));
  assert.equal((await listTrustedBackupSignerKeys(f.env)).length, 1);

  // D1-write injection: a forged pin row with no MAC.
  f.sqlite.prepare(
    'INSERT INTO backup_trusted_signer_keys(key_id, public_key, created_at, mac) VALUES(?, ?, ?, ?)'
  ).run('b'.repeat(64), bytesToBase64Url(signer.publicKey), new Date().toISOString(), '');
  let pins = await listTrustedBackupSignerKeys(f.env);
  assert.equal(pins.length, 1, 'injected pin excluded');
  assert.equal(pins[0].keyId, signer.keyId);

  // Tampering with the real pin row invalidates it.
  f.sqlite.prepare('UPDATE backup_trusted_signer_keys SET created_at = ? WHERE key_id = ?')
    .run(new Date(Date.now() + 1000).toISOString(), signer.keyId);
  pins = await listTrustedBackupSignerKeys(f.env);
  assert.equal(pins.length, 0, 'tampered pin excluded');

  // Explicit re-pin rewrites the row with a valid MAC.
  await addTrustedBackupSignerKey(f.env, signer.keyId, bytesToBase64Url(signer.publicKey));
  pins = await listTrustedBackupSignerKeys(f.env);
  assert.equal(pins.length, 1, 're-pinned signer trusted again');
});
