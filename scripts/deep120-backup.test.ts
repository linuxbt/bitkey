import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  importBackupArchiveBytes,
  importRemoteBackupArchiveBytes,
  isRestoreQuiesceActive,
} from '../src/services/backup-import';
import {
  getDefaultBackupSettings,
  saveBackupSettings,
} from '../src/services/backup-config';
import { pruneRemoteBackupArchives, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import {
  createRemoteAttachmentLoader,
  executeConfiguredBackup,
  loadRemoteAttachmentIndex,
  saveRemoteAttachmentIndex,
} from '../src/handlers/backup';
import {
  ensureBackupSignerKey,
  getActiveBackupPublicKey,
  registerBackupPublicKey,
  retireBackupPublicKey,
} from '../src/services/backup-v4';
import { putBlobObject } from '../src/services/blob-store';
import { StorageService } from '../src/services/storage';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { BACKUP_SIGNATURE_SCHEME, buildAttachmentsDigestInput, signBackupDigest } from '../src/crypto/backup-signing';
import type { Env } from '../src/types';

// Regression tests for the deep120 backup/restore group (shard A):
// MH1 DO job lease loss aborts instead of silently continuing;
// MH2 promotion failure keeps trust anchors + staged blobs for re-run;
// 3   quiesce gate fails closed on D1 errors;
// 4   prune never orphan-deletes blobs of unregistered archives;
// 5   remote-restore attachment cache is byte-bounded;
// 6   remote attachment index is signed + size/entry capped;
// 7   in-flight backup revalidates key/destination before upload/prune;
// 8   legacy external blobs without manifest hash warn explicitly.

const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const count = (sqlite: DatabaseSync, table: string) =>
  (sqlite.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as any).n as number;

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
    JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
    ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join(''),
  } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const blobs = new Map<string, Uint8Array>();
  const blobControl = { failPromotionForKey: null as string | null };
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      if (blobControl.failPromotionForKey === key && value instanceof ReadableStream) {
        throw new Error('simulated promotion write failure');
      }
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
  return { sqlite, env, pair, blobs, blobControl };
}

async function plainArchiveWithAttachment(
  f: Awaited<ReturnType<typeof fixture>>
): Promise<Uint8Array> {
  const now = new Date().toISOString();
  const attachmentBytes = new TextEncoder().encode('hello-attachment');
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
  return zipSync(plainFiles);
}

test('MH1: lease loss throws instead of silently continuing', async () => {
  const store = new Map<string, any>();
  const storage: any = {
    get: async (key: string) => store.get(key),
    put: async (key: string, value: any) => { store.set(key, value); },
    delete: async (key: string) => { store.delete(key); },
  };
  storage.transaction = async (fn: any) => fn(storage);
  const state: any = { storage };
  const runner: any = new BackupTransferRunner(state, {} as Env);
  const token = await runner.acquireJob('manual:u1');
  assert.ok(token);
  runner.startJobHeartbeat(token);
  try {
    await runner.touchJob(token, true); // healthy renewal

    // Another run took over after expiry: renewal must abort the run.
    const current = store.get('backup.job.state.v1');
    store.set('backup.job.state.v1', { ...current, token: 'other-run' });
    await assert.rejects(runner.touchJob(token, true), /lease was lost/);
    // The recorded loss surfaces at the next (throttled) keepAlive too.
    await assert.rejects(runner.touchJob(token), /lease was lost/);
  } finally {
    runner.stopJobHeartbeat();
  }

  // Expired-but-unclaimed lease is also lost, never silently extended.
  const stale = store.get('backup.job.state.v1');
  store.set('backup.job.state.v1', { ...stale, expiresAtMs: Date.now() - 1 });
  const token2 = await runner.acquireJob('manual:u1');
  assert.ok(token2);
  const current2 = store.get('backup.job.state.v1');
  store.set('backup.job.state.v1', { ...current2, expiresAtMs: Date.now() - 1 });
  await assert.rejects(runner.touchJob(token2, true), /lease expired/);
});

test('MH2: promotion failure keeps trust anchors and staged blobs; re-run completes', async (ctx) => {
  const f = await fixture(ctx);
  const bytes = await plainArchiveWithAttachment(f);
  assert.equal(count(f.sqlite, 'backup_signer_key'), 1);

  f.blobControl.failPromotionForKey = 'c1/a1';
  await assert.rejects(
    importBackupArchiveBytes(bytes, f.env, 'u1', true),
    /promotion failed.*re-run the restore/s
  );
  // Anchors survive the failed promotion so the re-run can verify the
  // archive signature (previously cleared in the swap: re-run blocked).
  assert.equal(count(f.sqlite, 'backup_signer_key'), 1, 'signer kept after failed promotion');
  assert.ok(count(f.sqlite, 'backup_public_keys') >= 1, 'recovery key kept after failed promotion');
  const pending = f.sqlite.prepare('SELECT value FROM config WHERE key = ?')
    .get('restore.pending-promotion.v1') as any;
  assert.ok(pending?.value, 'pending promotion recorded');
  assert.ok(
    [...f.blobs.keys()].some((key) => key.startsWith('restore-staging/')),
    'staged blob kept for retrieval'
  );

  f.blobControl.failPromotionForKey = null;
  const result = await importBackupArchiveBytes(bytes, f.env, 'u1', true);
  assert.equal(result.result.imported.attachments, 1);
  assert.deepEqual(
    [...(f.blobs.get('c1/a1') || [])],
    [...new TextEncoder().encode('hello-attachment')],
    'attachment promoted on re-run'
  );
  // Only after successful promotion are the anchors cleared.
  assert.equal(count(f.sqlite, 'backup_signer_key'), 0, 'signer cleared after successful promotion');
  assert.equal(count(f.sqlite, 'backup_public_keys'), 0, 'recovery keys cleared after success');
  assert.deepEqual(
    [...f.blobs.keys()].filter((key) => key.startsWith('restore-staging/')),
    [],
    'staged copies cleaned up after success'
  );
});

test('3: quiesce gate fails closed on D1 errors, open only when uninitialized/expired', async () => {
  const dbWith = (impl: () => Promise<any>): any => ({
    prepare: () => ({ bind: () => ({ first: impl }) }),
  });
  assert.equal(
    await isRestoreQuiesceActive(dbWith(async () => { throw new Error('D1_ERROR: network'); })),
    true, 'transient D1 error fails closed');
  assert.equal(
    await isRestoreQuiesceActive(dbWith(async () => { throw new Error('no such table: config'); })),
    false, 'uninitialized instance has no restore running');
  assert.equal(
    await isRestoreQuiesceActive(dbWith(async () => null)),
    false, 'no lease row');
  assert.equal(
    await isRestoreQuiesceActive(dbWith(async () => ({ value: `tok:${Date.now() - 1000}` }))),
    false, 'expired lease');
  assert.equal(
    await isRestoreQuiesceActive(dbWith(async () => ({ value: `tok:${Date.now() + 60_000}` }))),
    true, 'active lease');
});

function webDavRecord() {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  return record;
}

test('4: prune does not orphan-delete blobs while an unregistered archive remains', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  const entry = (href: string, isDirectory: boolean, modified = 'Mon, 21 Dec 2026 03:00:00 GMT') =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + `<getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified>`
    + `</prop></propstat></response>`;
  const listings: Record<string, string> = {
    '/': [
      entry('/bitkey_backup_20261221_030000_abc12.zip', false),
      // Unregistered archive from a previous instance: its external blob
      // references are unknown, so c1/a-old must not be treated orphaned.
      entry('/bitkey_backup_20261201_030000_old99.zip', false, 'Tue, 01 Dec 2026 03:00:00 GMT'),
      entry('/attachments/', true),
    ].join(''),
    '/attachments': [entry('/attachments/c1/', true)].join(''),
    '/attachments/c1': [
      entry('/attachments/c1/a1', false),
      entry('/attachments/c1/a-old', false),
    ].join(''),
  };
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      const body = listings[pathname.replace(/\/$/, '') || '/'];
      if (body === undefined) return new Response(null, { status: 404 });
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      deleted.push(pathname.slice(1));
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  });
  let outcome: any = null;
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 5, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip',
    {
      archiveAttachmentRefs: new Map([
        ['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']],
      ]),
      registeredArchiveNames: new Set(['bitkey_backup_20261221_030000_abc12.zip']),
      onPruned: async (result) => { outcome = result; },
    }
  );
  assert.equal(pruned, 0);
  assert.deepEqual(deleted, [], 'no blob deleted while unregistered archive may reference it');
  assert.deepEqual(outcome.deletedAttachmentBlobNames, []);
});

test('5: remote attachment loader cache is byte-bounded and evicts on consume', async () => {
  const names = Array.from({ length: 10 }, (_, i) => `c${i}/a${i}`);
  const sizes = new Map(names.map((name) => [name, 40]));
  const batchCalls: string[][] = [];
  const loader = createRemoteAttachmentLoader({
    blobNames: names,
    blobSizes: sizes,
    maxCachedBytes: 100,
    batchSize: 10,
    downloadBatch: async (batchNames) => {
      batchCalls.push([...batchNames]);
      return new Map(batchNames.map((name) => [name, new Uint8Array(40)]));
    },
    downloadSingle: async () => new Uint8Array(40),
  });
  for (const name of names) {
    const bytes = await loader.loadAttachment(name);
    assert.equal(bytes?.byteLength, 40);
    assert.ok(loader.cachedBytes() <= 100, `cache bounded, got ${loader.cachedBytes()}`);
  }
  assert.equal(loader.cachedBytes(), 0, 'consumed blobs evicted, nothing retained');
  assert.ok(batchCalls.every((call) => call.length <= 3), 'prefetch limited by byte budget');

  // Batch failure falls back to the single requested blob only.
  const singles: string[] = [];
  const fallbackLoader = createRemoteAttachmentLoader({
    blobNames: names,
    blobSizes: sizes,
    maxCachedBytes: 100,
    downloadBatch: async () => { throw new Error('batch truncated'); },
    downloadSingle: async (name) => { singles.push(name); return new Uint8Array(40); },
  });
  await fallbackLoader.loadAttachment(names[0]);
  await fallbackLoader.loadAttachment(names[1]);
  assert.deepEqual(singles, [names[0], names[1]], 'fallback downloads one blob at a time');
  assert.equal(fallbackLoader.cachedBytes(), 0);
});

test('6: attachment index signature verified; tampered/unsigned untrusted; caps enforced', async (ctx) => {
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

  const absent = await loadRemoteAttachmentIndex(session, f.env);
  assert.equal(absent.present, false);
  assert.equal(absent.authenticated, true, 'confirmed-absent index is trusted-empty');

  const index: any = {
    blobs: new Map([['c1/a1', { sizeBytes: 10, sha256Hex: 'a'.repeat(64) }]]),
    archives: new Map([['bitkey_backup_x.zip', ['c1/a1']]]),
    present: false,
    authenticated: true,
  };
  await saveRemoteAttachmentIndex(session, index, f.env);
  const loaded = await loadRemoteAttachmentIndex(session, f.env);
  assert.equal(loaded.present, true);
  assert.equal(loaded.authenticated, true, 'signed index verifies');
  assert.equal(loaded.blobs.get('c1/a1')?.sizeBytes, 10);

  // Tamper: claim a different size/hash so sync would skip the upload.
  const payload = JSON.parse(new TextDecoder().decode(stored!));
  payload.blobs['c1/a1'].sha256Hex = 'b'.repeat(64);
  stored = new TextEncoder().encode(JSON.stringify(payload));
  const tampered = await loadRemoteAttachmentIndex(session, f.env);
  assert.equal(tampered.authenticated, false, 'tampered index is not trusted');

  // Legacy unsigned index: parses but is not trusted.
  delete payload.signature;
  stored = new TextEncoder().encode(JSON.stringify(payload));
  const legacy = await loadRemoteAttachmentIndex(session, f.env);
  assert.equal(legacy.authenticated, false, 'unsigned legacy index is not trusted');

  // Size cap.
  stored = new Uint8Array(16 * 1024 * 1024 + 1).fill(0x20);
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env), /exceeds size limit/);

  // Entry-count cap.
  const manyBlobs: Record<string, unknown> = {};
  for (let i = 0; i < 50_001; i += 1) manyBlobs[`c${i}/a${i}`] = { sizeBytes: 1 };
  stored = new TextEncoder().encode(JSON.stringify({ version: 1, blobs: manyBlobs, archives: {} }));
  await assert.rejects(loadRemoteAttachmentIndex(session, f.env), /too many blob entries/);
});

test('7: retiring the recovery key mid-run aborts before upload', async (ctx) => {
  const f = await fixture(ctx);
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  f.env.BACKUP_ALLOWED_HOSTS = 'backup.example.test';
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const settings = getDefaultBackupSettings('UTC');
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  destination.includeAttachments = false;
  settings.destinations = [destination];
  await saveBackupSettings(storage, f.env, settings);

  const fetchCalls: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    fetchCalls.push(String(init.method || 'GET'));
    return new Response(null, { status: 500 });
  });

  const activeKey = await getActiveBackupPublicKey(f.env);
  assert.ok(activeKey);
  let keepAliveCalls = 0;
  await assert.rejects(
    executeConfiguredBackup(f.env, storage, 'u1', 'manual', destination.id, async () => {
      keepAliveCalls += 1;
      // 4th keepAlive is the checkpoint right before the pre-sync
      // revalidation, i.e. after the archive was built/encrypted.
      if (keepAliveCalls === 4) {
        await retireBackupPublicKey(f.env, activeKey!.keyId, 'u1');
      }
    }),
    /retired or replaced during the run/
  );
  assert.deepEqual(fetchCalls, [], 'nothing uploaded after key retirement');
});

test('7b: changing the destination mid-run aborts before upload', async (ctx) => {
  const f = await fixture(ctx);
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  f.env.BACKUP_ALLOWED_HOSTS = 'backup.example.test';
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const settings = getDefaultBackupSettings('UTC');
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  destination.includeAttachments = false;
  settings.destinations = [destination];
  await saveBackupSettings(storage, f.env, settings);

  const fetchCalls: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    fetchCalls.push(String(init.method || 'GET'));
    return new Response(null, { status: 500 });
  });

  let keepAliveCalls = 0;
  await assert.rejects(
    executeConfiguredBackup(f.env, storage, 'u1', 'manual', destination.id, async () => {
      keepAliveCalls += 1;
      if (keepAliveCalls === 4) {
        const changed = getDefaultBackupSettings('UTC');
        const moved = createBackupDestinationRecord('webdav', 0);
        moved.id = destination.id;
        moved.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: 'elsewhere' };
        moved.includeAttachments = false;
        changed.destinations = [moved];
        await saveBackupSettings(storage, f.env, changed);
      }
    }),
    /destination was changed during the run/
  );
  assert.deepEqual(fetchCalls, [], 'nothing uploaded to the old destination');
});

test('8: legacy external blob without manifest hash restores with explicit warning', async (ctx) => {
  const f = await fixture(ctx);
  const plain = await plainArchiveWithAttachment(f);
  const files = unzipSync(plain);
  const manifest = JSON.parse(new TextDecoder().decode(files['manifest.json']));
  assert.ok(manifest.attachmentBlobs[0].sha256Hex, 'fixture archive carries the hash');
  // Simulate a legacy archive: no blob hash in the (re-signed) manifest,
  // attachment external instead of inline.
  delete manifest.attachmentBlobs[0].sha256Hex;
  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest, null, 2));
  const signature = JSON.parse(new TextDecoder().decode(files['signature.json']));
  const signer = await ensureBackupSignerKey(f.env);
  const signedFields = {
    keyId: signature.signedFields.keyId,
    signerKeyId: signer.keyId,
    exportedAt: signature.signedFields.exportedAt,
    dbJsonHash: sha256Hex(files['db.json']),
    archiveManifestHash: sha256Hex(manifestBytes),
    attachmentsHash: sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput([]))),
  };
  const legacyArchive = zipSync({
    'manifest.json': manifestBytes,
    'db.json': files['db.json'],
    'signature.json': new TextEncoder().encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME,
      alg: signer.alg,
      signerKeyId: signer.keyId,
      signature: signBackupDigest(signer.privateKey, signedFields, signer.alg),
      signedFields,
    }, null, 2)),
  });

  const result = await importRemoteBackupArchiveBytes(
    legacyArchive, f.env, 'u1', true,
    { loadAttachment: async () => new TextEncoder().encode('hello-attachment') }
  );
  assert.equal(result.result.imported.attachments, 1);
  assert.ok(
    result.result.warnings?.some((warning) => /size-only verification/.test(warning)),
    `legacy downgrade warned explicitly, got ${JSON.stringify(result.result.warnings)}`
  );
});
