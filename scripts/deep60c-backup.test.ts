import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import {
  importBackupArchiveBytes,
  importRemoteBackupArchiveBytes,
  isRestoreQuiesceActive,
  RESTORE_QUIESCE_CONFIG_KEY,
} from '../src/services/backup-import';
import { getDefaultBackupSettings, normalizeBackupSettingsInput } from '../src/services/backup-config';
import { pruneRemoteBackupArchives, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { verifyUploadedBackupArchive } from '../src/handlers/backup';
import { addTrustedBackupSignerKey, registerBackupPublicKey } from '../src/services/backup-v4';
import { putBlobObject } from '../src/services/blob-store';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

// Regression tests for the deep60c backup-integrity group:
// 1. manifest attachment SHA-256 is serialized into the archive (external
//    blobs are hash-verified, not just size-checked; old archives without
//    the hash stay importable, malformed hashes fail closed);
// 2. uploaded archives are read back and full-hash verified before
//    retention pruning may delete older backups;
// 3. whole-instance restore clears live backup trust anchors
//    (signer / pinned signers / recovery public keys);
// 4. the quiesce lease is refreshed across the table swap so promotion
//    never runs after the write gate expired;
// 5. retention pruning reclaims orphaned remote attachment blobs, but
//    only when every retained archive's references are known;
// 6. S3 rootPath / WebDAV remotePath reject '.' and '..' segments.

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
          if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values); return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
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
  return { sqlite, env, pair };
}

async function plainArchive(
  f: Awaited<ReturnType<typeof fixture>>,
  date: Date
): Promise<Uint8Array> {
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
  return zipSync(plainFiles);
}

test('1. manifest in the archive carries attachment SHA-256 bound by the signature', async (ctx) => {
  const f = await fixture(ctx);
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
  const manifest = JSON.parse(new TextDecoder().decode(files['manifest.json']));
  assert.equal(manifest.attachmentBlobs.length, 1);
  assert.equal(
    manifest.attachmentBlobs[0].sha256Hex,
    sha256Hex(attachmentBytes),
    'serialized manifest (not just the in-memory object) carries the blob hash'
  );
  const signature = JSON.parse(new TextDecoder().decode(files['signature.json']));
  assert.equal(signature.signedFields.archiveManifestHash, sha256Hex(files['manifest.json']));
});

test('1b. old archive without blob hash parses; malformed hash fails closed', async (ctx) => {
  const f = await fixture(ctx);
  const encoder = new TextEncoder();
  const build = (sha256HexValue?: string) => zipSync({
    'manifest.json': encoder.encode(JSON.stringify({
      formatVersion: 4,
      exportedAt: new Date().toISOString(),
      attachmentBlobs: [{
        cipherId: 'c1', attachmentId: 'a1', blobName: 'c1/a1', sizeBytes: 3,
        ...(sha256HexValue === undefined ? {} : { sha256Hex: sha256HexValue }),
      }],
    })),
    'db.json': encoder.encode(JSON.stringify({
      config: [], users: [], domain_settings: [], user_revisions: [],
      folders: [], ciphers: [{ id: 'c1', user_id: 'u1' }],
      attachments: [{ id: 'a1', cipher_id: 'c1', size: 3 }],
      webauthn_credentials: [],
    })),
  });

  // Legacy archive: no hash recorded, external blob allowed by size only.
  const parsed = await parseBackupArchive(build(), f.env, { allowExternalAttachmentBlobs: true });
  assert.equal(parsed.payload.manifest.attachmentBlobs?.[0].sha256Hex, undefined);

  // Present-but-malformed hash must not silently downgrade to size-only.
  await assert.rejects(
    importRemoteBackupArchiveBytes(
      build('not-a-hash'), f.env, 'u1', true,
      { loadAttachment: async () => new Uint8Array([1, 2, 3]) }
    ),
    /Backup archive contains invalid JSON metadata/
  );
});

test('2. upload read-back verification compares full hash, not stat size', async () => {
  const bytes = new TextEncoder().encode('archive-bytes');
  const archive = { bytes, fileName: 'bitkey_backup_x.zip', manifest: {} } as any;
  const sessionWith = (remoteBytes: Uint8Array) => ({
    // Stat claims the size matches; that alone must never be enough.
    stat: async () => ({ size: bytes.byteLength }),
    download: async () => ({ bytes: remoteBytes }),
  }) as any;

  assert.equal(await verifyUploadedBackupArchive(sessionWith(bytes), archive), 'download');
  const sameSizeTampered = new TextEncoder().encode('archive-byteX');
  await assert.rejects(
    verifyUploadedBackupArchive(sessionWith(sameSizeTampered), archive),
    /checksum verification failed/
  );
  await assert.rejects(
    verifyUploadedBackupArchive(sessionWith(bytes.slice(0, 4)), archive),
    /size verification failed/
  );
});

test('3+4. restore clears trust anchors and quiesce survives a stale shadow lease', async (ctx) => {
  const f = await fixture(ctx);
  const bytes = await plainArchive(f, new Date());

  // Live trust anchors set after the archive was taken.
  const signer = f.sqlite.prepare('SELECT key_id, public_key FROM backup_signer_key').get() as any;
  assert.ok(signer?.key_id, 'export created a signer');
  await addTrustedBackupSignerKey(f.env, signer.key_id, signer.public_key);
  const slhSigner = f.sqlite.prepare('SELECT key_id, public_key FROM backup_signer_slh_key').get() as any;
  assert.ok(slhSigner?.key_id, 'export created the SLH leg');
  await addTrustedBackupSignerKey(f.env, slhSigner.key_id, slhSigner.public_key);
  assert.equal(count(f.sqlite, 'backup_signer_key'), 1);
  assert.equal(count(f.sqlite, 'backup_signer_slh_key'), 1);
  assert.equal(count(f.sqlite, 'backup_trusted_signer_keys'), 2);
  assert.ok(count(f.sqlite, 'backup_public_keys') >= 1);

  const result = await importBackupArchiveBytes(bytes, f.env, 'u1', true, async (event) => {
    if (event.step !== 'local_restore_files') return;
    // Simulate staging that outlived the shadow lease window: the shadow
    // config row was written at prepare time with an expiry now past,
    // while the live lease is still valid. The swap must refresh the
    // shadow row, or the post-swap renewal/promotion gate would be dead.
    const live = f.sqlite.prepare('SELECT value FROM config WHERE key = ?')
      .get(RESTORE_QUIESCE_CONFIG_KEY) as any;
    const token = String(live.value).split(':')[0];
    f.sqlite.prepare('UPDATE config__restore SET value = ? WHERE key = ?')
      .run(`${token}:1`, RESTORE_QUIESCE_CONFIG_KEY);
  });
  assert.equal(result.result.imported.users, 1);
  assert.equal(count(f.sqlite, 'backup_signer_key'), 0, 'signer cleared by restore');
  assert.equal(count(f.sqlite, 'backup_signer_slh_key'), 0, 'SLH signer cleared by restore');
  assert.equal(count(f.sqlite, 'backup_trusted_signer_keys'), 0, 'pinned signers cleared by restore');
  assert.equal(count(f.sqlite, 'backup_public_keys'), 0, 'recovery public keys cleared by restore');
  assert.equal(await isRestoreQuiesceActive(f.env.DB), false, 'quiesce released after restore');
});

function webDavRecord() {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  return record;
}

function mockWebDavTree(ctx: test.TestContext, deleted: string[]) {
  const entry = (href: string, isDirectory: boolean, modified = 'Mon, 21 Dec 2026 03:00:00 GMT') =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + `<getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified>`
    + `</prop></propstat></response>`;
  const listings: Record<string, string> = {
    '/': [
      entry('/bitkey_backup_20261221_030000_abc12.zip', false, 'Mon, 21 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261220_030000_def34.zip', false, 'Sun, 20 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261219_030000_98765.zip', false, 'Sat, 19 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261218_030000_anc00.zip', false, 'Fri, 18 Dec 2026 03:00:00 GMT'),
      entry('/attachments/', true),
    ].join(''),
    '/attachments': [
      entry('/attachments/.nodewarden-attachment-index.v1.json', false),
      entry('/attachments/c1/', true),
      entry('/attachments/c2/', true),
    ].join(''),
    '/attachments/c1': [
      entry('/attachments/c1/a1', false),
      entry('/attachments/c1/a-old', false),
    ].join(''),
    '/attachments/c2': [
      entry('/attachments/c2/a2', false),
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
    if (init.method === 'HEAD') {
      return deleted.includes(pathname.slice(1))
        ? new Response(null, { status: 404 })
        : new Response(null, { status: 200, headers: { 'Content-Length': '10' } });
    }
    return new Response(null, { status: 405 });
  });
}

test('5. retention pruning deletes orphaned remote attachment blobs', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  mockWebDavTree(ctx, deleted);
  let outcome: any = null;
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 2, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip',
    {
      archiveAttachmentRefs: new Map([
        ['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']],
        ['bitkey_backup_20261220_030000_def34.zip', ['c1/a1']],
        ['bitkey_backup_20261219_030000_98765.zip', ['c1/a-old', 'c2/a2']],
        // Grandfather anchor (oldest): retained on top of retention 2.
        ['bitkey_backup_20261218_030000_anc00.zip', []],
      ]),
      onPruned: async (result) => { outcome = result; },
    }
  );
  assert.equal(pruned, 1);
  assert.deepEqual(deleted.sort(), [
    'attachments/c1/a-old',
    'attachments/c2/a2',
    'bitkey_backup_20261219_030000_98765.zip',
  ], 'orphan blobs of the pruned archive are deleted; referenced blob and index stay');
  assert.deepEqual(outcome.deletedAttachmentBlobNames.sort(), ['c1/a-old', 'c2/a2']);
  assert.equal(outcome.attachmentPruneError, null);
});

test('5b. blob pruning is skipped when a retained archive references are unknown', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  mockWebDavTree(ctx, deleted);
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 2, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip',
    {
      // Retained 20261220 archive predates reference tracking: its blobs
      // are unknown, so no blob may be deleted.
      archiveAttachmentRefs: new Map([
        ['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']],
      ]),
    }
  );
  assert.equal(pruned, 1, 'archive pruning still runs');
  assert.deepEqual(deleted, ['bitkey_backup_20261219_030000_98765.zip']);
});

test('6. S3 rootPath and WebDAV remotePath reject dot segments', () => {
  const s3 = (rootPath: string) => ({
    destinations: [{
      id: 'dest-1', name: 'S3', type: 's3', includeAttachments: false,
      destination: {
        endpoint: 'https://s3.example.com', bucket: 'bucket',
        addressingStyle: 'path-style', region: 'auto',
        accessKeyId: 'ak', secretAccessKey: 'sk', rootPath,
      },
      schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    }],
  }) as never;
  for (const bad of ['..', '../escape', 'a/../../b', 'a/./b', '%2e%2e/x', 'a\\..\\b', '.']) {
    assert.throws(
      () => normalizeBackupSettingsInput(s3(bad), getDefaultBackupSettings(), 's3.example.com'),
      /S3 root path must not contain/,
      `rootPath ${bad} rejected`
    );
  }
  const ok = normalizeBackupSettingsInput(s3('bitkey/backups'), getDefaultBackupSettings(), 's3.example.com');
  assert.equal((ok.destinations[0].destination as { rootPath: string }).rootPath, 'bitkey/backups');

  const webdav = {
    destinations: [{
      id: 'dest-2', name: 'DAV', type: 'webdav', includeAttachments: false,
      destination: {
        baseUrl: 'https://dav.example.com', username: 'user', password: 'pw',
        remotePath: 'backups/../escape',
      },
      schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    }],
  } as never;
  assert.throws(
    () => normalizeBackupSettingsInput(webdav, getDefaultBackupSettings(), 'dav.example.com'),
    /WebDAV remote path must not contain/
  );
});
