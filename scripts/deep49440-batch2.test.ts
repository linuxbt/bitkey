import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync } from 'fflate';
import { manifestIntegrityWarnings } from './bitkey-recovery';
import {
  rebuildRemoteArchiveRegistry,
  remoteInspectManifestWarnings,
} from '../src/handlers/backup';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  importBackupArchiveBytes,
  importRemoteBackupArchiveBytes,
} from '../src/services/backup-import';
import { putBlobObject } from '../src/services/blob-store';
import {
  ensureBackupSignerKey,
  registerBackupPublicKey,
} from '../src/services/backup-v4';
import {
  buildAttachmentsDigestInput,
  signBackupDigest,
} from '../src/crypto/backup-signing';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { decryptBackup, exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

// deep49440 batch 2 (backup server / CLI):
// C1 inspect + CLI completeness warnings for attachment-less and
// invalid-skip archives, structured includesAttachments field;
// C2 registry rebuild blobName/size validation; C3 claimed-row
// declared-size type check; C4 staged/orphan delete failures in
// postPromotionWarnings; C5 inline-attachment storage-kind/KV
// precheck by byteLength in the remote prepare.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = new TextEncoder();
const dec = new TextDecoder();
const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

function sqliteDb(sqlite: DatabaseSync): any {
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/^\s*SELECT\b/i.test(sql) || /RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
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
  return db;
}

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64url'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as unknown as Env;
  const blobs = new Map<string, Uint8Array>();
  const deleteHook: { fail: ((key: string) => boolean) | null } = { fail: null };
  (env as any).ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? {
          value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength),
          metadata: { size: value.byteLength },
        }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      blobs.set(key, value instanceof ReadableStream
        ? new Uint8Array(await new Response(value).arrayBuffer())
        : new Uint8Array(value));
    },
    delete: async (key: string) => {
      if (deleteHook.fail?.(key)) throw new Error(`delete refused: ${key}`);
      blobs.delete(key);
    },
  };
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(env,
    (await exportPublicKey({
      publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
    })).json, 'u1');
  return { sqlite, env, pair, blobs, deleteHook, now };
}

function seedCipher(sqlite: DatabaseSync, now: string, cipherId = 'c1') {
  sqlite.prepare(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
     VALUES (?,'u1',1,'login','',0,'{}',0,'7.AA==',?,?)`
  ).run(cipherId, now, now);
}

async function plainArchiveBytes(
  f: Awaited<ReturnType<typeof fixture>>,
  includeAttachments: boolean
): Promise<Uint8Array> {
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments });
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

// ---- C1 ----

const manifest = (overrides: Record<string, unknown>) => ({
  formatVersion: 4, exportedAt: '2026-12-26T00:00:00.000Z', appVersion: 'test',
  storageKind: null, tableCounts: {}, includes: { attachments: true },
  blobSummary: { attachmentFiles: 0, totalBytes: 0, largestObjectBytes: 0 },
  innerEncryption: 'xaes-256-gcm-v1',
  ...overrides,
} as any);

test('C1 inspect warns on attachment-less export, explicit false only', () => {
  const warnings = remoteInspectManifestWarnings(
    manifest({ includes: { attachments: false } }), false);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /^Unverified manifest: This backup was exported without attachments/);
  const verified = remoteInspectManifestWarnings(
    manifest({ includes: { attachments: false } }), true);
  assert.match(verified[0], /^This backup was exported without attachments/);
  // Missing/malformed includes invents nothing.
  assert.deepEqual(remoteInspectManifestWarnings(manifest({ includes: undefined }), true), []);
  assert.deepEqual(remoteInspectManifestWarnings(
    manifest({ includes: { attachments: 'no' } }), true), []);
  // All four completeness warnings coexist, bounded.
  const all = remoteInspectManifestWarnings(manifest({
    includes: { attachments: false },
    skippedPendingAttachments: 1,
    skippedInvalidAttachments: 2,
    innerEncryption: undefined,
  }), true);
  assert.equal(all.length, 4);
  assert.ok(all.every((warning) => warning.length <= 512));
});

test('C1 inspect response carries structured includesAttachments', () => {
  const src = read('src/handlers/backup.ts');
  const handler = src.slice(src.indexOf('handleInspectAdminRemoteBackup'));
  assert.match(handler,
    /includesAttachments: typeof archiveManifest\?\.includes\?\.attachments === 'boolean'/);
});

test('C1 CLI warns on invalid skips and attachment-less export', () => {
  // Structured count fallback (legacy archive without warning text).
  const fromCount = manifestIntegrityWarnings(
    { skippedInvalidAttachments: 3, includes: { attachments: false } }, true);
  assert.equal(fromCount.length, 2);
  assert.match(fromCount[0], /^3 attachment\(s\) with an invalid id\/blob segment were skipped/);
  assert.match(fromCount[1], /^This backup was exported without attachments/);
  // Manifest warning text preferred when present.
  const invalidText = '2 attachment(s) with an invalid id/blob segment were skipped; '
    + 'this backup does not contain them';
  assert.deepEqual(
    manifestIntegrityWarnings(
      { sizeWarnings: [invalidText], skippedInvalidAttachments: 2 }, true),
    [invalidText]);
  // Malformed values invent nothing; complete archive stays silent.
  assert.deepEqual(manifestIntegrityWarnings(
    { skippedInvalidAttachments: '3', includes: { attachments: 'no' } }, true), []);
  assert.deepEqual(manifestIntegrityWarnings(
    { skippedInvalidAttachments: 0, includes: { attachments: true } }, true), []);
});

// ---- C2 ----

test('C2 registry rebuild skips + negative-caches malformed blob entries', async (ctx) => {
  const f = await fixture(ctx);
  seedCipher(f.sqlite, f.now);
  const attachmentBytes = enc.encode('hello-attachment');
  f.sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
     VALUES ('a1','c1','a.bin',?,'16','7.AA==',0)`
  ).run(attachmentBytes.byteLength);
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const archive = await buildBackupArchive(
    f.env, new Date('2026-12-20T03:00:00.000Z'), { includeAttachments: true });
  const files = unzipSync(archive.bytes);
  const baseManifest = JSON.parse(dec.decode(files['manifest.json']));
  const baseSignature = JSON.parse(dec.decode(files['signature.json']));

  // Re-sign a mutated manifest with the instance signer, so only
  // the blob-entry validation (not signature failure) can refuse it.
  const resign = async (mutate: (m: any) => void): Promise<Uint8Array> => {
    const mutated = JSON.parse(JSON.stringify(baseManifest));
    mutate(mutated);
    const manifestBytes = enc.encode(JSON.stringify(mutated, null, 2));
    const entries = (mutated.attachmentBlobs || [])
      .filter((blob: any) => blob && typeof blob.blobName === 'string' && blob.sha256Hex)
      .map((blob: any) => ({
        name: `attachments/${blob.blobName}.bin`, sha256Hex: blob.sha256Hex,
      }));
    const signedFields = {
      ...baseSignature.signedFields,
      archiveManifestHash: sha256Hex(manifestBytes),
      attachmentsHash: sha256Hex(enc.encode(buildAttachmentsDigestInput(entries))),
    };
    const signer = await ensureBackupSignerKey(f.env);
    let signature: string;
    try {
      signature = signBackupDigest(signer.privateKey, signedFields, signer.alg);
    } finally {
      signer.privateKey.fill(0);
    }
    return zipSync({
      'manifest.json': manifestBytes,
      'signature.json': enc.encode(JSON.stringify({
        scheme: baseSignature.scheme, alg: signer.alg,
        signerKeyId: signer.keyId, signature, signedFields,
      }, null, 2)),
      'db.enc': files['db.enc'],
    });
  };

  const runRebuild = async (bytes: Uint8Array) => {
    const fileName = 'bitkey_backup_variant.zip';
    const session: any = {
      list: async () => ({
        items: [{
          name: fileName, path: fileName, isDirectory: false,
          size: bytes.byteLength, modifiedAt: null,
        }],
      }),
      download: async () => ({
        provider: 'webdav', remotePath: fileName, fileName,
        contentType: 'application/zip', bytes,
      }),
    };
    const index: any = {
      blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
      rebuildFailures: new Map(),
      destinationBinding: '', generation: 0, present: false, authenticated: true,
    };
    const result = await rebuildRemoteArchiveRegistry(session, f.env, index);
    return { result, index, fileName };
  };

  const variants: Array<[string, (m: any) => void]> = [
    ['size above 2^31', (m) => { m.attachmentBlobs[0].sizeBytes = 2 ** 31 + 1; }],
    ['missing size', (m) => { delete m.attachmentBlobs[0].sizeBytes; }],
    ['unsafe blobName', (m) => { m.attachmentBlobs[0].blobName = 'bad name/a1'; }],
    ['empty blobName', (m) => { m.attachmentBlobs[0].blobName = ''; }],
    ['conflicting duplicate', (m) => {
      m.attachmentBlobs.push({ ...m.attachmentBlobs[0], sizeBytes: 99 });
    }],
  ];
  for (const [label, mutate] of variants) {
    const { result, index, fileName } = await runRebuild(await resign(mutate));
    assert.deepEqual(result.registered, [], label);
    assert.deepEqual(result.skipped, [fileName], label);
    assert.equal(index.archives.has(fileName), false, label);
    assert.equal(index.rebuildFailures.has(fileName), true, `${label} negative-cached`);
    assert.equal(index.blobs.size, 0, `${label} blob entries not committed`);
  }

  // Control: the genuine archive (and an identical duplicate entry)
  // still registers.
  const genuine = await runRebuild(archive.bytes);
  assert.deepEqual(genuine.result.registered, [genuine.fileName]);
  const dup = await runRebuild(await resign((m) => {
    m.attachmentBlobs.push({ ...m.attachmentBlobs[0] });
  }));
  assert.deepEqual(dup.result.registered, [dup.fileName]);
  assert.deepEqual(dup.index.archives.get(dup.fileName), ['c1/a1']);
});

// ---- C3 ----

test('C3 claimed rows with non-integer declared size count invalid, never promote', async (ctx) => {
  const f = await fixture(ctx);
  seedCipher(f.sqlite, f.now);
  // Legacy/corrupt rows predate the quota trigger; drop it to seed them.
  f.sqlite.exec('DROP TRIGGER quota_attachments_insert');
  // a1: text size coerced to 0 by Number() and matched the empty
  // blob before the fix; a2 fractional; a3 negative. All claimed (2).
  f.sqlite.exec(`INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since)
    VALUES ('a1','c1','text.bin','abc','0 B',NULL,2,${Date.now()}),
           ('a2','c1','frac.bin',1.5,'1 B',NULL,2,${Date.now()}),
           ('a3','c1','neg.bin',-5,'-5 B',NULL,2,${Date.now()});`);
  f.blobs.set('c1/a1', new Uint8Array(0));
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });
  assert.equal(archive.manifest.skippedInvalidAttachments, 3);
  assert.equal(archive.manifest.skippedPendingAttachments, 0);
  assert.equal((archive.manifest.attachmentBlobs || []).length, 0);
  const row = f.sqlite.prepare(
    "SELECT upload_pending FROM attachments WHERE id = 'a1'").get() as any;
  assert.equal(row.upload_pending, 2, 'invalid claimed row not promoted');
});

// ---- C4 ----

test('C4 staged/orphan delete failures surface in restore warnings', async (ctx) => {
  const f = await fixture(ctx);
  seedCipher(f.sqlite, f.now);
  const attachmentBytes = enc.encode('hello-attachment');
  f.sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
     VALUES ('a1','c1','a.bin',?,'16','7.AA==',0)`
  ).run(attachmentBytes.byteLength);
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const plain = await plainArchiveBytes(f, true);

  // Pre-restore orphan: a live attachment the archive does not carry.
  seedCipher(f.sqlite, f.now, 'c9');
  f.sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
     VALUES ('a9','c9','old.bin',3,'3 B','7.AA==',0)`
  ).run();
  f.blobs.set('c9/a9', enc.encode('old'));

  f.deleteHook.fail = (key) => key.startsWith('restore-staging/') || key === 'c9/a9';
  const { result } = await importBackupArchiveBytes(plain, f.env, 'u1', true);
  const warnings = (result.warnings || []).join('\n');
  assert.match(warnings, /1 staged attachment blob\(s\) could not be deleted/);
  assert.match(warnings, /1 orphaned pre-restore blob\(s\) could not be deleted/);
  assert.equal(result.imported.attachments, 1, 'restore itself completed');
});

test('C4 both restore paths collect delete failures (source guard)', () => {
  const src = read('src/services/backup-import.ts');
  assert.equal(src.split('staged attachment blob(s) ').length - 1, 2);
  assert.equal(src.split('orphaned pre-restore ').length - 1, 2);
  assert.equal(src.split('cleanupOrphanedBlobFiles(\n          env, previousBlobKeys, nextBlobKeys, quiesce)')
    .length - 1, 2);
  // deleteStagedBlobs no longer swallows per-blob errors.
  const helper = src.slice(src.indexOf('async function deleteStagedBlobs'));
  assert.match(helper.slice(0, 900), /failures \+= 1/);
});

// ---- C5 ----

test('C5 remote prepare prechecks inline KV-oversized attachment by byteLength', async (ctx) => {
  const f = await fixture(ctx);
  seedCipher(f.sqlite, f.now);
  const big = new Uint8Array(25 * 1024 * 1024 + 1).fill(7);
  f.sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
     VALUES ('a1','c1','big.bin',?,'25 MB','7.AA==',0)`
  ).run(big.byteLength);
  f.blobs.set('c1/a1', big);
  const plain = await plainArchiveBytes(f, true);
  // Remote restore onto the same KV-backed instance: the inline
  // blob is over the KV object cap, so prepare must count the skip
  // instead of keeping the row to fail at staging.
  const { result } = await importRemoteBackupArchiveBytes(
    plain, f.env, 'u1', true, { loadAttachment: async () => null });
  assert.equal(result.imported.attachments, 0);
  assert.equal(result.skipped.attachments, 1);
  assert.equal(result.skipped.items[0].path, 'attachments/c1/a1.bin');
  assert.equal(result.skipped.items[0].sizeBytes, big.byteLength);
});

test('C5 inline precheck covers storage-less target (source guard)', () => {
  const src = read('src/services/backup-import.ts');
  const prepare = src.slice(src.indexOf('async function prepareRemoteAttachmentPayload'));
  const block = prepare.slice(0, prepare.indexOf('if (!ref)'));
  assert.match(block, /storageKind === null/);
  assert.match(block, /inlineBytes\.byteLength > KV_MAX_OBJECT_BYTES/);
  assert.match(block, /sizeBytes: inlineBytes\.byteLength/);
});
