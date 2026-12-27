import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive } from '../src/services/backup-archive';
import { getDefaultBackupSettings, saveBackupSettings } from '../src/services/backup-config';
import { setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import {
  backupDestinationBindingIdentity,
  backupDestinationIdentity,
  rebuildRemoteArchiveRegistry,
} from '../src/handlers/backup';
import {
  ensureBackupSignerKey,
  getActiveBackupPublicKey,
  readExistingSignerPublicKey,
  registerBackupPublicKey,
  retireBackupPublicKey,
} from '../src/services/backup-v4';
import { putBlobObject } from '../src/services/blob-store';
import { StorageService } from '../src/services/storage';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import { runScheduledWorkChain } from '../src/index';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { generateBackupSignerKey } from '../src/crypto/backup-signing.js';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import type { Env } from '../src/types';

// deep480 group A (backup trust anchors) regressions:
// 1  recovery public key + own signer rows are MAC-authenticated;
//    D1 tampering is refused, legacy rows upgrade only via proof
//    (recovery: re-register same key; signer: sealed-pair proof).
// 2  archive registry rebuilds from signed archives after index
//    loss; credential rotation no longer invalidates the index
//    binding, so retention pruning recovers instead of dying.
// 3  external blob sync-skip content-hash-verifies and uploads are
//    read-back verified; same-size corruption re-uploads / fails.
// 4  cron backup and purges are serialized, purges hold the backup
//    job lease (no cross-tick purge during a backup).

const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const enc = new TextEncoder();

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
  const publicKeyJson = (await exportPublicKey({
    publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
  })).json;
  const registered = await registerBackupPublicKey(env, publicKeyJson, 'u1');
  return { sqlite, env, pair, blobs, publicKeyJson, registered };
}

test('1a: recovery public key row MAC — tamper refused, legacy re-register authenticates', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, f.registered.keyId);
  const macRow = f.sqlite.prepare('SELECT mac FROM backup_public_keys').get() as any;
  assert.match(String(macRow.mac), /^[0-9a-f]{64}$/, 'row carries a MAC');

  // D1 write swaps the recipient material: refused, never used.
  const attacker = await generateHybridKeyPair();
  f.sqlite.prepare('UPDATE backup_public_keys SET public_key = ?, ecdh_public_key = ?')
    .run(bytesToBase64Url(attacker.mlkemPublicKey), bytesToBase64Url(attacker.ecdhPublicKey));
  await assert.rejects(getActiveBackupPublicKey(f.env), /not authenticated/);
  // Re-registering the genuine key cannot authenticate swapped material.
  await assert.rejects(
    registerBackupPublicKey(f.env, f.publicKeyJson, 'u1'), /different key material/);
  // Escape hatch: retire the swapped row, then register the genuine key.
  await retireBackupPublicKey(f.env, f.registered.keyId, 'u1');
  const restored = await registerBackupPublicKey(f.env, f.publicKeyJson, 'u1');
  assert.equal(restored.keyId, f.registered.keyId);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, f.registered.keyId);

  // Legacy pre-MAC row: refused until the same key is re-registered
  // (handler adds step-up + PoP), which authenticates it in place.
  f.sqlite.prepare("UPDATE backup_public_keys SET mac = ''").run();
  await assert.rejects(getActiveBackupPublicKey(f.env), /not authenticated/);
  const upgraded = await registerBackupPublicKey(f.env, f.publicKeyJson, 'u1');
  assert.equal(upgraded.reauthenticated, true);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, f.registered.keyId);
  // Authenticated again: plain re-register is the old conflict.
  await assert.rejects(registerBackupPublicKey(f.env, f.publicKeyJson, 'u1'), /already registered/);
});

test('1b: own signer row MAC — swapped public key refused, legacy proof upgrades', async (ctx) => {
  const f = await fixture(ctx);
  const signer = await ensureBackupSignerKey(f.env);
  assert.equal((await readExistingSignerPublicKey(f.env))?.keyId, signer.keyId);
  assert.match(
    String((f.sqlite.prepare('SELECT mac FROM backup_signer_key').get() as any).mac),
    /^[0-9a-f]{64}$/);

  // D1 write swaps in an attacker signer (fingerprint-consistent):
  // neither signing nor verification may trust it.
  const attacker = await generateBackupSignerKey();
  f.sqlite.prepare('UPDATE backup_signer_key SET key_id = ?, public_key = ?')
    .run(attacker.keyId, bytesToBase64Url(attacker.publicKey));
  assert.equal(await readExistingSignerPublicKey(f.env), null, 'swapped signer not trusted');
  await assert.rejects(ensureBackupSignerKey(f.env), /not authenticated/);

  // Restore genuine row as a legacy pre-MAC row: the sealed private
  // key proves the pair and the row is upgraded with a MAC.
  f.sqlite.prepare("UPDATE backup_signer_key SET key_id = ?, public_key = ?, mac = ''")
    .run(signer.keyId, bytesToBase64Url(signer.publicKey));
  const adopted = await ensureBackupSignerKey(f.env);
  assert.equal(adopted.keyId, signer.keyId);
  assert.match(
    String((f.sqlite.prepare('SELECT mac FROM backup_signer_key').get() as any).mac),
    /^[0-9a-f]{64}$/, 'legacy signer upgraded with MAC');
  assert.equal((await readExistingSignerPublicKey(f.env))?.keyId, signer.keyId);

  // Legacy row with swapped public key cannot pass the sealed proof.
  f.sqlite.prepare("UPDATE backup_signer_key SET key_id = ?, public_key = ?, mac = ''")
    .run(attacker.keyId, bytesToBase64Url(attacker.publicKey));
  assert.equal(await readExistingSignerPublicKey(f.env), null);
  await assert.rejects(ensureBackupSignerKey(f.env), /not authenticated/);
});

test('2: registry rebuilds from signed archives; credential rotation keeps binding', async (ctx) => {
  const f = await fixture(ctx);
  const attachmentBytes = enc.encode('hello-attachment');
  const now = new Date().toISOString();
  f.sqlite.exec(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
       VALUES ('a1','c1','a.bin',${attachmentBytes.byteLength},'${attachmentBytes.byteLength}','7.AA==',0);`
  );
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });

  // Forged archive: manifest tampered after signing (refs dropped).
  const forgedFiles = unzipSync(archive.bytes);
  const forgedManifest = JSON.parse(new TextDecoder().decode(forgedFiles['manifest.json']));
  forgedManifest.attachmentBlobs = [];
  forgedFiles['manifest.json'] = enc.encode(JSON.stringify(forgedManifest));
  const forgedName = 'bitkey_backup_20261201_030000_forge.zip';
  const stored = new Map<string, Uint8Array>([
    [archive.fileName, archive.bytes],
    [forgedName, zipSync(forgedFiles)],
  ]);
  const session: any = {
    list: async () => ({
      provider: 'webdav', currentPath: '', parentPath: '',
      items: [...stored.keys()].map((name) => ({
        name, path: name, isDirectory: false, size: stored.get(name)!.byteLength, modifiedAt: null,
      })),
    }),
    download: async (path: string) => {
      const bytes = stored.get(path);
      if (!bytes) throw new Error('WebDAV download failed: 404');
      return { provider: 'webdav', remotePath: path, fileName: path, contentType: 'application/zip', bytes };
    },
  };
  // Index deleted: empty registry recovers the genuine archive only.
  const index: any = {
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
  const rebuild = await rebuildRemoteArchiveRegistry(session, f.env, index);
  assert.deepEqual(rebuild.registered, [archive.fileName]);
  assert.deepEqual(rebuild.skipped, [forgedName], 'tampered archive never registered');
  assert.deepEqual(index.archives.get(archive.fileName), ['c1/a1']);
  assert.ok(index.archiveRegisteredAt.get(archive.fileName), 'registration time recovered');
  assert.equal(index.blobs.get('c1/a1')?.sha256Hex, sha256Hex(attachmentBytes));

  // Credential rotation: full identity changes (fencing), index
  // binding identity does not — the signed index stays authenticated.
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'old', remotePath: 'nodewarden' };
  const rotated = {
    ...record,
    destination: { ...record.destination, username: 'user2', password: 'new' },
  } as typeof record;
  assert.notEqual(backupDestinationIdentity(record), backupDestinationIdentity(rotated));
  assert.equal(
    backupDestinationBindingIdentity(record),
    backupDestinationBindingIdentity(rotated),
    'binding ignores credentials');
  const moved = {
    ...record,
    destination: { ...record.destination, remotePath: 'elsewhere' },
  } as typeof record;
  assert.notEqual(
    backupDestinationBindingIdentity(record),
    backupDestinationBindingIdentity(moved),
    'binding still binds the destination path');
});

async function chunkFixture(ctx: test.TestContext) {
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
  const chunk = () => runner.fetch(new Request(
    'https://backup-transfer/internal/upload-attachment-chunk',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ destination, attachments: [item], fencing }),
    }));
  return { f, runner, destination, attachmentBytes, chunk };
}

test('3: same-size corrupt remote blob is re-uploaded, not skipped', async (ctx) => {
  const { attachmentBytes, chunk } = await chunkFixture(ctx);
  const corrupt = enc.encode('hello-attachmenX'); // same size, wrong hash
  assert.equal(corrupt.byteLength, attachmentBytes.byteLength);
  let storedBlob: Uint8Array | null = corrupt;
  let puts = 0;
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    if (init.method === 'HEAD') {
      return new Response(null, {
        status: 200,
        headers: { 'Content-Length': String(attachmentBytes.byteLength) },
      });
    }
    if (init.method === 'PUT') {
      puts += 1;
      storedBlob = new Uint8Array(await new Response(init.body as any).arrayBuffer());
      return new Response(null, { status: 201 });
    }
    if (init.method === 'GET') {
      return storedBlob
        ? new Response(storedBlob as BodyInit, { status: 200 })
        : new Response(null, { status: 404 });
    }
    if (init.method === 'MKCOL') return new Response(null, { status: 201 });
    return new Response(null, { status: 405 });
  });

  // Index + stat look perfect, content is corrupt: must re-upload.
  let response = await chunk();
  assert.equal(response.status, 200);
  const first = await response.json() as any;
  assert.equal(first.uploaded, 1, 'corrupt same-size blob re-uploaded');
  assert.equal(first.skipped, 0);
  assert.deepEqual([...storedBlob!], [...attachmentBytes], 'remote blob repaired');

  // Now content verifies: skip without another PUT.
  puts = 0;
  response = await chunk();
  assert.equal(response.status, 200);
  assert.equal((await response.json() as any).skipped, 1);
  assert.equal(puts, 0, 'verified content skips upload');
});

test('3b: upload landing corrupted fails read-back verification', async (ctx) => {
  const { attachmentBytes, chunk } = await chunkFixture(ctx);
  let puts = 0;
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    if (init.method === 'HEAD') return new Response(null, { status: 404 });
    if (init.method === 'PUT') { puts += 1; return new Response(null, { status: 201 }); }
    if (init.method === 'GET') {
      // Storage silently corrupts at the same size.
      return new Response(enc.encode('hello-attachmenX') as BodyInit, { status: 200 });
    }
    if (init.method === 'MKCOL') return new Response(null, { status: 201 });
    return new Response(null, { status: 405 });
  });
  const response = await chunk();
  assert.equal(response.status, 502, 'corrupt upload is not a successful backup');
  assert.equal(puts, 2, 'one retry before failing');
  void attachmentBytes;
});

test('4: cron chain serializes backup before purges; lease blocks purges', async () => {
  const order: string[] = [];
  await runScheduledWorkChain({
    backup: async () => { order.push('backup-start'); await new Promise((r) => setTimeout(r, 10)); order.push('backup-end'); },
    purges: [
      ['trash purge', async () => { order.push('purge'); }],
      ['sweep', async () => { order.push('sweep'); }],
    ],
    acquirePurgeLease: async () => {
      order.push('lease');
      const release = (async () => { order.push('release'); }) as
        (() => Promise<void>) & { assertLeaseHeld(): void };
      release.assertLeaseHeld = () => undefined;
      return release;
    },
  });
  assert.deepEqual(order.slice(0, 3), ['backup-start', 'backup-end', 'lease'],
    'purges start only after backup completes and lease is held');
  assert.equal(order.at(-1), 'release');

  // Backup failure does not block purges; lease refusal skips them.
  const order2: string[] = [];
  await runScheduledWorkChain({
    backup: async () => { throw new Error('backup failed'); },
    purges: [['trash purge', async () => { order2.push('purge'); }]],
    acquirePurgeLease: async () => null,
  });
  assert.deepEqual(order2, [], 'no purge while another run holds the lease');
});

test('4b: maintenance lease and backup job lease exclude each other', async (ctx) => {
  const f = await fixture(ctx);
  let stored: any;
  const storage: any = {
    get: async () => stored,
    put: async (_key: string, value: any) => { stored = value; },
    delete: async () => { stored = undefined; },
  };
  storage.transaction = async (fn: any) => fn(storage);
  const state: any = { storage };
  const runner = new BackupTransferRunner(state, f.env);
  const acquire = () => runner.fetch(new Request(
    'https://backup-transfer/internal/acquire-maintenance-lease', { method: 'POST' }));
  const first = await acquire();
  assert.equal(first.status, 200);
  const { token } = await first.json() as any;
  assert.ok(token);
  // A backup run cannot start while purges hold the lease (its slot
  // is not consumed; the next tick retries).
  const backup = await runner.fetch(new Request(
    'https://backup-transfer/internal/run-scheduled-backups', { method: 'POST' }));
  assert.equal(backup.status, 409);
  // Second purge lease also refused.
  assert.equal((await acquire()).status, 409);
  const release = await runner.fetch(new Request(
    'https://backup-transfer/internal/release-maintenance-lease',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    }));
  assert.equal(release.status, 200);
  assert.equal((await acquire()).status, 200, 'lease reusable after release');
});
