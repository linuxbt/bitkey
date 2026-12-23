import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync, strToU8 } from 'fflate';
import { handleCiphersImport } from '../src/handlers/import';
import { StorageService } from '../src/services/storage';
import { encryptStr } from '../webapp/src/lib/crypto';
import {
  buildBitwardenZipBytes,
  buildNodeWardenAttachmentRecords,
  encryptZipBytesWithPassword,
} from '../webapp/src/lib/export-formats';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import {
  downloadRemoteBackupFile,
  listRemoteBackupEntries,
  remoteBackupFileExists,
  setBackupDnsResolverForTests,
  uploadRemoteBackupFile,
} from '../src/services/backup-uploader';
import { restoreBlobFiles } from '../src/services/backup-import';
import { assertZipCentralDirectoryBounds } from './bitkey-recovery.js';
import { decryptBackup, encryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';

// deep1200 A-class (import/export/backup group):
// 1. import nested-shape gaps (plaintext into storage, malformed batch 500)
// 2. export ZIP filename sanitizing
// 3. backup download audit events
// 4. local restore blob size/hash recheck
// 5. empty backup/restore path rejection
// 6. recovery CLI zip bounds before inflation
// 7. decryptBackup chunk hash verification

const enc = new Uint8Array(32).fill(7);
const mac = new Uint8Array(16).fill(9);
const encrypt = (value: string) => encryptStr(value, enc, mac);
const sha256Hex = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

async function importFixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER, data TEXT,
      reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT);
    CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT, custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT);
    CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT NOT NULL);
    CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE rate_limit_counters(name TEXT PRIMARY KEY, row_count INTEGER NOT NULL);
    INSERT INTO rate_limit_counters(name, row_count) VALUES('strict', 0), ('login', 0);
  `);
  const db: any = {
    batch: (statements: { run(): Promise<unknown> }[]) => Promise.all(statements.map((statement) => statement.run())),
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() {
          if (/RETURNING/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, meta: { changes: results.length }, results };
          }
          const result = sqlite.prepare(sql).run(...values);
          return { success: true, meta: { changes: Number(result.changes) }, results: [] };
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
  };
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => '2026-01-01T00:00:00.000Z');
  const env: any = {
    DB: db,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  };
  const owner = '00000000-0000-4000-8000-000000000001';
  const runImport = async (body: unknown, headers: Record<string, string> = {}) => {
    const request = new Request('https://vault.example.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
    return handleCiphersImport(request, env, owner);
  };
  return { sqlite, runImport };
}

test('1: unknown nested/top-level plaintext is dropped, known fields import intact', async (ctx) => {
  const f = await importFixture(ctx);
  const item = {
    id: 'src-1', type: 1, name: await encrypt('Site'), notes: null, favorite: false, reprompt: 0, key: null,
    plaintextTopLevel: 'TOP-SECRET',
    data: 'PLAINTEXT-DATA',
    login: {
      username: await encrypt('alice'), password: await encrypt('pw'),
      uris: [{ uri: await encrypt('https://x.test'), uriChecksum: null, match: null, note: 'URI-SECRET' }, null],
      totp: null, customPlain: 'LOGIN-SECRET',
      fido2Credentials: [{ credentialId: await encrypt('cred'), keyValue: await encrypt('kv'), rpId: await encrypt('x.test'), extra: 'FIDO-SECRET' }],
    },
    card: { number: await encrypt('4111'), note: 'CARD-SECRET' },
    fields: [{ name: await encrypt('Hint'), value: await encrypt('blue'), type: 0, linkedId: null, junk: 'FIELD-SECRET' }, 'bogus'],
    passwordHistory: [{ password: await encrypt('old'), lastUsedDate: '2026-01-01T00:00:00.000Z', junk: 'HIST-SECRET' }],
  };
  const response = await f.runImport(
    { folders: [], folderRelationships: [], ciphers: [item] },
    { 'Idempotency-Key': 'deep1200-1' });
  assert.equal(response.status, 200, await response.clone().text());
  const row = f.sqlite.prepare('SELECT data FROM ciphers').get() as any;
  for (const secret of ['TOP-SECRET', 'PLAINTEXT-DATA', 'URI-SECRET', 'LOGIN-SECRET',
    'FIDO-SECRET', 'CARD-SECRET', 'FIELD-SECRET', 'HIST-SECRET']) {
    assert.ok(!String(row.data).includes(secret), `${secret} must not be stored`);
  }
  const stored = JSON.parse(row.data);
  assert.equal(stored.login.uris.length, 1, 'null URI entry dropped, valid kept');
  assert.equal(stored.fields.length, 1, 'bogus field entry dropped, valid kept');
  assert.equal(stored.data, null, 'unvalidated data string not stored');
});

test('1: malformed items skip individually; batch never 500s', async (ctx) => {
  const f = await importFixture(ctx);
  const good = {
    id: 'src-good', type: 1, name: await encrypt('Good'), notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: await encrypt('alice'), password: await encrypt('pw'), uris: null, totp: null },
    fields: null, passwordHistory: null,
  };
  const malformed = [
    null,
    'string-item',
    [1, 2],
    { ...good, id: 'm1', name: await encrypt('M1'), login: 'not-an-object' },
    { ...good, id: 'm2', name: await encrypt('M2'), login: { uris: 'not-an-array' } },
    { ...good, id: 'm3', name: await encrypt('M3'), login: { uris: { uri: 'x' } } },
    { ...good, id: 'm4', name: await encrypt('M4'), card: ['array'] },
    { ...good, id: 'm5', name: await encrypt('M5'), login: { fido2Credentials: 'nope' } },
  ];
  const response = await f.runImport(
    { folders: [], folderRelationships: [], ciphers: [good, ...malformed] },
    { 'Idempotency-Key': 'deep1200-2' });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(response.headers.get('X-Import-Skipped-Items'), String(malformed.length));
  assert.equal(response.headers.get('X-Import-Inserted-Items'), '1');
  const result = await response.json() as any;
  assert.ok(result.skipped.every((row: any) => typeof row.reason === 'string' && row.reason.length > 0));

  // Present-but-non-array collections are a 400, not a silent empty import.
  const badShape = await f.runImport({ folders: [], folderRelationships: [], ciphers: { nope: true } });
  assert.equal(badShape.status, 400);
});

test('1: plaintext/empty folder names skip the folder, items import unfiled', async (ctx) => {
  const f = await importFixture(ctx);
  const good = {
    id: 'src-good', type: 1, name: await encrypt('Good'), notes: null, favorite: false, reprompt: 0, key: null,
    login: null, fields: null, passwordHistory: null,
  };
  const response = await f.runImport({
    folders: [{ name: 'Plaintext Folder' }, { name: '' }, { name: 42 }, { name: await encrypt('Real') }],
    folderRelationships: [{ key: 0, value: 0 }],
    ciphers: [good],
  }, { 'Idempotency-Key': 'deep1200-3' });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(response.headers.get('X-Import-Skipped-Folders'), '3');
  const folders = f.sqlite.prepare('SELECT name FROM folders').all() as any[];
  assert.equal(folders.length, 1, 'only the encrypted folder is stored');
  assert.ok(!JSON.stringify(folders).includes('Plaintext'));
  const cipher = f.sqlite.prepare('SELECT folder_id FROM ciphers').get() as any;
  assert.equal(cipher.folder_id, null, 'item of a skipped folder imports unfiled');
});

test('2: export ZIP entry names cannot traverse or break Windows extraction', async () => {
  const zip = buildBitwardenZipBytes('{}', [
    { cipherId: '../../evil', attachmentId: 'a1', fileName: '..', bytes: strToU8('x') },
    { cipherId: 'c1', attachmentId: 'a2', fileName: 'CON.txt', bytes: strToU8('y') },
    { cipherId: 'c1', attachmentId: 'a3', fileName: 'a/b\\c:d*e?f"g<h>i|j.txt', bytes: strToU8('z') },
    { cipherId: 'c1', attachmentId: 'a4', fileName: 'normal name.pdf', bytes: strToU8('w') },
    { cipherId: 'c1', attachmentId: 'a5', fileName: 'trailing... ', bytes: strToU8('v') },
  ] as any);
  const names = Object.keys(unzipSync(zip));
  for (const name of names) {
    assert.ok(!name.split('/').includes('..'), `no traversal segment in ${name}`);
    assert.ok(!/[\\:*?"<>|]/.test(name), `no Windows-illegal chars in ${name}`);
  }
  assert.ok(names.includes('attachments/c1/normal name.pdf'), 'legitimate name unchanged');
  assert.ok(names.some((name) => name.endsWith('/_CON.txt')), 'reserved name rewritten');
  assert.ok(names.some((name) => name.endsWith('/attachment.bin')), 'dot-only name falls back');

  const records = await buildNodeWardenAttachmentRecords([
    { cipherId: 'c1', attachmentId: 'a', fileName: '../secret.txt', bytes: strToU8('x') },
  ] as any);
  assert.ok(!records[0].fileName.includes('/'), 'record fileName sanitized');

  // Encrypted-ZIP rewrite sanitizes source entry paths too.
  // zip.js itself refuses '../' entry names on read, so the rewrite
  // sanitizing is exercised with Windows-illegal/reserved names.
  const hostile = zipSync({
    'CON.txt': strToU8('x'),
    'attachments/c1/a:b*c.txt': strToU8('y'),
    'data.json': strToU8('{}'),
  });
  const { bytes, encrypted } = await encryptZipBytesWithPassword(hostile, 'zip-password');
  assert.equal(encrypted, true);
  const { Uint8ArrayReader, ZipReader } = await import('@zip.js/zip.js');
  const reader = new ZipReader(new Uint8ArrayReader(bytes));
  const entries = await reader.getEntries();
  await reader.close();
  for (const entry of entries) {
    assert.ok(!entry.filename.split('/').includes('..'), `no traversal in ${entry.filename}`);
    assert.ok(!/[\\:*?"<>|]/.test(entry.filename), `no Windows-illegal chars in ${entry.filename}`);
  }
  assert.ok(entries.some((entry) => entry.filename === '_CON.txt'), 'reserved name rewritten');
  assert.ok(entries.some((entry) => entry.filename === 'data.json'), 'normal entry unchanged');
});

test('3: backup downloads write audit events', () => {
  const source = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  assert.match(source, /'admin\.backup\.remote\.download'/);
  assert.match(source, /'admin\.backup\.attachment\.download'/);
});

test('4: local restore rechecks blob size and manifest hash before staging', async () => {
  const blobs = new Map<string, Uint8Array>();
  const env: any = {
    DB: { prepare: () => { throw new Error('quiesce renew must not hit DB in this test'); } },
    ATTACHMENTS_KV: {
      getWithMetadata: async (key: string) => {
        const value = blobs.get(key);
        return value
          ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
          : { value: null, metadata: null };
      },
      put: async (key: string, value: any) => { blobs.set(key, new Uint8Array(value)); },
      delete: async (key: string) => { blobs.delete(key); },
    },
  };
  const quiesce: any = { token: 't', stagingPrefix: 'staging/', lastRenewedAt: Date.now() };
  const goodBytes = strToU8('attachment-bytes');
  const db: any = { attachments: [{ id: 'att1', cipher_id: 'cip1', size: goodBytes.byteLength }] };
  const manifest: any = {
    attachmentBlobs: [{
      cipherId: 'cip1', attachmentId: 'att1', blobName: 'cip1/att1',
      sizeBytes: goodBytes.byteLength, sha256Hex: sha256Hex(goodBytes),
    }],
  };
  const files = { 'attachments/cip1/att1.bin': goodBytes };
  const ok = await restoreBlobFiles(env, db, files, quiesce, new Map(), manifest);
  assert.equal(ok.imported, 1);

  // Same size, wrong content: hash recheck rejects.
  const swapped = { 'attachments/cip1/att1.bin': strToU8('attachment-BYTES') };
  await assert.rejects(
    restoreBlobFiles(env, db, swapped, quiesce, new Map(), manifest),
    /does not match the signed manifest/);

  // Wrong size: size recheck rejects.
  const truncated = { 'attachments/cip1/att1.bin': strToU8('short') };
  await assert.rejects(
    restoreBlobFiles(env, db, truncated, quiesce, new Map(), manifest),
    /size does not match/);
});

test('5: empty backup paths are rejected before any outbound request', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const outbound = ctx.mock.method(globalThis, 'fetch', async () =>
    new Response('<?xml version="1.0"?><multistatus xmlns="DAV:"></multistatus>', { status: 207 }));
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = {
    baseUrl: 'https://backup.example.test', username: 'user',
    ['password']: 'test', remotePath: '',
  } as any;
  const hosts = 'backup.example.test';
  for (const empty of ['', '   ', '/', '///']) {
    await assert.rejects(downloadRemoteBackupFile(record, empty, hosts), /Backup path is required/);
    await assert.rejects(uploadRemoteBackupFile(record, empty, strToU8('x'), hosts), /Backup path is required/);
    await assert.rejects(remoteBackupFileExists(record, empty, hosts), /Backup path is required/);
  }
  assert.equal(outbound.mock.callCount(), 0, 'no outbound request for empty paths');
  // Listing the destination root with '' stays legal.
  const listing = await listRemoteBackupEntries(record, '', hosts);
  assert.ok(listing && Array.isArray(listing.items));
});

test('6: recovery CLI rejects bad ZIPs from the central directory, pre-inflation', () => {
  const good = zipSync({ 'manifest.json': strToU8('{}'), 'db.enc': strToU8('x') });
  assertZipCentralDirectoryBounds(good);

  // Traversal entry name.
  assert.throws(
    () => assertZipCentralDirectoryBounds(zipSync({ '../evil': strToU8('x') })),
    /unsafe file name/);
  // Declared uncompressed total beyond the restore limit (zip bomb):
  // 65 MiB of zeros compresses tiny but must be refused pre-inflation.
  assert.throws(
    () => assertZipCentralDirectoryBounds(zipSync({ 'db.enc': new Uint8Array(65 * 1024 * 1024) }, { level: 9 })),
    /expands beyond|too large/);
  // Duplicate entry names (hand-built: fflate object form cannot
  // express duplicates, so splice two single-entry archives' central
  // directories is overkill — instead patch a name in place).
  const dup = zipSync({ 'manifest.json': strToU8('{}'), 'xanifest.json': strToU8('{}') });
  const patched = new Uint8Array(dup);
  const needle = new TextEncoder().encode('xanifest.json');
  for (let i = 0; i + needle.length <= patched.length; i += 1) {
    if (needle.every((byte, j) => patched[i + j] === byte)) patched[i] = 'm'.charCodeAt(0);
  }
  assert.throws(() => assertZipCentralDirectoryBounds(patched), /duplicate file name/);
  // Not a ZIP at all.
  assert.throws(() => assertZipCentralDirectoryBounds(strToU8('not a zip archive at all......')));
});

test('7: decryptBackup verifies chunk hashes against the manifest', async () => {
  const pair = await generateHybridKeyPair();
  const chunk = strToU8('{"hello":"world"}');
  const manifest = {
    exportedAt: new Date().toISOString(),
    appVersion: 'test',
    tableCounts: {},
    includes: { attachments: false },
    chunks: { count: 1, size: 4 * 1024 * 1024, hashes: [sha256Hex(chunk)] },
    archiveManifestHash: sha256Hex(strToU8('manifest')),
  };
  const container = await encryptBackup({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
    manifest: manifest as any,
    chunks: [chunk],
  });
  const ok = await decryptBackup({
    privateKey: pair.mlkemSecretKey,
    ecdhPrivateKey: pair.ecdhPrivateKey,
    container,
  });
  assert.deepEqual(ok.chunks[0], chunk);

  // A manifest whose hash list does not match the chunk plaintext is
  // refused by decryptBackup itself (previously only some callers
  // re-checked).
  const badContainer = await encryptBackup({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
    manifest: {
      ...manifest,
      chunks: { count: 1, size: 4 * 1024 * 1024, hashes: [sha256Hex(strToU8('other'))] },
    } as any,
    chunks: [chunk],
  });
  await assert.rejects(
    decryptBackup({
      privateKey: pair.mlkemSecretKey,
      ecdhPrivateKey: pair.ecdhPrivateKey,
      container: badContainer,
    }),
    /chunk 0 failed hash verification/);
});
