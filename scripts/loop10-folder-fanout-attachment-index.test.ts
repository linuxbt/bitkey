import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleBulkDeleteFolders } from '../src/handlers/folders';
import { loadRemoteAttachmentIndex } from '../src/handlers/backup';
import { bulkDeleteFolders, getFoldersByIds } from '../src/services/storage-folder-repo';
import type { Env } from '../src/types';

// Loop-10 regressions (2 Medium):
// M1: bulk folder delete fanned out one D1 query per id for the
// existence check (up to 20000 queries in one invocation) and bound
// every id three times in the delete batch (1250 statements at the
// cap). Existence lookup and delete now bind each 500-id chunk as a
// single json_each parameter: bounded queries, same semantics.
// M2: an unreadable/corrupt remote attachment index (403, damaged
// JSON/shape, malformed entries) was treated as an empty index, then
// overwritten, so retention pruning deleted attachment blobs that
// retained older archives still referenced. Only a confirmed-absent
// index is empty now; anything else throws and the caller skips
// pruning entirely without touching the remote index.

function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(
    'CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, created_at TEXT, updated_at TEXT);' +
    'CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, folder_id TEXT, data TEXT, updated_at TEXT);' +
    'CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT);'
  );
  const queries: string[] = [];
  const batchSizes: number[] = [];
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      queries.push(sql);
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => { queries.push(sql); return sqlite.prepare(sql).get(...values) ?? null; },
    all: async () => {
      queries.push(sql);
      return { success: true, results: sqlite.prepare(sql).all(...values) };
    },
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      batchSizes.push(statements.length);
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  const seedFolder = (id: string, userId = 'owner') => {
    sqlite.prepare(
      "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,'n','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
    ).run(id, userId);
  };
  const seedCipher = (id: string, folderId: string | null, data: object, userId = 'owner') => {
    sqlite.prepare(
      "INSERT INTO ciphers(id,user_id,folder_id,data,updated_at) VALUES(?,?,?,?, '2026-01-01T00:00:00.000Z')"
    ).run(id, userId, folderId, JSON.stringify(data));
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, queries, batchSizes, seedFolder, seedCipher, one };
}

test('M1: bulk folder existence check is chunked json_each, not per-id queries', async (ctx) => {
  const f = fixture(ctx);
  f.seedFolder('f1');
  f.seedFolder('f2', 'other');
  const ids = ['f1', 'f2', ...Array.from({ length: 1198 }, (_, i) => `missing-${i}`)];

  const folders = await getFoldersByIds(f.db, ids, 'owner');
  assert.deepEqual(folders.map((folder) => folder.id), ['f1'],
    'only owned existing folders return');
  assert.equal(f.queries.length, 3, '1200 ids = 3 chunked queries, not 1200');
  assert.ok(f.queries.every((sql) => sql.includes('json_each(?)')));

  // Handler level: a maximal no-op batch stays a 204 without proof
  // and without per-id fan-out.
  f.queries.length = 0;
  const env = { DB: f.db } as unknown as Env;
  const missing = Array.from({ length: 20000 }, (_, i) => `nope-${i}`);
  const res = await handleBulkDeleteFolders(new Request('https://vault.test/api/folders/delete', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: missing }),
  }), env, 'owner');
  assert.equal(res.status, 204);
  assert.equal(f.queries.length, 40, '20000 ids = 40 chunked lookups, not 20000 queries');
});

test('M1: bulk delete clears all folder reference forms in bounded statements', async (ctx) => {
  const f = fixture(ctx);
  f.seedFolder('f1');
  f.seedFolder('f2');
  f.seedFolder('f3', 'other');
  f.seedCipher('c1', 'f1', {});
  f.seedCipher('c2', null, { folderId: 'f2' });
  f.seedCipher('c3', null, { folder_id: 'stale-missing' });
  f.seedCipher('c4', 'f3', { folderId: 'f3' }, 'other');
  f.seedCipher('c5', 'keep', { folderId: 'keep' });

  const ids = ['f1', 'f2', 'f3', 'stale-missing',
    ...Array.from({ length: 1196 }, (_, i) => `missing-${i}`)];
  const revision = await bulkDeleteFolders(f.db, 'owner', ids, async () => 'rev-1');
  // deep2160: actual deleted count rides along (f1+f2 owned).
  assert.ok(revision.revisionDate); // deep31440: bump in same batch
  assert.equal(revision.deletedCount, 2);
  assert.equal(f.batchSizes.length, 1, 'one batch'); assert.ok(f.batchSizes[0] >= 12, 'chunks x statements + conditional bumps (deep31440)');

  assert.equal(f.one('SELECT id FROM folders WHERE id=?', 'f1'), undefined);
  assert.equal(f.one('SELECT id FROM folders WHERE id=?', 'f2'), undefined);
  assert.ok(f.one('SELECT id FROM folders WHERE id=?', 'f3'), "another user's folder survives");
  assert.equal(f.one('SELECT folder_id AS fid FROM ciphers WHERE id=?', 'c1').fid, null);
  assert.equal(JSON.parse(f.one('SELECT data FROM ciphers WHERE id=?', 'c2').data).folderId, undefined);
  assert.equal(JSON.parse(f.one('SELECT data FROM ciphers WHERE id=?', 'c3').data).folder_id, undefined,
    'stale references to requested ids are still cleared');
  assert.equal(f.one('SELECT folder_id AS fid FROM ciphers WHERE id=?', 'c4').fid, 'f3',
    "another user's cipher is untouched");
  assert.equal(f.one('SELECT folder_id AS fid FROM ciphers WHERE id=?', 'c5').fid, 'keep');
});

function fakeSession(over: Record<string, unknown>): any {
  return {
    download: async () => { throw new Error('WebDAV download failed: 404'); },
    exists: async () => false,
    list: async () => ({ provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [] }),
    ...over,
  };
}
const indexBytes = (payload: unknown) => ({
  bytes: new TextEncoder().encode(typeof payload === 'string' ? payload : JSON.stringify(payload)),
});

test('M2: confirmed-absent index is empty; valid and legacy indexes parse', async () => {
  // Clear 404: empty, no confirmation round-trip needed.
  let index = await loadRemoteAttachmentIndex(fakeSession({}));
  assert.equal(index.blobs.size, 0);
  assert.equal(index.archives.size, 0);

  // 403 with existence check proving absence (S3 missing-key shape).
  index = await loadRemoteAttachmentIndex(fakeSession({
    download: async () => { throw new Error('S3 download failed: 403'); },
    exists: async () => false,
  }));
  assert.equal(index.archives.size, 0);

  // 530 with existence check failing but listing proving absence.
  index = await loadRemoteAttachmentIndex(fakeSession({
    download: async () => { throw new Error('WebDAV download failed: 530'); },
    exists: async () => { throw new Error('WebDAV existence check failed: 530'); },
    list: async () => ({
      provider: 'webdav', currentPath: 'attachments', parentPath: '',
      items: [{ path: 'attachments/c1', name: 'c1', isDirectory: true, size: null, modifiedAt: null }],
    }),
  }));
  assert.equal(index.archives.size, 0);

  // Valid index, including a legacy blob entry without a hash.
  index = await loadRemoteAttachmentIndex(fakeSession({
    download: async () => indexBytes({
      version: 1,
      blobs: {
        'c1/a1': { sizeBytes: 10, sha256Hex: 'A'.repeat(64), updatedAt: 'now' },
        'c1/a2': { sizeBytes: 5, updatedAt: 'now' },
      },
      archives: { 'bitkey_backup_old.zip': ['c1/a1', 'c1/a2'] },
    }),
  }));
  assert.equal(index.blobs.get('c1/a1')?.sha256Hex, 'a'.repeat(64));
  assert.equal(index.blobs.get('c1/a2')?.sha256Hex, undefined);
  assert.deepEqual(index.archives.get('bitkey_backup_old.zip'), ['c1/a1', 'c1/a2']);
});

test('M2: 403/corrupt/malformed index throws instead of reading as empty', async () => {
  const present = {
    path: 'attachments/.nodewarden-attachment-index.v1.json',
    name: '.nodewarden-attachment-index.v1.json',
    isDirectory: false, size: 10, modifiedAt: null,
  };
  const cases: Array<[string, any]> = [
    ['403, file exists', fakeSession({
      download: async () => { throw new Error('S3 download failed: 403'); },
      exists: async () => true,
    })],
    ['403, exists/list both fail', fakeSession({
      download: async () => { throw new Error('WebDAV download failed: 403'); },
      exists: async () => { throw new Error('WebDAV existence check failed: 403'); },
      list: async () => { throw new Error('WebDAV listing failed: 403'); },
    })],
    ['530, listing shows index present', fakeSession({
      download: async () => { throw new Error('WebDAV download failed: 530'); },
      exists: async () => { throw new Error('WebDAV existence check failed: 530'); },
      list: async () => ({
        provider: 'webdav', currentPath: 'attachments', parentPath: '', items: [present],
      }),
    })],
    ['corrupt JSON', fakeSession({ download: async () => indexBytes('{not json') })],
    ['empty file', fakeSession({ download: async () => indexBytes('') })],
    ['wrong version', fakeSession({
      download: async () => indexBytes({ version: 2, blobs: {}, archives: {} }),
    })],
    ['blobs not a record', fakeSession({
      download: async () => indexBytes({ version: 1, blobs: [], archives: {} }),
    })],
    ['archive refs not an array (previously dropped)', fakeSession({
      download: async () => indexBytes({
        version: 1, blobs: {}, archives: { 'bitkey_backup_old.zip': 'c1/a1' },
      }),
    })],
    ['archive ref not a string (previously dropped)', fakeSession({
      download: async () => indexBytes({
        version: 1, blobs: {}, archives: { 'bitkey_backup_old.zip': ['c1/a1', 7] },
      }),
    })],
    ['blob size not a number', fakeSession({
      download: async () => indexBytes({
        version: 1, blobs: { 'c1/a1': { sizeBytes: '10' } }, archives: {},
      }),
    })],
    ['blob hash malformed', fakeSession({
      download: async () => indexBytes({
        version: 1, blobs: { 'c1/a1': { sizeBytes: 10, sha256Hex: 'xyz' } }, archives: {},
      }),
    })],
  ];
  for (const [name, session] of cases) {
    await assert.rejects(loadRemoteAttachmentIndex(session), /attachment index/i, name);
  }
});

test('M2: caller skips pruning and never overwrites an untrusted index', () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const backup = read('../src/handlers/backup.ts');
  assert.ok(backup.includes('if (!remoteAttachmentIndexTrusted) {'),
    'pruning is gated on a trusted index');
  assert.ok(backup.includes('retention pruning skipped'),
    'skipped pruning is reported, not folded into success');
  assert.ok(backup.includes('if (remoteAttachmentIndexTrusted) {'),
    'index save is gated on a trusted index');
  assert.ok(!backup.includes("normalized.includes('403')"),
    '403 no longer reads as a missing index');
  const folders = read('../src/handlers/folders.ts');
  assert.ok(folders.includes('await storage.getFoldersByIds(ids, userId)'));
  assert.ok(!folders.includes('Promise.all(ids.map'),
    'no per-id query fan-out remains in bulk folder delete');
});
