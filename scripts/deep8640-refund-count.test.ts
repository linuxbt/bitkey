import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep8640 follow-ups:
// 1. Import daily budget: a chunk failure after earlier chunks
//    committed refunded nothing, so the retry reserved the unlanded
//    remainder a second time (double charge). The catch now rechecks
//    the missing ids and refunds only the unlanded part — landed rows
//    stay charged, so the refund cannot be re-spent on a different,
//    larger payload.
// 2. countChangedRows / bulkDeleteFolders: D1 run() drops RETURNING
//    rows as an EMPTY results array, which read as zero changed rows
//    for a landed bulk write (no revision bump, full budget refund).
//    Empty results now fall back to the capped meta.changes.

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

interface FixtureOptions {
  // Simulate D1 run() dropping RETURNING rows as results: [].
  dropReturningIdRows?: boolean;
  // Throw instead of executing the Nth INSERT INTO ciphers batch.
  failCipherBatchAt?: number;
}

// D1 harness: meta.changes models D1 (total_changes delta, trigger
// writes included), per the editfix3 lesson.
async function fixture(ctx: test.TestContext, options: FixtureOptions = {}) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  let cipherBatches = 0;
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const dropped = options.dropReturningIdRows && /RETURNING id\b/i.test(sql);
        return { success: true, meta: { changes: after - before }, results: dropped ? [] : results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      if (statements.some((s) => String(s.__sql).includes('INSERT INTO ciphers'))) {
        cipherBatches += 1;
        if (options.failCipherBatchAt === cipherBatches) {
          throw new Error('chunk boom');
        }
      }
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const accountKey = Buffer.alloc(32, 7).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const bucketCount = (category: string) => Number((sqlite.prepare(
    'SELECT COALESCE(SUM(count), 0) AS n FROM rate_limit_buckets WHERE bucket_key LIKE ?'
  ).get(`instance:${category}:%`) as any).n);
  return { sqlite, db, env, storage: new StorageService(db, accountKey), bucketCount };
}

const importRequest = (count: number) => new Request(
  'https://vault.test/api/ciphers/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'refund-test' },
    body: JSON.stringify({
      folders: [],
      ciphers: Array.from({ length: count }, () => ({ type: 1, name: enc(1), login: null })),
      folderRelationships: [],
    }),
  });

test('import chunk failure refunds only the unlanded remainder; retry is not double-charged', async (ctx) => {
  // 201 items = one full 200 chunk lands, the 1-item chunk fails.
  const { sqlite, env, bucketCount } = await fixture(ctx, { failCipherBatchAt: 2 });
  await assert.rejects(handleCiphersImport(importRequest(201), env, 'u1'), /chunk boom/);
  const landed = Number((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n);
  assert.equal(landed, 200);
  // Landed rows stay charged (no re-spending the refund on another
  // payload); the 1 unlanded row is refunded.
  assert.equal(bucketCount('importItems'), 200);

  const retry = await handleCiphersImport(importRequest(201), env, 'u1');
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('X-Import-Inserted-Items'), '1');
  assert.equal(Number((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n), 201);
  // 200 + 1, not 201 + 1: the remainder was charged once overall.
  assert.equal(bucketCount('importItems'), 201);
});

test('import failure before anything lands refunds the whole importItems reservation', async (ctx) => {
  const { sqlite, env, bucketCount } = await fixture(ctx, { failCipherBatchAt: 1 });
  await assert.rejects(handleCiphersImport(importRequest(3), env, 'u1'), /chunk boom/);
  assert.equal(Number((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n), 0);
  assert.equal(bucketCount('importItems'), 0);

  const retry = await handleCiphersImport(importRequest(3), env, 'u1');
  assert.equal(retry.status, 200);
  assert.equal(bucketCount('importItems'), 3);
});

const seedCipher = (sqlite: DatabaseSync, id: string, folderId: string | null) => {
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    'VALUES(?,?,?,?,?,?,0,?,0,NULL,?,?,NULL,NULL)'
  ).run(id, 'u1', 1, folderId, enc(1), enc(3), '{}',
    '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z');
};

test('empty RETURNING results fall back to capped meta.changes for bulk cipher writes', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx, { dropReturningIdRows: true });
  sqlite.prepare(
    "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES('f1','u1',?,'now','now')"
  ).run(enc(2));
  seedCipher(sqlite, 'c-move', 'f1');
  seedCipher(sqlite, 'c-archive', null);
  seedCipher(sqlite, 'c-trash', null);

  const moveChanged = { changed: 0 };
  const moveRevision = await storage.bulkMoveCiphers(['c-move'], null, 'u1', moveChanged);
  assert.ok(moveRevision, 'landed move must bump the revision');
  assert.equal(moveChanged.changed, 1, 'capped at chunk length despite trigger writes');

  const archiveChanged = { changed: 0 };
  const archiveRevision = await storage.bulkArchiveCiphers(['c-archive'], 'u1', archiveChanged);
  assert.ok(archiveRevision, 'landed archive must bump the revision');
  assert.equal(archiveChanged.changed, 1);

  const trashChanged = { changed: 0 };
  const trashRevision = await storage.bulkSoftDeleteCiphers(['c-trash'], 'u1', null, trashChanged);
  assert.ok(trashRevision, 'landed soft delete must bump the revision');
  assert.equal(trashChanged.changed, 1);

  // A genuine no-op still reports zero: empty results + zero changes.
  const noopChanged = { changed: 0 };
  assert.equal(await storage.bulkMoveCiphers(['c-move'], null, 'u1', noopChanged), null);
  assert.equal(noopChanged.changed, 0);
});

test('empty RETURNING results fall back to capped meta.changes for bulk folder delete', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx, { dropReturningIdRows: true });
  for (const id of ['f1', 'f2']) {
    sqlite.prepare(
      'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)'
    ).run(id, 'u1', enc(2), 'now', 'now');
  }
  const result = await storage.bulkDeleteFolders(['f1', 'f2'], 'u1');
  assert.equal(result.deletedCount, 2, 'capped at chunk length despite trigger writes');
  assert.ok(result.revisionDate, 'landed folder delete must bump the revision');
  assert.equal(Number((sqlite.prepare('SELECT COUNT(*) AS n FROM folders').get() as any).n), 0);
});
