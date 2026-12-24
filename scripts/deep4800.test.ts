import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
  await ensureStorageSchema(db);
  return { sqlite, db, storage: new StorageService(db, 'test-key') };
}

test('deep4800: corrupt cipher row is reachable for delete and trashes by column only', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO ciphers (id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at)
     VALUES ('c1', 'u1', 1, NULL, 'n', NULL, 0, '{corrupt', 0, NULL, ?, ?, NULL, NULL)`
  ).run(now, now);
  assert.equal(await storage.getCipherForUser('c1', 'u1'), null);
  const stub: any = await storage.getCipherForDelete('c1', 'u1');
  assert.ok(stub);
  assert.equal(stub.__corruptCipherData, true);
  assert.equal(stub.deletedAt, null);
  const deletedAt = new Date(Date.now() + 1000).toISOString();
  assert.equal(await storage.softDeleteCorruptCipher('c1', 'u1', now, deletedAt), true);
  const row: any = sqlite.prepare(`SELECT data, deleted_at FROM ciphers WHERE id='c1'`).get();
  assert.equal(row.data, '{corrupt'); // payload untouched
  assert.equal(row.deleted_at, deletedAt);
  const stub2: any = await storage.getCipherForDelete('c1', 'u1');
  assert.equal(stub2.deletedAt, deletedAt); // permanent-delete path can see it trashed
});

test('deep4800: bulk soft delete with no changed rows does not bump revision', async (ctx) => {
  const { storage } = await fixture(ctx);
  const changedOut = { changed: 0 };
  const revision = await storage.bulkSoftDeleteCiphers(['missing-1', 'missing-2'], 'u1', null, changedOut);
  assert.equal(changedOut.changed, 0);
  assert.equal(revision, null);
});

test('deep4800: new-device budget and msgpack 32-bit headers are wired', () => {
  const devices = read('src/handlers/devices.ts');
  assert.ok(devices.includes('device-register-new'));
  assert.ok(devices.includes('consumeStrictBudgetWithWindow'));
  const hub = read('src/durable/notifications-hub.ts');
  assert.ok(hub.includes('0xdd'));
  assert.ok(hub.includes('0xdf'));
  assert.ok(hub.includes('0xc6'));
});
