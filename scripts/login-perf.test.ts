import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';

// First login after a schema-version bump used to run ~200 DDL
// statements sequentially (one D1 round trip each, >10s remote).
// Schema bootstrap must stay batched: a handful of round trips.
test('ensureStorageSchema is batched, fresh and existing database', async () => {
  const sqlite = new DatabaseSync(':memory:');
  let roundTrips = 0;
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { roundTrips++; const r = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(r.changes) } }; },
        async all() { roundTrips++; return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { roundTrips++; return sqlite.prepare(sql).get(...values) ?? null; },
        _exec() { return sqlite.prepare(sql).run(...values); },
      };
      return statement;
    },
    async batch(statements: any[]) {
      roundTrips++;
      sqlite.exec('BEGIN');
      try { const out = statements.map((s) => s._exec()); sqlite.exec('COMMIT'); return out; }
      catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };

  await ensureStorageSchema(db);
  const freshTrips = roundTrips;
  assert.ok(freshTrips < 60, `fresh schema took ${freshTrips} round trips`);

  roundTrips = 0;
  await ensureStorageSchema(db);
  assert.ok(roundTrips < 60, `existing schema took ${roundTrips} round trips`);

  const tables = sqlite.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table'").get() as any;
  assert.ok(Number(tables.n) >= 15);
  sqlite.close();
});
