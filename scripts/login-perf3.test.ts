import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { isRestoreQuiesceActive } from '../src/services/backup-import';
import { RateLimitService } from '../src/services/ratelimit';

// Login took ~50s over remote D1: every mutating statement paid a
// restore-quiesce config SELECT (35x in one cold login), cold
// isolates re-ran rate-limit/webauthn DDL, and cleanup/migration
// scans ran on the first request. Round trips are the budget.
test('quiesce check is cached per database', async () => {
  let selects = 0;
  const db: any = {
    prepare() {
      const stmt: any = {
        bind: () => stmt,
        first: async () => { selects++; return null; },
      };
      return stmt;
    },
  };
  assert.equal(await isRestoreQuiesceActive(db), false);
  assert.equal(await isRestoreQuiesceActive(db), false);
  assert.equal(await isRestoreQuiesceActive(db), false);
  assert.equal(selects, 1, 'one config SELECT per TTL window');
});

test('rate-limit counter rides the creation batch', async () => {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER, version INTEGER NOT NULL DEFAULT 0)');
  sqlite.exec('CREATE TABLE rate_limit_counters(name TEXT PRIMARY KEY, row_count INTEGER NOT NULL)');
  sqlite.exec("INSERT INTO rate_limit_counters VALUES('strict', 0), ('login', 0)");
  let roundTrips = 0;
  const makeStmt = (sql: string): any => {
    let values: any[] = [];
    const stmt: any = {
      bind(...args: any[]) { values = args; return stmt; },
      async first() { roundTrips++; return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { roundTrips++; return { results: sqlite.prepare(sql).all(...values) }; },
      async run() { roundTrips++; return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
      __sql: sql, __values: () => values,
    };
    return stmt;
  };
  const db: any = {
    prepare: makeStmt,
    async batch(stmts: any[]) {
      roundTrips++;
      return stmts.map((st) => ({ results: sqlite.prepare(st.__sql).all(...st.__values()) }));
    },
  };
  RateLimitService.markTablesReady(db);
  const limiter = new RateLimitService(db);
  const first = await limiter.consumeBudget('user-1:api', 100);
  assert.equal(first.allowed, true);
  assert.equal(roundTrips, 1, 'bucket insert + counter in one batch');
  const counter = sqlite.prepare("SELECT row_count FROM rate_limit_counters WHERE name='strict'").get() as any;
  assert.equal(counter.row_count, 1);
  const second = await limiter.consumeBudget('user-1:api', 100);
  assert.equal(second.allowed, true);
  const counter2 = sqlite.prepare("SELECT row_count FROM rate_limit_counters WHERE name='strict'").get() as any;
  assert.equal(counter2.row_count, 1, 'existing row does not recount');
  sqlite.close();
});

test('cold-isolate heavy work stays off the first request', () => {
  const ratelimit = readFileSync('src/services/ratelimit.ts', 'utf8');
  assert.ok(ratelimit.includes('lastLoginIpCleanupAt = Date.now()'));
  assert.ok(ratelimit.includes('lastStrictBudgetCleanupAt = Date.now()'));
  const storage = readFileSync('src/services/storage.ts', 'utf8');
  assert.ok(storage.includes('if (schemaReran)'), 'legacy migrations only on schema rerun');
  const schema = readFileSync('src/services/storage-schema.ts', 'utf8');
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS login_attempts_ip'));
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS rate_limit_buckets'));
  const index = readFileSync('src/index.ts', 'utf8');
  assert.ok(index.includes('RateLimitService.markTablesReady(env.DB)'));
  assert.ok(index.includes('markAccountPasskeySchemaReady(env.DB)'));
});
