import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { NotificationsHub } from '../src/durable/notifications-hub';
import { runMaintenanceSweep } from '../src/services/maintenance-sweep';
import {
  RateLimitService,
  enforceInstanceDailyLimit,
} from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { STORAGE_QUOTA_TRIGGERS } from '../src/services/storage-quota';
import type { Env } from '../src/types';
import { errorResponse } from '../src/utils/response';

// deep55440 batch 7:
// J3 errorResponse carries optional headers; hub 429 and the
//    remote-restore daily-quota peek 429 carry Retry-After, and
//    the peek reads anchor to the primary.
// J5 instance_users_insert exempts an existing id (upsert rewrite
//    at the account cap); migration synced, schema version bumped
//    so existing installs rerun the DROP+CREATE trigger pair.
// J6 cold schema probe sanity-checks user_vault_usage and
//    rate_limit_counters; an insane counter reruns the ensure,
//    which reconciles/repairs it.
// J7 maintenance sweep anchors to the primary at entry.
// J8 ratelimit denied-path reads ride the reserve batch;
//    recordFailedLogin anchors its read to the primary.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function adapter(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const calls = {
    sessions: [] as string[],
    batches: [] as number[],
    firsts: 0,
  };
  const makePrepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => makePrepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
    },
    first: async () => {
      calls.firsts += 1;
      return sqlite.prepare(sql).get(...values) ?? null;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const makeBatch = async (statements: any[]) => {
    calls.batches.push(statements.length);
    sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      sqlite.exec('COMMIT');
      return results;
    } catch (error) {
      sqlite.exec('ROLLBACK');
      throw error;
    }
  };
  const db: any = {
    prepare: (sql: string) => makePrepare(sql),
    batch: makeBatch,
    withSession(constraint: string) {
      calls.sessions.push(constraint);
      return {
        prepare: (sql: string) => makePrepare(sql),
        batch: makeBatch,
        getBookmark: () => null,
      };
    },
  };
  const one = (sql: string, ...values: any[]) =>
    sqlite.prepare(sql).get(...values) as any;
  return { sqlite, db, calls, one };
}

test('J3: errorResponse headers are optional and backward compatible', async () => {
  const plain = errorResponse('nope', 400);
  assert.equal(plain.status, 400);
  assert.equal(plain.headers.get('Retry-After'), null);
  assert.equal((await plain.json() as any).message, 'nope');

  const limited = errorResponse('slow down', 429, { 'Retry-After': '42' });
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('Retry-After'), '42');
  assert.equal(limited.headers.get('Content-Type'), 'application/json');
  assert.equal((await limited.json() as any).ErrorModel.Message, 'slow down');
});

test('J3: hub socket-cap 429 carries a conservative Retry-After', async () => {
  const hub = Object.create(NotificationsHub.prototype) as NotificationsHub;
  (hub as any).ctx = { getWebSockets: () => Array(32).fill({}) };
  const response = await hub.fetch(new Request(
    'https://notifications/notifications/hub?nw_uid=owner',
    { headers: { Upgrade: 'websocket' } }));
  assert.equal(response.status, 429);
  assert.equal(response.headers.get('Retry-After'), '60');
});

test('J3: daily instance quota 429 carries Retry-After', async (ctx) => {
  const f = adapter(ctx);
  assert.equal(await enforceInstanceDailyLimit(f.db, 'restores', 10), null);
  const denied = await enforceInstanceDailyLimit(f.db, 'restores', 1);
  assert.ok(denied);
  assert.equal(denied.status, 429);
  const retryAfter = Number(denied.headers.get('Retry-After'));
  assert.ok(retryAfter >= 1 && retryAfter <= 86400, `Retry-After ${retryAfter}`);
});

test('J3: remote-restore peek anchors to primary and 429s with Retry-After', () => {
  const backup = read('src/handlers/backup.ts');
  assert.match(backup,
    /const peekStorage = new StorageService\(\s*primaryConsistentDb\(env\.DB\)/);
  assert.match(backup,
    /primaryConsistentDb\(env\.DB\)\s*\n\s*\.prepare\('SELECT count FROM rate_limit_buckets/);
  assert.match(backup,
    /errorResponse\('Daily instance quota exceeded \(restores\)', 429, \{\s*'Retry-After': String\(Math\.max\(1, windowStart \+ 86400 - nowSec\)\)/);
});

test('J5: instance user cap exempts existing-id upsert, still caps new accounts', (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT)');
  const trigger = STORAGE_QUOTA_TRIGGERS.find(
    (sql) => /^CREATE TRIGGER instance_users_insert\b/.test(sql));
  assert.ok(trigger);
  sqlite.exec(trigger);
  const insert = sqlite.prepare('INSERT INTO users(id, email) VALUES(?, ?)');
  for (let i = 0; i < 50; i += 1) insert.run(`u${i}`, `u${i}@example.test`);

  // Upsert rewrite of an existing user at the cap: allowed.
  sqlite.prepare(
    'INSERT INTO users(id, email) VALUES(?, ?) ' +
    'ON CONFLICT(id) DO UPDATE SET email = excluded.email')
    .run('u0', 'renamed@example.test');
  assert.equal(
    (sqlite.prepare('SELECT email FROM users WHERE id = ?').get('u0') as any).email,
    'renamed@example.test');

  // Plain duplicate-id insert still dies on the PK, not the quota.
  assert.throws(() => insert.run('u0', 'dup@example.test'), /UNIQUE|PRIMARY KEY/i);
  // A genuinely new account past the cap still hits the quota.
  assert.throws(() => insert.run('u50', 'new@example.test'),
    /Instance account quota exceeded/);
  assert.equal(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM users').get() as any).n, 50);
});

test('J5/J6: migration synced with runtime triggers and schema version bumped', () => {
  const migration = read('migrations/0001_init.sql');
  for (const sql of STORAGE_QUOTA_TRIGGERS) {
    assert.ok(migration.indexOf(sql + ';') >= 0, sql.slice(0, 60));
  }
  assert.match(read('src/services/storage.ts'),
    /STORAGE_SCHEMA_VERSION = '2026-12-27-deep115440'/);
});

test('J6: insane vault-usage and rate-limit counters rerun ensure and heal', async (ctx) => {
  const f = adapter(ctx);
  await ensureStorageSchema(f.db);
  const accountKey = Buffer.alloc(32, 7).toString('base64');
  f.sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) " +
    "VALUES('owner','owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')")
    .run();
  f.sqlite.prepare(
    "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES('f1','owner','abcd','now','now')")
    .run();
  f.sqlite.prepare(
    "INSERT INTO login_attempts_ip(ip,attempts,locked_until,updated_at,version) VALUES('1.2.3.4',1,NULL,?,0)")
    .run(Date.now());
  f.sqlite.prepare(
    "INSERT INTO rate_limit_buckets(bucket_key,count,expires_at,updated_at,version) VALUES('budget:x:1',1,?,?,0)")
    .run(Date.now() + 60000, Date.now());

  (StorageService as any).schemaVerified = false;
  await new StorageService(f.db, accountKey).initializeDatabase();
  assert.equal(
    f.one("SELECT value FROM config WHERE key = 'schema.version'").value,
    '2026-12-27-deep115440');

  // Poison both counters; the version stamp stays current, so
  // only the cold probe sanity can force the ensure rerun.
  f.sqlite.prepare(
    "UPDATE user_vault_usage SET bytes = 'junk', folder_rows = -2 WHERE user_id = 'owner'")
    .run();
  f.sqlite.prepare(
    "INSERT INTO user_vault_usage(user_id,bytes,cipher_rows,folder_rows,send_rows,domain_rows) " +
    "VALUES('ghost',-5,0,0,0,0)").run();
  f.sqlite.prepare(
    "UPDATE rate_limit_counters SET row_count = 'junk' WHERE name = 'login'").run();
  f.sqlite.prepare(
    "UPDATE rate_limit_counters SET row_count = -3 WHERE name = 'strict'").run();

  (StorageService as any).schemaVerified = false;
  await new StorageService(f.db, accountKey).initializeDatabase();

  const usage = f.one(
    'SELECT bytes, folder_rows, typeof(bytes) AS bytes_type FROM user_vault_usage WHERE user_id = ?',
    'owner');
  assert.equal(usage.bytes_type, 'integer');
  assert.equal(usage.bytes, 4);
  assert.equal(usage.folder_rows, 1);
  assert.equal(
    f.one("SELECT COUNT(*) AS n FROM user_vault_usage WHERE user_id = 'ghost'").n, 0);
  assert.equal(
    f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").row_count, 1);
  assert.equal(
    f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'strict'").row_count, 1);
});

test('J7: maintenance sweep anchors to the primary at entry', async (ctx) => {
  const f = adapter(ctx);
  await ensureStorageSchema(f.db);
  f.calls.sessions.length = 0;
  const env = { DB: f.db } as unknown as Env;
  const result = await runMaintenanceSweep(
    env, Date.UTC(2026, 0, 1, 12, 30, 0));
  assert.equal(result.skipped, false);
  assert.ok(f.calls.sessions.length >= 1);
  assert.ok(f.calls.sessions.every((s) => s === 'first-primary'));
});

test('J8: denied reserves read in-batch; recordFailedLogin anchors', async (ctx) => {
  const f = adapter(ctx);
  const service = new RateLimitService(f.db);

  const first = await service.checkLoginAttempt('9.9.9.9');
  assert.equal(first.allowed, true);
  f.sqlite.prepare(
    'UPDATE login_attempts_ip SET attempts = 999, locked_until = ? WHERE ip = ?')
    .run(Date.now() + 600000, '9.9.9.9');
  let batchesBefore = f.calls.batches.length;
  let firstsBefore = f.calls.firsts;
  const denied = await service.checkLoginAttempt('9.9.9.9');
  assert.equal(denied.allowed, false);
  assert.ok((denied.retryAfterSeconds || 0) > 0);
  assert.ok((denied.retryAfterSeconds || 0) <= 600);
  assert.deepEqual(f.calls.batches.slice(batchesBefore), [3]);
  assert.equal(f.calls.firsts, firstsBefore);

  const account = await service.reserveAccountLoginAttempt('account:owner');
  assert.equal(account.allowed, true);
  f.sqlite.prepare(
    'UPDATE login_attempts_ip SET attempts = 999, locked_until = ? WHERE ip = ?')
    .run(Date.now(), 'account:owner');
  batchesBefore = f.calls.batches.length;
  firstsBefore = f.calls.firsts;
  const accountDenied = await service.reserveAccountLoginAttempt('account:owner');
  assert.equal(accountDenied.allowed, false);
  assert.ok((accountDenied.retryAfterSeconds || 0) > 3500);
  assert.deepEqual(f.calls.batches.slice(batchesBefore), [3]);
  assert.equal(f.calls.firsts, firstsBefore);

  f.calls.sessions.length = 0;
  const recorded = await service.recordFailedLogin('9.9.9.9');
  assert.equal(recorded.locked, true);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
});
