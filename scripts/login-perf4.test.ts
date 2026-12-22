import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { RateLimitService } from '../src/services/ratelimit';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';

// Token login budget: 6 D1 round trips total including the public
// gate. The handler itself must stay at: merged reserve batch (1),
// login lookup batch (1), TOTP consume (1), final batch (1), audit
// write concurrent with the final batch (1).
function makeDb(sqlite: DatabaseSync, counter: { trips: number }): any {
  const execStatement = (sql: string, values: any[]) => {
    if (/RETURNING|^\s*(SELECT|PRAGMA)/i.test(sql)) {
      return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
    }
    const result = sqlite.prepare(sql).run(...values);
    return { success: true, results: [], meta: { changes: Number(result.changes) } };
  };
  return {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { counter.trips++; return execStatement(sql, values); },
        async all() { counter.trips++; return execStatement(sql, values); },
        async first() {
          counter.trips++;
          return sqlite.prepare(sql).get(...values) ?? null;
        },
        _exec() { return execStatement(sql, values); },
      };
      return statement;
    },
    async batch(statements: any[]) {
      counter.trips++;
      sqlite.exec('BEGIN');
      try {
        const out = statements.map((statement) => statement._exec());
        sqlite.exec('COMMIT');
        return out;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

test('merged login reserve is one round trip and counts both rows', async () => {
  const sqlite = new DatabaseSync(':memory:');
  const counter = { trips: 0 };
  const db = makeDb(sqlite, counter);
  await ensureStorageSchema(db);
  RateLimitService.markTablesReady(db);
  const limiter = new RateLimitService(db);

  counter.trips = 0;
  const first = await limiter.reserveLoginBudgets('1.2.3.4:login:password:abc', 'account:login:password:abc');
  assert.equal(first.login.allowed, true);
  assert.equal(first.account.allowed, true);
  assert.equal(counter.trips, 1, 'IP + account reserve in one batch');
  const rowCount = sqlite.prepare("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").get() as any;
  assert.equal(rowCount.row_count, 2, 'counter counts both new rows');

  counter.trips = 0;
  const second = await limiter.reserveLoginBudgets('1.2.3.4:login:password:abc', 'account:login:password:abc');
  assert.equal(second.login.allowed, true);
  assert.equal(counter.trips, 1);
  const rowCount2 = sqlite.prepare("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").get() as any;
  assert.equal(rowCount2.row_count, 2, 'existing rows do not recount');

  // Success clears ride one batch and remove the account budget row.
  counter.trips = 0;
  const storage = new StorageService(db);
  await storage.batchStatements(
    limiter.loginSuccessClearStatements('1.2.3.4:login:password:abc', first.login.reservationKey, 'account:login:password:abc')
  );
  assert.equal(counter.trips, 1, 'budget clears in one batch');
  const remaining = sqlite.prepare('SELECT ip, attempts FROM login_attempts_ip ORDER BY ip').all() as any[];
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0].attempts, 1, 'one of two IP reservations released');
  sqlite.close();
});

test('login lookup is one round trip for user + credentials + device', async () => {
  const sqlite = new DatabaseSync(':memory:');
  const counter = { trips: 0 };
  const db = makeDb(sqlite, counter);
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    'INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)'
  ).run('user-1', 'owner@example.com', 'hash', 'key', 1, 6, 'stamp', now, now);
  sqlite.prepare(
    'INSERT INTO devices(user_id,device_identifier,name,type,session_stamp,created_at,updated_at) VALUES(?,?,?,?,?,?,?)'
  ).run('user-1', 'device-1', 'Browser', 14, 'device-stamp', now, now);

  const storage = new StorageService(db);
  counter.trips = 0;
  const lookup = await storage.getLoginLookup('owner@example.com', 'device-1');
  assert.equal(counter.trips, 1, 'user + credentials + device in one batch');
  assert.equal(lookup.user?.id, 'user-1');
  assert.deepEqual(lookup.twoFactorCredentials, []);
  assert.equal(lookup.device?.sessionStamp, 'device-stamp');

  counter.trips = 0;
  const missing = await storage.getLoginLookup('nobody@example.com', 'device-1');
  assert.equal(counter.trips, 1);
  assert.equal(missing.user, null);
  assert.equal(missing.device, null, 'device is scoped to the account, not the identifier alone');
  sqlite.close();
});

test('token handler stays on merged batches; profile is not refetched', () => {
  const identity = readFileSync('src/handlers/identity.ts', 'utf8');
  assert.ok(identity.includes('reserveLoginBudgets'), 'merged reserve');
  assert.ok(identity.includes('getLoginLookup'), 'merged lookup');
  assert.ok(identity.includes('loginSuccessClearStatements'), 'final batch clears');
  assert.ok(identity.includes('loginRefundStatements'), 'challenge refund batch');
  const app = readFileSync('webapp/src/App.tsx', 'utf8');
  assert.ok(app.includes("queryClient.setQueryData(\n          ['profile'"), 'profile seeded at login');
  assert.ok(app.includes("location === '/backup' || location === '/logs'"), 'two-factor status deferred');
});
