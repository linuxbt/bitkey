import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import {
  createPasskeyUserVerificationToken,
  verifyPasskeyUserVerificationToken,
} from '../src/utils/user-verification-token';

// deep23040 batch A (auth surface, low):
// 1. existing device with empty session_stamp + concurrent first
//    fill: refresh token must rebind to the filled stamp instead
//    of staying bound to this login's candidate (dead session).
// 2. verifyPassword: reserveAccountLoginAttempt throwing fails
//    closed (audit + false, budget_exceeded shape), never a 500.
// 3. passkey UVT stampDigest compared in constant time (behavior:
//    same stamp passes, rotated stamp refused).

const OWNER = 'owner';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/^\s*SELECT\b/i.test(sql)) {
        return { success: true, meta: { changes: 0 }, results: sqlite.prepare(sql).all(...values) };
      }
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  // Login fires reserve + lookup batches in parallel; one sqlite
  // connection cannot nest transactions, so serialize batches.
  let batchQueue: Promise<unknown> = Promise.resolve();
  const db: any = {
    prepare,
    batch(statements: any[]) {
      const run = async () => {
        sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) results.push(await statement.run());
          sqlite.exec('COMMIT');
          return results;
        } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
      };
      const result = batchQueue.then(run, run);
      batchQueue = result.catch(() => undefined);
      return result;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const seedDevice = (sessionStamp: string | null) => {
    sqlite.prepare(
      'INSERT INTO devices(user_id,device_identifier,name,type,session_stamp,created_at,updated_at) VALUES(?,?,?,?,?,?,?)'
    ).run(OWNER, 'device-1', 'Phone', 1, sessionStamp,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const login = () => handleToken(new Request('https://vault.test/identity/connect/token', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'password',
      username: 'owner@example.test',
      password: 'hash',
      client_id: 'mobile',
      deviceIdentifier: 'device-1',
      deviceName: 'Phone',
      deviceType: '1',
    }),
  }), env);
  const dstampOf = (accessToken: string) =>
    JSON.parse(Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8')).dstamp;
  return { sqlite, env, one, seedDevice, login, dstampOf };
}

test('deep23040-1: empty-stamp device, concurrent first fill rebinds refresh token', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('');
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  // Concurrent login fills the stamp after this login's lookup but
  // before its final batch: the guarded upsert then cannot land.
  const original = StorageService.prototype.deviceUpsertStatement;
  ctx.mock.method(StorageService.prototype, 'deviceUpsertStatement', function (this: any, ...args: any[]) {
    f.sqlite.prepare("UPDATE devices SET session_stamp='concurrent-stamp' WHERE user_id=? AND device_identifier=?")
      .run(OWNER, 'device-1');
    return (original as any).apply(this, args);
  });

  const res = await f.login();
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(f.one('SELECT session_stamp AS s FROM devices').s, 'concurrent-stamp');
  const refresh = f.one('SELECT device_identifier AS d, device_session_stamp AS s FROM refresh_tokens');
  assert.ok(refresh, 'refresh token issued');
  assert.equal(refresh.d, 'device-1');
  assert.equal(refresh.s, 'concurrent-stamp',
    'refresh bound to the filled stamp, not the dead candidate');
  assert.equal(f.dstampOf(body.access_token), 'concurrent-stamp');
});

test('deep23040-1: empty-stamp device, no race still fills and binds consistently', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice(null);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const res = await f.login();
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  const stamp = f.one('SELECT session_stamp AS s FROM devices').s;
  assert.ok(stamp, 'stamp filled');
  assert.equal(f.one('SELECT device_session_stamp AS s FROM refresh_tokens').s, stamp);
  assert.equal(f.dstampOf(body.access_token), stamp);
});

test('deep23040-1: rebind failure refuses login and drops the refresh token', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('');
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const original = StorageService.prototype.deviceUpsertStatement;
  ctx.mock.method(StorageService.prototype, 'deviceUpsertStatement', function (this: any, ...args: any[]) {
    f.sqlite.prepare("UPDATE devices SET session_stamp='concurrent-stamp' WHERE user_id=? AND device_identifier=?")
      .run(OWNER, 'device-1');
    return (original as any).apply(this, args);
  });
  ctx.mock.method(StorageService.prototype, 'rebindRefreshTokenDeviceStamp', async () => false);

  const res = await f.login();
  assert.equal(res.status, 400);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM refresh_tokens').n, 0,
    'no dead refresh token left behind');
});

test('deep23040-2: reserve throwing fails closed with budget_exceeded audit', async (ctx) => {
  const f = await fixture(ctx);
  resetAuditSamplingForTests();
  ctx.after(() => resetAuditSamplingForTests());
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => {
    throw new Error('limiter down');
  });
  const auth = new AuthService(f.env);
  // Even a would-be-correct proof is refused, without throwing.
  assert.equal(await auth.verifyPassword('correct', 'stored', 'owner@example.test', OWNER), false);
  const logs = f.sqlite.prepare(
    "SELECT actor_user_id, metadata FROM audit_logs WHERE action='auth.password.failed'"
  ).all() as any[];
  assert.equal(logs.length, 1);
  assert.equal(logs[0].actor_user_id, OWNER);
  assert.match(logs[0].metadata, /budget_exceeded/);
});

test('deep23040-3: passkey UVT stamp digest gate unchanged', async (ctx) => {
  const f = await fixture(ctx);
  const token = await createPasskeyUserVerificationToken(
    f.env, OWNER, 'backup.settings.repair', 'stamp-a');
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, token, OWNER, 'backup.settings.repair', 'stamp-a'), true);
  // Rotated stamp: same-length digest mismatch refused.
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, token, OWNER, 'backup.settings.repair', 'stamp-b'), false);
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, token, 'someone-else', 'backup.settings.repair', 'stamp-a'), false);
});
