import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { handleRequest, UNAUTHENTICATED_MAX_BODY_BYTES } from '../src/router';
import { RateLimitService } from '../src/services/ratelimit';
import { resetAuditSamplingForTests, safeWriteAuditEventSampled } from '../src/services/audit-events';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { LIMITS } from '../src/config/limits';
import type { Env } from '../src/types';

// Regression coverage for unauthenticated body buffering and failed-login
// D1 write amplification: rate limit / auth before body reads, a small
// unauthenticated body cap with Content-Length precheck and streaming
// abort, merged login reservation, sampled failure audit, and capped
// probabilistic cleanup.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const writes: string[] = [];
  const prepare = (sql: string, values: any[] = []): any => {
    const record = () => {
      if (/^\s*(INSERT|UPDATE|DELETE|CREATE|ALTER|REPLACE)\b/i.test(sql)) writes.push(sql);
    };
    return {
      bind: (...args: any[]) => prepare(sql, args),
      run: async () => {
        record();
        if (/RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, results, meta: { changes: results.length } };
        }
        return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
      },
      first: async () => {
        record();
        return sqlite.prepare(sql).get(...values) ?? null;
      },
      all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
    };
  };
  let batchChain: Promise<unknown> = Promise.resolve();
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
      const result = batchChain.then(run, run);
      batchChain = result.catch(() => undefined);
      return result;
    },
  };
  await ensureStorageSchema(db);
  resetAuditSamplingForTests();
  RateLimitService.resetCleanupStateForTests();
  writes.length = 0;
  const env = {
    DB: db,
    JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
  } as unknown as Env;
  return { sqlite, db, env, writes };
}

// Note: Node's fetch prefetches one chunk into its internal buffer even
// when the body is never accessed, so "never read" asserts pulled <= 1.
function chunkedRequest(url: string, chunks: Uint8Array[], headers: Record<string, string> = {}) {
  let pulled = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled >= chunks.length) { controller.close(); return; }
      controller.enqueue(chunks[pulled]);
      pulled += 1;
    },
  });
  const request = new Request(url, {
    method: 'POST',
    headers,
    body: stream,
    // @ts-expect-error Node fetch streaming body requires duplex
    duplex: 'half',
  });
  return { request, pulled: () => pulled };
}

const kbChunks = (count: number) => Array.from({ length: count }, () => new Uint8Array(1024).fill(120));

test('oversized Content-Length is rejected before body read and before any D1 write', async (ctx) => {
  const f = await fixture(ctx);
  for (const headers of [
    { 'CF-Connecting-IP': '203.0.113.1' },
    // A stale/forged Authorization header does not raise the cap on a
    // public endpoint.
    { 'CF-Connecting-IP': '203.0.113.1', Authorization: 'Bearer forged' },
  ]) {
    const { request, pulled } = chunkedRequest('https://vault.test/identity/accounts/prelogin', kbChunks(10), {
      ...headers,
      'Content-Type': 'application/json',
      'Content-Length': '1000000',
    });
    const response = await handleRequest(request, f.env);
    assert.equal(response.status, 413);
    assert.ok(pulled() <= 1, `body must not be read, pulled ${pulled()}`);
  }
  assert.equal(f.writes.length, 0, `no rate-limit bucket may be consumed, got: ${f.writes.join(' | ')}`);
});

test('chunked unauthenticated body is stream-counted and aborted at the small cap', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Math, 'random', () => 0.99);
  const { request, pulled } = chunkedRequest(
    'https://vault.test/identity/accounts/prelogin',
    kbChunks(4096),
    { 'CF-Connecting-IP': '203.0.113.2', 'Content-Type': 'application/json' }
  );
  const response = await handleRequest(request, f.env);
  assert.equal(response.status, 413);
  const capChunks = UNAUTHENTICATED_MAX_BODY_BYTES / 1024;
  assert.ok(pulled() <= capChunks + 2, `pulled ${pulled()} chunks, cap is ${capChunks}`);
  // The IP bucket was consumed before the body was read.
  const bucket = f.sqlite.prepare(
    "SELECT count FROM rate_limit_buckets WHERE bucket_key LIKE 'ip4:203.0.113.2:public-sensitive:%'"
  ).get() as any;
  assert.equal(bucket.count, 1);

  // A legitimate small chunked body still works.
  const body = new TextEncoder().encode(JSON.stringify({ email: 'owner@example.test' }));
  const legit = chunkedRequest('https://vault.test/identity/accounts/prelogin',
    [body.slice(0, 5), body.slice(5)], { 'CF-Connecting-IP': '203.0.113.2', 'Content-Type': 'application/json' });
  assert.equal((await handleRequest(legit.request, f.env)).status, 200);
});

test('exhausted IP bucket rejects before the body is read at all', async (ctx) => {
  const f = await fixture(ctx);
  const nowSec = Math.floor(Date.now() / 1000);
  for (const windowStart of [nowSec - (nowSec % 60), nowSec - (nowSec % 60) + 60]) {
    f.sqlite.prepare('INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?, 30, ?, ?)')
      .run(`ip4:203.0.113.3:public-sensitive:${windowStart}`, (windowStart + 60) * 1000, Date.now());
  }
  const { request, pulled } = chunkedRequest(
    'https://vault.test/identity/accounts/prelogin',
    kbChunks(4096),
    { 'CF-Connecting-IP': '203.0.113.3', 'Content-Type': 'application/json' }
  );
  const response = await handleRequest(request, f.env);
  assert.equal(response.status, 429);
  assert.ok(pulled() <= 1, `rate limit must precede body read, pulled ${pulled()}`);
});

test('anonymous and forged-token chunked bodies to authenticated routes are never read', async (ctx) => {
  const f = await fixture(ctx);
  for (const headers of [
    { 'CF-Connecting-IP': '203.0.113.4', 'Content-Type': 'application/json' },
    { 'CF-Connecting-IP': '203.0.113.4', 'Content-Type': 'application/json', Authorization: 'Bearer forged.token.value' },
  ]) {
    const { request, pulled } = chunkedRequest('https://vault.test/api/ciphers', kbChunks(4096), headers);
    const response = await handleRequest(request, f.env);
    assert.equal(response.status, 401);
    assert.ok(pulled() <= 1, `body must not be read, pulled ${pulled()}`);
  }
});

test('authenticated bodies keep the large cap; register keeps working under the small cap', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Math, 'random', () => 0.99);
  f.sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at)
    VALUES('owner','owner@example.test','hash','key',1,6,32,4,'stamp','now','now')`);
  const storage = new StorageService(f.db);
  const token = await new AuthService(f.env).generateAccessToken((await storage.getUser('owner@example.test'))!);

  // ~300 KiB chunked authenticated body: over the unauthenticated cap,
  // well under the authenticated one, must not be 413.
  const cipherBody = new TextEncoder().encode(JSON.stringify({ type: 1, name: '2.' + 'x'.repeat(300 * 1024) }));
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < cipherBody.length; i += 16384) chunks.push(cipherBody.slice(i, i + 16384));
  const authed = chunkedRequest('https://vault.test/api/ciphers', chunks, {
    'CF-Connecting-IP': '203.0.113.5', 'Content-Type': 'application/json', Authorization: `Bearer ${token}`,
  });
  assert.notEqual((await handleRequest(authed.request, f.env)).status, 413);

  // Declared 1 MiB with a valid token passes the precheck (handler then
  // rejects the actual small payload, not the size).
  const declared = await handleRequest(new Request('https://vault.test/api/ciphers', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.5', 'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`, 'Content-Length': '1000000',
    },
    body: '{}',
  }), f.env);
  assert.notEqual(declared.status, 413);

  // Register payload under the unauthenticated cap reaches the handler;
  // over it is 413.
  const register = (nameBytes: number) => handleRequest(new Request('https://vault.test/api/accounts/register', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.5', 'Content-Type': 'application/json', Origin: 'https://vault.test' },
    body: JSON.stringify({ email: 'new@example.test', name: 'x'.repeat(nameBytes) }),
  }), f.env);
  assert.notEqual((await register(200 * 1024)).status, 413);
  assert.equal((await register(300 * 1024)).status, 413);
});

test('failed password login costs five D1 writes and coalesces failure audit', async (ctx) => {
  const f = await fixture(ctx);
  // Keep probabilistic cleanup/prune out of the write count.
  ctx.mock.method(Math, 'random', () => 0.99);
  const email = 'unknown@example.test';
  const attempt = () => handleRequest(new Request('https://vault.test/identity/connect/token', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.6', 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: email, password: 'wrong-hash' }),
  }), f.env);
  const auditCount = () => (f.sqlite.prepare('SELECT COUNT(*) AS n FROM audit_logs').get() as any).n;

  // Warm-up failure: first failure audit is written immediately.
  assert.equal((await attempt()).status, 400);
  assert.equal(auditCount(), 1);

  for (let i = 0; i < 2; i += 1) {
    f.writes.length = 0;
    assert.equal((await attempt()).status, 400);
    // Public IP bucket + its strict-row counter + login reservation
    // row + account-budget row + their login-row counter. No
    // verification-budget bucket, no separate failure-record write,
    // no per-guess audit insert.
    assert.equal(f.writes.length, 5, f.writes.join(' | '));
    assert.match(f.writes[0], /INSERT INTO rate_limit_buckets/);
    assert.match(f.writes[1], /UPDATE rate_limit_counters/);
    assert.match(f.writes[2], /INSERT INTO login_attempts_ip/);
    assert.match(f.writes[3], /INSERT INTO login_attempts_ip/);
    assert.match(f.writes[4], /UPDATE rate_limit_counters/);
    assert.equal(auditCount(), 1, 'repeat failures coalesce instead of inserting audit rows');
  }
  const verificationBuckets = f.sqlite.prepare(
    "SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key LIKE '%login-verification%'"
  ).get() as any;
  assert.equal(verificationBuckets.n, 0);

  // The failure that trips the lock always writes audit, carrying the
  // coalesced count of the suppressed failures.
  const subjectHash = createHash('sha256').update(`password:${email}`).digest('hex');
  const loginKey = `ip4:203.0.113.6:login:password:${subjectHash}`;
  f.sqlite.prepare('UPDATE login_attempts_ip SET attempts = 9, locked_until = NULL, updated_at = ? WHERE ip = ?')
    .run(Date.now(), loginKey);
  assert.equal((await attempt()).status, 429);
  assert.equal(auditCount(), 2);
  const lockAudit = f.sqlite.prepare('SELECT metadata FROM audit_logs ORDER BY rowid DESC LIMIT 1').get() as any;
  assert.equal(JSON.parse(lockAudit.metadata).count, 3);

  // While locked, further attempts are refused and add no audit row.
  assert.equal((await attempt()).status, 429);
  assert.equal(auditCount(), 2);
});

test('account budget hard cap and concurrent login reservation are preserved', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Math, 'random', () => 0.99);
  const limiter = new RateLimitService(f.db);
  const max = LIMITS.rateLimit.accountLoginMaxAttemptsPerHour;
  for (let i = 0; i < max; i += 1) {
    assert.equal((await limiter.reserveAccountLoginAttempt('account:cap')).allowed, true);
  }
  assert.equal((await limiter.reserveAccountLoginAttempt('account:cap')).allowed, false);
  await limiter.refundAccountLoginAttempt('account:cap');
  assert.equal((await limiter.reserveAccountLoginAttempt('account:cap')).allowed, true);
  assert.equal((await limiter.reserveAccountLoginAttempt('account:cap')).allowed, false);

  // Concurrent checks reserve atomically in the failure row itself:
  // exactly the cap is admitted, with no bucket-table writes at all.
  const results = await Promise.all(Array.from({ length: 40 }, () => limiter.checkLoginAttempt('burst-key')));
  const admitted = results.filter((r) => r.allowed);
  assert.equal(admitted.length, LIMITS.rateLimit.loginMaxAttempts);
  const buckets = f.sqlite.prepare('SELECT COUNT(*) AS n FROM rate_limit_buckets').get() as any;
  assert.equal(buckets.n, 0);

  // Success refunds exactly its own slot, reopening exactly one.
  await limiter.clearLoginAttempts('burst-key', admitted[0].reservationKey);
  assert.equal((await limiter.checkLoginAttempt('burst-key')).allowed, true);
  assert.equal((await limiter.checkLoginAttempt('burst-key')).allowed, false);

  // recordFailedLogin is read-only and reports the lock.
  f.writes.length = 0;
  const failed = await limiter.recordFailedLogin('burst-key');
  assert.equal(failed.locked, true);
  assert.ok((failed.retryAfterSeconds || 0) > 0);
  assert.equal(f.writes.length, 0);
});

test('sampled audit coalesces repeats, forces on demand, and carries counts', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Math, 'random', () => 0.99);
  const event = {
    action: 'auth.login.failed.bad_password', category: 'auth' as const, level: 'warn' as const,
    targetType: 'user', targetId: 'owner', metadata: { grantType: 'password' },
  };
  const t0 = Date.now();
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'k', { nowMs: t0 }), true);
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'k', { nowMs: t0 + 1000 }), false);
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'k', { nowMs: t0 + 2000, force: true }), true);
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'k', { nowMs: t0 + 3000 }), false);
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'k', { nowMs: t0 + 63_000 }), true);
  // A different key is not suppressed by the first key's window.
  assert.equal(await safeWriteAuditEventSampled(f.env, event, 'other', { nowMs: t0 + 63_500 }), true);

  const rows = f.sqlite.prepare('SELECT metadata FROM audit_logs ORDER BY rowid').all() as any[];
  assert.equal(rows.length, 4);
  assert.equal(JSON.parse(rows[0].metadata).count, undefined);
  assert.equal(JSON.parse(rows[1].metadata).count, 2);
  assert.equal(JSON.parse(rows[2].metadata).count, 2);
});

test('probabilistic cleanup deletes at most the hard cap per run', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Math, 'random', () => 0);
  const limiter = new RateLimitService(f.db);
  const stale = Date.now() - 31 * 24 * 60 * 60 * 1000;
  const insertLogin = f.sqlite.prepare('INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 1, NULL, ?)');
  for (let i = 0; i < 600; i += 1) insertLogin.run(`stale-${i}`, stale);
  RateLimitService.resetCleanupStateForTests();
  assert.equal((await limiter.checkLoginAttempt('cleanup-probe')).allowed, true);
  const staleLeft = f.sqlite.prepare(
    "SELECT COUNT(*) AS n FROM login_attempts_ip WHERE ip LIKE 'stale-%'"
  ).get() as any;
  assert.equal(staleLeft.n, 100);

  const insertBucket = f.sqlite.prepare('INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?, 1, ?, ?)');
  for (let i = 0; i < 600; i += 1) insertBucket.run(`expired-${i}`, Date.now() - 1000, Date.now());
  RateLimitService.resetCleanupStateForTests();
  assert.equal((await limiter.consumeBudget('cleanup-probe-bucket', 10)).allowed, true);
  const expiredLeft = f.sqlite.prepare(
    "SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key LIKE 'expired-%'"
  ).get() as any;
  assert.equal(expiredLeft.n, 100);
});
