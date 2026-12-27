import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { RateLimitService, cleanupRateLimitTables } from '../src/services/ratelimit';
import { runMaintenanceSweep, MAINTENANCE_CAPS } from '../src/services/maintenance-sweep';
import { parseDirectUploadPayload } from '../src/utils/direct-upload';
import { LIMITS } from '../src/config/limits';
import type { Env } from '../src/types';

// deep480 group D regressions (quota cleanup):
// 1. Unauthenticated temp tables: hard ceiling enforced synchronously
//    on row creation (counter-driven eviction, no OFFSET trim scan),
//    cron cleanup drains backlogs in large batches, and live
//    account/Send budget rows are never trimmed/evicted (that would
//    reset the cross-IP guessing budget).
// 2. Maintenance sweep: expired deletes every tick via indexes;
//    whole-table window cap scans are tiered hourly/daily instead of
//    every 5 minutes (audit 50k x 288/day read-quota burn).
// 3. Multipart direct upload: cap follows expectedSize; declared
//    oversize rejected pre-read, chunked oversize stream-counted and
//    aborted at expected+overhead instead of buffering maxFileSize.

const CAP = LIMITS.storage.maxUnauthenticatedTempRows;

function makeDb(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values); return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        if (!nestedTx) sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
  RateLimitService.resetCleanupStateForTests();
  const count = (sql: string) => (sqlite.prepare(sql).get() as any).n as number;
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, count, one };
}

test('1: login hard ceiling evicts oldest IP rows, never live budget/locked rows', async (ctx) => {
  const f = makeDb(ctx);
  const now = Date.now();
  // Old-shape table (pre-version-column) to cover the migration path.
  f.sqlite.exec(
    `CREATE TABLE login_attempts_ip (
       ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL,
       locked_until INTEGER, updated_at INTEGER NOT NULL)`
  );
  // Live budget rows are the OLDEST rows: the old OFFSET trim deleted
  // exactly these first, resetting the guessing budget.
  f.sqlite.prepare(
    'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, ?, ?, ?)'
  ).run('account:login:password:owner', 30, now, now - 200_000);
  f.sqlite.prepare(
    'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, ?, ?, ?)'
  ).run('send:password:send-1', 29, now, now - 199_000);
  // Currently locked IP row, also old.
  f.sqlite.prepare(
    'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, ?, ?, ?)'
  ).run('ip4:203.0.113.9:login:password:x', 10, now + 60_000, now - 198_000);
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ${CAP - 3})
     INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at)
     SELECT 'ip4:198.51.100.' || n || ':login:password:y', 1, NULL, ${now - 100_000} + n FROM seq`
  );
  assert.equal(f.count('SELECT COUNT(*) AS n FROM login_attempts_ip'), CAP);

  await cleanupRateLimitTables(f.db, now);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM login_attempts_ip'), CAP,
    'at ceiling, cleanup trims nothing');
  assert.equal(f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").row_count, CAP);

  const limiter = new RateLimitService(f.db);
  // Creating a new budget row evicts the oldest evictable IP row
  // synchronously: total stays at the ceiling, budgets intact.
  assert.equal((await limiter.reserveAccountLoginAttempt('account:login:password:new')).allowed, true);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM login_attempts_ip'), CAP);
  assert.equal(
    f.one("SELECT attempts FROM login_attempts_ip WHERE ip = 'account:login:password:owner'").attempts,
    30, 'live account budget row never evicted');
  assert.equal(
    f.one("SELECT attempts FROM login_attempts_ip WHERE ip = 'send:password:send-1'").attempts,
    29, 'live Send budget row never evicted');
  assert.equal(
    f.count("SELECT COUNT(*) AS n FROM login_attempts_ip WHERE ip = 'ip4:203.0.113.9:login:password:x'"),
    1, 'locked row never evicted');
  // The exhausted owner budget is still exhausted (not reset by trim).
  assert.equal(
    (await limiter.reserveAccountLoginAttempt('account:login:password:owner')).allowed,
    false);

  // Same for a new IP row.
  assert.equal((await limiter.checkLoginAttempt('ip4:192.0.2.1:login:password:z')).allowed, true);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM login_attempts_ip'), CAP);
  assert.equal(f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").row_count, CAP);
});

test('1: strict buckets hard ceiling evicts soonest-expiring, instance bucket survives', async (ctx) => {
  const f = makeDb(ctx);
  const now = Date.now();
  f.sqlite.exec(
    `CREATE TABLE rate_limit_buckets (
       bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL,
       expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
     CREATE TABLE login_attempts_ip (
       ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL,
       locked_until INTEGER, updated_at INTEGER NOT NULL);
     WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ${CAP})
     INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at)
     SELECT 'ip-' || n || ':public:1', 1, ${now + 60_000} + n, ${now} FROM seq;
     INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at)
     VALUES('instance:vaultWrites:1', 5, ${now + 86_400_000}, ${now})`
  );
  await cleanupRateLimitTables(f.db, now);
  const caller = () => f.count(
    "SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE substr(bucket_key, 1, 9) <> 'instance:' " +
    "AND substr(bucket_key, 1, 2) <> '__'");
  assert.equal(caller(), CAP);

  const limiter = new RateLimitService(f.db);
  assert.equal((await limiter.consumeStrictBudget('ip-new:public', 10)).allowed, true);
  assert.equal(caller(), CAP, 'creation evicts synchronously, ceiling is hard');
  assert.equal(
    f.count("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:%'"),
    1, 'instance daily-quota bucket never evicted');
  assert.equal(
    f.count("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key = 'ip-1:public:1'"),
    0, 'soonest-expiring caller bucket evicted first');
  assert.equal(f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'strict'").row_count, CAP);
});

test('1: cron cleanup drains large expired/stale backlogs in one tick', async (ctx) => {
  const f = makeDb(ctx);
  const now = Date.now();
  const limiter = new RateLimitService(f.db);
  await limiter.consumeStrictBudget('warmup', 10); // create tables/counters
  await limiter.checkLoginAttempt('warmup-key');
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 30000)
     INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at)
     SELECT 'expired-' || n, 1, ${now - 1000}, ${now - 2000} FROM seq;
     WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 30000)
     INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at)
     SELECT 'stale-' || n, 1, NULL, ${now - 2 * 60 * 60 * 1000} FROM seq`
  );
  // Budget row with expired window anchor but recent activity: budget
  // already reset by time, so cleanup may delete it.
  f.sqlite.prepare(
    'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 30, ?, ?)'
  ).run('account:login:password:expired-window', now - 2 * 60 * 60 * 1000, now - 10 * 60 * 1000);
  // Live budget row: must survive cleanup.
  f.sqlite.prepare(
    'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 30, ?, ?)'
  ).run('account:login:password:live-window', now - 10 * 60 * 1000, now - 60 * 1000);

  await cleanupRateLimitTables(f.db, now);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key LIKE 'expired-%'"), 0,
    '30k expired buckets drain in one cron cleanup (old cap: 10k)');
  assert.equal(f.count("SELECT COUNT(*) AS n FROM login_attempts_ip WHERE ip LIKE 'stale-%'"), 0,
    '30k stale login rows drain in one cron cleanup (old cap: 500)');
  assert.equal(
    f.count("SELECT COUNT(*) AS n FROM login_attempts_ip WHERE ip = 'account:login:password:expired-window'"),
    0, 'window-expired budget row deleted');
  assert.equal(
    f.one("SELECT attempts FROM login_attempts_ip WHERE ip = 'account:login:password:live-window'").attempts,
    30, 'live budget row survives cleanup');
  // Counters exact after the drain (warmup rows remain).
  assert.equal(
    f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'strict'").row_count,
    f.count("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE substr(bucket_key, 1, 2) <> '__' AND substr(bucket_key, 1, 9) <> 'instance:'"));
  assert.equal(
    f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").row_count,
    f.count("SELECT COUNT(*) AS n FROM login_attempts_ip WHERE substr(ip, 1, 2) <> '__'"));
});

test('1: concurrent first use does not race table/counter setup', async (ctx) => {
  const f = makeDb(ctx);
  f.sqlite.exec(
    `CREATE TABLE login_attempts_ip (
       ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL,
       locked_until INTEGER, updated_at INTEGER NOT NULL)`
  );
  const limiter = new RateLimitService(f.db);
  const results = await Promise.all(
    Array.from({ length: 40 }, () => limiter.reserveAccountLoginAttempt('account:login:password:burst'))
  );
  assert.equal(results.filter((r) => r.allowed).length,
    LIMITS.rateLimit.accountLoginMaxAttemptsPerHour);
  assert.equal(f.one("SELECT row_count FROM rate_limit_counters WHERE name = 'login'").row_count, 1);
});

test('2: maintenance sweep tiers window cap scans hourly/daily, expired deletes every tick', async (ctx) => {
  const f = makeDb(ctx);
  await ensureStorageSchema(f.db);
  const dayStart = Math.floor(Date.now() / 86_400_000) * 86_400_000;
  const now = dayStart + 12.5 * 60 * 60 * 1000; // 12:30 UTC: no heavy/daily slot
  const future = now + 7 * 24 * 60 * 60 * 1000;
  const iso = new Date(now).toISOString();
  f.sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,32,4,'stamp','admin',?,?)`
  ).run(iso, iso);
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 105)
     INSERT INTO refresh_tokens(token,user_id,expires_at,security_stamp,created_at,last_used_at,absolute_expires_at,family_id)
     SELECT 'tok-' || n, 'u1', ${future}, 'stamp', ${now}, ${now} + n, ${future},
            CASE WHEN n = 105 THEN 'fam-1' ELSE NULL END FROM seq;
     INSERT INTO refresh_tokens(token,user_id,expires_at,security_stamp,created_at,last_used_at,absolute_expires_at,family_id)
     VALUES('tok-expired','u1',${now - 1000},'stamp',${now},${now},${future},NULL)`
  );
  f.sqlite.exec('PRAGMA foreign_keys = OFF');
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 1005)
     INSERT INTO used_refresh_tokens(token,family_id,used_at)
     SELECT 'used-' || n, 'fam-1', ${now} + n FROM seq;
     INSERT INTO used_refresh_tokens(token,family_id,used_at) VALUES
       ('orphan-1','gone',${now}),('orphan-2','gone',${now}),('orphan-3','gone',${now})`
  );
  f.sqlite.exec('PRAGMA foreign_keys = ON');
  f.sqlite.exec(
    `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 15)
     INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at)
     SELECT 'trust-' || n, 'u1', 'dev-1', ${future} + n FROM seq;
     INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at)
     VALUES('trust-expired','u1','dev-1',${now - 1000});
     WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 25)
     INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,used_at,created_at)
     SELECT 'chal-' || n, 'login', 'u1', ${future}, NULL, ${now} + n FROM seq;
     INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,used_at,created_at)
     VALUES('chal-expired','login','u1',${now - 1000},NULL,${now - 2000});
     WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ${MAINTENANCE_CAPS.auditLogsPerActor + 5})
     INSERT INTO audit_logs(id,actor_user_id,action,category,level,created_at)
     SELECT printf('audit-%06d', n), 'u1', 'test', 'system', 'info', '${iso}' FROM seq`
  );
  const env = {
    DB: f.db,
    JWT_SECRET: 'test-secret-that-is-long-enough-for-tests',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString('base64'),
  } as unknown as Env;

  // Ordinary 5-minute tick: expired rows go, window cap scans do not run.
  const tick = await runMaintenanceSweep(env, now);
  assert.equal(tick.skipped, false);
  assert.equal(tick.heavyCapsRun, false);
  assert.equal(tick.dailyCapsRun, false);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM refresh_tokens'), 105, 'expired deleted, cap deferred');
  assert.equal(f.count('SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens'), 15);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM webauthn_challenges'), 25);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM used_refresh_tokens'), 1008, 'daily tier deferred');
  assert.equal(f.count('SELECT COUNT(*) AS n FROM audit_logs'), MAINTENANCE_CAPS.auditLogsPerActor + 5);

  // Sweep indexes ensured for the expired/window predicates.
  const indexes = f.sqlite
    .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
    .all() as any[];
  const indexNames = new Set(indexes.map((row) => row.name));
  for (const name of [
    'idx_refresh_tokens_expires',
    'idx_used_refresh_tokens_family_recent',
    'idx_trusted_tokens_expires',
    'idx_webauthn_challenges_scope_recent',
    'idx_audit_logs_actor_recent',
  ]) {
    assert.ok(indexNames.has(name), `missing sweep index ${name}`);
  }

  // First tick of the next UTC day: hourly + daily tiers both run.
  const daily = await runMaintenanceSweep(env, dayStart + 86_400_000 + 60_000);
  assert.equal(daily.heavyCapsRun, true);
  assert.equal(daily.dailyCapsRun, true);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM refresh_tokens'), MAINTENANCE_CAPS.refreshTokensPerUser);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM used_refresh_tokens WHERE family_id = 'fam-1'"),
    MAINTENANCE_CAPS.usedRefreshTokensPerFamily);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM used_refresh_tokens WHERE family_id = 'gone'"), 0);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens'),
    MAINTENANCE_CAPS.trustedTokensPerDevice);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM webauthn_challenges'),
    MAINTENANCE_CAPS.webauthnChallengesPerScopeUser);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM audit_logs'), MAINTENANCE_CAPS.auditLogsPerActor);
});

function multipartBody(fileBytes: number, fileName = 'a.bin'): Uint8Array {
  const head = `--x\r\nContent-Disposition: form-data; name="data"; filename="${fileName}"\r\n` +
    'Content-Type: application/octet-stream\r\n\r\n';
  const tail = '\r\n--x--\r\n';
  const body = new Uint8Array(head.length + fileBytes + tail.length);
  body.set(new TextEncoder().encode(head), 0);
  body.fill(0x41, head.length, head.length + fileBytes);
  body.set(new TextEncoder().encode(tail), head.length + fileBytes);
  return body;
}

function streamRequest(
  chunks: () => Uint8Array | null,
  headers: Record<string, string>
): { request: Request; pulled: () => number } {
  let pulled = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulled += 1;
      const chunk = chunks();
      if (!chunk) { controller.close(); return; }
      controller.enqueue(chunk);
    },
  });
  const request = new Request('https://vault.test/upload', {
    method: 'POST',
    headers,
    body: stream,
    // @ts-expect-error Node fetch streaming body requires duplex
    duplex: 'half',
  });
  return { request, pulled: () => pulled };
}

test('3: multipart cap follows expectedSize (declared rejected pre-read, chunked aborted)', async () => {
  const options = {
    expectedSize: 1,
    maxFileSize: 100 * 1024 * 1024,
    tooLargeMessage: 'too large',
    sizeMismatchMessage: 'size mismatch',
  };
  // Declared 400KB multipart for a 1-byte expected file: rejected from
  // the header alone, body essentially unread (old code buffered up to
  // the 100MB maximum in formData() before checking).
  {
    let remaining = 100;
    const { request, pulled } = streamRequest(
      () => (remaining-- > 0 ? new Uint8Array(4096) : null),
      { 'Content-Type': 'multipart/form-data; boundary=x', 'Content-Length': '400000' }
    );
    const result = await parseDirectUploadPayload(request, options);
    assert.ok(result instanceof Response);
    assert.equal(result.status, 400);
    assert.ok(pulled() <= 1, `declared oversize must not read body, pulled ${pulled()}`);
  }
  // Chunked (no Content-Length): stream-counted and aborted at
  // expected+overhead (~256KB), not buffered to 100MB.
  {
    let remaining = 100;
    const { request, pulled } = streamRequest(
      () => (remaining-- > 0 ? new Uint8Array(64 * 1024) : null),
      { 'Content-Type': 'multipart/form-data; boundary=x' }
    );
    const result = await parseDirectUploadPayload(request, options);
    assert.ok(result instanceof Response);
    assert.equal(result.status, 400);
    assert.ok(pulled() <= 8, `chunked oversize aborted early, pulled ${pulled()} x 64KB`);
  }
  // Legit multipart at exactly the expected size still parses.
  {
    const body = multipartBody(5000);
    const request = new Request('https://vault.test/upload', {
      method: 'POST',
      headers: {
        'Content-Type': 'multipart/form-data; boundary=x',
        'Content-Length': String(body.byteLength),
      },
      body,
    });
    const result = await parseDirectUploadPayload(request, {
      expectedSize: 5000,
      maxFileSize: 100 * 1024 * 1024,
      tooLargeMessage: 'too large',
      sizeMismatchMessage: 'size mismatch',
    });
    assert.ok(!(result instanceof Response));
    assert.equal(result.size, 5000);
    assert.equal(new Uint8Array(await new Response(result.body).arrayBuffer()).byteLength, 5000);
  }
  // Chunked legit multipart within expected+overhead still parses.
  {
    const body = multipartBody(5000);
    let offset = 0;
    const { request } = streamRequest(
      () => {
        if (offset >= body.byteLength) return null;
        const chunk = body.slice(offset, offset + 1024);
        offset += chunk.byteLength;
        return chunk;
      },
      { 'Content-Type': 'multipart/form-data; boundary=x' }
    );
    const result = await parseDirectUploadPayload(request, {
      expectedSize: 5000,
      maxFileSize: 100 * 1024 * 1024,
      tooLargeMessage: 'too large',
      sizeMismatchMessage: 'size mismatch',
    });
    assert.ok(!(result instanceof Response));
    assert.equal(result.size, 5000);
  }
});

test('3: raw upload body is stream-counted against the declared size', async () => {
  const options = {
    expectedSize: 10,
    maxFileSize: 100 * 1024 * 1024,
    tooLargeMessage: 'too large',
    sizeMismatchMessage: 'size mismatch',
  };
  // Chunked raw body far beyond the expected size: consuming the
  // payload stream errors early instead of delivering 100MB.
  {
    let remaining = 100;
    const { request, pulled } = streamRequest(
      () => (remaining-- > 0 ? new Uint8Array(1024) : null),
      { 'Content-Type': 'application/octet-stream' }
    );
    const result = await parseDirectUploadPayload(request, options);
    assert.ok(!(result instanceof Response));
    assert.equal(result.size, 10);
    await assert.rejects(new Response(result.body).arrayBuffer());
    assert.ok(pulled() <= 5, `raw oversize aborted early, pulled ${pulled()} x 1KB`);
  }
  // Exact-size raw body passes through byte-identical.
  {
    const request = new Request('https://vault.test/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '10' },
      body: new Uint8Array(10).fill(7),
    });
    const result = await parseDirectUploadPayload(request, options);
    assert.ok(!(result instanceof Response));
    const bytes = new Uint8Array(await new Response(result.body).arrayBuffer());
    assert.deepEqual([...bytes], new Array(10).fill(7));
  }
  // Short raw body errors on consumption instead of silently storing
  // fewer bytes than the reserved size.
  {
    let sent = false;
    const { request } = streamRequest(
      () => {
        if (sent) return null;
        sent = true;
        return new Uint8Array(5);
      },
      { 'Content-Type': 'application/octet-stream' }
    );
    const result = await parseDirectUploadPayload(request, options);
    assert.ok(!(result instanceof Response));
    await assert.rejects(new Response(result.body).arrayBuffer());
  }
});
