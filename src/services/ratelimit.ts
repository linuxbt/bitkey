import { LIMITS } from '../config/limits';
import { errorResponse } from '../utils/response';

// Rate limiting service.
// - Login attempts: D1-backed (low volume, security-critical, needs cross-colo persistence).
// - All request budgets: atomic D1 fixed windows shared across Cloudflare locations.

const CONFIG = {
  LOGIN_MAX_ATTEMPTS: LIMITS.rateLimit.loginMaxAttempts,
  LOGIN_LOCKOUT_MINUTES: LIMITS.rateLimit.loginLockoutMinutes,
  API_WINDOW_SECONDS: LIMITS.rateLimit.apiWindowSeconds,
};

// A login check reserves its slot by incrementing the failure row itself
// (one atomic upsert), instead of writing both a verification-budget
// bucket and, on failure, the failure row. The reservation key encodes
// the row key so existing refund callers release exactly their own slot.
const LOGIN_ATTEMPT_RESERVATION_PREFIX = 'login-attempt:';
// Failure history that has been idle this long is forgiven on the next
// check, so a success no longer needs to wipe the row (which would also
// erase concurrent attempts). This grants an attacker nothing: reaching
// the cap and waiting out the much shorter lockout already resets it.
const LOGIN_ATTEMPT_STALE_RESET_MS = 60 * 60 * 1000;
// Hard cap on rows one probabilistic cleanup run may delete, so a huge
// backlog cannot turn a single request into an unbounded DELETE.
const CLEANUP_MAX_ROWS_PER_RUN = 500;
// Cron cleanup drains in larger indexed batches: 40 x 5000 = 200k rows
// per 5-minute tick (666 rows/s), instead of the old single 5000-row
// trim whose drain rate was far below unauthenticated row creation.
const CRON_CLEANUP_BATCH_ROWS = 5000;
const CRON_CLEANUP_MAX_BATCHES = 40;
// Cross-IP account/Send guess-budget window (reserveAccountLoginAttempt).
const ACCOUNT_BUDGET_WINDOW_MS = 60 * 60 * 1000;

// Row classes sharing login_attempts_ip. Budget rows (account:* and
// send:password:*, including their :auth siblings) carry the cross-IP
// guessing budget: trimming one while its window is live and failures
// are retained would reset that budget, so they are never evicted or
// trimmed in that state — only deleted once the window has expired
// (when the budget resets by time anyway) or when no failure is
// retained (attempts = 0, nothing to reset). System rows are the
// cleanup claims. substr() prefixes are exact (LIKE '_' wildcards and
// '%' in keys cannot widen the match).
const LOGIN_BUDGET_ROW =
  "(substr(ip, 1, 8) = 'account:' OR substr(ip, 1, 14) = 'send:password:')";
const LOGIN_SYSTEM_ROW = "substr(ip, 1, 2) = '__'";
const STRICT_SYSTEM_ROW = "substr(bucket_key, 1, 2) = '__'";
const STRICT_INSTANCE_ROW = "substr(bucket_key, 1, 9) = 'instance:'";

// Exact row counters for the two temp tables, kept in a side table so
// the hard ceiling can be enforced synchronously on row creation in
// O(1) instead of an OFFSET scan over the whole table per cleanup
// (which also burned D1 read quota). A `version` column on each temp
// table distinguishes insert (version 0) from update (incremented) in
// the upsert's RETURNING clause, so only genuine creations adjust the
// counter. Direct/external writes can drift the counter; the cron
// sweep reconciles it against COUNT(*) on its hourly heavy slot, and
// cleanupRateLimitTables() reconciles by default when called directly.
type CounterName = 'login' | 'strict';

// Authenticated-session verification draws on a sibling row so
// unauthenticated guessing cannot lock out the owner's step-up proof.
function accountBudgetRowKey(accountKey: string, authenticated?: boolean): string {
  let key = accountKey.trim() || 'unknown';
  // '__'-prefixed keys are reserved for system rows (cleanup claims);
  // a caller key must never collide with or overwrite one.
  if (key.startsWith('__')) key = `account:${key}`;
  return authenticated ? `${key}:auth` : key;
}

function loginRowKey(ip: string): string {
  const key = ip.trim() || 'unknown';
  return key.startsWith('__') ? `ip:${key}` : key;
}

export class RateLimitService {
  // Keyed by database handle: a bare boolean would skip table creation
  // for a different database in the same isolate (tests, DB rebinding).
  private static loginIpTableReadyFor = new WeakSet<D1Database>();
  private static strictBudgetTableReadyFor = new WeakSet<D1Database>();
  // No in-flight ensure promise is cached: with
  // handle_cross_request_promise_resolution a promise created by a
  // request that has since ended can never settle, stranding every
  // later login awaiting it. The DDL below is idempotent
  // (IF NOT EXISTS, duplicate-column tolerant, counter seed
  // ON CONFLICT DO NOTHING), so concurrent first use may each run it.
  // Cleanup scheduling is claimed in D1 (see claimCleanupSlot), not in
  // per-isolate statics: a fresh isolate used to re-run the cleanup
  // DELETEs on its first public request, so isolate churn amplified
  // unauthenticated traffic into repeated table scans (deep360 #27).
  // Start the cleanup clocks at isolate birth: with 0, the first
  // login/API request in every cold isolate paid the D1 cleanup
  // claim + DELETEs + counter read before doing its own work, which
  // over remote D1 added seconds to login. Cron forces cleanup on
  // its own schedule; the request path only needs the interval gate.
  private static lastLoginIpCleanupAt = Date.now();
  private static lastStrictBudgetCleanupAt = Date.now();

  // initializeDatabase creates these tables in the schema bootstrap;
  // marking them ready spares every cold isolate the DDL batch +
  // PRAGMA + counter-seed round trips on its first request.
  static markTablesReady(db: D1Database): void {
    if (!db || typeof db !== 'object') return;
    RateLimitService.loginIpTableReadyFor.add(db);
    RateLimitService.strictBudgetTableReadyFor.add(db);
  }

  static tablesReady(db: D1Database): boolean {
    return !!db && typeof db === 'object' &&
      RateLimitService.loginIpTableReadyFor.has(db) &&
      RateLimitService.strictBudgetTableReadyFor.has(db);
  }

  private static readonly LOGIN_IP_CLEANUP_INTERVAL_MS = LIMITS.rateLimit.loginIpCleanupIntervalMs;
  private static readonly LOGIN_IP_RETENTION_MS = LIMITS.rateLimit.loginIpRetentionMs;
  private static readonly STRICT_BUDGET_CLEANUP_INTERVAL_MS = LIMITS.rateLimit.loginIpCleanupIntervalMs;

  constructor(private db: D1Database) {}

  // deep55440 J8: read-after-write anchor for the record path
  // below. primary-db.ts imports this module (schema-ready marks),
  // so importing primaryConsistentDb here would close a cycle; the
  // session constraint alone is what a read-only probe needs (no
  // schema-ready marks ride a plain SELECT).
  private primaryReadDb(): D1Database {
    const withSession = (this.db as { withSession?: unknown }).withSession;
    if (typeof withSession !== 'function') return this.db;
    try {
      return (this.db as D1Database).withSession('first-primary') as unknown as D1Database;
    } catch {
      return this.db;
    }
  }

  // D1 batch is one round trip; partial test doubles may not
  // implement it, so fall back to sequential execution there.
  private async batch(statements: D1PreparedStatement[]): Promise<any[]> {
    if (typeof this.db.batch === 'function') return this.db.batch(statements);
    const results: any[] = [];
    for (const statement of statements) {
      const all = (statement as any).all;
      results.push(typeof all === 'function' ? await all.call(statement) : await (statement as any).run());
    }
    return results;
  }

  // Test-only: forget cleanup scheduling so probabilistic cleanup can be
  // exercised deterministically in a fresh state.
  static resetCleanupStateForTests(): void {
    RateLimitService.lastLoginIpCleanupAt = 0;
    RateLimitService.lastStrictBudgetCleanupAt = 0;
  }

  private shouldRunCleanup(lastRunAt: number, intervalMs: number): boolean {
    const now = Date.now();
    // In-isolate fast path only; the authoritative gate is the D1
    // claim below, shared across isolates and locations.
    return now - lastRunAt >= intervalMs;
  }

  /**
   * Atomically claim one cleanup slot in rate_limit_buckets. The claim
   * row's expires_at is the next time cleanup may run again; exactly
   * one caller (across isolates) wins per interval. Claim rows are
   * excluded from bucket cleanup/trimming. A cheap PK read first keeps
   * the common path write-free; the upsert's WHERE makes the claim
   * itself atomic when the slot is due.
   */
  private async claimCleanupSlot(kind: 'login' | 'strict', nowMs: number, intervalMs: number): Promise<boolean> {
    if (kind === 'login') {
      // Login-path claim lives in the login table itself (locked_until
      // = next cleanup time), so a login check never writes the
      // bucket table. The retention/trim deletes skip it while its
      // lock is in the future; after expiry it is simply re-claimed.
      await this.ensureLoginIpTable();
      const key = '__cleanup__:login';
      const existing = await this.db
        .prepare('SELECT locked_until FROM login_attempts_ip WHERE ip = ?')
        .bind(key)
        .first<{ locked_until: number | null }>();
      if (existing?.locked_until && Number(existing.locked_until) > nowMs) return false;
      const claimed = await this.db
        .prepare(
          'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at, version) VALUES(?, 0, ?, ?, 1) ' +
          'ON CONFLICT(ip) DO UPDATE SET locked_until = excluded.locked_until, updated_at = excluded.updated_at ' +
          'WHERE login_attempts_ip.locked_until IS NULL OR login_attempts_ip.locked_until <= ? RETURNING ip'
        )
        .bind(key, nowMs + intervalMs, nowMs, nowMs)
        .first<{ ip: string }>();
      return !!claimed;
    }
    await this.ensureStrictBudgetTable();
    const key = `__cleanup__:${kind}`;
    const existing = await this.db
      .prepare('SELECT expires_at FROM rate_limit_buckets WHERE bucket_key = ?')
      .bind(key)
      .first<{ expires_at: number }>();
    if (existing && Number(existing.expires_at) > nowMs) return false;
    const claimed = await this.db
      .prepare(
        'INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at, version) VALUES(?, 0, ?, ?, 1) ' +
        'ON CONFLICT(bucket_key) DO UPDATE SET expires_at = excluded.expires_at, updated_at = excluded.updated_at ' +
        'WHERE rate_limit_buckets.expires_at <= ? RETURNING bucket_key'
      )
      .bind(key, nowMs + intervalMs, nowMs, nowMs)
      .first<{ bucket_key: string }>();
    return !!claimed;
  }

  // --- Temp-table row counters + hard ceiling -----------------------
  // The ceiling (LIMITS.storage.maxUnauthenticatedTempRows) is enforced
  // synchronously when a row is created: creation increments the exact
  // counter, and any excess immediately evicts the oldest evictable
  // rows, so the table cannot grow past the ceiling plus protected
  // rows (live budget rows, locked rows, instance buckets) no matter
  // how fast unauthenticated callers mint distinct keys. Cleanup then
  // only has to drain expired rows and reconcile counter drift; its
  // trim is driven by the counter, not an OFFSET scan of the table.

  private async ensureCounterRow(name: CounterName): Promise<void> {
    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS rate_limit_counters (' +
        'name TEXT PRIMARY KEY, row_count INTEGER NOT NULL)'
      )
      .run();
    const existing = await this.db
      .prepare('SELECT name FROM rate_limit_counters WHERE name = ?')
      .bind(name)
      .first<{ name: string }>();
    if (existing) return;
    // First sight of this database: seed from the actual row count
    // (one scan, once; the counter row persists afterwards).
    const countSql = name === 'login'
      ? `SELECT COUNT(*) FROM login_attempts_ip WHERE NOT ${LOGIN_SYSTEM_ROW}`
      : `SELECT COUNT(*) FROM rate_limit_buckets WHERE NOT ${STRICT_SYSTEM_ROW} AND NOT ${STRICT_INSTANCE_ROW}`;
    await this.db
      .prepare(
        `INSERT INTO rate_limit_counters(name, row_count) SELECT ?, (${countSql}) ` +
        'ON CONFLICT(name) DO NOTHING'
      )
      .bind(name)
      .run();
  }

  private async readCounter(name: CounterName): Promise<number> {
    const row = await this.db
      .prepare('SELECT row_count FROM rate_limit_counters WHERE name = ?')
      .bind(name)
      .first<{ row_count: number }>();
    if (row) return Math.max(0, Number(row.row_count) || 0);
    await this.ensureCounterRow(name);
    const seeded = await this.db
      .prepare('SELECT row_count FROM rate_limit_counters WHERE name = ?')
      .bind(name)
      .first<{ row_count: number }>();
    return Math.max(0, Number(seeded?.row_count) || 0);
  }

  // Adjust and return the new count. If the counter row vanished
  // (external delete/restore), re-seed from the live table: the
  // insert/delete that prompted the adjustment is already reflected
  // in that count, so the delta must not be applied twice.
  private async adjustCounter(name: CounterName, delta: number): Promise<number> {
    if (delta === 0) return this.readCounter(name);
    const row = await this.db
      .prepare(
        'UPDATE rate_limit_counters SET row_count = MAX(0, row_count + ?) ' +
        'WHERE name = ? RETURNING row_count'
      )
      .bind(delta, name)
      .first<{ row_count: number }>();
    if (row) return Math.max(0, Number(row.row_count) || 0);
    return this.readCounter(name);
  }

  private async reconcileCounter(name: CounterName): Promise<number> {
    const countSql = name === 'login'
      ? `SELECT COUNT(*) FROM login_attempts_ip WHERE NOT ${LOGIN_SYSTEM_ROW}`
      : `SELECT COUNT(*) FROM rate_limit_buckets WHERE NOT ${STRICT_SYSTEM_ROW} AND NOT ${STRICT_INSTANCE_ROW}`;
    const row = await this.db
      .prepare(
        `UPDATE rate_limit_counters SET row_count = (${countSql}) ` +
        'WHERE name = ? RETURNING row_count'
      )
      .bind(name)
      .first<{ row_count: number }>();
    if (row) return Math.max(0, Number(row.row_count) || 0);
    return this.readCounter(name);
  }

  // Evictable login rows: not system, not a live budget row retaining
  // failures, not currently locked, and not in implicit lock (cap
  // reached, lock timestamp absent, still inside the lockout window —
  // evicting that would reset the lockout). Oldest activity first, so
  // the rows sacrificed are the stalest IP lockout progress; the
  // cross-IP account budget is never the sacrifice.
  private loginEvictablePredicate(nowMs: number): { sql: string; binds: number[] } {
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    return {
      sql:
        `NOT ${LOGIN_SYSTEM_ROW} AND NOT (${LOGIN_BUDGET_ROW} AND attempts > 0) ` +
        'AND (locked_until IS NULL OR locked_until <= ?) ' +
        'AND NOT (attempts >= ? AND updated_at > ?)',
      binds: [nowMs, CONFIG.LOGIN_MAX_ATTEMPTS, nowMs - lockMs],
    };
  }

  private async evictLoginOverflow(
    nowMs: number,
    excess: number,
    batchRows: number,
    maxBatches: number,
    protectedKey?: string
  ): Promise<number> {
    let evicted = 0;
    const evictable = this.loginEvictablePredicate(nowMs);
    for (let batch = 0; batch < maxBatches && excess > 0; batch += 1) {
      const limit = Math.min(batchRows, excess);
      const result = await this.db
        .prepare(
          'DELETE FROM login_attempts_ip WHERE ip IN (' +
          `SELECT ip FROM login_attempts_ip WHERE ${evictable.sql} AND ip <> ? ` +
          'ORDER BY updated_at ASC, ip ASC LIMIT ?)'
        )
        .bind(...evictable.binds, protectedKey ?? '', limit)
        .run();
      const changes = Number(result.meta.changes || 0);
      evicted += changes;
      excess -= changes;
      if (changes < limit) break; // only protected rows remain
    }
    if (evicted > 0) await this.adjustCounter('login', -evicted);
    return evicted;
  }

  private async evictStrictOverflow(
    excess: number,
    batchRows: number,
    maxBatches: number,
    protectedKey?: string
  ): Promise<number> {
    let evicted = 0;
    for (let batch = 0; batch < maxBatches && excess > 0; batch += 1) {
      const limit = Math.min(batchRows, excess);
      // Soonest-expiring first (expired rows go before live budgets);
      // instance daily-quota buckets and system rows are never evicted.
      const result = await this.db
        .prepare(
          'DELETE FROM rate_limit_buckets WHERE bucket_key IN (' +
          'SELECT bucket_key FROM rate_limit_buckets ' +
          `WHERE NOT ${STRICT_SYSTEM_ROW} AND NOT ${STRICT_INSTANCE_ROW} AND bucket_key <> ? ` +
          'ORDER BY expires_at ASC, updated_at ASC, bucket_key ASC LIMIT ?)'
        )
        .bind(protectedKey ?? '', limit)
        .run();
      const changes = Number(result.meta.changes || 0);
      evicted += changes;
      excess -= changes;
      if (changes < limit) break;
    }
    if (evicted > 0) await this.adjustCounter('strict', -evicted);
    return evicted;
  }

  // Counter increment that rides in the same D1 batch as the row
  // creation: it applies only when the batch's upsert actually
  // inserted (version still 0 with this call's updated_at), so the
  // exact counter costs no extra round trip. Drift from same-ms
  // delete+recreate races is reconciled by cron.
  private counterAdjustStatement(
    name: CounterName,
    table: 'login_attempts_ip' | 'rate_limit_buckets',
    keyColumn: 'ip' | 'bucket_key',
    key: string,
    nowMs: number
  ): D1PreparedStatement {
    return this.db
      .prepare(
        'UPDATE rate_limit_counters SET row_count = MAX(0, row_count + 1) ' +
        `WHERE name = ? AND EXISTS (SELECT 1 FROM ${table} WHERE ${keyColumn} = ? AND version = 0 AND updated_at = ?) ` +
        'RETURNING row_count'
      )
      .bind(name, key, nowMs);
  }

  private loginReserveStatement(key: string, now: number): D1PreparedStatement {
    const max = CONFIG.LOGIN_MAX_ATTEMPTS;
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    const reset =
      '(locked_until IS NOT NULL AND locked_until <= ?) OR ' +
      '(locked_until IS NULL AND ((attempts >= ? AND ? - updated_at >= ?) OR ? - updated_at >= ?))';
    return this.db
      .prepare(
        'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at, version) VALUES(?, 1, NULL, ?, 0) ' +
        'ON CONFLICT(ip) DO UPDATE SET ' +
        `attempts = CASE WHEN ${reset} THEN 1 ELSE attempts + 1 END, ` +
        `locked_until = CASE WHEN ${reset} THEN NULL WHEN attempts + 1 >= ? THEN ? ELSE locked_until END, ` +
        'updated_at = excluded.updated_at, version = version + 1 ' +
        `WHERE (${reset}) OR (locked_until IS NULL AND attempts < ?) ` +
        'RETURNING attempts, version'
      )
      .bind(
        key, now,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS, max, now + lockMs,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS, max
      );
  }

  private accountReserveStatement(key: string, now: number, maxAttempts?: number): D1PreparedStatement {
    const windowMs = ACCOUNT_BUDGET_WINDOW_MS;
    const max = maxAttempts ?? LIMITS.rateLimit.accountLoginMaxAttemptsPerHour;
    const anchor = 'COALESCE(locked_until, updated_at)';
    return this.db
      .prepare(
        'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at, version) VALUES(?, 1, ?, ?, 0) ' +
        'ON CONFLICT(ip) DO UPDATE SET ' +
        `attempts = CASE WHEN ? - ${anchor} >= ? THEN 1 ELSE attempts + 1 END, ` +
        `locked_until = CASE WHEN ? - ${anchor} >= ? THEN excluded.locked_until ELSE ${anchor} END, ` +
        'updated_at = excluded.updated_at, version = version + 1 ' +
        `WHERE ? - ${anchor} >= ? OR attempts < ? ` +
        'RETURNING attempts, version, locked_until'
      )
      .bind(key, now, now, now, windowMs, now, windowMs, now, windowMs, max);
  }

  // Counter increment for the merged login reserve: counts each of
  // the two rows that this batch actually inserted (version still 0
  // with this call's updated_at), in one statement.
  private loginCounterAdjustPairStatement(keyA: string, keyB: string, nowMs: number): D1PreparedStatement {
    return this.db
      .prepare(
        'UPDATE rate_limit_counters SET row_count = MAX(0, row_count + ' +
        '(EXISTS (SELECT 1 FROM login_attempts_ip WHERE ip = ? AND version = 0 AND updated_at = ?)) + ' +
        '(EXISTS (SELECT 1 FROM login_attempts_ip WHERE ip = ? AND version = 0 AND updated_at = ?))) ' +
        "WHERE name = 'login' RETURNING row_count"
      )
      .bind(keyA, nowMs, keyB, nowMs);
  }

  // Synchronous hard-ceiling enforcement on genuine row creation.
  // count comes from the batched counter increment; null means the
  // counter row was missing (pre-schema database) and is reseeded.
  private async noteLoginRowCreated(nowMs: number, key: string, count: number | null): Promise<void> {
    const total = count ?? await this.adjustCounter('login', 1);
    const excess = total - LIMITS.storage.maxUnauthenticatedTempRows;
    if (excess > 0) {
      await this.evictLoginOverflow(nowMs, excess, CLEANUP_MAX_ROWS_PER_RUN * 10, 1, key);
    }
  }

  private async noteStrictRowCreated(bucketKey: string, count: number | null): Promise<void> {
    const total = count ?? await this.adjustCounter('strict', 1);
    const excess = total - LIMITS.storage.maxUnauthenticatedTempRows;
    if (excess > 0) {
      await this.evictStrictOverflow(excess, CLEANUP_MAX_ROWS_PER_RUN * 10, 1, bucketKey);
    }
  }

  private async maybeCleanupLoginAttemptsIp(
    nowMs: number,
    force = false,
    options: { reconcile?: boolean } = {}
  ): Promise<void> {
    if (!force && !this.shouldRunCleanup(RateLimitService.lastLoginIpCleanupAt, RateLimitService.LOGIN_IP_CLEANUP_INTERVAL_MS)) {
      return;
    }
    if (!force && !(await this.claimCleanupSlot('login', nowMs, RateLimitService.LOGIN_IP_CLEANUP_INTERVAL_MS))) {
      RateLimitService.lastLoginIpCleanupAt = nowMs;
      return;
    }

    // Request-path cleanup stays one small batch (latency, and the
    // historical per-run delete cap); cron drains in large batches.
    const batchRows = force ? CRON_CLEANUP_BATCH_ROWS : CLEANUP_MAX_ROWS_PER_RUN;
    const maxBatches = force ? CRON_CLEANUP_MAX_BATCHES : 1;
    let deleted = 0;

    // Rows whose semantics have already expired, via the updated_at
    // index range (reads only rows being deleted):
    // - IP rows idle past the stale-history reset (and unlocked) read
    //   as fresh on the next check anyway; the configured retention
    //   only ever shortens this, as before.
    // - Budget rows idle that long have an expired window anchor too
    //   (anchor <= last activity), so their budget has reset by time.
    const idleMs = Math.min(
      RateLimitService.LOGIN_IP_RETENTION_MS,
      LOGIN_ATTEMPT_STALE_RESET_MS
    );
    for (let batch = 0; batch < maxBatches; batch += 1) {
      const result = await this.db
        .prepare(
          'DELETE FROM login_attempts_ip WHERE ip IN (' +
          'SELECT ip FROM login_attempts_ip ' +
          `WHERE NOT ${LOGIN_SYSTEM_ROW} AND updated_at <= ? ` +
          'AND (locked_until IS NULL OR locked_until <= ?) ' +
          'ORDER BY updated_at ASC LIMIT ?)'
        )
        .bind(nowMs - idleMs, nowMs, batchRows)
        .run();
      const changes = Number(result.meta.changes || 0);
      deleted += changes;
      if (changes < batchRows) break;
    }
    // Budget rows whose window anchor expired but which saw activity
    // near the window's end (updated_at still recent): the budget has
    // reset by time, so deleting cannot grant extra guesses. Indexed
    // by locked_until (the anchor for budget rows).
    for (let batch = 0; batch < maxBatches; batch += 1) {
      const result = await this.db
        .prepare(
          'DELETE FROM login_attempts_ip WHERE ip IN (' +
          'SELECT ip FROM login_attempts_ip ' +
          `WHERE ${LOGIN_BUDGET_ROW} AND locked_until IS NOT NULL AND locked_until <= ? ` +
          'ORDER BY locked_until ASC LIMIT ?)'
        )
        .bind(nowMs - ACCOUNT_BUDGET_WINDOW_MS, batchRows)
        .run();
      const changes = Number(result.meta.changes || 0);
      deleted += changes;
      if (changes < batchRows) break;
    }
    if (deleted > 0) await this.adjustCounter('login', -deleted);

    // Ceiling trim, counter-driven (no OFFSET scan): normally a no-op
    // because creation evicts synchronously; this drains any excess
    // left by counter drift or protected rows becoming evictable.
    const count = options.reconcile
      ? await this.reconcileCounter('login')
      : await this.readCounter('login');
    const excess = count - LIMITS.storage.maxUnauthenticatedTempRows;
    if (excess > 0) {
      await this.evictLoginOverflow(
        nowMs, excess, force ? CRON_CLEANUP_BATCH_ROWS : CLEANUP_MAX_ROWS_PER_RUN * 10,
        force ? CRON_CLEANUP_MAX_BATCHES : 1
      );
    }
    RateLimitService.lastLoginIpCleanupAt = nowMs;
  }

  private async ensureVersionColumn(
    table: 'login_attempts_ip' | 'rate_limit_buckets'
  ): Promise<void> {
    const columns = await this.db
      .prepare(`PRAGMA table_info(${table})`)
      .all<{ name: string }>();
    if (!(columns.results || []).some((column) => column.name === 'version')) {
      try {
        await this.db
          .prepare(`ALTER TABLE ${table} ADD COLUMN version INTEGER NOT NULL DEFAULT 0`)
          .run();
      } catch (error) {
        // Another isolate added the column between PRAGMA and ALTER.
        const message = error instanceof Error ? error.message.toLowerCase() : String(error);
        if (!message.includes('duplicate column')) throw error;
      }
    }
  }

  private async ensureLoginIpTable(): Promise<void> {
    // A missing DB binding (partial test envs) must fail in the Once
    // body as before, not in WeakMap bookkeeping (which would strand
    // the Once promise as an unhandled rejection).
    if (this.db && typeof this.db === 'object' && RateLimitService.loginIpTableReadyFor.has(this.db)) return;
    await this.ensureLoginIpTableOnce();
  }

  private async ensureLoginIpTableOnce(): Promise<void> {

    // Cold isolate: batch DDL into one D1 round trip instead of
    // five sequential ones on the first login/API request.
    await this.batch([
      this.db.prepare(
        'CREATE TABLE IF NOT EXISTS login_attempts_ip (' +
        'ip TEXT PRIMARY KEY, ' +
        'attempts INTEGER NOT NULL, ' +
        'locked_until INTEGER, ' +
        'updated_at INTEGER NOT NULL, ' +
        'version INTEGER NOT NULL DEFAULT 0' +
        ')'
      ),
      this.db.prepare('CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_updated ON login_attempts_ip(updated_at)'),
      this.db.prepare('CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_locked ON login_attempts_ip(locked_until)'),
    ]);
    await Promise.all([this.ensureVersionColumn('login_attempts_ip'), this.ensureCounterRow('login')]);

    RateLimitService.loginIpTableReadyFor.add(this.db);
  }

  private async ensureStrictBudgetTable(): Promise<void> {
    // A missing DB binding (partial test envs) must fail in the Once
    // body as before, not in WeakMap bookkeeping (which would strand
    // the Once promise as an unhandled rejection).
    if (this.db && typeof this.db === 'object' && RateLimitService.strictBudgetTableReadyFor.has(this.db)) return;
    await this.ensureStrictBudgetTableOnce();
  }

  private async ensureStrictBudgetTableOnce(): Promise<void> {

    await this.batch([
      this.db.prepare(
        'CREATE TABLE IF NOT EXISTS rate_limit_buckets (' +
        'bucket_key TEXT PRIMARY KEY, ' +
        'count INTEGER NOT NULL, ' +
        'expires_at INTEGER NOT NULL, ' +
        'updated_at INTEGER NOT NULL, ' +
        'version INTEGER NOT NULL DEFAULT 0' +
        ')'
      ),
      this.db.prepare('CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires ON rate_limit_buckets(expires_at)'),
      this.db.prepare(
        'CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires_updated ' +
        'ON rate_limit_buckets(expires_at, updated_at)'
      ),
    ]);
    await Promise.all([this.ensureVersionColumn('rate_limit_buckets'), this.ensureCounterRow('strict')]);
    RateLimitService.strictBudgetTableReadyFor.add(this.db);
  }

  private async maybeCleanupStrictBudgets(nowMs: number): Promise<void> {
    if (!this.shouldRunCleanup(RateLimitService.lastStrictBudgetCleanupAt, RateLimitService.STRICT_BUDGET_CLEANUP_INTERVAL_MS)) {
      return;
    }
    if (!(await this.claimCleanupSlot('strict', nowMs, RateLimitService.STRICT_BUDGET_CLEANUP_INTERVAL_MS))) {
      RateLimitService.lastStrictBudgetCleanupAt = nowMs;
      return;
    }
    await this.cleanupStrictBudgets(nowMs);
    RateLimitService.lastStrictBudgetCleanupAt = nowMs;
  }

  /**
   * Deterministic bucket cleanup with a hard ceiling.
   *
   * Expired buckets drain in bounded indexed batches (a flood of
   * distinct IPs creates one row per IP/category/window); cron passes
   * large batches so a backlog drains at 200k rows per tick, far above
   * plausible creation, while the request path stays at one 500-row
   * batch. The ceiling itself is enforced synchronously on creation
   * (see noteStrictRowCreated); the counter-driven trim here only
   * drains drift/protected-row excess, evicting soonest-expiring
   * buckets first and never instance daily-quota buckets.
   */
  async cleanupStrictBudgets(
    nowMs: number,
    maxBatches = 1,
    options: { reconcile?: boolean; batchRows?: number } = {}
  ): Promise<void> {
    await this.ensureStrictBudgetTable();
    const batchRows = Math.max(1, options.batchRows ?? CLEANUP_MAX_ROWS_PER_RUN);
    let deleted = 0;
    // Caller buckets (counted) and instance buckets (not counted)
    // drain separately so the counter stays exact.
    for (const instance of [false, true]) {
      for (let batch = 0; batch < Math.max(1, maxBatches); batch += 1) {
        const result = await this.db
          .prepare(
            'DELETE FROM rate_limit_buckets WHERE bucket_key IN (' +
            'SELECT bucket_key FROM rate_limit_buckets ' +
            `WHERE expires_at < ? AND NOT ${STRICT_SYSTEM_ROW} ` +
            `AND ${instance ? STRICT_INSTANCE_ROW : `NOT ${STRICT_INSTANCE_ROW}`} ` +
            'ORDER BY expires_at ASC LIMIT ?)'
          )
          .bind(nowMs, batchRows)
          .run();
        const changes = Number(result.meta.changes || 0);
        if (!instance) deleted += changes;
        if (changes < batchRows) break;
      }
    }
    if (deleted > 0) await this.adjustCounter('strict', -deleted);

    const count = options.reconcile
      ? await this.reconcileCounter('strict')
      : await this.readCounter('strict');
    const excess = count - LIMITS.storage.maxUnauthenticatedTempRows;
    if (excess > 0) {
      await this.evictStrictOverflow(
        excess,
        Math.max(batchRows, CLEANUP_MAX_ROWS_PER_RUN * 10),
        Math.max(1, maxBatches)
      );
    }
  }

  /** Force the login-attempt cleanup now (cron), ignoring the interval. */
  async cleanupLoginAttemptsIp(
    nowMs: number,
    options: { reconcile?: boolean } = {}
  ): Promise<void> {
    await this.ensureLoginIpTable();
    RateLimitService.lastLoginIpCleanupAt = 0;
    await this.maybeCleanupLoginAttemptsIp(nowMs, true, options);
    RateLimitService.lastLoginIpCleanupAt = nowMs;
  }

  // Reserve one verification slot by incrementing the failure row
  // itself, atomically, before password/2FA verification. A concurrent
  // burst therefore cannot pass a read-only check before failures land,
  // and a failed attempt needs no second write to record it: keeping
  // the slot is the record. Success and 2FA-challenge paths refund
  // exactly their own slot via the reservation key. Reaching the cap
  // sets the lock in the same upsert; the attempt that reaches it is
  // still verified, later ones are refused until the lock expires.
  async checkLoginAttempt(ip: string): Promise<{
    allowed: boolean;
    remainingAttempts: number;
    reservationKey?: string;
    retryAfterSeconds?: number;
  }> {
    await this.ensureLoginIpTable();

    const key = loginRowKey(ip);
    const now = Date.now();
    const max = CONFIG.LOGIN_MAX_ATTEMPTS;
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    await this.maybeCleanupLoginAttemptsIp(now);

    // deep55440 J8: the denied-path row read rides the reserve
    // batch (as reserveLoginBudgets already does) instead of a
    // separate unanchored read-after-write that a lagging replica
    // could answer with the pre-lock row, understating Retry-After.
    const [insertResult, counterResult, existingResult] = await this.batch([
      this.loginReserveStatement(key, now),
      this.counterAdjustStatement('login', 'login_attempts_ip', 'ip', key, now),
      this.db.prepare('SELECT attempts, locked_until, updated_at FROM login_attempts_ip WHERE ip = ?').bind(key),
    ]);
    const row = (insertResult.results?.[0] ?? null) as { attempts: number; version: number } | null;

    if (row) {
      if (Number(row.version) === 0) {
        await this.noteLoginRowCreated(now, key, (counterResult.results?.[0] as any)?.row_count ?? null);
      }
      return {
        allowed: true,
        remainingAttempts: Math.max(0, max - (row.attempts || 0)),
        reservationKey: `${LOGIN_ATTEMPT_RESERVATION_PREFIX}${key}`,
      };
    }

    const existing = (existingResult.results?.[0] ?? null) as
      { attempts: number; locked_until: number | null; updated_at: number } | null;
    let retryAfterSeconds = CONFIG.LOGIN_LOCKOUT_MINUTES * 60;
    if (existing?.locked_until && existing.locked_until > now) {
      retryAfterSeconds = Math.ceil((existing.locked_until - now) / 1000);
    } else if (existing && (existing.attempts || 0) >= max) {
      retryAfterSeconds = Math.max(1, Math.ceil((existing.updated_at + lockMs - now) / 1000));
    }
    return { allowed: false, remainingAttempts: 0, retryAfterSeconds };
  }

  // The failure was already counted by checkLoginAttempt's reservation,
  // so recording it is read-only: report whether that slot tripped the
  // lock. Callers must check (reserve) before verifying, as all current
  // login, recovery and Send-password paths do.
  async recordFailedLogin(ip: string): Promise<{ locked: boolean; retryAfterSeconds?: number }> {
    await this.ensureLoginIpTable();

    const key = loginRowKey(ip);
    const now = Date.now();
    // deep55440 J8: anchor to the primary — this read reports the
    // lock the reservation write just tripped; a lagging replica
    // answered locked:false for a row the primary had locked.
    const row = await this.primaryReadDb()
      .prepare('SELECT attempts, locked_until, updated_at FROM login_attempts_ip WHERE ip = ?')
      .bind(key)
      .first<{ attempts: number; locked_until: number | null; updated_at: number }>();

    if (row?.locked_until && row.locked_until > now) {
      return { locked: true, retryAfterSeconds: Math.ceil((row.locked_until - now) / 1000) };
    }
    // Implicit lock: cap reached but no stored lock timestamp.
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    if (row && (row.attempts || 0) >= CONFIG.LOGIN_MAX_ATTEMPTS && now - row.updated_at < lockMs) {
      return { locked: true, retryAfterSeconds: Math.max(1, Math.ceil((row.updated_at + lockMs - now) / 1000)) };
    }
    return { locked: false };
  }

  // Cross-IP account budget: same table, keyed by account instead of
  // IP+account, so rotating source IPs cannot multiply the guess budget.
  // Hourly cap on retained failures (no progressive delay: with a
  // 5/hour cap a delay threshold at 5 could never trigger).
  //
  // Reservation-based: the attempt is counted atomically BEFORE
  // verification, so a concurrent burst cannot all pass a read-only
  // check before failures land. Success refunds the caller's own
  // reservation; failure keeps it. The hourly cap is therefore a hard
  // ceiling on retained (failed) attempts plus in-flight reservations.
  //
  // The window is anchored at the first retained failure of the window
  // (stored in locked_until for these rows) instead of sliding with
  // every attempt: a failure near the end of the window no longer
  // renews the lock for another hour (deep360 #33).
  //
  // Authenticated verification (master-password re-check / step-up for
  // an already signed-in session) counts in a separate row from
  // unauthenticated login guessing, so an attacker who only knows the
  // account email cannot exhaust the budget the owner's step-up proof
  // draws on and keep every sensitive operation locked. Callers that
  // verify for an authenticated session must pass
  // { authenticated: true } to both reserve and refund; the default
  // (unauthenticated) row is unchanged for login/recovery/Send paths.
  async reserveAccountLoginAttempt(
    accountKey: string,
    options: { authenticated?: boolean; maxAttempts?: number } = {}
  ): Promise<{
    allowed: boolean;
    retryAfterSeconds?: number;
    /** Window anchor of this reservation; pass back on refund so a
     *  refund landing after the window rolled cannot decrement the
     *  next window's attempts. */
    windowAnchor?: number;
  }> {
    await this.ensureLoginIpTable();
    const key = accountBudgetRowKey(accountKey, options.authenticated);
    const now = Date.now();
    const windowMs = ACCOUNT_BUDGET_WINDOW_MS;
    // deep55440 J8: denied-path read rides the reserve batch (see
    // checkLoginAttempt) — no separate lagging read-after-write.
    const [insertResult, counterResult, existingResult] = await this.batch([
      this.accountReserveStatement(key, now, options.maxAttempts),
      this.counterAdjustStatement('login', 'login_attempts_ip', 'ip', key, now),
      this.db.prepare('SELECT locked_until, updated_at FROM login_attempts_ip WHERE ip = ?').bind(key),
    ]);
    const row = (insertResult.results?.[0] ?? null) as { attempts: number; version: number; locked_until: number | null } | null;
    if (row && Number(row.version) === 0) {
      // A new budget row counts toward the ceiling and may evict the
      // oldest evictable IP rows, but is itself never evicted while
      // its window is live (see loginEvictablePredicate).
      await this.noteLoginRowCreated(now, key, (counterResult.results?.[0] as any)?.row_count ?? null);
    }
    if (!row) {
      const existing = (existingResult.results?.[0] ?? null) as
        { locked_until: number | null; updated_at: number } | null;
      const windowStart = existing ? (existing.locked_until ?? existing.updated_at) : now;
      const retryAfterSeconds = Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000));
      return { allowed: false, retryAfterSeconds };
    }
    return { allowed: true, windowAnchor: row.locked_until ?? now };
  }

  // Merged login reserve: the IP row and the cross-IP account row
  // are reserved in ONE D1 batch (one remote round trip) instead of
  // two concurrent batches. Semantics are exactly checkLoginAttempt
  // + reserveAccountLoginAttempt; the denied-path row reads ride the
  // same batch so a refusal costs no extra trip either.
  async reserveLoginBudgets(loginIdentifier: string, accountIdentifier: string): Promise<{
    login: { allowed: boolean; remainingAttempts: number; reservationKey?: string; retryAfterSeconds?: number };
    account: { allowed: boolean; retryAfterSeconds?: number; windowAnchor?: number };
  }> {
    await this.ensureLoginIpTable();
    const loginKey = loginRowKey(loginIdentifier);
    const accountKey = accountBudgetRowKey(accountIdentifier);
    const now = Date.now();
    await this.maybeCleanupLoginAttemptsIp(now);
    const [loginResult, accountResult, counterResult, loginExistingResult, accountExistingResult] = await this.batch([
      this.loginReserveStatement(loginKey, now),
      this.accountReserveStatement(accountKey, now),
      this.loginCounterAdjustPairStatement(loginKey, accountKey, now),
      this.db.prepare('SELECT attempts, locked_until, updated_at FROM login_attempts_ip WHERE ip = ?').bind(loginKey),
      this.db.prepare('SELECT locked_until, updated_at FROM login_attempts_ip WHERE ip = ?').bind(accountKey),
    ]);
    const loginRow = (loginResult.results?.[0] ?? null) as { attempts: number; version: number } | null;
    const accountRow = (accountResult.results?.[0] ?? null) as { attempts: number; version: number; locked_until: number | null } | null;
    if ((loginRow && Number(loginRow.version) === 0) || (accountRow && Number(accountRow.version) === 0)) {
      await this.noteLoginRowCreated(
        now,
        loginRow && Number(loginRow.version) === 0 ? loginKey : accountKey,
        (counterResult.results?.[0] as any)?.row_count ?? null
      );
    }
    const max = CONFIG.LOGIN_MAX_ATTEMPTS;
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    let login: { allowed: boolean; remainingAttempts: number; reservationKey?: string; retryAfterSeconds?: number };
    if (loginRow) {
      login = {
        allowed: true,
        remainingAttempts: Math.max(0, max - (loginRow.attempts || 0)),
        reservationKey: `${LOGIN_ATTEMPT_RESERVATION_PREFIX}${loginKey}`,
      };
    } else {
      const existing = (loginExistingResult.results?.[0] ?? null) as
        { attempts: number; locked_until: number | null; updated_at: number } | null;
      let retryAfterSeconds = CONFIG.LOGIN_LOCKOUT_MINUTES * 60;
      if (existing?.locked_until && existing.locked_until > now) {
        retryAfterSeconds = Math.ceil((existing.locked_until - now) / 1000);
      } else if (existing && (existing.attempts || 0) >= max) {
        retryAfterSeconds = Math.max(1, Math.ceil((existing.updated_at + lockMs - now) / 1000));
      }
      login = { allowed: false, remainingAttempts: 0, retryAfterSeconds };
    }
    let account: { allowed: boolean; retryAfterSeconds?: number; windowAnchor?: number };
    if (!accountRow) {
      const existing = (accountExistingResult.results?.[0] ?? null) as
        { locked_until: number | null; updated_at: number } | null;
      const windowStart = existing ? (existing.locked_until ?? existing.updated_at) : now;
      account = {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((windowStart + ACCOUNT_BUDGET_WINDOW_MS - now) / 1000)),
      };
    } else {
      account = {
        allowed: true,
        windowAnchor: accountRow.locked_until ?? now,
      };
    }
    return { login, account };
  }

  private releaseLoginAttemptSlotStatement(key: string): D1PreparedStatement {
    return this.db
      .prepare(
        'UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1), ' +
        'locked_until = CASE WHEN attempts - 1 < ? THEN NULL ELSE locked_until END ' +
        'WHERE ip = ?'
      )
      .bind(CONFIG.LOGIN_MAX_ATTEMPTS, key);
  }

  private legacyReservationRefundStatement(reservationKey: string | undefined): D1PreparedStatement[] {
    if (!reservationKey || reservationKey.startsWith(LOGIN_ATTEMPT_RESERVATION_PREFIX)) return [];
    return [
      this.db.prepare('UPDATE rate_limit_buckets SET count = MAX(0, count - 1) WHERE bucket_key = ?')
        .bind(reservationKey),
    ];
  }

  // Statements that settle a successful login's budgets, for riding
  // the caller's final D1 batch instead of two extra round trips.
  // Tables are already ensured by the reserve that preceded them.
  loginSuccessClearStatements(
    loginIdentifier: string,
    reservationKey: string | undefined,
    accountIdentifier: string,
    accountWindowAnchor?: number
  ): D1PreparedStatement[] {
    const accountKey = accountBudgetRowKey(accountIdentifier);
    return [
      this.releaseLoginAttemptSlotStatement(loginRowKey(loginIdentifier)),
      // deep1440: deleting the account budget row must decrement the
      // login row counter in the same batch (runs before the DELETE,
      // guarded by the same row/window predicate).
      accountWindowAnchor == null
        ? this.db.prepare(
            "UPDATE rate_limit_counters SET row_count = MAX(0, row_count - 1) WHERE name = 'login' " +
            'AND EXISTS (SELECT 1 FROM login_attempts_ip WHERE ip = ?)')
          .bind(accountKey)
        : this.db.prepare(
            "UPDATE rate_limit_counters SET row_count = MAX(0, row_count - 1) WHERE name = 'login' " +
            'AND EXISTS (SELECT 1 FROM login_attempts_ip WHERE ip = ? AND COALESCE(locked_until, updated_at) = ?)')
          .bind(accountKey, accountWindowAnchor),
      // Only clear the window this login reserved in; failures
      // recorded in a newer window are not this login's to erase.
      accountWindowAnchor == null
        ? this.db.prepare('DELETE FROM login_attempts_ip WHERE ip = ?')
          .bind(accountBudgetRowKey(accountIdentifier))
        : this.db.prepare(
            'DELETE FROM login_attempts_ip WHERE ip = ? AND COALESCE(locked_until, updated_at) = ?')
          .bind(accountBudgetRowKey(accountIdentifier), accountWindowAnchor),
      ...this.legacyReservationRefundStatement(reservationKey),
    ];
  }

  // Statements that refund both reservations (2FA challenge path),
  // for one batched round trip.
  loginRefundStatements(
    loginIdentifier: string,
    reservationKey: string | undefined,
    accountIdentifier: string,
    accountWindowAnchor?: number
  ): D1PreparedStatement[] {
    return [
      this.releaseLoginAttemptSlotStatement(loginRowKey(loginIdentifier)),
      accountWindowAnchor == null
        ? this.db.prepare('UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1) WHERE ip = ?')
          .bind(accountBudgetRowKey(accountIdentifier))
        : this.db.prepare(
            'UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1) ' +
            'WHERE ip = ? AND COALESCE(locked_until, updated_at) = ?')
          .bind(accountBudgetRowKey(accountIdentifier), accountWindowAnchor),
      ...this.legacyReservationRefundStatement(reservationKey),
    ];
  }

  // deep1320: refund only the IP reservation, keeping the account
  // reservation counted (invalid remember-token probing must stay
  // charged to the cross-IP account budget).
  loginIpRefundStatements(
    loginIdentifier: string,
    reservationKey: string | undefined
  ): D1PreparedStatement[] {
    return [
      this.releaseLoginAttemptSlotStatement(loginRowKey(loginIdentifier)),
      ...this.legacyReservationRefundStatement(reservationKey),
    ];
  }

  // Refund one reservation after a successful verification. Only the
  // caller's own slot is released; retained failures from other
  // attempts stay counted until the window decays. Must be passed the
  // same authenticated flag as the reserve it refunds.
  async refundAccountLoginAttempt(
    accountKey: string,
    options: { authenticated?: boolean; windowAnchor?: number } = {}
  ): Promise<void> {
    await this.ensureLoginIpTable();
    // Bound to the reservation's window when the caller passes its
    // anchor: a refund after the window rolled must not decrement
    // attempts recorded in the new window.
    if (options.windowAnchor == null) {
      await this.db
        .prepare('UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1) WHERE ip = ?')
        .bind(accountBudgetRowKey(accountKey, options.authenticated))
        .run();
      return;
    }
    await this.db
      .prepare(
        'UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1) ' +
        'WHERE ip = ? AND COALESCE(locked_until, updated_at) = ?'
      )
      .bind(accountBudgetRowKey(accountKey, options.authenticated), options.windowAnchor)
      .run();
  }

  // Full successful authentication clears retained failures: the
  // owner proved password + second factor, so an earlier failure
  // burst (or server-error era) must not keep counting against the
  // hourly cap for the rest of the window. Guessing
  // never reaches this path.
  async clearAccountLoginBudget(
    accountKey: string,
    options: { authenticated?: boolean } = {}
  ): Promise<void> {
    await this.ensureLoginIpTable();
    const result = await this.db
      .prepare('DELETE FROM login_attempts_ip WHERE ip = ?')
      .bind(accountBudgetRowKey(accountKey, options.authenticated))
      .run();
    // deep1440: keep the login row counter in sync with the delete.
    if (Number(result.meta.changes || 0) > 0) {
      await this.adjustCounter('login', -Number(result.meta.changes || 0));
    }
  }

  // Release one reserved slot without touching concurrent attempts or
  // retained failures. Dropping below the cap also clears a lock this
  // slot may have tripped (e.g. a correct password that only needs a
  // 2FA challenge). updated_at is left alone so stale-history decay is
  // measured from the last counted attempt.
  private async releaseLoginAttemptSlot(key: string): Promise<void> {
    await this.ensureLoginIpTable();
    await this.releaseLoginAttemptSlotStatement(key).run();
  }

  // Successful verification refunds its own reserved slot. It no longer
  // deletes the row: concurrent attempts stay counted, and retained
  // failures decay via the stale-history reset in checkLoginAttempt.
  async clearLoginAttempts(ip: string, reservationKey?: string): Promise<void> {
    const key = loginRowKey(ip);
    await this.releaseLoginAttemptSlot(key);
    // A legacy bucket reservation key (not produced anymore) is still
    // released so an in-flight upgrade cannot strand a bucket slot.
    if (reservationKey && !reservationKey.startsWith(LOGIN_ATTEMPT_RESERVATION_PREFIX)) {
      await this.refundLoginReservation(reservationKey);
    }
  }

  async refundLoginReservation(reservationKey?: string): Promise<void> {
    if (!reservationKey) return;
    if (reservationKey.startsWith(LOGIN_ATTEMPT_RESERVATION_PREFIX)) {
      await this.releaseLoginAttemptSlot(reservationKey.slice(LOGIN_ATTEMPT_RESERVATION_PREFIX.length));
      return;
    }
    await this.ensureStrictBudgetTable();
    // Only release this request's original window, preserving concurrent slots.
    await this.db.prepare('UPDATE rate_limit_buckets SET count = MAX(0, count - 1) WHERE bucket_key = ?')
      .bind(reservationKey).run();
  }

  async consumeStrictBudget(
    identifier: string,
    maxRequests: number
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds?: number }> {
    return this.consumeStrictBudgetWithWindow(identifier, maxRequests, CONFIG.API_WINDOW_SECONDS);
  }

  async consumeStrictBudgetWithWindow(
    identifier: string,
    maxRequests: number,
    windowSeconds: number,
    units = 1
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds?: number; bucketKey?: string }> {
    await this.ensureStrictBudgetTable();

    let key = String(identifier || '').trim() || 'unknown';
    if (key.startsWith('__')) key = `budget:${key}`;
    const max = Math.max(1, Math.floor(maxRequests));
    const windowSize = Math.max(1, Math.floor(windowSeconds));
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const windowStart = nowSec - (nowSec % windowSize);
    const windowEndMs = (windowStart + windowSize) * 1000;
    const retryAfterSeconds = Math.max(1, Math.ceil((windowEndMs - nowMs) / 1000));
    const bucketKey = `${key}:${windowStart}`;
    if (!Number.isSafeInteger(units) || units < 1 || units > max) {
      return { allowed: false, remaining: 0, retryAfterSeconds };
    }

    await this.maybeCleanupStrictBudgets(nowMs);
    const [insertResult, counterResult] = await this.batch([
      this.db
        .prepare(
          'INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at, version) VALUES(?, ?, ?, ?, 0) ' +
          'ON CONFLICT(bucket_key) DO UPDATE SET count = count + excluded.count, ' +
          'expires_at = excluded.expires_at, updated_at = excluded.updated_at, version = version + 1 ' +
          'WHERE count + excluded.count <= ? RETURNING count, version'
        )
        .bind(bucketKey, units, windowEndMs, nowMs, max),
      // Instance quota buckets are excluded from the temp-row counter.
      this.counterAdjustStatement(
        'strict', 'rate_limit_buckets', 'bucket_key',
        bucketKey.startsWith('instance:') ? '' : bucketKey, nowMs
      ),
    ]);
    const row = (insertResult.results?.[0] ?? null) as { count: number; version: number } | null;
    const count = Math.max(0, Number(row?.count || 0));

    if (!row) {
      return { allowed: false, remaining: 0, retryAfterSeconds, bucketKey };
    }
    if (Number(row.version) === 0 && !bucketKey.startsWith('instance:')) {
      await this.noteStrictRowCreated(bucketKey, (counterResult.results?.[0] as any)?.row_count ?? null);
    }
    return { allowed: true, remaining: Math.max(0, max - count), bucketKey };
  }

  // General-purpose fixed-window budget.
  // Callers supply an identifier (must be unique per rate-limit category) and the
  // per-window maximum.  This single method replaces all previous specialised
  // budget helpers (write / sync / knownDevice / publicSend).
  async consumeBudget(
    identifier: string,
    maxRequests: number
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds?: number }> {
    return this.consumeStrictBudgetWithWindow(identifier, maxRequests, CONFIG.API_WINDOW_SECONDS);
  }

  async consumeBudgetWithWindow(
    identifier: string,
    maxRequests: number,
    windowSeconds: number
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds?: number; bucketKey?: string }> {
    return this.consumeStrictBudgetWithWindow(identifier, maxRequests, windowSeconds);
  }

  // bucketKey (from the consume that exhausted the allowance) binds
  // the clear to that reservation's window: clearing after a boundary
  // must not wipe the new window's count. Without it, the current
  // window is cleared (proof-reset callers that never consumed).
  async clearBudgetWithWindow(
    identifier: string,
    windowSeconds: number,
    bucketKey?: string
  ): Promise<void> {
    await this.ensureStrictBudgetTable();
    const windowSize = Math.max(1, Math.floor(windowSeconds));
    const nowSec = Math.floor(Date.now() / 1000);
    const windowStart = nowSec - (nowSec % windowSize);
    let key = identifier.trim() || 'unknown';
    if (key.startsWith('__')) key = `budget:${key}`;
    bucketKey = bucketKey || `${key}:${windowStart}`;
    const result = await this.db.prepare('DELETE FROM rate_limit_buckets WHERE bucket_key = ?')
      .bind(bucketKey).run();
    if (Number(result.meta.changes || 0) > 0 && !bucketKey.startsWith('instance:')) {
      await this.adjustCounter('strict', -Number(result.meta.changes || 0));
    }
  }

  // Give back units consumed for an operation that then failed
  // (e.g. a soft delete whose CAS lost): a failed attempt must not
  // burn the allowance a successful one would have used, or a run
  // of failures locks the owner out of ordinary single-item deletes
  // for the rest of the window. Pass the consume's bucketKey so the
  // refund lands in the reservation's window even after a boundary;
  // the count never drops below zero.
  async refundBudgetWithWindow(
    identifier: string,
    windowSeconds: number,
    units = 1,
    bucketKey?: string
  ): Promise<void> {
    await this.ensureStrictBudgetTable();
    const windowSize = Math.max(1, Math.floor(windowSeconds));
    const nowSec = Math.floor(Date.now() / 1000);
    const windowStart = nowSec - (nowSec % windowSize);
    let key = identifier.trim() || 'unknown';
    if (key.startsWith('__')) key = `budget:${key}`;
    bucketKey = bucketKey || `${key}:${windowStart}`;
    await this.db
      .prepare('UPDATE rate_limit_buckets SET count = MAX(0, count - ?) WHERE bucket_key = ?')
      .bind(Math.max(1, Math.floor(units)), bucketKey)
      .run();
  }
}

export async function enforceInstanceDailyLimit(
  db: D1Database,
  category: keyof typeof LIMITS.instanceDaily,
  units = 1,
  // deep1440: filled with the reservation's bucketKey so a refund
  // after the UTC day rolls lands in the day that was charged, not
  // the new day.
  reservation?: { bucketKey?: string }
): Promise<Response | null> {
  const max = LIMITS.instanceDaily[category];
  const result = await new RateLimitService(db).consumeStrictBudgetWithWindow(`instance:${category}`, max, 86400, units);
  if (reservation && result.allowed) reservation.bucketKey = result.bucketKey;
  if (!result.allowed) {
    // deep55440 J3: Retry-After rides errorResponse construction.
    return errorResponse(`Daily instance quota exceeded (${category})`, 429, {
      'Retry-After': String(result.retryAfterSeconds || 86400),
    });
  }
  // Only the reservation crossing a threshold logs it, even under concurrent load.
  const used = max - result.remaining;
  for (const threshold of [Math.ceil(max * 0.8), max]) {
    if (used >= threshold && used - units < threshold) {
      console.warn('Instance daily quota threshold', { category, used, max, threshold });
    }
  }
  return null;
}

// deep1080: give back a daily-limit unit when the operation never ran
// (e.g. restore runner busy -> 409), so retries are not starved.
export async function refundInstanceDailyLimit(
  db: D1Database,
  category: keyof typeof LIMITS.instanceDaily,
  units = 1,
  bucketKey?: string
): Promise<void> {
  await new RateLimitService(db)
    .refundBudgetWithWindow(`instance:${category}`, 86400, units, bucketKey)
    .catch(() => undefined);
}

function parseIpv4Octets(input: string): number[] | null {
  const parts = input.split('.');
  if (parts.length !== 4) return null;

  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (!Number.isInteger(value) || value < 0 || value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function parseIpv6Hextets(input: string): number[] | null {
  let value = input.trim().toLowerCase();
  if (!value) return null;

  if (value.startsWith('[') && value.endsWith(']')) {
    value = value.slice(1, -1);
  }
  const zoneIndex = value.indexOf('%');
  if (zoneIndex >= 0) {
    value = value.slice(0, zoneIndex);
  }
  if (!value.includes(':')) return null;

  // Handle IPv4-mapped tail (e.g. ::ffff:192.0.2.1).
  if (value.includes('.')) {
    const lastColon = value.lastIndexOf(':');
    if (lastColon < 0) return null;
    const ipv4Tail = value.slice(lastColon + 1);
    const octets = parseIpv4Octets(ipv4Tail);
    if (!octets) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    value = `${value.slice(0, lastColon)}:${high}:${low}`;
  }

  const doubleColon = value.indexOf('::');
  if (doubleColon !== value.lastIndexOf('::')) return null;

  const parsePart = (part: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    const n = parseInt(part, 16);
    return Number.isNaN(n) ? null : n;
  };

  const parseParts = (parts: string[]): number[] | null => {
    const out: number[] = [];
    for (const p of parts) {
      if (!p) return null;
      const n = parsePart(p);
      if (n === null) return null;
      out.push(n);
    }
    return out;
  };

  if (doubleColon >= 0) {
    const [headRaw, tailRaw] = value.split('::');
    const head = headRaw ? headRaw.split(':') : [];
    const tail = tailRaw ? tailRaw.split(':') : [];

    const headNums = parseParts(head);
    const tailNums = parseParts(tail);
    if (!headNums || !tailNums) return null;

    const missing = 8 - (headNums.length + tailNums.length);
    if (missing < 1) return null;

    return [...headNums, ...new Array<number>(missing).fill(0), ...tailNums];
  }

  const all = parseParts(value.split(':'));
  if (!all || all.length !== 8) return null;
  return all;
}

function normalizeClientIpForRateLimit(rawIp: string): string | null {
  const input = rawIp.trim();
  if (!input) return null;

  const ipv4 = parseIpv4Octets(input);
  if (ipv4) {
    return `ip4:${ipv4.join('.')}`;
  }

  const ipv6 = parseIpv6Hextets(input);
  if (!ipv6) return null;

  // Handle IPv4-mapped / IPv4-compatible IPv6 as IPv4 identity.
  // Examples: ::ffff:192.0.2.1, ::192.0.2.1
  if (
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0 &&
    (ipv6[5] === 0xffff || ipv6[5] === 0)
  ) {
    const octets = [ipv6[6] >> 8, ipv6[6] & 0xff, ipv6[7] >> 8, ipv6[7] & 0xff];
    return `ip4:${octets.join('.')}`;
  }

  // Collapse to /64 to reduce brute-force bypass via IPv6 address rotation.
  const prefix64 = ipv6
    .slice(0, 4)
    .map(part => part.toString(16).padStart(4, '0'))
    .join(':');
  return `ip6:${prefix64}`;
}

function isLocalRequest(request: Request): boolean {
  const isLoopbackHost = (host: string | null): boolean => {
    if (!host) return false;
    const normalized = host.trim().toLowerCase();
    return (
      normalized === 'localhost' ||
      normalized.endsWith('.localhost') ||
      normalized === '127.0.0.1' ||
      normalized === '0.0.0.0' ||
      normalized === '::1' ||
      normalized === '[::1]'
    );
  };

  try {
    if (isLoopbackHost(new URL(request.url).hostname)) return true;
  } catch {
    return false;
  }

  return false;
}

export function getClientIdentifier(request: Request): string | null {
  // Only the Cloudflare-managed header is trusted in production.
  const candidates: Array<string | null> = [
    request.headers.get('CF-Connecting-IP'),
  ];

  for (const raw of candidates) {
    if (!raw) continue;
    const normalized = normalizeClientIpForRateLimit(raw);
    if (normalized) return normalized;
  }

  // Local dev (wrangler dev / localhost): allow a deterministic loopback identifier.
  if (isLocalRequest(request)) {
    return 'ip4:127.0.0.1';
  }

  return null;
}


/**
 * Cron entry point: deterministic cleanup of both rate-limit tables,
 * independent of request traffic or per-isolate interval state.
 */
export async function cleanupRateLimitTables(
  db: D1Database,
  nowMs: number = Date.now(),
  options: { reconcile?: boolean } = {}
): Promise<void> {
  const service = new RateLimitService(db);
  // Direct callers get exact counters (reconcile against COUNT(*));
  // the 5-minute cron sweep passes reconcile only on its hourly heavy
  // slot so the COUNT(*) scan does not burn D1 read quota every tick.
  const reconcile = options.reconcile ?? true;
  await service.cleanupStrictBudgets(nowMs, CRON_CLEANUP_MAX_BATCHES, {
    reconcile,
    batchRows: CRON_CLEANUP_BATCH_ROWS,
  });
  await service.cleanupLoginAttemptsIp(nowMs, { reconcile });
}
