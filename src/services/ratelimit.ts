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

// Authenticated-session verification draws on a sibling row so
// unauthenticated guessing cannot lock out the owner's step-up proof.
function accountBudgetRowKey(accountKey: string, authenticated?: boolean): string {
  const key = accountKey.trim() || 'unknown';
  return authenticated ? `${key}:auth` : key;
}

export class RateLimitService {
  // Keyed by database handle: a bare boolean would skip table creation
  // for a different database in the same isolate (tests, DB rebinding).
  private static loginIpTableReadyFor = new WeakSet<D1Database>();
  private static strictBudgetTableReadyFor = new WeakSet<D1Database>();
  // Cleanup scheduling is claimed in D1 (see claimCleanupSlot), not in
  // per-isolate statics: a fresh isolate used to re-run the cleanup
  // DELETEs on its first public request, so isolate churn amplified
  // unauthenticated traffic into repeated table scans (deep360 #27).
  private static lastLoginIpCleanupAt = 0;
  private static lastStrictBudgetCleanupAt = 0;

  private static readonly PERIODIC_CLEANUP_PROBABILITY = LIMITS.rateLimit.cleanupProbability;
  private static readonly LOGIN_IP_CLEANUP_INTERVAL_MS = LIMITS.rateLimit.loginIpCleanupIntervalMs;
  private static readonly LOGIN_IP_RETENTION_MS = LIMITS.rateLimit.loginIpRetentionMs;
  private static readonly STRICT_BUDGET_CLEANUP_INTERVAL_MS = LIMITS.rateLimit.loginIpCleanupIntervalMs;

  constructor(private db: D1Database) {}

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
          'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 0, ?, ?) ' +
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
        'INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?, 0, ?, ?) ' +
        'ON CONFLICT(bucket_key) DO UPDATE SET expires_at = excluded.expires_at, updated_at = excluded.updated_at ' +
        'WHERE rate_limit_buckets.expires_at <= ? RETURNING bucket_key'
      )
      .bind(key, nowMs + intervalMs, nowMs, nowMs)
      .first<{ bucket_key: string }>();
    return !!claimed;
  }

  private async maybeCleanupLoginAttemptsIp(nowMs: number, force = false): Promise<void> {
    if (!force && !this.shouldRunCleanup(RateLimitService.lastLoginIpCleanupAt, RateLimitService.LOGIN_IP_CLEANUP_INTERVAL_MS)) {
      return;
    }
    if (!force && !(await this.claimCleanupSlot('login', nowMs, RateLimitService.LOGIN_IP_CLEANUP_INTERVAL_MS))) {
      RateLimitService.lastLoginIpCleanupAt = nowMs;
      return;
    }

    const cutoff = nowMs - RateLimitService.LOGIN_IP_RETENTION_MS;
    await this.db
      .prepare(
        'DELETE FROM login_attempts_ip WHERE ip IN (' +
        'SELECT ip FROM login_attempts_ip ' +
        'WHERE updated_at < ? AND (locked_until IS NULL OR locked_until < ?) ' +
        'ORDER BY updated_at LIMIT ?)'
      )
      .bind(cutoff, nowMs, CLEANUP_MAX_ROWS_PER_RUN)
      .run();
    // Hard cap: trim oldest unlocked rows beyond the temp-table ceiling.
    await this.db.prepare(
      'DELETE FROM login_attempts_ip WHERE ip IN (SELECT ip FROM login_attempts_ip ' +
      'WHERE locked_until IS NULL OR locked_until < ? ORDER BY updated_at DESC LIMIT ? OFFSET ?)'
    ).bind(nowMs, CLEANUP_MAX_ROWS_PER_RUN * 10, LIMITS.storage.maxUnauthenticatedTempRows).run();
    RateLimitService.lastLoginIpCleanupAt = nowMs;
  }

  private async ensureLoginIpTable(): Promise<void> {
    if (RateLimitService.loginIpTableReadyFor.has(this.db)) return;

    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS login_attempts_ip (' +
        'ip TEXT PRIMARY KEY, ' +
        'attempts INTEGER NOT NULL, ' +
        'locked_until INTEGER, ' +
        'updated_at INTEGER NOT NULL' +
        ')'
      )
      .run();

    RateLimitService.loginIpTableReadyFor.add(this.db);
  }

  private async ensureStrictBudgetTable(): Promise<void> {
    if (RateLimitService.strictBudgetTableReadyFor.has(this.db)) return;

    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS rate_limit_buckets (' +
        'bucket_key TEXT PRIMARY KEY, ' +
        'count INTEGER NOT NULL, ' +
        'expires_at INTEGER NOT NULL, ' +
        'updated_at INTEGER NOT NULL' +
        ')'
      )
      .run();

    await this.db
      .prepare('CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires ON rate_limit_buckets(expires_at)')
      .run();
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
   * Expired buckets drain in bounded batches (a flood of distinct IPs
   * creates one row per IP/category/window; deleting only 500 per
   * interval let the table grow without bound under sustained churn).
   * The batch loop itself is capped so one cleanup cannot become an
   * unbounded DELETE; the cron sweep calls this every tick, so a
   * backlog drains at a known rate. Beyond the temp-row ceiling the
   * oldest buckets are trimmed even if unexpired — that resets those
   * callers' budgets, the same trade-off the login-attempt cap makes,
   * and instance daily-quota buckets are never trimmed.
   */
  async cleanupStrictBudgets(nowMs: number, maxBatches = 1): Promise<void> {
    await this.ensureStrictBudgetTable();
    // Request-path cleanup stays at one bounded batch (latency); the
    // cron sweep passes a larger batch budget to drain backlogs.
    for (let batch = 0; batch < Math.max(1, maxBatches); batch += 1) {
      const result = await this.db
        .prepare(
          'DELETE FROM rate_limit_buckets WHERE bucket_key IN (' +
          "SELECT bucket_key FROM rate_limit_buckets WHERE expires_at < ? AND bucket_key NOT LIKE '__cleanup__:%' " +
          'ORDER BY expires_at LIMIT ?)'
        )
        .bind(nowMs, CLEANUP_MAX_ROWS_PER_RUN)
        .run();
      if (Number(result.meta.changes || 0) < CLEANUP_MAX_ROWS_PER_RUN) break;
    }
    await this.db.prepare(
      'DELETE FROM rate_limit_buckets WHERE bucket_key IN (' +
      'SELECT bucket_key FROM rate_limit_buckets ' +
      "WHERE bucket_key NOT LIKE 'instance:%' AND bucket_key NOT LIKE '__cleanup__:%' " +
      'ORDER BY expires_at DESC, updated_at DESC LIMIT ? OFFSET ?)'
    ).bind(CLEANUP_MAX_ROWS_PER_RUN * 10, LIMITS.storage.maxUnauthenticatedTempRows).run();
  }

  /** Force the login-attempt cleanup now (cron), ignoring the interval. */
  async cleanupLoginAttemptsIp(nowMs: number): Promise<void> {
    await this.ensureLoginIpTable();
    RateLimitService.lastLoginIpCleanupAt = 0;
    await this.maybeCleanupLoginAttemptsIp(nowMs, true);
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

    const key = ip.trim() || 'unknown';
    const now = Date.now();
    const max = CONFIG.LOGIN_MAX_ATTEMPTS;
    const lockMs = CONFIG.LOGIN_LOCKOUT_MINUTES * 60 * 1000;
    await this.maybeCleanupLoginAttemptsIp(now);

    // Reset when a previous lock has expired, when an implicit lock
    // (cap reached without a stored lock, e.g. a legacy row) has aged
    // past the lockout, or when the failure history is stale.
    const reset =
      '(locked_until IS NOT NULL AND locked_until <= ?) OR ' +
      '(locked_until IS NULL AND ((attempts >= ? AND ? - updated_at >= ?) OR ? - updated_at >= ?))';
    const row = await this.db
      .prepare(
        'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 1, NULL, ?) ' +
        'ON CONFLICT(ip) DO UPDATE SET ' +
        `attempts = CASE WHEN ${reset} THEN 1 ELSE attempts + 1 END, ` +
        `locked_until = CASE WHEN ${reset} THEN NULL WHEN attempts + 1 >= ? THEN ? ELSE locked_until END, ` +
        'updated_at = excluded.updated_at ' +
        `WHERE (${reset}) OR (locked_until IS NULL AND attempts < ?) ` +
        'RETURNING attempts'
      )
      .bind(
        key, now,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS, max, now + lockMs,
        now, max, now, lockMs, now, LOGIN_ATTEMPT_STALE_RESET_MS, max
      )
      .first<{ attempts: number }>();

    if (row) {
      return {
        allowed: true,
        remainingAttempts: Math.max(0, max - (row.attempts || 0)),
        reservationKey: `${LOGIN_ATTEMPT_RESERVATION_PREFIX}${key}`,
      };
    }

    const existing = await this.db
      .prepare('SELECT attempts, locked_until, updated_at FROM login_attempts_ip WHERE ip = ?')
      .bind(key)
      .first<{ attempts: number; locked_until: number | null; updated_at: number }>();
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

    const key = ip.trim() || 'unknown';
    const now = Date.now();
    const row = await this.db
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
  // No hard lockout — progressive delay first, then an hourly cap.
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
    options: { authenticated?: boolean } = {}
  ): Promise<{
    allowed: boolean;
    delayMs: number;
    retryAfterSeconds?: number;
  }> {
    await this.ensureLoginIpTable();
    const key = accountBudgetRowKey(accountKey, options.authenticated);
    const now = Date.now();
    const windowMs = 60 * 60 * 1000;
    const max = LIMITS.rateLimit.accountLoginMaxAttemptsPerHour;
    // Window anchor: locked_until when set, else the legacy row's
    // updated_at (pre-anchor rows slide one last time, then anchor).
    const anchor = 'COALESCE(locked_until, updated_at)';
    const row = await this.db
      .prepare(
        'INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, 1, ?, ?) ' +
        'ON CONFLICT(ip) DO UPDATE SET ' +
        `attempts = CASE WHEN ? - ${anchor} >= ? THEN 1 ELSE attempts + 1 END, ` +
        `locked_until = CASE WHEN ? - ${anchor} >= ? THEN excluded.locked_until ELSE ${anchor} END, ` +
        'updated_at = excluded.updated_at ' +
        `WHERE ? - ${anchor} >= ? OR attempts < ? ` +
        'RETURNING attempts'
      )
      .bind(key, now, now, now, windowMs, now, windowMs, now, windowMs, max)
      .first<{ attempts: number }>();
    if (!row) {
      const existing = await this.db
        .prepare('SELECT locked_until, updated_at FROM login_attempts_ip WHERE ip = ?')
        .bind(key)
        .first<{ locked_until: number | null; updated_at: number }>();
      const windowStart = existing ? (existing.locked_until ?? existing.updated_at) : now;
      const retryAfterSeconds = Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000));
      return { allowed: false, delayMs: 0, retryAfterSeconds };
    }
    // Delay is driven by failures already retained before this attempt.
    const over = (row.attempts - 1) - LIMITS.rateLimit.accountLoginDelayStartAttempts;
    const delayMs = over < 0
      ? 0
      : Math.min(LIMITS.rateLimit.accountLoginMaxDelayMs, 250 * 2 ** over);
    return { allowed: true, delayMs };
  }

  // Refund one reservation after a successful verification. Only the
  // caller's own slot is released; retained failures from other
  // attempts stay counted until the window decays. Must be passed the
  // same authenticated flag as the reserve it refunds.
  async refundAccountLoginAttempt(
    accountKey: string,
    options: { authenticated?: boolean } = {}
  ): Promise<void> {
    await this.ensureLoginIpTable();
    await this.db
      .prepare('UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1) WHERE ip = ?')
      .bind(accountBudgetRowKey(accountKey, options.authenticated))
      .run();
  }

  // Release one reserved slot without touching concurrent attempts or
  // retained failures. Dropping below the cap also clears a lock this
  // slot may have tripped (e.g. a correct password that only needs a
  // 2FA challenge). updated_at is left alone so stale-history decay is
  // measured from the last counted attempt.
  private async releaseLoginAttemptSlot(key: string): Promise<void> {
    await this.ensureLoginIpTable();
    await this.db
      .prepare(
        'UPDATE login_attempts_ip SET attempts = MAX(0, attempts - 1), ' +
        'locked_until = CASE WHEN attempts - 1 < ? THEN NULL ELSE locked_until END ' +
        'WHERE ip = ?'
      )
      .bind(CONFIG.LOGIN_MAX_ATTEMPTS, key)
      .run();
  }

  // Successful verification refunds its own reserved slot. It no longer
  // deletes the row: concurrent attempts stay counted, and retained
  // failures decay via the stale-history reset in checkLoginAttempt.
  async clearLoginAttempts(ip: string, reservationKey?: string): Promise<void> {
    const key = ip.trim() || 'unknown';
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

    const key = String(identifier || '').trim() || 'unknown';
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
    const row = await this.db
      .prepare(
        'INSERT INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?, ?, ?, ?) ' +
        'ON CONFLICT(bucket_key) DO UPDATE SET count = count + excluded.count, ' +
        'expires_at = excluded.expires_at, updated_at = excluded.updated_at ' +
        'WHERE count + excluded.count <= ? RETURNING count'
      )
      .bind(bucketKey, units, windowEndMs, nowMs, max)
      .first<{ count: number }>();
    const count = Math.max(0, Number(row?.count || 0));

    if (!row) {
      return { allowed: false, remaining: 0, retryAfterSeconds };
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
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds?: number }> {
    return this.consumeStrictBudgetWithWindow(identifier, maxRequests, windowSeconds);
  }

  async clearBudgetWithWindow(identifier: string, windowSeconds: number): Promise<void> {
    const windowSize = Math.max(1, Math.floor(windowSeconds));
    const nowSec = Math.floor(Date.now() / 1000);
    const windowStart = nowSec - (nowSec % windowSize);
    await this.db.prepare('DELETE FROM rate_limit_buckets WHERE bucket_key = ?')
      .bind(`${identifier.trim() || 'unknown'}:${windowStart}`).run();
  }
}

export async function enforceInstanceDailyLimit(
  db: D1Database,
  category: keyof typeof LIMITS.instanceDaily,
  units = 1
): Promise<Response | null> {
  const max = LIMITS.instanceDaily[category];
  const result = await new RateLimitService(db).consumeStrictBudgetWithWindow(`instance:${category}`, max, 86400, units);
  if (!result.allowed) {
    const response = errorResponse(`Daily instance quota exceeded (${category})`, 429);
    response.headers.set('Retry-After', String(result.retryAfterSeconds));
    return response;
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
export async function cleanupRateLimitTables(db: D1Database, nowMs: number = Date.now()): Promise<void> {
  const service = new RateLimitService(db);
  await service.cleanupStrictBudgets(nowMs, 20);
  await service.cleanupLoginAttemptsIp(nowMs);
}
