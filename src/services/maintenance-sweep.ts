import type { Env } from '../types';
import { LIMITS } from '../config/limits';
import { applyAuditLogRetention } from './audit-events';
import { isRestoreQuiesceActive } from './backup-import';
import { primaryConsistentDb } from './primary-db';
import { cleanupRateLimitTables } from './ratelimit';
import { StorageService } from './storage';
import {
  INSTANCE_FILE_USAGE_RECONCILE_SQL,
  USER_VAULT_USAGE_RECONCILE_SQLS,
} from './storage-quota';

// Deterministic lifecycle caps for session-class tables, run from cron
// (every 5 minutes) instead of relying on probabilistic write-time
// cleanup. The sweep re-checks the restore quiesce before each
// statement group so a restore starting mid-sweep stops further
// deletes instead of trimming the restored instance.
//
// Read-quota discipline (deep480, deep600 #10): the per-group cap
// deletes are ROW_NUMBER() window scans over their whole table.
// Running them every 5-minute tick re-read e.g. a 50k-row audit_logs
// 288x/day (~14.4M D1 rows read/day) and a 100k-row
// used_refresh_tokens 288x/day, burning the free-tier read quota on
// tables that barely change between ticks. So the sweep is tiered:
// - Every tick: expired-row deletes only. These are single-predicate
//   index-range deletes (indexes ensured below; OR predicates are
//   split so each side uses its index instead of a full scan) that
//   read only rows being deleted, plus the rate-limit cleanup
//   (indexed/counter-driven).
// - Hourly slot (first tick of the hour): caps whose excess rows stay
//   *valid* while they linger — refresh-token families and trusted
//   2FA tokens.
// - Daily slot (first tick of the UTC day): caps whose excess is
//   inert storage — used-refresh replay digests beyond 1000/family,
//   the audit-log per-actor ceiling, WebAuthn challenge caps
//   (challenges expire on their own TTL and expired/used rows are
//   deleted every tick; the caps only bound storage), configured
//   audit retention (its max-entries prune is an OFFSET scan), and
//   rate-limit counter reconciliation (COUNT(*) scans over tables
//   capped at 100k rows each — hourly that alone could re-read
//   ~4.8M rows/day at the cap). Their tables are the largest scans,
//   so they get the longest interval.
// Cap deletes loop in bounded batches (maxBatchesPerCap x
// maxDeletesPerStatement per run) so a backlog drains at a known
// rate instead of one statement per interval.
//
// Caps are per-user (single-user instance, but a compromised or buggy
// client must not grow these tables without bound):
// - refresh_tokens: newest 100 families per user (device cap parity);
//   expired rows always go. Deleting a family cascades/orphan-cleans
//   its used-token rows below.
// - used_refresh_tokens: newest 1000 spent digests per family. Replay
//   of a token rotated more than 1000 times ago reads as unknown
//   instead of reuse — the accepted trade-off for a hard bound.
// - trusted_two_factor_device_tokens: newest 10 per (user, device),
//   newest 500 per user; expired rows always go.
// - audit_logs: the admin-configured retention applies deterministically
//   here (not just probabilistically on write), plus a hard ceiling of
//   the newest 50000 per actor even when retention is set to unlimited.
// - webauthn_challenges: expired/used rows go; newest 20 per
//   (scope, user), and a global temp-row ceiling keeping the newest.
export const MAINTENANCE_CAPS = {
  refreshTokensPerUser: 100,
  usedRefreshTokensPerFamily: 1000,
  trustedTokensPerDevice: 10,
  trustedTokensPerUser: 500,
  auditLogsPerActor: 50_000,
  webauthnChallengesPerScopeUser: 20,
  maxDeletesPerStatement: 5000,
  maxBatchesPerCap: 4,
  // deep37440 G-M1: the audit per-actor cap drains in proportion
  // to the measured excess (below), up to this per-run ceiling —
  // the flat 4 batches/day could never catch an actor far past
  // the ceiling while new rows kept arriving.
  auditCapMaxBatchesPerRun: 20,
  heavyIntervalMs: 60 * 60 * 1000,
  dailyIntervalMs: 24 * 60 * 60 * 1000,
  tickMs: 5 * 60 * 1000,
} as const;

export interface MaintenanceSweepResult {
  skipped: boolean;
  deleted: Record<string, number>;
  heavyCapsRun: boolean;
  dailyCapsRun: boolean;
}

export interface MaintenanceSweepOptions {
  // Run the hourly+daily cap tiers regardless of the clock slot
  // (tests, manual/operator-triggered sweeps).
  forceHeavyCaps?: boolean;
  // deep3120: cron scheduled time for the hourly/daily slot
  // decision. The sweep runs after the scheduled backup in the
  // same tick; a backup dragging past the slot boundary must not
  // skip the cap tiers for a whole interval. Expiry deletes still
  // use the real now.
  scheduledTimeMs?: number;
}

// Indexes matching the sweep's predicates/window orderings, ensured
// once per database handle. Without them the expired deletes and
// window partitions sort/scan whole tables; with them expired deletes
// are index-range and window scans at least avoid a sort. Index
// creation is a one-time cost per database.
const MAINTENANCE_INDEXES = [
  'CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_refresh_tokens_absolute_expires ON refresh_tokens(absolute_expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_recent ' +
    'ON refresh_tokens(user_id, (COALESCE(last_used_at, created_at, 0)) DESC, token DESC)',
  'CREATE INDEX IF NOT EXISTS idx_used_refresh_tokens_family_recent ' +
    'ON used_refresh_tokens(family_id, used_at DESC, token DESC)',
  'CREATE INDEX IF NOT EXISTS idx_trusted_tokens_expires ' +
    'ON trusted_two_factor_device_tokens(expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_trusted_tokens_user_device_recent ' +
    'ON trusted_two_factor_device_tokens(user_id, device_identifier, expires_at DESC, token DESC)',
  'CREATE INDEX IF NOT EXISTS idx_trusted_tokens_user_recent ' +
    'ON trusted_two_factor_device_tokens(user_id, expires_at DESC, token DESC)',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_scope_recent ' +
    "ON webauthn_challenges(scope, (COALESCE(user_id, '')), created_at DESC, challenge_hash DESC)",
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_created ' +
    'ON webauthn_challenges(created_at DESC, challenge_hash DESC)',
  // Expired/used challenge deletes (here and on the unauthenticated
  // challenge-creation path, which deletes expired-or-used rows in
  // one predicate): with both indexes
  // present SQLite answers that OR with a multi-index merge instead
  // of a full table scan an unauthenticated caller can amplify
  // (deep600 #10). The used_at index is partial: live challenges
  // (used_at NULL, the bulk) stay out of it.
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ' +
    'ON webauthn_challenges(expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_used ' +
    'ON webauthn_challenges(used_at) WHERE used_at IS NOT NULL',
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_recent ' +
    "ON audit_logs((COALESCE(actor_user_id, '')), created_at DESC, id DESC)",
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ' +
    'ON audit_logs(created_at)',
] as const;

const MAINTENANCE_INDEX_NAMES = MAINTENANCE_INDEXES.map(
  (sql) => /CREATE INDEX IF NOT EXISTS (\S+)/.exec(sql)?.[1] || ''
);

const maintenanceIndexesReadyFor = new WeakSet<D1Database>();

async function ensureMaintenanceIndexes(db: D1Database): Promise<void> {
  // No cached in-flight promise: a promise created by an ended
  // request can never settle under
  // handle_cross_request_promise_resolution. Index DDL is
  // IF NOT EXISTS, so concurrent runs are harmless.
  if (maintenanceIndexesReadyFor.has(db)) return;
  await (async () => {
    // Cron isolates are usually cold, so the WeakSet above rarely
    // hits: one schema lookup replaces a dozen CREATE INDEX IF NOT
    // EXISTS statements on every tick when the indexes already exist
    // (deep600 #10). The lookup is authoritative (not a config
    // marker), so a restored/rebuilt database missing indexes still
    // gets them created.
    const existingRows = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
      .all<{ name: string }>()
      .catch(() => null);
    const existingNames = new Set((existingRows?.results || []).map((row) => row.name));
    if (!existingRows || MAINTENANCE_INDEX_NAMES.some((name) => !existingNames.has(name))) {
      for (const sql of MAINTENANCE_INDEXES) {
        await db.prepare(sql).run();
      }
    }
    maintenanceIndexesReadyFor.add(db);
  })();
}

async function runBoundedDelete(
  db: D1Database,
  sql: string,
  binds: unknown[],
  deleted: Record<string, number>,
  label: string
): Promise<number> {
  const result = await db.prepare(sql).bind(...binds).run();
  const changes = Number(result.meta.changes || 0);
  deleted[label] = (deleted[label] || 0) + changes;
  return changes;
}

// Loop a bounded delete until a partial batch signals the backlog is
// drained (or the per-run batch budget is spent). The SQL's final
// bind must be the per-statement LIMIT.
// deep37440 G-M1: batches needed to drain the measured audit
// excess this run, floored at the usual per-cap budget and capped
// so one sweep stays bounded.
export function auditCapBatchesForExcess(excessRows: number): number {
  const excess = Number.isFinite(excessRows) ? Math.max(0, Math.floor(excessRows)) : 0;
  return Math.min(
    MAINTENANCE_CAPS.auditCapMaxBatchesPerRun,
    Math.max(
      MAINTENANCE_CAPS.maxBatchesPerCap,
      Math.ceil(excess / MAINTENANCE_CAPS.maxDeletesPerStatement)
    )
  );
}

async function runBoundedDeleteBatches(
  db: D1Database,
  sql: string,
  binds: unknown[],
  deleted: Record<string, number>,
  label: string,
  maxBatches: number = MAINTENANCE_CAPS.maxBatchesPerCap
): Promise<void> {
  for (let batch = 0; batch < maxBatches; batch += 1) {
    const changes = await runBoundedDelete(db, sql, binds, deleted, label);
    if (changes < MAINTENANCE_CAPS.maxDeletesPerStatement) break;
  }
}

export async function runMaintenanceSweep(
  env: Env,
  nowMs: number = Date.now(),
  options: MaintenanceSweepOptions = {}
): Promise<MaintenanceSweepResult> {
  // deep55440 J7: anchor the whole sweep at entry — the quiesce
  // re-checks, cap deletes and counter reconciles below must read
  // the primary, not a lagging replica that still shows a restore
  // as inactive or rows the primary already deleted (re-deleting
  // is harmless, but a stale quiesce read trims a live restore).
  const db = primaryConsistentDb(env.DB);
  const deleted: Record<string, number> = {};
  const maxDeletes = MAINTENANCE_CAPS.maxDeletesPerStatement;
  // Cron fires every 5 minutes on the clock, so the first tick of an
  // hour/day is the slot where the expensive tiers run. A skipped
  // slot (quiesce, deploy) simply defers caps to the next slot;
  // expired-row deletes still run every tick.
  const slotMs = Number.isFinite(options.scheduledTimeMs) ? options.scheduledTimeMs! : nowMs;
  const heavyCapsRun = !!options.forceHeavyCaps ||
    slotMs % MAINTENANCE_CAPS.heavyIntervalMs < MAINTENANCE_CAPS.tickMs;
  const dailyCapsRun = !!options.forceHeavyCaps ||
    slotMs % MAINTENANCE_CAPS.dailyIntervalMs < MAINTENANCE_CAPS.tickMs;
  const quiesced = async (): Promise<boolean> => isRestoreQuiesceActive(db);
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  await ensureMaintenanceIndexes(db);

  // --- Refresh tokens -------------------------------------------------
  // Split the OR: each expiry column has its own index, and a
  // single-predicate range delete reads only rows being deleted
  // (deep600 #10).
  await runBoundedDeleteBatches(db,
    'DELETE FROM refresh_tokens WHERE token IN (' +
    'SELECT token FROM refresh_tokens WHERE expires_at < ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'refreshTokensExpired');
  await runBoundedDeleteBatches(db,
    'DELETE FROM refresh_tokens WHERE token IN (' +
    'SELECT token FROM refresh_tokens WHERE absolute_expires_at < ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'refreshTokensExpired');
  if (heavyCapsRun) {
    await runBoundedDeleteBatches(db,
      'DELETE FROM refresh_tokens WHERE token IN (' +
      'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
      'PARTITION BY user_id ORDER BY COALESCE(last_used_at, created_at, 0) DESC, token DESC) AS rn ' +
      'FROM refresh_tokens) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.refreshTokensPerUser, maxDeletes], deleted, 'refreshTokensPerUserCap');
  }
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  // --- Used refresh tokens (replay detection, daily tier) -------------
  // Orphans first: families deleted without FK cascade (D1 does not
  // guarantee enforcement on every connection) must not linger.
  if (dailyCapsRun) {
    await runBoundedDeleteBatches(db,
      'DELETE FROM used_refresh_tokens WHERE token IN (' +
      'SELECT token FROM used_refresh_tokens WHERE NOT EXISTS (' +
      'SELECT 1 FROM refresh_tokens WHERE refresh_tokens.family_id = used_refresh_tokens.family_id) LIMIT ?)',
      [maxDeletes], deleted, 'usedRefreshTokensOrphaned');
    await runBoundedDeleteBatches(db,
      'DELETE FROM used_refresh_tokens WHERE token IN (' +
      'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
      'PARTITION BY family_id ORDER BY used_at DESC, token DESC) AS rn ' +
      'FROM used_refresh_tokens) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.usedRefreshTokensPerFamily, maxDeletes], deleted, 'usedRefreshTokensPerFamilyCap');
    if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };
  }

  // --- Trusted 2FA device tokens --------------------------------------
  await runBoundedDeleteBatches(db,
    'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
    'SELECT token FROM trusted_two_factor_device_tokens WHERE expires_at <= ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'trustedTokensExpired');
  if (heavyCapsRun) {
    await runBoundedDeleteBatches(db,
      'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
      'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
      'PARTITION BY user_id, device_identifier ORDER BY expires_at DESC, token DESC) AS rn ' +
      'FROM trusted_two_factor_device_tokens) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.trustedTokensPerDevice, maxDeletes], deleted, 'trustedTokensPerDeviceCap');
    await runBoundedDeleteBatches(db,
      'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
      'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
      'PARTITION BY user_id ORDER BY expires_at DESC, token DESC) AS rn ' +
      'FROM trusted_two_factor_device_tokens) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.trustedTokensPerUser, maxDeletes], deleted, 'trustedTokensPerUserCap');
  }
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  // --- WebAuthn challenges --------------------------------------------
  // Split the OR so each side is an index range (expires index /
  // partial used index); the combined predicate full-scanned the
  // table every tick (deep600 #10). Caps move to the daily tier:
  // challenges expire on their own TTL and expired/used rows are
  // removed above every tick, so excess over a cap is inert storage
  // for at most a day, while the window + OFFSET scans over a table
  // an unauthenticated caller can fill to the 100k ceiling no longer
  // re-read it hourly.
  await runBoundedDeleteBatches(db,
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM webauthn_challenges WHERE expires_at < ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'webauthnChallengesExpired');
  await runBoundedDeleteBatches(db,
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM webauthn_challenges WHERE used_at IS NOT NULL LIMIT ?)',
    [maxDeletes], deleted, 'webauthnChallengesExpired');
  if (dailyCapsRun) {
    await runBoundedDeleteBatches(db,
      'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
      'SELECT challenge_hash FROM (SELECT challenge_hash, ROW_NUMBER() OVER (' +
      "PARTITION BY scope, COALESCE(user_id, '') ORDER BY created_at DESC, challenge_hash DESC) AS rn " +
      'FROM webauthn_challenges) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.webauthnChallengesPerScopeUser, maxDeletes], deleted, 'webauthnChallengesPerScopeCap');
    await runBoundedDeleteBatches(db,
      'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
      'SELECT challenge_hash FROM webauthn_challenges ' +
      'ORDER BY created_at DESC, challenge_hash DESC LIMIT ? OFFSET ?)',
      [maxDeletes, LIMITS.storage.maxUnauthenticatedTempRows], deleted, 'webauthnChallengesGlobalCap');
  }
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  // --- Audit logs -------------------------------------------------------
  // Configured retention and the hard per-actor ceiling, both daily
  // tier (deep600 #10): retention is day-granular and its
  // max-entries prune is an OFFSET scan, and the per-actor ceiling
  // is the largest window scan in the sweep. (Saving new retention
  // settings still applies them immediately on that path.)
  if (dailyCapsRun) {
    const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
    await applyAuditLogRetention(storage);
  }
  if (dailyCapsRun) {
    // deep37440 G-M1: size this run's drain to the actual excess
    // over the per-actor ceiling (one grouped count on the daily
    // tier, where the window scan already runs).
    let auditCapBatches: number = MAINTENANCE_CAPS.maxBatchesPerCap;
    try {
      const excessRow = await db.prepare(
        'SELECT COALESCE(SUM(cnt - ?), 0) AS excess FROM (' +
        "SELECT COUNT(*) AS cnt FROM audit_logs GROUP BY COALESCE(actor_user_id, '')) " +
        'WHERE cnt > ?'
      ).bind(MAINTENANCE_CAPS.auditLogsPerActor, MAINTENANCE_CAPS.auditLogsPerActor)
        .first<{ excess: number }>();
      auditCapBatches = auditCapBatchesForExcess(Number(excessRow?.excess ?? 0));
    } catch {
      // Excess unreadable: the flat budget still drains.
    }
    await runBoundedDeleteBatches(db,
      'DELETE FROM audit_logs WHERE id IN (' +
      'SELECT id FROM (SELECT id, ROW_NUMBER() OVER (' +
      "PARTITION BY COALESCE(actor_user_id, '') ORDER BY created_at DESC, id DESC) AS rn " +
      'FROM audit_logs) WHERE rn > ? LIMIT ?)',
      [MAINTENANCE_CAPS.auditLogsPerActor, maxDeletes], deleted, 'auditLogsPerActorCap',
      auditCapBatches);
  }
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  // --- Orphaned attachment rows + derived-counter reconcile (daily) -----
  // deep49440 G2: an attachment row whose cipher is gone (FK
  // cascade not guaranteed on D1) held instance file quota
  // forever and kept its blob "live" for the orphan-blob sweep.
  // Bounded batches like every other cap; the row delete fires
  // the instance-usage AFTER DELETE trigger, and the blob itself
  // is then reclaimed by sweepOrphanedAttachmentBlobs under its
  // usual age gate. Daily tier: the NOT EXISTS probe scans the
  // attachments table, and orphan rows are inert until then.
  // deep49440 G1: both derived quota counters (instance file
  // usage singleton, per-user vault usage) reconcile from the
  // real tables on the same daily slot — trigger drift otherwise
  // repaired only at a schema-version bump. Orphan rows go
  // first so the reconcile already excludes them. Same
  // statements the schema bootstrap runs (storage-quota.ts).
  if (dailyCapsRun) {
    await runBoundedDeleteBatches(db,
      'DELETE FROM attachments WHERE id IN (' +
      'SELECT id FROM attachments WHERE NOT EXISTS (' +
      'SELECT 1 FROM ciphers WHERE ciphers.id = attachments.cipher_id) LIMIT ?)',
      [maxDeletes], deleted, 'orphanedAttachmentRows');
    if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };
    await db.prepare(INSTANCE_FILE_USAGE_RECONCILE_SQL).run();
    for (const sql of USER_VAULT_USAGE_RECONCILE_SQLS) {
      await db.prepare(sql).run();
    }
  }
  if (await quiesced()) return { skipped: true, deleted, heavyCapsRun, dailyCapsRun };

  // --- Rate-limit tables ------------------------------------------------
  // Every tick (indexed expired deletes + counter-driven trim);
  // counter reconciliation COUNT(*) scans only on the daily slot
  // (deep600 #10) — the counters drive eviction meanwhile and any
  // drift is corrected within a day.
  // deep840: expired-row deletes for the four temp tables the sweep
  // previously never touched.
  await runBoundedDeleteBatches(db,
    'DELETE FROM used_attachment_download_tokens WHERE jti IN (' +
    'SELECT jti FROM used_attachment_download_tokens WHERE expires_at < ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'usedAttachmentTokensExpired');
  await runBoundedDeleteBatches(db,
    'DELETE FROM used_user_verification_tokens WHERE jti IN (' +
    'SELECT jti FROM used_user_verification_tokens WHERE expires_at < ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'usedUserVerificationTokensExpired');
  await runBoundedDeleteBatches(db,
    'DELETE FROM totp_login_replays WHERE (user_id, time_counter) IN (' +
    'SELECT user_id, time_counter FROM totp_login_replays WHERE consumed_at < ? LIMIT ?)',
    [nowMs - 24 * 60 * 60 * 1000, maxDeletes], deleted, 'totpReplaysExpired');
  await runBoundedDeleteBatches(db,
    'DELETE FROM auth_requests WHERE id IN (' +
    'SELECT id FROM auth_requests WHERE creation_date < ? ' +
    // Non-ISO creation_date can never age out by string compare
    // (e.g. '9999-...' or garbage sorts after every cutoff): treat
    // a malformed shape as already expired.
    "OR creation_date NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*' " +
    'LIMIT ?)',
    [new Date(nowMs - 7 * 24 * 60 * 60 * 1000).toISOString(), maxDeletes], deleted, 'authRequestsExpired');
  // Rotation guard orphans: the guard row's value is
  // "<createdAt>:<expectedRevision>" (closeout3; legacy rows carry
  // the bare expected-revision ISO) — either way the value starts
  // with the ISO the age check below compares, so new guards age by
  // creation time and legacy guards keep their old judging. The
  // batch deletes its own guard
  // on success and the handler deletes it on failure, so a guard
  // older than a day (or a 'consumed' marker, which only ever
  // exists inside the atomic batch) is crash residue. Prefix +
  // age bounded, like every other sweep delete.
  await runBoundedDeleteBatches(db,
    'DELETE FROM config WHERE key IN (' +
    "SELECT key FROM config WHERE key LIKE 'user-key-rotation-guard:%' " +
    "AND (value < ? OR value NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*') LIMIT ?)",
    [new Date(nowMs - 24 * 60 * 60 * 1000).toISOString(), maxDeletes],
    deleted, 'rotationGuardsOrphaned');

  await cleanupRateLimitTables(db, nowMs, { reconcile: dailyCapsRun });

  return { skipped: false, deleted, heavyCapsRun, dailyCapsRun };
}
