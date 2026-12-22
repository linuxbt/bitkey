import type { Env } from '../types';
import { LIMITS } from '../config/limits';
import { applyAuditLogRetention } from './audit-events';
import { isRestoreQuiesceActive } from './backup-import';
import { cleanupRateLimitTables } from './ratelimit';
import { StorageService } from './storage';

// Deterministic lifecycle caps for session-class tables, run from cron
// (every 5 minutes) instead of relying on probabilistic write-time
// cleanup. Cap deletes are bounded per statement (the admin-configured
// audit retention delete keeps its existing unbounded-by-date shape);
// a backlog drains over successive ticks at a known rate. The sweep re-checks the restore
// quiesce before each statement group so a restore starting mid-sweep
// stops further deletes instead of trimming the restored instance.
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
} as const;

export interface MaintenanceSweepResult {
  skipped: boolean;
  deleted: Record<string, number>;
}

async function runBoundedDelete(
  db: D1Database,
  sql: string,
  binds: unknown[],
  deleted: Record<string, number>,
  label: string
): Promise<void> {
  const result = await db.prepare(sql).bind(...binds).run();
  deleted[label] = (deleted[label] || 0) + Number(result.meta.changes || 0);
}

export async function runMaintenanceSweep(
  env: Env,
  nowMs: number = Date.now()
): Promise<MaintenanceSweepResult> {
  const db = env.DB;
  const deleted: Record<string, number> = {};
  const maxDeletes = MAINTENANCE_CAPS.maxDeletesPerStatement;
  const quiesced = async (): Promise<boolean> => isRestoreQuiesceActive(db);
  if (await quiesced()) return { skipped: true, deleted };

  // --- Refresh tokens -------------------------------------------------
  await runBoundedDelete(db,
    'DELETE FROM refresh_tokens WHERE token IN (' +
    'SELECT token FROM refresh_tokens WHERE expires_at < ? OR absolute_expires_at < ? LIMIT ?)',
    [nowMs, nowMs, maxDeletes], deleted, 'refreshTokensExpired');
  await runBoundedDelete(db,
    'DELETE FROM refresh_tokens WHERE token IN (' +
    'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
    'PARTITION BY user_id ORDER BY COALESCE(last_used_at, created_at, 0) DESC, token DESC) AS rn ' +
    'FROM refresh_tokens) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.refreshTokensPerUser, maxDeletes], deleted, 'refreshTokensPerUserCap');
  if (await quiesced()) return { skipped: true, deleted };

  // --- Used refresh tokens (replay detection) -------------------------
  // Orphans first: families deleted without FK cascade (D1 does not
  // guarantee enforcement on every connection) must not linger.
  await runBoundedDelete(db,
    'DELETE FROM used_refresh_tokens WHERE token IN (' +
    'SELECT token FROM used_refresh_tokens WHERE family_id NOT IN (' +
    'SELECT family_id FROM refresh_tokens WHERE family_id IS NOT NULL) LIMIT ?)',
    [maxDeletes], deleted, 'usedRefreshTokensOrphaned');
  await runBoundedDelete(db,
    'DELETE FROM used_refresh_tokens WHERE token IN (' +
    'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
    'PARTITION BY family_id ORDER BY used_at DESC, token DESC) AS rn ' +
    'FROM used_refresh_tokens) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.usedRefreshTokensPerFamily, maxDeletes], deleted, 'usedRefreshTokensPerFamilyCap');
  if (await quiesced()) return { skipped: true, deleted };

  // --- Trusted 2FA device tokens --------------------------------------
  await runBoundedDelete(db,
    'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
    'SELECT token FROM trusted_two_factor_device_tokens WHERE expires_at <= ? LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'trustedTokensExpired');
  await runBoundedDelete(db,
    'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
    'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
    'PARTITION BY user_id, device_identifier ORDER BY expires_at DESC, token DESC) AS rn ' +
    'FROM trusted_two_factor_device_tokens) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.trustedTokensPerDevice, maxDeletes], deleted, 'trustedTokensPerDeviceCap');
  await runBoundedDelete(db,
    'DELETE FROM trusted_two_factor_device_tokens WHERE token IN (' +
    'SELECT token FROM (SELECT token, ROW_NUMBER() OVER (' +
    'PARTITION BY user_id ORDER BY expires_at DESC, token DESC) AS rn ' +
    'FROM trusted_two_factor_device_tokens) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.trustedTokensPerUser, maxDeletes], deleted, 'trustedTokensPerUserCap');
  if (await quiesced()) return { skipped: true, deleted };

  // --- WebAuthn challenges --------------------------------------------
  await runBoundedDelete(db,
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM webauthn_challenges WHERE expires_at < ? OR used_at IS NOT NULL LIMIT ?)',
    [nowMs, maxDeletes], deleted, 'webauthnChallengesExpired');
  await runBoundedDelete(db,
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM (SELECT challenge_hash, ROW_NUMBER() OVER (' +
    "PARTITION BY scope, COALESCE(user_id, '') ORDER BY created_at DESC, challenge_hash DESC) AS rn " +
    'FROM webauthn_challenges) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.webauthnChallengesPerScopeUser, maxDeletes], deleted, 'webauthnChallengesPerScopeCap');
  await runBoundedDelete(db,
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM webauthn_challenges ' +
    'ORDER BY created_at DESC, challenge_hash DESC LIMIT ? OFFSET ?)',
    [maxDeletes, LIMITS.storage.maxUnauthenticatedTempRows], deleted, 'webauthnChallengesGlobalCap');
  if (await quiesced()) return { skipped: true, deleted };

  // --- Audit logs -------------------------------------------------------
  // Configured retention first (deterministic here; write-time pruning
  // is probabilistic), then the hard per-actor ceiling.
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  await applyAuditLogRetention(storage);
  await runBoundedDelete(db,
    'DELETE FROM audit_logs WHERE id IN (' +
    'SELECT id FROM (SELECT id, ROW_NUMBER() OVER (' +
    "PARTITION BY COALESCE(actor_user_id, '') ORDER BY created_at DESC, id DESC) AS rn " +
    'FROM audit_logs) WHERE rn > ? LIMIT ?)',
    [MAINTENANCE_CAPS.auditLogsPerActor, maxDeletes], deleted, 'auditLogsPerActorCap');
  if (await quiesced()) return { skipped: true, deleted };

  // --- Rate-limit tables ------------------------------------------------
  await cleanupRateLimitTables(db, nowMs);

  return { skipped: false, deleted };
}
