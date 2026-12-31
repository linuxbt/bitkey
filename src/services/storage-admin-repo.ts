import type { AuditLog, Invite } from '../types';
import { inviteId, isStoredInviteHash, legacyInvitePlaintextArm } from '../utils/invite-id';

export interface AuditLogListOptions {
  limit: number;
  offset: number;
  category?: string | null;
  level?: string | null;
  q?: string | null;
  from?: string | null;
  to?: string | null;
}

export interface AuditLogListResult {
  logs: AuditLog[];
  total: number;
  hasMore: boolean;
}

function auditLogFromRow(row: any): AuditLog {
  return {
    id: row.id,
    actorUserId: row.actor_user_id ?? null,
    actorEmail: row.actor_email ?? null,
    action: row.action,
    category: row.category || 'system',
    level: row.level || 'info',
    targetType: row.target_type ?? null,
    targetId: row.target_id ?? null,
    targetUserEmail: row.target_user_email ?? null,
    metadata: row.metadata ?? null,
    createdAt: row.created_at,
  };
}

function buildAuditWhere(options: AuditLogListOptions): { where: string; params: unknown[] } {
  const conditions: string[] = [];
  const params: unknown[] = [];

  if (options.from) {
    conditions.push('l.created_at >= ?');
    params.push(options.from);
  }
  if (options.to) {
    conditions.push('l.created_at <= ?');
    params.push(options.to);
  }
  if (options.category) {
    conditions.push('l.category = ?');
    params.push(options.category);
  }
  if (options.level) {
    conditions.push('l.level = ?');
    params.push(options.level);
  }
  if (options.q) {
    // deep2160: no silent 48-char truncation (the handler caps q
    // at 400); a longer search must match literally, not by prefix.
    const q = options.q.toLowerCase();
    // deep1080: escape LIKE wildcards so %/_ search literally.
    const like = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    conditions.push(
      // deep2520: metadata is searchable too (admin-only surface;
      // inviteId/destination/fileName live only there).
      "(LOWER(l.action) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(l.actor_user_id, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(l.target_type, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(l.target_id, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(actor.email, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(target.email, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(l.metadata, '')) LIKE ? ESCAPE '\\')"
    );
    params.push(like, like, like, like, like, like, like);
  }

  return {
    where: conditions.length ? `WHERE ${conditions.join(' AND ')}` : '',
    params,
  };
}

/**
 * Invite expiry in SQL, fail-closed. expires_at is ISO text for
 * every row this code writes, but legacy/garbage rows must read as
 * EXPIRED, not immortal: a plain `expires_at > nowIso` string
 * compare keeps '9999-...' or 'zzz' active forever, and a numeric
 * epoch string compares as text. Not-expired means exactly one
 * of: ISO-shaped and after now, 9-10 digit epoch seconds after
 * now, or 12-13 digit epoch milliseconds after now.
 */
const INVITE_ISO_GLOB =
  "'[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]*'";
function inviteNotExpiredSql(nowMs: number): { sql: string; binds: unknown[] } {
  const nowIso = new Date(nowMs).toISOString();
  const sql = `((expires_at GLOB ${INVITE_ISO_GLOB} AND expires_at > ?)
    OR (length(expires_at) = 10
      AND expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'
      AND expires_at > ?)
    OR (expires_at NOT GLOB '*[^0-9]*' AND (
      (length(expires_at) BETWEEN 9 AND 10 AND CAST(expires_at AS INTEGER) > ?)
      OR (length(expires_at) BETWEEN 12 AND 13 AND CAST(expires_at AS INTEGER) > ?))))`;
  return {
    sql,
    binds: [nowIso, nowIso.slice(0, 10), Math.floor(nowMs / 1000), nowMs],
  };
}
function inviteExpiredSql(nowMs: number): { sql: string; binds: unknown[] } {
  const notExpired = inviteNotExpiredSql(nowMs);
  return { sql: `(expires_at IS NULL OR NOT ${notExpired.sql})`, binds: notExpired.binds };
}

export const MAX_ACTIVE_INVITES = 100;

export async function createInvite(db: D1Database, invite: Invite): Promise<boolean> {
  // deep1320: atomic active-invite cap inside the INSERT.
  const notExpired = inviteNotExpiredSql(Date.now());
  const result = await db
    .prepare(
      'INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) ' +
      'SELECT ?, ?, ?, ?, ?, ?, ? ' +
      `WHERE (SELECT COUNT(*) FROM invites WHERE status = 'active' AND ${notExpired.sql}) < ?`
    )
    .bind(await inviteId(invite.code), invite.createdBy, invite.usedBy, invite.expiresAt, invite.status, invite.createdAt, invite.updatedAt, ...notExpired.binds, MAX_ACTIVE_INVITES)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

// deep49440 F6: a legacy plaintext invite row is rewritten to its
// SHA-256 hash the first time a list/get touches it, instead of
// sitting in D1 as a bearer secret until redemption. The UPDATE is
// a CAS on the exact plaintext primary key: a concurrent migration
// or redemption wins and this call then just reports the hash; a
// concurrent delete leaves no hash row and reports null. A hash
// row already present beside the plaintext (duplicate stock) makes
// the UPDATE fail on the primary key — the plaintext row is left
// for the admin delete path rather than failing the read.
async function migrateLegacyInviteCode(
  db: D1Database,
  plaintextCode: string
): Promise<string | null> {
  const hash = await inviteId(plaintextCode);
  try {
    const result = await db
      .prepare('UPDATE invites SET code = ? WHERE code = ?')
      .bind(hash, plaintextCode)
      .run();
    if (Number(result.meta?.changes ?? 0) > 0) return hash;
  } catch {
    return plaintextCode;
  }
  const current = await db
    .prepare('SELECT code FROM invites WHERE code = ? LIMIT 1')
    .bind(hash)
    .first<{ code: string }>()
    .catch(() => null);
  return current ? hash : null;
}

function inviteFromRow(row: any): Invite {
  return {
    code: row.code,
    createdBy: row.created_by,
    usedBy: row.used_by ?? null,
    expiresAt: row.expires_at,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function getInvite(db: D1Database, code: string): Promise<Invite | null> {
  // invites.code stores SHA-256(code); the plaintext arm keeps
  // pre-hash stock invites redeemable (markInviteUsed migrates).
  const row = await db
    .prepare('SELECT code, created_by, used_by, expires_at, status, created_at, updated_at FROM invites WHERE code IN (?, ?)')
    .bind(await inviteId(code), legacyInvitePlaintextArm(code))
    .first<any>();
  if (!row) return null;
  const invite = inviteFromRow(row);
  if (!isStoredInviteHash(invite.code)) {
    const migrated = await migrateLegacyInviteCode(db, invite.code);
    if (migrated === null) return null;
    invite.code = migrated;
  }
  return invite;
}

export async function listInvites(
  db: D1Database,
  includeInactive: boolean = false,
  limit?: number,
  offset: number = 0
): Promise<Invite[]> {
  const notExpired = inviteNotExpiredSql(Date.now());
  const predicate = includeInactive
    ? '1 = 1'
    : `(status = 'active' AND ${notExpired.sql})`;
  const page = limit === undefined ? '' : ' LIMIT ? OFFSET ?';
  const query =
    'SELECT code, created_by, used_by, expires_at, status, created_at, updated_at FROM invites ' +
    `WHERE ${predicate} ORDER BY created_at DESC, code DESC${page}`;
  const binds: unknown[] = includeInactive ? [] : [...notExpired.binds];
  if (limit !== undefined) binds.push(limit, offset);
  const res = await db.prepare(query).bind(...binds).all<any>();

  const invites = (res.results || []).map(inviteFromRow);
  // deep49440 F6: migrate legacy plaintext rows on read (CAS per
  // row; a row deleted concurrently drops out of the page).
  const migratedInvites: Invite[] = [];
  for (const invite of invites) {
    if (!isStoredInviteHash(invite.code)) {
      const migrated = await migrateLegacyInviteCode(db, invite.code);
      if (migrated === null) continue;
      invite.code = migrated;
    }
    migratedInvites.push(invite);
  }
  return migratedInvites;
}

export async function markInviteUsed(db: D1Database, code: string, userId: string): Promise<boolean> {
  // deep3600: bind the attempt at mark time (used_by = userId),
  // not only after registration lands — assign/revert below then
  // act only on this attempt's row, never on another
  // registration's consumed invite.
  const now = new Date().toISOString();
  const notExpired = inviteNotExpiredSql(Date.now());
  const hash = await inviteId(code);
  const result = await db
    .prepare(
      // SET code = hash migrates a legacy plaintext row on first use.
      `UPDATE invites SET status = 'used', used_by = ?, updated_at = ?, code = ? WHERE code IN (?, ?) AND status = 'active' AND ${notExpired.sql}`
    )
    .bind(userId, now, hash, hash, legacyInvitePlaintextArm(code), ...notExpired.binds)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

export async function assignInviteUsedBy(db: D1Database, code: string, userId: string): Promise<boolean> {
  const now = new Date().toISOString();
  const result = await db
    .prepare(
      // Idempotent for this attempt (used_by already userId from
      // markInviteUsed); the NULL arm keeps an in-flight legacy
      // mark assignable. Another attempt's row never matches.
      "UPDATE invites SET used_by = ?, updated_at = ? WHERE code IN (?, ?) AND status = 'used' AND (used_by IS NULL OR used_by = ?)"
    )
    .bind(userId, now, await inviteId(code), legacyInvitePlaintextArm(code), userId)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

export async function revertInviteUsed(db: D1Database, code: string, userId: string): Promise<boolean> {
  const now = new Date().toISOString();
  const result = await db
    .prepare(
      // Only this attempt's mark reverts; a consumed invite bound
      // to another registration (or an unbound legacy mark) is
      // never reactivated by someone else's failure path.
      "UPDATE invites SET status = 'active', used_by = NULL, updated_at = ? WHERE code IN (?, ?) AND status = 'used' AND used_by = ?"
    )
    .bind(now, await inviteId(code), legacyInvitePlaintextArm(code), userId)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

// deep117840 H1: resolve an opaque invite id to a legacy plaintext
// row's stored code without paging the whole invites table (the
// admin delete path resolves before proof, so a wrong id used to
// force a full-table scan — and listInvites' read-migration —
// before the 404). An EXISTS probe answers "no legacy rows" in
// one query; otherwise only non-hash rows are paged (SQL mirror
// of isStoredInviteHash: exactly 64 lowercase hex chars) and each
// is hashed until one matches. Returns the stored plaintext code
// for deleteInvite, or null when no legacy row matches.
const LEGACY_INVITE_PREDICATE =
  "NOT (length(code) = 64 AND code NOT GLOB '*[^0-9a-f]*')";
const LEGACY_INVITE_SCAN_PAGE_SIZE = 500;

export async function findLegacyInviteStoredCode(
  db: D1Database,
  opaqueInviteId: string
): Promise<string | null> {
  const probe = await db
    .prepare(`SELECT EXISTS(SELECT 1 FROM invites WHERE ${LEGACY_INVITE_PREDICATE}) AS present`)
    .first<{ present: number }>();
  if (!probe || !Number(probe.present)) return null;
  for (let offset = 0; ; offset += LEGACY_INVITE_SCAN_PAGE_SIZE) {
    const res = await db
      .prepare(
        `SELECT code FROM invites WHERE ${LEGACY_INVITE_PREDICATE} ` +
        'ORDER BY code LIMIT ? OFFSET ?')
      .bind(LEGACY_INVITE_SCAN_PAGE_SIZE, offset)
      .all<{ code: string }>();
    const rows = res.results || [];
    // Belt and braces: the SQL predicate mirrors isStoredInviteHash,
    // but never hash-compare a stored-hash row as legacy plaintext.
    const legacy = rows.filter((row) => !isStoredInviteHash(row.code));
    const ids = await Promise.all(legacy.map((row) => inviteId(row.code)));
    const index = ids.indexOf(opaqueInviteId);
    if (index >= 0) return legacy[index].code;
    if (rows.length < LEGACY_INVITE_SCAN_PAGE_SIZE) return null;
  }
}

// Deletes by the exact stored value (SHA-256 hash for new rows,
// plaintext for not-yet-migrated legacy rows) as returned by
// listInvites; callers never hold the plaintext after creation.
export async function deleteInvite(db: D1Database, code: string): Promise<boolean> {
  const result = await db
    .prepare('DELETE FROM invites WHERE code = ?')
    .bind(code)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

// deep5280: cron cleanup only — expired ACTIVE invites. Used
// invites are history (the create path already preserves them);
// the cron sweep used to call deleteInvalidInvites and erase that
// history on a schedule. The explicit admin scope=invalid endpoint
// keeps the broader deleteInvalidInvites below.
export async function deleteExpiredActiveInvites(db: D1Database): Promise<number> {
  const expired = inviteExpiredSql(Date.now());
  const result = await db
    .prepare(`DELETE FROM invites WHERE status = 'active' AND ${expired.sql}`)
    .bind(...expired.binds)
    .run();
  return Number(result.meta.changes ?? 0);
}

// deep31440: batched deletes (5000/batch) — one unbounded DELETE
// over a huge invites table is a single long write transaction;
// batches bound each statement and report the same total.
const INVITE_DELETE_BATCH_SIZE = 5000;

export async function deleteInvalidInvites(db: D1Database): Promise<number> {
  const expired = inviteExpiredSql(Date.now());
  let deleted = 0;
  for (;;) {
    const result = await db
      .prepare(
        'DELETE FROM invites WHERE code IN (' +
        `SELECT code FROM invites WHERE status != 'active' OR ${expired.sql} LIMIT ?)`)
      .bind(...expired.binds, INVITE_DELETE_BATCH_SIZE)
      .run();
    const changes = Number(result.meta.changes ?? 0);
    deleted += changes;
    if (changes < INVITE_DELETE_BATCH_SIZE) return deleted;
  }
}

export async function deleteAllInvites(db: D1Database): Promise<number> {
  let deleted = 0;
  for (;;) {
    const result = await db
      .prepare('DELETE FROM invites WHERE code IN (SELECT code FROM invites LIMIT ?)')
      .bind(INVITE_DELETE_BATCH_SIZE)
      .run();
    const changes = Number(result.meta.changes ?? 0);
    deleted += changes;
    if (changes < INVITE_DELETE_BATCH_SIZE) return deleted;
  }
}

// Statement form so a delete can batch its audit insert with the
// cipher write and revision bump. The optional condition is an
// EXISTS(...) predicate evaluated after the write inside the same
// batch: a CAS write that lost its race must not leave an audit
// event (or, via the matching conditional revision bump, a sync
// signal) for a delete that never happened.
export function createAuditLogStatement(
  db: D1Database,
  log: AuditLog,
  condition?: { existsSql: string; binds: unknown[] }
): D1PreparedStatement {
  const values = [log.id, log.actorUserId, log.action, log.category, log.level, log.targetType, log.targetId, log.metadata, log.createdAt];
  if (!condition) {
    return db
      .prepare(
        'INSERT INTO audit_logs(id, actor_user_id, action, category, level, target_type, target_id, metadata, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .bind(...values);
  }
  return db
    .prepare(
      'INSERT INTO audit_logs(id, actor_user_id, action, category, level, target_type, target_id, metadata, created_at) ' +
      `SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS(${condition.existsSql})`
    )
    .bind(...values, ...condition.binds);
}

export async function createAuditLog(db: D1Database, log: AuditLog): Promise<void> {
  await createAuditLogStatement(db, log).run();
}

// deep2760: audit prune/clear delete in bounded 5000-row batches
// (same batch size as the ratelimit cron cleanup) instead of one
// unbounded DELETE over a potentially huge table.
const AUDIT_DELETE_BATCH_ROWS = 5000;
// deep37440 G-L5: total batches per prune/clear call. The loops
// below were unbounded — one call over a huge table ran until it
// drained, however long that took. Remainder drains on the next
// sweep/save/clear; the returned count is what this call removed.
export const AUDIT_DELETE_MAX_BATCHES_PER_CALL = 20;

// deep4320: the retention settings a prune was computed from, as
// the exact stored config value (null = no row stored, the
// default applies). Every batch DELETE re-checks it in the same
// statement, so a concurrent settings save landing between the
// caller's read and a batch stops that batch instead of pruning
// rows the newer settings keep. The newer save prunes with its
// own settings.
export interface AuditPruneConfigGuard {
  key: string;
  value: string | null;
}

function auditPruneGuardSql(guard?: AuditPruneConfigGuard): { sql: string; binds: string[] } {
  if (!guard) return { sql: '', binds: [] };
  return guard.value === null
    ? { sql: ' AND NOT EXISTS (SELECT 1 FROM config WHERE key = ?)', binds: [guard.key] }
    : { sql: ' AND EXISTS (SELECT 1 FROM config WHERE key = ? AND value = ?)', binds: [guard.key, guard.value] };
}

export interface PruneAuditLogsResult {
  pruned: number;
  /**
   * deep122640 H1: the per-call batch cap stopped the prune
   * while the last batch was still full, so rows past the
   * retention limit may remain — callers must not report the
   * retention as fully applied; the next sweep/save drains
   * more. Same contract as ClearAuditLogsResult.truncated.
   */
  truncated: boolean;
}

export async function pruneAuditLogsWithStatus(
  db: D1Database,
  beforeIso: string,
  guard?: AuditPruneConfigGuard
): Promise<PruneAuditLogsResult> {
  const { sql, binds } = auditPruneGuardSql(guard);
  let total = 0;
  for (let batch = 0; batch < AUDIT_DELETE_MAX_BATCHES_PER_CALL; batch += 1) {
    const result = await db
      .prepare(
        'DELETE FROM audit_logs WHERE id IN (SELECT id FROM audit_logs WHERE created_at < ? ' +
        // Non-ISO created_at never ages out by string compare;
        // malformed shape counts as past retention.
        `OR created_at NOT GLOB ${INVITE_ISO_GLOB} LIMIT ?)` + sql)
      .bind(beforeIso, AUDIT_DELETE_BATCH_ROWS, ...binds)
      .run();
    const changes = Number(result.meta.changes ?? 0);
    total += changes;
    if (changes < AUDIT_DELETE_BATCH_ROWS) {
      return { pruned: total, truncated: false };
    }
  }
  return { pruned: total, truncated: true };
}

export async function pruneAuditLogs(
  db: D1Database,
  beforeIso: string,
  guard?: AuditPruneConfigGuard
): Promise<number> {
  return (await pruneAuditLogsWithStatus(db, beforeIso, guard)).pruned;
}

export async function pruneAuditLogsToMaxWithStatus(
  db: D1Database,
  maxEntries: number,
  guard?: AuditPruneConfigGuard
): Promise<PruneAuditLogsResult> {
  const { sql, binds } = auditPruneGuardSql(guard);
  const limit = Math.max(1, Math.floor(maxEntries));
  let total = 0;
  for (let batch = 0; batch < AUDIT_DELETE_MAX_BATCHES_PER_CALL; batch += 1) {
    const result = await db
      .prepare(
        'DELETE FROM audit_logs WHERE id IN (' +
          // deep1080: id tiebreaker matches list ordering, so same-ms
          // rows prune deterministically instead of arbitrarily.
          // deep2760: bounded batch past the retained window.
          'SELECT id FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?' +
        ')' + sql
      )
      .bind(AUDIT_DELETE_BATCH_ROWS, limit, ...binds)
      .run();
    const changes = Number(result.meta.changes ?? 0);
    total += changes;
    if (changes < AUDIT_DELETE_BATCH_ROWS) {
      return { pruned: total, truncated: false };
    }
  }
  return { pruned: total, truncated: true };
}

export async function pruneAuditLogsToMax(
  db: D1Database,
  maxEntries: number,
  guard?: AuditPruneConfigGuard
): Promise<number> {
  return (await pruneAuditLogsToMaxWithStatus(db, maxEntries, guard)).pruned;
}

export interface ClearAuditLogsResult {
  deleted: number;
  /**
   * deep55440 I2: the per-call batch cap stopped the clear while
   * the last batch was still full, so rows may remain — callers
   * must not report the log as empty; refetch/repeat instead.
   */
  truncated: boolean;
}

export async function clearAuditLogsWithStatus(
  db: D1Database
): Promise<ClearAuditLogsResult> {
  let total = 0;
  for (let batch = 0; batch < AUDIT_DELETE_MAX_BATCHES_PER_CALL; batch += 1) {
    const result = await db
      .prepare('DELETE FROM audit_logs WHERE id IN (SELECT id FROM audit_logs LIMIT ?)')
      .bind(AUDIT_DELETE_BATCH_ROWS)
      .run();
    const changes = Number(result.meta.changes ?? 0);
    total += changes;
    if (changes < AUDIT_DELETE_BATCH_ROWS) {
      return { deleted: total, truncated: false };
    }
  }
  return { deleted: total, truncated: true };
}

export async function clearAuditLogs(db: D1Database): Promise<number> {
  return (await clearAuditLogsWithStatus(db)).deleted;
}

// deep37440 G-L9: same ceiling the admin handler enforces, applied
// at the repo too so no caller can force an unbounded OFFSET scan
// (or a NaN/Infinity bind).
export const MAX_AUDIT_LIST_OFFSET = 1_000_000;

export async function listAuditLogs(db: D1Database, options: AuditLogListOptions): Promise<AuditLogListResult> {
  const limit = Math.max(1, Math.min(200, Math.floor(options.limit || 50)));
  const rawOffset = Math.floor(options.offset || 0);
  const offset = Number.isNaN(rawOffset) || rawOffset <= 0
    ? 0
    : Math.min(MAX_AUDIT_LIST_OFFSET, rawOffset);
  const { where, params } = buildAuditWhere(options);

  const rows = await db
    .prepare(
      'SELECT l.id, l.actor_user_id, actor.email AS actor_email, l.action, l.category, l.level, l.target_type, l.target_id, target.email AS target_user_email, l.metadata, l.created_at ' +
        'FROM audit_logs l ' +
        'LEFT JOIN users actor ON actor.id = l.actor_user_id ' +
        "LEFT JOIN users target ON l.target_type = 'user' AND target.id = l.target_id " +
        `${where} ORDER BY l.created_at DESC, l.id DESC LIMIT ? OFFSET ?`
    )
    .bind(...params, limit + 1, offset)
    .all<any>();
  const results = rows.results || [];
  const logs = results.slice(0, limit).map(auditLogFromRow);
  const hasMore = results.length > limit;
  // deep1080: real total via COUNT with the same filters/joins.
  const countRow = await db
    .prepare(
      'SELECT COUNT(*) AS total FROM audit_logs l ' +
        'LEFT JOIN users actor ON actor.id = l.actor_user_id ' +
        "LEFT JOIN users target ON l.target_type = 'user' AND target.id = l.target_id " +
        `${where}`
    )
    .bind(...params)
    .first<{ total: number }>();

  return {
    logs,
    total: Number(countRow?.total ?? logs.length),
    hasMore,
  };
}
