import type { Send } from '../types';
import { normalizeSendPasswordHash, protectSendPasswordHash } from './send-password';
import { updateRevisionDate } from './storage-revision-repo';

type SafeBind = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;
type SqlChunkSize = (fixedBindCount: number) => number;
type UpdateRevisionDate = (userId: string) => Promise<string>;

/**
 * Send file upload state (sends.file_upload_pending), mirroring the
 * attachment claim: 0 completed/closed, 1 pending (file Send created,
 * bytes never claimed), 2 claimed (one upload won the D1 claim and may
 * be writing the blob). Existing rows default to 0, so a Send created
 * before this column existed — or restored — can never be (re)uploaded
 * over its stored blob; only newly issued file Sends are writable.
 */
export const SEND_FILE_UPLOAD_COMPLETED = 0;
export const SEND_FILE_UPLOAD_PENDING = 1;
export const SEND_FILE_UPLOAD_CLAIMED = 2;

// deep25440: stored scalars read back in their declared shapes.
// Legacy/corrupt rows can carry numeric strings, floats, explicit
// 'false'/'0' booleans, or garbage in these columns; passing them
// through raw made strict comparisons downstream misread the row
// (type '1' was not File, accessCount null never incremented,
// disabled 'false' read as disabled). Normalization is read-side
// only and fail-closed where the value guards access:
// - authType keeps any exact integer verbatim, unknown values
//   included, and non-integers become the unknown sentinel -1 —
//   never None, so public access keeps failing closed instead of
//   opening a Send whose protection state is unreadable.
// - a garbage maxAccessCount becomes 0 (inaccessible, owner can
//   reset it through the widening-proof update path), not null
//   (unlimited); exact integers keep their sign for the same
//   widening comparison.
// - a non-string password hash becomes the unverifiable marker
//   protectLegacySend already uses, never null (unprotected).
function storedExactInteger(value: unknown): number | null {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? value : null;
  }
  if (typeof value === 'string' && /^[+-]?\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function storedNumericInteger(value: unknown): number | null {
  const exact = storedExactInteger(value);
  if (exact !== null) return exact;
  const parsed = typeof value === 'number'
    ? value
    : typeof value === 'string' && /^[+-]?\d+(\.\d+)?$/.test(value.trim())
      ? Number(value.trim())
      : NaN;
  return Number.isFinite(parsed) ? Math.trunc(parsed) : null;
}

function storedString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function storedNullableString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

// Dates keep any string verbatim (ISO or legacy epoch; parsers
// downstream fail closed on garbage) and stringify numbers (epoch
// columns); anything else non-null becomes its string form, which
// no date parser accepts — never a silent null that opens access.
function storedDateString(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  return String(value);
}

function storedBoolean(value: unknown): boolean {
  if (value === true || value === 1) return true;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0' || normalized === '') return false;
  }
  if (value === false || value === 0 || value === null || value === undefined) return false;
  // Unknown truthy garbage fails closed (disabled / email hidden).
  return true;
}

function mapSendRow(row: any): Send {
  const passwordIterations = storedNumericInteger(row.password_iterations);
  const maxAccessCount = row.max_access_count === null
    || row.max_access_count === undefined || row.max_access_count === ''
    ? null
    : storedNumericInteger(row.max_access_count) ?? 0;
  const accessCount = storedNumericInteger(row.access_count);
  return {
    id: typeof row.id === 'string' ? row.id
      : typeof row.id === 'number' && Number.isFinite(row.id) ? String(row.id) : '',
    userId: typeof row.user_id === 'string' ? row.user_id
      : typeof row.user_id === 'number' && Number.isFinite(row.user_id) ? String(row.user_id) : '',
    type: storedExactInteger(row.type) === 1 ? 1 : 0,
    name: storedString(row.name),
    notes: storedNullableString(row.notes),
    data: storedString(row.data),
    key: storedString(row.key),
    passwordHash: typeof row.password_hash === 'string' ? row.password_hash
      : row.password_hash === null || row.password_hash === undefined ? null : '$invalid$',
    passwordSalt: storedNullableString(row.password_salt),
    passwordIterations: passwordIterations !== null && passwordIterations > 0
      ? passwordIterations : null,
    authType: (storedExactInteger(row.auth_type) ?? -1) as Send['authType'],
    emails: storedNullableString(row.emails),
    maxAccessCount,
    accessCount: accessCount !== null && accessCount > 0 ? accessCount : 0,
    disabled: storedBoolean(row.disabled),
    hideEmail: row.hide_email === null || row.hide_email === undefined
      ? null : storedBoolean(row.hide_email),
    createdAt: storedDateString(row.created_at),
    updatedAt: storedDateString(row.updated_at),
    expirationDate: row.expiration_date === null || row.expiration_date === undefined
      ? null : storedDateString(row.expiration_date),
    deletionDate: storedDateString(row.deletion_date),
  };
}

async function protectLegacySend(db: D1Database, row: any): Promise<Send | null> {
  const send = mapSendRow(row);
  if (send.passwordHash && !send.passwordHash.startsWith('$') && !send.passwordSalt && !send.passwordIterations) {
    const normalized = normalizeSendPasswordHash(send.passwordHash);
    // Keep a nonempty, unverifiable marker so re-enabling alone cannot remove password protection.
    const verifier = normalized ? await protectSendPasswordHash(normalized) : '$invalid$';
    // Advance the CAS version too: this write changes password_hash (and
    // possibly disabled), so a snapshot read before it must not be able
    // to save over it. The returned Send carries the new version, so a
    // handler that just read it can still CAS against it.
    const parsedUpdatedAt = Date.parse(send.updatedAt);
    const bumpedUpdatedAt = new Date(Math.max(Date.now(), Number.isFinite(parsedUpdatedAt) ? parsedUpdatedAt + 1 : 0)).toISOString();
    const updated = await db.prepare(
      'UPDATE sends SET password_hash = ?, disabled = CASE WHEN ? THEN 1 ELSE disabled END, updated_at = ? ' +
      'WHERE id = ? AND user_id = ? AND password_hash = ? ' +
      "AND COALESCE(password_salt, '') = '' AND (password_iterations IS NULL OR password_iterations = 0)"
    ).bind(verifier, normalized ? 0 : 1, bumpedUpdatedAt, send.id, send.userId, send.passwordHash).run();
    if (Number(updated.meta.changes) > 0) {
      // Legacy protection changes password_hash/disabled: bump the
      // user revision so clients resync instead of keeping the
      // pre-protection Send snapshot.
      await updateRevisionDate(db, send.userId).catch(() => undefined);
      send.passwordHash = verifier;
      send.updatedAt = bumpedUpdatedAt;
      if (!normalized) {
        send.disabled = true;
        console.warn('Disabled one Send with an unrecognized legacy password format');
      }
    } else {
      // Another request may have changed the password while the KDF ran.
      const current = await db.prepare('SELECT * FROM sends WHERE id = ? AND user_id = ?')
        .bind(send.id, send.userId).first<any>();
      return current ? mapSendRow(current) : null;
    }
  }
  return send;
}

export async function protectLegacySends(db: D1Database, rows: any[]): Promise<Send[]> {
  const sends: Send[] = [];
  for (const row of rows) {
    const send = await protectLegacySend(db, row);
    if (send) sends.push(send);
  }
  return sends;
}

// Resumable, idempotent background migration. Each successful row is immediately
// protected; interruption never requires rolling back or knowing a user's password.
export async function migrateLegacySendPasswords(db: D1Database): Promise<void> {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const rows = await db.prepare(
      "SELECT * FROM sends WHERE password_hash IS NOT NULL AND password_hash <> '' AND password_hash NOT LIKE '$%' " +
      "AND COALESCE(password_salt, '') = '' AND (password_iterations IS NULL OR password_iterations = 0) LIMIT 20"
    ).all<any>();
    if (!rows.results?.length) return;
    await protectLegacySends(db, rows.results);
  }
}

export async function getSend(db: D1Database, id: string): Promise<Send | null> {
  const row = await db
    .prepare(
      'SELECT id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date FROM sends WHERE id = ?'
    )
    .bind(id)
    .first<any>();
  if (!row) return null;
  return protectLegacySend(db, row);
}

export async function getSendForUser(db: D1Database, id: string, userId: string): Promise<Send | null> {
  const row = await db
    .prepare(
      'SELECT id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date FROM sends WHERE id = ? AND user_id = ?'
    )
    .bind(id, userId)
    .first<any>();
  if (!row) return null;
  return protectLegacySend(db, row);
}

export async function saveSend(
  db: D1Database,
  safeBind: SafeBind,
  send: Send,
  options: { mustExist?: boolean; expectedUpdatedAt?: string; expectedSecurityStamp?: string } = {}
): Promise<boolean> {
  if (options.mustExist && !options.expectedUpdatedAt) {
    // Fail closed before any KDF work: without the version the handler
    // read, a full-row write cannot tell a fresh edit from a stale
    // snapshot that would roll back a rotated password or re-enable a
    // just-disabled Send.
    return false;
  }
  if (send.passwordHash && !send.passwordHash.startsWith('$') && !send.passwordSalt && !send.passwordIterations) {
    send.passwordHash = await protectSendPasswordHash(send.passwordHash);
  }
  if (options.mustExist) {
    // Update-only CAS on the updated_at the handler read (binding the new
    // timestamp instead made the guard always true). A Send permanently
    // deleted after the read is not resurrected, and any intervening
    // write fails the CAS. access_count only ever moves forward, so a
    // snapshot cannot reset it past maxAccessCount either.
    const result = await safeBind(
      db.prepare(
        'UPDATE sends SET type=?, name=?, notes=?, data=?, key=?, password_hash=?, password_salt=?, password_iterations=?, auth_type=?, emails=?, ' +
        'max_access_count=?, access_count=MAX(access_count, ?), disabled=?, hide_email=?, updated_at=?, expiration_date=?, deletion_date=? ' +
        'WHERE id=? AND user_id=? AND updated_at=?'
      ),
      Number(send.type) || 0, send.name, send.notes, send.data, send.key,
      send.passwordHash, send.passwordSalt, send.passwordIterations, send.authType, send.emails,
      send.maxAccessCount, send.accessCount, send.disabled ? 1 : 0,
      send.hideEmail === null || send.hideEmail === undefined ? null : send.hideEmail ? 1 : 0,
      send.updatedAt, send.expirationDate, send.deletionDate,
      send.id, send.userId, options.expectedUpdatedAt
    ).run();
    return result.meta.changes >= 1;
  }
  const stmt = db.prepare(
    // file_upload_pending is creation-only state: the upsert below
    // deliberately never updates it, so a full-row save cannot reopen
    // a completed upload or steal a claim.
    'INSERT INTO sends(id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date, file_upload_pending, file_upload_pending_since) ' +
    // Creation stamp predicate (when the caller read the stamp at
    // entry): a Send created across a user-key rotation must not
    // land wrapped under the old key after the rotation commits.
    // Predicate failure inserts nothing and reports changes=0.
    (options.expectedSecurityStamp
      ? 'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
        'WHERE EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
      : 'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ') +
    'ON CONFLICT(id) DO UPDATE SET ' +
    'type=excluded.type, name=excluded.name, notes=excluded.notes, data=excluded.data, key=excluded.key, ' +
    'password_hash=excluded.password_hash, password_salt=excluded.password_salt, password_iterations=excluded.password_iterations, auth_type=excluded.auth_type, emails=excluded.emails, ' +
    'max_access_count=excluded.max_access_count, access_count=MAX(access_count, excluded.access_count), disabled=excluded.disabled, hide_email=excluded.hide_email, ' +
    'updated_at=excluded.updated_at, expiration_date=excluded.expiration_date, deletion_date=excluded.deletion_date ' +
    'WHERE user_id=excluded.user_id AND updated_at<=excluded.updated_at'
  );

  const result = await safeBind(
    stmt,
    send.id,
    send.userId,
    Number(send.type) || 0,
    send.name,
    send.notes,
    send.data,
    send.key,
    send.passwordHash,
    send.passwordSalt,
    send.passwordIterations,
    send.authType,
    send.emails,
    send.maxAccessCount,
    send.accessCount,
    send.disabled ? 1 : 0,
    send.hideEmail === null || send.hideEmail === undefined ? null : send.hideEmail ? 1 : 0,
    send.createdAt,
    send.updatedAt,
    send.expirationDate,
    send.deletionDate,
    send.fileUploadPending ?? SEND_FILE_UPLOAD_COMPLETED,
    send.fileUploadPendingSince ?? null,
    ...(options.expectedSecurityStamp
      ? [send.userId, options.expectedSecurityStamp] : [])
  ).run();
  return result.meta.changes >= 1;
}

/**
 * Atomically claim the one upload slot for a pending file Send
 * (pending 1 -> claimed 2). Both upload routes (authenticated and
 * signed-token) consume the same D1 permit, so concurrent uploads
 * cannot both pass a stale blob-exists read and overwrite each other:
 * exactly one wins, the rest get 409. The guard also binds owner, file
 * type and the file id inside the stored data, so a claim can never be
 * spent on a different file than the metadata describes. deep15840:
 * json_valid guards every json_extract here — a legacy/corrupt data
 * value must read as no-match, not throw inside the claim.
 */
export async function claimSendFileUpload(
  db: D1Database,
  sendId: string,
  userId: string,
  fileId: string
): Promise<boolean> {
  const result = await db.prepare(
    'UPDATE sends SET file_upload_pending = 2, file_upload_pending_since = ? ' +
    "WHERE id = ? AND user_id = ? AND type = 1 AND file_upload_pending = 1 " +
    "AND json_valid(data) AND json_extract(data, '$.id') = ?"
  ).bind(Date.now(), sendId, userId, fileId).run();
  return result.meta.changes >= 1;
}

/** Release a claim back to pending so the client can retry the upload
 * after a confirmed-failed blob write. A completed row (0) is never
 * reopened here. */
export async function retrySendFileUpload(
  db: D1Database,
  sendId: string,
  userId: string,
  fileId: string
): Promise<void> {
  await db.prepare(
    'UPDATE sends SET file_upload_pending = 1, file_upload_pending_since = ? ' +
    "WHERE id = ? AND user_id = ? AND type = 1 AND file_upload_pending = 2 " +
    "AND json_valid(data) AND json_extract(data, '$.id') = ?"
  ).bind(Date.now(), sendId, userId, fileId).run();
}

/** Promote a claimed row to completed after the blob write succeeds. */
export async function completeClaimedSendFileUpload(
  db: D1Database,
  sendId: string,
  userId: string,
  fileId: string
): Promise<boolean> {
  const result = await db.prepare(
    'UPDATE sends SET file_upload_pending = 0, file_upload_pending_since = NULL ' +
    "WHERE id = ? AND user_id = ? AND type = 1 AND file_upload_pending = 2 " +
    "AND json_valid(data) AND json_extract(data, '$.id') = ?"
  ).bind(sendId, userId, fileId).run();
  return result.meta.changes >= 1;
}

// deep19440: a stored Send date is still in the future only in one
// of the two shapes parseStoredSendDateMs accepts — ISO text or a
// legacy epoch (seconds/ms) — mirroring the trash-purge expression.
// The old lexical `> nowIso` compare read a future epoch as past
// (it sorts before any ISO year) and a garbage string sorting after
// the year as future; both now fail/pass correctly, and anything
// else (NULL, empty, garbage) matches no branch: fail-closed.
// deep21840: the ISO branches compare instants via unixepoch, not
// lexically — an offset stamp (…T12:00:00+05:00) sorts after a Z
// "now" it actually precedes, so a past expiration/deletion could
// still increment. Date-only reads as midnight UTC, as Date.parse
// does. GLOB + date() guards stay, so garbage/invalid-calendar
// stamps still match no branch; 'subsec' keeps ms precision.
// Binds, in order: nowIso, nowIso, nowMs.
function sendDateStillFuturePredicate(column: string): string {
  // deep55440 C2: fold the lowercase t/z spellings the JS parser
  // accepts (SQLite date()/unixepoch() reject them) and allow the
  // space separator, so a future legacy expiration/deletion in
  // those shapes still counts instead of reading as already due.
  // Bind count/order unchanged: nowIso, nowIso, nowMs.
  const value = `replace(replace(TRIM(${column}, char(9,10,13,32)), 't', 'T'), 'z', 'Z')`;
  return `((${value} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ]*' ` +
    `AND date(${value}) IS NOT NULL AND unixepoch(${value}, 'subsec') > unixepoch(?, 'subsec')) ` +
    `OR (length(${value}) = 10 ` +
    `AND ${value} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' ` +
    `AND date(${value}) IS NOT NULL AND unixepoch(${value}, 'subsec') > unixepoch(?, 'subsec')) ` +
    `OR (${value} GLOB '[0-9]*' AND length(${value}) IN (10, 13) ` +
    `AND ${value} NOT GLOB '*[^0-9]*' ` +
    `AND (CASE WHEN length(${value}) <= 10 THEN CAST(${value} AS INTEGER) * 1000 ` +
    `ELSE CAST(${value} AS INTEGER) END) > ?))`;
}

// deep31440: legacy scalar normalization inside the increment,
// mirroring the read-side rules in mapSendRow (storedNumericInteger
// / storedBoolean) so the atomic guard and the handler's earlier
// availability check read the same row the same way. Raw SQL
// comparisons diverged: a text max_access_count compared greater
// than every integer (cap bypass), a negative access_count walked
// up through the cap, a float cap/access truncated differently,
// and a text 'false'/'0' disabled never equalled 0 (Send readable
// but uncountable). Numeric text is [+-]?digits(.digits)? after
// trimming; anything else numeric-reads as NULL here and the
// callers below fail closed exactly as the read side does
// (access -> 0, max -> 0, unknown disabled -> disabled).
function storedIntegerSql(column: string): string {
  const trimmed = `TRIM(${column}, char(9,10,13,32))`;
  const unsigned = `(CASE WHEN substr(${trimmed}, 1, 1) IN ('+', '-') ` +
    `THEN substr(${trimmed}, 2) ELSE ${trimmed} END)`;
  const numericText =
    `(${unsigned} <> '' AND (${unsigned} NOT GLOB '*[^0-9]*' OR (` +
    `${unsigned} NOT GLOB '*[^0-9.]*' ` +
    `AND length(${unsigned}) - length(replace(${unsigned}, '.', '')) = 1 ` +
    `AND substr(${unsigned}, 1, 1) GLOB '[0-9]' ` +
    `AND substr(${unsigned}, -1) GLOB '[0-9]')))`;
  return `(CASE WHEN typeof(${column}) IN ('integer', 'real') ` +
    `AND ${column} > -9007199254740991 AND ${column} < 9007199254740991 ` +
    `THEN CAST(${column} AS INTEGER) ` +
    `WHEN typeof(${column}) = 'text' AND ${numericText} ` +
    `THEN CAST(${trimmed} AS INTEGER) ELSE NULL END)`;
}

export async function incrementSendAccessCount(db: D1Database, sendId: string): Promise<boolean> {
  const nowDate = new Date();
  const now = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const accessInteger = storedIntegerSql('access_count');
  // Read side: a positive count keeps its value, anything else is 0.
  const accessCount = `(CASE WHEN ${accessInteger} > 0 THEN ${accessInteger} ELSE 0 END)`;
  const maxInteger = storedIntegerSql('max_access_count');
  // Read side: NULL/'' is unlimited; garbage is 0 (inaccessible).
  const maxAccessCount =
    `(CASE WHEN max_access_count IS NULL OR max_access_count = '' THEN NULL ` +
    `ELSE COALESCE(${maxInteger}, 0) END)`;
  // Read side storedBoolean, negated: only NULL, numeric 0, and
  // text 'false'/'0'/'' (trimmed, any case) read as not disabled.
  const notDisabled =
    `(disabled IS NULL ` +
    `OR (typeof(disabled) IN ('integer', 'real') AND disabled = 0) ` +
    `OR (typeof(disabled) = 'text' ` +
    `AND lower(TRIM(disabled, char(9,10,13,32))) IN ('false', '0', '')))`;
  const result = await db
    .prepare(
      // Never move updated_at backwards: owner writes may stamp it 1ms
      // ahead of wall clock for monotonic CAS versions, and regressing it
      // to a stale snapshot's version would let that snapshot's CAS pass.
      // deep25440: a legacy NULL access_count must still count
      // (NULL + 1 stayed NULL and the cap comparison never
      // matched, so the Send was both uncounted and inaccessible).
      `UPDATE sends SET access_count = ${accessCount} + 1, updated_at = MAX(COALESCE(updated_at, ''), ?) ` +
      'WHERE id = ? ' +
      `AND ${notDisabled} ` +
      `AND (${maxAccessCount} IS NULL OR ${accessCount} < ${maxAccessCount}) ` +
      // Expiration is optional: NULL/empty means no expiry.
      `AND (expiration_date IS NULL OR TRIM(expiration_date, char(9,10,13,32)) = '' ` +
      `OR ${sendDateStillFuturePredicate('expiration_date')}) ` +
      `AND ${sendDateStillFuturePredicate('deletion_date')}`
    )
    .bind(now, sendId, now, now, nowMs, now, now, nowMs)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

// deep15840: RETURNING the deleted id — false when a concurrent
// request already removed the row, so the caller must not delete
// the blob, bump the revision, or audit a deletion it did not do
// (same rule bulkDeleteSends already follows).
export async function deleteSend(db: D1Database, id: string, userId: string): Promise<boolean> {
  const row = await db.prepare('DELETE FROM sends WHERE id = ? AND user_id = ? RETURNING id')
    .bind(id, userId).first<{ id: string }>();
  return !!row;
}

export async function getSendsByIds(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  ids: string[],
  userId: string
): Promise<Send[]> {
  if (ids.length === 0) return [];
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return [];
  const chunkSize = sqlChunkSize(1);
  const out: Send[] = [];

  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const chunk = uniqueIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => '?').join(',');
    const res = await db
      .prepare(
        `SELECT id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date
         FROM sends
         WHERE user_id = ? AND id IN (${placeholders})`
      )
      .bind(userId, ...chunk)
      .all<any>();
    out.push(...await protectLegacySends(db, res.results || []));
  }

  return out;
}

export async function bulkDeleteSends(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  updateRevisionDate: UpdateRevisionDate,
  ids: string[],
  userId: string
): Promise<{ revisionDate: string | null; deletedIds: string[] }> {
  if (ids.length === 0) return { revisionDate: null, deletedIds: [] };
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return { revisionDate: null, deletedIds: [] };
  const chunkSize = sqlChunkSize(1);

  // deep3120: RETURNING the actually-deleted ids — rows a
  // concurrent request already removed must not have their blobs
  // deleted, audit counted, or a revision bumped by this call.
  const deletedIds: string[] = [];
  try {
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => '?').join(',');
      const res = await db
        .prepare(`DELETE FROM sends WHERE user_id = ? AND id IN (${placeholders}) RETURNING id`)
        .bind(userId, ...chunk)
        .all<{ id: string }>();
      for (const row of res.results || []) deletedIds.push(row.id);
    }
  } catch (error) {
    // deep5760: chunks that already landed must still bump the
    // revision or other clients keep deleted Sends in sync.
    if (deletedIds.length) {
      try { await updateRevisionDate(userId); } catch { /* original error wins */ }
    }
    throw error;
  }

  return {
    revisionDate: deletedIds.length ? await updateRevisionDate(userId) : null,
    deletedIds,
  };
}

export function allSendsStatement(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare(
      'SELECT id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date FROM sends WHERE user_id = ? ORDER BY updated_at DESC, id DESC'
    )
    .bind(userId);
}

export async function getAllSends(db: D1Database, userId: string): Promise<Send[]> {
  const res = await allSendsStatement(db, userId).all<any>();
  return protectLegacySends(db, res.results || []);
}

export async function countSends(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS count FROM sends WHERE user_id = ?')
    .bind(userId)
    .first<{ count: number }>();
  return Number(row?.count || 0);
}

export async function getSendsPage(db: D1Database, userId: string, limit: number, offset: number): Promise<Send[]> {
  const res = await db
    .prepare(
      'SELECT id, user_id, type, name, notes, data, key, password_hash, password_salt, password_iterations, auth_type, emails, max_access_count, access_count, disabled, hide_email, created_at, updated_at, expiration_date, deletion_date FROM sends WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?'
    )
    .bind(userId, limit, offset)
    .all<any>();
  return protectLegacySends(db, res.results || []);
}
