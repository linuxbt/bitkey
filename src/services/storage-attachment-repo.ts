import { LIMITS } from '../config/limits';
import type { Attachment, Cipher } from '../types';

type SafeBind = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;
type SqlChunkSize = (fixedBindCount: number) => number;
type GetCipher = (id: string) => Promise<Cipher | null>;
type SaveCipher = (cipher: Cipher, expectedUpdatedAt: string) => Promise<boolean>;

/**
 * The attachment metadata a read-modify-write handler read before mutating
 * it. Attachments have no updated_at column, so this triple is the CAS
 * version for mustExist saves.
 */
export interface ExpectedAttachmentMetadata {
  fileName: string;
  sizeName: string;
  key: string | null;
}
type UpdateRevisionDate = (userId: string) => Promise<string>;

/**
 * Attachment upload state (attachments.upload_pending):
 * - 0 completed: blob write confirmed; exported by backup.
 * - 1 pending: metadata created, bytes never claimed; skipped by backup
 *   export and deleted by the TTL cleanup below.
 * - 2 claimed: an upload request won the claim and may be writing the blob
 *   right now. Claiming must NOT mark the row completed: if the process
 *   dies between claim and blob write, a completed row with no file would
 *   poison every later backup export (missing-blob failure). Claimed rows
 *   are reconciled by backup export instead — blob present promotes the
 *   row to completed, blob missing skips it like pending (and deletes it
 *   once the claim is older than the TTL).
 */
export const ATTACHMENT_UPLOAD_COMPLETED = 0;
export const ATTACHMENT_UPLOAD_PENDING = 1;
export const ATTACHMENT_UPLOAD_CLAIMED = 2;

/**
 * How long an attachment metadata row may stay upload_pending (created,
 * bytes never claimed) before it is treated as abandoned and deleted.
 * Pending rows are skipped by backup export, so this only bounds how long
 * the dead row (and its quota reservation) lingers. Completed uploads
 * (upload_pending = 0) and claimed uploads (2, reconciled against the blob
 * store by backup export) are never touched by the cleanup.
 * deep19440: single-sourced from LIMITS (2h) so the cron reclaim,
 * the backup-export cleanup and the file-Send reclaim cannot drift.
 */
export const PENDING_ATTACHMENT_TTL_MS = LIMITS.storage.pendingUploadTtlMs;

export async function cleanupExpiredPendingAttachments(
  db: D1Database,
  nowMs: number = Date.now(),
  ttlMs: number = PENDING_ATTACHMENT_TTL_MS
): Promise<number> {
  // Rows with a NULL timestamp predate the column; the schema bootstrap
  // backfills them, and until then they are kept rather than guessed at.
  const result = await db
    .prepare('DELETE FROM attachments WHERE upload_pending = 1 AND upload_pending_since IS NOT NULL AND upload_pending_since <= ?')
    .bind(nowMs - ttlMs)
    .run();
  return Number(result.meta.changes || 0);
}

export async function getAttachment(db: D1Database, id: string): Promise<Attachment | null> {
  const row = await db
    .prepare('SELECT id, cipher_id, file_name, size, size_name, key FROM attachments WHERE id = ?')
    .bind(id)
    .first<any>();
  if (!row) return null;
  return {
    id: row.id,
    cipherId: row.cipher_id,
    fileName: row.file_name,
    size: row.size,
    sizeName: row.size_name,
    key: row.key,
  };
}

export async function getAttachmentForUser(db: D1Database, id: string, userId: string): Promise<Attachment | null> {
  const row = await db
    .prepare(
      `SELECT a.id, a.cipher_id, a.file_name, a.size, a.size_name, a.key
       FROM attachments a
       INNER JOIN ciphers c ON c.id = a.cipher_id
       WHERE a.id = ? AND c.user_id = ?`
    )
    .bind(id, userId)
    .first<any>();
  if (!row) return null;
  return {
    id: row.id,
    cipherId: row.cipher_id,
    fileName: row.file_name,
    size: row.size,
    sizeName: row.size_name,
    key: row.key,
  };
}

export async function createAttachmentForUpload(
  db: D1Database,
  attachment: Attachment,
  userId: string,
  maxPerCipher: number,
  expectedSecurityStamp?: string | null
): Promise<boolean> {
  // D1's change count includes the quota trigger. Check the inserted row itself.
  // The per-cipher attachment count is enforced in the same statement so
  // concurrent creates cannot race past the quota.
  // Creation stamp predicate (when the caller read the stamp at
  // entry): an attachment created across a user-key rotation must
  // not land wrapped under the old key after the rotation commits.
  const result = await db.prepare(
    'INSERT INTO attachments(id, cipher_id, file_name, size, size_name, key, upload_pending, upload_pending_since) ' +
    // deep1680: a trashed cipher takes no new attachments (the
    // handler read may race a soft-delete landing first).
    // deep4320: a legacy empty-string deleted_at is not trash
    // (parseCipherRow reads it as null), so it must not block
    // attachment writes either — same in the guards below.
    'SELECT ?, c.id, ?, ?, ?, ?, 1, ? FROM ciphers c WHERE c.id = ? AND c.user_id = ? AND (TRIM(c.deleted_at, char(9,10,13,32)) IS NULL OR TRIM(c.deleted_at, char(9,10,13,32)) = \'\') ' +
    'AND (SELECT COUNT(*) FROM attachments a WHERE a.cipher_id = c.id) < ? ' +
    (expectedSecurityStamp
      ? 'AND EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
      : '') +
    'RETURNING id'
  ).bind(
    attachment.id, attachment.fileName, attachment.size, attachment.sizeName,
    attachment.key, Date.now(), attachment.cipherId, userId, maxPerCipher,
    ...(expectedSecurityStamp ? [userId, expectedSecurityStamp] : [])
  ).first<{ id: string }>();
  return result?.id === attachment.id;
}

export async function claimAttachmentUpload(db: D1Database, attachment: Attachment, userId: string): Promise<boolean> {
  // Two-phase claim: winning the claim only moves pending (1) -> claimed (2)
  // and stamps the claim time. It deliberately does not mark the upload
  // completed (0) before the blob write — process death after the claim
  // must leave a row backup export can skip, not a completed row with no
  // file. Completion is confirmed against the blob store by backup export
  // (completeClaimedAttachmentUpload).
  const result = await db.prepare(
    'UPDATE attachments SET upload_pending = 2, upload_pending_since = ? WHERE id = ? AND cipher_id = ? AND size = ? AND upload_pending = 1 ' +
    'AND EXISTS (SELECT 1 FROM ciphers WHERE id = attachments.cipher_id AND user_id = ? AND (TRIM(deleted_at, char(9,10,13,32)) IS NULL OR TRIM(deleted_at, char(9,10,13,32)) = \'\'))'
  ).bind(Date.now(), attachment.id, attachment.cipherId, attachment.size, userId).run();
  return result.meta.changes >= 1;
}

export async function retryAttachmentUpload(db: D1Database, attachment: Attachment, userId: string): Promise<void> {
  // Release a claim back to pending so the client can retry the upload.
  // deep14640: only a claimed row (2) may go back to pending — a
  // completed row (0) reopened here would let a later upload
  // overwrite a live blob; the pre-two-phase rolling-deploy rows
  // this once tolerated are long gone.
  await db.prepare(
    'UPDATE attachments SET upload_pending = 1, upload_pending_since = ? WHERE id = ? AND cipher_id = ? AND size = ? AND upload_pending = 2 ' +
    'AND EXISTS (SELECT 1 FROM ciphers WHERE id = attachments.cipher_id AND user_id = ? AND (TRIM(deleted_at, char(9,10,13,32)) IS NULL OR TRIM(deleted_at, char(9,10,13,32)) = \'\'))'
  ).bind(Date.now(), attachment.id, attachment.cipherId, attachment.size, userId).run();
}

/**
 * Promote a claimed row to completed. Backup export calls this only after
 * verifying the blob exists with the declared size, so a claimed row whose
 * process died before the blob write is never promoted.
 */
export async function completeClaimedAttachmentUpload(db: D1Database, attachmentId: string): Promise<boolean> {
  const result = await db.prepare(
    'UPDATE attachments SET upload_pending = 0, upload_pending_since = NULL WHERE id = ? AND upload_pending = 2'
  ).bind(attachmentId).run();
  return result.meta.changes >= 1;
}

/**
 * Delete a claimed row whose blob never arrived and whose claim is older
 * than the cutoff. The state+timestamp guard means a row claimed (or
 * re-claimed) after the export snapshot is never deleted here.
 */
export async function deleteExpiredClaimedAttachment(db: D1Database, attachmentId: string, cutoffMs: number): Promise<boolean> {
  const result = await db.prepare(
    'DELETE FROM attachments WHERE id = ? AND upload_pending = 2 AND upload_pending_since IS NOT NULL AND upload_pending_since <= ?'
  ).bind(attachmentId, cutoffMs).run();
  return result.meta.changes >= 1;
}

export async function saveAttachment(
  db: D1Database,
  safeBind: SafeBind,
  attachment: Attachment,
  options: { mustExist?: boolean; userId?: string; expected?: ExpectedAttachmentMetadata } = {}
): Promise<boolean> {
  if (options.mustExist) {
    // Metadata-update path: never INSERT. If the attachment (or its cipher)
    // was deleted after the handler read it, resurrecting a completed row
    // with no blob would poison every later backup export. Size stays
    // server-authoritative and the row cannot move to another cipher here.
    // CAS on the metadata the handler read (there is no updated_at column):
    // a stale snapshot must not roll back a concurrent rename/rekey.
    // Fail closed when the caller did not supply what it read. `IS ?`
    // matches NULL keys as well as values in SQLite.
    if (!options.expected || !options.userId) return false;
    const result = await safeBind(
      db.prepare(
        'UPDATE attachments SET file_name=?, size_name=?, key=? WHERE id=? AND cipher_id=? ' +
        'AND file_name=? AND size_name=? AND key IS ? ' +
        'AND EXISTS (SELECT 1 FROM ciphers WHERE id = attachments.cipher_id AND user_id = ? AND (TRIM(deleted_at, char(9,10,13,32)) IS NULL OR TRIM(deleted_at, char(9,10,13,32)) = \'\'))'
      ),
      attachment.fileName, attachment.sizeName, attachment.key,
      attachment.id, attachment.cipherId,
      options.expected.fileName, options.expected.sizeName, options.expected.key,
      options.userId
    ).run();
    return result.meta.changes >= 1;
  }
  const stmt = db.prepare(
    'INSERT INTO attachments(id, cipher_id, file_name, size, size_name, key) VALUES(?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(id) DO UPDATE SET cipher_id=excluded.cipher_id, file_name=excluded.file_name, size=excluded.size, size_name=excluded.size_name, key=excluded.key ' +
    'WHERE EXISTS (' +
    'SELECT 1 FROM ciphers current_cipher INNER JOIN ciphers next_cipher ON next_cipher.id = excluded.cipher_id ' +
    'WHERE current_cipher.id = attachments.cipher_id AND current_cipher.user_id = next_cipher.user_id ' +
    // deep1680: never (re)attach onto a trashed cipher.
    'AND (TRIM(current_cipher.deleted_at, char(9,10,13,32)) IS NULL OR TRIM(current_cipher.deleted_at, char(9,10,13,32)) = \'\') AND (TRIM(next_cipher.deleted_at, char(9,10,13,32)) IS NULL OR TRIM(next_cipher.deleted_at, char(9,10,13,32)) = \'\')' +
    ')'
  );
  const result = await safeBind(stmt, attachment.id, attachment.cipherId, attachment.fileName, attachment.size, attachment.sizeName, attachment.key).run();
  return result.meta.changes >= 1;
}

export async function deleteAttachment(db: D1Database, id: string): Promise<void> {
  await db.prepare('DELETE FROM attachments WHERE id = ?').bind(id).run();
}

export async function deleteAttachmentForUser(db: D1Database, id: string, userId: string): Promise<void> {
  await db
    .prepare(
      `DELETE FROM attachments
       WHERE id = ?
         AND EXISTS (
           SELECT 1 FROM ciphers c
           WHERE c.id = attachments.cipher_id AND c.user_id = ?
         )`
    )
    .bind(id, userId)
    .run();
}

/**
 * Delete a still-pending upload row (metadata created, bytes never
 * claimed). Atomic on upload_pending = 1: a row whose upload has been
 * claimed or completed is untouched and returns false. This is the
 * upload-rollback path — no blob was ever confirmed, so it needs no
 * sensitive-operation proof.
 */
export async function deletePendingAttachmentForUser(db: D1Database, id: string, userId: string): Promise<boolean> {
  const result = await db
    .prepare(
      `DELETE FROM attachments
       WHERE id = ? AND upload_pending = 1
         AND EXISTS (
           SELECT 1 FROM ciphers c
           WHERE c.id = attachments.cipher_id AND c.user_id = ?
         )`
    )
    .bind(id, userId)
    .run();
  return result.meta.changes >= 1;
}

export async function bulkDeleteAttachmentsByIds(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  attachmentIds: string[]
): Promise<void> {
  const uniqueIds = [...new Set(attachmentIds.map((id) => String(id || '').trim()).filter(Boolean))];
  if (!uniqueIds.length) return;
  const chunkSize = sqlChunkSize(0);

  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const chunk = uniqueIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => '?').join(',');
    await db.prepare(`DELETE FROM attachments WHERE id IN (${placeholders})`).bind(...chunk).run();
  }
}

// deep6240: completedOnly hides pending (1) / claimed (2) uploads
// whose blob is not confirmed stored; sync and cipher reads use it
// so clients never see an attachment they cannot download. The
// default keeps every row for cleanup/capture paths that must
// still find (and remove) pending blobs.
export async function getAttachmentsByCipher(
  db: D1Database,
  cipherId: string,
  options: { completedOnly?: boolean } = {}
): Promise<Attachment[]> {
  const res = await db
    .prepare(
      'SELECT id, cipher_id, file_name, size, size_name, key FROM attachments WHERE cipher_id = ?' +
      (options.completedOnly ? ' AND COALESCE(upload_pending, 0) = 0' : '')
    )
    .bind(cipherId)
    .all<any>();
  return (res.results || []).map((r) => ({
    id: r.id,
    cipherId: r.cipher_id,
    fileName: r.file_name,
    size: r.size,
    sizeName: r.size_name,
    key: r.key,
  }));
}

export async function getAttachmentsByCipherIds(
  db: D1Database,
  sqlChunkSize: SqlChunkSize,
  cipherIds: string[],
  options: { completedOnly?: boolean } = {}
): Promise<Map<string, Attachment[]>> {
  const grouped = new Map<string, Attachment[]>();
  if (cipherIds.length === 0) return grouped;

  const uniqueCipherIds = [...new Set(cipherIds)];
  const chunkSize = sqlChunkSize(0);

  for (let i = 0; i < uniqueCipherIds.length; i += chunkSize) {
    const chunk = uniqueCipherIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => '?').join(',');
    const res = await db
      .prepare(
        `SELECT id, cipher_id, file_name, size, size_name, key FROM attachments WHERE cipher_id IN (${placeholders})` +
        (options.completedOnly ? ' AND COALESCE(upload_pending, 0) = 0' : '')
      )
      .bind(...chunk)
      .all<any>();

    for (const row of res.results || []) {
      const item: Attachment = {
        id: row.id,
        cipherId: row.cipher_id,
        fileName: row.file_name,
        size: row.size,
        sizeName: row.size_name,
        key: row.key,
      };
      const list = grouped.get(item.cipherId);
      if (list) list.push(item);
      else grouped.set(item.cipherId, [item]);
    }
  }

  return grouped;
}

export function attachmentsByUserStatement(
  db: D1Database,
  userId: string,
  options: { completedOnly?: boolean } = {}
): D1PreparedStatement {
  return db
    .prepare(
      `SELECT a.id, a.cipher_id, a.file_name, a.size, a.size_name, a.key
       FROM attachments a
       INNER JOIN ciphers c ON c.id = a.cipher_id
       WHERE c.user_id = ?` +
      (options.completedOnly ? ' AND COALESCE(a.upload_pending, 0) = 0' : '')
    )
    .bind(userId);
}

export function groupAttachmentRows(rows: any[] | undefined): Map<string, Attachment[]> {
  const grouped = new Map<string, Attachment[]>();
  for (const row of rows || []) {
    const item: Attachment = {
      id: row.id,
      cipherId: row.cipher_id,
      fileName: row.file_name,
      size: row.size,
      sizeName: row.size_name,
      key: row.key,
    };
    const list = grouped.get(item.cipherId);
    if (list) list.push(item);
    else grouped.set(item.cipherId, [item]);
  }

  return grouped;
}

export async function getAttachmentsByUserId(db: D1Database, userId: string): Promise<Map<string, Attachment[]>> {
  const res = await attachmentsByUserStatement(db, userId).all<any>();
  return groupAttachmentRows(res.results);
}

export async function addAttachmentToCipher(db: D1Database, cipherId: string, attachmentId: string): Promise<void> {
  await db.prepare('UPDATE attachments SET cipher_id = ? WHERE id = ?').bind(cipherId, attachmentId).run();
}

export async function deleteAllAttachmentsByCipher(db: D1Database, cipherId: string): Promise<void> {
  await db.prepare('DELETE FROM attachments WHERE cipher_id = ?').bind(cipherId).run();
}

export async function updateCipherRevisionDate(
  getCipherById: GetCipher,
  saveCipherRecord: SaveCipher,
  updateRevisionDate: UpdateRevisionDate,
  cipherId: string
): Promise<{ userId: string; revisionDate: string } | null> {
  const cipher = await getCipherById(cipherId);
  if (!cipher) return null;
  // Bump-only write, but still a full-row save: CAS on the version just
  // read so a concurrent edit (e.g. password rotation) landing between
  // the read and this save is never rolled back by the stale snapshot.
  const expectedUpdatedAt = cipher.updatedAt;
  const parsedExpected = Date.parse(expectedUpdatedAt);
  cipher.updatedAt = new Date(Math.max(Date.now(), Number.isFinite(parsedExpected) ? parsedExpected + 1 : 0)).toISOString();
  const saved = await saveCipherRecord(cipher, expectedUpdatedAt);
  if (!saved) {
    // Lost the race: the intervening write already advanced the cipher,
    // so only the user revision still needs bumping. A hard-deleted
    // cipher has nothing left to revise.
    const current = await getCipherById(cipherId);
    if (!current) return null;
  }
  const revisionDate = await updateRevisionDate(cipher.userId);
  return { userId: cipher.userId, revisionDate };
}
