import type { Folder } from '../types';

function mapFolderRow(row: any): Folder {
  return {
    id: row.id,
    userId: row.user_id,
    name: row.name,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function getFolder(db: D1Database, id: string): Promise<Folder | null> {
  const row = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE id = ?')
    .bind(id)
    .first<any>();
  if (!row) return null;
  return mapFolderRow(row);
}

export async function getFolderForUser(db: D1Database, id: string, userId: string): Promise<Folder | null> {
  const row = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE id = ? AND user_id = ?')
    .bind(id, userId)
    .first<any>();
  if (!row) return null;
  return mapFolderRow(row);
}

// Bulk folder-id lookups/deletes bind the whole chunk as ONE JSON
// array parameter expanded by json_each, instead of one query (or
// three IN lists) per id: bulk delete accepts up to 20000 ids, and a
// per-id existence check fanned out into 20000 D1 queries in a single
// invocation, far past the per-invocation query budget. Chunking by
// 500 keeps each JSON parameter small (ids are capped at 128 chars)
// while bounding a maximal batch to 40 lookup queries.
const FOLDER_ID_JSON_CHUNK_SIZE = 500;

function folderIdChunks(ids: string[]): string[][] {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  const chunks: string[][] = [];
  for (let i = 0; i < uniqueIds.length; i += FOLDER_ID_JSON_CHUNK_SIZE) {
    chunks.push(uniqueIds.slice(i, i + FOLDER_ID_JSON_CHUNK_SIZE));
  }
  return chunks;
}

export async function getFoldersByIds(
  db: D1Database,
  ids: string[],
  userId: string
): Promise<Folder[]> {
  const folders: Folder[] = [];
  // Sequential chunks, never Promise.all fan-out.
  for (const chunk of folderIdChunks(ids)) {
    const res = await db
      .prepare(
        'SELECT id, user_id, name, created_at, updated_at FROM folders ' +
        'WHERE user_id = ? AND id IN (SELECT value FROM json_each(?))'
      )
      .bind(userId, JSON.stringify(chunk))
      .all<any>();
    folders.push(...(res.results || []).map((row) => mapFolderRow(row)));
  }
  return folders;
}

export async function saveFolder(
  db: D1Database,
  folder: Folder,
  options: { mustExist?: boolean; expectedUpdatedAt?: string } = {}
): Promise<boolean> {
  if (options.mustExist) {
    // Update-only CAS for the rename handler: binding the new timestamp
    // (or upserting unconditionally) let a stale snapshot resurrect a
    // deleted folder or roll back a newer rename. Fail closed when the
    // caller did not supply the version it read.
    if (!options.expectedUpdatedAt) return false;
    const result = await db
      .prepare('UPDATE folders SET name=?, updated_at=? WHERE id=? AND user_id=? AND updated_at=?')
      .bind(folder.name, folder.updatedAt, folder.id, folder.userId, options.expectedUpdatedAt)
      .run();
    return result.meta.changes >= 1;
  }
  const result = await db
    .prepare(
      'INSERT INTO folders(id, user_id, name, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at WHERE user_id=excluded.user_id'
    )
    .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt)
    .run();
  return result.meta.changes >= 1;
}

// deep31440: conditional revision bump for the same batch as the
// folder write: changes() is the preceding write's row count, so a
// no-op/CAS-lost write bumps nothing, and a landed write and its
// bump commit atomically (a crash between the old sequential
// save+bump left clients on a stale revision).
function conditionalRevisionBumpStatement(
  db: D1Database,
  userId: string,
  revisionDate: string
): D1PreparedStatement {
  return db.prepare(
    'INSERT INTO user_revisions(user_id, revision_date) SELECT ?, ? WHERE changes() > 0 ' +
    'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
    'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
    "THEN MAX(excluded.revision_date, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date)) " +
    'ELSE excluded.revision_date END ' +
    'RETURNING revision_date'
  ).bind(userId, revisionDate);
}

function bumpedRevisionDate(
  result: any,
  fallback: string
): string | null {
  const returned = result?.results?.[0]?.revision_date;
  if (typeof returned === 'string' && returned) return returned;
  // Drivers that drop RETURNING rows from batch results report the
  // bump through meta.changes instead.
  return Number(result?.meta?.changes ?? 0) > 0 ? fallback : null;
}

export async function createFolderWithRevision(
  db: D1Database,
  folder: Folder,
  revisionDate: string,
  expectedSecurityStamp?: string | null
): Promise<{ stored: boolean; revisionDate: string | null }> {
  const results = await db.batch([
    db.prepare(
      'INSERT INTO folders(id, user_id, name, created_at, updated_at) ' +
      // Creation stamp predicate (when the caller read the stamp
      // at entry, send-repo form): a folder created across a
      // user-key rotation must not land wrapped under the old
      // key after the rotation commits. Insert+bump are one
      // batch, so no pre-bump is needed: a rotation snapshot
      // from before the batch fails its revision guard.
      (expectedSecurityStamp
        ? 'SELECT ?, ?, ?, ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id = ? AND security_stamp = ?) '
        : 'VALUES(?, ?, ?, ?, ?) ') +
      'ON CONFLICT(id) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at WHERE user_id=excluded.user_id'
    ).bind(
      folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt,
      ...(expectedSecurityStamp ? [folder.userId, expectedSecurityStamp] : [])
    ),
    conditionalRevisionBumpStatement(db, folder.userId, revisionDate),
  ]);
  const stored = Number(results[0]?.meta?.changes ?? 0) >= 1;
  return {
    stored,
    revisionDate: stored ? bumpedRevisionDate(results[1], revisionDate) ?? revisionDate : null,
  };
}

export async function renameFolderWithRevision(
  db: D1Database,
  folder: Folder,
  expectedUpdatedAt: string,
  revisionDate: string
): Promise<{ stored: boolean; revisionDate: string | null }> {
  const results = await db.batch([
    db.prepare('UPDATE folders SET name=?, updated_at=? WHERE id=? AND user_id=? AND updated_at=?')
      .bind(folder.name, folder.updatedAt, folder.id, folder.userId, expectedUpdatedAt),
    conditionalRevisionBumpStatement(db, folder.userId, revisionDate),
  ]);
  const stored = Number(results[0]?.meta?.changes ?? 0) >= 1;
  return {
    stored,
    revisionDate: stored ? bumpedRevisionDate(results[1], revisionDate) ?? revisionDate : null,
  };
}

export async function deleteFolder(db: D1Database, id: string, userId: string): Promise<void> {
  await db.prepare('DELETE FROM folders WHERE id = ? AND user_id = ?').bind(id, userId).run();
}

// updated_at = MAX(now, updated_at + 1ms) here and in bulkDeleteFolders:
// targeted cipher writes must strictly advance the CAS version so a
// stale full-row snapshot cannot roll them back (see storage-cipher-repo).
//
// The folder match is split into one UPDATE per predicate instead of a
// single OR: the OR form cannot use any index and scans every cipher
// the user owns (json_extract per row) on each folder delete. Split,
// folder_id uses idx_ciphers_user_folder and the legacy JSON
// predicates use the expression indexes from storage-quota.ts
// (deep360 #28). The statements are idempotent and order-independent.
// deep3840: only the folder_id-column predicate clears the column.
// A JSON-predicate match clears just the legacy JSON keys: a cipher
// filed in another live folder (column) whose stale JSON still
// references the deleted folder must keep its filing, not be
// unfiled by the legacy-key cleanup.
const CLEAR_FOLDER_SET =
  "SET folder_id = NULL, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')), " +
  "data = CASE WHEN json_valid(data) THEN json_remove(data, '$.folderId', '$.folder_id', '$.FolderId', '$.updatedAt', '$.revisionDate') ELSE data END";
const CLEAR_FOLDER_JSON_SET =
  "SET updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')), " +
  "data = CASE WHEN json_valid(data) THEN json_remove(data, '$.folderId', '$.folder_id', '$.FolderId', '$.updatedAt', '$.revisionDate') ELSE data END";

export async function clearFolderFromCiphers(
  db: D1Database,
  userId: string,
  folderId: string
): Promise<void> {
  const now = new Date().toISOString();
  await db.batch([
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_SET} WHERE user_id = ? AND folder_id = ?`)
      .bind(now, userId, folderId),
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folderId') END) = ?`)
      .bind(now, userId, folderId),
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folder_id') END) = ?`)
      .bind(now, userId, folderId),
    // deep3120: legacy PascalCase $.FolderId references clear too
    // (the SET already removed the key; the predicate never matched).
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.FolderId') END) = ?`)
      .bind(now, userId, folderId),
  ]);
}

// Single-folder delete as ONE atomic batch: clear cipher references
// (four indexed predicates), delete the folder row, and bump the
// revision. The previous three sequential calls could strand cleared
// ciphers with a live folder (or a deleted folder with stale
// references) if the invocation died between steps.
export async function deleteFolderAtomic(
  db: D1Database,
  id: string,
  userId: string,
  fallbackRevisionDate: string
): Promise<{ revisionDate: string | null; deletedCount: number }> {
  const now = new Date().toISOString();
  const results = await db.batch([
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_SET} WHERE user_id = ? AND folder_id = ?`)
      .bind(now, userId, id),
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folderId') END) = ?`)
      .bind(now, userId, id),
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folder_id') END) = ?`)
      .bind(now, userId, id),
    db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.FolderId') END) = ?`)
      .bind(now, userId, id),
    db.prepare('DELETE FROM folders WHERE id = ? AND user_id = ?').bind(id, userId),
    // deep2160: bump only when the DELETE actually removed the
    // folder (changes() is the DELETE's count here); a concurrent
    // delete already bumped for the real removal.
    db.prepare(
      'INSERT INTO user_revisions(user_id, revision_date) SELECT ?, ? WHERE changes() > 0 ' +
      'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
      'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
      "THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date) " +
      'ELSE excluded.revision_date END ' +
      'RETURNING revision_date'
    ).bind(userId, fallbackRevisionDate),
  ]);
  // D1 meta.changes counts trigger writes too; the folder row
  // itself is at most one, so any positive count means it went.
  const deletedCount = Number(results[4]?.meta?.changes ?? 0) >= 1 ? 1 : 0;
  if (deletedCount) {
    return {
      revisionDate: (results[5]?.results?.[0] as { revision_date?: string } | undefined)?.revision_date
        ?? fallbackRevisionDate,
      deletedCount,
    };
  }
  // deep2520: the folder was already gone (concurrent delete) but
  // this batch still cleared cipher references to it — those cipher
  // changes need a revision bump or sync clients keep the stale
  // folder filing. changes() in the batch only saw the DELETE, so
  // bump here when any clear statement actually wrote.
  const cleared = [0, 1, 2, 3].some((i) => Number(results[i]?.meta?.changes ?? 0) > 0);
  if (!cleared) return { revisionDate: null, deletedCount };
  const bumped = await db.prepare(
    'INSERT INTO user_revisions(user_id, revision_date) VALUES (?, ?) ' +
    'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
    'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
    "THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date) " +
    'ELSE excluded.revision_date END ' +
    'RETURNING revision_date'
  ).bind(userId, fallbackRevisionDate).first<{ revision_date?: string }>();
  return { revisionDate: bumped?.revision_date ?? fallbackRevisionDate, deletedCount };
}

export async function bulkDeleteFolders(
  db: D1Database,
  userId: string,
  ids: string[],
  // deep31440: the bump now rides the same batch (conditional on
  // each write), so the old post-batch bump callback is no longer
  // invoked; the parameter stays for caller compatibility.
  updateRevisionDate?: (userId: string) => Promise<string>
): Promise<{ revisionDate: string | null; deletedCount: number }> {
  void updateRevisionDate;
  const chunks = folderIdChunks(ids);
  if (!chunks.length) return { revisionDate: null, deletedCount: 0 };

  const now = new Date().toISOString();
  const statements: D1PreparedStatement[] = [];

  // One json_each parameter per chunk; the three compatibility
  // predicates are separate statements so each can use its index
  // (see clearFolderFromCiphers). A conditional revision bump
  // follows every write statement in the SAME batch: changes()
  // then describes exactly that write, so cleared-only chunks and
  // deleted chunks bump, a fully concurrent no-op bumps nothing,
  // and no crash window separates the deletes from the bump.
  for (const chunk of chunks) {
    const idsJson = JSON.stringify(chunk);
    const writes = [
      db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_SET} WHERE user_id = ? AND folder_id IN (SELECT value FROM json_each(?))`)
        .bind(now, userId, idsJson),
      db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folderId') END) IN (SELECT value FROM json_each(?))`)
        .bind(now, userId, idsJson),
      db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.folder_id') END) IN (SELECT value FROM json_each(?))`)
        .bind(now, userId, idsJson),
      db.prepare(`UPDATE ciphers ${CLEAR_FOLDER_JSON_SET} WHERE user_id = ? AND (CASE WHEN json_valid(data) THEN json_extract(data, '$.FolderId') END) IN (SELECT value FROM json_each(?))`)
        .bind(now, userId, idsJson),
      db.prepare('DELETE FROM folders WHERE user_id = ? AND id IN (SELECT value FROM json_each(?)) RETURNING id')
        .bind(userId, idsJson),
    ];
    for (const write of writes) {
      statements.push(write, conditionalRevisionBumpStatement(db, userId, now));
    }
  }

  const results = await db.batch(statements);
  // Per chunk: 5 writes interleaved with 5 conditional bumps; the
  // DELETE is write #5 (statement offset 8), its bump offset 9.
  let deletedCount = 0;
  let revisionDate: string | null = null;
  chunks.forEach((chunk, index) => {
    const base = index * 10;
    const deleteResult = results[base + 8];
    deletedCount += Array.isArray(deleteResult?.results) && deleteResult.results.length > 0
      ? Math.min(deleteResult.results.length, chunk.length)
      : Math.min(Math.max(Number(deleteResult?.meta?.changes ?? 0), 0), chunk.length);
    for (let offset = 1; offset < 10; offset += 2) {
      revisionDate = bumpedRevisionDate(results[base + offset], now) ?? revisionDate;
    }
  });
  return { revisionDate, deletedCount };
}

export function allFoldersStatement(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC, id DESC')
    .bind(userId);
}

export function mapFolderRows(rows: any[] | undefined): Folder[] {
  return (rows || []).map((row) => mapFolderRow(row));
}

export async function getAllFolders(db: D1Database, userId: string): Promise<Folder[]> {
  const res = await allFoldersStatement(db, userId).all<any>();
  return mapFolderRows(res.results);
}

export async function getFoldersPage(db: D1Database, userId: string, limit: number, offset: number): Promise<Folder[]> {
  const res = await db
    .prepare(
      'SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?'
    )
    .bind(userId, limit, offset)
    .all<any>();
  return (res.results || []).map((row) => mapFolderRow(row));
}
