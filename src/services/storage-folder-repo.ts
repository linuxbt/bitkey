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
    return result.meta.changes === 1;
  }
  const result = await db
    .prepare(
      'INSERT INTO folders(id, user_id, name, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at WHERE user_id=excluded.user_id'
    )
    .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt)
    .run();
  return result.meta.changes === 1;
}

export async function deleteFolder(db: D1Database, id: string, userId: string): Promise<void> {
  await db.prepare('DELETE FROM folders WHERE id = ? AND user_id = ?').bind(id, userId).run();
}

// updated_at = MAX(now, updated_at + 1ms) here and in bulkDeleteFolders:
// targeted cipher writes must strictly advance the CAS version so a
// stale full-row snapshot cannot roll them back (see storage-cipher-repo).
export async function clearFolderFromCiphers(
  db: D1Database,
  userId: string,
  folderId: string
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      `UPDATE ciphers
       SET folder_id = NULL, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
           data = json_remove(data, '$.folderId', '$.folder_id', '$.updatedAt', '$.revisionDate')
       WHERE user_id = ?
         AND (
           folder_id = ?
           OR json_extract(data, '$.folderId') = ?
           OR json_extract(data, '$.folder_id') = ?
         )`
    )
    .bind(now, userId, folderId, folderId, folderId)
    .run();
}

export async function bulkDeleteFolders(
  db: D1Database,
  userId: string,
  ids: string[],
  updateRevisionDate: (userId: string) => Promise<string>
): Promise<string | null> {
  const chunks = folderIdChunks(ids);
  if (!chunks.length) return null;

  const now = new Date().toISOString();
  const statements: D1PreparedStatement[] = [];

  // One json_each parameter per chunk feeds all three compatibility
  // predicates, so a maximal 20000-id batch is 80 statements in a
  // single atomic batch instead of 1250 (32 ids per statement when
  // every id was bound three times against the 100-variable limit).
  for (const chunk of chunks) {
    const idsJson = JSON.stringify(chunk);
    statements.push(
      db.prepare(
        `UPDATE ciphers
         SET folder_id = NULL, updated_at = MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), '')),
             data = json_remove(data, '$.folderId', '$.folder_id', '$.updatedAt', '$.revisionDate')
         WHERE user_id = ?
           AND (
             folder_id IN (SELECT value FROM json_each(?))
             OR json_extract(data, '$.folderId') IN (SELECT value FROM json_each(?))
             OR json_extract(data, '$.folder_id') IN (SELECT value FROM json_each(?))
           )`
      )
      .bind(now, userId, idsJson, idsJson, idsJson)
    );
    statements.push(
      db.prepare('DELETE FROM folders WHERE user_id = ? AND id IN (SELECT value FROM json_each(?))')
        .bind(userId, idsJson)
    );
  }

  await db.batch(statements);

  return updateRevisionDate(userId);
}

export async function getAllFolders(db: D1Database, userId: string): Promise<Folder[]> {
  const res = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC')
    .bind(userId)
    .all<any>();
  return (res.results || []).map((row) => mapFolderRow(row));
}

export async function getFoldersPage(db: D1Database, userId: string, limit: number, offset: number): Promise<Folder[]> {
  const res = await db
    .prepare(
      'SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC LIMIT ? OFFSET ?'
    )
    .bind(userId, limit, offset)
    .all<any>();
  return (res.results || []).map((row) => mapFolderRow(row));
}
