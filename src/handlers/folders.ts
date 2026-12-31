import { Env, Folder, FolderResponse } from '../types';
import {
  notifyUserFolderCreate,
  notifyUserFolderDelete,
  notifyUserFolderUpdate,
  notifyUserVaultSync,
} from '../durable/notifications-hub';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { createFolderWithRevision, renameFolderWithRevision } from '../services/storage-folder-repo';
import { RateLimitService } from '../services/ratelimit';
import { jsonResponse, errorResponse } from '../utils/response';
import { readActingDeviceIdentifier } from '../utils/device';
import { generateUUID } from '../utils/uuid';
import { parsePagination, encodeContinuationToken } from '../utils/pagination';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { parseBulkIds } from '../utils/bulk-ids';
import { isValidEncString, sanitizeResponseDate } from './ciphers';
import { isCanonicalEncString } from '../utils/canonical-base64';
import { LIMITS } from '../config/limits';
import { readOptionalJsonBody, verifySensitiveOperationProof } from '../services/sensitive-operation';
import { attachRotatedRecoveryCode, type TwoFactorStepUpResult } from '../services/two-factor-step-up';

// Deleting a folder (single or bulk) is destructive-class: it clears
// the folder from every cipher in it, and a stolen session must not be
// able to wipe the owner's organization without fresh proof. Creating
// and listing folders stay session-only, as does a bulk batch naming
// no existing folder (a no-op never burns a one-time code).
//
// deep20640: an actual rename overwrites stored vault content, so it
// draws on the existing cipher-overwrite volume budget (same key,
// 20/hour allowance and window as cipher content edits — no new
// mechanism): a stolen session must not rename every folder one
// session-only edit at a time. Echoing the stored name (or omitting
// it) is the no-op below and burns nothing; past the allowance the
// rename takes the same master-password + step-up proof as folder
// deletion, and a successful proof resets the allowance. Ordinary
// renames within the allowance stay session-only.
const FOLDER_DELETE_WORDING = {
  action: 'Deleting a folder',
  webVaultHint: 'delete folders',
};

const FOLDER_RENAME_WORDING = {
  action: 'Bulk-renaming folders',
  webVaultHint: 'bulk-rename folders',
};
const FOLDER_RENAME_FREE_PER_HOUR = 20;
const FOLDER_RENAME_WINDOW_SECONDS = 3600;

function notifyVaultSyncForRequest(
  request: Request,
  env: Env,
  userId: string,
  revisionDate: string
): void {
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
}

// Entry stamp for the folder-create predicate (rotation guard),
// same narrow read as sends-private's ownerSecurityStamp. Null
// (legacy row / no user row in a fixture) skips the predicate,
// like import; a real account always carries a stamp.
async function ownerSecurityStamp(
  db: D1Database, userId: string
): Promise<string | null> {
  if (typeof db?.prepare !== 'function') return null;
  const row = await db
    .prepare('SELECT security_stamp FROM users WHERE id = ? LIMIT 1')
    .bind(userId)
    .first<{ security_stamp: string | null }>()
    .catch(() => null);
  const stamp = String(row?.security_stamp || '').trim();
  return stamp || null;
}

async function writeFolderAudit(
  storage: StorageService,
  request: Request,
  userId: string,
  action: string,
  metadata: Record<string, unknown>
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action,
    category: 'data',
    level: action.includes('delete') ? 'security' : 'info',
    targetType: 'folder',
    targetId: typeof metadata.id === 'string' ? metadata.id : null,
    metadata: {
      ...metadata,
      ...auditRequestMetadata(request),
    },
  });
}

// Convert internal folder to API response format
function folderToResponse(folder: Folder): FolderResponse {
  return {
    id: folder.id,
    name: folder.name,
    revisionDate: sanitizeResponseDate(folder.updatedAt, sanitizeResponseDate(folder.createdAt)),
    creationDate: sanitizeResponseDate(folder.createdAt),
    object: 'folder',
  };
}

// GET /api/folders
export async function handleGetFolders(request: Request, env: Env, userId: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const url = new URL(request.url);
  const pagination = parsePagination(url);

  // deep2520: legacy folders whose name is not an EncString break
  // strict clients' list parse (sync already drops them); drop them
  // here too, filtering before pagination so hasNext stays exact.
  const allFolders = (await storage.getAllFolders(userId))
    .filter((folder) => isValidEncString(folder.name));
  let folders: Folder[];
  let continuationToken: string | null = null;
  if (pagination) {
    const pageRows = allFolders.slice(pagination.offset, pagination.offset + pagination.limit + 1);
    const hasNext = pageRows.length > pagination.limit;
    folders = hasNext ? pageRows.slice(0, pagination.limit) : pageRows;
    continuationToken = hasNext ? encodeContinuationToken(pagination.offset + folders.length) : null;
  } else {
    folders = allFolders;
  }

  return jsonResponse({
    data: folders.map(folderToResponse),
    object: 'list',
    continuationToken: continuationToken,
  });
}

// GET /api/folders/:id
export async function handleGetFolder(_request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const folder = await storage.getFolderForUser(id, userId);

  // deep2760: invalid-name legacy folders are invisible here too,
  // matching the list/sync drop.
  if (!folder || folder.userId !== userId || !isValidEncString(folder.name)) {
    return errorResponse('Folder not found', 404);
  }

  return jsonResponse(folderToResponse(folder));
}

// deep3600: PascalCase Name is the same field as name (official
// clients send either spelling); both spellings at once must agree,
// never let one silently shadow the other.
function readFolderName(body: Record<string, unknown>): { name: unknown; conflict: boolean } {
  // deep120240 batchB + deep125040: a separator/case variant of
  // name (na-me, NAME, ...) beside or instead of name/Name was
  // silently ignored (a rename that no-oped); only an identical
  // echo is accepted, anything else conflicts like a differing
  // Name, before any rename budget or proof is spent.
  const canonical = Object.prototype.hasOwnProperty.call(body, 'name')
    ? body.name : body.Name;
  for (const key of Object.keys(body)) {
    if (key === 'name' || key === 'Name'
      || key.replace(/[-_]/g, '').toLowerCase() !== 'name') continue;
    const agree = body[key] === canonical
      || (typeof body[key] === 'string' && typeof canonical === 'string'
        && (body[key] as string).trim() === canonical.trim());
    if (!agree) return { name: canonical, conflict: true };
  }
  const hasName = Object.prototype.hasOwnProperty.call(body, 'name');
  const hasAlias = Object.prototype.hasOwnProperty.call(body, 'Name');
  if (hasName && hasAlias) {
    const agree = body.name === body.Name
      || (typeof body.name === 'string' && typeof body.Name === 'string'
        && body.name.trim() === body.Name.trim());
    return { name: body.name, conflict: !agree };
  }
  return { name: hasName ? body.name : body.Name, conflict: false };
}

const FOLDER_NAME_CONFLICT = 'Folder name must not be sent as both name and Name with different values';

// POST /api/folders
export async function handleCreateFolder(request: Request, env: Env, userId: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  // Entry stamp for the create predicate below (rotation guard).
  const createStamp = await ownerSecurityStamp(db, userId);

  let body: { name?: unknown; Name?: unknown };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Name is required', 400);
  }
  const { name: folderName, conflict: folderNameConflict } = readFolderName(body as Record<string, unknown>);
  if (folderNameConflict) {
    return errorResponse(FOLDER_NAME_CONFLICT, 400);
  }
  if (typeof folderName !== 'string' || !folderName.trim()) {
    return errorResponse('Name is required', 400);
  }
  // deep1080: folder names are EncStrings; plaintext must not land in
  // storage/sync/backups (same rule as cipher names).
  if (!isValidEncString(folderName.trim()) || !isCanonicalEncString(folderName.trim())) {
    return errorResponse('Folder name must be an encrypted string', 400);
  }
  if (folderName.trim().length > LIMITS.request.folderNameMaxLength) {
    return errorResponse(`Name must be ${LIMITS.request.folderNameMaxLength} characters or fewer`, 400);
  }

  const now = new Date().toISOString();
  const folder: Folder = {
    id: generateUUID(),
    userId: userId,
    name: folderName.trim(),
    createdAt: now,
    updatedAt: now,
  };

  const created = await createFolderWithRevision(db, folder, now, createStamp);
  if (!created.stored || !created.revisionDate) {
    return errorResponse('Folder could not be created', 409);
  }
  const revisionDate = created.revisionDate;
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyUserFolderCreate(env, {
    userId,
    folderId: folder.id,
    revisionDate,
    contextId: readActingDeviceIdentifier(request),
  });

  return jsonResponse(folderToResponse(folder), 200);
}

// PUT /api/folders/:id
export async function handleUpdateFolder(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const folder = await storage.getFolderForUser(id, userId);

  if (!folder || folder.userId !== userId) {
    return errorResponse('Folder not found', 404);
  }

  let body: { name?: unknown; Name?: unknown };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  const expectedUpdatedAt = folder.updatedAt;
  const { name: folderName, conflict: folderNameConflict } = readFolderName(body as Record<string, unknown>);
  if (folderNameConflict) {
    return errorResponse(FOLDER_NAME_CONFLICT, 400);
  }
  if (folderName !== undefined && (typeof folderName !== 'string' || !folderName.trim())) {
    return errorResponse('Name must be a nonempty string', 400);
  }
  // deep1320: no-op rename (absent or identical name) writes nothing
  // and does not bump the revision date.
  // deep14640: a no-op on a legacy folder whose stored name is not
  // an EncString answers 404 like get/list/sync (the folder is
  // invisible there) instead of echoing the plaintext name back.
  // Renaming to a valid EncString stays the repair path below.
  if (typeof folderName !== 'string' || folderName.trim() === folder.name) {
    if (!isValidEncString(folder.name)) {
      return errorResponse('Folder not found', 404);
    }
    return jsonResponse(folderToResponse(folder));
  }
  // deep43440 H2: a NEW name must be canonical; the no-op echo above
  // already returned for the stored name, so reads are not re-judged.
  if (folderName.trim() && (!isValidEncString(folderName.trim())
    || !isCanonicalEncString(folderName.trim()))) {
    return errorResponse('Folder name must be an encrypted string', 400);
  }
  if (folderName.trim().length > LIMITS.request.folderNameMaxLength) {
    return errorResponse(`Name must be ${LIMITS.request.folderNameMaxLength} characters or fewer`, 400);
  }
  // Volume budget (see FOLDER_RENAME_FREE_PER_HOUR): counted only
  // here, after every validation and the no-op check, so a refused
  // or echo rename never burns allowance. Limiter-store failure
  // falls open, as with the cipher/Send gates.
  const renameBudgetKey = `${userId}:cipher-overwrite`;
  const stepUpResult: TwoFactorStepUpResult = {};
  let bulkRename = false;
  let renameBucketKey: string | undefined;
  let renameAllowanceConsumed = false;
  try {
    const allowance = await new RateLimitService(db).consumeBudgetWithWindow(
      renameBudgetKey, FOLDER_RENAME_FREE_PER_HOUR, FOLDER_RENAME_WINDOW_SECONDS
    );
    bulkRename = !allowance.allowed;
    renameBucketKey = allowance.bucketKey;
    renameAllowanceConsumed = allowance.allowed;
  } catch {
    bulkRename = false;
  }
  if (bulkRename) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId,
      body as Record<string, unknown>,
      FOLDER_RENAME_WORDING, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
    // closeout3: the allowance clear is deferred until the rename
    // write lands (below); a failed CAS must not hand out a free
    // allowance block.
  }
  const refundRenameAllowance = async (): Promise<void> => {
    if (!renameAllowanceConsumed) return;
    renameAllowanceConsumed = false;
    await new RateLimitService(db).refundBudgetWithWindow(
      renameBudgetKey, FOLDER_RENAME_WINDOW_SECONDS, 1, renameBucketKey
    ).catch(() => undefined);
  };
  folder.name = folderName.trim();
  // Strictly newer than the version read: exact-match CAS below then
  // cannot pass on a same-ms race or resurrect a deleted folder.
  const parsedExpected = Date.parse(expectedUpdatedAt);
  folder.updatedAt = new Date(Math.max(Date.now(), Number.isFinite(parsedExpected) ? parsedExpected + 1 : 0)).toISOString();

  let renameStored: boolean;
  let revisionDate: string;
  try {
    const renamed = await renameFolderWithRevision(
      db, folder, expectedUpdatedAt, folder.updatedAt);
    renameStored = renamed.stored;
    revisionDate = renamed.revisionDate ?? folder.updatedAt;
  } catch (error) {
    // A throwing save burns no allowance, as with a failed CAS.
    await refundRenameAllowance();
    throw error;
  }
  if (!renameStored) {
    await refundRenameAllowance();
    const current = await storage.getFolderForUser(id, userId);
    return attachRotatedRecoveryCode(current
      ? errorResponse('The folder was changed by another request. Resync and try again.', 409)
      : errorResponse('Folder not found', 404), stepUpResult);
  }
  if (bulkRename) {
    try {
      await new RateLimitService(db).clearBudgetWithWindow(
        renameBudgetKey, FOLDER_RENAME_WINDOW_SECONDS, renameBucketKey
      );
    } catch {
      // Allowance stays exhausted; the next rename proves again.
    }
  }
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifyUserFolderUpdate(env, {
    userId,
    folderId: folder.id,
    revisionDate,
    contextId: readActingDeviceIdentifier(request),
  });

  return attachRotatedRecoveryCode(jsonResponse(folderToResponse(folder)), stepUpResult);
}

// DELETE /api/folders/:id
export async function handleDeleteFolder(request: Request, env: Env, userId: string, id: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const folder = await storage.getFolderForUser(id, userId);

  if (!folder || folder.userId !== userId) {
    return errorResponse('Folder not found', 404);
  }

  // Existence is checked first so a missing folder never burns a
  // one-time code. Official clients send no body on DELETE and are
  // refused with Web Vault guidance.
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId, await readOptionalJsonBody(request), FOLDER_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const { revisionDate, deletedCount } = await storage.deleteFolderAtomic(id, userId);
  // deep6000: cleared-only (folder already gone, cipher references
  // cleared, revision bumped) still needs the vault-sync wake-up;
  // the folder-delete event/audit stay deletion-only (deep2160).
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
  }
  if (deletedCount > 0 && revisionDate) {
    notifyUserFolderDelete(env, {
      userId,
      folderId: id,
      revisionDate,
      contextId: readActingDeviceIdentifier(request),
    });
    await writeFolderAudit(storage, request, userId, 'folder.delete', {
      id,
    });
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}

// deep120240 batchB: Ids beside ids must name the same set
// (see ciphers bulkIdsAliasConflict); a differing PascalCase
// list was silently ignored and the batch deleted the other set.
// deep122640 B2 + deep125040: separator/case variants of ids
// (i_ds, i-ds, I_DS, IDS, ...) take the same same-set check,
// before proof is spent.
function bulkIdsAliasConflict(body: unknown, ids: string[]): boolean {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const record = body as Record<string, unknown>;
  const idSet = new Set(ids);
  for (const key of Object.keys(record)) {
    if (key === 'ids'
      || key.replace(/[-_]/g, '').toLowerCase() !== 'ids') continue;
    const alias = parseBulkIds(record[key], 20000);
    if (!alias || alias.length !== ids.length) return true;
    if (alias.some((id) => !idSet.has(id))) return true;
  }
  return false;
}

// POST /api/folders/delete
export async function handleBulkDeleteFolders(request: Request, env: Env, userId: string): Promise<Response> {
  // deep31440: folder reads/writes anchor to the primary, like
  // sync/cipher update — a lagging replica handed back stale
  // folder lists and made rename CAS fail against a version the
  // client had just synced.
  const db = primaryConsistentDb(env.DB);
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: string[] };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // Higher cap than the chunked bulk ops: one proof covers the batch
  // and step-up codes are single-use, so this must not need chunking.
  const ids = parseBulkIds(body?.ids, 20000);
  if (!ids) {
    return errorResponse('ids must contain at most 20000 nonempty string IDs of up to 128 characters', 400);
  }
  if (bulkIdsAliasConflict(body, ids)) {
    return errorResponse('Conflicting values for ids', 400);
  }
  if (!ids.length) {
    return new Response(null, { status: 204 });
  }

  // Batched lookup (json_each chunks), never one query per id: the
  // 20000-id cap would otherwise fan out into 20000 D1 queries in a
  // single invocation before proof is even checked.
  const folders = await storage.getFoldersByIds(ids, userId);
  if (!folders.length) {
    // Nothing owned/existing to delete: a no-op never demands (or
    // burns) proof.
    return new Response(null, { status: 204 });
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId,
    body as Record<string, unknown>,
    FOLDER_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const { revisionDate, deletedCount } = await storage.bulkDeleteFolders(ids, userId);
  // deep6000: as single delete — a cleared-only bump still wakes
  // sync clients; per-folder events/audit need an actual deletion.
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
  }
  if (revisionDate && deletedCount > 0) {
    // Per-folder delete events are capped: a 20000-folder batch must
    // not fan out into 20000 notification calls in one invocation.
    // Past the cap the vault-sync event above already tells clients
    // to resync, which covers the remaining folders (deep360 #28).
    const MAX_FOLDER_DELETE_EVENTS = 100;
    for (const folder of folders.slice(0, MAX_FOLDER_DELETE_EVENTS)) {
      notifyUserFolderDelete(env, {
        userId,
        folderId: folder.id,
        revisionDate,
        contextId: readActingDeviceIdentifier(request),
      });
    }
    await writeFolderAudit(storage, request, userId, 'folder.delete.bulk', {
      count: deletedCount,
      requestedCount: ids.length,
    });
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 204 }), stepUpResult);
}
