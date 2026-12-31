import { Env, Attachment, Cipher } from '../types';
import { notifyUserCipherUpdate, notifyUserVaultSync } from '../durable/notifications-hub';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { enforceInstanceDailyLimit, refundInstanceDailyLimit } from '../services/ratelimit';
import { jsonResponse, errorResponse } from '../utils/response';
import { buildDirectUploadUrl, getSafeJwtSecret, parseDirectUploadPayload } from '../utils/direct-upload';
import { generateUUID } from '../utils/uuid';
import { sanitizeDownloadContentType } from '../utils/content-type';
import { contentDispositionAttachment } from '../utils/content-disposition';
import {
  createAttachmentUploadToken,
  createFileDownloadToken,
  fileTokenStampMatches,
  verifyAttachmentUploadToken,
  verifyFileDownloadToken,
} from '../utils/jwt';
import { cipherToResponse, formatAttachmentSizeName, isValidEncString, normalizeAttachmentSize } from './ciphers';
import { isCanonicalEncString } from '../utils/canonical-base64';
import { LIMITS } from '../config/limits';
import { readActingDeviceIdentifier } from '../utils/device';
import {
  BlobCleanupError,
  blobObjectExists,
  deleteBlobObject,
  getAttachmentObjectKey,
  getBlobObject,
  getBlobStorageKind,
  getBlobStorageMaxBytes,
  listBlobKeys,
  putBlobObject,
} from '../services/blob-store';
import { isRestoreQuiesceActive, readPendingPromotion } from '../services/backup-import';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { readOptionalJsonBody, verifySensitiveOperationProof } from '../services/sensitive-operation';
import { attachRotatedRecoveryCode, type TwoFactorStepUpResult } from '../services/two-factor-step-up';
import { parseBulkIds } from '../utils/bulk-ids';

function notifyVaultSyncForRequest(
  request: Request,
  env: Env,
  userId: string,
  revisionDate: string
): void {
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
}

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
}

// deep115440 batch11: file tokens bind a digest of the owner's
// security stamp at mint time (see jwt.ts); minting needs the
// current stamp, read with one narrow query.
async function ownerSecurityStamp(env: Env, userId: string): Promise<string | null> {
  if (typeof env.DB?.prepare !== 'function') return null;
  const row = await env.DB
    .prepare('SELECT security_stamp FROM users WHERE id = ? LIMIT 1')
    .bind(userId)
    .first<{ security_stamp: string | null }>()
    .catch(() => null);
  const stamp = String(row?.security_stamp || '').trim();
  return stamp || null;
}

function notifyCipherUpdateForRequest(
  request: Request,
  env: Env,
  cipher: Cipher,
  revisionDate: string
): void {
  notifyUserCipherUpdate(env, {
    userId: cipher.userId,
    cipherId: cipher.id,
    revisionDate,
    organizationId: normalizeOptionalId((cipher as any).organizationId ?? null),
    collectionIds: Array.isArray((cipher as any).collectionIds)
      ? (cipher as any).collectionIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
      : null,
    contextId: readActingDeviceIdentifier(request),
  });
}

async function writeAttachmentAudit(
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
    targetType: 'attachment',
    targetId: typeof metadata.id === 'string' ? metadata.id : null,
    metadata: {
      ...metadata,
      ...auditRequestMetadata(request),
    },
  });
}

// Format file size to human readable
function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} Bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

async function runWithConcurrency<T>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  if (items.length === 0) return;
  const limit = Math.max(1, concurrency);
  for (let index = 0; index < items.length; index += limit) {
    await Promise.all(items.slice(index, index + limit).map(worker));
  }
}

async function processAttachmentUpload(
  request: Request,
  env: Env,
  cipher: Cipher,
  attachment: Attachment,
  cipherId: string
): Promise<Response> {
  const maxFileSize = getBlobStorageMaxBytes(env, LIMITS.attachment.maxFileSizeBytes);
  // deep4080: refuse an already-uploaded/claimed attachment before
  // parseDirectUploadPayload buffers the whole multipart body; the
  // atomic claim after parsing remains the concurrency authority.
  const precheckPath = getAttachmentObjectKey(cipherId, attachment.id);
  const pendingRow = await env.DB
    .prepare('SELECT upload_pending FROM attachments WHERE id = ? AND cipher_id = ?')
    .bind(attachment.id, cipherId)
    .first<{ upload_pending: number | null }>()
    .catch(() => null);
  if (!pendingRow || Number(pendingRow.upload_pending) !== 1 || await blobObjectExists(env, precheckPath)) {
    return errorResponse('Attachment file has already been uploaded', 409);
  }
  const upload = await parseDirectUploadPayload(request, {
    expectedSize: Number(attachment.size) || 0,
    maxFileSize,
    tooLargeMessage: `File too large. Maximum size is ${Math.floor(maxFileSize / (1024 * 1024))}MB`,
  });
  if (upload instanceof Response) {
    return upload;
  }

  const path = getAttachmentObjectKey(cipherId, attachment.id);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Both upload routes consume the same D1 permit, even when a KV read is stale.
  if (await blobObjectExists(env, path) || !(await storage.claimAttachmentUpload(attachment, cipher.userId))) {
    return errorResponse('Attachment file has already been uploaded', 409);
  }

  const uploadReservation: { bucketKey?: string } = {};
  // deep5760: release must not depend on another call succeeding —
  // a stuck claim blocks retry until the reclaim sweep.
  const releaseClaim = () => storage.retryAttachmentUpload(attachment, cipher.userId).catch(() => undefined);
  const denied = await enforceInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation).catch(async error => {
    await releaseClaim();
    throw error;
  });
  if (denied) {
    await releaseClaim();
    return denied;
  }
  try {
    await putBlobObject(env, path, upload.body, {
      size: upload.size,
      contentType: upload.contentType,
      customMetadata: {
        cipherId,
        attachmentId: attachment.id,
      },
    });
  } catch (error) {
    if (error instanceof BlobCleanupError) {
      return errorResponse('Upload could not be confirmed. Start a new attachment upload.', 500);
    }
    // deep1200: retryable write failure — refund the daily upload
    // unit (a BlobCleanupError above may have left a partial blob,
    // so that unit stays spent).
    await Promise.allSettled([
      refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey),
      releaseClaim(),
    ]);
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('KV object too large')) {
      return errorResponse(`File too large. Maximum size is ${Math.floor(maxFileSize / (1024 * 1024))}MB`, 413);
    }
    return errorResponse('Attachment storage write failed', 500);
  }

  // Blob write succeeded: promote the claimed row to completed now instead
  // of leaving it claimed until the next backup export reconciles it.
  const completed = await storage.completeClaimedAttachmentUpload(attachment.id).catch(() => false);
  if (!completed) {
    // Upload-vs-delete race: the row (or its cipher) may have been
    // deleted while the blob write was in flight. Deleters remove the
    // row first and the blob second, so exactly one side can clean up:
    // if the row is already gone here, the deleter's blob delete may
    // have run before this put landed, and only this side can remove
    // the just-written blob — otherwise it is a permanent orphan no
    // row references. If the row still exists (already promoted by a
    // backup export, or still claimed), the blob is referenced and a
    // later delete will remove row-then-blob in order.
    let row: { cipher_id: string; upload_pending: number | null } | null;
    try {
      row = await env.DB
        .prepare('SELECT cipher_id, upload_pending FROM attachments WHERE id = ?')
        .bind(attachment.id)
        .first<{ cipher_id: string; upload_pending: number | null }>();
    } catch {
      // Cannot prove the row is gone: never delete a possibly-live
      // blob on a read error. The claimed row reconciles at export.
      return errorResponse('Attachment storage write could not be confirmed', 500);
    }
    if (row && row.cipher_id === cipherId && Number(row.upload_pending) !== 0) {
      // The blob landed but completion could not be confirmed (row
      // still claimed/pending): a 201 here told the client the
      // attachment was ready while sync/list hide it as incomplete.
      // Fail loudly; the claimed row reconciles at export/reclaim.
      return errorResponse('Attachment storage write could not be confirmed', 500);
    }
    if (!row || row.cipher_id !== cipherId) {
      await deleteBlobObject(env, path).catch((error) => {
        console.warn('Attachment upload could not remove blob of deleted row; orphan sweep will reconcile', {
          attachmentId: attachment.id,
          error: error instanceof Error ? error.message : String(error),
        });
      });
      await refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey);
      return errorResponse('Attachment not found', 404);
    }
  }

  // The metadata response already supplied the cipher revision used by the
  // client. Uploading the bytes completes that attachment without editing it.
  // deep31440: the blob is promoted; a revision-bump failure is
  // housekeeping and must not report the completed upload failed.
  const revisionDate = await storage.updateRevisionDate(cipher.userId)
    .catch((error) => {
      console.warn('Attachment upload completed but revision bump failed', {
        attachmentId: attachment.id,
        error: error instanceof Error ? error.message : String(error),
      });
      return null;
    });
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, cipher.userId, revisionDate);
    notifyCipherUpdateForRequest(request, env, cipher, revisionDate);
  }

  return new Response(null, { status: 201 });
}

// deep120240 batchB: PascalCase FileName/Key/FileSize beside
// the camelCase spellings were silently ignored on attachment
// create/metadata, so a differing second spelling lost without
// a word. Both spellings must agree (trimmed); a PascalCase
// value alone is the same field and is honored, like the
// embedded cipher attachment metadata. Separator/case variants
// (file_name, file-size, FILENAME, KEY, FILESIZE, ...) are
// unsupported unless they echo the canonical value exactly.
// Canonical camel/Pascal spellings are never matched as variants.
function attachmentMetadataAliasError(
  body: Record<string, unknown>
): string | null {
  const fields: Array<[string, string]> = [
    ['fileName', 'FileName'], ['key', 'Key'], ['fileSize', 'FileSize'],
  ];
  const agree = (a: unknown, b: unknown) => a === b
    || (typeof a === 'string' && typeof b === 'string'
      && a.trim() === b.trim());
  for (const [camel, pascal] of fields) {
    if (Object.prototype.hasOwnProperty.call(body, camel)
      && Object.prototype.hasOwnProperty.call(body, pascal)
      && !agree(body[camel], body[pascal])) {
      return `Conflicting values for ${camel}`;
    }
    const canonical = Object.prototype.hasOwnProperty.call(body, camel)
      ? body[camel] : body[pascal];
    for (const key of Object.keys(body)) {
      if (key === camel || key === pascal
        || key.replace(/[-_]/g, '').toLowerCase()
          !== camel.replace(/[-_]/g, '').toLowerCase()) continue;
      if (!agree(body[key], canonical)) {
        return `Unsupported field: ${key}`;
      }
    }
  }
  return null;
}

function attachmentAliasedValue(
  body: Record<string, unknown>, camel: string, pascal: string
): unknown {
  return Object.prototype.hasOwnProperty.call(body, camel)
    ? body[camel] : body[pascal];
}

// deep120240 batchB: Ids beside ids must name the same set
// (see ciphers bulkIdsAliasConflict).
// deep122640 B2 + deep125040: separator/case variants of ids
// (i_ds, i-ds, I_DS, IDS, ...) take the same same-set check,
// before proof is spent.
function bulkIdsAliasConflict(
  body: Record<string, unknown>, ids: string[], maxIds: number
): boolean {
  const idSet = new Set(ids);
  for (const key of Object.keys(body)) {
    if (key === 'ids'
      || key.replace(/[-_]/g, '').toLowerCase() !== 'ids') continue;
    const alias = parseBulkIds(body[key], maxIds);
    if (!alias || alias.length !== ids.length) return true;
    if (alias.some((id) => !idSet.has(id))) return true;
  }
  return false;
}

// POST /api/ciphers/{cipherId}/attachment/v2
// Creates attachment metadata and returns upload URL
export async function handleCreateAttachment(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string
): Promise<Response> {
  // deep43440 B1: anchor to the D1 primary at entry, like
  // folders/sync — a lagging replica handed back stale rows
  // and made CAS/budget reads disagree with the write. The
  // rebound env carries the session into every helper below.
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Entry stamp for the create predicate + upload token below
  // (rotation guard): captured before validation so a rotation
  // committing mid-create is refused by the INSERT predicate
  // instead of the late read adopting the new stamp for a row
  // wrapped under the old user key. The null check stays at the
  // fail-before-creating gate below (400s still win over 500).
  const securityStamp = await ownerSecurityStamp(env, userId);

  // Verify cipher exists and belongs to user
  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  let body: {
    fileName?: string;
    key?: string;
    fileSize?: number;
  } & Record<string, unknown>;

  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  const createAliasError = attachmentMetadataAliasError(body);
  if (createAliasError) return errorResponse(createAliasError, 400);
  const createFileName = attachmentAliasedValue(body, 'fileName', 'FileName');
  const createKey = attachmentAliasedValue(body, 'key', 'Key');
  if (typeof createFileName !== 'string' || !createFileName
    || typeof createKey !== 'string' || !createKey) {
    return errorResponse('fileName and key are required', 400);
  }
  // Attachment metadata is client-encrypted; a plaintext fileName or key
  // must never reach storage (it was previously stored and only masked
  // out of cipher responses).
  if (!isValidEncString(createFileName) || !isCanonicalEncString(createFileName.trim())
    || createFileName.trim().length > LIMITS.request.attachmentFileNameMaxLength) {
    return errorResponse(`fileName must be an encrypted string up to ${LIMITS.request.attachmentFileNameMaxLength} characters`, 400);
  }
  if (!isValidEncString(createKey) || !isCanonicalEncString(createKey.trim())
    || createKey.trim().length > LIMITS.request.attachmentKeyMaxLength) {
    return errorResponse(`key must be an encrypted string up to ${LIMITS.request.attachmentKeyMaxLength} characters`, 400);
  }

  // deep13440: fileSize must be explicit — a missing/0/string
  // value used to default to a 0-byte metadata row the upload
  // could never honestly complete.
  const fileSize = attachmentAliasedValue(body, 'fileSize', 'FileSize');
  const maxFileSize = getBlobStorageMaxBytes(env, LIMITS.attachment.maxFileSizeBytes);
  if (typeof fileSize !== 'number' || !Number.isSafeInteger(fileSize)
    || fileSize <= 0 || fileSize > maxFileSize) {
    return errorResponse('Invalid attachment file size or file exceeds storage limit', 400);
  }
  // deep1440: trashed ciphers take no new attachments, and with no
  // blob backend configured the upload could never land — fail
  // before creating a stranded metadata row.
  if (cipher.deletedAt) {
    return errorResponse('Cannot add attachments to a deleted cipher. Restore it first.', 400);
  }
  if (!getBlobStorageKind(env)) {
    return errorResponse('Attachment storage is not configured', 500);
  }
  // Fail before creating the row: without a usable JWT secret no
  // upload token can be minted, and a stranded metadata row would
  // count against the attachment limit with no way to upload.
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }
  if (!securityStamp) {
    return errorResponse('Server configuration error', 500);
  }
  const attachmentId = generateUUID();

  // Create attachment metadata
  const attachment: Attachment = {
    id: attachmentId,
    cipherId: cipherId,
    fileName: createFileName.trim(),
    size: fileSize,
    sizeName: formatSize(fileSize),
    key: createKey.trim(),
  };

  // deep31440: pre-sign the upload token BEFORE creating the row,
  // so a signing failure cannot strand a metadata row the client
  // was told failed to create.
  const uploadToken = await createAttachmentUploadToken(userId, cipherId, attachmentId, jwtSecret, securityStamp);
  // Pre-bump the revision BEFORE the INSERT (import precedent):
  // a user-key rotation whose snapshot/id-set precheck ran before
  // this create must fail its in-batch revision guard instead of
  // committing a transform set that excludes this row (it would
  // stay wrapped under the old user key). The stamp predicate in
  // createAttachmentForUpload covers the other order (rotation
  // commits first); the post-create bump below stays.
  await storage.updateRevisionDate(userId);
  if (!await storage.createAttachmentForUpload(
    attachment, userId, LIMITS.request.cipherMaxAttachments, securityStamp)) {
    // A stamp that moved since entry means the predicate refused
    // an old-key row after a rotation/password change: that is a
    // 409 sync-and-retry, not the cipher/limit 404.
    if (await ownerSecurityStamp(env, userId) !== securityStamp) {
      return errorResponse(
        'Vault changed during attachment creation; sync and retry', 409);
    }
    return errorResponse('Cipher not found or attachment limit reached', 404);
  }

  // Update cipher revision date. deep31440: the row exists; bump
  // and read-back failures are housekeeping, never a fake create
  // failure (the client would retry and duplicate the row).
  const revisionInfo = await storage.updateCipherRevisionDate(cipherId)
    .catch((error) => {
      console.warn('Attachment created but revision bump failed', {
        attachmentId,
        error: error instanceof Error ? error.message : String(error),
      });
      return null;
    });
  if (revisionInfo) {
    notifyVaultSyncForRequest(request, env, revisionInfo.userId, revisionInfo.revisionDate);
    notifyCipherUpdateForRequest(request, env, cipher, revisionInfo.revisionDate);
  }

  // Get updated cipher for response. deep19440: completed rows plus
  // the just-created pending one only — other pending/claimed
  // uploads stay hidden like everywhere else (deep6240).
  const updatedCipher = await storage.getCipherForUser(cipherId, userId)
    .catch(() => null);
  const attachments = await storage.getAttachmentsByCipher(cipherId, { completedOnly: true })
    .catch(() => [] as Attachment[]);
  if (!attachments.some((row) => row.id === attachmentId)) attachments.push(attachment);

  return jsonResponse({
    object: 'attachment-fileUpload',
    attachmentId: attachmentId,
    url: buildDirectUploadUrl(request, `/api/ciphers/${cipherId}/attachment/${attachmentId}`, uploadToken),
    fileUploadType: 1,
    cipherResponse: cipherToResponse(updatedCipher ?? cipher, attachments),
  });
}

// POST /api/ciphers/{cipherId}/attachment/{attachmentId}
// Upload attachment file content
export async function handleUploadAttachment(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  // Verify cipher exists and belongs to user
  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  if (cipher.deletedAt) {
    return errorResponse('Cannot upload attachments to a deleted cipher. Restore it first.', 400);
  }
  // Verify attachment exists
  const attachment = await storage.getAttachmentForUser(attachmentId, userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }

  return processAttachmentUpload(request, env, cipher, attachment, cipherId);
}


// GET /api/ciphers/{cipherId}/attachment/{attachmentId}/renew
// Reissue an upload token for a still-pending attachment (official
// renew-file-upload-url): the original token may have expired before
// the client finished uploading. Only a pending row with no blob yet
// may renew — a claimed/completed upload must never get a fresh token
// that could overwrite the stored file.
export async function handleRenewAttachmentUpload(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  if (cipher.deletedAt) {
    return errorResponse('Cannot upload attachments to a deleted cipher. Restore it first.', 400);
  }
  const attachment = await storage.getAttachmentForUser(attachmentId, userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }
  if (!getBlobStorageKind(env)) {
    return errorResponse('Attachment storage is not configured', 500);
  }
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }
  const pendingRow = await env.DB
    .prepare('SELECT upload_pending FROM attachments WHERE id = ? AND cipher_id = ?')
    .bind(attachmentId, cipherId)
    .first<{ upload_pending: number | null }>()
    .catch(() => null);
  if (!pendingRow || Number(pendingRow.upload_pending) !== 1
    || await blobObjectExists(env, getAttachmentObjectKey(cipherId, attachmentId))) {
    return errorResponse('Attachment file has already been uploaded', 409);
  }
  const securityStamp = await ownerSecurityStamp(env, userId);
  if (!securityStamp) {
    return errorResponse('Server configuration error', 500);
  }
  const uploadToken = await createAttachmentUploadToken(userId, cipherId, attachmentId, jwtSecret, securityStamp);
  return jsonResponse({
    object: 'attachment-fileUpload',
    attachmentId,
    url: buildDirectUploadUrl(request, `/api/ciphers/${cipherId}/attachment/${attachmentId}`, uploadToken),
    fileUploadType: 1,
  });
}

export async function handlePublicUploadAttachment(
  request: Request,
  env: Env,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }

  const token = new URL(request.url).searchParams.get('token');
  if (!token) {
    return errorResponse('Token required', 401);
  }

  const claims = await verifyAttachmentUploadToken(token, jwtSecret);
  if (!claims) {
    return errorResponse('Invalid or expired token', 401);
  }
  if (claims.cipherId !== cipherId || claims.attachmentId !== attachmentId) {
    return errorResponse('Token mismatch', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(cipherId, claims.userId);
  if (!cipher || cipher.userId !== claims.userId) {
    return errorResponse('Cipher not found', 404);
  }

  if (cipher.deletedAt) {
    return errorResponse('Cannot upload attachments to a deleted cipher. Restore it first.', 400);
  }
  // deep2280: banned owners' pre-issued file tokens stop working.
  const ownerRow = await env.DB.prepare('SELECT status, security_stamp FROM users WHERE id = ? LIMIT 1').bind(claims.userId).first<{ status: string | null; security_stamp: string | null }>().catch(() => null);
  if (ownerRow?.status !== 'active') return errorResponse('Cipher not found', 404);
  // deep115440 batch11: a stamp rotation since minting kills the token.
  if (!await fileTokenStampMatches(claims.stampDigest, jwtSecret, ownerRow.security_stamp)) {
    return errorResponse('Invalid or expired token', 401);
  }
  const attachment = await storage.getAttachmentForUser(attachmentId, claims.userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }

  return processAttachmentUpload(request, env, cipher, attachment, cipherId);
}

// GET /api/ciphers/{cipherId}/attachment/{attachmentId}
// Get attachment download info
export async function handleGetAttachment(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  // Verify cipher exists and belongs to user
  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  // Verify attachment exists
  const attachment = await storage.getAttachmentForUser(attachmentId, userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }
  // deep3840: the attachments table is authoritative; legacy
  // embedded metadata in the cipher JSON must not override the
  // DB row's fileName/key here either (see cipherToResponse).
  const responseAttachment = attachment;
  // Trashed cipher: public download refuses it, so minting a token
  // here would only hand out a dead ticket.
  if (cipher.deletedAt) {
    return errorResponse('Attachment not found', 404);
  }

  // deep6240: a still-pending/claimed upload has no completed blob
  // to download, so never mint a download token for it (the token
  // would only 404 at the public endpoint, and a claimed row's
  // unconfirmed blob must not become downloadable early). Legacy
  // rows whose fileName is not an EncString are likewise not
  // echoed back: sync already filters them out (formatAttachments),
  // and returning the stored plaintext here would leak it verbatim.
  const pendingRow = await env.DB
    .prepare('SELECT upload_pending FROM attachments WHERE id = ? AND cipher_id = ?')
    .bind(attachmentId, cipherId)
    .first<{ upload_pending: number | null }>()
    .catch(() => null);
  if (!pendingRow || Number(pendingRow.upload_pending) !== 0
    || !isValidEncString(responseAttachment.fileName)) {
    return errorResponse('Attachment not found', 404);
  }

  // Generate short-lived download token (never with a raw/unsafe secret)
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }
  const securityStamp = await ownerSecurityStamp(env, userId);
  if (!securityStamp) {
    return errorResponse('Server configuration error', 500);
  }
  const token = await createFileDownloadToken(cipherId, attachmentId, jwtSecret, securityStamp);
  
  // Generate download URL with token
  const url = new URL(request.url);
  const downloadUrl = `${url.origin}/api/attachments/${cipherId}/${attachmentId}?token=${token}`;

  return jsonResponse({
    object: 'attachment',
    id: responseAttachment.id,
    url: downloadUrl,
    fileName: responseAttachment.fileName.trim(),
    // deep6240: a legacy plaintext key is never echoed (sync maps
    // it to null the same way, see formatAttachments).
    key: isValidEncString(responseAttachment.key) ? responseAttachment.key.trim() : null,
    // deep2160: recomputed size/sizeName (see formatAttachments).
    size: String(normalizeAttachmentSize(responseAttachment.size)),
    sizeName: formatAttachmentSizeName(responseAttachment.size),
  });
}

const ATTACHMENT_METADATA_WORDING = {
  action: 'Changing an attachment file name or key',
  webVaultHint: 'repair attachment metadata',
};

// PUT /api/ciphers/{cipherId}/attachment/{attachmentId}/metadata
// 修正旧附件的加密元数据，供官方客户端按当前 Bitwarden 契约解密。
// Rewriting an existing attachment's encrypted fileName/key is a
// destructive-class change: a stolen session could point the recorded
// key at garbage and make the stored blob undecryptable, so an actual
// change takes master-password + step-up proof. Echoing the stored
// values back unchanged stays session-only.
export async function handleUpdateAttachmentMetadata(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }

  if (cipher.deletedAt) {
    return errorResponse('Cannot edit attachments of a deleted cipher. Restore it first.', 400);
  }
  const attachment = await storage.getAttachmentForUser(attachmentId, userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }
  const expected = { fileName: attachment.fileName, sizeName: attachment.sizeName, key: attachment.key };

  let body: { fileName?: string | null; key?: string | null } & Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  const metadataAliasError = attachmentMetadataAliasError(body);
  if (metadataAliasError) return errorResponse(metadataAliasError, 400);
  const hasFileName = Object.prototype.hasOwnProperty.call(body, 'fileName')
    || Object.prototype.hasOwnProperty.call(body, 'FileName');
  const hasKey = Object.prototype.hasOwnProperty.call(body, 'key')
    || Object.prototype.hasOwnProperty.call(body, 'Key');
  if (!hasFileName && !hasKey) {
    return errorResponse('No metadata fields supplied', 400);
  }

  // Validate everything before the proof check so an invalid request
  // never burns a one-time step-up code.
  if (hasFileName) {
    const fileName = String(
      attachmentAliasedValue(body, 'fileName', 'FileName') || '').trim();
    if (!fileName) return errorResponse('fileName is required', 400);
    if (!isValidEncString(fileName)
      || (!isCanonicalEncString(fileName) && fileName !== String(expected.fileName || '').trim())
      || fileName.length > LIMITS.request.attachmentFileNameMaxLength) {
      return errorResponse(`fileName must be an encrypted string up to ${LIMITS.request.attachmentFileNameMaxLength} characters`, 400);
    }
    attachment.fileName = fileName;
  }
  if (hasKey) {
    const rawKey = attachmentAliasedValue(body, 'key', 'Key');
    const key = rawKey == null ? null : String(rawKey || '').trim();
    if (key && (!isValidEncString(key)
      || (!isCanonicalEncString(key) && key !== String(expected.key || '').trim())
      || key.length > LIMITS.request.attachmentKeyMaxLength)) {
      return errorResponse(`key must be an encrypted string up to ${LIMITS.request.attachmentKeyMaxLength} characters`, 400);
    }
    attachment.key = key || null;
  }

  const metadataChanged =
    attachment.fileName !== String(expected.fileName || '').trim()
    || (attachment.key || null) !== (String(expected.key || '').trim() || null);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (metadataChanged) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, body, ATTACHMENT_METADATA_WORDING, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  // deep1560: echoing the stored values back unchanged writes
  // nothing and does not bump the cipher revision.
  if (metadataChanged
    && !(await storage.saveAttachment(attachment, { mustExist: true, userId, expected }))) {
    const current = await storage.getAttachmentForUser(attachmentId, userId);
    return attachRotatedRecoveryCode(current && current.cipherId === cipherId
      ? errorResponse('The attachment was changed by another request. Resync and try again.', 409)
      : errorResponse('Attachment not found', 404), stepUpResult);
  }
  const revisionInfo = metadataChanged
    ? await storage.updateCipherRevisionDate(cipherId)
    : null;
  if (revisionInfo) {
    notifyVaultSyncForRequest(request, env, revisionInfo.userId, revisionInfo.revisionDate);
    notifyCipherUpdateForRequest(request, env, cipher, revisionInfo.revisionDate);
  }

  return attachRotatedRecoveryCode(jsonResponse({
    object: 'attachment',
    id: attachment.id,
    // deep6240: when only one field was supplied, the other may
    // still be legacy plaintext in storage — never echo it back.
    fileName: isValidEncString(attachment.fileName) ? attachment.fileName.trim() : null,
    key: isValidEncString(attachment.key) ? attachment.key.trim() : null,
    size: String(normalizeAttachmentSize(attachment.size)),
    sizeName: formatAttachmentSizeName(attachment.size),
  }), stepUpResult);
}

// GET /api/attachments/{cipherId}/{attachmentId}?token=xxx
// Public download endpoint (uses token for auth instead of header)
export async function handlePublicDownloadAttachment(
  request: Request,
  env: Env,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const secret = getSafeJwtSecret(env);
  if (!secret) return errorResponse('Server configuration error', 500);

  const url = new URL(request.url);
  const token = url.searchParams.get('token');

  if (!token) {
    return errorResponse('Token required', 401);
  }

  // Verify token
  const claims = await verifyFileDownloadToken(token, secret);
  if (!claims) {
    return errorResponse('Invalid or expired token', 401);
  }

  // Verify token matches request
  if (claims.cipherId !== cipherId || claims.attachmentId !== attachmentId) {
    return errorResponse('Token mismatch', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  // Verify attachment exists
  const attachment = await storage.getAttachment(attachmentId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }
  // deep15840: a still-pending/claimed upload has no completed
  // blob to serve; refuse before fetching the blob or consuming
  // the single-use token, so finishing the upload leaves the
  // ticket still usable.
  const pendingRow = await env.DB
    .prepare('SELECT upload_pending FROM attachments WHERE id = ? AND cipher_id = ?')
    .bind(attachmentId, cipherId)
    .first<{ upload_pending: number | null }>()
    .catch(() => null);
  if (!pendingRow || Number(pendingRow.upload_pending ?? 0) !== 0) {
    return errorResponse('Attachment not found', 404);
  }
  const cipherRow = await storage.getCipher(cipherId).catch(() => null);
  // deep3840: a trashed cipher's attachments do not download.
  // Check before fetching the blob or consuming the single-use
  // token, so restoring the item leaves the ticket still usable.
  if (cipherRow?.deletedAt) return errorResponse('Attachment not found', 404);
  const dlOwner = cipherRow ? await env.DB.prepare('SELECT status, security_stamp FROM users WHERE id = ? LIMIT 1').bind(cipherRow.userId).first<{ status: string | null; security_stamp: string | null }>().catch(() => null) : null;
  if (dlOwner?.status !== 'active') return errorResponse('Attachment not found', 404);
  // deep115440 batch11: stamp rotation since minting kills the
  // token; checked before the blob fetch / single-use consume.
  if (!await fileTokenStampMatches(claims.stampDigest, secret, dlOwner.security_stamp)) {
    return errorResponse('Invalid or expired token', 401);
  }

  const path = getAttachmentObjectKey(cipherId, attachmentId);
  // deep4080: a spent token is refused before fetching the blob.
  if (await storage.isAttachmentDownloadTokenUsed(claims.jti)) {
    return errorResponse('Invalid or expired token', 401);
  }
  // Fetch the blob before consuming the single-use token: a missing
  // blob must not burn the recipient's only download.
  const object = await getBlobObject(env, path);
  if (!object) {
    return errorResponse('Attachment file not found', 404);
  }
  // deep31440: validate body + size against the metadata BEFORE
  // consuming the single-use token — a swapped/truncated blob or a
  // body-less object must not burn the recipient's only download.
  if (!object.body || object.size !== normalizeAttachmentSize(attachment.size)) {
    await object.body?.cancel().catch(() => undefined);
    return errorResponse('Attachment file not found', 404);
  }
  const firstUse = await storage.consumeAttachmentDownloadToken(claims.jti, claims.exp);
  if (!firstUse) {
    await object.body?.cancel().catch(() => undefined);
    return errorResponse('Invalid or expired token', 401);
  }

  return new Response(object.body, {
    headers: {
      'Content-Type': sanitizeDownloadContentType(object.contentType),
      'Content-Length': String(object.size),
      // Stored fileName is an EncString; never serve the ciphertext
      // as the download file name.
      'Content-Disposition': contentDispositionAttachment(
        isValidEncString(attachment.fileName) ? null : attachment.fileName, 'attachment'),
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

const ATTACHMENT_DELETE_WORDING = {
  action: 'Attachment deletion',
  webVaultHint: 'delete attachments',
};

// deep25440: a legacy row whose cipher/attachment id is not a
// legal blob-key segment makes getAttachmentObjectKey throw —
// evaluated before .catch() it aborted the whole bulk/deleteAll/
// reclaim batch and stranded every later row. The row delete is
// the authoritative half: an unaddressable blob is skipped (orphan
// reconciliation owns any bytes), never a reason to keep the row
// or block its siblings. Returns false when the blob was not
// deleted (illegal key segment or storage failure).
async function tryDeleteAttachmentBlob(
  env: Env,
  cipherId: string,
  attachmentId: string
): Promise<boolean> {
  try {
    await deleteBlobObject(env, getAttachmentObjectKey(cipherId, attachmentId));
    return true;
  } catch {
    return false;
  }
}

// Row first, blob second: if the row delete fails the attachment is
// still fully intact and the delete can be retried; the reverse order
// could strand a live row whose blob is already gone. A blob failure
// after the row is gone only orphans bytes for storage cleanup.
async function deleteAttachmentRowsThenBlobs(
  env: Env,
  storage: StorageService,
  cipherId: string,
  attachmentIds: string[]
): Promise<void> {
  await storage.bulkDeleteAttachmentsByIds(attachmentIds);
  let failures = 0;
  await runWithConcurrency(attachmentIds, LIMITS.performance.attachmentDeleteConcurrency, async (attachmentId) => {
    if (!await tryDeleteAttachmentBlob(env, cipherId, attachmentId)) {
      failures += 1;
    }
  });
  if (failures) {
    console.warn(`Attachment delete left ${failures} orphaned blob(s)`);
  }
}

async function finishAttachmentDelete(
  request: Request,
  env: Env,
  storage: StorageService,
  cipher: Cipher,
  cipherId: string,
  deleted: Attachment[],
  stepUpResult: TwoFactorStepUpResult,
  pendingIds?: ReadonlySet<string>
): Promise<Response> {
  // deep31440: rows/blobs are already deleted; bump/audit/read-back
  // failures are housekeeping and must not mask the completed
  // delete as a failure. Audit is still attempted (see below).
  const revisionInfo = await storage.updateCipherRevisionDate(cipherId)
    .catch((error) => {
      console.warn('Attachment deleted but revision bump failed', {
        cipherId,
        error: error instanceof Error ? error.message : String(error),
      });
      return null;
    });
  if (revisionInfo) {
    notifyVaultSyncForRequest(request, env, revisionInfo.userId, revisionInfo.revisionDate);
    notifyCipherUpdateForRequest(request, env, cipher, revisionInfo.revisionDate);
  }
  // deep120240: completed attachments keep one audit row each;
  // still-pending rollbacks (nothing was stored) merge into a
  // single count row, so one bulk request cannot mint an audit row
  // per churned pending row. Proof and delete budgets are unchanged.
  const pendingDeleted = deleted.filter((attachment) => pendingIds?.has(attachment.id));
  for (const attachment of deleted) {
    if (pendingIds?.has(attachment.id)) continue;
    await writeAttachmentAudit(
      storage, request, revisionInfo?.userId ?? cipher.userId, 'attachment.delete', {
        id: attachment.id,
        cipherId,
        size: attachment.size,
      }).catch((error) => {
        console.warn('Attachment deleted but audit write failed', {
          attachmentId: attachment.id,
          error: error instanceof Error ? error.message : String(error),
        });
      });
  }
  if (pendingDeleted.length) {
    await writeAttachmentAudit(
      storage, request, revisionInfo?.userId ?? cipher.userId, 'attachment.delete', {
        cipherId,
        count: pendingDeleted.length,
        // 'pending' is not an audit-metadata whitelist key;
        // status carries the same marker through sanitizeMetadata.
        status: 'pending',
      }).catch((error) => {
        console.warn('Pending attachments deleted but audit write failed', {
          count: pendingDeleted.length,
          error: error instanceof Error ? error.message : String(error),
        });
      });
  }
  const updatedCipher = await storage.getCipherForUser(cipherId, cipher.userId)
    .catch(() => null);
  // deep19440: completed only, like sync/cipher reads — a pending
  // or claimed upload must not surface in the delete response.
  const attachments = await storage.getAttachmentsByCipher(cipherId, { completedOnly: true })
    .catch(() => [] as Attachment[]);
  // The cipher may have been permanently deleted concurrently; the
  // attachment deletion still succeeded, so report it with a null
  // cipher instead of 500ing on the missing row.
  const cipherResponse = updatedCipher ? cipherToResponse(updatedCipher, attachments) : null;
  return attachRotatedRecoveryCode(jsonResponse({
    cipher: cipherResponse,
    object: 'deleteAttachment',
  }), stepUpResult);
}

// DELETE /api/ciphers/{cipherId}/attachment/{attachmentId}
// Deleting a completed attachment is irreversible and takes
// master-password + step-up proof (official clients are refused with
// Web Vault guidance). Rolling back a still-pending upload (metadata
// created, bytes never claimed) needs no proof: nothing was stored yet.
export async function handleDeleteAttachment(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string,
  attachmentId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  const attachment = await storage.getAttachmentForUser(attachmentId, userId);
  if (!attachment || attachment.cipherId !== cipherId) {
    return errorResponse('Attachment not found', 404);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  const pendingDeleted = await storage.deletePendingAttachmentForUser(attachmentId, userId);
  if (!pendingDeleted) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, await readOptionalJsonBody(request), ATTACHMENT_DELETE_WORDING, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
    await deleteAttachmentRowsThenBlobs(env, storage, cipherId, [attachmentId]);
  } else {
    // Pending rollback: row already gone; clear any stray blob.
    await tryDeleteAttachmentBlob(env, cipherId, attachmentId);
  }
  return finishAttachmentDelete(
    request, env, storage, cipher, cipherId, [attachment], stepUpResult,
    pendingDeleted ? new Set([attachmentId]) : undefined
  );
}

// POST /api/ciphers/{cipherId}/attachments/delete
// Bulk form for the Web Vault edit flow: removing several attachments in
// one save takes one proof (step-up codes are single-use), not one per
// attachment. All ids must belong to this cipher before proof is checked,
// so an invalid batch never burns a code.
export async function handleBulkDeleteAttachments(
  request: Request,
  env: Env,
  userId: string,
  cipherId: string
): Promise<Response> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const cipher = await storage.getCipherForUser(cipherId, userId);
  if (!cipher || cipher.userId !== userId) {
    return errorResponse('Cipher not found', 404);
  }
  const body = await readOptionalJsonBody(request);
  const ids = parseBulkIds(body.ids, LIMITS.request.cipherMaxAttachments);
  if (!ids || !ids.length) {
    return errorResponse(`ids must contain 1 to ${LIMITS.request.cipherMaxAttachments} nonempty string IDs of up to 128 characters`, 400);
  }
  if (bulkIdsAliasConflict(body, ids, LIMITS.request.cipherMaxAttachments)) {
    return errorResponse('Conflicting values for ids', 400);
  }
  const current = await storage.getAttachmentsByCipher(cipherId);
  const byId = new Map(current.map((attachment) => [attachment.id, attachment]));
  const targets = ids.map((id) => byId.get(id));
  if (targets.some((attachment) => !attachment)) {
    return errorResponse('Attachment not found', 404);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  // deep1440: rolling back still-pending uploads needs no proof
  // (same as single delete); only completed attachments in the batch
  // take proof. Pending rows removed here stay removed even if the
  // proof for the rest is refused — nothing was stored for them.
  const remaining: string[] = [];
  const pendingIds = new Set<string>();
  for (const id of ids) {
    if (!await storage.deletePendingAttachmentForUser(id, userId)) remaining.push(id);
    else {
      pendingIds.add(id);
      await tryDeleteAttachmentBlob(env, cipherId, id);
    }
  }
  if (remaining.length) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, body, ATTACHMENT_DELETE_WORDING, stepUpResult
    );
    if (denied) {
      // deep2160: pending rows already deleted above are a real
      // change even when proof for the rest is refused — bump the
      // revision so clients do not keep syncing the removed rows.
      if (pendingIds.size > 0) {
        const revisionInfo = await storage.updateCipherRevisionDate(cipherId).catch(() => null);
        if (revisionInfo) {
          notifyVaultSyncForRequest(request, env, revisionInfo.userId, revisionInfo.revisionDate);
          notifyCipherUpdateForRequest(request, env, cipher, revisionInfo.revisionDate);
        }
      }
      return attachRotatedRecoveryCode(denied, stepUpResult);
    }
    await deleteAttachmentRowsThenBlobs(env, storage, cipherId, remaining);
  }
  return finishAttachmentDelete(
    request, env, storage, cipher, cipherId, targets as Attachment[], stepUpResult, pendingIds
  );
}

// Delete all attachments for a cipher (used when deleting cipher)
export async function deleteAllAttachmentsForCipher(
  env: Env,
  cipherId: string
): Promise<void> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  await deleteAllAttachmentsForCiphers(env, [cipherId]);
}

export async function deleteAllAttachmentsForCiphers(
  env: Env,
  cipherIds: string[]
): Promise<void> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const attachmentsByCipher = await storage.getAttachmentsByCipherIds(cipherIds);
  const attachments = Array.from(attachmentsByCipher.entries()).flatMap(([ownedCipherId, items]) =>
    items.map((attachment) => ({ attachment, cipherId: ownedCipherId }))
  );
  if (!attachments.length) return;

  // Rows first, then blobs (see deleteAttachmentRowsThenBlobs).
  await storage.bulkDeleteAttachmentsByIds(attachments.map(({ attachment }) => attachment.id));
  await runWithConcurrency(attachments, LIMITS.performance.attachmentDeleteConcurrency, async ({ attachment, cipherId }) => {
    await tryDeleteAttachmentBlob(env, cipherId, attachment.id);
  });
}

// ---------------------------------------------------------------------------
// Orphaned attachment-blob reconciliation (cron).
//
// Blob deletes are best-effort at delete time (a storage failure after
// the row is gone only warns, and the row's quota reservation is
// already released), and pre-fix upload/delete races could strand
// blobs no row references. This sweep lists the primary blob backend
// in bounded pages (cursor persisted in config so successive cron
// ticks walk the whole keyspace), and deletes keys no row references:
// two-segment `<cipherId>/<attachmentId>` attachment keys, Send files
// (`sends/<sendId>/<fileId>`, deep600 #9), and restore staging keys
// (`restore-staging/<token>/<liveKey>`) that no pending-promotion
// record names. Staging keys get a much longer age gate: they are
// the manual recovery source when a promotion failed without a
// usable record, so they are only reclaimed after a week.
//
// Safety (deep360 MH1): pointing a fresh/empty D1 at an old KV/R2
// namespace makes every stored blob look orphaned, and the sweep must
// not bulk-delete a previous vault's attachments. Therefore:
// - setup incomplete (no registered admin / no users) deletes nothing;
// - an empty vault (no ciphers, no attachment rows) with candidate
//   blobs is treated as a mismatched backend pairing, not cleanup;
// - every candidate needs an age proof: R2 upload time at least an
//   hour old, or — KV listings carry no upload time — a first sighting
//   recorded by an earlier sweep at least an hour ago (two-phase);
// - a restore promotion runs under the quiesce (cron skips, and the
//   sweep re-checks before each delete).
const ORPHAN_SWEEP_CURSOR_KEY = 'maintenance.attachment-orphan-sweep.v1';
const ORPHAN_SWEEP_FIRST_SEEN_KEY = 'maintenance.attachment-orphan-first-seen.v1';
const ORPHAN_SWEEP_MAX_KEYS_PER_RUN = 1000;
const ORPHAN_SWEEP_MAX_DELETES_PER_RUN = 100;
const ORPHAN_SWEEP_MIN_AGE_MS = 60 * 60 * 1000;
const ORPHAN_STAGING_MIN_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const ORPHAN_FIRST_SEEN_MAX_ENTRIES = 5000;
// Longer than the staging age gate so a KV staging key's first
// sighting is not pruned before it can become age-proven.
const ORPHAN_FIRST_SEEN_RETENTION_MS = 14 * 24 * 60 * 60 * 1000;
const SAFE_BLOB_SEGMENT = /^[A-Za-z0-9._-]+$/;

export interface OrphanSweepResult {
  scanned: number;
  deleted: number;
  skipped: boolean;
  /** Expired pending/claimed attachment rows reclaimed this run. */
  reclaimed?: number;
}

async function sweepSetupComplete(env: Env): Promise<boolean> {
  try {
    const registered = await env.DB
      .prepare("SELECT value FROM config WHERE key = 'registered'")
      .first<{ value: string }>();
    if (registered?.value !== 'true') return false;
    const users = await env.DB
      .prepare('SELECT COUNT(*) AS n FROM users')
      .first<{ n: number }>();
    return Number(users?.n ?? 0) > 0;
  } catch {
    return false;
  }
}

// Abandoned pending/claimed attachment uploads hold file-quota
// reservations; reclaim them from the cron sweep instead of only when
// a backup export happens to run (deep360 #24). Pending rows past the
// TTL never received bytes. Claimed rows are reconciled against the
// blob store: a blob at the declared size promotes the row to
// completed, a missing/mismatched blob deletes the row and any stray
// blob. Bounded per call; quiesce re-checked before each row (#9).
export async function reclaimExpiredPendingAttachments(
  env: Env,
  nowMs: number = Date.now(),
  limit: number = ORPHAN_SWEEP_MAX_DELETES_PER_RUN
): Promise<number> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const cutoff = nowMs - LIMITS.storage.pendingUploadTtlMs;
  // deep5760: claimed rows only await a put that already had its
  // body parsed; reconcile them after an hour, not the 2h pending TTL.
  const claimedCutoff = nowMs - 60 * 60 * 1000;
  const rows = await env.DB
    .prepare(
      'SELECT attachments.id, attachments.cipher_id, attachments.size, attachments.upload_pending, ciphers.user_id AS user_id ' +
      'FROM attachments LEFT JOIN ciphers ON ciphers.id = attachments.cipher_id ' +
      'WHERE attachments.upload_pending_since IS NOT NULL AND ((attachments.upload_pending = 1 AND attachments.upload_pending_since <= ?) OR (attachments.upload_pending = 2 AND attachments.upload_pending_since <= ?)) ' +
      'ORDER BY attachments.upload_pending_since ASC LIMIT ?'
    )
    .bind(cutoff, claimedCutoff, Math.max(1, Math.min(limit, 500)))
    .all<{ id: string; cipher_id: string; size: number; upload_pending: number; user_id: string | null }>();
  let reclaimed = 0;
  const affectedUsers = new Set<string>();
  for (const row of rows.results || []) {
    // deep25440: per-row try — one bad row (illegal blob-key
    // segment, DB hiccup) must not abort the sweep for its
    // siblings. An illegal segment skips only the blob: the row
    // still deletes below (it can never be promoted or served
    // under an unaddressable key), it is not kept forever.
    try {
    if (await isRestoreQuiesceActive(env.DB)) break;
    let key: string | null;
    try {
      key = getAttachmentObjectKey(row.cipher_id, row.id);
    } catch {
      key = null;
    }
    if (row.upload_pending === 2 && key) {
      // deep1800: a blob-store ERROR is not a missing blob. Treating
      // it as missing deleted the row and the (possibly intact) blob;
      // skip the row this run and let the next sweep retry.
      let object: Awaited<ReturnType<typeof getBlobObject>>;
      try {
        object = await getBlobObject(env, key);
      } catch {
        continue;
      }
      if (object && object.size === Number(row.size)) {
        await object.body?.cancel().catch(() => undefined);
        const promoted = await env.DB
          .prepare('UPDATE attachments SET upload_pending = 0, upload_pending_since = NULL WHERE id = ? AND upload_pending = 2 AND upload_pending_since <= ? RETURNING id')
          // deep6000: claimed rows reconcile at the 1h cutoff the
          // SELECT used; binding the pending cutoff here made
          // the deep5760 shortening a no-op for claimed rows.
          .bind(row.id, claimedCutoff)
          .first<{ id: string }>();
        if (promoted) { reclaimed += 1; if (row.user_id) affectedUsers.add(row.user_id); }
        continue;
      }
      await object?.body?.cancel().catch(() => undefined);
    }
    if (await isRestoreQuiesceActive(env.DB)) break;
    const deleted = await env.DB
      .prepare('DELETE FROM attachments WHERE id = ? AND upload_pending IN (1, 2) AND upload_pending_since IS NOT NULL AND upload_pending_since <= ? RETURNING id')
      // deep6000: per-state cutoff, matching the SELECT (claimed
      // 1h, pending 2h).
      .bind(row.id, row.upload_pending === 2 ? claimedCutoff : cutoff)
      .first<{ id: string }>();
    if (deleted) {
      reclaimed += 1;
      if (row.user_id) affectedUsers.add(row.user_id);
      if (key) await deleteBlobObject(env, key).catch(() => undefined);
    }
    } catch {
      continue;
    }
  }
  // deep2040: promotion/deletion changes the owner's sync payload;
  // bump the revision (coalesced per user) like the Send reclaim.
  if (affectedUsers.size) {
    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    for (const userId of affectedUsers) {
      // deep31440: reclaim already committed; one user's bump
      // failure must not fail the sweep or skip the other users.
      const revisionDate = await storage.updateRevisionDate(userId)
        .catch((error) => {
          console.warn('Pending attachment reclaim completed but revision bump failed', {
            userId,
            error: error instanceof Error ? error.message : String(error),
          });
          return null;
        });
      if (revisionDate) notifyUserVaultSync(env, userId, revisionDate, null);
    }
  }
  return reclaimed;
}

export async function sweepOrphanedAttachmentBlobs(
  env: Env,
  options: { maxKeys?: number; maxDeletes?: number; nowMs?: number } = {}
): Promise<OrphanSweepResult> {
  // deep43440 B1: primary-anchored entry (see above).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const nowMs = options.nowMs ?? Date.now();
  const maxKeys = Math.max(1, Math.min(ORPHAN_SWEEP_MAX_KEYS_PER_RUN, options.maxKeys ?? ORPHAN_SWEEP_MAX_KEYS_PER_RUN));
  const maxDeletes = Math.max(1, Math.min(ORPHAN_SWEEP_MAX_DELETES_PER_RUN, options.maxDeletes ?? ORPHAN_SWEEP_MAX_DELETES_PER_RUN));
  if (await isRestoreQuiesceActive(env.DB)) {
    return { scanned: 0, deleted: 0, skipped: true };
  }
  if (!(await sweepSetupComplete(env))) {
    return { scanned: 0, deleted: 0, skipped: true };
  }
  const reclaimed = await reclaimExpiredPendingAttachments(env, nowMs).catch((error) => {
    console.warn('Pending attachment reclaim failed; will retry next sweep', {
      error: error instanceof Error ? error.message : String(error),
    });
    return 0;
  });
  let cursor: string | null = null;
  let cursorBackend: string | null = null;
  // deep37440 G-L3: exact stored values, so an unchanged ledger /
  // cursor is not rewritten every cron tick.
  let storedCursorValue: string | null = null;
  try {
    const row = await env.DB
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(ORPHAN_SWEEP_CURSOR_KEY)
      .first<{ value: string }>();
    storedCursorValue = row ? String(row.value ?? '') : null;
    if (row?.value) {
      const parsed = JSON.parse(row.value) as { backend?: string; cursor?: string };
      cursorBackend = typeof parsed.backend === 'string' ? parsed.backend : null;
      cursor = typeof parsed.cursor === 'string' && parsed.cursor ? parsed.cursor : null;
    }
  } catch {
    cursor = null;
    cursorBackend = null;
  }
  // deep17040: check the cursor's backend before listing — a foreign
  // cursor (backend switched KV<->R2) can make list itself throw, so
  // the post-list mismatch check below never ran and every later
  // sweep died on the same stale cursor. Clear it and skip this run;
  // the next run restarts from the new keyspace's beginning.
  if (cursor && cursorBackend && cursorBackend !== getBlobStorageKind(env)) {
    await env.DB
      .prepare('DELETE FROM config WHERE key = ?')
      .bind(ORPHAN_SWEEP_CURSOR_KEY)
      .run()
      .catch(() => undefined);
    return { scanned: 0, deleted: 0, skipped: true, reclaimed };
  }
  const page = await listBlobKeys(env, { limit: maxKeys, cursor });
  if (!page) return { scanned: 0, deleted: 0, skipped: true, reclaimed };
  if (cursorBackend && cursorBackend !== page.backend) {
    // Backend switched (KV->R2 migration): restart from the beginning
    // of the new keyspace next run instead of trusting a foreign cursor.
    await env.DB
      .prepare('DELETE FROM config WHERE key = ?')
      .bind(ORPHAN_SWEEP_CURSOR_KEY)
      .run()
      .catch(() => undefined);
    return { scanned: 0, deleted: 0, skipped: true, reclaimed };
  }

  // First-sighting ledger for backends without upload times (KV).
  let firstSeen: Record<string, number> = {};
  let storedFirstSeenValue: string | null = null;
  try {
    const row = await env.DB
      .prepare('SELECT value FROM config WHERE key = ?')
      .bind(ORPHAN_SWEEP_FIRST_SEEN_KEY)
      .first<{ value: string }>();
    storedFirstSeenValue = row ? String(row.value ?? '') : null;
    if (row?.value) {
      const parsed = JSON.parse(row.value) as { backend?: string; seen?: Record<string, unknown> };
      if (parsed.backend === page.backend && parsed.seen && typeof parsed.seen === 'object') {
        for (const [key, ts] of Object.entries(parsed.seen)) {
          if (typeof ts === 'number' && Number.isFinite(ts)) firstSeen[key] = ts;
        }
      }
    }
  } catch {
    firstSeen = {};
  }

  const shapeOk = page.keys.filter(({ key }) => {
    const parts = key.split('/');
    // Attachment `<cipherId>/<attachmentId>`, Send file
    // `sends/<sendId>/<fileId>`, restore staging
    // `restore-staging/<token>/<liveKey>` (live key is an attachment
    // or Send key, so 4-5 segments). Anything else is not ours.
    const shapeMatches = parts[0] === 'sends'
      ? parts.length === 3
      : parts[0] === 'restore-staging'
        ? parts.length === 4 || parts.length === 5
        : parts.length === 2;
    if (!shapeMatches) return false;
    return parts.every((part) => part !== '.' && part !== '..' && SAFE_BLOB_SEGMENT.test(part));
  });
  // Age gate: known upload time must be old enough; unknown age (KV)
  // must have been sighted by an earlier sweep at least that long
  // ago. Staging keys use the longer recovery window.
  const candidates = shapeOk.filter(({ key, uploadedAtMs }) => {
    const minAgeMs = key.startsWith('restore-staging/')
      ? ORPHAN_STAGING_MIN_AGE_MS
      : ORPHAN_SWEEP_MIN_AGE_MS;
    if (uploadedAtMs !== null) return nowMs - uploadedAtMs >= minAgeMs;
    const seenAt = firstSeen[key];
    return seenAt !== undefined && nowMs - seenAt >= minAgeMs;
  });
  const unknownAgeKeys = shapeOk
    .filter(({ uploadedAtMs }) => uploadedAtMs === null)
    .map(({ key }) => key);

  // Row existence in bounded chunks; a key is orphaned only when no
  // row references it.
  const livePairs = new Set<string>();
  const attachmentCandidates = candidates.filter(({ key }) => !key.startsWith('sends/') && !key.startsWith('restore-staging/'));
  for (let i = 0; i < attachmentCandidates.length; i += 100) {
    const chunk = attachmentCandidates.slice(i, i + 100);
    const ids = chunk.map(({ key }) => key.split('/')[1]);
    const placeholders = ids.map(() => '?').join(',');
    const res = await env.DB
      .prepare(`SELECT id, cipher_id FROM attachments WHERE id IN (${placeholders})`)
      .bind(...ids)
      .all<{ id: string; cipher_id: string }>();
    for (const row of res.results || []) livePairs.add(`${row.cipher_id}/${row.id}`);
  }
  const sendCandidates = candidates.filter(({ key }) => key.startsWith('sends/'));
  for (let i = 0; i < sendCandidates.length; i += 100) {
    const chunk = sendCandidates.slice(i, i + 100);
    const ids = chunk.map(({ key }) => key.split('/')[1]);
    const placeholders = ids.map(() => '?').join(',');
    const res = await env.DB
      .prepare(`SELECT id, data FROM sends WHERE id IN (${placeholders})`)
      .bind(...ids)
      .all<{ id: string; data: string }>();
    for (const row of res.results || []) {
      let fileId: unknown = null;
      try { fileId = (JSON.parse(row.data) as { id?: unknown }).id; } catch { /* fail closed below */ }
      if (typeof fileId === 'string' && fileId) {
        livePairs.add(`sends/${row.id}/${fileId}`);
      } else {
        // Row exists but its file reference cannot be read: never
        // delete a possibly-live Send blob on a parse failure.
        for (const { key } of chunk) {
          if (key.split('/')[1] === row.id) livePairs.add(key);
        }
      }
    }
  }
  const stagingCandidates = candidates.filter(({ key }) => key.startsWith('restore-staging/'));
  if (stagingCandidates.length > 0) {
    // Staged copies named by a pending-promotion record are the
    // recovery source for a failed promotion and are never swept.
    // A record row that exists but cannot be parsed protects every
    // staging key (fail closed); no row means no promotion pending.
    // A failed read is not "no record": treating it as absent would
    // sweep the staged recovery blobs a pending promotion still needs.
    let recordReadFailed = false;
    const record = await env.DB
      .prepare("SELECT value FROM config WHERE key = 'restore.pending-promotion.v1'")
      .first<{ value: string }>()
      .catch(() => { recordReadFailed = true; return null; });
    if (recordReadFailed) {
      for (const { key } of stagingCandidates) livePairs.add(key);
    } else if (record?.value) {
      const pending = await readPendingPromotion(env.DB).catch(() => null);
      if (pending) {
        for (const staged of pending.stagedBlobs) livePairs.add(staged.stagedKey);
      } else {
        for (const { key } of stagingCandidates) livePairs.add(key);
      }
    }
  }

  // Empty-vault mismatch guard: candidate blobs against a vault with
  // no ciphers, attachment or Send rows almost certainly means the
  // blob backend belongs to a different (previous) vault. Delete
  // nothing.
  const orphans = candidates.filter(({ key }) => !livePairs.has(key));
  if (orphans.length > 0) {
    const counts = await env.DB
      .prepare('SELECT (SELECT COUNT(*) FROM ciphers) AS ciphers, (SELECT COUNT(*) FROM attachments) AS attachments, (SELECT COUNT(*) FROM sends) AS sends')
      .first<{ ciphers: number; attachments: number; sends: number }>()
      .catch(() => null);
    if (!counts) return { scanned: page.keys.length, deleted: 0, skipped: true, reclaimed };
    if (Number(counts.ciphers) === 0 && Number(counts.attachments) === 0 && Number(counts.sends) === 0) {
      console.warn('Orphan sweep skipped: candidate blobs against an empty vault (possible blob-backend mismatch)', {
        candidates: orphans.length,
      });
      return { scanned: page.keys.length, deleted: 0, skipped: true, reclaimed };
    }
  }

  let deleted = 0;
  let deleteCapHit = false;
  let deleteFailed = false;
  const deletedKeys = new Set<string>();
  for (const { key } of orphans) {
    if (deleted >= maxDeletes) {
      deleteCapHit = true;
      break;
    }
    // A restore starting mid-sweep stops further deletes; the cursor
    // stays put so this page is re-examined after the quiesce lifts.
    if (await isRestoreQuiesceActive(env.DB)) {
      return { scanned: page.keys.length, deleted, skipped: true, reclaimed };
    }
    try {
      await deleteBlobObject(env, key);
      deleted += 1;
      deletedKeys.add(key);
    } catch (error) {
      // The row (and its quota reservation) is already gone, so this
      // sweep is the only reconciliation: keep the cursor on this
      // page so the failed key is retried next tick instead of after
      // a whole keyspace cycle (deep600 #9).
      deleteFailed = true;
      console.warn('Orphaned blob delete failed; will retry next sweep', {
        key,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  // Persist first sightings: record unknown-age keys seen this page
  // (keeping their earliest sighting), drop deleted/live keys, prune
  // stale entries, and bound the ledger size.
  try {
    const liveUnknown = new Set(unknownAgeKeys.filter((key) => livePairs.has(key)));
    for (const key of unknownAgeKeys) {
      if (deletedKeys.has(key) || liveUnknown.has(key)) {
        delete firstSeen[key];
      } else if (firstSeen[key] === undefined) {
        firstSeen[key] = nowMs;
      }
    }
    // deep2520: keys on the page just scanned claim ledger slots
    // first. Oldest-first slicing let a full ledger of off-page
    // entries starve every new key for the whole retention window:
    // never recorded, never age-proven, never swept.
    const currentPageKeys = new Set(unknownAgeKeys);
    const entries = Object.entries(firstSeen)
      .filter(([key, ts]) => currentPageKeys.has(key) || nowMs - ts < ORPHAN_FIRST_SEEN_RETENTION_MS)
      .sort((a, b) => Number(currentPageKeys.has(b[0])) - Number(currentPageKeys.has(a[0])) || a[1] - b[1])
      .slice(0, ORPHAN_FIRST_SEEN_MAX_ENTRIES);
    // Canonical key order so the unchanged check above compares
    // content, not this page's slot-priority ordering.
    const serializedLedger = JSON.stringify({
      backend: page.backend,
      seen: Object.fromEntries([...entries].sort((a, b) => a[0].localeCompare(b[0], 'en'))),
    });
    if (serializedLedger !== storedFirstSeenValue) {
      await env.DB
        .prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .bind(ORPHAN_SWEEP_FIRST_SEEN_KEY, serializedLedger)
        .run();
    }
  } catch (error) {
    console.warn('Orphan sweep first-seen persist failed', {
      error: error instanceof Error ? error.message : String(error),
    });
  }

  // Advance the cursor only when this page was fully processed; when
  // the delete cap stopped us mid-page or a delete failed, re-examine
  // the same page next run so remaining orphans are not skipped for a
  // whole cycle.
  try {
    if (!deleteCapHit && !deleteFailed && page.cursor) {
      const serializedCursor = JSON.stringify({ backend: page.backend, cursor: page.cursor });
      if (serializedCursor !== storedCursorValue) {
        await env.DB
          .prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .bind(ORPHAN_SWEEP_CURSOR_KEY, serializedCursor)
          .run();
      }
    } else if (!deleteCapHit && !deleteFailed && storedCursorValue !== null) {
      await env.DB
        .prepare('DELETE FROM config WHERE key = ?')
        .bind(ORPHAN_SWEEP_CURSOR_KEY)
        .run();
    }
  } catch (error) {
    console.warn('Orphan sweep cursor persist failed', {
      error: error instanceof Error ? error.message : String(error),
    });
  }
  return { scanned: page.keys.length, deleted, skipped: false, reclaimed };
}
