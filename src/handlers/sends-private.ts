import { Env, Send, SendAuthType, SendType } from '../types';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { enforceInstanceDailyLimit, refundInstanceDailyLimit, RateLimitService } from '../services/ratelimit';
import { jsonResponse, errorResponse } from '../utils/response';
import { buildDirectUploadUrl, getSafeJwtSecret, parseDirectUploadPayload } from '../utils/direct-upload';
import { generateUUID } from '../utils/uuid';
import { parsePagination, encodeContinuationToken } from '../utils/pagination';
import { parseBulkIds } from '../utils/bulk-ids';
import { LIMITS } from '../config/limits';
import {
  BlobCleanupError,
  getBlobStorageKind,
  getBlobStorageMaxBytes,
  getSendFileObjectKey,
  blobObjectExists,
  putBlobObject,
  deleteBlobObject,
} from '../services/blob-store';
import { createSendFileUploadToken, fileTokenStampMatches, verifySendFileUploadToken } from '../utils/jwt';
import {
  findSendAliasConflict,
  formatSize,
  getAliasedProp,
  normalizeEmails,
  notifySendCreateForRequest,
  notifySendDeleteForRequest,
  notifySendUpdateForRequest,
  notifyVaultSyncForRequest,
  parseDate,
  parseFileLength,
  parseInteger,
  parseMaxAccessCount,
  parseSendAuthType,
  parseSendType,
  parseStoredSendData,
  parseStoredSendDateMs,
  invalidSendTextHidden,
  isSendDeletionDue,
  isValidSendFileId,
  purgeExpiredSend,
  purgeExpiredSendsForUser,
  sanitizeSendData,
  SEND_PASSWORD_SET_SENTINEL,
  sendToResponse,
  setSendPassword,
  trySendFileObjectKey,
  validateDeletionDate,
} from './sends-shared';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { isValidEncString } from './ciphers';
import { isCanonicalEncString } from '../utils/canonical-base64';
import { readOptionalJsonBody, verifySensitiveOperationProof } from '../services/sensitive-operation';
import { attachRotatedRecoveryCode, type TwoFactorStepUpResult } from '../services/two-factor-step-up';

const SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE = 'Send email verification is not supported by this server.';

// deep117840: snake_case spellings of the Send protection fields
// were silently ignored on create/update/file-v2, so a client that
// sent e.g. max_access_count or deletion_date believed the limit
// was set while the Send stayed wide open / long-lived (fail-open).
// Their presence is a 400, never folded into effect. (disabled is
// not listed: it is already the canonical spelling and is honored
// as-is on all three paths.)
const SEND_SNAKE_PROTECTION_FIELDS = [
  'max_access_count', 'expiration_date', 'deletion_date',
  'hide_email', 'auth_type',
  // deep120240 batchB: a client-supplied password hash is never
  // an input — the server derives it from `password`. Sending
  // passwordHash/passwordHashB64 (or the snake spellings) was
  // silently ignored, so a Send the client believed was
  // password-protected by that hash was created/left without
  // that protection. Presence is a 400 on create/file-v2/update,
  // whatever the value (including null: the field itself is the
  // unsupported claim, and no official client sends it).
  'passwordHash', 'PasswordHash', 'passwordHashB64',
  'PasswordHashB64', 'password_hash', 'password_hash_b64',
] as const;

// deep120240 batchB: separator variants of the protection/proof
// fields (max-access-count, MAX_ACCESS_COUNT, pass-word,
// master-password-hash, ...) take the same rejection.
// deep122640 B1: the same silent-ignore hole covered every other
// known top-level Send field — a separator variant of disabled /
// emails / notes / name / key / type / text / file / fileLength /
// fileName (dis-abled, e_mails, file_length, ...) was dropped
// while the client believed it took effect. All known fields are
// in the variant set now; canonical spellings stay honored.
// deep125040: case variants (DISABLED, PASSWORD, NAME, TEXT, ...)
// are the same hole — normalized name equal to a known field's
// and not its canonical camel/Pascal spelling. Unlike cipher
// fields there is no echo exemption: presence is a 400.
const SEND_KNOWN_FIELDS = [
  'maxAccessCount', 'expirationDate', 'deletionDate', 'hideEmail',
  'authType', 'password', 'passwordHash', 'passwordHashB64',
  'masterPasswordHash', 'currentTotpToken', 'totpToken',
  'recoveryCode',
  'disabled', 'emails', 'notes', 'name', 'key', 'type', 'text',
  'file', 'fileLength', 'fileName',
] as const;
const SEND_PROTECTION_FIELD_NORMALIZED = new Set(
  SEND_KNOWN_FIELDS.map(
    (field) => field.replace(/[-_]/g, '').toLowerCase()));
const SEND_KNOWN_FIELD_CANONICAL = new Set(
  SEND_KNOWN_FIELDS.flatMap((field) => [
    field, field.charAt(0).toUpperCase() + field.slice(1)]));

// deep122640 B1 + deep125040: nested payload fields get the same
// rule — text.hid-den / text.HIDDEN / file.file_name /
// file.FILENAME / file.i_d / file.si-ze / file.size_name were
// silently dropped by sanitizeSendData (which keeps only
// camel/Pascal), so e.g. a hidden flag or a file rename the
// client sent never took effect.
const SEND_NESTED_VARIANT_FIELDS: ReadonlyArray<
  readonly [string, readonly string[]]
> = [
  ['text', ['text', 'hidden']],
  ['file', ['fileName', 'id', 'size', 'sizeName']],
];

function snakeProtectionFieldError(body: unknown): Response | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  for (const field of SEND_SNAKE_PROTECTION_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(body, field)) {
      return errorResponse(`Unsupported field: ${field}`, 400);
    }
  }
  const record = body as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (SEND_KNOWN_FIELD_CANONICAL.has(key)
      || !SEND_PROTECTION_FIELD_NORMALIZED.has(
        key.replace(/[-_]/g, '').toLowerCase())) continue;
    return errorResponse(`Unsupported field: ${key}`, 400);
  }
  for (const [container, fields] of SEND_NESTED_VARIANT_FIELDS) {
    const normalizedFields = new Set(fields.map(
      (field) => field.replace(/[-_]/g, '').toLowerCase()));
    const canonicalFields = new Set(fields.flatMap((field) => [
      field, field.charAt(0).toUpperCase() + field.slice(1)]));
    for (const spelling of [
      container, container.charAt(0).toUpperCase() + container.slice(1),
    ]) {
      const inner = record[spelling];
      if (!inner || typeof inner !== 'object' || Array.isArray(inner)) continue;
      for (const key of Object.keys(inner as Record<string, unknown>)) {
        if (canonicalFields.has(key)
          || !normalizedFields.has(
            key.replace(/[-_]/g, '').toLowerCase())) continue;
        return errorResponse(`Unsupported field: ${container}.${key}`, 400);
      }
    }
  }
  return null;
}

const SEND_PROTECTION_WORDING = {
  action: 'Changing or removing Send password/auth protection',
  webVaultHint: 'change or remove Send password/auth protection',
};

// deep115440 batch11: upload tokens bind a digest of the owner's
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

const SEND_DELETE_WORDING = {
  action: 'Deleting a Send',
  webVaultHint: 'delete Sends',
};

// Text-Send content/name/notes overwrite and deletion-date extension
// volume budget,
// same allowance and window as the cipher content-overwrite gate (20
// updates/hour): a stolen session must not be able to rewrite every text
// Send's content (no server-side version history) or keep every Send
// alive past its owner-set deletion date, one session-only edit at a
// time. An update counts once when the stored text data, name or notes
// actually change (byte-identical round-trips / echoing the stored
// name/notes do not) or the deletion date moves later
// (equal/omitted does not; earlier already takes proof above). Past the
// allowance the update takes the same master-password + step-up proof as
// Send deletion, and a successful proof resets the allowance. Ordinary
// edits within the allowance stay session-only, so official clients are
// unaffected until abnormal volume. Fixed-window boundary bursts can
// reach twice the allowance, as with the cipher gate.
const SEND_OVERWRITE_FREE_PER_HOUR = 20;
const SEND_OVERWRITE_WINDOW_SECONDS = 3600;

function stableSendDataStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableSendDataStringify).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${stableSendDataStringify(entry)}`).join(',')}}`;
}

// Moving deletionDate earlier is a delete in slow motion: a stolen
// session must not be able to schedule an existing Send's destruction
// (e.g. one minute out) without the same proof as deleting it now.
// Extending the date, or round-tripping it unchanged, stays
// session-only, as does creating a new Send with a near date.
// Widening who can still reach an existing Send is the mirror image of
// stripping its password: a stolen session must not re-enable a disabled
// Send, raise (or remove) its maxAccessCount, or extend/clear its
// expirationDate without the same proof. Tightening any of the three,
// round-tripping the stored value, or omitting the field stays
// session-only, as does creating a new Send with wide-open limits.
// Revealing a hidden creator email (hideEmail true -> false/null) and
// rewriting the Send key are protection-class like stripping its
// password: a stolen session must not un-hide the owner's email or
// re-key the Send so the stored content no longer decrypts under the
// recorded key. Echoing the stored hideEmail/key, hiding the email
// (false/null -> true), or omitting either field stays session-only,
// as does creating a new Send with hideEmail off. The Web Vault editor
// echoes the stored hideEmail verbatim instead of always sending
// false, so an ordinary edit never reveals it by accident.

// One proof covers every sensitive change in a single edit; the refusal
// names each part so the owner knows why the Web Vault is required.
function sendUpdateProofWording(
  protectionChange: boolean,
  deletionMovedEarlier: boolean,
  accessWidened: boolean,
  emailRevealed: boolean,
  keyRewritten: boolean,
  bulkContentOverwrite = false,
  bulkDeletionExtension = false,
  bulkMetadataOverwrite = false
): { action: string; webVaultHint: string } {
  const actions: string[] = [];
  const hints: string[] = [];
  if (protectionChange) {
    actions.push('changing or removing Send password/auth protection');
    hints.push('change or remove Send password/auth protection');
  }
  if (deletionMovedEarlier) {
    actions.push('moving a Send deletion date earlier');
    hints.push('move a Send deletion date earlier');
  }
  if (accessWidened) {
    actions.push('re-enabling a Send or widening its access limits');
    hints.push('re-enable a Send or widen its access limits');
  }
  if (emailRevealed) {
    actions.push("revealing a Send's hidden creator email");
    hints.push("reveal a Send's hidden creator email");
  }
  if (keyRewritten) {
    actions.push("rewriting a Send's key");
    hints.push("rewrite a Send's key");
  }
  if (bulkContentOverwrite) {
    actions.push('bulk-overwriting Send content');
    hints.push('bulk-overwrite Send content');
  }
  if (bulkDeletionExtension) {
    actions.push('bulk-extending Send deletion dates');
    hints.push('bulk-extend Send deletion dates');
  }
  if (bulkMetadataOverwrite) {
    actions.push('bulk-overwriting Send names/notes');
    hints.push('bulk-overwrite Send names/notes');
  }
  const join = (parts: string[]) => parts.length <= 1
    ? parts.join('')
    : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
  const action = join(actions);
  return {
    action: action.charAt(0).toUpperCase() + action.slice(1),
    webVaultHint: join(hints),
  };
}

// Large-field caps for Send payloads. Name/notes/key are EncStrings and
// the password field is a client hash (or short plaintext from older
// clients); the caps sit far above real values.
// deep1560: a present password/notes that is neither string nor null
// is refused, never silently dropped — dropping a non-string password
// used to create an unprotected Send the owner believed was protected.
function invalidSendPasswordOrNotes(
  passwordRaw: { present: boolean; value: unknown },
  notesRaw: { present: boolean; value: unknown }
): Response | null {
  if (passwordRaw.present && passwordRaw.value !== null
    && typeof passwordRaw.value !== 'string') {
    return errorResponse('Invalid password', 400);
  }
  if (notesRaw.present && notesRaw.value !== null
    && typeof notesRaw.value !== 'string') {
    return errorResponse('Invalid notes', 400);
  }
  return null;
}

// Send name/notes/key and the data payload (text/fileName) are
// EncStrings, same rule as folder names — plaintext must not land
// in storage/sync/backups. No legacy echo exemption: a stored
// plaintext value echoed back is refused like any new plaintext.
function invalidSendEncStringFields(
  fields: Array<[string, unknown, unknown?]>
): Response | null {
  for (const [label, value] of fields) {
    if (value === undefined || value === null || value === '') continue;
    if (typeof value !== 'string') return errorResponse(`Invalid ${label}`, 400);
    if (!isValidEncString(value.trim()) || !isCanonicalEncString(value.trim())) {
      return errorResponse(`Send ${label} must be an encrypted string`, 400);
    }
  }
  return null;
}

// deep14640: file.fileName and a top-level fileName are two
// sources for the same name; when both are sent and disagree,
// neither may silently win (create used the nested one, update
// likewise dropped the top-level half). Identical values and an
// absent/null top-level field stay accepted.
function conflictingTopLevelSendFileName(body: unknown, nestedFileName: unknown): boolean {
  const topLevel = getAliasedProp(body, ['fileName', 'FileName']);
  if (!topLevel.present || topLevel.value == null) return false;
  return typeof topLevel.value !== 'string'
    || typeof nestedFileName !== 'string'
    || topLevel.value.trim() !== nestedFileName.trim();
}

// deep122640 B3: a file Send update only ever renames — the
// stored id/size/sizeName are preserved verbatim. An update
// carrying a DIFFERENT file.id/size/sizeName was silently
// ignored and reported as success, so the client believed the
// file identity/size had changed. Mismatches are a 400 now.
// Echoes stay accepted: size as a numeric string equal to the
// stored size, and sizeName either verbatim or recomputed from
// the stored size (the response layer recomputes it, so a
// legacy row's stored string and the wire echo can differ).
function sendFileStoredFieldMismatch(
  incoming: Record<string, unknown> | null,
  stored: Record<string, unknown>
): string | null {
  if (!incoming) return null;
  const has = (key: string) => Object.prototype.hasOwnProperty.call(incoming, key);
  const storedHas = (key: string) => Object.prototype.hasOwnProperty.call(stored, key);
  // The response layer renders an invalid stored id as ''.
  if (has('id') && incoming.id !== stored.id
    && !(incoming.id === '' && !isValidSendFileId(stored.id))) {
    return 'file.id';
  }
  const storedSize = typeof stored.size === 'number'
    ? stored.size
    : typeof stored.size === 'string' && /^[+-]?\d+$/.test(stored.size.trim())
      ? Number(stored.size.trim())
      : null;
  // The response layer clamps size to a non-negative integer
  // string and recomputes sizeName from that clamped value;
  // echoing either wire form of a legacy row stays accepted.
  const wireSize = storedSize !== null && Number.isFinite(storedSize)
    ? Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.trunc(storedSize)))
    : 0;
  if (has('size')) {
    const raw = incoming.size;
    const size = typeof raw === 'number'
      ? raw
      : typeof raw === 'string' && /^[+-]?\d+$/.test(raw.trim())
        ? Number(raw.trim())
        : null;
    if (size === null
      || (size !== storedSize && !(storedHas('size') && size === wireSize))) {
      return 'file.size';
    }
  }
  if (has('sizeName')) {
    const recomputed = storedHas('size') || storedHas('sizeName')
      ? formatSize(wireSize)
      : null;
    if (incoming.sizeName !== stored.sizeName
      && incoming.sizeName !== recomputed) {
      return 'file.sizeName';
    }
  }
  return null;
}

function textRawPresent(body: unknown): boolean {
  return getAliasedProp(body, ['text', 'Text']).present;
}

function validateSendFieldLengths(fields: {
  name?: unknown;
  notes?: unknown;
  key?: unknown;
  password?: unknown;
  data?: Record<string, unknown> | null;
}): Response | null {
  const caps: Array<[string, unknown, number]> = [
    ['Name', fields.name, LIMITS.request.sendNameMaxLength],
    ['Notes', fields.notes, LIMITS.request.sendNotesMaxLength],
    ['Key', fields.key, LIMITS.request.sendKeyMaxLength],
    ['Password', fields.password, LIMITS.request.sendPasswordMaxLength],
  ];
  for (const [label, value, max] of caps) {
    if (typeof value === 'string' && value.length > max) {
      return errorResponse(`${label} must be ${max} characters or fewer`, 400);
    }
  }
  if (fields.data
    && new TextEncoder().encode(JSON.stringify(fields.data)).byteLength > LIMITS.request.sendDataMaxBytes) {
    return errorResponse(`Send data exceeds the maximum of ${LIMITS.request.sendDataMaxBytes} bytes`, 400);
  }
  return null;
}

// Strictly newer than the version just read, so successive writes never
// share an updated_at and exact-match CAS cannot pass on a same-ms race.
function nextUpdatedAtAfter(expectedUpdatedAt: string): string {
  const parsed = Date.parse(expectedUpdatedAt);
  return new Date(Math.max(Date.now(), Number.isFinite(parsed) ? parsed + 1 : 0)).toISOString();
}

// A failed CAS means the row changed (409, retry on fresh state) or was
// permanently deleted (404) after this handler read it.
async function sendCasFailureResponse(
  storage: StorageService,
  sendId: string,
  userId: string
): Promise<Response> {
  const current = await storage.getSendForUser(sendId, userId);
  return current
    ? errorResponse('The Send was changed by another request. Resync and try again.', 409)
    : errorResponse('Send not found', 404);
}

async function writeSendAudit(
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
    targetType: 'send',
    targetId: typeof metadata.id === 'string' ? metadata.id : null,
    metadata: {
      ...metadata,
      ...auditRequestMetadata(request),
    },
  });
}

// deep37440 B2: once the Send row is saved, a revision-bump
// failure is housekeeping (same rule as attachment creation) —
// reporting the create failed makes the client retry and
// duplicate the Send (or strand a pending file Send whose upload
// token it never received). Notify only on a landed bump.
async function bumpRevisionAfterSendCreate(
  request: Request,
  env: Env,
  storage: StorageService,
  send: Send
): Promise<void> {
  const revisionDate = await storage.updateRevisionDate(send.userId)
    .catch((error) => {
      console.warn('Send created but revision bump failed', {
        sendId: send.id,
        error: error instanceof Error ? error.message : String(error),
      });
      return null;
    });
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, send.userId, revisionDate);
    notifySendCreateForRequest(request, env, send.id, send.userId, revisionDate);
  }
}

async function processSendFileUpload(
  request: Request,
  env: Env,
  send: Send,
  fileId: string
): Promise<Response> {
  const maxFileSize = getBlobStorageMaxBytes(env, LIMITS.send.maxFileSizeBytes);
  const sendData = parseStoredSendData(send);
  const expectedFileId = typeof sendData.id === 'string' ? sendData.id : null;
  if (!expectedFileId || expectedFileId !== fileId) {
    return errorResponse('Send file does not match send data.', 400);
  }

  const expectedFileName = typeof sendData.fileName === 'string' ? sendData.fileName : null;
  const expectedSize = parseInteger(sendData.size);
  // deep4080: refuse an already-uploaded/claimed Send file before
  // buffering the multipart body (see attachments); the atomic
  // claim after parsing remains the authority.
  // deep55440 C4: an illegal stored key segment is the ordinary
  // mismatch 400, never a thrown 500 before the upload is read.
  const precheckPath = trySendFileObjectKey(send.id, fileId);
  if (!precheckPath) {
    return errorResponse('Send file does not match send data.', 400);
  }
  const pendingRow = await env.DB
    .prepare('SELECT file_upload_pending FROM sends WHERE id = ? AND user_id = ?')
    .bind(send.id, send.userId)
    .first<{ file_upload_pending: number | null }>()
    .catch(() => null);
  if (!pendingRow || Number(pendingRow.file_upload_pending) !== 1 || await blobObjectExists(env, precheckPath)) {
    return errorResponse('Send file has already been uploaded', 409);
  }
  const upload = await parseDirectUploadPayload(request, {
    expectedSize,
    expectedFileName,
    maxFileSize,
    tooLargeMessage: 'Send storage limit exceeded with this file',
    sizeMismatchMessage: 'Send file size does not match.',
    fileNameMismatchMessage: 'Send file name does not match.',
  });
  if (upload instanceof Response) {
    return upload;
  }

  const path = precheckPath;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Both upload routes consume the same D1 permit, even when a KV read
  // is stale: exactly one concurrent upload wins the pending -> claimed
  // transition, the rest are refused instead of overwriting the blob.
  // A completed/legacy Send (state 0) can never be claimed again.
  if (await blobObjectExists(env, path)
    || !(await storage.claimSendFileUpload(send.id, send.userId, fileId))) {
    return errorResponse('Send file has already been uploaded', 409);
  }

  const uploadReservation: { bucketKey?: string } = {};
  const denied = await enforceInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation).catch(async error => {
    await storage.retrySendFileUpload(send.id, send.userId, fileId);
    throw error;
  });
  if (denied) {
    await storage.retrySendFileUpload(send.id, send.userId, fileId);
    return denied;
  }
  try {
    await putBlobObject(env, path, upload.body, {
      size: upload.size,
      contentType: upload.contentType,
      customMetadata: {
        sendId: send.id,
        fileId,
      },
    });
  } catch (error) {
    if (error instanceof BlobCleanupError) {
      // A partial blob may exist and could not be confirmed removed:
      // keep the claim spent so no retry can overwrite it. If the Send
      // row was deleted/purged mid-upload, nothing will ever reference
      // or clean that partial blob, so make one more best-effort delete
      // instead of orphaning it.
      if (!await storage.getSendForUser(send.id, send.userId)) {
        await deleteBlobObject(env, path).catch(() => undefined);
      }
      return errorResponse('Upload could not be confirmed. Start a new Send file upload.', 500);
    }
    // deep1200: retryable write failure — refund the daily upload
    // unit (BlobCleanupError above stays spent: partial blob).
    await refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey);
    await storage.retrySendFileUpload(send.id, send.userId, fileId);
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('KV object too large')) {
      return errorResponse('Send storage limit exceeded with this file', 413);
    }
    return errorResponse('Attachment storage is not configured', 500);
  }

  // Blob write succeeded: promote the claimed row to completed. A
  // claimed (2) row is not publicly ready, so an unconfirmed
  // promotion must never report 201 (deep4800): the recipient would
  // be refused until the pending-upload reclaim promotes the row up
  // to a day later, while the uploader was told the Send is live.
  const completed = await storage.completeClaimedSendFileUpload(send.id, send.userId, fileId)
    .catch(() => null);
  if (!completed) {
    // Promotion did not land (false) or its outcome is unknown
    // (null, a database error). Read the row state back: only a row
    // already completed for this exact file (promoted by a racing
    // reclaim) may still report success.
    let stateRow: { type: number; data: string; file_upload_pending: number | null } | null;
    try {
      stateRow = await env.DB
        .prepare('SELECT type, data, file_upload_pending FROM sends WHERE id = ? AND user_id = ?')
        .bind(send.id, send.userId)
        .first<{ type: number; data: string; file_upload_pending: number | null }>();
    } catch {
      // Cannot prove the row state: keep the blob and the claim for
      // the reclaim sweep, and say so instead of faking success.
      return errorResponse('Send file upload could not be confirmed. Start a new Send file upload.', 500);
    }
    if (!stateRow) {
      // The Send was deleted/purged while the blob was being written: the
      // delete side already removed (or never saw) this blob, so without
      // reconciliation the just-written bytes would be orphaned forever.
      // The row is definitively gone, so remove the blob and report the
      // Send as gone. The mirror race — delete landing after a successful
      // promotion — is covered by the delete side removing the blob.
      await deleteBlobObject(env, path).catch(() => undefined);
      await refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey);
      return errorResponse('Send not found. Unable to save the file.', 404);
    }
    let storedFileId: unknown = null;
    try {
      storedFileId = (JSON.parse(stateRow.data) as Record<string, unknown>)?.id;
    } catch { /* unparseable data cannot confirm completion */ }
    if (stateRow.type !== 1 || Number(stateRow.file_upload_pending) !== 0 || storedFileId !== fileId) {
      // Still claimed/pending, or the row now describes a different
      // file: keep the blob and claim (the reclaim sweep promotes a
      // size-matching claimed row, or deletes it past the TTL) and
      // report the upload as unconfirmed rather than live.
      return errorResponse('Send file upload could not be confirmed. Start a new Send file upload.', 500);
    }
  }
  const revisionDate = await storage.updateRevisionDate(send.userId);
  notifyVaultSyncForRequest(request, env, send.userId, revisionDate);
  notifySendUpdateForRequest(request, env, send.id, send.userId, revisionDate);

  return new Response(null, { status: 201 });
}

export async function handleGetSends(request: Request, env: Env, userId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  await purgeExpiredSendsForUser(env, storage, userId, request);
  const url = new URL(request.url);
  const pagination = parsePagination(url);

  let sends: Send[];
  let continuationToken: string | null = null;
  if (pagination) {
    // deep5280: deletion-due rows beyond the bounded purge batch are
    // filtered below; paging first and filtering after returned a
    // short/empty page with a continuation token even though live
    // Sends sat on later raw pages. Walk raw pages until the page
    // fills with live Sends or the raw rows run out. The +1 probe
    // row is the next page's first raw row, so hasNext means any
    // raw row — live or due — remains beyond what this page
    // consumed; due rows in that remainder are filtered on the
    // next page, which then walks further instead of returning
    // empty. The continuation token advances by the live rows
    // returned only (raw offset minus due rows consumed): the next
    // request's purge batch deletes due rows and would otherwise
    // shift a raw offset past unreturned live Sends. If some due
    // rows survive that purge the next page may repeat a row, but
    // it never skips one; with no due rows the token is the plain
    // raw offset as before.
    const live: Send[] = [];
    let rawOffset = pagination.offset;
    let dueConsumed = 0;
    let hasNext = false;
    for (;;) {
      const want = pagination.limit - live.length;
      const pageRows = await storage.getSendsPage(userId, want + 1, rawOffset);
      const probe = pageRows.length > want;
      const consumed = probe ? pageRows.slice(0, want) : pageRows;
      rawOffset += consumed.length;
      for (const send of consumed) {
        if (isSendDeletionDue(send)) dueConsumed += 1;
        else live.push(send);
      }
      if (live.length >= pagination.limit) {
        hasNext = probe;
        break;
      }
      if (!probe) break;
      // Whole raw chunk was due rows: keep walking. rawOffset
      // advanced by `want` (>= 1), so this always terminates.
    }
    sends = live;
    continuationToken = hasNext ? encodeContinuationToken(rawOffset - dueConsumed) : null;
  } else {
    sends = await storage.getAllSends(userId);
  }

  // deep3240: purge is batch-bounded; any still-due rows beyond the
  // batch must not list as live Sends.
  const sendResponses = sends.filter((send) => !isSendDeletionDue(send)).map(sendToResponse);
  return jsonResponse({
    data: sendResponses,
    object: 'list',
    continuationToken,
  });
}

export async function handleGetSend(request: Request, env: Env, userId: string, sendId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);

  if (!send || send.userId !== userId || await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found', 404);
  }

  return jsonResponse(sendToResponse(send));
}

export async function handleCreateSend(request: Request, env: Env, userId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Entry stamp for the create predicate below (rotation guard).
  const createStamp = await ownerSecurityStamp(env, userId);

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  // deep5280: conflicting camelCase/PascalCase duplicates of a known
  // field must not silently shadow one another.
  const aliasConflict = findSendAliasConflict(body);
  if (aliasConflict) {
    return errorResponse(`Conflicting values for ${aliasConflict}`, 400);
  }
  const snakeFieldError = snakeProtectionFieldError(body);
  if (snakeFieldError) return snakeFieldError;

  const typeRaw = getAliasedProp(body, ['type', 'Type']);
  const sendType = parseSendType(typeRaw.value);
  if (sendType === null) {
    return errorResponse('Invalid Send type', 400);
  }
  if (sendType === SendType.File) {
    return errorResponse('File sends should use /api/sends/file/v2', 400);
  }

  const nameRaw = getAliasedProp(body, ['name', 'Name']);
  const keyRaw = getAliasedProp(body, ['key', 'Key']);
  const deletionDateRaw = getAliasedProp(body, ['deletionDate', 'DeletionDate']);
  const textRaw = getAliasedProp(body, ['text', 'Text']);

  if (typeof nameRaw.value !== 'string' || !nameRaw.value.trim()) {
    return errorResponse('Name is required', 400);
  }
  if (typeof keyRaw.value !== 'string' || !keyRaw.value.trim()) {
    return errorResponse('Key is required', 400);
  }

  const deletionDate = parseDate(deletionDateRaw.value);
  if (!deletionDate) {
    return errorResponse('Invalid deletionDate', 400);
  }

  const deletionValidation = validateDeletionDate(deletionDate);
  if (deletionValidation) return deletionValidation;

  if (invalidSendTextHidden(textRaw.value)) {
    return errorResponse('Invalid hidden', 400);
  }
  const sendData = sanitizeSendData(textRaw.value, 'text');
  if (!sendData || typeof sendData.text !== 'string' || !sendData.text) {
    return errorResponse('Send data not provided', 400);
  }
  const createEncError = invalidSendEncStringFields([
    ['name', nameRaw.value, undefined],
    ['notes', getAliasedProp(body, ['notes', 'Notes']).value, undefined],
    ['key', keyRaw.value, undefined],
    ['text', sendData.text, undefined],
  ]);
  if (createEncError) return createEncError;
  const createLengthError = validateSendFieldLengths({
    name: nameRaw.value,
    notes: getAliasedProp(body, ['notes', 'Notes']).value,
    key: typeof keyRaw.value === 'string' ? keyRaw.value.trim() : keyRaw.value,
    password: getAliasedProp(body, ['password', 'Password']).value,
    data: sendData,
  });
  if (createLengthError) return createLengthError;

  const maxAccessRaw = getAliasedProp(body, ['maxAccessCount', 'MaxAccessCount']);
  const maxAccess = parseMaxAccessCount(maxAccessRaw.value);
  if (!maxAccess.ok) return maxAccess.response;

  const expirationRaw = getAliasedProp(body, ['expirationDate', 'ExpirationDate']);
  const expirationDate = expirationRaw.value === null || expirationRaw.value === undefined
    ? null
    : parseDate(expirationRaw.value);
  if (expirationRaw.value !== null && expirationRaw.value !== undefined && !expirationDate) {
    return errorResponse('Invalid expirationDate', 400);
  }
  if (expirationDate && expirationDate.getTime() > deletionDate.getTime()) {
    return errorResponse('expirationDate must not be after deletionDate', 400);
  }
  // deep1320: a Send cannot be created already expired.
  if (expirationDate && expirationDate.getTime() <= Date.now()) {
    return errorResponse('expirationDate must be in the future', 400);
  }

  const disabledRaw = getAliasedProp(body, ['disabled', 'Disabled']);
  const hideEmailRaw = getAliasedProp(body, ['hideEmail', 'HideEmail']);
  if (disabledRaw.present && typeof disabledRaw.value !== 'boolean') {
    return errorResponse('Invalid disabled', 400);
  }
  if (hideEmailRaw.present && hideEmailRaw.value !== null
    && typeof hideEmailRaw.value !== 'boolean') {
    return errorResponse('Invalid hideEmail', 400);
  }
  const notesRaw = getAliasedProp(body, ['notes', 'Notes']);
  const passwordRaw = getAliasedProp(body, ['password', 'Password']);
  const passwordNotesError = invalidSendPasswordOrNotes(passwordRaw, notesRaw);
  if (passwordNotesError) return passwordNotesError;
  const authTypeRaw = getAliasedProp(body, ['authType', 'AuthType']);
  const emailsRaw = getAliasedProp(body, ['emails', 'Emails']);

  const requestedAuthType = parseSendAuthType(authTypeRaw.value);
  if (authTypeRaw.present && requestedAuthType === null) {
    return errorResponse('Invalid authType', 400);
  }
  if (requestedAuthType === SendAuthType.Email) {
    return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
  }

  const normalizedEmails = normalizeEmails(emailsRaw.value);
  // deep2760: emails ''/[] mean "none" and normalize to null, not 400.
  if (emailsRaw.present && emailsRaw.value !== null && emailsRaw.value !== ''
    && !(Array.isArray(emailsRaw.value) && emailsRaw.value.length === 0)
    && normalizedEmails === null) {
    return errorResponse('Invalid emails', 400);
  }
  if (normalizedEmails) {
    return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
  }

  const now = new Date().toISOString();
  const send: Send = {
    id: generateUUID(),
    userId,
    type: sendType,
    name: nameRaw.value.trim(),
    notes: typeof notesRaw.value === 'string' ? notesRaw.value.trim() : null,
    data: JSON.stringify(sendData),
    key: typeof keyRaw.value === 'string' ? keyRaw.value.trim() : keyRaw.value,
    passwordHash: null,
    passwordSalt: null,
    passwordIterations: null,
    authType: requestedAuthType ?? SendAuthType.None,
    emails: normalizedEmails,
    maxAccessCount: maxAccess.value,
    accessCount: 0,
    disabled: typeof disabledRaw.value === 'boolean' ? disabledRaw.value : false,
    hideEmail: typeof hideEmailRaw.value === 'boolean' ? hideEmailRaw.value : null,
    createdAt: now,
    updatedAt: now,
    expirationDate: expirationDate ? expirationDate.toISOString() : null,
    deletionDate: deletionDate.toISOString(),
  };

  // deep21840: the response sentinel is not a password; a create
  // echoing it (cloned payload) must not mint a known password.
  if (typeof passwordRaw.value === 'string' && passwordRaw.value.length > 0
    && passwordRaw.value !== SEND_PASSWORD_SET_SENTINEL) {
    await setSendPassword(send, passwordRaw.value);
  } else if (send.authType === SendAuthType.Password) {
    return errorResponse('Password is required for password auth', 400);
  }

  if (send.authType !== SendAuthType.Email) {
    send.emails = null;
  }

  // Pre-bump the revision BEFORE the INSERT (import precedent): a
  // user-key rotation whose snapshot/id-set precheck ran before
  // this create must fail its in-batch revision guard instead of
  // committing a transform set that excludes this row (it would
  // stay wrapped under the old user key). The stamp predicate
  // below covers the other order (rotation commits first), and
  // the post-create bump stays so clients sync the landed row.
  await storage.updateRevisionDate(userId);
  // Stamp predicate: refuse to land an old-key Send if a rotation
  // or password change committed while this create was in flight.
  if (!(await storage.saveSend(send,
      createStamp ? { expectedSecurityStamp: createStamp } : {}))) {
    return errorResponse(
      'Vault changed during Send creation; sync and retry', 409);
  }
  await bumpRevisionAfterSendCreate(request, env, storage, send);

  return jsonResponse(sendToResponse(send));
}

export async function handleCreateFileSendV2(request: Request, env: Env, userId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Entry stamp for the create predicate + upload token below
  // (rotation guard): captured before validation so a rotation
  // committing mid-create is refused by the INSERT predicate
  // instead of the late read adopting the new stamp for a row
  // wrapped under the old user key. The null check stays at the
  // fail-before-persisting gate below, so malformed requests
  // still answer 400 ahead of the 500.
  const securityStamp = await ownerSecurityStamp(env, userId);
  const maxFileSize = getBlobStorageMaxBytes(env, LIMITS.send.maxFileSizeBytes);

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  // deep5280: conflicting camelCase/PascalCase duplicates of a known
  // field must not silently shadow one another.
  const aliasConflict = findSendAliasConflict(body);
  if (aliasConflict) {
    return errorResponse(`Conflicting values for ${aliasConflict}`, 400);
  }
  const snakeFieldError = snakeProtectionFieldError(body);
  if (snakeFieldError) return snakeFieldError;

  const typeRaw = getAliasedProp(body, ['type', 'Type']);
  const sendType = parseSendType(typeRaw.value);
  if (sendType !== SendType.File) {
    return errorResponse('Send content is not a file', 400);
  }

  const fileLengthRaw = getAliasedProp(body, ['fileLength', 'FileLength']);
  const fileLengthParsed = parseFileLength(fileLengthRaw.value);
  if (!fileLengthParsed.ok) return fileLengthParsed.response;
  if (fileLengthParsed.value > maxFileSize) {
    return errorResponse('Send storage limit exceeded with this file', 400);
  }

  const nameRaw = getAliasedProp(body, ['name', 'Name']);
  const keyRaw = getAliasedProp(body, ['key', 'Key']);
  const deletionDateRaw = getAliasedProp(body, ['deletionDate', 'DeletionDate']);
  const fileRaw = getAliasedProp(body, ['file', 'File']);

  if (typeof nameRaw.value !== 'string' || !nameRaw.value.trim()) {
    return errorResponse('Name is required', 400);
  }
  if (typeof keyRaw.value !== 'string' || !keyRaw.value.trim()) {
    return errorResponse('Key is required', 400);
  }

  const deletionDate = parseDate(deletionDateRaw.value);
  if (!deletionDate) {
    return errorResponse('Invalid deletionDate', 400);
  }
  const deletionValidation = validateDeletionDate(deletionDate);
  if (deletionValidation) return deletionValidation;

  const fileData = sanitizeSendData(fileRaw.value, 'file');
  if (!fileData || typeof fileData.fileName !== 'string' || !fileData.fileName) {
    return errorResponse('Send data not provided', 400);
  }
  if (conflictingTopLevelSendFileName(body, fileData.fileName)) {
    return errorResponse('Conflicting values for fileName', 400);
  }
  const fileEncError = invalidSendEncStringFields([
    ['name', nameRaw.value, undefined],
    ['notes', getAliasedProp(body, ['notes', 'Notes']).value, undefined],
    ['key', keyRaw.value, undefined],
    ['fileName', fileData.fileName, undefined],
  ]);
  if (fileEncError) return fileEncError;
  const fileLengthError = validateSendFieldLengths({
    name: nameRaw.value,
    notes: getAliasedProp(body, ['notes', 'Notes']).value,
    key: typeof keyRaw.value === 'string' ? keyRaw.value.trim() : keyRaw.value,
    password: getAliasedProp(body, ['password', 'Password']).value,
    data: fileData,
  });
  if (fileLengthError) return fileLengthError;

  const fileId = generateUUID();
  fileData.id = fileId;
  fileData.size = fileLengthParsed.value;
  fileData.sizeName = formatSize(fileLengthParsed.value);

  const maxAccessRaw = getAliasedProp(body, ['maxAccessCount', 'MaxAccessCount']);
  const maxAccess = parseMaxAccessCount(maxAccessRaw.value);
  if (!maxAccess.ok) return maxAccess.response;

  const expirationRaw = getAliasedProp(body, ['expirationDate', 'ExpirationDate']);
  const expirationDate = expirationRaw.value === null || expirationRaw.value === undefined
    ? null
    : parseDate(expirationRaw.value);
  if (expirationRaw.value !== null && expirationRaw.value !== undefined && !expirationDate) {
    return errorResponse('Invalid expirationDate', 400);
  }
  if (expirationDate && expirationDate.getTime() > deletionDate.getTime()) {
    return errorResponse('expirationDate must not be after deletionDate', 400);
  }
  // deep1320: a Send cannot be created already expired.
  if (expirationDate && expirationDate.getTime() <= Date.now()) {
    return errorResponse('expirationDate must be in the future', 400);
  }

  const disabledRaw = getAliasedProp(body, ['disabled', 'Disabled']);
  const hideEmailRaw = getAliasedProp(body, ['hideEmail', 'HideEmail']);
  if (disabledRaw.present && typeof disabledRaw.value !== 'boolean') {
    return errorResponse('Invalid disabled', 400);
  }
  if (hideEmailRaw.present && hideEmailRaw.value !== null
    && typeof hideEmailRaw.value !== 'boolean') {
    return errorResponse('Invalid hideEmail', 400);
  }
  const notesRaw = getAliasedProp(body, ['notes', 'Notes']);
  const passwordRaw = getAliasedProp(body, ['password', 'Password']);
  const passwordNotesError = invalidSendPasswordOrNotes(passwordRaw, notesRaw);
  if (passwordNotesError) return passwordNotesError;
  const authTypeRaw = getAliasedProp(body, ['authType', 'AuthType']);
  const emailsRaw = getAliasedProp(body, ['emails', 'Emails']);

  const requestedAuthType = parseSendAuthType(authTypeRaw.value);
  if (authTypeRaw.present && requestedAuthType === null) {
    return errorResponse('Invalid authType', 400);
  }
  if (requestedAuthType === SendAuthType.Email) {
    return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
  }

  const normalizedEmails = normalizeEmails(emailsRaw.value);
  // deep2760: emails ''/[] mean "none" and normalize to null, not 400.
  if (emailsRaw.present && emailsRaw.value !== null && emailsRaw.value !== ''
    && !(Array.isArray(emailsRaw.value) && emailsRaw.value.length === 0)
    && normalizedEmails === null) {
    return errorResponse('Invalid emails', 400);
  }
  if (normalizedEmails) {
    return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
  }

  const now = new Date().toISOString();
  const send: Send = {
    id: generateUUID(),
    userId,
    type: sendType,
    name: nameRaw.value.trim(),
    notes: typeof notesRaw.value === 'string' ? notesRaw.value.trim() : null,
    data: JSON.stringify(fileData),
    key: typeof keyRaw.value === 'string' ? keyRaw.value.trim() : keyRaw.value,
    passwordHash: null,
    passwordSalt: null,
    passwordIterations: null,
    authType: requestedAuthType ?? SendAuthType.None,
    emails: normalizedEmails,
    maxAccessCount: maxAccess.value,
    accessCount: 0,
    disabled: typeof disabledRaw.value === 'boolean' ? disabledRaw.value : false,
    hideEmail: typeof hideEmailRaw.value === 'boolean' ? hideEmailRaw.value : null,
    createdAt: now,
    updatedAt: now,
    expirationDate: expirationDate ? expirationDate.toISOString() : null,
    deletionDate: deletionDate.toISOString(),
    // Pending until the one claimed upload lands; see
    // claimSendFileUpload. Text Sends stay completed/closed (0).
    fileUploadPending: 1,
    fileUploadPendingSince: Date.now(),
  };

  // deep21840: sentinel on create is not a password (see text create).
  if (typeof passwordRaw.value === 'string' && passwordRaw.value.length > 0
    && passwordRaw.value !== SEND_PASSWORD_SET_SENTINEL) {
    await setSendPassword(send, passwordRaw.value);
  } else if (send.authType === SendAuthType.Password) {
    return errorResponse('Password is required for password auth', 400);
  }

  if (send.authType !== SendAuthType.Email) {
    send.emails = null;
  }

  // deep6240: same fail-before-persisting gate as attachment
  // creation — with no blob backend the upload could never land,
  // so do not leave a stranded pending file Send behind.
  if (!getBlobStorageKind(env)) {
    return errorResponse('Attachment storage is not configured', 500);
  }
  // Fail before persisting: a missing JWT secret must not leave a
  // saved file Send whose upload token can never be issued.
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }
  if (!securityStamp) {
    return errorResponse('Server configuration error', 500);
  }
  // deep37440 B2: pre-sign the upload token BEFORE saving the
  // row (attachment-creation rule), so a signing failure cannot
  // strand a pending file Send the client was told failed.
  const uploadToken = await createSendFileUploadToken(userId, send.id, fileId, jwtSecret, securityStamp);
  // Pre-bump before the INSERT, like text-Send create/import: a
  // rotation snapshot taken before this create must fail its
  // revision guard rather than commit a set excluding this row.
  await storage.updateRevisionDate(userId);
  if (!(await storage.saveSend(send, { expectedSecurityStamp: securityStamp }))) {
    return errorResponse(
      'Vault changed during Send creation; sync and retry', 409);
  }
  await bumpRevisionAfterSendCreate(request, env, storage, send);

  return jsonResponse({
    fileUploadType: 1,
    object: 'send-fileUpload',
    url: buildDirectUploadUrl(request, `/api/sends/${send.id}/file/${fileId}`, uploadToken),
    sendResponse: sendToResponse(send),
  });
}

export async function handleGetSendFileUpload(
  request: Request,
  env: Env,
  userId: string,
  sendId: string,
  fileId: string
): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  if (!send || send.userId !== userId) {
    return errorResponse('Send not found', 404);
  }
  // deep2520: a deletion-due Send gets no fresh upload token (the
  // signed-token route already refused; the authenticated one did
  // not, resurrecting a Send past its deletion date).
  if (await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found', 404);
  }
  if (send.type !== SendType.File) {
    return errorResponse('Send is not a file type send.', 400);
  }

  const sendData = parseStoredSendData(send);
  const expectedFileId = typeof sendData.id === 'string' ? sendData.id : null;
  if (!expectedFileId || expectedFileId !== fileId) {
    return errorResponse('Send file does not match send data.', 400);
  }
  // deep1080: only a pending upload may (re)issue a token; a claimed
  // or completed file must not get a fresh upload URL.
  // deep6240: fail closed — a state read failure (or a vanished
  // row) must not reissue an upload token for a file that may
  // already be claimed/completed.
  let stateRow: { file_upload_pending: number | null } | null;
  try {
    stateRow = await env.DB
      .prepare('SELECT file_upload_pending FROM sends WHERE id = ? LIMIT 1')
      .bind(send.id)
      .first<{ file_upload_pending: number | null }>();
  } catch {
    return errorResponse('Send file upload state could not be confirmed. Try again.', 500);
  }
  if (!stateRow || Number(stateRow.file_upload_pending) !== 1) {
    return errorResponse('Send file has already been uploaded', 409);
  }
  const uploadObjectKey = trySendFileObjectKey(send.id, fileId);
  if (!uploadObjectKey) {
    return errorResponse('Send file does not match send data.', 400);
  }
  if (await blobObjectExists(env, uploadObjectKey)) {
    return errorResponse('Send file has already been uploaded', 409);
  }
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }
  const securityStamp = await ownerSecurityStamp(env, userId);
  if (!securityStamp) {
    return errorResponse('Server configuration error', 500);
  }
  const uploadToken = await createSendFileUploadToken(userId, send.id, fileId, jwtSecret, securityStamp);

  return jsonResponse({
    fileUploadType: 1,
    object: 'send-fileUpload',
    url: buildDirectUploadUrl(request, `/api/sends/${send.id}/file/${fileId}`, uploadToken),
    sendResponse: sendToResponse(send),
  });
}

export async function handleUploadSendFile(
  request: Request,
  env: Env,
  userId: string,
  sendId: string,
  fileId: string
): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  if (!send || send.userId !== userId) {
    return errorResponse('Send not found. Unable to save the file.', 404);
  }
  // deep2520: same deletion-date gate as the signed-token route.
  if (await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found. Unable to save the file.', 404);
  }
  if (send.type !== SendType.File) {
    return errorResponse('Send is not a file type send.', 400);
  }

  return processSendFileUpload(request, env, send, fileId);
}

export async function handlePublicUploadSendFile(
  request: Request,
  env: Env,
  sendId: string,
  fileId: string
): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwtSecret = getSafeJwtSecret(env);
  if (!jwtSecret) {
    return errorResponse('Server configuration error', 500);
  }

  const token = new URL(request.url).searchParams.get('token');
  if (!token) {
    return errorResponse('Token required', 401);
  }

  const claims = await verifySendFileUploadToken(token, jwtSecret);
  if (!claims) {
    return errorResponse('Invalid or expired token', 401);
  }
  if (claims.sendId !== sendId || claims.fileId !== fileId) {
    return errorResponse('Token mismatch', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, claims.userId);
  if (!send || send.userId !== claims.userId) {
    return errorResponse('Send not found. Unable to save the file.', 404);
  }
  if (send.type !== SendType.File) {
    return errorResponse('Send is not a file type send.', 400);
  }
  // deep2280: banned owners / past-deletion Sends must not accept uploads.
  // deep115440 batch11: the same owner read carries the current
  // security stamp; a rotation since minting kills the token.
  const ownerRow = await env.DB
    .prepare('SELECT status, security_stamp FROM users WHERE id = ? LIMIT 1')
    .bind(send.userId)
    .first<{ status: string | null; security_stamp: string | null }>()
    .catch(() => null);
  if (ownerRow?.status !== 'active' || isSendDeletionDue(send)) {
    return errorResponse('Send not found. Unable to save the file.', 404);
  }
  if (!await fileTokenStampMatches(claims.stampDigest, jwtSecret, ownerRow.security_stamp)) {
    return errorResponse('Invalid or expired token', 401);
  }

  return processSendFileUpload(request, env, send, fileId);
}

export async function handleUpdateSend(request: Request, env: Env, userId: string, sendId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  // Past its deletion date the Send is purged, not editable: pushing the
  // date out again must not resurrect it.
  if (!send || send.userId !== userId || await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found', 404);
  }
  const expectedUpdatedAt = send.updatedAt;
  // Stored protection state, captured before any field below mutates
  // the in-memory send; the proof check compares against this.
  const originalPasswordHash = send.passwordHash;
  const originalAuthType = send.authType;
  const originalEmails = send.emails;
  // deep18240: stored dates read through the shared parser, so a
  // legacy epoch deletion/expiration compares as its instant
  // instead of NaN (which silently disabled the moved-earlier
  // proof, the widening check and the expiration<=deletion rule).
  // ISO rows read exactly as Date.parse did.
  const originalDeletionMs = parseStoredSendDateMs(send.deletionDate);
  // Stored access limits, likewise captured before mutation: widening
  // any of them (re-enable, higher/unlimited maxAccessCount, later or
  // cleared expirationDate) takes proof; tightening, equality and
  // omission stay session-only.
  const originalDisabled = send.disabled;
  const originalMaxAccessCount = send.maxAccessCount;
  const originalExpirationMs = send.expirationDate ? parseStoredSendDateMs(send.expirationDate) : NaN;
  let accessWidened = false;
  // Stored hideEmail/key, likewise: revealing a hidden creator email
  // (true -> false/null) or rewriting the key takes proof; echoing the
  // stored values, hiding the email, or omitting the fields does not.
  const originalHideEmail = send.hideEmail;
  const originalKey = send.key;
  const originalSendName = send.name;
  const originalSendNotes = send.notes;
  // Stored text data, likewise: rewriting it (or extending the deletion
  // date) counts against the volume budget below.
  const originalData = send.data;
  // deep2520: full pre-edit snapshot for the no-op check below.
  const originalSendSnapshot = { ...send };
  let deletionMovedLater = false;
  let textOverwritten = false;
  let emailRevealed = false;
  let keyRewritten = false;

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  // deep5280: conflicting camelCase/PascalCase duplicates of a known
  // field must not silently shadow one another.
  const aliasConflict = findSendAliasConflict(body);
  if (aliasConflict) {
    return errorResponse(`Conflicting values for ${aliasConflict}`, 400);
  }
  const snakeFieldError = snakeProtectionFieldError(body);
  if (snakeFieldError) return snakeFieldError;

  const typeRaw = getAliasedProp(body, ['type', 'Type']);
  if (typeRaw.present) {
    const incomingType = parseSendType(typeRaw.value);
    if (incomingType === null) {
      return errorResponse('Invalid Send type', 400);
    }
    if (incomingType !== send.type) {
      return errorResponse("Sends can't change type", 400);
    }
  }

  const deletionRaw = getAliasedProp(body, ['deletionDate', 'DeletionDate']);
  let deletionMovedEarlier = false;
  // deep17040: echoing the stored deletionDate verbatim keeps it
  // as-is (same exemption as expirationDate below) instead of
  // 400ing every edit of a legacy row whose stored value is
  // unparseable, epoch-shaped, or beyond the new-value window.
  // Any different value still goes through strict parse/validate.
  // deep18240: responses now render an epoch deletionDate as ISO,
  // so echoing that same instant back is the same unchanged echo
  // (stored epoch rows only; ISO rows keep the verbatim rule).
  // deep55440 C5: the exemption is the instant, not the spelling —
  // echoing the stored deletion moment in another accepted shape
  // (offset form, no-millis, epoch, space separator) is the same
  // unchanged echo, so a legacy row beyond the new-value window
  // stays editable. A verbatim echo of an unparseable stored value
  // keeps the deep17040 exemption; NaN never equals NaN here.
  const deletionEchoUnchanged = typeof deletionRaw.value === 'string'
    && deletionRaw.value !== ''
    && (deletionRaw.value === originalSendSnapshot.deletionDate
      || (Number.isFinite(originalDeletionMs)
        && parseStoredSendDateMs(deletionRaw.value) === originalDeletionMs));
  if (deletionRaw.present && !deletionEchoUnchanged) {
    const deletionDate = parseDate(deletionRaw.value);
    if (!deletionDate) return errorResponse('Invalid deletionDate', 400);
    const deletionValidation = validateDeletionDate(deletionDate);
    if (deletionValidation) return deletionValidation;
    // Strictly earlier than the stored date is destructive (see
    // the wording block above); equal or later is an ordinary
    // edit. No tolerance window: repeated sub-tolerance moves would
    // walk the date to now one step at a time.
    // deep31440: a legacy unparseable (NaN) stored deletionDate
    // cannot be shown to move later — replacing it with any real
    // date counts as moved-earlier for proof purposes, or a stolen
    // session could schedule (or indefinitely extend) destruction
    // of a Send whose stored date no comparison could guard.
    // Echoing the stored value verbatim above stays exempt.
    deletionMovedEarlier = !Number.isFinite(originalDeletionMs)
      || deletionDate.getTime() < originalDeletionMs;
    deletionMovedLater = Number.isFinite(originalDeletionMs)
      && deletionDate.getTime() > originalDeletionMs;
    send.deletionDate = deletionDate.toISOString();
  }

  const expirationRaw = getAliasedProp(body, ['expirationDate', 'ExpirationDate']);
  if (expirationRaw.present) {
    // deep2760: echoing an unparseable legacy stored value verbatim
    // keeps it as-is instead of 400ing every edit of the row.
    if (typeof expirationRaw.value === 'string' && expirationRaw.value !== ''
      && expirationRaw.value === originalSendSnapshot.expirationDate) {
      // unchanged; send.expirationDate already holds the stored value
    } else if (expirationRaw.value === null || expirationRaw.value === '') {
      // Clearing a stored expiration widens access (even an already
      // past one: clearing revives the Send until its deletion date);
      // clearing when none is stored is an equal round-trip.
      // deep2760: a non-empty unparseable legacy value counts too —
      // clearing it removes whatever limit it represented.
      if (originalSendSnapshot.expirationDate) accessWidened = true;
      send.expirationDate = null;
    } else {
      const expiration = parseDate(expirationRaw.value);
      if (!expiration) return errorResponse('Invalid expirationDate', 400);
      // deep1320: moving expiration into the past kills the Send
      // without deletion proof; echoing the stored past value is
      // allowed so legacy rows stay editable.
      if (expiration.getTime() <= Date.now()
        && expiration.getTime() !== originalExpirationMs) {
        return errorResponse('expirationDate must be in the future', 400);
      }
      // Strictly later than stored widens; equal/earlier, or setting a
      // first expiration where none was stored, tightens or matches.
      // deep2760: replacing a non-empty unparseable legacy value
      // cannot be shown to tighten, so it widens for proof purposes.
      if (originalSendSnapshot.expirationDate
        && (!Number.isFinite(originalExpirationMs)
          || expiration.getTime() > originalExpirationMs)) {
        accessWidened = true;
      }
      send.expirationDate = expiration.toISOString();
    }
  }

  if (send.expirationDate
    && parseStoredSendDateMs(send.expirationDate) > parseStoredSendDateMs(send.deletionDate)) {
    return errorResponse('expirationDate must not be after deletionDate', 400);
  }
  const nameRaw = getAliasedProp(body, ['name', 'Name']);
  if (nameRaw.present) {
    if (typeof nameRaw.value !== 'string' || !nameRaw.value.trim()) {
      return errorResponse('Name is required', 400);
    }
    send.name = nameRaw.value.trim();
  }

  const keyRaw = getAliasedProp(body, ['key', 'Key']);
  if (keyRaw.present) {
    if (typeof keyRaw.value !== 'string' || !keyRaw.value.trim()) {
      return errorResponse('Key is required', 400);
    }
    // deep3600: compare trimmed — echoing the stored key with
    // surrounding whitespace is not a re-key and takes no proof;
    // a genuinely different key still does.
    if (keyRaw.value.trim() !== String(originalKey || '').trim()) keyRewritten = true;
    send.key = keyRaw.value.trim();
  }

  const notesRaw = getAliasedProp(body, ['notes', 'Notes']);
  const passwordNotesError = invalidSendPasswordOrNotes(
    getAliasedProp(body, ['password', 'Password']), notesRaw
  );
  if (passwordNotesError) return passwordNotesError;
  if (notesRaw.present) {
    send.notes = typeof notesRaw.value === 'string' ? notesRaw.value.trim() : null;
  }
  // deep1680: stored values captured pre-mutation are the echo
  // exemption; original name/notes are read from the row as loaded
  // (name/notes above only mutate the in-memory copy after capture
  // of originalKey; name/notes originals are re-read here from the
  // pre-edit snapshot fields below).
  const updateEncError = invalidSendEncStringFields([
    ['name', nameRaw.present ? nameRaw.value : undefined, originalSendName],
    ['notes', notesRaw.present ? notesRaw.value : undefined, originalSendNotes],
    ['key', keyRaw.present ? keyRaw.value : undefined, originalKey],
  ]);
  if (updateEncError) return updateEncError;

  const disabledRaw = getAliasedProp(body, ['disabled', 'Disabled']);
  if (disabledRaw.present) {
    if (typeof disabledRaw.value !== 'boolean') {
      return errorResponse('Invalid disabled', 400);
    }
    // Re-enabling a disabled Send widens access; disabling one, or
    // round-tripping the stored flag, does not.
    if (originalDisabled && !disabledRaw.value) accessWidened = true;
    send.disabled = disabledRaw.value;
  }

  const hideEmailRaw = getAliasedProp(body, ['hideEmail', 'HideEmail']);
  if (hideEmailRaw.present) {
    if (hideEmailRaw.value === null) {
      // Clearing a stored true reveals the creator email just like
      // setting false; clearing false/null changes nothing.
      if (originalHideEmail === true) emailRevealed = true;
      send.hideEmail = null;
    } else if (typeof hideEmailRaw.value === 'boolean') {
      if (originalHideEmail === true && hideEmailRaw.value === false) emailRevealed = true;
      send.hideEmail = hideEmailRaw.value;
    } else {
      return errorResponse('Invalid hideEmail', 400);
    }
  }

  const maxAccessRaw = getAliasedProp(body, ['maxAccessCount', 'MaxAccessCount']);
  if (maxAccessRaw.present) {
    // Echoing a legacy stored value (e.g. 0) stays allowed, as does
    // echoing the clamped wire value of an over-limit stored cap
    // (deep23040: the stored value is retained, not lowered).
    const parsedMax = maxAccessRaw.value === originalMaxAccessCount
      ? { ok: true as const, value: originalMaxAccessCount }
      : parseMaxAccessCount(maxAccessRaw.value, originalMaxAccessCount);
    if (!parsedMax.ok) return parsedMax.response;
    // Raising a finite cap, or clearing it to unlimited (null/''),
    // widens access; lowering/equal, or any cap where unlimited was
    // stored, tightens or matches.
    if (originalMaxAccessCount !== null
      && (parsedMax.value === null || parsedMax.value > originalMaxAccessCount)) {
      accessWidened = true;
    }
    send.maxAccessCount = parsedMax.value;
  }

  if (send.type === SendType.Text) {
    const textRaw = getAliasedProp(body, ['text', 'Text']);
    if (textRaw.present) {
      if (invalidSendTextHidden(textRaw.value)) {
        return errorResponse('Invalid hidden', 400);
      }
      const storedTextData = parseStoredSendData({ ...send, data: originalData });
      const textData = sanitizeSendData(textRaw.value, 'text', storedTextData);
      if (!textData) {
        return errorResponse('Send data not provided', 400);
      }
      // deep3600: a text edit must not silently clear stored
      // content — while the stored text is non-empty the new
      // text must be a non-empty string (sanitize already
      // trimmed it). A legacy row whose stored text is already
      // empty stays editable, and omitting text entirely (the
      // metadata-only edit) never reaches here.
      if (typeof storedTextData.text === 'string' && storedTextData.text.trim()
        && (typeof textData.text !== 'string' || !textData.text)) {
        return errorResponse('Send data not provided', 400);
      }
      const textEncError = invalidSendEncStringFields([
        ['text', textData.text, storedTextData.text],
      ]);
      if (textEncError) return textEncError;
      textOverwritten = stableSendDataStringify(textData)
        !== stableSendDataStringify(parseStoredSendData({ ...send, data: originalData }));
      send.data = JSON.stringify(textData);
    }
  }

  // deep3240: a file Send update carrying file/fileName applies the
  // rename (stored id/size/sizeName preserved) or fails loudly —
  // previously it was silently dropped and reported as success.
  if (send.type === SendType.File) {
    const fileRaw = getAliasedProp(body, ['file', 'File']);
    const fileNameRaw = getAliasedProp(body, ['fileName', 'FileName']);
    if (fileRaw.present || fileNameRaw.present) {
      const storedFileData = parseStoredSendData({ ...send, data: originalData });
      const incoming = fileRaw.present
        ? sanitizeSendData(fileRaw.value, 'file', storedFileData)
        : { fileName: fileNameRaw.value };
      // deep14640: both sources sent and disagreeing is a 400,
      // not a silent nested-wins rename.
      if (fileRaw.present
        && conflictingTopLevelSendFileName(body, incoming?.fileName)) {
        return errorResponse('Conflicting values for fileName', 400);
      }
      // deep122640 B3: id/size/sizeName are server-preserved on
      // update; a differing value must fail loudly, not vanish.
      const storedFieldMismatch = sendFileStoredFieldMismatch(
        incoming, storedFileData);
      if (storedFieldMismatch) {
        return errorResponse(
          `Conflicting values for ${storedFieldMismatch}`, 400);
      }
      const nextFileName = typeof incoming?.fileName === 'string'
        ? incoming.fileName.trim() : '';
      if (!nextFileName) {
        return errorResponse('Send fileName is required', 400);
      }
      const fileEncError = invalidSendEncStringFields([
        ['fileName', nextFileName, storedFileData.fileName],
      ]);
      if (fileEncError) return fileEncError;
      if (nextFileName !== storedFileData.fileName) {
        // A rename must not bypass the data cap (a huge new fileName,
        // or preserved legacy fields already over it).
        const nextFileData = { ...storedFileData, fileName: nextFileName };
        const fileDataLengthError = validateSendFieldLengths({ data: nextFileData });
        if (fileDataLengthError) return fileDataLengthError;
        textOverwritten = true;
        send.data = JSON.stringify(nextFileData);
      }
    }
  }

  const authTypeRaw = getAliasedProp(body, ['authType', 'AuthType']);
  // deep55440 C6: a legacy email-auth row stays editable — echoing
  // its stored authType/emails unchanged is retained as-is instead
  // of 501ing every edit. Only a changed or newly requested email
  // auth is unsupported; clearing it (authType None, emails null)
  // still takes the protection proof below.
  const legacyEmailAuth = Number(originalAuthType) === SendAuthType.Email;
  if (authTypeRaw.present) {
    const parsedAuthType = parseSendAuthType(authTypeRaw.value);
    if (parsedAuthType === null) {
      return errorResponse('Invalid authType', 400);
    }
    if (parsedAuthType === SendAuthType.Email && !legacyEmailAuth) {
      return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
    }
    send.authType = parsedAuthType;
    if (parsedAuthType !== SendAuthType.Email) {
      send.emails = null;
    }
  }

  const emailsRaw = getAliasedProp(body, ['emails', 'Emails']);
  if (emailsRaw.present) {
    const normalizedEmails = normalizeEmails(emailsRaw.value);
    // deep2760: emails ''/[] mean "none" and normalize to null, not 400.
    if (emailsRaw.value !== null && emailsRaw.value !== ''
      && !(Array.isArray(emailsRaw.value) && emailsRaw.value.length === 0)
      && normalizedEmails === null) {
      return errorResponse('Invalid emails', 400);
    }
    const emailsEchoUnchanged = legacyEmailAuth
      && normalizedEmails !== null
      && normalizedEmails === originalEmails
      && (!authTypeRaw.present
        || parseSendAuthType(authTypeRaw.value) === SendAuthType.Email);
    if (normalizedEmails && !emailsEchoUnchanged) {
      return errorResponse(SEND_EMAIL_AUTH_UNSUPPORTED_MESSAGE, 501);
    }
    send.emails = normalizedEmails;
    if (send.emails) {
      send.authType = SendAuthType.Email;
    } else if (Number(send.authType) === SendAuthType.Email && originalEmails) {
      // Clearing stored emails drops email auth (proof below);
      // echoing an already-empty legacy email-auth row retains it.
      send.authType = SendAuthType.None;
    }
  }

  // Explicit authType=None removes protection entirely: any stored
  // password is cleared below, after the password field is applied, so
  // a round-tripped verifier cannot resurrect it.
  const explicitAuthTypeNone = authTypeRaw.present
    && parseSendAuthType(authTypeRaw.value) === SendAuthType.None;

  const passwordRaw = getAliasedProp(body, ['password', 'Password']);
  const updateLengthError = validateSendFieldLengths({
    name: nameRaw.present ? nameRaw.value : undefined,
    notes: notesRaw.present ? notesRaw.value : undefined,
    key: keyRaw.present ? keyRaw.value : undefined,
    password: passwordRaw.present ? passwordRaw.value : undefined,
    data: send.type === SendType.Text && textRawPresent(body) ? parseStoredSendData(send) : null,
  });
  if (updateLengthError) return updateLengthError;
  // Protection change detection against the stored state, before any
  // mutation below: setting/changing the password, dropping
  // authType to None, or clearing emails all
  // weaken (or re-key) the Send's protection and take proof. A
  // round-tripped sentinel/verifier or password: null is "unchanged" and stays
  // session-only, as do ordinary edits.
  // An empty-string password on update means "unchanged", like null:
  // clients that always send the field must not silently strip the
  // Send's password (and authType) on an ordinary edit. Removing the
  // password goes through authType=None or the remove-password route,
  // both proof-gated.
  const passwordChange = passwordRaw.present && typeof passwordRaw.value === 'string'
    && passwordRaw.value.length > 0
    && passwordRaw.value !== originalPasswordHash
    && passwordRaw.value !== SEND_PASSWORD_SET_SENTINEL;
  // Some clients round-trip the opaque password field from the owner response.
  // Preserve it rather than treating it as a new password: that is
  // the deep21840 sentinel today, and the stored verifier itself
  // for a stale client still holding a pre-sentinel response.
  if (passwordRaw.present && typeof passwordRaw.value === 'string' && passwordRaw.value.length > 0
    && passwordRaw.value !== send.passwordHash
    && passwordRaw.value !== SEND_PASSWORD_SET_SENTINEL) {
    await setSendPassword(send, passwordRaw.value);
  }

  if (explicitAuthTypeNone) {
    await setSendPassword(send, null);
    send.authType = SendAuthType.None;
    send.emails = null;
  }

  if (send.authType === SendAuthType.Password && !send.passwordHash) {
    return errorResponse('Password is required for password auth', 400);
  }

  const protectionChange = passwordChange
    || (Number(originalAuthType) !== SendAuthType.None && Number(send.authType) === SendAuthType.None)
    || (explicitAuthTypeNone && !!originalPasswordHash)
    || (!!originalEmails && !send.emails);
  const sensitiveChange = protectionChange || deletionMovedEarlier
    || accessWidened || emailRevealed || keyRewritten;
  // deep20640: an actual name/notes change is an overwrite of stored
  // Send content like a text rewrite; echoing the stored values (the
  // ordinary client round-trip, whitespace-trimmed above) is not.
  const metadataOverwritten = send.name !== originalSendName
    || send.notes !== originalSendNotes;
  const budgetCountedChange = textOverwritten || deletionMovedLater
    || metadataOverwritten;
  // deep2520: a byte-equivalent round-trip writes nothing — no CAS
  // save, no revision bump, no sync fan-out, and no budget/proof
  // burn. Compared field-by-field against the pre-edit snapshot
  // (data via the stable stringify, so key order alone is a no-op).
  const sendUnchanged = !sensitiveChange && !textOverwritten && !deletionMovedLater
    && send.type === originalSendSnapshot.type
    && send.name === originalSendSnapshot.name
    && send.notes === originalSendSnapshot.notes
    && send.key === originalSendSnapshot.key
    && send.authType === originalSendSnapshot.authType
    && send.emails === originalSendSnapshot.emails
    && send.maxAccessCount === originalSendSnapshot.maxAccessCount
    && send.disabled === originalSendSnapshot.disabled
    && send.hideEmail === originalSendSnapshot.hideEmail
    && send.expirationDate === originalSendSnapshot.expirationDate
    && send.deletionDate === originalSendSnapshot.deletionDate
    && send.passwordHash === originalSendSnapshot.passwordHash
    && stableSendDataStringify(parseStoredSendData(send))
      === stableSendDataStringify(parseStoredSendData(originalSendSnapshot));
  if (sendUnchanged) {
    return jsonResponse(sendToResponse(originalSendSnapshot));
  }
  // Volume budget (see SEND_OVERWRITE_FREE_PER_HOUR): counted after every
  // validation above so a refused edit never burns allowance. An edit
  // already taking proof for a sensitive part does not also burn
  // allowance; its successful proof resets the budget instead.
  const overwriteBudgetKey = `${userId}:send-overwrite`;
  let bulkOverwrite = false;
  let overwriteBucketKey: string | undefined;
  if (budgetCountedChange && !sensitiveChange) {
    try {
      const allowance = await new RateLimitService(env.DB).consumeBudgetWithWindow(
        overwriteBudgetKey, SEND_OVERWRITE_FREE_PER_HOUR, SEND_OVERWRITE_WINDOW_SECONDS
      );
      bulkOverwrite = !allowance.allowed;
      overwriteBucketKey = allowance.bucketKey;
    } catch {
      // Limiter-store failure falls open, as with the cipher gate: the
      // counter lives in the same D1 as the Send write itself.
      bulkOverwrite = false;
    }
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (sensitiveChange || bulkOverwrite) {
    // One proof covers every sensitive part of the edit; every field
    // above is validated first so an invalid request never burns a code.
    const wording = sendUpdateProofWording(
      protectionChange, deletionMovedEarlier, accessWidened, emailRevealed, keyRewritten,
      bulkOverwrite && textOverwritten, bulkOverwrite && deletionMovedLater,
      bulkOverwrite && metadataOverwritten
    );
    const denied = await verifySensitiveOperationProof(
      env, storage, userId,
      body && typeof body === 'object' ? body as Record<string, unknown> : {},
      wording, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
    // closeout3: allowance clear deferred until the save lands
    // (below); a failed CAS must not hand out a free block.
  }

  send.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  let saved: boolean;
  try {
    saved = await storage.saveSend(send, { mustExist: true, expectedUpdatedAt });
  } catch (error) {
    // deep17040: a throwing save burns no more overwrite allowance
    // than a failed CAS (below) — refund under the same condition,
    // then rethrow so the failure still surfaces as before.
    if (budgetCountedChange && !sensitiveChange && !bulkOverwrite) {
      await new RateLimitService(env.DB).refundBudgetWithWindow(
        overwriteBudgetKey, SEND_OVERWRITE_WINDOW_SECONDS, 1, overwriteBucketKey
      ).catch(() => undefined);
    }
    throw error;
  }
  if (!saved) {
    // deep1080: a failed CAS must not burn the overwrite allowance.
    if (budgetCountedChange && !sensitiveChange && !bulkOverwrite) {
      await new RateLimitService(env.DB).refundBudgetWithWindow(
        overwriteBudgetKey, SEND_OVERWRITE_WINDOW_SECONDS, 1, overwriteBucketKey
      ).catch(() => undefined);
    }
    return attachRotatedRecoveryCode(await sendCasFailureResponse(storage, sendId, userId), stepUpResult);
  }
  if (budgetCountedChange && (sensitiveChange || bulkOverwrite)) {
    // One proof covers the next allowance block of overwrites/extensions.
    try {
      await new RateLimitService(env.DB).clearBudgetWithWindow(
        overwriteBudgetKey, SEND_OVERWRITE_WINDOW_SECONDS, overwriteBucketKey
      );
    } catch {
      // Allowance stays exhausted; the next overwrite proves again.
    }
  }
  // deep3480: sensitive edits (protection/access widening) leave the
  // same audit trace as delete/remove-password.
  if (sensitiveChange) {
    await writeSendAudit(storage, request, userId, 'send.update.sensitive', { id: send.id });
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifySendUpdateForRequest(request, env, send.id, userId, revisionDate);

  return attachRotatedRecoveryCode(jsonResponse(sendToResponse(send)), stepUpResult);
}

export async function handleDeleteSend(request: Request, env: Env, userId: string, sendId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  if (!send || send.userId !== userId) {
    return errorResponse('Send not found', 404);
  }
  // Irreversible destruction takes fresh proof (master password +
  // step-up), checked after existence so a missing Send never burns a
  // one-time code. Official clients send no body on DELETE and are
  // refused with Web Vault guidance.
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId, await readOptionalJsonBody(request), SEND_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const fileData = send.type === SendType.File ? parseStoredSendData(send) : null;
  const fileId = fileData && typeof fileData.id === 'string' ? fileData.id : null;
  // deep15840: a concurrent delete already removed the row — this
  // call deleted nothing, so skip the blob delete, revision bump,
  // sync notify and audit, and still answer 200 (the Send is gone,
  // which is what the caller asked for).
  if (!await storage.deleteSend(sendId, userId)) {
    return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
  }
  if (fileId) {
    // The row is already gone; a blob-store failure only orphans the
    // object (reconciliation cleans it) and must not 500 the delete.
    // deep21840: an illegal legacy key segment throws while building
    // the key, before .catch could attach — skip that blob instead.
    try {
      await deleteBlobObject(env, getSendFileObjectKey(send.id, fileId));
    } catch (error) {
      console.warn('Send blob delete failed; object orphaned for reconciliation', error);
    }
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifySendDeleteForRequest(request, env, sendId, userId, revisionDate);
  await writeSendAudit(storage, request, userId, 'send.delete', {
    id: sendId,
    type: send.type,
  });

  return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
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
    const alias = parseBulkIds(record[key]);
    if (!alias || alias.length !== ids.length) return true;
    if (alias.some((id) => !idSet.has(id))) return true;
  }
  return false;
}

export async function handleBulkDeleteSends(request: Request, env: Env, userId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  let body: { ids?: unknown } & Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const ids = parseBulkIds(body?.ids);
  if (!ids) {
    return errorResponse('ids array is required', 400);
  }
  if (bulkIdsAliasConflict(body, ids)) {
    return errorResponse('Conflicting values for ids', 400);
  }

  const sends = await storage.getSendsByIds(ids, userId);
  if (!sends.length) {
    // Empty batch (no ids, or none owned/existing): a no-op never
    // demands (or burns) proof.
    return new Response(null, { status: 200 });
  }
  // One proof covers the whole batch (step-up codes are single-use, so
  // the Web Vault sends a single request instead of chunking).
  const stepUpResult: TwoFactorStepUpResult = {};
  const denied = await verifySensitiveOperationProof(
    env, storage, userId,
    body && typeof body === 'object' ? body as Record<string, unknown> : {},
    SEND_DELETE_WORDING, stepUpResult
  );
  if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);

  const { revisionDate, deletedIds } = await storage.bulkDeleteSends(ids, userId);
  const deletedIdSet = new Set(deletedIds);
  const deletedSends = sends.filter((send) => deletedIdSet.has(send.id));
  const blobKeys = deletedSends.flatMap((send) => {
    if (send.type !== SendType.File) return [];
    const data = parseStoredSendData(send);
    if (typeof data.id !== 'string') return [];
    // deep21840: one illegal legacy key segment must not 500 the
    // whole bulk delete after the rows are already gone; skip only
    // that blob (orphan reconciliation owns it).
    try {
      return [getSendFileObjectKey(send.id, data.id)];
    } catch {
      console.warn('Send blob delete skipped; invalid key segment, object orphaned for reconciliation');
      return [];
    }
  });
  // deep3120: bounded-concurrency blob deletes (was serial: a
  // large batch paid one remote round trip per file Send).
  const BLOB_DELETE_CONCURRENCY = 8;
  for (let i = 0; i < blobKeys.length; i += BLOB_DELETE_CONCURRENCY) {
    await Promise.all(blobKeys.slice(i, i + BLOB_DELETE_CONCURRENCY).map((blobKey) =>
      deleteBlobObject(env, blobKey).catch((error) => {
        console.warn('Send blob delete failed; object orphaned for reconciliation', error);
      })));
  }
  if (revisionDate) {
    notifyVaultSyncForRequest(request, env, userId, revisionDate);
    // deep20640: per-Send delete events capped like bulk folder
    // delete (folders.ts); past the cap the vault-sync event above
    // already tells clients to resync, covering the rest.
    const MAX_SEND_DELETE_EVENTS = 100;
    for (const send of deletedSends.slice(0, MAX_SEND_DELETE_EVENTS)) {
      notifySendDeleteForRequest(request, env, send.id, userId, revisionDate);
    }
    await writeSendAudit(storage, request, userId, 'send.delete.bulk', {
      count: deletedSends.length,
      requestedCount: ids.length,
    });
  }

  return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
}

export async function handleRemoveSendPassword(request: Request, env: Env, userId: string, sendId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  if (!send || send.userId !== userId || await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found', 404);
  }
  // No password to remove: a no-op never demands (or burns) proof,
  // and deep3000: writes nothing (no CAS bump / revision / audit).
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!send.passwordHash && Number(send.authType) !== SendAuthType.Password) {
    return jsonResponse(sendToResponse(send));
  }
  if (send.passwordHash || Number(send.authType) === SendAuthType.Password) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, await readOptionalJsonBody(request), SEND_PROTECTION_WORDING, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  const expectedUpdatedAt = send.updatedAt;
  await setSendPassword(send, null);
  send.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  if (!(await storage.saveSend(send, { mustExist: true, expectedUpdatedAt }))) {
    return attachRotatedRecoveryCode(await sendCasFailureResponse(storage, sendId, userId), stepUpResult);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifySendUpdateForRequest(request, env, send.id, userId, revisionDate);
  await writeSendAudit(storage, request, userId, 'send.password.remove', {
    id: send.id,
    type: send.type,
  });

  return attachRotatedRecoveryCode(jsonResponse(sendToResponse(send)), stepUpResult);
}

export async function handleRemoveSendAuth(request: Request, env: Env, userId: string, sendId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSendForUser(sendId, userId);
  if (!send || send.userId !== userId || await purgeExpiredSend(env, storage, send, request)) {
    return errorResponse('Send not found', 404);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  // deep3000: already unprotected — true no-op, no write.
  if (Number(send.authType) === SendAuthType.None && !send.emails && !send.passwordHash) {
    return jsonResponse(sendToResponse(send));
  }
  if (Number(send.authType) !== SendAuthType.None || send.emails || send.passwordHash) {
    const denied = await verifySensitiveOperationProof(
      env, storage, userId, await readOptionalJsonBody(request), SEND_PROTECTION_WORDING, stepUpResult
    );
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
  }

  const expectedUpdatedAt = send.updatedAt;
  await setSendPassword(send, null);
  send.authType = SendAuthType.None;
  send.emails = null;
  send.updatedAt = nextUpdatedAtAfter(expectedUpdatedAt);
  if (!(await storage.saveSend(send, { mustExist: true, expectedUpdatedAt }))) {
    return attachRotatedRecoveryCode(await sendCasFailureResponse(storage, sendId, userId), stepUpResult);
  }
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyVaultSyncForRequest(request, env, userId, revisionDate);
  notifySendUpdateForRequest(request, env, send.id, userId, revisionDate);
  await writeSendAudit(storage, request, userId, 'send.auth.remove', {
    id: send.id,
    type: send.type,
  });

  return attachRotatedRecoveryCode(jsonResponse(sendToResponse(send)), stepUpResult);
}
