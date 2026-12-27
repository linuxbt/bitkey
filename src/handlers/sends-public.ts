import { Env, SendAuthType, SendType } from '../types';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { RateLimitService, getClientIdentifier } from '../services/ratelimit';
import { jsonResponse, errorResponse } from '../utils/response';
import { sanitizeDownloadContentType } from '../utils/content-type';
import { contentDispositionAttachment } from '../utils/content-disposition';
import { sendPasswordVersion } from '../services/send-password';
import { isValidEncString } from './ciphers';
import {
  createSendAccessToken,
  createSendFileDownloadToken,
  verifySendAccessToken,
  verifySendFileDownloadToken,
} from '../utils/jwt';
import {
  blobObjectExists,
  getBlobObject,
} from '../services/blob-store';
import {
  SEND_INACCESSIBLE_MSG,
  extractBearerToken,
  fromAccessId,
  getCreatorIdentifier,
  getSafeJwtSecret,
  hasEmailAuth,
  isSendAvailable,
  isSendOwnerActive,
  isSendSyncCompatible,
  notifySendUpdatePublic,
  notifyVaultSyncPublic,
  parseStoredSendData,
  purgeExpiredSend,
  resolveSendFromIdOrAccessId,
  sendPasswordGlobalLimitKey,
  sendPasswordLimitKey,
  sendPasswordLockedErrorResponse,
  sendPasswordLockedOAuthResponse,
  trySendFileObjectKey,
  sendToAccessResponse,
  validatePublicSendAccess,
  verifySendPassword,
  verifySendPasswordHashB64,
} from './sends-shared';

// Send password guesses reserve two budgets before verification: the
// IP+Send lockout and a cross-IP per-Send hourly budget (same atomic
// reservation mechanism as account logins, 5/hour), so rotating source
// IPs cannot multiply the guess budget. Success refunds both; a wrong
// password keeps both counted. The hard cap is the control.
interface SendPasswordBudget {
  rateLimit: RateLimitService;
  ipKey: string | null;
  ipReservationKey?: string;
  globalKey: string;
  globalWindowAnchor?: number;
}

async function reserveSendPasswordBudget(
  env: Env,
  sendId: string,
  clientIdentifier: string | null,
  existingRateLimit?: RateLimitService
): Promise<{ budget: SendPasswordBudget } | { retryAfterSeconds: number }> {
  const rateLimit = existingRateLimit ?? new RateLimitService(env.DB);
  let ipKey: string | null = null;
  let ipReservationKey: string | undefined;
  if (clientIdentifier) {
    ipKey = sendPasswordLimitKey(clientIdentifier, sendId);
    const ipCheck = await rateLimit.checkLoginAttempt(ipKey);
    ipReservationKey = ipCheck.reservationKey;
    if (!ipCheck.allowed) {
      return { retryAfterSeconds: ipCheck.retryAfterSeconds || 60 };
    }
  }
  const globalKey = sendPasswordGlobalLimitKey(sendId);
  const globalCheck = await rateLimit.reserveAccountLoginAttempt(globalKey);
  if (!globalCheck.allowed) {
    await rateLimit.refundLoginReservation(ipReservationKey);
    return { retryAfterSeconds: globalCheck.retryAfterSeconds || 60 };
  }
  return { budget: { rateLimit, ipKey, ipReservationKey, globalKey, globalWindowAnchor: globalCheck.windowAnchor } };
}

async function settleSendPasswordSuccess(budget: SendPasswordBudget): Promise<void> {
  if (budget.ipKey) {
    await budget.rateLimit.clearLoginAttempts(budget.ipKey, budget.ipReservationKey);
  }
  await budget.rateLimit.refundAccountLoginAttempt(budget.globalKey, { windowAnchor: budget.globalWindowAnchor });
}

// Returns retry-after seconds when the IP lockout just tripped.
async function settleSendPasswordFailure(budget: SendPasswordBudget): Promise<number | null> {
  if (!budget.ipKey) return null;
  const failed = await budget.rateLimit.recordFailedLogin(budget.ipKey);
  return failed.locked ? failed.retryAfterSeconds || 60 : null;
}

// Non-password failures (e.g. missing password) must not burn the global
// budget; the IP reservation behavior is unchanged from before.
async function refundSendPasswordGlobalBudget(budget: SendPasswordBudget): Promise<void> {
  // deep1080: missing-password/email-auth failures refund BOTH the
  // global and the IP reservation — they are not guesses.
  await budget.rateLimit.refundAccountLoginAttempt(budget.globalKey, { windowAnchor: budget.globalWindowAnchor });
  await budget.rateLimit.refundLoginReservation(budget.ipReservationKey);
}

// A file Send whose upload is still pending (1) or claimed (2) has no
// deliverable bytes yet. Public access must not count against
// maxAccessCount in that state: anyone holding the link could otherwise
// burn the whole access allowance before the owner finishes uploading,
// and the recipient would get a download token for a missing blob.
// Every public entry point therefore treats a not-ready file Send as
// inaccessible (same 404 as unavailable, so the state is not leaked),
// checked before password verification so guesses burn no budget either,
// and re-checked immediately before the access count is incremented in
// case an upload claim was released back to pending mid-request.
// getSend does not surface file_upload_pending, so read it directly;
// text Sends are always ready.
// deep115440: one stored-size verdict for mint and download. A
// legacy row with no stored size can only be checked for a body;
// a present-but-unparseable size (non-numeric, negative,
// fractional, beyond safe integer) fails closed at both points —
// at mint it must refuse BEFORE accessCount is spent on a
// download token that deterministically 404s.
function storedSendFileSizeState(data: Record<string, unknown>): {
  missing: boolean;
  size: number | null;
  malformed: boolean;
} {
  const raw = data.size;
  const missing = raw === undefined || raw === null
    || (typeof raw === 'string' && raw.trim() === '');
  if (missing) return { missing: true, size: null, malformed: false };
  const size = typeof raw === 'number'
    ? raw
    : typeof raw === 'string' && /^\d+$/.test(raw.trim())
      ? Number(raw.trim())
      : null;
  const malformed = !Number.isSafeInteger(size) || (size as number) < 0;
  return { missing: false, size: malformed ? null : size, malformed };
}

async function isFileSendReady(env: Env, send: { id: string; type: SendType; fileUploadPending?: number }): Promise<boolean> {
  if (send.type !== SendType.File) return true;
  if (send.fileUploadPending === 1 || send.fileUploadPending === 2) return false;
  if (send.fileUploadPending === 0) return true;
  try {
    const row = await env.DB
      .prepare('SELECT file_upload_pending FROM sends WHERE id = ? LIMIT 1')
      .bind(send.id)
      .first<{ file_upload_pending: number | null }>();
    // deep1800: the Send row vanished mid-request; not ready.
    if (!row) return false;
    // deep55440 C3: only the completed state (0) is ready. An
    // unknown legacy value (3, NULL, text) used to read as ready
    // and count accesses against bytes that may not exist.
    return row.file_upload_pending === 0;
  } catch {
    // State cannot be determined: fail closed rather than count an
    // access that may deliver nothing.
    return false;
  }
}

export async function handleAccessSend(request: Request, env: Env, accessId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const sendId = fromAccessId(accessId);
  if (!sendId) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  const send = await storage.getSend(sendId);
  // deep23040: a sync-incompatible legacy row (non-EncString name/key/
  // content) is inaccessible on every public entry point, merged into
  // the same 404 before any password budget or access count is spent.
  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send) || !isSendAvailable(send) || !isSendSyncCompatible(send) || !await isFileSendReady(env, send)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  let body: unknown = {};
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  // deep1080: email-auth precheck before any password budget reserve.
  if (hasEmailAuth(send)) {
    return errorResponse('Send email verification is not supported by this server.', 501);
  }
  let sendPasswordBudget: SendPasswordBudget | null = null;
  if (send.passwordHash) {
    const clientIdentifier = getClientIdentifier(request);
    if (!clientIdentifier) {
      return errorResponse('Client IP is required', 403);
    }
    const reserved = await reserveSendPasswordBudget(env, send.id, clientIdentifier);
    if ('retryAfterSeconds' in reserved) {
      return sendPasswordLockedErrorResponse(reserved.retryAfterSeconds);
    }
    sendPasswordBudget = reserved.budget;
  }

  const validation = await validatePublicSendAccess(send, body);
  if (!validation.ok) {
    if (sendPasswordBudget) {
      if (validation.reason === 'invalid_password') {
        const lockedRetryAfter = await settleSendPasswordFailure(sendPasswordBudget);
        if (lockedRetryAfter) {
          return sendPasswordLockedErrorResponse(lockedRetryAfter);
        }
      } else {
        await refundSendPasswordGlobalBudget(sendPasswordBudget);
      }
    }
    return validation.response;
  }

  if (sendPasswordBudget) {
    await settleSendPasswordSuccess(sendPasswordBudget);
  }

  if (send.type === SendType.Text) {
    const passwordVersion = await sendPasswordVersion(send);
    const updated = await storage.incrementSendAccessCount(send.id);
    if (!updated) {
      return errorResponse(SEND_INACCESSIBLE_MSG, 404);
    }
    // The password may have rotated while access was being counted;
    // delivering the text now would honor the old password. Re-read
    // and compare before the content leaves (the count stays spent).
    const current = await storage.getSend(send.id);
    // deep49440 B3: every fresh-row re-check below also re-proves
    // owner-active + sync-compatible (entry proved them on the
    // pre-verification snapshot; a ban or a row corrupted
    // mid-request must not deliver under the old snapshot).
    if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
      || await sendPasswordVersion(current) !== passwordVersion
      || !isSendAvailable(current, { ignoreMaxAccessCount: true })) {
      return errorResponse('Send authorization changed', 401);
    }
    const revisionDate = await storage.updateRevisionDate(send.userId);
    notifyVaultSyncPublic(env, send.userId, revisionDate);
    notifySendUpdatePublic(env, send.id, send.userId, revisionDate);
    // deep1080: deliver the fresh row, not the pre-count snapshot.
    const creatorIdentifier = await getCreatorIdentifier(storage, current);
    return jsonResponse(sendToAccessResponse(current, creatorIdentifier));
  }

  // deep1320: file metadata returns a fresh row, re-validated after
  // password verification (disabled/rotated mid-request).
  const passwordVersion = await sendPasswordVersion(send);
  const current = await storage.getSend(send.id);
  if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
    || await sendPasswordVersion(current) !== passwordVersion
    || !isSendAvailable(current) || !await isFileSendReady(env, current)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  const creatorIdentifier = await getCreatorIdentifier(storage, current);
  return jsonResponse(sendToAccessResponse(current, creatorIdentifier));
}

export async function handleAccessSendFile(
  request: Request,
  env: Env,
  idOrAccessId: string,
  fileId: string
): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const safeSecret = getSafeJwtSecret(env);
  if (!safeSecret.ok) return safeSecret.response;
  const { secret } = safeSecret;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await resolveSendFromIdOrAccessId(storage, idOrAccessId);
  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send)
    || !isSendAvailable(send) || !isSendSyncCompatible(send) || send.type !== SendType.File
    || !await isFileSendReady(env, send)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  const data = parseStoredSendData(send);
  const expectedFileId = typeof data.id === 'string' ? data.id : null;
  if (!expectedFileId || expectedFileId !== fileId) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  let body: unknown = {};
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  // deep1080: email-auth precheck before any password budget reserve.
  if (hasEmailAuth(send)) {
    return errorResponse('Send email verification is not supported by this server.', 501);
  }
  let sendPasswordBudget: SendPasswordBudget | null = null;
  if (send.passwordHash) {
    const clientIdentifier = getClientIdentifier(request);
    if (!clientIdentifier) {
      return errorResponse('Client IP is required', 403);
    }
    const reserved = await reserveSendPasswordBudget(env, send.id, clientIdentifier);
    if ('retryAfterSeconds' in reserved) {
      return sendPasswordLockedErrorResponse(reserved.retryAfterSeconds);
    }
    sendPasswordBudget = reserved.budget;
  }

  const validation = await validatePublicSendAccess(send, body);
  if (!validation.ok) {
    if (sendPasswordBudget) {
      if (validation.reason === 'invalid_password') {
        const lockedRetryAfter = await settleSendPasswordFailure(sendPasswordBudget);
        if (lockedRetryAfter) {
          return sendPasswordLockedErrorResponse(lockedRetryAfter);
        }
      } else {
        await refundSendPasswordGlobalBudget(sendPasswordBudget);
      }
    }
    return validation.response;
  }

  if (sendPasswordBudget) {
    await settleSendPasswordSuccess(sendPasswordBudget);
  }

  // Re-check readiness at the counting point: an upload claim released
  // back to pending during password verification must not be counted.
  // deep23040: a ready flag with the blob itself missing (lost object)
  // must not burn maxAccessCount either — check existence before the
  // count, same 404 as unavailable.
  // deep55440 C4: an illegal stored key segment is the same 404
  // as a missing blob, never a thrown 500 at mint time.
  // deep115440: a malformed stored size deterministically 404s
  // at download (same verdict); refuse before counting.
  const fileObjectKey = trySendFileObjectKey(send.id, fileId);
  if (!fileObjectKey || storedSendFileSizeState(data).malformed
    || !await isFileSendReady(env, send)
    || !await blobObjectExists(env, fileObjectKey)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  // deep1440: capture the password version that was just verified;
  // the fresh-row re-check below must compare against it, or a
  // password rotation mid-request is honored under the old password
  // (the V2 path already compared; this legacy path did not).
  const verifiedPasswordVersion = await sendPasswordVersion(send);
  const updated = await storage.incrementSendAccessCount(send.id);
  if (!updated) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  send.accessCount += 1;
  // deep840: full availability re-check on a fresh read before the
  // download token is minted (disabled/expired/deleted mid-request).
  const current = await storage.getSend(send.id);
  const currentFileId = current
    ? (typeof parseStoredSendData(current).id === 'string'
      ? parseStoredSendData(current).id as string : null)
    : null;
  if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
    || !isSendAvailable(current, { ignoreMaxAccessCount: true })
    || current.type !== SendType.File || !await isFileSendReady(env, current)
    || currentFileId !== fileId
    || verifiedPasswordVersion !== await sendPasswordVersion(current)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  const revisionDate = await storage.updateRevisionDate(send.userId);
  notifyVaultSyncPublic(env, send.userId, revisionDate);
  notifySendUpdatePublic(env, send.id, send.userId, revisionDate);

  const token = await createSendFileDownloadToken(send.id, fileId, secret, await sendPasswordVersion(current));
  const url = new URL(request.url);
  const downloadUrl = `${url.origin}/api/sends/${send.id}/${fileId}?t=${token}`;

  return jsonResponse({
    object: 'send-fileDownload',
    id: fileId,
    url: downloadUrl,
  });
}

export async function handleAccessSendV2(request: Request, env: Env): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwt = getSafeJwtSecret(env);
  if (!jwt.ok) return jwt.response;

  const token = extractBearerToken(request);
  if (!token) {
    return errorResponse('Unauthorized', 401);
  }

  const claims = await verifySendAccessToken(token, jwt.secret);
  if (!claims) {
    return errorResponse('Unauthorized', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSend(claims.sub);
  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send) || !isSendAvailable(send)
    || !isSendSyncCompatible(send) || !await isFileSendReady(env, send)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  if (claims.passwordVersion !== await sendPasswordVersion(send)) return errorResponse('Send authorization changed', 401);

  if (send.type === SendType.Text) {
    const updated = await storage.incrementSendAccessCount(send.id);
    if (!updated) {
      return errorResponse(SEND_INACCESSIBLE_MSG, 404);
    }
    // Re-read after counting: a password rotation landing mid-request
    // must not let the old authorization deliver the text.
    const current = await storage.getSend(send.id);
    if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
      || claims.passwordVersion !== await sendPasswordVersion(current)
      || !isSendAvailable(current, { ignoreMaxAccessCount: true })) {
      return errorResponse('Send authorization changed', 401);
    }
    const revisionDate = await storage.updateRevisionDate(send.userId);
    notifyVaultSyncPublic(env, send.userId, revisionDate);
    notifySendUpdatePublic(env, send.id, send.userId, revisionDate);
    const creatorIdentifier = await getCreatorIdentifier(storage, current);
    return jsonResponse(sendToAccessResponse(current, creatorIdentifier));
  }

  const current = await storage.getSend(send.id);
  if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
    || claims.passwordVersion !== await sendPasswordVersion(current)
    || !isSendAvailable(current) || !await isFileSendReady(env, current)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  const creatorIdentifier = await getCreatorIdentifier(storage, current);
  return jsonResponse(sendToAccessResponse(current, creatorIdentifier));
}

export async function handleAccessSendFileV2(request: Request, env: Env, fileId: string): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwt = getSafeJwtSecret(env);
  if (!jwt.ok) return jwt.response;

  const token = extractBearerToken(request);
  if (!token) {
    return errorResponse('Unauthorized', 401);
  }

  const claims = await verifySendAccessToken(token, jwt.secret);
  if (!claims) {
    return errorResponse('Unauthorized', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSend(claims.sub);
  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send)
    || !isSendAvailable(send) || !isSendSyncCompatible(send) || send.type !== SendType.File
    || !await isFileSendReady(env, send)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  if (claims.passwordVersion !== await sendPasswordVersion(send)) return errorResponse('Send authorization changed', 401);

  const data = parseStoredSendData(send);
  const expectedFileId = typeof data.id === 'string' ? data.id : null;
  if (!expectedFileId || expectedFileId !== fileId) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  // deep23040: missing blob must not burn maxAccessCount (see the
  // legacy file path); existence is checked before counting.
  // deep55440 C4: an illegal stored key segment is the same 404
  // as a missing blob, never a thrown 500 at mint time.
  // deep115440: malformed stored size likewise (see legacy path).
  const fileObjectKey = trySendFileObjectKey(send.id, fileId);
  if (!fileObjectKey || storedSendFileSizeState(data).malformed
    || !await isFileSendReady(env, send)
    || !await blobObjectExists(env, fileObjectKey)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  const updated = await storage.incrementSendAccessCount(send.id);
  if (!updated) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  send.accessCount += 1;
  const current = await storage.getSend(send.id);
  const currentFileId = current
    ? (typeof parseStoredSendData(current).id === 'string'
      ? parseStoredSendData(current).id as string : null)
    : null;
  if (!current || !await isSendOwnerActive(env, current) || !isSendSyncCompatible(current)
    || !isSendAvailable(current, { ignoreMaxAccessCount: true })
    || current.type !== SendType.File || !await isFileSendReady(env, current)
    || currentFileId !== fileId
    || claims.passwordVersion !== await sendPasswordVersion(current)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  const revisionDate = await storage.updateRevisionDate(send.userId);
  notifyVaultSyncPublic(env, send.userId, revisionDate);
  notifySendUpdatePublic(env, send.id, send.userId, revisionDate);

  const downloadToken = await createSendFileDownloadToken(send.id, fileId, jwt.secret, await sendPasswordVersion(current));
  const url = new URL(request.url);
  const downloadUrl = `${url.origin}/api/sends/${send.id}/${fileId}?t=${downloadToken}`;

  return jsonResponse({
    object: 'send-fileDownload',
    id: fileId,
    url: downloadUrl,
  });
}

export async function handleDownloadSendFile(
  request: Request,
  env: Env,
  sendId: string,
  fileId: string
): Promise<Response> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwt = getSafeJwtSecret(env);
  if (!jwt.ok) return jwt.response;

  const url = new URL(request.url);
  const token = url.searchParams.get('t') || url.searchParams.get('token');
  if (!token) {
    return errorResponse('Token required', 401);
  }

  const claims = await verifySendFileDownloadToken(token, jwt.secret);
  if (!claims) {
    return errorResponse('Invalid or expired token', 401);
  }
  if (claims.sendId !== sendId || claims.fileId !== fileId) {
    return errorResponse('Token mismatch', 401);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await storage.getSend(sendId);
  // The access count was already consumed when the download token was
  // issued; re-checking maxAccessCount here made every file Send allow
  // one fewer download than configured (maxAccessCount=1 could never
  // download). Expiration/deletion/disabled are still enforced, and
  // the token itself is single-use.
  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send)
    || !isSendAvailable(send, { ignoreMaxAccessCount: true }) || !isSendSyncCompatible(send) || send.type !== SendType.File) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  if (claims.passwordVersion !== await sendPasswordVersion(send)) return errorResponse('Send authorization changed', 401);
  const data = parseStoredSendData(send);
  const expectedFileId = typeof data.id === 'string' ? data.id : null;
  if (!expectedFileId || expectedFileId !== fileId) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }

  // A token minted before this guard existed (or raced with an upload
  // claim release) must not burn its single use on undeliverable bytes.
  if (!await isFileSendReady(env, send)) {
    return errorResponse(SEND_INACCESSIBLE_MSG, 404);
  }
  // deep4080: a spent token is refused before fetching the blob.
  if (await storage.isAttachmentDownloadTokenUsed(`send:${claims.jti}`)) {
    return errorResponse('Invalid or expired token', 401);
  }
  // Fetch the blob before consuming the single-use token: a missing
  // blob must not burn the recipient's only download.
  // deep55440 C4: illegal stored segment -> ordinary 404 (the
  // single-use token stays unspent, as for a missing blob).
  const downloadObjectKey = trySendFileObjectKey(sendId, fileId);
  const object = downloadObjectKey ? await getBlobObject(env, downloadObjectKey) : null;
  if (!object) {
    return errorResponse('Send file not found', 404);
  }
  // deep37440 B1: mirror the attachment download — validate the
  // blob body and its actual size against the stored size BEFORE
  // consuming the single-use token, so a swapped/truncated blob or
  // a body-less object must not burn the recipient's only
  // download. A legacy row with no stored size can only be
  // checked for a body; a present-but-unparseable size fails
  // closed (token unspent) instead of skipping the comparison.
  const storedSize = storedSendFileSizeState(data);
  if (!object.body
    || storedSize.malformed
    || (!storedSize.missing && object.size !== storedSize.size)) {
    await object.body?.cancel().catch(() => undefined);
    return errorResponse('Send file not found', 404);
  }
  const firstUse = await storage.consumeAttachmentDownloadToken(`send:${claims.jti}`, claims.exp);
  if (!firstUse) {
    await object.body?.cancel().catch(() => undefined);
    return errorResponse('Invalid or expired token', 401);
  }
  // deep3480: the stored fileName is an EncString the server cannot
  // decrypt; serving it as the download name yields gibberish.
  const rawFileName = typeof data.fileName === 'string' ? data.fileName : fileId;
  // Type-7 EncStrings have no '|' segment; the old regex missed them.
  const fileName = isValidEncString(rawFileName) ? 'send-file' : rawFileName;

  return new Response(object.body, {
    headers: {
      'Content-Type': sanitizeDownloadContentType(object.contentType),
      'Content-Length': String(object.size),
      'Content-Disposition': contentDispositionAttachment(fileName, 'send-file'),
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

export async function issueSendAccessToken(
  env: Env,
  sendIdOrAccessId: string,
  passwordHashB64?: string | null,
  password?: string | null,
  rateLimit?: RateLimitService,
  clientIdentifier?: string
): Promise<{ token: string } | { error: Response }> {
  // deep49440 B1: primary-anchored entry; the rebound env carries
  // the session into every helper below (lagging-replica reads made
  // CAS/budget/owner checks disagree with the write).
  env = { ...env, DB: primaryConsistentDb(env.DB) };
  const jwt = getSafeJwtSecret(env);
  if (!jwt.ok) {
    return { error: jwt.response };
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const send = await resolveSendFromIdOrAccessId(storage, sendIdOrAccessId);

  if (!send || !await isSendOwnerActive(env, send) || await purgeExpiredSend(env, storage, send) || !isSendAvailable(send)
    || !isSendSyncCompatible(send) || !await isFileSendReady(env, send)) {
    return {
      error: jsonResponse(
        {
          message: SEND_INACCESSIBLE_MSG,
          error: 'invalid_grant',
          error_description: SEND_INACCESSIBLE_MSG,
          send_access_error_type: 'send_not_available',
          ErrorModel: {
            Message: SEND_INACCESSIBLE_MSG,
            Object: 'error',
          },
        },
        400
      ),
    };
  }

  // deep1800: mirror validatePublicSendAccess — an unknown authType,
  // or password auth with the hash missing, must not fall through to
  // an open token grant.
  if (send.authType !== SendAuthType.None && send.authType !== SendAuthType.Password
    && send.authType !== SendAuthType.Email) {
    const message = 'Send authorization is not supported.';
    return {
      error: jsonResponse(
        {
          message,
          error: 'invalid_grant',
          error_description: message,
          send_access_error_type: 'send_not_available',
          ErrorModel: { Message: message, Object: 'error' },
        },
        501
      ),
    };
  }
  if (send.authType === SendAuthType.Password && !send.passwordHash) {
    return {
      error: jsonResponse(
        {
          message: 'Password not provided',
          error: 'invalid_grant',
          error_description: 'Password not provided',
          send_access_error_type: 'password_missing',
          ErrorModel: { Message: 'Password not provided', Object: 'error' },
        },
        400
      ),
    };
  }
  if (hasEmailAuth(send)) {
    const message = 'Email verification for this Send is not supported by this server.';
    return {
      error: jsonResponse(
        {
          message,
          error: 'invalid_grant',
          error_description: message,
          send_access_error_type: 'email_verification_not_supported',
          ErrorModel: {
            Message: message,
            Object: 'error',
          },
        },
        501
      ),
    };
  }

  if (send.passwordHash && !passwordHashB64 && !password) {
    // deep1080: missing password is not a guess; no budget burned.
    return {
      error: jsonResponse(
        {
          message: 'Password not provided',
          error: 'invalid_grant',
          error_description: 'Password not provided',
          send_access_error_type: 'password_missing',
          ErrorModel: { Message: 'Password not provided', Object: 'error' },
        },
        400
      ),
    };
  }
  if (send.passwordHash) {
    // deep1680: same candidate length caps as the public access path
    // (validatePublicSendAccess) — overlong candidates are refused
    // before any budget reserve or PBKDF2 work, not hashed at
    // attacker-chosen length.
    const candidate = passwordHashB64 || password || '';
    const candidateCap = send.passwordSalt && send.passwordIterations ? 1024 : 256;
    if (candidate.length > candidateCap) {
      // deep31440: an overlong candidate is not a guess —
      // password_missing, matching validatePublicSendAccess, so
      // no password budget is treated as burned for it.
      return {
        error: jsonResponse(
          {
            message: 'Invalid password.',
            error: 'invalid_grant',
            error_description: 'Invalid password.',
            send_access_error_type: 'password_missing',
            ErrorModel: {
              Message: 'Invalid password.',
              Object: 'error',
            },
          },
          400
        ),
      };
    }
    // The cross-IP per-Send budget applies even when no client identifier
    // is available for the IP+Send lockout.
    const reserved = await reserveSendPasswordBudget(
      env,
      send.id,
      rateLimit && clientIdentifier ? clientIdentifier : null,
      // deep49440 B1: the caller's limiter rides the unanchored
      // handle; the same service on the anchored env keeps the
      // password-budget reads primary-consistent too.
      rateLimit ? new RateLimitService(env.DB) : undefined
    );
    if ('retryAfterSeconds' in reserved) {
      return {
        error: sendPasswordLockedOAuthResponse(reserved.retryAfterSeconds),
      };
    }
    const sendPasswordBudget = reserved.budget;

    let ok = false;
    if (passwordHashB64) {
      ok = await verifySendPasswordHashB64(send, passwordHashB64);
    } else if (password) {
      ok = await verifySendPassword(send, password);
    }

    if (!ok) {
      const lockedRetryAfter = await settleSendPasswordFailure(sendPasswordBudget);
      if (lockedRetryAfter) {
        return {
          error: sendPasswordLockedOAuthResponse(lockedRetryAfter),
        };
      }
      return {
        error: jsonResponse(
          {
            message: 'Invalid password.',
            error: 'invalid_grant',
            error_description: 'Invalid password.',
            send_access_error_type: 'invalid_password',
            ErrorModel: {
              Message: 'Invalid password.',
              Object: 'error',
            },
          },
          400
        ),
      };
    }

    await settleSendPasswordSuccess(sendPasswordBudget);
  }

  const token = await createSendAccessToken(send.id, jwt.secret, await sendPasswordVersion(send));
  return { token };
}
