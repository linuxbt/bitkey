import type { Env, User } from '../types';
import { errorResponse, jsonResponse } from '../utils/response';
import { enforceInstanceDailyLimit, refundInstanceDailyLimit } from '../services/ratelimit';
import {
  type BackupArchiveBundle,
  type BackupManifest,
  MAX_BACKUP_ARCHIVE_BYTES,
  MAX_BACKUP_DB_JSON_BYTES,
  MAX_BACKUP_MANIFEST_BYTES,
  MAX_BACKUP_SIGNATURE_BYTES,
  buildBackupArchive,
  backupSignerPinGateError,
  backupSignerPinPrecheckError,
  assertBackupArchiveExportedAtConfirmed,
  inspectBackupArchiveFileNameChecksum,
  isEncryptedV4BackupArchive,
  ENCRYPTED_V4_RESTORE_GUIDANCE,
  isSafeBackupAttachmentBlobName,
  parseBackupArchive,
  readBackupArchiveManifest,
  verifyBackupArchiveFileNameChecksum,
  unzipBackupArchiveEntries,
  inlineBackupAttachmentEntries,
  validateBackupEntryName,
  validateZipEntrySizes,
} from '../services/backup-archive';
import {
  type BackupDestinationRecord,
  type BackupSettingsInput,
  type BackupSettings,
  type WebDavBackupDestination,
  getBackupLocalDateKey,
  getDefaultBackupSettings,
  loadBackupSettings,
  loadBackupSettingsSnapshot,
  normalizeBackupSettingsInput,
  redactBackupSettingsSecrets,
  BACKUP_SETTINGS_CONFIG_KEY,
  BackupSettingsConflictError,
  BackupSettingsUnreadableError,
  allowedBackupOrigin,
  findBackupDestination,
  isBackupDestinationRepointed,
  requireBackupDestination,
  saveBackupSettings,
  saveBackupSettingsCas,
  updateBackupDestinationRuntime,
  withBackupSettingsLock,
} from '../services/backup-config';
import {
  type BackupImportExecutionResult,
  type BackupRestoreProgressReporter,
  importBackupArchiveBytes,
  importRemoteBackupArchiveBytes,
  isRestoreQuiesceActive,
  isRestorePreSwapErrorMessage,
  markRestorePreSwapError,
  stripRestorePreSwapMarker,
} from '../services/backup-import';
import { LIMITS } from '../config/limits';
import {
  BackupRunInvalidatedError,
  type OrphanedAttachmentBlobScanChunkResult,
  type OrphanedAttachmentBlobScanCursor,
  type PruneRemoteBackupArchivesResult,
  type RemoteBackupTransferSession,
  type RemoteBackupFile,
  createRemoteBackupTransferSession,
  deleteRemoteBackupFile,
  downloadRemoteBackupFile,
  ensureDestinationConfigReady,
  ensureRemoteRestoreCandidate,
  listRemoteBackupEntries,
  pruneRemoteBackupArchives,
  uploadBackupArchive,
} from '../services/backup-uploader';
import {
  assertBackupInnerKeyDecryptable,
  assertBackupInnerKeyValid,
  backupInnerEncryptionConfigured,
} from '../services/backup-inner-crypto';
import { encryptBackupSettingsEnvelope } from '../services/backup-settings-crypto';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { AuthService } from '../services/auth';
import {
  auditRequestMetadata,
  safeWriteAuditEventSampled,
  writeAuditEvent,
} from '../services/audit-events';
import { getBlobObject, blobObjectExists } from '../services/blob-store';
import { sanitizeDownloadContentType } from '../utils/content-type';
import { contentDispositionAttachment } from '../utils/content-disposition';
import { notifyUserBackupProgress, notifyUserBackupRestoreProgress } from '../durable/notifications-hub';
import { enforceMultipartBodyLimit, getMultipartRequestMaxBytes } from '../utils/direct-upload';
import { verifyPasskeyUserVerificationToken } from '../utils/user-verification-token';
import {
  attachRotatedRecoveryCode,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { freshActorAfterProof } from '../services/sensitive-operation';
import { UnzipFileInfo } from 'fflate';
import { unzipSyncCapped } from '../../shared/zip-capped';

function isAdmin(user: User): boolean {
  return user.role === 'admin' && user.status === 'active';
}

// Backup/admin operations can export an archive whose db.json carries the
// server-decrypted TOTP secret and recovery code, and can replace the
// backup public key. Master password alone must not suffice when a second
// factor exists (session + leaked masterPasswordHash would otherwise strip
// 2FA itself), so step-up proof rides in the same body.
async function requireStepUpProof(
  actorUser: User,
  env: Env,
  body: Record<string, unknown>,
  stepUpResult?: TwoFactorStepUpResult
): Promise<Response | null> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  if (!await verifyExistingTwoFactorStepUp(env, storage, actorUser, body, stepUpResult)) {
    return errorResponse('Two-factor step-up verification is required', 400);
  }
  // deep5040: actor freshness re-check after proof (see helper).
  if (!await freshActorAfterProof(storage, actorUser)) {
    return errorResponse('Account changed during verification; retry', 409);
  }
  return null;
}

async function requireBackupUserVerification(
  actorUser: User,
  masterPasswordHash: string,
  env: Env,
  body: Record<string, unknown> = {},
  options: { stepUp?: boolean; stepUpResult?: TwoFactorStepUpResult } = {}
): Promise<Response | null> {
  const normalized = String(masterPasswordHash || '').trim();
  if (!normalized) {
    return errorResponse('masterPasswordHash is required', 400);
  }
  const auth = new AuthService(env);
  const valid = await auth.verifyPassword(normalized, actorUser.masterPasswordHash, actorUser.email, actorUser.id);
  if (!valid) {
    return errorResponse('Invalid password', 400);
  }
  if (options.stepUp === false) {
    // deep5040: password-only proof still re-checks actor freshness.
    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    if (!await freshActorAfterProof(storage, actorUser)) {
      return errorResponse('Account changed during verification; retry', 409);
    }
    return null;
  }
  return requireStepUpProof(actorUser, env, body, options.stepUpResult);
}

async function consumeVerificationJti(db: D1Database, jti: string, userId: string): Promise<boolean> {
  await db.prepare(
    'CREATE TABLE IF NOT EXISTS used_user_verification_tokens (' +
    'jti TEXT PRIMARY KEY, user_id TEXT NOT NULL, consumed_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)'
  ).run();
  const nowMs = Date.now();
  const retentionMs = 10 * 60 * 1000;
  await db.prepare('DELETE FROM used_user_verification_tokens WHERE expires_at < ?').bind(nowMs).run();
  const result = await db.prepare(
    'INSERT INTO used_user_verification_tokens(jti, user_id, consumed_at, expires_at) VALUES(?, ?, ?, ?) ' +
    'ON CONFLICT(jti) DO NOTHING'
  ).bind(jti, userId, nowMs, nowMs + retentionMs).run();
  return (result.meta.changes ?? 0) > 0;
}

async function requireBackupRepairVerification(
  actorUser: User,
  body: { masterPasswordHash?: string; userVerificationToken?: string } & Record<string, unknown>,
  env: Env,
  stepUpResult?: TwoFactorStepUpResult,
  options: { stepUp?: boolean } = {}
): Promise<Response | null> {
  const masterPasswordHash = String(body.masterPasswordHash || '').trim();
  if (masterPasswordHash) {
    return requireBackupUserVerification(actorUser, masterPasswordHash, env, body, { stepUpResult, stepUp: options.stepUp });
  }

  const userVerificationToken = String(body.userVerificationToken || '').trim();
  if (!userVerificationToken) {
    return errorResponse('masterPasswordHash or userVerificationToken is required', 400);
  }
  const valid = await verifyPasskeyUserVerificationToken(env, userVerificationToken, actorUser.id, 'backup.settings.repair', actorUser.securityStamp, (jti) => consumeVerificationJti(env.DB, jti, actorUser.id));
  if (!valid) {
    return errorResponse('Invalid user verification token', 400);
  }
  return options.stepUp === false ? null : requireStepUpProof(actorUser, env, body, stepUpResult);
}

async function writeAuditLog(
  storage: StorageService,
  actorUserId: string | null,
  action: string,
  targetType: string | null,
  targetId: string | null,
  metadata: Record<string, unknown> | null,
  request?: Request
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId,
    action,
    targetType,
    targetId,
    category: 'data',
    level: action.endsWith('.failed') ? 'error' : 'info',
    metadata: {
      ...(metadata || {}),
      ...(request ? auditRequestMetadata(request) : {}),
    },
  });
}

/**
 * Audit write after an operation has already committed (deep19440):
 * a failed audit row must not turn the completed operation into a
 * reported failure — that invites a needless re-run of an operation
 * that already took effect (settings saved, archive deleted, key
 * retired/reset/pinned). Audits that gate releasing bytes (export /
 * download) stay strict and do not use this wrapper.
 */
async function writeAuditBestEffort(
  label: string,
  write: () => Promise<void>
): Promise<void> {
  try {
    await write();
  } catch (error) {
    console.warn('audit log write failed', {
      label,
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

async function writeAuditLogBestEffort(
  label: string,
  ...args: Parameters<typeof writeAuditLog>
): Promise<void> {
  await writeAuditBestEffort(label, () => writeAuditLog(...args));
}

/**
 * Audit write after a restore has already succeeded: a failed audit
 * row must not turn the completed restore into a reported failure
 * (that invites a needless re-run against cleared trust anchors).
 */
async function writeRestoreAuditLogBestEffort(
  ...args: Parameters<typeof writeAuditLog>
): Promise<void> {
  await writeAuditLogBestEffort('Restore', ...args);
}

/**
 * Maintenance-lease handle (deep20640): call it to release, and call
 * assertLeaseHeld() at the point of no return — it throws once a
 * heartbeat has discovered the lease is gone, so the caller aborts
 * instead of finishing unleased. Same shape in src/index.ts.
 */
export interface MaintenanceLeaseHandle {
  (): Promise<void>;
  assertLeaseHeld(): void;
}

/**
 * Acquire the backup job lease for a manual operation that must not
 * run concurrently with a backup/restore/purge (deep19440): the same
 * DO maintenance lease the scheduled purges hold (see
 * acquireScheduledMaintenanceLease in src/index.ts). Returns a
 * release handle, or null when another run holds the lease.
 * A heartbeat keeps the lease alive during long operations; the
 * caller must release in a finally block so exception paths free it.
 * Exported for regression tests.
 */
export async function acquireBackupMaintenanceLease(
  env: Env
): Promise<MaintenanceLeaseHandle | null> {
  const stub = env.BACKUP_TRANSFER_RUNNER.get(
    env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner'));
  const response = await stub.fetch(
    'https://backup-transfer/internal/acquire-maintenance-lease', { method: 'POST' });
  if (response.status === 409) return null;
  if (!response.ok) {
    throw new Error(`Maintenance lease request failed: ${response.status}`);
  }
  const { token } = await response.json<{ token: string }>();
  if (!token || typeof token !== 'string') {
    throw new Error('Maintenance lease request failed: missing token');
  }
  // deep20640: a failed heartbeat (lease taken over/expired, or the
  // DO unreachable) is recorded, not swallowed — assertLeaseHeld()
  // then refuses the destructive/byte-releasing step.
  let leaseLost = false;
  // deep49440 G8: a successful heartbeat clears the latch — one
  // transient DO/network failure used to poison the handle for
  // the whole operation even though the lease was still held and
  // later heartbeats succeeded. The sequence guard keeps a slow
  // earlier response from overwriting a newer verdict.
  let heartbeatSeq = 0;
  const heartbeat = setInterval(() => {
    const seq = ++heartbeatSeq;
    void stub.fetch('https://backup-transfer/internal/touch-maintenance-lease', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    }).then((touchResponse) => {
      if (seq === heartbeatSeq) leaseLost = !touchResponse.ok;
    }).catch(() => { if (seq === heartbeatSeq) leaseLost = true; });
  }, 30_000);
  let released = false;
  const release = (async () => {
    if (released) return;
    released = true;
    clearInterval(heartbeat);
    await stub.fetch('https://backup-transfer/internal/release-maintenance-lease', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
  }) as MaintenanceLeaseHandle;
  release.assertLeaseHeld = () => {
    if (leaseLost) {
      throw new Error('Maintenance lease lost; aborting before further changes');
    }
  };
  return release;
}

function getBackupDestinationSummary(destination: BackupDestinationRecord | null): Record<string, unknown> {
  if (!destination) {
    return {
      destinationId: null,
      destinationName: null,
      destinationType: null,
    };
  }
  return {
    destinationId: destination.id,
    destinationName: destination.name,
    destinationType: destination.type,
  };
}

function ensureBackupBlobName(value: string): string {
  let normalized = String(value || '').trim().replaceAll('\\', '/');
  while (normalized.startsWith('/')) normalized = normalized.slice(1);
  while (normalized.endsWith('/')) normalized = normalized.slice(0, -1);
  if (!normalized) {
    throw new Error('Backup attachment blob is required');
  }
  if (!isSafeBackupAttachmentBlobName(normalized)) {
    throw new Error('Backup attachment blob is invalid');
  }
  return normalized;
}

const REMOTE_ATTACHMENT_INDEX_PATH = 'attachments/.nodewarden-attachment-index.v1.json';

interface RemoteAttachmentIndexPayload {
  version: 1;
  /** Destination binding (deep360 #3): HMAC-like keyed hash of the
   * destination identity; an index from another destination never
   * authenticates here. Absent on pre-binding indexes (untrusted). */
  destinationBinding?: string;
  /** Monotonic generation (deep360 #3 anti-rollback): the highest
   * generation seen is recorded in D1; replaying an older signed
   * index is rejected as unauthenticated. */
  generation?: number;
  /** Archive registration time (ISO) per archive file name, used for
   * retention ordering instead of remote mtime (deep360 #4). */
  archiveRegisteredAt?: Record<string, string>;
  /** Rebuild negative cache (deep600 #3): archives that failed
   * verification, keyed by file name, so forged zips are not
   * re-downloaded every run. Signed with the rest of the index. */
  rebuildFailures?: Record<string, { sizeBytes: number; failedAt: string; attempts: number; failureKind?: 'auth' }>;
  blobs: Record<string, { sizeBytes: number; sha256Hex?: string; updatedAt: string }>;
  /**
   * ML-DSA signature over the canonical index contents (see
   * signRemoteAttachmentIndex). Absent on indexes written before signing
   * existed; an unsigned or badly-signed index is never trusted for
   * sync-skip or pruning decisions.
   */
  signature?: { signerKeyId: string; signedAt: string; signature: string; slhSignerKeyId?: string; slhSignature?: string };
  /**
   * Attachment blob names referenced by each uploaded archive, keyed by
   * archive file name. Retention pruning uses this to tell orphaned
   * external blobs from blobs a retained archive still references.
   * Archives uploaded before this field existed have no entry, which
   * disables blob pruning until they rotate out (fail-safe).
   */
  archives?: Record<string, string[]>;
}

interface RemoteAttachmentIndex {
  blobs: Map<string, { sizeBytes: number; sha256Hex?: string }>;
  archives: Map<string, string[]>;
  archiveRegisteredAt: Map<string, string>;
  rebuildFailures: Map<string, { sizeBytes: number; failedAt: string; attempts: number; failureKind?: 'auth' }>;
  destinationBinding: string;
  generation: number;
  /** True when an index file was actually present on the destination. */
  present: boolean;
  /**
   * True when the contents may be trusted for sync-skip/prune decisions:
   * either the index was confirmed absent (empty, nothing to tamper
   * with) or its signature verified against this instance's signer /
   * a pinned signer. A present-but-unauthenticated index (legacy
   * unsigned, tampered, or signed by an unknown signer) is rebuilt from
   * current state instead of trusted.
   */
  authenticated: boolean;
}

function emptyRemoteAttachmentIndex(): RemoteAttachmentIndex {
  return {
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };
}

/** Canonical destination identity: everything that decides where bytes go. */
export function backupDestinationIdentity(record: BackupDestinationRecord): string {
  return JSON.stringify({
    type: record.type,
    includeAttachments: record.includeAttachments,
    destination: record.destination,
  });
}

/**
 * Identity the remote attachment index is bound to (deep480 #2):
 * where the bytes live, WITHOUT credentials. Rotating a WebDAV
 * password or S3 access key must not invalidate the index — with the
 * full destination identity (credentials included) every rotation
 * made the signed index unauthenticated, its archive registry was
 * discarded, and retention pruning never recovered. Endpoint/bucket/
 * path still bind the index to this destination; an index copied to
 * a different bucket/path never authenticates. (Indexes written
 * before this change carry the old binding and are rebuilt once,
 * with the registry recovered from the signed archives themselves —
 * see rebuildRemoteArchiveRegistry.)
 */
export function backupDestinationBindingIdentity(record: BackupDestinationRecord): string {
  const destination = record.destination as unknown as Record<string, unknown>;
  const where: Record<string, unknown> = {};
  for (const field of ['baseUrl', 'remotePath', 'endpoint', 'bucket', 'addressingStyle', 'region', 'rootPath']) {
    if (destination[field] !== undefined) where[field] = destination[field];
  }
  return JSON.stringify({ type: record.type, destination: where });
}

// Hard caps so a hostile or corrupted index cannot exhaust Worker memory
// during parse: the generic download cap is archive-sized (64 MiB+),
// far more than any legitimate index needs.
const REMOTE_ATTACHMENT_INDEX_MAX_BYTES = 16 * 1024 * 1024;
const REMOTE_ATTACHMENT_INDEX_MAX_BLOBS = 50_000;
const REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES = 5_000;
const REMOTE_ATTACHMENT_INDEX_MAX_REFS = 100_000;
const REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH = 512;

/** Deterministic serialization the index signature binds. */
function canonicalRemoteAttachmentIndex(
  index: Pick<RemoteAttachmentIndex, 'blobs' | 'archives' | 'archiveRegisteredAt' | 'rebuildFailures' | 'destinationBinding' | 'generation'>
): string {
  const blobs = Array.from(index.blobs.entries())
    .sort(([a], [b]) => a.localeCompare(b, 'en'))
    .map(([blobName, entry]) => [blobName, entry.sizeBytes, entry.sha256Hex || '']);
  const archives = Array.from(index.archives.entries())
    .sort(([a], [b]) => a.localeCompare(b, 'en'))
    .map(([fileName, refs]) => [fileName, [...refs].sort()]);
  const archiveRegisteredAt = Array.from((index.archiveRegisteredAt || new Map()).entries())
    .sort(([a], [b]) => a.localeCompare(b, 'en'));
  const rebuildFailures = Array.from((index.rebuildFailures || new Map()).entries())
    .sort(([a], [b]) => a.localeCompare(b, 'en'))
    .map(([fileName, entry]) => [fileName, entry.sizeBytes, entry.failedAt, entry.attempts,
      ...(entry.failureKind ? [entry.failureKind] : [])]);
  return JSON.stringify({
    version: 1,
    destinationBinding: index.destinationBinding || '',
    generation: index.generation || 0,
    blobs,
    archives,
    archiveRegisteredAt,
    ...(rebuildFailures.length ? { rebuildFailures } : {}),
  });
}

const REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT = 50;
const REMOTE_ATTACHMENT_SYNC_SUBREQUEST_RESERVE = 6;
const REMOTE_ATTACHMENT_SYNC_MAX_WEB_DAV_BATCH_SIZE = 11;
// Each blob costs up to five subrequests (deep480 #3, deep4320):
// stat + content-hash download before a sync-skip, or put + read-back
// hash verification after an upload (stat+download+put+download when a
// same-size corrupt blob must be replaced), plus directory ensures.
const REMOTE_ATTACHMENT_SYNC_MAX_S3_BATCH_SIZE = 11;
const REMOTE_ATTACHMENT_RESTORE_BATCH_SIZE = 40;

export const REMOTE_ATTACHMENT_SYNC_BATCH_MAX_BYTES = 64 * 1024 * 1024;

/**
 * Chunk attachment-sync items by BOTH count (subrequest budget)
 * and bytes: count-only batches let eleven 100 MiB blobs ride one
 * DO chunk (stat/download/put/read-back each), blowing the DO's
 * memory/CPU envelope. A single blob over the byte budget travels
 * alone — it still has to sync.
 */
export function chunkRemoteAttachmentSyncItems<T extends { sizeBytes: number }>(
  items: T[],
  maxCount: number,
  maxBytes: number = REMOTE_ATTACHMENT_SYNC_BATCH_MAX_BYTES
): T[][] {
  const chunks: T[][] = [];
  let current: T[] = [];
  let currentBytes = 0;
  for (const item of items) {
    const size = Number.isFinite(item.sizeBytes) && item.sizeBytes > 0
      ? item.sizeBytes : 0;
    if (current.length
        && (current.length >= maxCount || currentBytes + size > maxBytes)) {
      chunks.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(item);
    currentBytes += size;
  }
  if (current.length) chunks.push(current);
  return chunks;
}

function countRemotePathSegments(value: string): number {
  return String(value || '').replace(/\\/g, '/').split('/').filter(Boolean).length;
}

function getRemoteAttachmentSyncBatchSize(destination: BackupDestinationRecord): number {
  if (destination.type === 's3') {
    return REMOTE_ATTACHMENT_SYNC_MAX_S3_BATCH_SIZE;
  }

  const remotePath = String((destination.destination as WebDavBackupDestination).remotePath || '');
  const fixedWebDavDirectoryCalls = countRemotePathSegments(remotePath) + 1; // remotePath plus the shared "attachments" dir.
  const available = REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT
    - REMOTE_ATTACHMENT_SYNC_SUBREQUEST_RESERVE
    - fixedWebDavDirectoryCalls;

  if (available < 2) {
    throw new Error('WebDAV remote backup path is too deep for safe attachment batching');
  }

  return Math.max(1, Math.min(
    REMOTE_ATTACHMENT_SYNC_MAX_WEB_DAV_BATCH_SIZE,
    Math.floor(available / 5)
  ));
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/**
 * The index file is present but its contents are unusable (corrupt
 * JSON/shape, or over the size cap with existence confirmed) —
 * deep17040. Distinct from a transport/permission failure, where the
 * contents are merely unreadable and may still be a valid registry:
 * a corrupt index is discarded and rebuilt/overwritten like an
 * unauthenticated one (pruning still skips that round), while an
 * unreadable one stays fail-closed and is never overwritten.
 */
export class RemoteAttachmentIndexCorruptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RemoteAttachmentIndexCorruptError';
  }
}

// Strict parse: ANY malformed entry makes the whole index untrusted.
// Silently dropping a damaged archive->blob reference (or treating a
// corrupt payload as an empty index) would let retention pruning
// delete attachment blobs that retained older archives still need.
function parseRemoteAttachmentIndex(bytes: Uint8Array): {
  index: RemoteAttachmentIndex;
  signature: RemoteAttachmentIndexPayload['signature'];
} {
  if (bytes.byteLength > REMOTE_ATTACHMENT_INDEX_MAX_BYTES) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (exceeds size limit)');
  }
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid JSON)');
  }
  if (!isPlainRecord(payload) || payload.version !== 1 || !isPlainRecord(payload.blobs)
    || (payload.archives !== undefined && !isPlainRecord(payload.archives))) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (unexpected shape)');
  }
  const blobEntries = Object.entries(payload.blobs);
  if (blobEntries.length > REMOTE_ATTACHMENT_INDEX_MAX_BLOBS) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (too many blob entries)');
  }
  const blobs = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
  for (const [key, value] of blobEntries) {
    if (!key.trim() || key.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH || !isPlainRecord(value)
      || typeof value.sizeBytes !== 'number' || !Number.isFinite(value.sizeBytes) || value.sizeBytes < 0
      || value.sizeBytes > 2 ** 31
      || (value.sha256Hex !== undefined
        && (typeof value.sha256Hex !== 'string' || !/^[0-9a-f]{64}$/i.test(value.sha256Hex)))) {
      throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid blob entry)');
    }
    blobs.set(key, {
      sizeBytes: value.sizeBytes,
      // Legacy index entries carry no hash: they are treated as stale
      // and re-uploaded once so the hash gets recorded.
      sha256Hex: typeof value.sha256Hex === 'string' ? value.sha256Hex.toLowerCase() : undefined,
    });
  }
  const archiveEntries = Object.entries(payload.archives || {});
  if (archiveEntries.length > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (too many archive entries)');
  }
  const archives = new Map<string, string[]>();
  let totalRefs = 0;
  for (const [key, value] of archiveEntries) {
    if (!key.trim() || key.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH || !Array.isArray(value)
      || value.some((blobName) => typeof blobName !== 'string' || !blobName.trim()
        || blobName.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH)) {
      throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid archive entry)');
    }
    totalRefs += value.length;
    if (totalRefs > REMOTE_ATTACHMENT_INDEX_MAX_REFS) {
      throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (too many archive references)');
    }
    archives.set(key, [...value]);
  }
  const rawBinding = (payload as { destinationBinding?: unknown }).destinationBinding;
  const rawGeneration = (payload as { generation?: unknown }).generation;
  const rawRegisteredAt = (payload as { archiveRegisteredAt?: unknown }).archiveRegisteredAt;
  if ((rawBinding !== undefined && (typeof rawBinding !== 'string' || rawBinding.length > 128))
    || (rawGeneration !== undefined
      && (typeof rawGeneration !== 'number' || !Number.isSafeInteger(rawGeneration) || rawGeneration < 0))
    || (rawRegisteredAt !== undefined && !isPlainRecord(rawRegisteredAt))) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid binding/generation)');
  }
  const archiveRegisteredAt = new Map<string, string>();
  for (const [key, value] of Object.entries(rawRegisteredAt || {})) {
    if (!key.trim() || key.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH
      || typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
      throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid archive registration time)');
    }
    archiveRegisteredAt.set(key, value);
  }
  if (archiveRegisteredAt.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (too many archive entries)');
  }
  const rawFailures = (payload as { rebuildFailures?: unknown }).rebuildFailures;
  if (rawFailures !== undefined && !isPlainRecord(rawFailures)) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid rebuild failures)');
  }
  const rebuildFailures = new Map<string, { sizeBytes: number; failedAt: string; attempts: number; failureKind?: 'auth' }>();
  for (const [key, value] of Object.entries(rawFailures || {})) {
    if (!key.trim() || key.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH || !isPlainRecord(value)
      || typeof value.sizeBytes !== 'number' || !Number.isSafeInteger(value.sizeBytes) || value.sizeBytes < 0
      || typeof value.failedAt !== 'string' || !Number.isFinite(Date.parse(value.failedAt))
      || typeof value.attempts !== 'number' || !Number.isSafeInteger(value.attempts) || value.attempts < 1
      || (value.failureKind !== undefined && value.failureKind !== 'auth')) {
      throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (invalid rebuild failure entry)');
    }
    rebuildFailures.set(key, {
      sizeBytes: value.sizeBytes, failedAt: value.failedAt, attempts: value.attempts,
      ...(value.failureKind === 'auth' ? { failureKind: 'auth' as const } : {}),
    });
  }
  if (rebuildFailures.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES) {
    throw new RemoteAttachmentIndexCorruptError('Remote attachment index is corrupt (too many rebuild failures)');
  }
  const rawSignature = (payload as { signature?: unknown }).signature;
  const signature = isPlainRecord(rawSignature)
    && typeof rawSignature.signerKeyId === 'string'
    && typeof rawSignature.signedAt === 'string'
    && typeof rawSignature.signature === 'string'
    ? {
      signerKeyId: rawSignature.signerKeyId,
      signedAt: rawSignature.signedAt,
      signature: rawSignature.signature,
      ...(typeof rawSignature.slhSignerKeyId === 'string'
        ? { slhSignerKeyId: rawSignature.slhSignerKeyId } : {}),
      ...(typeof rawSignature.slhSignature === 'string'
        ? { slhSignature: rawSignature.slhSignature } : {}),
    }
    : undefined;
  return {
    index: {
      blobs,
      archives,
      archiveRegisteredAt,
      rebuildFailures,
      destinationBinding: typeof rawBinding === 'string' ? rawBinding : '',
      generation: typeof rawGeneration === 'number' ? rawGeneration : 0,
      present: true,
      authenticated: false,
    },
    signature,
  };
}

/**
 * Load the remote attachment index, fail-closed.
 *
 * Only a CONFIRMED-absent index (clear 404-style download error, or an
 * ambiguous error such as 403/530 followed by an existence/listing
 * check proving the file is not there) yields an empty index. Every
 * other failure throws, and the caller must then skip retention
 * pruning entirely. The throw is typed (deep17040): a present but
 * corrupt index (downloaded bytes fail parse, or the download hit
 * the size cap with existence confirmed) throws
 * RemoteAttachmentIndexCorruptError and is rebuilt/overwritten like
 * an unauthenticated one — leaving it in place made every run
 * re-upload all blobs and skip pruning forever. A transport/
 * permission failure (403/530 with the file present or
 * unconfirmable) throws a plain error and the remote index is left
 * untouched: treating an unreadable index as empty used to overwrite
 * the archive registry and prune attachment blobs that retained
 * older archives still referenced.
 */
const REMOTE_ATTACHMENT_INDEX_STATE_PREFIX = 'backup.remote-attachment-index-state.v1.';

interface RemoteAttachmentIndexState { generation: number; payloadHash: string }

async function readRemoteAttachmentIndexState(
  env: Env, binding: string
): Promise<RemoteAttachmentIndexState | null> {
  // deep5280: fail closed — only a genuinely absent row is null.
  // A read error or a corrupt/malformed recorded state used to
  // read as "no anti-rollback state", letting an older signed
  // index replay (or a save restart generation numbering) exactly
  // when the state could not be verified. Callers already treat a
  // throw as "skip pruning / fail the save".
  const row = await env.DB.prepare('SELECT value FROM config WHERE key = ?')
    .bind(REMOTE_ATTACHMENT_INDEX_STATE_PREFIX + binding.slice(0, 32))
    .first<{ value: string }>();
  if (!row) return null;
  let parsed: Partial<RemoteAttachmentIndexState>;
  try {
    parsed = JSON.parse(row.value) as Partial<RemoteAttachmentIndexState>;
  } catch {
    throw new Error('Remote attachment index anti-rollback state is corrupt');
  }
  if (!Number.isSafeInteger(parsed.generation) || Number(parsed.generation) < 0
    || typeof parsed.payloadHash !== 'string' || !parsed.payloadHash) {
    throw new Error('Remote attachment index anti-rollback state is corrupt');
  }
  return { generation: Number(parsed.generation), payloadHash: parsed.payloadHash };
}

async function expectedIndexBinding(env: Env, destinationIdentity?: string): Promise<string> {
  const { remoteAttachmentIndexDestinationBinding } = await import('../services/backup-v4');
  return remoteAttachmentIndexDestinationBinding(env, destinationIdentity || '');
}

/**
 * Dual-signature CPU delegation (slh-dual): SLH-DSA signing costs
 * ~250ms CPU and dual verification ~10ms — both over the free-plan
 * ordinary-Worker 10ms budget, trivial inside the DO (30s/request).
 * Worker-context callers delegate to the BackupTransferRunner DO;
 * callers already inside that DO pass inDurableObject and run
 * inline (delegating to the same DO instance would self-deadlock).
 * Test fixtures without a DO binding run inline (Node has no CPU
 * budget); production wrangler config always binds the DO.
 */
function backupSignerStub(env: Env) {
  const ns = (env as Env & { BACKUP_TRANSFER_RUNNER?: DurableObjectNamespace })
    .BACKUP_TRANSFER_RUNNER;
  if (!ns || typeof ns.get !== 'function' || typeof ns.idFromName !== 'function') return null;
  return ns.get(ns.idFromName('configured-backup-runner'));
}

async function signRemoteAttachmentIndexDelegated(
  env: Env, canonicalPayload: string, inDurableObject: boolean
) {
  const stub = inDurableObject ? null : backupSignerStub(env);
  if (!stub) {
    const { signRemoteAttachmentIndex } = await import('../services/backup-v4');
    return signRemoteAttachmentIndex(env, canonicalPayload);
  }
  const response = await stub.fetch('https://backup-transfer/internal/sign-remote-attachment-index', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    body: JSON.stringify({ canonicalPayload }),
  });
  const payload = await response.json().catch(() => null) as
    { signerKeyId?: string; error?: string } | null;
  if (!response.ok || !payload?.signerKeyId) {
    throw new Error(payload?.error || `Index signing failed in Durable Object: ${response.status}`);
  }
  return payload as Awaited<ReturnType<typeof import('../services/backup-v4').signRemoteAttachmentIndex>>;
}

async function verifyRemoteAttachmentIndexDelegated(
  env: Env, canonicalPayload: string, signature: unknown, inDurableObject: boolean
): Promise<boolean> {
  const stub = inDurableObject ? null : backupSignerStub(env);
  if (!stub) {
    const { verifyRemoteAttachmentIndexSignature } = await import('../services/backup-v4');
    return verifyRemoteAttachmentIndexSignature(
      env, canonicalPayload,
      signature as Parameters<typeof verifyRemoteAttachmentIndexSignature>[2]);
  }
  const response = await stub.fetch('https://backup-transfer/internal/verify-remote-attachment-index', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    body: JSON.stringify({ canonicalPayload, signature }),
  });
  const payload = await response.json().catch(() => null) as { verified?: boolean } | null;
  return response.ok && payload?.verified === true;
}

// Pre-upload existence check for the new archive name. HEAD on a
// missing key is not reliably 404: S3 answers 403 when the caller
// lacks list permission (anti-enumeration), and S3-compatible stores
// such as Tigris answer 403 for a missing key even when listing
// works — the archive name is timestamped, so it is missing by
// construction and a bare 403 must not abort every backup. Confirm
// via the root listing instead (same fallback loadRemoteAttachmentIndex
// uses): a successful listing proves absence/presence and that the
// credentials work; if the listing also fails (real credential or
// permission error), surface the original existence-check error.
export async function remoteArchivePreExisted(
  session: RemoteBackupTransferSession,
  fileName: string
): Promise<boolean> {
  try {
    return await session.exists(fileName);
  } catch (error) {
    try {
      const listing = await session.list('');
      return listing.items.some(
        (item) => !item.isDirectory && item.name === fileName
      );
    } catch {
      throw new Error(
        `Remote backup existence check failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}

export async function loadRemoteAttachmentIndex(
  session: RemoteBackupTransferSession,
  env?: Env,
  destinationIdentity?: string,
  options: { inDurableObject?: boolean } = {}
): Promise<RemoteAttachmentIndex> {
  let file: Awaited<ReturnType<RemoteBackupTransferSession['download']>>;
  try {
    file = await session.download(REMOTE_ATTACHMENT_INDEX_PATH, REMOTE_ATTACHMENT_INDEX_MAX_BYTES);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const normalized = message.toLowerCase();
    if (/(?:^|\D)404(?:\D|$)/.test(normalized)
      || normalized.includes('not found')
      || normalized.includes('does not exist')) {
      const empty = emptyRemoteAttachmentIndex();
      if (env) {
        // Carry the recorded generation forward so the next save is
        // still monotonic even if the index file was deleted.
        empty.destinationBinding = await expectedIndexBinding(env, destinationIdentity);
        empty.generation = (await readRemoteAttachmentIndexState(env, empty.destinationBinding))?.generation || 0;
      }
      return empty;
    }
    // Ambiguous (403 can mean "missing key, no list permission" on S3
    // or a real permission failure; some WebDAV providers answer 530
    // for a missing file): only an independent check proving absence
    // may produce an empty index. Presence is tri-state — confirmed
    // present / confirmed absent / unconfirmable — because an
    // over-cap download only counts as corrupt (deep17040) when the
    // file is confirmed to be there.
    let present: boolean | null = null;
    try {
      present = await session.exists(REMOTE_ATTACHMENT_INDEX_PATH);
    } catch {
      try {
        const listing = await session.list('attachments');
        present = listing.items.some(
          (item) => !item.isDirectory && item.name === '.nodewarden-attachment-index.v1.json'
        );
      } catch {
        present = null;
      }
    }
    if (present === false) {
      const empty = emptyRemoteAttachmentIndex();
      if (env) {
        empty.destinationBinding = await expectedIndexBinding(env, destinationIdentity);
        empty.generation = (await readRemoteAttachmentIndexState(env, empty.destinationBinding))?.generation || 0;
      }
      return empty;
    }
    if (present === true && normalized.includes('exceeds size limit')) {
      // deep17040: the file is there but over the 16 MiB cap, so it
      // can never parse — corrupt, not merely unreadable. (An
      // unconfirmable existence check stays fail-closed below.)
      throw new RemoteAttachmentIndexCorruptError(
        'Remote attachment index is corrupt (exceeds size limit)');
    }
    throw new Error(`Remote attachment index could not be read: ${message}`);
  }
  const { index, signature } = parseRemoteAttachmentIndex(file.bytes);
  if (env && signature) {
    index.authenticated = await verifyRemoteAttachmentIndexDelegated(
      env, canonicalRemoteAttachmentIndex(index), signature,
      options.inDurableObject === true
    ).catch(() => false);
    if (index.authenticated) {
      // Destination binding + anti-rollback (deep360 #3): a validly
      // signed index from another destination, or an older generation
      // replayed over a newer one, must not drive sync-skip/pruning.
      // deep14640: a present index must also have recorded state,
      // and its generation must be exactly the recorded one (payload
      // hash matching) or the single next generation — the crash
      // window where the put landed but the state write did not
      // (signature still verifies that payload). No state at all
      // (state row lost / database restored without it) or a jump
      // further ahead is unauthenticated and goes through the
      // rebuild path, which re-registers from the signed archives
      // and records fresh state on save; pruning skips that run.
      const binding = await expectedIndexBinding(env, destinationIdentity);
      if (index.destinationBinding !== binding) {
        index.authenticated = false;
      } else {
        const state = await readRemoteAttachmentIndexState(env, binding);
        if (!state
          || (index.generation !== state.generation
            && index.generation !== state.generation + 1)
          || (index.generation === state.generation
            && await sha256HexOfBytes(file.bytes) !== state.payloadHash)) {
          index.authenticated = false;
        }
      }
    }
  }
  return index;
}

export async function saveRemoteAttachmentIndex(
  session: RemoteBackupTransferSession,
  index: RemoteAttachmentIndex,
  env: Env,
  destinationIdentity?: string,
  options: { inDurableObject?: boolean } = {}
): Promise<void> {
  index.archiveRegisteredAt = index.archiveRegisteredAt || new Map();
  index.rebuildFailures = index.rebuildFailures || new Map();
  // deep840: the rebuild-failure ledger keeps only the newest entries.
  if (index.rebuildFailures.size > REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_FAILURES) {
    const oldest = Array.from(index.rebuildFailures.entries())
      .sort((a, b) => a[1].failedAt.localeCompare(b[1].failedAt, 'en'))
      .slice(0, index.rebuildFailures.size - REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_FAILURES);
    for (const [name] of oldest) index.rebuildFailures.delete(name);
  }
  // deep2880: drop orphan registration times (archive no longer in
  // the registry). They serve nothing — dedupe/ordering only read
  // entries for registered archives — but they counted toward the
  // loader's archive cap, so enough orphans eventually made every
  // load refuse the index and pruning never recovered.
  for (const fileName of Array.from(index.archiveRegisteredAt.keys())) {
    if (!index.archives.has(fileName)) index.archiveRegisteredAt.delete(fileName);
  }
  // Over-cap registries must still be saveable or pruning can never
  // recover: retention is capped at 1000, so archives past the cap
  // are renamed copies / stale registrations — drop duplicates
  // first, then oldest, keeping the newest registrations. Blobs
  // past the cap drop only entries no registered archive references
  // (the current archive is registered before every save, so its
  // blobs are referenced); a dropped orphan blob leaks remotely
  // instead of blocking every future index save.
  if (index.archives.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES) {
    const { duplicates } = dedupeRegisteredArchiveNames(index);
    const byAge = Array.from(index.archives.keys()).sort((a, b) =>
      String(index.archiveRegisteredAt.get(a) || '').localeCompare(
        String(index.archiveRegisteredAt.get(b) || ''), 'en'));
    const dropOrder = [
      ...byAge.filter((name) => duplicates.has(name)),
      ...byAge.filter((name) => !duplicates.has(name)),
    ];
    let dropped = 0;
    for (const fileName of dropOrder) {
      if (index.archives.size <= REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES) break;
      index.archives.delete(fileName);
      index.archiveRegisteredAt.delete(fileName);
      dropped += 1;
    }
    console.warn('Remote attachment index archive registry pruned to cap', { dropped });
  }
  if (index.blobs.size > REMOTE_ATTACHMENT_INDEX_MAX_BLOBS) {
    const referenced = new Set<string>();
    for (const refs of index.archives.values()) {
      for (const blobName of refs) referenced.add(blobName);
    }
    let dropped = 0;
    for (const blobName of Array.from(index.blobs.keys())) {
      if (index.blobs.size <= REMOTE_ATTACHMENT_INDEX_MAX_BLOBS) break;
      if (!referenced.has(blobName)) {
        index.blobs.delete(blobName);
        dropped += 1;
      }
    }
    if (dropped) {
      console.warn('Remote attachment index unreferenced blobs pruned to cap', { dropped });
    }
  }
  // deep1440: never write an index the loader would refuse (caps
  // mirror parseRemoteAttachmentIndex): fail the save instead of
  // persisting an unreadable registry. deep2880: the mirror now
  // covers every section the loader validates — archiveRegisteredAt
  // and rebuildFailures counts/entries and blob/archive entry shapes
  // were previously unchecked here, so a save could persist an index
  // the next load rejects as corrupt.
  const totalRefs = Array.from(index.archives.values()).reduce((sum, refs) => sum + refs.length, 0);
  const invalidKey = (key: string) => !key.trim() || key.length > REMOTE_ATTACHMENT_INDEX_MAX_KEY_LENGTH;
  if (index.blobs.size > REMOTE_ATTACHMENT_INDEX_MAX_BLOBS
    || index.archives.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES
    || index.archiveRegisteredAt.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES
    || index.rebuildFailures.size > REMOTE_ATTACHMENT_INDEX_MAX_ARCHIVES
    || totalRefs > REMOTE_ATTACHMENT_INDEX_MAX_REFS
    || Array.from(index.blobs.entries()).some(([key, entry]) => invalidKey(key)
      || typeof entry?.sizeBytes !== 'number' || !Number.isFinite(entry.sizeBytes)
      || entry.sizeBytes < 0 || entry.sizeBytes > 2 ** 31
      || (entry.sha256Hex !== undefined && !/^[0-9a-f]{64}$/i.test(entry.sha256Hex)))
    || Array.from(index.archives.entries()).some(([key, refs]) => invalidKey(key)
      || !Array.isArray(refs)
      || refs.some((blobName) => typeof blobName !== 'string' || invalidKey(blobName)))
    || Array.from(index.archiveRegisteredAt.entries()).some(([key, value]) => invalidKey(key)
      || typeof value !== 'string' || !Number.isFinite(Date.parse(value)))
    || Array.from(index.rebuildFailures.entries()).some(([key, entry]) => invalidKey(key)
      || !Number.isSafeInteger(entry?.sizeBytes) || entry.sizeBytes < 0
      || typeof entry?.failedAt !== 'string' || !Number.isFinite(Date.parse(entry.failedAt))
      || !Number.isSafeInteger(entry?.attempts) || entry.attempts < 1
      || (entry?.failureKind !== undefined && entry.failureKind !== 'auth'))) {
    throw new Error('Remote attachment index exceeds size limits; refusing to save');
  }
  index.destinationBinding = await expectedIndexBinding(env, destinationIdentity);
  const state = await readRemoteAttachmentIndexState(env, index.destinationBinding);
  // deep117840 C2: with no recorded state (first save, or the
  // state row was lost and this save is the rebuild), numbering
  // must not restart from a small counter — an older signed index
  // at the recorded generation + 1 would then authenticate as the
  // crash-window generation and roll the registry back. Floor the
  // generation at the current time before incrementing, so every
  // previously issued small generation stays below the recorded
  // one. An unauthenticated index's self-reported generation is
  // never trusted as the current value; only an authenticated
  // in-memory generation counts toward the floor.
  const currentGeneration = index.authenticated ? (index.generation || 0) : 0;
  index.generation = state
    ? Math.max(currentGeneration, state.generation) + 1
    : Math.max(currentGeneration, Date.now()) + 1;
  const signature = await signRemoteAttachmentIndexDelegated(
    env, canonicalRemoteAttachmentIndex(index), options.inDurableObject === true);
  const payload: RemoteAttachmentIndexPayload = {
    version: 1,
    destinationBinding: index.destinationBinding,
    generation: index.generation,
    archiveRegisteredAt: Object.fromEntries(index.archiveRegisteredAt.entries()),
    ...(index.rebuildFailures.size
      ? { rebuildFailures: Object.fromEntries(index.rebuildFailures.entries()) }
      : {}),
    signature,
    blobs: Object.fromEntries(
      Array.from(index.blobs.entries()).map(([blobName, entry]) => [
        blobName,
        {
          sizeBytes: entry.sizeBytes,
          ...(entry.sha256Hex ? { sha256Hex: entry.sha256Hex } : {}),
          updatedAt: new Date().toISOString(),
        },
      ])
    ),
    archives: Object.fromEntries(index.archives.entries()),
  };
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  if (bytes.byteLength > REMOTE_ATTACHMENT_INDEX_MAX_BYTES) {
    throw new Error('Remote attachment index exceeds size limits; refusing to save');
  }
  const payloadHash = await sha256HexOfBytes(bytes);
  await session.putFile(REMOTE_ATTACHMENT_INDEX_PATH, bytes, {
    contentType: 'application/json; charset=utf-8',
  });
  // deep5760: read back before recording anti-rollback state — a
  // fake-success put (old/truncated/missing) otherwise poisons the
  // recorded generation and prune already acted on the registry.
  const readBack = await session.download(REMOTE_ATTACHMENT_INDEX_PATH, REMOTE_ATTACHMENT_INDEX_MAX_BYTES);
  if (readBack.bytes.byteLength !== bytes.byteLength
    || await sha256HexOfBytes(readBack.bytes) !== payloadHash) {
    throw new Error('Remote attachment index read-back verification failed');
  }
  // Record the generation only after the put succeeds. If this write
  // fails the save reports failure (blob pruning then skips); a later
  // load of the newer index still authenticates as exactly the one
  // generation ahead of the recorded state (deep14640).
  // closeout3: generation CAS — a concurrent save that already
  // recorded a HIGHER generation must not be rolled back by this
  // (older) save finishing later. Losing the CAS fails the save so
  // pruning skips; the newer recorded state stands.
  const stateWrite = await env.DB.prepare(
    'INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value ' +
    "WHERE CAST(json_extract(config.value, '$.generation') AS INTEGER) < ? " +
    "OR json_extract(config.value, '$.payloadHash') = ?"
  ).bind(
    REMOTE_ATTACHMENT_INDEX_STATE_PREFIX + index.destinationBinding.slice(0, 32),
    JSON.stringify({ generation: index.generation, payloadHash }),
    index.generation,
    payloadHash
  ).run();
  if (!stateWrite.meta.changes) {
    throw new Error('Remote attachment index anti-rollback state advanced concurrently; refusing to roll it back');
  }
}

/**
 * Archive-registry rebuild (deep480 #2). When the remote index is
 * deleted, or was written under an old destination binding
 * (credential rotation before the binding excluded credentials), the
 * archive -> blob registry used to be lost permanently: older
 * archives stayed unregistered forever, retention never pruned them,
 * and their unknown blob references blocked orphan-blob pruning for
 * good. The registry is therefore rebuilt from the destination
 * itself: every unregistered bitkey_backup_*.zip is downloaded and
 * re-registered ONLY if its manifest+signature verify against a
 * pinned/own signer (verifyBackupArchiveManifestSignature) and its
 * filename checksum matches — a planted or corrupted archive is
 * never registered, so it can neither become prunable nor unblock
 * blob pruning. Bounded per run (oldest first, so excess archives
 * become prunable soonest); remaining archives register on later
 * runs. Per-archive failures are skipped, never fail the backup.
 */
export const REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_PER_RUN = 10;
const REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_BYTES_PER_RUN = 256 * 1024 * 1024;
const REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_FAILURES = 1_000;

/**
 * Retention-countable archives vs copies (deep600 MH1). A copy of a
 * signed archive (same signed exportedAt, same blob refs, different
 * file name) verifies just like the original; registering every copy
 * let 29 renames of the latest archive fill retention and prune the
 * real older history. Only one representative per
 * (exportedAt, refs) group counts toward retention; copies stay
 * registered (known, with refs, so blob pruning is not blocked and
 * they are not re-downloaded) but are excluded from the countable
 * set prune receives. If the representative is later pruned, a copy
 * becomes the representative on the next run. Archives with no
 * recorded exportedAt are never treated as copies (fail-safe: they
 * count, so nothing real is hidden from retention).
 */
export function dedupeRegisteredArchiveNames(
  index: Pick<RemoteAttachmentIndex, 'archives' | 'archiveRegisteredAt'>,
  preferredFileName?: string
): { countable: Set<string>; duplicates: Set<string> } {
  const countable = new Set<string>();
  const duplicates = new Set<string>();
  const seen = new Set<string>();
  const names = Array.from(index.archives.keys()).sort((a, b) => a.localeCompare(b, 'en'));
  if (preferredFileName && index.archives.has(preferredFileName)) {
    names.splice(names.indexOf(preferredFileName), 1);
    names.unshift(preferredFileName);
  }
  for (const fileName of names) {
    const exportedAt = index.archiveRegisteredAt?.get(fileName);
    const key = exportedAt
      ? `${exportedAt}|${[...(index.archives.get(fileName) || [])].sort().join(',')}`
      : '';
    if (key && seen.has(key)) {
      duplicates.add(fileName);
    } else {
      if (key) seen.add(key);
      countable.add(fileName);
    }
  }
  return { countable, duplicates };
}

/**
 * Unregister archives after a retention prune (deep120240). Only two
 * kinds leave the index: archives this run actually pruned, and
 * duplicate copies the listing confirms are missing (deep117840 C1 —
 * their representative carries the same blob refs). Everything else
 * stays registered, in particular a missing countable archive: the
 * old "not retained" sweep dropped it, so the next run no longer
 * saw it as blocking-missing and the orphan-blob scan could delete
 * external blobs that archive still needs. A listed archive that
 * was neither retained nor pruned (non-canonical listing row, failed
 * delete) likewise stays registered, fail-closed. Copies still in
 * the listing stay too: if their representative was pruned, a copy
 * becomes countable next run instead of being forgotten.
 */
export function unregisterPrunedArchives(
  index: Pick<RemoteAttachmentIndex, 'archives' | 'archiveRegisteredAt'>,
  deduped: { duplicates: ReadonlySet<string> },
  result: Pick<PruneRemoteBackupArchivesResult,
    'prunedArchiveNames' | 'missingRegisteredNames' | 'listedArchiveNames'>
): void {
  const pruned = new Set(result.prunedArchiveNames);
  const missing = new Set(result.missingRegisteredNames);
  const listed = new Set(result.listedArchiveNames);
  for (const fileName of Array.from(index.archives.keys())) {
    const missingDuplicate = deduped.duplicates.has(fileName)
      && missing.has(fileName) && !listed.has(fileName);
    if (!pruned.has(fileName) && !missingDuplicate) continue;
    index.archives.delete(fileName);
    index.archiveRegisteredAt.delete(fileName);
  }
}

export async function rebuildRemoteArchiveRegistry(
  session: RemoteBackupTransferSession,
  env: Env,
  index: RemoteAttachmentIndex,
  options: { keepAlive?: () => Promise<void>; maxPerRun?: number } = {}
): Promise<{
  registered: string[]; skipped: string[]; duplicates: string[];
  negativeCached: string[]; remaining: number;
}> {
  const registered: string[] = [];
  const skipped: string[] = [];
  const duplicates: string[] = [];
  const negativeCached: string[] = [];
  index.rebuildFailures = index.rebuildFailures || new Map();
  let listing: Awaited<ReturnType<RemoteBackupTransferSession['list']>>;
  try {
    listing = await session.list('');
  } catch {
    return { registered, skipped, duplicates, negativeCached, remaining: 0 };
  }
  const unregistered = listing.items
    .filter((item) => !item.isDirectory
      && /^bitkey_backup_.+\.zip$/i.test(item.name)
      && !index.archives.has(item.name))
    .sort((a, b) => a.name.localeCompare(b.name, 'en'));
  const maxPerRun = options.maxPerRun ?? REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_PER_RUN;
  const { verifyBackupArchiveManifestSignatureDetailed } = await import('../services/backup-v4');
  // Known archive generations, for copy detection (deep600 MH1).
  const seenGenerations = new Set<string>();
  for (const [fileName, refs] of index.archives.entries()) {
    const exportedAt = index.archiveRegisteredAt.get(fileName);
    if (exportedAt) seenGenerations.add(`${exportedAt}|${[...refs].sort().join(',')}`);
  }
  const recordFailure = (
    fileName: string, sizeBytes: number, failureKind?: 'auth',
  ): void => {
    const previous = index.rebuildFailures.get(fileName);
    index.rebuildFailures.set(fileName, {
      sizeBytes,
      failedAt: new Date().toISOString(),
      attempts: (previous?.attempts || 0) + 1,
      ...(failureKind ? { failureKind } : {}),
    });
    if (index.rebuildFailures.size > REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_FAILURES) {
      const oldest = Array.from(index.rebuildFailures.entries())
        .sort((a, b) => a[1].failedAt.localeCompare(b[1].failedAt, 'en'))
        .slice(0, index.rebuildFailures.size - REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_FAILURES);
      for (const [name] of oldest) index.rebuildFailures.delete(name);
    }
  };
  // Forged/corrupt archives must not starve the rebuild (deep600 #3):
  // failures are negative-cached in the signed index (name + size,
  // exponential backoff 1h doubling to 7d) and skipped without a
  // download on later runs, so scanning reaches genuine archives
  // behind them. Downloads per run are capped by count and bytes.
  let attempts = 0;
  let downloadedBytes = 0;
  for (const item of unregistered) {
    if (registered.length >= maxPerRun || attempts >= maxPerRun * 3) break;
    const fileName = item.name;
    const listedSize = Number(item.size) || 0;
    const failure = index.rebuildFailures.get(fileName);
    if (failure && failure.sizeBytes === listedSize) {
      // deep6240: an oversize archive can never register at this
      // size, so the recorded failure is final until the file is
      // replaced (size changes) — re-recording it after each
      // backoff only churned attempts/failedAt and rewrote the
      // signed index every round.
      if (listedSize > MAX_BACKUP_ARCHIVE_BYTES) {
        negativeCached.push(fileName);
        continue;
      }
      // Auth failures (well-formed archive, no trusted key yet)
      // retry after a minute: pinning the signer key must make
      // the archive registrable on the next run, not after the
      // structural-forgery backoff (1h doubling to 7d).
      const backoffMs = failure.failureKind === 'auth'
        ? 60 * 1000
        : Math.min(7 * 24 * 60 * 60 * 1000,
            60 * 60 * 1000 * 2 ** Math.min(failure.attempts - 1, 10));
      if (Date.now() - Date.parse(failure.failedAt) < backoffMs) {
        negativeCached.push(fileName);
        continue;
      }
    }
    if (listedSize > MAX_BACKUP_ARCHIVE_BYTES) {
      recordFailure(fileName, listedSize);
      skipped.push(fileName);
      continue;
    }
    // deep840: budget on actual bytes, not the listing's claimed
    // size (a hostile listing can claim 0). The download itself is
    // capped at the remaining budget; hitting the cap defers the
    // archive to the next run instead of negative-caching it.
    if (downloadedBytes >= REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_BYTES_PER_RUN
        || (listedSize > 0
          && downloadedBytes + listedSize > REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_BYTES_PER_RUN)) {
      break;
    }
    attempts += 1;
    let downloadFailed = false;
    // deep1440: a keepAlive failure (lease lost) aborts the rebuild;
    // it is not this archive's fault and must not negative-cache it.
    // deep3000: rethrow instead of break — returning a partial result
    // let the caller persist the index without holding the lease.
    await options.keepAlive?.();
    try {
      const remainingBudget = REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_BYTES_PER_RUN - downloadedBytes;
      const downloadCap = Math.min(MAX_BACKUP_ARCHIVE_BYTES, remainingBudget);
      let file: Awaited<ReturnType<RemoteBackupTransferSession['download']>>;
      try {
        file = await session.download(fileName, downloadCap);
      } catch (error) {
        // deep37440 C-M1: a size-limit failure is a property of
        // the archive (its real size exceeds the cap the listing
        // understated), not a transport failure: charge the cap
        // actually transferred against this run's byte budget and
        // negative-cache it, instead of re-downloading up to the
        // cap on every run with the bytes uncounted. When the cap
        // was the remaining run budget (below the archive cap),
        // the archive may be legitimate — defer it, uncached.
        if (error instanceof Error && /exceeds size limit/.test(error.message)) {
          downloadedBytes += downloadCap;
          if (downloadCap >= MAX_BACKUP_ARCHIVE_BYTES) {
            recordFailure(fileName, listedSize);
            skipped.push(fileName);
            continue;
          }
          break;
        }
        // deep3240: a transport failure says nothing about the
        // archive; do not negative-cache it for hours.
        downloadFailed = true;
        throw error;
      }
      downloadedBytes += file.bytes.byteLength;
      if (file.bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES
          || !await verifyBackupArchiveFileNameChecksum(file.bytes, fileName)) {
        recordFailure(fileName, listedSize || file.bytes.byteLength);
        skipped.push(fileName);
        continue;
      }
      const files = unzipBackupArchiveEntries(file.bytes, {
        'manifest.json': 16 * 1024 * 1024,
        'signature.json': 1024 * 1024,
      });
      const manifestBytes = files['manifest.json'];
      const signatureBytes = files['signature.json'];
      if (!manifestBytes || !signatureBytes) {
        recordFailure(fileName, listedSize || file.bytes.byteLength);
        skipped.push(fileName);
        continue;
      }
      let detailed = await verifyBackupArchiveManifestSignatureDetailed(
        env, manifestBytes, signatureBytes);
      if (!detailed.verified) {
        // Legacy inline archives signed attachmentsHash over the
        // inline attachments/* entries; retry once with those
        // entries (capped unzip of the already-downloaded bytes)
        // before negative-caching the archive.
        const inlineEntries = await inlineBackupAttachmentEntries(file.bytes)
          .catch(() => []);
        if (inlineEntries.length) {
          detailed = await verifyBackupArchiveManifestSignatureDetailed(
            env, manifestBytes, signatureBytes,
            { inlineAttachmentEntries: inlineEntries });
        }
      }
      const verified = detailed.verified;
      if (!verified) {
        recordFailure(fileName, listedSize || file.bytes.byteLength,
          detailed.authFailure ? 'auth' : undefined);
        skipped.push(fileName);
        continue;
      }
      const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as {
        attachmentBlobs?: Array<{ blobName?: unknown; sizeBytes?: unknown; sha256Hex?: unknown }>;
      };
      // deep37440 C-L3: dedupe refs (a manifest repeating one blob
      // inflated the registry past the index ref cap, making every
      // later index save refuse) and skip + negative-cache an
      // archive whose unique refs would exceed the cap, instead
      // of registering it and poisoning the whole index. Blob
      // entries commit only once the archive is accepted.
      const refsSet = new Set<string>();
      const pendingBlobs = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
      const seenBlobs = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
      let refsOverCap = false;
      // deep49440 C2: a malformed blob entry (non-string/unsafe
      // blobName, or a size that is not a safe integer within
      // 0..2^31) must not be silently dropped while the archive
      // registers without that ref — orphan pruning could then
      // delete a blob this archive still references, and a coerced
      // size (string/fraction/huge) poisons the blob index. Any
      // anomaly skips + negative-caches the whole archive,
      // unregistered, like the over-cap case below.
      let invalidBlobEntry = manifest.attachmentBlobs !== undefined
        && !Array.isArray(manifest.attachmentBlobs);
      for (const blob of Array.isArray(manifest.attachmentBlobs) ? manifest.attachmentBlobs : []) {
        const blobName = typeof blob?.blobName === 'string' ? blob.blobName : '';
        const sizeBytes = blob?.sizeBytes;
        if (!blobName || blobName !== blobName.trim()
          || !isSafeBackupAttachmentBlobName(blobName)
          || typeof sizeBytes !== 'number' || !Number.isSafeInteger(sizeBytes)
          || sizeBytes < 0 || sizeBytes > 2 ** 31) {
          invalidBlobEntry = true;
          break;
        }
        const sha256Hex = typeof blob.sha256Hex === 'string'
          && /^[0-9a-f]{64}$/i.test(blob.sha256Hex) ? blob.sha256Hex.toLowerCase() : undefined;
        const seen = seenBlobs.get(blobName);
        if (seen) {
          // Identical repeats dedupe (deep37440 C-L3); a repeat
          // disagreeing on size/hash is an anomaly.
          if (seen.sizeBytes !== sizeBytes || seen.sha256Hex !== sha256Hex) {
            invalidBlobEntry = true;
            break;
          }
          continue;
        }
        seenBlobs.set(blobName, { sizeBytes, ...(sha256Hex ? { sha256Hex } : {}) });
        refsSet.add(blobName);
        if (refsSet.size > REMOTE_ATTACHMENT_INDEX_MAX_REFS) {
          refsOverCap = true;
          break;
        }
        // Restore the blob index entry too (size+hash from the signed
        // manifest). Sync-skip still content-hash-verifies the remote
        // blob before trusting it (deep480 #3), so this cannot skip
        // over a missing/corrupt blob.
        if (!index.blobs.has(blobName)) {
          pendingBlobs.set(blobName, { sizeBytes, ...(sha256Hex ? { sha256Hex } : {}) });
        }
      }
      if (!refsOverCap) {
        const existingRefs = Array.from(index.archives.values())
          .reduce((sum, existing) => sum + existing.length, 0);
        if (existingRefs + refsSet.size > REMOTE_ATTACHMENT_INDEX_MAX_REFS) {
          refsOverCap = true;
        }
      }
      if (refsOverCap || invalidBlobEntry) {
        recordFailure(fileName, listedSize || file.bytes.byteLength);
        skipped.push(fileName);
        continue;
      }
      for (const [blobName, entry] of pendingBlobs) index.blobs.set(blobName, entry);
      const refs = [...refsSet];
      index.archives.set(fileName, refs);
      if (!index.archiveRegisteredAt.has(fileName)) {
        // deep3240: a future exportedAt must not pin this archive as
        // newest forever in retention ordering.
        const exportedMs = Date.parse(verified.exportedAt);
        index.archiveRegisteredAt.set(fileName,
          Number.isFinite(exportedMs) && exportedMs > Date.now()
            ? new Date().toISOString()
            : verified.exportedAt);
      }
      index.rebuildFailures.delete(fileName);
      // Copy of an already-known generation: registered as known
      // (never re-downloaded, refs known) but not retention-countable
      // and not charged against the per-run registration quota.
      const generationKey = `${verified.exportedAt}|${[...refs].sort().join(',')}`;
      if (seenGenerations.has(generationKey)) {
        duplicates.push(fileName);
      } else {
        seenGenerations.add(generationKey);
        registered.push(fileName);
      }
    } catch (error) {
      if (error instanceof Error && /exceeds size limit/.test(error.message)
          && downloadedBytes >= REMOTE_ARCHIVE_REGISTRY_REBUILD_MAX_BYTES_PER_RUN - MAX_BACKUP_ARCHIVE_BYTES) {
        break;
      }
      if (!downloadFailed) recordFailure(fileName, listedSize);
      skipped.push(fileName);
    }
  }
  return {
    registered,
    skipped,
    duplicates,
    negativeCached,
    remaining: Math.max(0, unregistered.length
      - registered.length - duplicates.length - skipped.length - negativeCached.length),
  };
}

export interface RemoteAttachmentSyncItem {
  blobName: string;
  sizeBytes: number;
  sha256Hex?: string;
  /** Index entry the skip decision would rely on, if any. */
  indexSizeBytes?: number;
  indexSha256Hex?: string;
}

/**
 * Fencing token for attachment chunk uploads (deep360 #5): the chunk
 * runs in a different Durable Object than the backup job lease, so it
 * revalidates destination/key/schedule/quiesce itself before every
 * blob write instead of trusting the snapshot it was handed.
 */
export interface BackupRunFencing {
  destinationId: string;
  destinationIdentity: string;
  trigger: 'manual' | 'scheduled';
  archiveKeyId: string;
  signerKeyId: string;
  slhSignerKeyId?: string;
}

/**
 * In-flight revalidation shared by the backup run and the attachment
 * chunk runner: abort when a restore started, the destination was
 * removed/changed, the schedule was disabled (scheduled runs), the
 * recovery key was retired/replaced, or the signer was reset without
 * pinning the archive's signer.
 */
export async function assertBackupRunStillValid(
  env: Env,
  storage: StorageService,
  fencing: BackupRunFencing,
  phase: string
): Promise<BackupDestinationRecord> {
  if (await isRestoreQuiesceActive(env.DB)) {
    throw new BackupRunInvalidatedError(
      `Instance restore started during the backup run; aborting before ${phase}`);
  }
  const freshSettings = await loadBackupSettings(storage, env, 'UTC');
  const fresh = freshSettings.destinations.find((record) => record.id === fencing.destinationId);
  if (!fresh) {
    throw new BackupRunInvalidatedError(`Backup destination was removed during the run; aborting before ${phase}`);
  }
  if (backupDestinationIdentity(fresh) !== fencing.destinationIdentity) {
    throw new BackupRunInvalidatedError(`Backup destination was changed during the run; aborting before ${phase} so nothing is uploaded to or pruned on the old destination`);
  }
  if (fencing.trigger === 'scheduled' && !fresh.schedule.enabled) {
    throw new BackupRunInvalidatedError(`Backup schedule was disabled during the run; aborting before ${phase}`);
  }
  // Lightweight direct reads: this runs before every attachment blob
  // write and prune delete, so it must not re-run table-ensure DDL.
  let activeKeyId: string | null = null;
  let signerKeyId: string | null = null;
  let slhSignerKeyId: string | null = null;
  try {
    const keyRow = await env.DB.prepare(
      "SELECT key_id FROM backup_public_keys WHERE status = 'active' LIMIT 1"
    ).first<{ key_id: string }>();
    activeKeyId = keyRow?.key_id || null;
    const signerRow = await env.DB.prepare(
      'SELECT key_id FROM backup_signer_key WHERE singleton = 1'
    ).first<{ key_id: string }>();
    signerKeyId = signerRow?.key_id || null;
    const slhRow = await env.DB.prepare(
      'SELECT key_id FROM backup_signer_slh_key WHERE singleton = 1'
    ).first<{ key_id: string }>().catch(() => null);
    slhSignerKeyId = slhRow?.key_id || null;
  } catch {
    const { getActiveBackupPublicKey, readExistingSignerPublicKey, readExistingSlhSignerPublicKey } =
      await import('../services/backup-v4');
    activeKeyId = (await getActiveBackupPublicKey(env))?.keyId || null;
    signerKeyId = (await readExistingSignerPublicKey(env))?.keyId || null;
    slhSignerKeyId = (await readExistingSlhSignerPublicKey(env))?.keyId || null;
  }
  if (!activeKeyId || activeKeyId !== fencing.archiveKeyId) {
    throw new BackupRunInvalidatedError(`Active backup recovery key was retired or replaced during the run; aborting before ${phase}`);
  }
  const signerChanged = signerKeyId !== fencing.signerKeyId
    || (fencing.slhSignerKeyId !== undefined && slhSignerKeyId !== fencing.slhSignerKeyId);
  if (signerChanged) {
    const { listTrustedBackupSignerKeys } = await import('../services/backup-v4');
    const pinned = await listTrustedBackupSignerKeys(env).catch(() => []);
    const pinnedIds = new Set(pinned.map((key) => key.keyId.toLowerCase()));
    const archiveLegsPinned = pinnedIds.has(fencing.signerKeyId.toLowerCase())
      && (fencing.slhSignerKeyId === undefined
        || pinnedIds.has(fencing.slhSignerKeyId.toLowerCase()));
    if (!archiveLegsPinned) {
      throw new BackupRunInvalidatedError(`Backup signer key was reset during the run; aborting before ${phase}`);
    }
  }
  return fresh;
}

async function uploadRemoteAttachmentChunk(
  env: Env,
  destination: BackupDestinationRecord,
  attachments: RemoteAttachmentSyncItem[],
  fencing: BackupRunFencing
): Promise<void> {
  if (!attachments.length) return;
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('remote-attachment-sync');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/upload-attachment-chunk', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify({
      destination,
      attachments,
      fencing,
    }),
  });
  if (!response.ok) {
    let message = `Attachment sync failed: ${response.status}`;
    try {
      const payload = await response.json<{ error?: string }>();
      if (payload?.error) {
        message = payload.error;
      }
    } catch {
      // Ignore JSON parse failures and preserve the status-based error.
    }
    throw new Error(message);
  }
}

/**
 * One orphan-blob scan chunk in a dedicated Durable Object
 * instance (remote-backup-prune), so each chunk gets its own
 * subrequest budget instead of the whole cipher-directory walk
 * sharing the backup runner request's. pruneRemoteBackupArchives
 * loops the chunks, touching the runner lease and revalidating
 * the run (keepAlive/assertStillValid) between them; the chunk
 * DO revalidates the fencing itself before deleting, like the
 * attachment upload chunk. A fencing invalidation surfaces as
 * BackupRunInvalidatedError — never folded into a prune error —
 * so the run aborts instead of reporting a partial cleanup as a
 * warning on a successful backup.
 */
async function pruneOrphanAttachmentBlobsChunkDelegated(
  env: Env,
  destination: BackupDestinationRecord,
  fencing: BackupRunFencing,
  referencedBlobNames: ReadonlySet<string>,
  cursor: OrphanedAttachmentBlobScanCursor | null
): Promise<OrphanedAttachmentBlobScanChunkResult> {
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('remote-backup-prune');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch(
    'https://backup-transfer/internal/prune-orphan-attachment-blobs-chunk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify({
        destination,
        referencedBlobNames: [...referencedBlobNames],
        cursor,
        fencing,
      }),
    });
  const payload = await response.json().catch(() => null) as
    (Partial<OrphanedAttachmentBlobScanChunkResult>
      & { error?: string; invalidated?: boolean }) | null;
  if (!response.ok || !payload || !Array.isArray(payload.deleted)
    || typeof payload.failedCount !== 'number'
    || !Array.isArray(payload.errors)
    || !(payload.nextCursor === null
      || (payload.nextCursor && typeof payload.nextCursor === 'object'))) {
    const message = payload?.error
      || `Remote attachment blob cleanup chunk failed: ${response.status}`;
    if (payload?.invalidated) throw new BackupRunInvalidatedError(message);
    throw new Error(message);
  }
  return payload as OrphanedAttachmentBlobScanChunkResult;
}

/**
 * Read-back verification of an uploaded archive. Size/metadata alone is
 * not proof: a truncated-then-padded or same-size corrupted object would
 * pass a stat check, and retention pruning (which deletes older backups)
 * must only run after the new archive is known-good. Always download the
 * object and compare its full SHA-256 and size against the local bytes.
 */
export async function verifyUploadedBackupArchive(
  session: RemoteBackupTransferSession,
  archive: BackupArchiveBundle
): Promise<'download'> {
  const remoteFile = await session.download(archive.fileName);
  if (remoteFile.bytes.byteLength !== archive.bytes.byteLength) {
    throw new Error('Remote backup ZIP size verification failed');
  }
  const [remoteHash, localHash] = await Promise.all([
    sha256HexOfBytes(remoteFile.bytes),
    sha256HexOfBytes(archive.bytes),
  ]);
  if (remoteHash !== localHash) {
    throw new Error('Remote backup ZIP checksum verification failed');
  }
  return 'download';
}

/**
 * deep31440: a scheduled run whose archive uploaded but whose
 * prune/finish steps reported an error must count as a failure in
 * the DO runner (which only counts thrown errors), or retention
 * silently rots while every run reports success. Thrown AFTER the
 * success audit/runtime bookkeeping; the outer catch rethrows it
 * untouched so no fake whole-run failure is recorded. Manual runs
 * keep returning the result with pruneError for the UI.
 */
export class ScheduledBackupPruneError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScheduledBackupPruneError';
  }
}

export async function executeConfiguredBackup(
  env: Env,
  storage: StorageService,
  actorUserId: string | null,
  trigger: 'manual' | 'scheduled',
  destinationId?: string | null,
  keepAlive?: (() => Promise<void>) | null,
  progress?: ((event: {
    operation: 'backup-remote-run';
    step: string;
    fileName: string;
    stageTitle: string;
    stageDetail: string;
    done?: boolean;
    ok?: boolean;
    error?: string | null;
  }) => Promise<void>) | null,
  auditMetadata?: Record<string, unknown> | null
): Promise<{
  fileName: string;
  fileSize: number;
  remotePath: string;
  provider: string;
  prunedFileCount: number;
  prunedAttachmentBlobCount: number;
  pruneFailedFileCount: number;
  pruneFailedAttachmentBlobCount: number;
  pruneError: string | null;
  sizeWarnings?: string[];
  /** Scheduled run skipped before any attempt was recorded (deep2880). */
  skipped?: boolean;
}> {
  const maxArchiveUploadAttempts = 3;
  const touchLease = async () => {
    await keepAlive?.();
  };
  const currentSettings = await loadBackupSettings(storage, env, 'UTC');
  // deep2880: a scheduled run re-checks existence + enabled against
  // fresh settings before recording an attempt. The due list is a
  // snapshot taken before earlier destinations ran; a destination
  // disabled/deleted in between used to stamp lastAttemptAt (burning
  // the slot) and only abort mid-run, or fail as "not found".
  // Skipped means no attempt, no slot consumed — re-enabling runs at
  // the next tick. Manual runs are unaffected.
  if (trigger === 'scheduled') {
    const scheduled = destinationId
      ? findBackupDestination(currentSettings, destinationId)
      : currentSettings.destinations[0] || null;
    if (!scheduled || !scheduled.schedule.enabled) {
      return {
        fileName: '',
        fileSize: 0,
        remotePath: '',
        provider: scheduled?.type || '',
        prunedFileCount: 0,
        prunedAttachmentBlobCount: 0,
        pruneFailedFileCount: 0,
        pruneFailedAttachmentBlobCount: 0,
        pruneError: null,
        skipped: true,
      };
    }
  }
  const destination = requireBackupDestination(currentSettings, destinationId);

  const now = new Date();
  await touchLease();
  destination.runtime = await updateBackupDestinationRuntime(storage, destination.id, (runtime) => ({
    ...runtime,
    lastAttemptAt: now.toISOString(),
    lastAttemptLocalDate: getBackupLocalDateKey(now, destination.schedule.timezone),
    lastErrorAt: null,
    lastErrorMessage: null,
  })); // deep43440 D3: no keep-list — a destination added mid-run must not lose its runtime; settings saves prune removed ones

  try {
    await touchLease();
    await progress?.({
      operation: 'backup-remote-run',
      step: 'remote_run_prepare',
      fileName: '',
      stageTitle: 'txt_backup_remote_run_progress_prepare_title',
      stageDetail: 'txt_backup_remote_run_progress_prepare_detail',
    });
    await touchLease();
    const archive = await buildBackupArchive(env, now, {
      includeAttachments: destination.includeAttachments,
      // A remote destination syncs attachment blobs externally, so an
      // attachment total beyond the inline archive cap switches to
      // external-only instead of failing every backup forever (single
      // attachments may be 100 MiB, quota 256 MiB, inline cap 64 MiB).
      externalAttachmentsWhenOversized: destination.includeAttachments,
      timeZone: destination.schedule.timezone,
      progress: progress
        ? async (event) => {
          if (event.step === 'archive_ready') {
            return;
          }
          await progress({
            operation: 'backup-remote-run',
            step: `remote_run_${event.step}`,
            fileName: event.fileName || '',
            stageTitle: event.stageTitle,
            stageDetail: event.stageDetail,
          });
        }
        : undefined,
    });
    // In-flight revalidation: this run snapshotted the destination and
    // encrypted/signed the archive to the then-active recovery key and
    // signer. If the admin retires the key, resets the signer, disables
    // the schedule, or edits/removes the destination while the run is in
    // flight, continuing would upload to the old destination (and prune
    // there) an archive encrypted to a retired key. Re-check at every
    // externally visible step, not just phase boundaries: each
    // attachment sync chunk, each archive upload attempt, each index
    // persist, and (via prune's assertStillValid) each prune delete.
    const fencing: BackupRunFencing = {
      destinationId: destination.id,
      destinationIdentity: backupDestinationIdentity(destination),
      trigger,
      archiveKeyId: archive.keyId,
      signerKeyId: archive.signerKeyId,
      slhSignerKeyId: archive.slhSignerKeyId,
    };
    const assertRunStillValid = (phase: string) =>
      assertBackupRunStillValid(env, storage, fencing, phase);
    await touchLease();
    await assertRunStillValid('attachment sync');
    await progress?.({
      operation: 'backup-remote-run',
      step: 'remote_run_sync_attachments',
      fileName: archive.fileName,
      stageTitle: 'txt_backup_remote_run_progress_sync_attachments_title',
      stageDetail: destination.includeAttachments
        ? 'txt_backup_remote_run_progress_sync_attachments_detail'
        : 'txt_backup_remote_run_progress_sync_attachments_skipped_detail',
    });
    const remoteSession = createRemoteBackupTransferSession(destination, env.BACKUP_ALLOWED_HOSTS);
    // The attachment index is loaded even when this destination excludes
    // attachments: retention pruning needs the per-archive blob references
    // to reclaim orphaned external blobs of older retained archives.
    // Fail-closed: an unreadable index (403, ...) never counts as
    // empty. The backup itself still runs — attachment blobs are
    // simply re-uploaded against an empty in-memory index — but the
    // remote index is left untouched (never overwritten) and
    // retention pruning is skipped entirely below, so blobs referenced
    // by retained older archives cannot be pruned as "orphans". A
    // present-but-corrupt index (deep17040) is the one exception: it
    // can never become readable again, so it takes the unauthenticated
    // rebuild path below (pruning still skips this round).
    let remoteAttachmentIndex: RemoteAttachmentIndex = emptyRemoteAttachmentIndex();
    let remoteAttachmentIndexTrusted = false;
    let remoteAttachmentIndexRebuilt = false;
    let remoteAttachmentIndexError: string | null = null;
    try {
      await touchLease();
      remoteAttachmentIndex = await loadRemoteAttachmentIndex(remoteSession, env, backupDestinationBindingIdentity(destination), { inDurableObject: true });
      if (remoteAttachmentIndex.authenticated) {
        remoteAttachmentIndexTrusted = true;
      } else {
        // Present but unauthenticated (legacy unsigned index, tampered
        // contents, or signed by an unknown signer): its blob entries
        // must not make sync skip uploads and its archive registry must
        // not drive pruning. Discard the contents, re-upload against an
        // empty index, skip pruning this round, and overwrite it with a
        // freshly signed index rebuilt from current state, with the
        // archive registry recovered from the signed archives on the
        // destination (rebuildRemoteArchiveRegistry, deep480 #2) so
        // retention pruning resumes on the next run instead of
        // skipping older archives forever.
        remoteAttachmentIndexRebuilt = true;
        remoteAttachmentIndexError =
          'Remote attachment index is not authenticated (unsigned, tampered, or unknown signer); rebuilding it from current state';
        console.warn('Remote attachment index unauthenticated; retention pruning skipped', {
          error: remoteAttachmentIndexError,
        });
        remoteAttachmentIndex = emptyRemoteAttachmentIndex();
      }
    } catch (error) {
      remoteAttachmentIndexError = error instanceof Error ? error.message : String(error);
      if (error instanceof RemoteAttachmentIndexCorruptError) {
        // deep17040: present but corrupt/over-cap — same handling as
        // unauthenticated above. Contents are already discarded (the
        // in-memory index is still the empty initial one), pruning
        // skips this round (trusted stays false), and the persist
        // below overwrites it with a signed rebuild whose archive
        // registry is recovered from the signed archives; the save
        // keeps generation monotonic (recorded + 1, or floored at
        // the current time when no state is recorded, deep117840 C2).
        // Transport/permission failures do not land here and the
        // remote index stays untouched.
        remoteAttachmentIndexRebuilt = true;
        remoteAttachmentIndexError =
          `${remoteAttachmentIndexError}; rebuilding it from current state`;
      }
      console.warn('Remote attachment index unavailable; retention pruning skipped', {
        error: remoteAttachmentIndexError,
      });
    }
    if (destination.includeAttachments) {
      const index = remoteAttachmentIndex;
      // Every blob goes through the chunk runner (deep360 #3/#5): a
      // sync-skip is only taken when the index entry matches AND the
      // blob actually exists on the destination at the declared size
      // (stat-verified in the chunk DO, which also revalidates the
      // run fencing before each write). Hash, not just size: a
      // same-size replacement must be re-uploaded, and legacy index
      // entries without a recorded hash are refreshed once.
      const syncAttachments = (archive.manifest.attachmentBlobs || []).map((attachment) => {
        const entry = index.blobs.get(attachment.blobName);
        return {
          blobName: attachment.blobName,
          sizeBytes: attachment.sizeBytes,
          sha256Hex: attachment.sha256Hex?.toLowerCase(),
          indexSizeBytes: entry?.sizeBytes,
          indexSha256Hex: entry?.sha256Hex,
        };
      });
      const attachmentSyncBatchSize = getRemoteAttachmentSyncBatchSize(destination);
      for (const chunk of chunkRemoteAttachmentSyncItems(
        syncAttachments, attachmentSyncBatchSize)) {
        await touchLease();
        await assertRunStillValid('attachment sync chunk');
        await uploadRemoteAttachmentChunk(env, destination, chunk, fencing);
      }
      for (const attachment of archive.manifest.attachmentBlobs || []) {
        index.blobs.set(attachment.blobName, {
          sizeBytes: attachment.sizeBytes,
          sha256Hex: attachment.sha256Hex?.toLowerCase(),
        });
      }
    }
    await touchLease();
    await assertRunStillValid('archive upload');
    let upload: Awaited<ReturnType<typeof uploadBackupArchive>> | null = null;
    let uploadVerificationMethod: 'download' | null = null;
    // deep1080: if an archive with this name already existed, a failed
    // verification must not delete the older good copy. If the
    // existence check itself cannot be confirmed (HEAD failed and the
    // listing fallback failed too) we cannot tell a pre-existing good
    // copy from our own partial upload, so abort before uploading:
    // assuming "pre-existed" left a failed-verification ZIP behind as
    // a residual archive that retention/restore then had to judge.
    const archivePreExisted = await remoteArchivePreExisted(
      remoteSession, archive.fileName);
    let uploadVerificationAttempts = 0;
    for (let attempt = 1; attempt <= maxArchiveUploadAttempts; attempt++) {
      uploadVerificationAttempts = attempt;
      await touchLease();
      // Every attempt, not just the first: a retirement/destination
      // change during a failed attempt's verification must not let the
      // retry upload to the old destination.
      await assertRunStillValid('archive upload');
      await progress?.({
        operation: 'backup-remote-run',
        step: 'remote_run_upload_archive',
        fileName: archive.fileName,
        stageTitle: 'txt_backup_remote_run_progress_upload_title',
        stageDetail: 'txt_backup_remote_run_progress_upload_detail',
      });
      try {
        // deep3240: the PUT itself is inside the retry loop — a
        // transient upload failure retries like a verify failure.
        upload = await remoteSession.uploadArchive(archive.bytes, archive.fileName);
        await touchLease();
        await progress?.({
          operation: 'backup-remote-run',
          step: 'remote_run_verify_archive',
          fileName: archive.fileName,
          stageTitle: 'txt_backup_remote_run_progress_verify_title',
          stageDetail: 'txt_backup_remote_run_progress_verify_detail',
        });
        // Full read-back (size + SHA-256) must pass before retention
        // pruning below may delete any older backup.
        uploadVerificationMethod = await verifyUploadedBackupArchive(remoteSession, archive);
        break;
      } catch (error) {
        if (!archivePreExisted) {
          await remoteSession.deleteFile(archive.fileName).catch(() => undefined);
        }
        if (attempt === maxArchiveUploadAttempts) {
          const message = error instanceof Error ? error.message : 'Remote backup ZIP verification failed';
          throw new Error(`Backup archive upload failed after ${maxArchiveUploadAttempts} attempts: ${message}`);
        }
      }
    }
    if (!upload) {
      throw new Error('Backup archive upload failed');
    }
    // Record this archive's blob references in the index before pruning so
    // orphan cleanup can tell its blobs apart from truly orphaned ones.
    // If the index cannot be persisted, archive pruning still runs but
    // blob pruning is skipped (references would be incomplete). An
    // unreadable index is never overwritten: the registry it holds is
    // exactly what pruning would need. (Unauthenticated and corrupt
    // indexes are overwritten with the signed rebuild below.)
    let indexPersisted = false;
    let indexSaveError: string | null = null;
    const persistRemoteAttachmentIndex = async (): Promise<void> => {
      remoteAttachmentIndex.archives.set(
        archive.fileName,
        (archive.manifest.attachmentBlobs || []).map((attachment) => attachment.blobName)
      );
      if (!remoteAttachmentIndex.archiveRegisteredAt.has(archive.fileName)) {
        remoteAttachmentIndex.archiveRegisteredAt.set(archive.fileName, archive.manifest.exportedAt);
      }
      // Registry rebuild (deep480 #2): re-register older archives
      // whose registry entry was lost (index deleted / old binding)
      // from their signed manifests, so retention pruning recovers
      // instead of skipping those archives forever. Runs before the
      // index save + prune below; failures only skip that archive.
      await assertRunStillValid('archive registry rebuild');
      const rebuild = await rebuildRemoteArchiveRegistry(
        remoteSession, env, remoteAttachmentIndex, { keepAlive: touchLease });
      if (rebuild.registered.length || rebuild.skipped.length || rebuild.duplicates.length) {
        console.warn('Remote archive registry rebuild', {
          registered: rebuild.registered.length,
          skipped: rebuild.skipped.length,
          duplicates: rebuild.duplicates.length,
          negativeCached: rebuild.negativeCached.length,
          remaining: rebuild.remaining,
        });
      }
      // Revalidation failure aborts the run; only index-save failures
      // are swallowed below (blob pruning then skips, fail-closed).
      await assertRunStillValid('attachment index persist');
      try {
        await touchLease();
        await saveRemoteAttachmentIndex(remoteSession, remoteAttachmentIndex, env, backupDestinationBindingIdentity(destination), { inDurableObject: true });
        indexPersisted = true;
      } catch (error) {
        indexSaveError = `Remote attachment index could not be saved; orphan blob cleanup skipped: ${
          error instanceof Error ? error.message : String(error)}`;
        console.warn(indexSaveError);
      }
    };
    if (remoteAttachmentIndexTrusted) {
      await persistRemoteAttachmentIndex();
    } else if (remoteAttachmentIndexRebuilt) {
      // Overwrite the unauthenticated/corrupt index with a signed
      // rebuild. An unreadable index (neither trusted nor rebuilt) is
      // still never overwritten.
      await persistRemoteAttachmentIndex();
    }
    let prunedFileCount = 0;
    let prunedAttachmentBlobCount = 0;
    let pruneFailedFileCount = 0;
    let pruneFailedAttachmentBlobCount = 0;
    let pruneErrorMessage: string | null = indexSaveError;
    if (!remoteAttachmentIndexTrusted) {
      // Fail-closed: without a trustworthy index the registered-archive
      // set and blob references are unknown, so neither archive nor
      // attachment-blob pruning may run this round. Reported as a
      // prune error (audit + run result), never as a clean prune.
      pruneErrorMessage = [pruneErrorMessage,
        `Remote attachment index unavailable; retention pruning skipped: ${remoteAttachmentIndexError || 'unknown error'}`]
        .filter(Boolean).join(' | ');
    } else try {
      await touchLease();
      // Final in-flight check: if the key was retired or the destination
      // changed during upload, do not prune the old destination. The
      // uploaded archive stays; the skip is reported as a prune error.
      const freshDestination = await assertRunStillValid('retention pruning');
      await progress?.({
        operation: 'backup-remote-run',
        step: 'remote_run_cleanup',
        fileName: archive.fileName,
        stageTitle: 'txt_backup_remote_run_progress_cleanup_title',
        stageDetail: 'txt_backup_remote_run_progress_cleanup_detail',
      });
      // Copies of one generation count once toward retention
      // (deep600 MH1): prune only sees the countable representatives,
      // so renamed copies can never push real history out.
      const deduped = dedupeRegisteredArchiveNames(remoteAttachmentIndex, archive.fileName);
      prunedFileCount = await pruneRemoteBackupArchives(
        destination,
        freshDestination.schedule.retentionCount,
        env.BACKUP_ALLOWED_HOSTS,
        archive.fileName,
        {
          archiveAttachmentRefs: indexPersisted
            ? remoteAttachmentIndex.archives
            : undefined,
          registeredArchiveNames: new Set([
            ...deduped.countable,
            archive.fileName,
          ]),
          archiveRegisteredAtMs: new Map(
            Array.from(remoteAttachmentIndex.archiveRegisteredAt.entries())
              .map(([name, iso]) => [name, Date.parse(iso)] as const)
              .filter(([, ms]) => Number.isFinite(ms))
          ),
          // The orphan-blob scan walks one remote directory per cipher;
          // renew the runner lease between its batches.
          keepAlive: touchLease,
          assertStillValid: async () => {
            await assertRunStillValid('retention pruning delete');
          },
          // Orphan-blob scan chunks run in the dedicated prune DO
          // instance (own subrequest budget per chunk); prune loops
          // them with touchLease/assertRunStillValid between
          // chunks. No DO binding (fixtures) keeps the inline scan.
          ...((env as Env & { BACKUP_TRANSFER_RUNNER?: DurableObjectNamespace })
            .BACKUP_TRANSFER_RUNNER
            ? {
              orphanScanChunkRunner: (
                referencedBlobNames: ReadonlySet<string>,
                cursor: OrphanedAttachmentBlobScanCursor | null
              ) => pruneOrphanAttachmentBlobsChunkDelegated(
                env, destination, fencing, referencedBlobNames, cursor),
            }
            : {}),
          onPruned: async (result) => {
            // deep2880: record the deleted-archive count first. The
            // outer assignment only lands when prune returns, so an
            // index-save failure below used to report prunedFileCount
            // 0 in the audit/result despite the deletions having
            // already happened.
            prunedFileCount = result.prunedArchiveNames.length;
            prunedAttachmentBlobCount = result.deletedAttachmentBlobNames.length;
            pruneFailedFileCount = result.failedArchiveNames.length;
            pruneFailedAttachmentBlobCount = result.attachmentPruneFailedCount;
            // Partial prune failures are reported, never folded into a
            // clean success: the audit pruneError carries both counts.
            const pruneErrors = [result.archivePruneError, result.attachmentPruneError]
              .filter((message): message is string => !!message);
            if (pruneErrors.length) pruneErrorMessage = pruneErrors.join(' | ');
            for (const blobName of result.deletedAttachmentBlobNames) {
              remoteAttachmentIndex.blobs.delete(blobName);
            }
            // deep120240: unregister only what this run actually
            // pruned plus listing-confirmed-missing duplicates; a
            // missing countable archive stays registered (see
            // unregisterPrunedArchives).
            unregisterPrunedArchives(remoteAttachmentIndex, deduped, result);
            await touchLease();
            await assertRunStillValid('attachment index persist after pruning');
            await saveRemoteAttachmentIndex(remoteSession, remoteAttachmentIndex, env, backupDestinationBindingIdentity(destination), { inDurableObject: true });
          },
        }
      );
    } catch (error) {
      // deep2640: run invalidation (destination changed / restore
      // started) must abort, not degrade to a prune warning on a
      // reported success.
      if (error instanceof BackupRunInvalidatedError) throw error;
      // deep5760: merge, don't overwrite partial-prune errors recorded
      // by onPruned when the index re-save then fails.
      pruneErrorMessage = [pruneErrorMessage,
        error instanceof Error ? error.message : 'Old backup cleanup failed']
        .filter(Boolean).join(' | ');
    }

    // deep5760: archive is uploaded+verified and prune is done — the
    // run has committed. Finish steps are best-effort with warnings
    // merged into pruneError, never a fake whole-run failure.
    const finishWarnings: string[] = [];
    const finishStep = async (label: string, run: () => Promise<unknown>) => {
      try { await run(); } catch (error) {
        finishWarnings.push(`${label}: ${error instanceof Error ? error.message : 'failed'}`);
      }
    };
    await finishStep('runtime update', async () => {
      await touchLease();
      destination.runtime = await updateBackupDestinationRuntime(storage, destination.id, (runtime) => ({
        ...runtime,
        lastSuccessAt: new Date().toISOString(),
        lastErrorAt: null,
        lastErrorMessage: null,
        lastUploadedFileName: archive.fileName,
        lastUploadedSizeBytes: archive.bytes.byteLength,
        lastUploadedDestination: upload.remotePath,
      })); // deep43440 D3: no keep-list — a destination added mid-run must not lose its runtime; settings saves prune removed ones
    });
    if (finishWarnings.length) {
      pruneErrorMessage = [pruneErrorMessage, ...finishWarnings].filter(Boolean).join(' | ');
      finishWarnings.length = 0;
    }
    await finishStep('audit log', async () => {
      await touchLease();
      await writeAuditLog(storage, actorUserId, `admin.backup.remote.${trigger}`, 'backup', null, {
      ...getBackupDestinationSummary(destination),
      provider: upload.provider,
      remotePath: upload.remotePath,
      fileName: archive.fileName,
      fileBytes: archive.bytes.byteLength,
      uploadVerificationAttempts,
      uploadVerificationMethod,
      prunedFileCount,
      prunedAttachmentBlobCount,
      pruneFailedFileCount,
      pruneFailedAttachmentBlobCount,
      pruneError: pruneErrorMessage,
      sizeWarnings: archive.manifest.sizeWarnings || [],
        ...(auditMetadata || {}),
      });
    });
    await finishStep('progress', async () => progress?.({
      operation: 'backup-remote-run',
      step: 'remote_run_complete',
      fileName: archive.fileName,
      stageTitle: 'txt_backup_remote_run_progress_complete_title',
      stageDetail: 'txt_backup_remote_run_progress_complete_detail',
      done: true,
      ok: true,
    }));
    if (finishWarnings.length) {
      pruneErrorMessage = [pruneErrorMessage, ...finishWarnings].filter(Boolean).join(' | ');
    }

    if (trigger === 'scheduled' && pruneErrorMessage) {
      throw new ScheduledBackupPruneError(
        `Scheduled backup uploaded ${archive.fileName} but cleanup reported: ${pruneErrorMessage}`);
    }
    return {
      fileName: archive.fileName,
      fileSize: archive.bytes.byteLength,
      remotePath: upload.remotePath,
      provider: upload.provider,
      prunedFileCount,
      prunedAttachmentBlobCount,
      pruneFailedFileCount,
      pruneFailedAttachmentBlobCount,
      pruneError: pruneErrorMessage,
      sizeWarnings: archive.manifest.sizeWarnings || [],
    };
  } catch (error) {
    // deep31440: success bookkeeping already done above; do not
    // record a fake whole-run failure for a prune-only error.
    if (error instanceof ScheduledBackupPruneError) throw error;
    const errorMessage = error instanceof Error ? error.message : 'Backup upload failed';
    // deep21840: failure bookkeeping is best-effort, step by step.
    // A lease/runtime/audit/progress failure here used to replace
    // the original backup error (and skip the remaining steps);
    // each step is attempted, none may mask the root cause.
    const bestEffort = async (run: () => Promise<unknown>) => {
      try { await run(); } catch { /* keep the original error */ }
    };
    await bestEffort(touchLease);
    await bestEffort(async () => {
      destination.runtime = await updateBackupDestinationRuntime(storage, destination.id, (runtime) => ({
        ...runtime,
        lastErrorAt: new Date().toISOString(),
        lastErrorMessage: errorMessage,
      })); // deep43440 D3: no keep-list — a destination added mid-run must not lose its runtime; settings saves prune removed ones
    });
    await bestEffort(touchLease);
    await bestEffort(() => writeAuditLog(storage, actorUserId, `admin.backup.remote.${trigger}.failed`, 'backup', null, {
      ...getBackupDestinationSummary(destination),
      error: errorMessage,
      ...(auditMetadata || {}),
    }));
    await bestEffort(async () => progress?.({
      operation: 'backup-remote-run',
      step: 'remote_run_failed',
      fileName: '',
      stageTitle: 'txt_backup_remote_run_progress_failed_title',
      stageDetail: 'txt_backup_remote_run_progress_failed_detail',
      done: true,
      ok: false,
      error: errorMessage,
    }));
    throw error;
  }
}

interface DurableBackupRunResponse {
  result: {
    fileName: string;
    fileSize: number;
    remotePath: string;
    provider: string;
    // deep5520: prune/size outcome of the run; the manual-run
    // response must carry it or the UI can only report success.
    prunedFileCount?: number;
    prunedAttachmentBlobCount?: number;
    pruneFailedFileCount?: number;
    pruneFailedAttachmentBlobCount?: number;
    pruneError?: string | null;
    sizeWarnings?: string[];
  };
  settings: BackupSettings;
}

async function runConfiguredBackupInDurableObject(
  env: Env,
  payload: {
    actorUserId: string | null;
    auditMetadata?: Record<string, unknown> | null;
    destinationId?: string | null;
    targetDeviceIdentifier?: string | null;
    trigger: 'manual' | 'scheduled';
  }
): Promise<DurableBackupRunResponse | null> {
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/run-configured-backup', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify(payload),
  });
  if (response.status === 409) {
    return null;
  }
  if (!response.ok) {
    let message = `Backup run failed: ${response.status}`;
    try {
      const body = await response.json<{ error?: string }>();
      if (body?.error) message = body.error;
    } catch {
      // Preserve the status-based message when the DO returns a non-JSON error.
    }
    throw new Error(message);
  }
  const body = await response.json<DurableBackupRunResponse>();
  if (!body?.result || !body?.settings) {
    throw new Error('Backup run response is invalid');
  }
  return body;
}

async function runScheduledBackupsInDurableObject(env: Env, scheduledTimeMs?: number): Promise<void> {
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/run-scheduled-backups', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    // deep3000: slot判定 uses the cron's scheduledTime, not the
    // (possibly much later) wall clock when the chain reaches here.
    body: JSON.stringify({ scheduledTimeMs: scheduledTimeMs ?? null }),
  });
  if (response.status === 409) {
    return;
  }
  if (!response.ok) {
    let message = `Scheduled backup failed: ${response.status}`;
    try {
      const body = await response.json<{ error?: string }>();
      if (body?.error) message = body.error;
    } catch {
      // Preserve the status-based message when the DO returns a non-JSON error.
    }
    throw new Error(message);
  }
  // deep6000: per-destination failures ride a 200 {failed,
  // failures} body; ignoring it made cron report success while
  // every destination failed (only lastError/audit knew). Throw
  // so the cron chain records it; slot/retry semantics unchanged.
  const body = await response.json<{ failed?: unknown; failures?: Array<{ destinationId?: string; error?: string }> }>()
    .catch(() => null);
  const failed = Number(body?.failed ?? 0);
  if (Number.isFinite(failed) && failed > 0) {
    const sample = (body?.failures || []).slice(0, 3)
      .map((failure) => `${failure.destinationId || 'destination'}: ${failure.error || 'failed'}`)
      .join('; ');
    throw new Error(`Scheduled backup failed for ${failed} destination(s)${sample ? `: ${sample}` : ''}`);
  }
}

async function downloadRemoteAttachmentViaDurableObject(
  env: Env,
  destination: BackupDestinationRecord,
  blobName: string,
  maxBytes?: number
): Promise<Uint8Array | null> {
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('remote-attachment-restore');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/download-remote-attachment', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify({
      destination,
      blobName,
      // deep2040: the single-file fallback carries the signed
        // per-blob cap like the batch path; without it a swapped
        // huge blob was buffered whole before the size check.
        // deep13440: a known 0-byte blob keeps its 0 cap; only an
        // unknown size (undefined) omits it for the legacy fallback.
      ...(maxBytes !== undefined && Number.isFinite(maxBytes) && maxBytes >= 0
        ? { maxBytes } : {}),
    }),
  });
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Remote attachment download failed: ${response.status}`);
  }
  return new Uint8Array(await response.arrayBuffer());
}

async function downloadRemoteAttachmentBatchViaDurableObject(
  env: Env,
  destination: BackupDestinationRecord,
  blobNames: string[],
  blobSizes: Map<string, number> | null = null
): Promise<Map<string, Uint8Array | null>> {
  const names = Array.from(new Set(blobNames.map((blobName) => String(blobName || '').trim()).filter(Boolean)));
  // deep6000: null = confirmed 404 (named in the manifest's
  // missing list); anything unaccounted for throws so the loader
  // falls back to single-file download instead of caching the
  // blob as absent.
  const result = new Map<string, Uint8Array | null>();
  if (!names.length) return result;
  const sizes = new Map<string, number>();
  let maxBlobBytes = 0;
  for (const name of names) {
    // deep13440: map presence is "known size" — a known 0-byte blob
    // keeps its 0 cap; only a missing entry is unknown (legacy
    // fallback in the runner).
    if (!blobSizes?.has(name)) continue;
    const size = Number(blobSizes.get(name));
    if (Number.isFinite(size) && size >= 0) {
      sizes.set(name, size);
      maxBlobBytes = Math.max(maxBlobBytes, size);
    }
  }

  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('remote-attachment-restore');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/download-remote-attachment-batch', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify({
      destination,
      blobNames: names,
      // deep13440: blobSizes carries known 0 caps; maxBlobBytes is
      // only the fallback for unknown entries, so a 0 max (every
      // known blob is 0 bytes) is omitted rather than capping an
      // unknown-size blob in the same batch at 0.
      ...(sizes.size
        ? { ...(maxBlobBytes > 0 ? { maxBlobBytes } : {}), blobSizes: Object.fromEntries(sizes) }
        : {}),
    }),
  });
  if (!response.ok) {
    throw new Error(`Remote attachment batch download failed: ${response.status}`);
  }

  // The DO batches at most 40 attachment blobs, each capped by the signed
  // db.json row.size, into a single ZIP. Decompress with the same kind of
  // bounds as backup archives so a tampered or buggy batch cannot expand
  // without limit and exhaust Worker memory.
  const files = unzipSyncCapped(new Uint8Array(await response.arrayBuffer()), {
    filter: createAttachmentBatchUnzipFilter(),
  });
  const manifestBytes = files['manifest.json'];
  if (!manifestBytes) {
    throw new Error('Remote attachment batch manifest is missing');
  }
  const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as {
    truncated?: boolean;
    entries?: Array<{ blobName?: string; path?: string }>;
    missing?: unknown;
  };
  if (manifest.truncated) {
    // The durable runner stopped at its memory budget; fall back to the
    // bounded single-file download for any blob it did not include.
    throw new Error('Remote attachment batch was truncated by the size budget');
  }
  for (const entry of manifest.entries || []) {
    const blobName = String(entry.blobName || '').trim();
    const path = String(entry.path || '').trim();
    const bytes = path ? files[path] : null;
    if (blobName && bytes) {
      result.set(blobName, bytes);
    }
  }
  if (Array.isArray(manifest.missing)) {
    for (const name of manifest.missing) {
      const blobName = String(name || '').trim();
      if (blobName && names.includes(blobName) && !result.has(blobName)) {
        result.set(blobName, null);
      }
    }
  }
  if (names.some((name) => !result.has(name))) {
    throw new Error('Remote attachment batch did not account for every requested blob');
  }
  return result;
}

// Bounded decompression of the attachment batch ZIP produced by the durable
// runner: at most 40 attachment entries plus the manifest.
function createAttachmentBatchUnzipFilter(): (file: UnzipFileInfo) => boolean {
  let entryCount = 0;
  let totalOriginalBytes = 0;
  let totalCompressedBytes = 0;
  const seen = new Set<string>();
  return (file: UnzipFileInfo): boolean => {
    entryCount += 1;
    if (entryCount > 42) {
      throw new Error('Remote attachment batch archive contains too many files');
    }
    if (seen.has(file.name)) {
      throw new Error('Remote attachment batch archive contains a duplicate file');
    }
    seen.add(file.name);
    const { originalSize, compressedSize } = validateZipEntrySizes(
      file, 'Remote attachment batch archive');
    if (file.name !== 'manifest.json' && originalSize > MAX_BACKUP_ARCHIVE_BYTES) {
      throw new Error('Remote attachment batch archive entry is too large');
    }
    totalOriginalBytes += originalSize;
    totalCompressedBytes += compressedSize;
    if (totalOriginalBytes > MAX_BACKUP_ARCHIVE_BYTES + 64 * 1024
      || totalCompressedBytes > MAX_BACKUP_ARCHIVE_BYTES + 64 * 1024) {
      throw new Error('Remote attachment batch archive expands beyond the restore limit');
    }
    return true;
  };
}

async function collectExternalRemoteAttachmentBlobSizes(archiveBytes: Uint8Array, env: Env): Promise<Map<string, number>> {
  const parsed = await parseBackupArchive(archiveBytes, env, { allowExternalAttachmentBlobs: true });
  const refs = new Map(
    (parsed.payload.manifest.attachmentBlobs || [])
      .map((item) => [`${String(item.cipherId || '').trim()}/${String(item.attachmentId || '').trim()}`, item])
  );
  const sizes = new Map<string, number>();
  for (const row of parsed.payload.db.attachments || []) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    const inlinePath = `attachments/${cipherId}/${attachmentId}.bin`;
    if (parsed.files[inlinePath]) continue;
    const ref = refs.get(`${cipherId}/${attachmentId}`);
    const blobName = String(ref?.blobName || '').trim();
    if (!isSafeBackupAttachmentBlobName(blobName)) continue;
    const sizeBytes = Number(row.size || 0) || 0;
    if (!sizes.has(blobName) || sizes.get(blobName)! < sizeBytes) {
      sizes.set(blobName, sizeBytes);
    }
  }
  return sizes;
}


function toImportStatusCode(message: string): number {
  const lower = message.toLowerCase();
  if (lower.includes('quota exceeded')) return 413;
  if (lower.includes('checksum')) return 400;
  if (lower.includes('signature') || lower.includes('not signed')) return 400;
  if (lower.includes('invalid remote backup path') || lower.includes('please select a backup zip file')) return 409;
  if (lower.includes('invalid backup') || lower.includes('invalid json')) return 400;
  if (lower.includes('fresh instance')) return 409;
  if (lower.includes('not configured') || lower.includes('kv')) return 409;
  return 500;
}

/**
 * Remote-restore confirmation binding (exportedAt TOCTOU).
 *
 * handleRestoreAdminRemoteBackup downloads the archive and verifies the
 * admin-confirmed exportedAt against those bytes, but the durable runner
 * then re-downloads the archive by path before importing it. Without a
 * second check, swapping the object in remote storage between the two
 * downloads would restore an archive the admin never confirmed (e.g. an
 * older signed backup = rollback). The runner's request shape does not
 * carry the confirmation, so it travels as a single-use, short-lived
 * config row: the handler stashes {actor, destination, path,
 * confirmedExportedAt, archive SHA-256} after its own verification, and
 * importAndAuditRemoteBackupFile — which the runner calls with the
 * re-downloaded bytes — consumes the row and re-verifies both the
 * exportedAt and the exact archive hash before any import work. Missing,
 * expired, mismatched or already-consumed confirmations fail closed.
 * The row is not a backup config key, so it is never exported, and the
 * restore swap clears config regardless.
 */
const REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY = 'backup.remoteRestoreConfirmation.v1';
const REMOTE_RESTORE_CONFIRMATION_TTL_MS = 15 * 60 * 1000;

interface RemoteRestoreConfirmation {
  actorUserId: string;
  destinationId: string;
  // deep6000: credential-free destination binding (endpoint/
  // bucket/path) at confirmation time; repointing the destination
  // before the runner executes must not silently fetch external
  // blobs from the new location under the old confirmation.
  destinationBinding: string;
  path: string;
  confirmedExportedAt: string;
  archiveSha256Hex: string;
  expiresAt: number;
}

async function sha256HexOfBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export interface RemoteBackupSignaturePrecheck {
  signatureVerified: boolean;
  warning: string | null;
  /** deep23040: the archive carries a db.inner payload, so restore
   * needs a valid BACKUP_ENCRYPTION_KEY — checked by callers before
   * step-up/quota are spent. */
  hasInner: boolean;
}

/**
 * Signature precheck for a backup archive, run by the remote
 * integrity inspection (reported as signatureVerified + warning),
 * by remote restore after the filename checksum but BEFORE the
 * single-use step-up proof and the daily restore quota, and by
 * local import after the filename checksum / exportedAt
 * confirmation but BEFORE the daily restore quota, so a forged
 * or tampered archive burns neither. The signed dbJsonHash is bound
 * explicitly to the actual db.json / db.inner bytes in the archive;
 * db.inner is hashed as ciphertext and never decrypted here. The
 * manifest signature itself is then verified with the same check
 * the durable-object import runs (assertPlaintextRestoreSignature:
 * signer trust, manifest hash, attachments hash), which stays in
 * place as the final verification on the re-downloaded bytes — this
 * precheck only fails earlier, it does not replace it. Encrypted V4
 * archives (db.enc) cannot be bound server-side: the signed payload
 * hash covers bytes inside the outer container, so they report
 * unverified with a warning instead of a false pass.
 */
export async function verifyRemoteBackupArchiveSignatureCore(
  env: Env,
  bytes: Uint8Array
): Promise<RemoteBackupSignaturePrecheck> {
  let hasInner = false;
  const fail = (warning: string): RemoteBackupSignaturePrecheck =>
    ({ signatureVerified: false, warning, hasInner });
  try {
    if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) {
      return fail('Backup archive is too large; its signature was not verified');
    }
    const entryCaps = {
      'manifest.json': MAX_BACKUP_MANIFEST_BYTES,
      'signature.json': MAX_BACKUP_SIGNATURE_BYTES,
      'db.json': MAX_BACKUP_DB_JSON_BYTES,
      'db.inner': MAX_BACKUP_DB_JSON_BYTES + 1024,
    };
    let hasDbEnc = false;
    const attachmentNames: string[] = [];
    const files = unzipBackupArchiveEntries(bytes, entryCaps, (name) => {
      // deep13440: every entry name must pass the same allowlist the
      // formal parse applies, so an archive carrying an unsupported
      // entry fails the precheck instead of passing it and only
      // failing in the runner after step-up/quota are spent.
      validateBackupEntryName(name);
      // deep31440: record db.inner from the entry name itself, so
      // an early failure (entry validation, db.enc, size cap) does
      // not misreport hasInner=false for an inner-layer archive.
      if (name === 'db.inner') hasInner = true;
      if (name === 'db.enc') hasDbEnc = true;
      else if (name.startsWith('attachments/')) attachmentNames.push(name);
    });
    if (hasDbEnc) {
      return fail(
        'Encrypted Backup V4 archive signature cannot be verified by the server ' +
        '(the signed payload is inside the encrypted container); decrypt it locally ' +
        'with the recovery CLI, whose output archive is signature-checked before restore');
    }
    hasInner = hasInner || !!files['db.inner'];
    if (files['db.json'] && files['db.inner']) {
      return fail('Backup archive contains both db.json and db.inner; refusing to restore');
    }
    const dbBytes = files['db.inner'] || files['db.json'];
    if (!files['manifest.json'] || !dbBytes) {
      return fail(
        'Backup archive is missing manifest.json or a db.json/db.inner within the ' +
        'restore size limit; its signature cannot be verified');
    }
    // closeout P1-9: manifest innerEncryption marker must match
    // the payload entry (see parseBackupArchive); fail the
    // precheck here so no step-up/quota is spent on it.
    {
      let marker: unknown;
      try {
        marker = (JSON.parse(new TextDecoder().decode(files['manifest.json'])) as {
          innerEncryption?: unknown;
        })?.innerEncryption;
      } catch {
        return fail('Backup archive manifest is malformed');
      }
      if (marker !== undefined && marker !== 'xaes-256-gcm-v1') {
        return fail('Backup archive manifest declares an unknown inner encryption layer; refusing to restore');
      }
      if ((marker === 'xaes-256-gcm-v1') !== !!files['db.inner']) {
        return fail(
          'Backup archive manifest innerEncryption marker does not match its db.json/db.inner payload; refusing to restore');
      }
    }
    if (!files['signature.json']) {
      return fail('Backup archive is not signed; signed archives are required');
    }
    let signedDbJsonHash = '';
    try {
      const signature = JSON.parse(new TextDecoder().decode(files['signature.json'])) as {
        signedFields?: { dbJsonHash?: unknown };
      };
      signedDbJsonHash = String(signature?.signedFields?.dbJsonHash ?? '').trim().toLowerCase();
    } catch {
      return fail('Backup signature is malformed');
    }
    if (!/^[0-9a-f]{64}$/.test(signedDbJsonHash)
      || signedDbJsonHash !== await sha256HexOfBytes(dbBytes)) {
      return fail(
        'Backup signature dbJsonHash does not match the archive db.json/db.inner bytes; ' +
        'the archive may be forged or tampered with');
    }
    // Inline attachment bytes feed the signed attachmentsHash, so the
    // full check needs them too. Extraction stays bounded by the
    // selective unzipper's declared-size caps (64 MiB total).
    const verifyFiles = attachmentNames.length
      ? unzipBackupArchiveEntries(bytes, {
        ...entryCaps,
        ...Object.fromEntries(
          attachmentNames.map((name) => [name, MAX_BACKUP_ARCHIVE_BYTES])),
      })
      : files;
    // Hash inline attachment bytes (they feed the signed
    // attachmentsHash), then verify both signature legs directly.
    // This core always runs where CPU allows it — inside the
    // precheck Durable Object, or inline in fixtures without a DO
    // binding — and never delegates further.
    const signature = JSON.parse(new TextDecoder().decode(files['signature.json']));
    const attachmentEntries: Array<{ name: string; sha256Hex: string }> = [];
    const attachmentSizes: Record<string, number> = {};
    for (const name of attachmentNames) {
      const entryBytes = verifyFiles[name];
      if (!entryBytes) continue;
      attachmentEntries.push({ name, sha256Hex: await sha256HexOfBytes(entryBytes) });
      attachmentSizes[name] = entryBytes.byteLength;
    }
    const { verifyPlaintextSignatureFromHashes } = await import('../services/backup-v4');
    const warning = await verifyPlaintextSignatureFromHashes(env, {
      signature,
      manifestBytes: files['manifest.json'],
      dbJsonHash: signedDbJsonHash,
      attachmentEntries,
      attachmentSizes,
    });
    return { signatureVerified: true, warning, hasInner };
  } catch (error) {
    return fail(error instanceof Error && error.message
      ? `Backup signature verification failed: ${error.message}`
      : 'Backup signature verification failed');
  }
}


/**
 * Thin wrapper: the whole precheck (selective unzip of a
 * potentially 64 MiB archive, attachment hashing, dual-leg
 * verification) exceeds the free-plan ordinary-Worker CPU
 * budget, so with a DO binding the raw archive bytes go to a
 * dedicated precheck instance — never the configured-backup
 * runner, whose job lease a long backup/restore may hold — and
 * only the verdict comes back. Oversize archives fail locally
 * without a DO round trip. Fixtures without a DO binding run the
 * core inline. Any transport failure fails closed: an
 * unverifiable archive is reported unverified, never passed.
 */
export async function verifyRemoteBackupArchiveSignature(
  env: Env,
  bytes: Uint8Array
): Promise<RemoteBackupSignaturePrecheck> {
  if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) {
    return {
      signatureVerified: false,
      warning: 'Backup archive is too large; its signature was not verified',
      hasInner: false,
    };
  }
  const ns = (env as Env & { BACKUP_TRANSFER_RUNNER?: DurableObjectNamespace })
    .BACKUP_TRANSFER_RUNNER;
  if (!ns || typeof ns.get !== 'function' || typeof ns.idFromName !== 'function') {
    return verifyRemoteBackupArchiveSignatureCore(env, bytes);
  }
  try {
    const stub = ns.get(ns.idFromName('backup-archive-precheck'));
    const response = await stub.fetch(
      'https://backup-transfer/internal/precheck-backup-archive-signature', {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: bytes,
      });
    const payload = await response.json().catch(() => null) as
      Partial<RemoteBackupSignaturePrecheck> & { error?: string } | null;
    if (!response.ok || !payload
      || typeof payload.signatureVerified !== 'boolean'
      || !(payload.warning === null || typeof payload.warning === 'string')
      || typeof payload.hasInner !== 'boolean') {
      return {
        signatureVerified: false,
        warning: 'Backup signature verification failed: '
          + (payload?.error || `precheck Durable Object returned ${response.status}`),
        hasInner: false,
      };
    }
    return {
      signatureVerified: payload.signatureVerified,
      warning: payload.warning ?? null,
      hasInner: payload.hasInner,
    };
  } catch (error) {
    return {
      signatureVerified: false,
      warning: error instanceof Error && error.message
        ? `Backup signature verification failed: ${error.message}`
        : 'Backup signature verification failed',
      hasInner: false,
    };
  }
}

/** Stash the confirmation; returns the stored value for exact-match cleanup.
 * deep4320: CAS — a live stash is never overwritten by a concurrent
 * restore (the first restore's runner would consume/mismatch the
 * second's confirmation). Only an absent or expired row may be
 * replaced, via compareAndSwapConfigValue; losing the CAS race
 * re-reads and refuses if the winner's stash is live. */
export async function stashRemoteRestoreConfirmation(
  storage: StorageService,
  confirmation: Omit<RemoteRestoreConfirmation, 'expiresAt'>
): Promise<string> {
  const value = JSON.stringify({
    ...confirmation,
    expiresAt: Date.now() + REMOTE_RESTORE_CONFIRMATION_TTL_MS,
  } satisfies RemoteRestoreConfirmation);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const existing = await storage.getConfigValue(REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY);
    if (existing) {
      let expiresAt = NaN;
      try {
        expiresAt = Number((JSON.parse(existing) as RemoteRestoreConfirmation)?.expiresAt);
      } catch { /* unparseable row counts as expired/replaceable */ }
      if (Number.isFinite(expiresAt) && expiresAt > Date.now()) {
        throw new Error(
          'Restore confirmation is already pending for another remote restore; wait for it to finish or expire');
      }
    }
    if (await storage.compareAndSwapConfigValue(
      REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY, existing, value)) {
      return value;
    }
  }
  throw new Error(
    'Restore confirmation is already pending for another remote restore; wait for it to finish or expire');
}

/** Delete the stash only if it is still the exact value we wrote.
 * Returns true when exactly that row was deleted. Errors propagate:
 * the consume path must fail closed, not proceed on a stash that may
 * still be replayable (deep1800). */
export async function clearRemoteRestoreConfirmation(env: Env, value: string): Promise<boolean> {
  const result = await env.DB
    .prepare('DELETE FROM config WHERE key = ? AND value = ?')
    .bind(REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY, value)
    .run();
  return Number(result.meta?.changes ?? 0) === 1;
}

async function consumeAndVerifyRemoteRestoreConfirmation(
  env: Env,
  storage: StorageService,
  actorUserId: string,
  destination: BackupDestinationRecord,
  remotePath: string,
  remoteFile: RemoteBackupFile
): Promise<void> {
  const raw = await storage.getConfigValue(REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY);
  let confirmation: RemoteRestoreConfirmation | null = null;
  try {
    confirmation = raw ? JSON.parse(raw) as RemoteRestoreConfirmation : null;
  } catch {
    confirmation = null;
  }
  if (!raw || !confirmation
    || confirmation.actorUserId !== actorUserId
    || confirmation.destinationId !== destination.id
    || confirmation.destinationBinding !== backupDestinationBindingIdentity(destination)
    || confirmation.path !== remotePath) {
    // Do not delete a row that belongs to a different pending restore;
    // that restore's own consumption (or expiry) disposes of it.
    throw new Error(
      'Restore confirmation is missing for this remote archive; inspect the backup and confirm its exportedAt again');
  }
  // Single-use: consume before verifying so a failed attempt cannot be
  // replayed against a later swap of the remote object. deep1800:
  // the delete must actually remove exactly this row — a concurrent
  // consumer winning the race (changes=0) means this confirmation is
  // already spent.
  if (!await clearRemoteRestoreConfirmation(env, raw)) {
    throw new Error(
      'Restore confirmation was already consumed; inspect the backup and confirm its exportedAt again');
  }
  if (!Number.isFinite(confirmation.expiresAt) || confirmation.expiresAt <= Date.now()) {
    throw new Error(
      'Restore confirmation has expired; inspect the backup and confirm its exportedAt again');
  }
  // Re-verify against the bytes the runner actually re-downloaded: the
  // confirmed exportedAt must match this archive, and the archive must be
  // byte-identical to the one the handler verified.
  await assertBackupArchiveExportedAtConfirmed(remoteFile.bytes, confirmation.confirmedExportedAt);
  if (await sha256HexOfBytes(remoteFile.bytes) !== confirmation.archiveSha256Hex) {
    throw new Error(
      'Restore confirmation does not match this archive: the remote backup changed after confirmation; inspect it and confirm again');
  }
}

/**
 * Bounded external-attachment loader for remote restore.
 *
 * The previous cache retained every downloaded blob for the whole
 * restore, so a vault with many/large external attachments grew memory
 * without bound and OOM-failed repeatedly. This loader:
 * - evicts each blob as soon as it is consumed (restore reads each
 *   attachment once, sequentially);
 * - caps total prefetched bytes (batch prefetch stops at the budget,
 *   using the signed manifest sizes);
 * - on batch failure/truncation falls back to downloading only the
 *   requested blob, never the whole batch into cache.
 * A single blob larger than the budget is still loaded on its own
 * (bounded by the per-file download cap), so large attachments restore
 * instead of failing; only prefetching is budget-limited.
 */
// Aligned with the durable runner's per-batch budget
// (MAX_BACKUP_ARCHIVE_BYTES, 64 MiB): prefetching beyond what one
// batch can return only churns memory.
export const REMOTE_ATTACHMENT_CACHE_MAX_BYTES = MAX_BACKUP_ARCHIVE_BYTES;

export function createRemoteAttachmentLoader(options: {
  blobNames: string[];
  blobSizes: Map<string, number>;
  downloadBatch: (blobNames: string[]) => Promise<Map<string, Uint8Array | null>>;
  downloadSingle: (blobName: string, maxBytes?: number) => Promise<Uint8Array | null>;
  maxCachedBytes?: number;
  batchSize?: number;
}): {
  loadAttachment: (blobName: string) => Promise<Uint8Array | null>;
  cachedBytes: () => number;
} {
  const maxCachedBytes = options.maxCachedBytes ?? REMOTE_ATTACHMENT_CACHE_MAX_BYTES;
  const batchSize = options.batchSize ?? REMOTE_ATTACHMENT_RESTORE_BATCH_SIZE;
  const cache = new Map<string, Uint8Array | null>();
  let cachedBytes = 0;
  const cacheSet = (name: string, bytes: Uint8Array | null): void => {
    const previous = cache.get(name);
    if (previous) cachedBytes -= previous.byteLength;
    cache.set(name, bytes);
    if (bytes) cachedBytes += bytes.byteLength;
  };
  const cacheTake = (name: string): Uint8Array | null | undefined => {
    if (!cache.has(name)) return undefined;
    const bytes = cache.get(name) || null;
    cache.delete(name);
    if (bytes) cachedBytes -= bytes.byteLength;
    return bytes;
  };

  const loadAttachment = async (blobName: string): Promise<Uint8Array | null> => {
    const normalized = String(blobName || '').trim();
    if (!normalized) return null;
    const cached = cacheTake(normalized);
    if (cached !== undefined) return cached;

    // Prefetch following blobs only while the declared sizes fit the
    // cache budget; unknown sizes are treated as budget-filling so a
    // manifest without sizes cannot trigger unbounded prefetch.
    const start = Math.max(0, options.blobNames.indexOf(normalized));
    const batchNames: string[] = [];
    let batchDeclaredBytes = 0;
    for (const name of options.blobNames.slice(start, start + batchSize)) {
      if (cache.has(name)) continue;
      // deep13440: a known 0-byte blob charges 0 against the
      // prefetch budget; only an unknown size is budget-filling.
      const declared = options.blobSizes.has(name)
        ? Number(options.blobSizes.get(name)) : Number.NaN;
      const declaredBytes = Number.isFinite(declared) && declared >= 0 ? declared : maxCachedBytes;
      if (batchNames.length && cachedBytes + batchDeclaredBytes + declaredBytes > maxCachedBytes) break;
      batchNames.push(name);
      batchDeclaredBytes += declaredBytes;
    }
    if (!batchNames.includes(normalized)) batchNames.unshift(normalized);

    try {
      const batch = await options.downloadBatch(batchNames);
      // deep6000: a batch that does not account for a requested
      // blob (older runner, manifest loss) must not cache it as
      // absent; throw into the single-file fallback. Explicit
      // null = confirmed 404.
      if (batchNames.some((name) => !batch.has(name))) {
        throw new Error('Remote attachment batch did not account for every requested blob');
      }
      for (const name of batchNames) {
        cacheSet(name, batch.get(name) ?? null);
      }
      // A destination returning larger blobs than declared must not blow
      // the budget either: drop prefetched (not requested) entries.
      for (const name of batchNames) {
        if (cachedBytes <= maxCachedBytes) break;
        if (name === normalized) continue;
        const bytes = cache.get(name);
        if (bytes) {
          cache.delete(name);
          cachedBytes -= bytes.byteLength;
        }
      }
    } catch {
      // Batch failed or was truncated by the size budget: fetch only the
      // requested blob. Caching the whole batch here was the OOM path.
      const declaredSingle = options.blobSizes.has(normalized)
        ? Number(options.blobSizes.get(normalized)) : Number.NaN;
      // deep5760: downloadSingle returns null only on a real 404;
      // transient failures propagate so restore aborts pre-swap.
      // deep13440: known 0 passes a 0 cap; unknown stays undefined.
      cacheSet(normalized, await options.downloadSingle(
        normalized,
        Number.isFinite(declaredSingle) && declaredSingle >= 0 ? declaredSingle : undefined
      ));
    }
    return cacheTake(normalized) ?? null;
  };

  return { loadAttachment, cachedBytes: () => cachedBytes };
}

export async function importAndAuditRemoteBackupFile(
  env: Env,
  storage: StorageService,
  actorUserId: string,
  remoteFile: RemoteBackupFile,
  destination: BackupDestinationRecord,
  remotePath: string,
  replaceExisting: boolean,
  checksumMismatchAccepted: boolean,
  auditMetadata: Record<string, unknown> | null = null,
  targetDeviceIdentifier: string | null = null,
  keepAlive?: (() => Promise<void>) | null
): Promise<BackupImportExecutionResult> {
  const touchLease = async () => {
    await keepAlive?.();
  };
  const restoreFileName = remoteFile.fileName || remotePath.split('/').pop() || remotePath;
  await touchLease();
  // TOCTOU re-verification: these bytes were re-downloaded by the durable
  // runner after the handler verified the admin's exportedAt confirmation
  // against its own download. Refuse to import anything that is not the
  // exact confirmed archive (see stashRemoteRestoreConfirmation).
  // deep31440: pre-import steps fail before any swap; mark them
  // so the handler refunds the daily restores quota.
  await consumeAndVerifyRemoteRestoreConfirmation(
    env, storage, actorUserId, destination, remotePath, remoteFile)
    .catch((error) => { throw markRestorePreSwapError(error); });
  const externalAttachmentBlobSizes = await collectExternalRemoteAttachmentBlobSizes(remoteFile.bytes, env)
    .catch((error) => { throw markRestorePreSwapError(error); });
  const externalAttachmentBlobNames = Array.from(externalAttachmentBlobSizes.keys());
  const externalAttachmentLoader = createRemoteAttachmentLoader({
    blobNames: externalAttachmentBlobNames,
    blobSizes: externalAttachmentBlobSizes,
    downloadBatch: (batchNames) =>
      downloadRemoteAttachmentBatchViaDurableObject(env, destination, batchNames, externalAttachmentBlobSizes),
    downloadSingle: (blobName, maxBytes) => downloadRemoteAttachmentViaDurableObject(env, destination, blobName, maxBytes),
  });
  const progress: BackupRestoreProgressReporter = async (event) => {
    await touchLease();
    await notifyUserBackupRestoreProgress(
      env,
      actorUserId,
      {
        operation: 'backup-restore',
        ...event,
      },
      targetDeviceIdentifier
    );
  };
  const result = await importRemoteBackupArchiveBytes(
    remoteFile.bytes,
    env,
    actorUserId,
    replaceExisting,
    {
      loadAttachment: async (blobName) => {
        await touchLease();
        const bytes = await externalAttachmentLoader.loadAttachment(blobName);
        await touchLease();
        return bytes;
      },
    },
    progress,
    restoreFileName
  );
  await writeRestoreAuditLogBestEffort(storage, result.auditActorUserId, 'admin.backup.import', 'backup', null, {
    users: result.result.imported.users,
    ciphers: result.result.imported.ciphers,
    attachments: result.result.imported.attachmentFiles,
    skippedAttachments: result.result.skipped.attachments,
    skippedReason: result.result.skipped.reason,
    // Legacy size-only external blobs / pending-staged retrieval are
    // recorded, never silent.
    restoreWarnings: result.result.warnings || [],
    replaceExisting,
    // Restore preserves the backed-up user key (not a rotation) and
    // clears pre-restore devices/invites/auth requests/sends/device
    // trust in the swap; record both for incident-response audit.
    userKeyPreserved: result.result.userKeyPreserved,
    runtimeAuthStateCleared: true,
    ...getBackupDestinationSummary(destination),
    remotePath,
    bytes: remoteFile.bytes.byteLength,
    trigger: 'remote',
    checksumMismatchAccepted,
    ...(auditMetadata || {}),
  });
  return result;
}

async function restoreRemoteBackupInDurableObject(
  env: Env,
  payload: {
    actorUserId: string;
    allowChecksumMismatch?: boolean;
    auditMetadata?: Record<string, unknown> | null;
    destinationId?: string | null;
    path: string;
    replaceExisting?: boolean;
    targetDeviceIdentifier?: string | null;
  }
): Promise<BackupImportExecutionResult['result'] | null> {
  const id = env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner');
  const stub = env.BACKUP_TRANSFER_RUNNER.get(id);
  const response = await stub.fetch('https://backup-transfer/internal/restore-remote-backup', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify(payload),
  });
  if (response.status === 409) {
    return null;
  }
  if (!response.ok) {
    let message = `Remote backup restore failed: ${response.status}`;
    try {
      const body = await response.json<{ error?: string }>();
      if (body?.error) message = body.error;
    } catch {
      // Preserve the status-based message when the DO returns a non-JSON error.
    }
    // Carry the status: 400/403 from the runner are decided before
    // the import executes (payload/actor/checksum), 500 may be
    // mid-import. The handler refunds the daily slot only for the
    // former.
    throw Object.assign(new Error(message), { doStatus: response.status });
  }
  return response.json<BackupImportExecutionResult['result']>();
}

export async function runImportAndAudit(
  env: Env,
  request: Request,
  actorUser: User,
  archiveBytes: Uint8Array,
  fileName: string,
  replaceExisting: boolean,
  metadata: Record<string, unknown>,
  keepAlive?: () => Promise<void>
): Promise<BackupImportExecutionResult> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const targetDeviceIdentifier = String(request.headers.get('X-NodeWarden-Acting-Device-Id') || '').trim() || null;
  const progress: BackupRestoreProgressReporter = async (event) => {
    await keepAlive?.();
    await notifyUserBackupRestoreProgress(
      env,
      actorUser.id,
      {
        operation: 'backup-restore',
        ...event,
      },
      targetDeviceIdentifier
    );
  };
  await progress({
    source: 'local',
    step: 'local_upload_received',
    fileName,
    stageTitle: 'txt_backup_restore_progress_local_upload_title',
    stageDetail: 'txt_backup_restore_progress_local_upload_detail',
    replaceExisting,
  });
  const imported = await importBackupArchiveBytes(archiveBytes, env, actorUser.id, replaceExisting, progress, fileName);
  await writeRestoreAuditLogBestEffort(storage, imported.auditActorUserId, 'admin.backup.import', 'backup', null, {
    users: imported.result.imported.users,
    ciphers: imported.result.imported.ciphers,
    attachments: imported.result.imported.attachmentFiles,
    skippedAttachments: imported.result.skipped.attachments,
    skippedReason: imported.result.skipped.reason,
    restoreWarnings: imported.result.warnings || [],
    replaceExisting,
    userKeyPreserved: imported.result.userKeyPreserved,
    runtimeAuthStateCleared: true,
    ...metadata,
  }, request);
  return imported;
}

/**
 * Local import of a decrypted external-attachment archive (deep360
 * MH2): the archive bytes come from the admin's upload (CLI-decrypted
 * V4), the attachment blobs are fetched from the selected backup
 * destination and hash-verified against the signed manifest by the
 * remote import path. This is the complete restore path for
 * >64 MiB attachment sets, which can never fit a single merged
 * archive under the local import cap.
 */
export async function importAndAuditLocalExternalBackupFile(
  env: Env,
  request: Request,
  actorUser: User,
  archiveBytes: Uint8Array,
  fileName: string,
  replaceExisting: boolean,
  destinationId: string,
  metadata: Record<string, unknown>,
  keepAlive?: () => Promise<void>
): Promise<BackupImportExecutionResult> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const settings = await loadBackupSettings(storage, env, 'UTC');
  const destination = requireBackupDestination(settings, destinationId || null);
  const manifest = readBackupArchiveManifest(archiveBytes);
  if (manifest?.attachmentStorage !== 'external') {
    throw markRestorePreSwapError(new Error(
      'This archive does not store attachments externally; import it without a destination, ' +
      'or select the destination that holds the external blobs for an external-attachment archive'));
  }
  const externalAttachmentBlobSizes = await collectExternalRemoteAttachmentBlobSizes(archiveBytes, env)
    .catch((error) => { throw markRestorePreSwapError(error); });
  const loader = createRemoteAttachmentLoader({
    blobNames: Array.from(externalAttachmentBlobSizes.keys()),
    blobSizes: externalAttachmentBlobSizes,
    downloadBatch: (batchNames) =>
      downloadRemoteAttachmentBatchViaDurableObject(env, destination, batchNames, externalAttachmentBlobSizes),
    downloadSingle: (blobName, maxBytes) => downloadRemoteAttachmentViaDurableObject(env, destination, blobName, maxBytes),
  });
  const targetDeviceIdentifier = String(request.headers.get('X-NodeWarden-Acting-Device-Id') || '').trim() || null;
  const progress: BackupRestoreProgressReporter = async (event) => {
    await keepAlive?.();
    await notifyUserBackupRestoreProgress(
      env, actorUser.id, { operation: 'backup-restore', ...event }, targetDeviceIdentifier);
  };
  const imported = await importRemoteBackupArchiveBytes(
    archiveBytes, env, actorUser.id, replaceExisting,
    {
      loadAttachment: async (blobName) => {
        await keepAlive?.();
        const bytes = await loader.loadAttachment(blobName);
        await keepAlive?.();
        return bytes;
      },
    },
    progress, fileName
  );
  await writeRestoreAuditLogBestEffort(storage, imported.auditActorUserId, 'admin.backup.import', 'backup', null, {
    users: imported.result.imported.users,
    ciphers: imported.result.imported.ciphers,
    attachments: imported.result.imported.attachmentFiles,
    skippedAttachments: imported.result.skipped.attachments,
    skippedReason: imported.result.skipped.reason,
    restoreWarnings: imported.result.warnings || [],
    replaceExisting,
    userKeyPreserved: imported.result.userKeyPreserved,
    runtimeAuthStateCleared: true,
    ...getBackupDestinationSummary(destination),
    trigger: 'local-external',
    ...metadata,
  }, request);
  return imported;
}

export async function runScheduledBackupIfDue(env: Env, scheduledTimeMs?: number): Promise<void> {
  // Never snapshot a half-swapped instance; the next cron tick retries.
  if (await isRestoreQuiesceActive(env.DB)) return;
  await runScheduledBackupsInDurableObject(env, scheduledTimeMs);
}

export async function handleGetAdminBackupSettings(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  try {
    const settings = await loadBackupSettings(storage, env, 'UTC');
    // deep115440: session-only read of destination shape (provider,
    // schedule, runtime) — sampled audit like the other admin
    // sensitive reads; metadata is request metadata only, never
    // destination/host/username values.
    await safeWriteAuditEventSampled(env, {
      actorUserId: actorUser.id,
      action: 'admin.backup.settings.read',
      category: 'security',
      level: 'info',
      targetType: 'backup',
      targetId: null,
      metadata: auditRequestMetadata(request),
    }, `admin.backup.settings.read:${actorUser.id}`);
    return jsonResponse(redactBackupSettingsSecrets(settings));
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Backup settings could not be loaded', 409);
  }
}

/**
 * Remote backup must not be enabled before a hybrid recovery key exists:
 * without an active ML-KEM-1024+P-384 public key every scheduled run would
 * fail closed at encryption time, so reject enabling up front instead.
 * Saves with no enabled schedule (viewing, deleting a destination, or
 * turning a schedule off) are never blocked by this gate.
 */
export async function remoteBackupEnableGateError(
  env: Env,
  destinations: ReadonlyArray<{ schedule: { enabled: boolean } }>
): Promise<string | null> {
  if (!destinations.some((destination) => destination.schedule.enabled)) return null;
  const { getActiveBackupPublicKey } = await import('../services/backup-v4');
  const activeKey = await getActiveBackupPublicKey(env);
  if (activeKey?.ecdhPublicKey) return null;
  return 'Set up a hybrid backup recovery key before enabling remote backup';
}

/**
 * deep23040: an archive with an inner layer can never restore
 * while BACKUP_ENCRYPTION_KEY is unset or malformed — refuse with
 * the named key error BEFORE the single-use step-up proof / daily
 * restore quota are spent, instead of failing inside the runner.
 * Returns the error message, or null when restore may proceed.
 */
export function backupInnerKeyGateError(env: Env, hasInner: boolean): string | null {
  if (!hasInner) return null;
  try {
    // deep25440: restore is a decrypt path — a low-entropy key that
    // sealed this archive must still open it (warning on restore).
    assertBackupInnerKeyDecryptable(env);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : 'BACKUP_ENCRYPTION_KEY is invalid';
  }
}

/**
 * deep115440: encrypt-side twin — a configured-but-malformed
 * BACKUP_ENCRYPTION_KEY (bad shape, low entropy, shared with
 * another server secret) makes every backup run / local export
 * fail deterministically inside archive building, after the
 * single-use step-up proof. Unset stays allowed (single-layer
 * backups with the manifest warning). Returns the error message,
 * or null when creation may proceed.
 */
export function backupInnerKeyEncryptGateError(env: Env): string | null {
  if (!backupInnerEncryptionConfigured(env)) return null;
  try {
    assertBackupInnerKeyValid(env);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : 'BACKUP_ENCRYPTION_KEY is invalid';
  }
}

/**
 * deep115440: destination config completeness + allowed-hosts
 * origin, checked read-only before step-up on every path that
 * spends stored destination credentials (run, download, delete).
 * Both failures are deterministic — the transfer session would
 * refuse identically after the proof is burned.
 */
export function backupDestinationPrecheckError(
  env: Env,
  destination: BackupDestinationRecord
): string | null {
  try {
    ensureDestinationConfigReady(destination);
    allowedBackupOrigin(destination, env.BACKUP_ALLOWED_HOSTS);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : 'Backup destination is not ready';
  }
}

/**
 * deep115440: a malformed BACKUP_SETTINGS_ENCRYPTION_KEY makes the
 * settings save fail deterministically at envelope encryption,
 * after step-up. Probe the exact encrypt path (empty plaintext,
 * result discarded) so low-entropy / shared-secret refusals are
 * caught with the same verdict the save would reach.
 */
export async function backupSettingsKeyGateError(env: Env): Promise<string | null> {
  try {
    await encryptBackupSettingsEnvelope('', env);
    return null;
  } catch (error) {
    return error instanceof Error
      ? error.message
      : 'BACKUP_SETTINGS_ENCRYPTION_KEY is invalid';
  }
}

/**
 * deep23040: read-only precheck before the single-use step-up
 * proof on manual backup / local export — the failures it catches
 * (no active hybrid recovery key, current signer unpinned while
 * signer pins exist, incomplete destination config,
 * destination host outside BACKUP_ALLOWED_HOSTS) are guaranteed
 * run failures, so they must not burn the code. Returns the error
 * message, or null when the run may proceed. Local export has no
 * destination; only the active-key check applies there.
 */
export async function backupRunPrecheckError(
  env: Env,
  destination: BackupDestinationRecord | null
): Promise<string | null> {
  try {
    const { getActiveBackupPublicKey } = await import('../services/backup-v4');
    const activeKey = await getActiveBackupPublicKey(env);
    if (!activeKey?.ecdhPublicKey) {
      return 'No active backup public key: configure Backup encryption before exporting';
    }
    // deep115440: malformed inner key is the same class of
    // guaranteed run failure; refuse before step-up, not inside
    // archive building after it.
    const innerKeyError = backupInnerKeyEncryptGateError(env);
    if (innerKeyError) return innerKeyError;
    // deep125040: pins configured but the current signer unpinned is
    // the same guaranteed failure (restore is pins-only); refuse
    // read-only here instead of after step-up inside the build.
    const signerPinError = await backupSignerPinPrecheckError(env);
    if (signerPinError) return signerPinError;
    if (destination) {
      return backupDestinationPrecheckError(env, destination);
    }
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : 'Backup precheck failed';
  }
}

/**
 * Retiring the recovery key must not leave enabled remote schedules behind:
 * without an active hybrid key every run would fail closed, so disable all
 * schedules as part of retirement. Returns the previous settings so the
 * caller can roll back if retirement itself fails. Unreadable settings
 * cannot run anyway, so they do not block retirement.
 */
export interface DisabledRemoteBackupSchedules {
  previous: BackupSettings | null;
  disabledCount: number;
  /** Envelope before disabling / after disabling, for CAS rollback. */
  previousRaw: string | null;
  disabledRaw: string | null;
}

export async function disableAllRemoteBackupSchedules(env: Env): Promise<DisabledRemoteBackupSchedules> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // CAS with reload-retry: a concurrent settings save is never overwritten,
  // and the disable is recomputed from the newest settings each attempt.
  for (let attempt = 0; attempt < 5; attempt++) {
    let snapshot;
    try {
      snapshot = await loadBackupSettingsSnapshot(storage, env, 'UTC');
    } catch (error) {
      if (error instanceof BackupSettingsUnreadableError) {
        return { previous: null, disabledCount: 0, previousRaw: null, disabledRaw: null };
      }
      throw error;
    }
    const previous = snapshot.settings;
    const disabledCount = previous.destinations.filter((d) => d.schedule.enabled).length;
    if (!disabledCount) return { previous, disabledCount: 0, previousRaw: snapshot.raw, disabledRaw: null };
    const next: BackupSettings = {
      ...previous,
      destinations: previous.destinations.map((d) => ({ ...d, schedule: { ...d.schedule, enabled: false } })),
    };
    try {
      const disabledRaw = await saveBackupSettingsCas(storage, env, next, snapshot.raw);
      return { previous, disabledCount, previousRaw: snapshot.raw, disabledRaw };
    } catch (error) {
      if (error instanceof BackupSettingsConflictError && attempt < 4) continue;
      throw error;
    }
  }
  throw new BackupSettingsConflictError();
}

export async function handleUpdateAdminBackupSettings(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: BackupSettingsInput & { masterPasswordHash?: string };
  try {
    const parsed = await request.json<BackupSettingsInput & { masterPasswordHash?: string }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Backup settings payload is invalid', 400);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>,
    { stepUp: false });
  if (verificationError) return verificationError;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Pre-validate against the current settings BEFORE consuming the
  // single-use step-up proof: a payload the locked save below would
  // reject (invalid destinations, enable gate) must not burn the
  // code. Read-only; the locked path re-validates authoritatively.
  // Other load failures defer to the locked path's error handling.
  let precheckPrevious: BackupSettings | null = null;
  try {
    precheckPrevious = (await loadBackupSettingsSnapshot(storage, env, 'UTC')).settings;
  } catch (error) {
    // Unreadable stored settings are overwritten with freshly
    // re-entered credentials (locked path); pre-validate that shape.
    // Any other load failure defers to the locked path.
    if (error instanceof BackupSettingsUnreadableError) {
      precheckPrevious = { destinations: [] };
    }
  }
  if (precheckPrevious) {
    let normalized: BackupSettings;
    try {
      normalized = normalizeBackupSettingsInput(body, precheckPrevious, env.BACKUP_ALLOWED_HOSTS);
    } catch (error) {
      return errorResponse(error instanceof Error ? error.message : 'Backup settings are invalid', 400);
    }
    // deep43440 D6: a gate precheck exception (only reachable with
    // an enabled schedule — the gate short-circuits otherwise) is a
    // guaranteed locked-path failure; refuse 409 here instead of
    // swallowing it, burning step-up, then failing in the lock.
    let gateError: string | null;
    try {
      gateError = await remoteBackupEnableGateError(env, normalized.destinations);
    } catch (error) {
      return errorResponse(
        error instanceof Error ? error.message : 'Backup settings could not be saved', 409);
    }
    if (gateError) return errorResponse(gateError, 409);
  }
  // deep115440: malformed settings key refuses before step-up —
  // the locked save would fail at envelope encryption identically.
  const settingsKeyError = await backupSettingsKeyGateError(env);
  if (settingsKeyError) return errorResponse(settingsKeyError, 409);
  const stepUpError = await requireStepUpProof(actorUser, env, body as Record<string, unknown>, stepUpResult);
  if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);
  // Serialize load + enable-gate + save against recovery-key retirement, and
  // CAS the write on the loaded envelope: a concurrent save or retirement
  // can neither be overwritten (lost update) nor slip between the gate check
  // and the write to leave an enabled schedule with no active key.
  let next: BackupSettings;
  try {
    next = await withBackupSettingsLock(env, async (assertLockHeld) => {
      let previous: BackupSettings;
      let expectedRaw: string | null;
      try {
        const snapshot = await loadBackupSettingsSnapshot(storage, env, 'UTC');
        previous = snapshot.settings;
        expectedRaw = snapshot.raw;
      } catch (error) {
        if (!(error instanceof BackupSettingsUnreadableError)) throw error;
        // Stored settings cannot be decrypted (settings key lost/rotated).
        // Saving freshly re-entered credentials overwrites them; no redacted
        // secret can be carried over, so every credential must be supplied
        // again. The unreadable envelope is still the CAS expectation.
        previous = { destinations: [] };
        expectedRaw = await storage.getConfigValue(BACKUP_SETTINGS_CONFIG_KEY);
      }
      let normalized: BackupSettings;
      try {
        normalized = normalizeBackupSettingsInput(body, previous, env.BACKUP_ALLOWED_HOSTS);
      } catch (error) {
        throw Object.assign(
          new Error(error instanceof Error ? error.message : 'Backup settings are invalid'),
          { backupSettingsInvalid: true }
        );
      }
      const gateError = await remoteBackupEnableGateError(env, normalized.destinations);
      if (gateError) throw new BackupSettingsConflictError(gateError);
      await assertLockHeld();
      // deep23040: ids repointed by this save drop their stored
      // runtime in the same post-commit prune; credential rotation
      // alone keeps it.
      const resetRuntimeIds = normalized.destinations
        .filter((destination) => {
          const prev = previous.destinations.find((entry) => entry.id === destination.id);
          return !!prev && isBackupDestinationRepointed(prev, destination);
        })
        .map((destination) => destination.id);
      await saveBackupSettingsCas(storage, env, normalized, expectedRaw, resetRuntimeIds);
      return normalized;
    });
  } catch (error) {
    if (error instanceof BackupSettingsConflictError) return attachRotatedRecoveryCode(errorResponse(error.message, 409), stepUpResult);
    if ((error as { backupSettingsInvalid?: boolean })?.backupSettingsInvalid) {
      return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Backup settings are invalid', 400), stepUpResult);
    }
    return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Backup settings could not be saved', 409), stepUpResult);
  }
  // deep19440: settings are already saved; audit is best-effort so a
  // failed audit row does not report the committed save as failed.
  await writeAuditLogBestEffort('Backup settings update', storage, actorUser.id, 'admin.backup.settings.update', 'backup', null, {
    destinationCount: next.destinations.length,
    scheduledDestinationCount: next.destinations.filter((destination) => destination.schedule.enabled).length,
  }, request);
  // closeout3: return the latest stored settings, not the snapshot
  // this save computed from — a concurrent runtime update (or a
  // save that landed right after) must not be masked by stale data.
  const latest = await loadBackupSettingsSnapshot(storage, env, 'UTC')
    .then((snapshot) => snapshot.settings)
    .catch(() => next);
  return attachRotatedRecoveryCode(jsonResponse(redactBackupSettingsSecrets(latest)), stepUpResult);
}

export async function handleRunAdminConfiguredBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  const stepUpResult: TwoFactorStepUpResult = {};

  try {
    let body: { destinationId?: string; masterPasswordHash?: string } | null = null;
    try {
      if ((request.headers.get('Content-Type') || '').includes('application/json')) {
        body = await request.json<{ destinationId?: string; masterPasswordHash?: string }>();
      }
    } catch {
      return errorResponse('Backup run payload is invalid', 400);
    }

    const verificationError = await requireBackupUserVerification(
      actorUser, String(body?.masterPasswordHash || ''), env, (body || {}) as Record<string, unknown>,
      { stepUp: false });
    if (verificationError) return verificationError;
    // Destination existence before the single-use step-up proof: a
    // stale destinationId must not burn the code. (Lease-busy still
    // surfaces after step-up; only the DO knows it authoritatively.)
    // A settings load failure defers to the runner's own error.
    // deep23040: same read-only precheck for the active hybrid key,
    // destination config completeness and the allowed-hosts origin.
    let precheckDestination: BackupDestinationRecord | null = null;
    try {
      const settings = await loadBackupSettings(
        new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), env, 'UTC');
      precheckDestination = requireBackupDestination(settings, body?.destinationId || null);
    } catch (error) {
      if (error instanceof Error && error.message === 'Backup destination not found') {
        return errorResponse(error.message, 409);
      }
    }
    if (precheckDestination) {
      const precheckError = await backupRunPrecheckError(env, precheckDestination);
      if (precheckError) return errorResponse(precheckError, 409);
    } else {
      // deep115440: settings load deferred to the runner, but a
      // malformed inner key fails the run regardless of what the
      // runner finds — still refuse before step-up. deep125040:
      // same for an unpinned current signer while pins exist.
      const innerKeyError = backupInnerKeyEncryptGateError(env);
      if (innerKeyError) return errorResponse(innerKeyError, 409);
      const signerPinError = await backupSignerPinPrecheckError(env)
        .catch((error) => error instanceof Error ? error.message : 'Backup precheck failed');
      if (signerPinError) return errorResponse(signerPinError, 409);
    }
    const stepUpError = await requireStepUpProof(
      actorUser, env, (body || {}) as Record<string, unknown>, stepUpResult);
    if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);

    const outcome = await runConfiguredBackupInDurableObject(env, {
      actorUserId: actorUser.id,
      auditMetadata: auditRequestMetadata(request),
      destinationId: body?.destinationId || null,
      targetDeviceIdentifier: String(request.headers.get('X-NodeWarden-Acting-Device-Id') || '').trim() || null,
      trigger: 'manual',
    });
    if (!outcome) {
      return attachRotatedRecoveryCode(errorResponse('Another backup run is already in progress', 409), stepUpResult);
    }
    return attachRotatedRecoveryCode(jsonResponse({
      object: 'backup-run',
      result: {
        fileName: outcome.result.fileName,
        fileSize: outcome.result.fileSize,
        provider: outcome.result.provider,
        remotePath: outcome.result.remotePath,
        // deep5520: do not strip the prune/size warnings the runner
        // reported; the Web Vault surfaces them next to success.
        prunedFileCount: outcome.result.prunedFileCount ?? 0,
        prunedAttachmentBlobCount: outcome.result.prunedAttachmentBlobCount ?? 0,
        pruneFailedFileCount: outcome.result.pruneFailedFileCount ?? 0,
        pruneFailedAttachmentBlobCount: outcome.result.pruneFailedAttachmentBlobCount ?? 0,
        pruneError: outcome.result.pruneError ?? null,
        sizeWarnings: outcome.result.sizeWarnings || [],
      },
      settings: redactBackupSettingsSecrets(outcome.settings),
    }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Backup run failed', 500), stepUpResult);
  }
}

export async function handleListAdminRemoteBackups(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { destinationId?: unknown; path?: unknown; masterPasswordHash?: string };
  try {
    const parsed = await request.json<{ destinationId?: unknown; path?: unknown; masterPasswordHash?: string }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Remote backup listing payload is invalid', 400);
  }
  // deep6240: a non-string destination/path must error, not silently
  // degrade to the default destination / root listing.
  if ((body.destinationId !== undefined && body.destinationId !== null && typeof body.destinationId !== 'string')
    || (body.path !== undefined && body.path !== null && typeof body.path !== 'string')) {
    return errorResponse('Remote backup listing payload is invalid', 400);
  }

  // Listing spends the stored destination credentials on an outbound
  // request and discloses remote file names/sizes/times, so a stolen
  // session alone must not reach it: master-password proof, like the
  // integrity inspection. Step-up is not consumed here — browsing is
  // repeated navigation and step-up codes are single-use; download,
  // delete and restore still enforce it.
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>,
    { stepUp: false });
  if (verificationError) return verificationError;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  try {
    const settings = await loadBackupSettings(storage, env, 'UTC');
    const destination = requireBackupDestination(settings, typeof body.destinationId === 'string' ? body.destinationId : null);
    const listing = await listRemoteBackupEntries(destination, typeof body.path === 'string' ? body.path : '', env.BACKUP_ALLOWED_HOSTS);
    return jsonResponse({
      object: 'backup-remote-browser',
      destinationId: destination.id,
      destinationName: destination.name,
      ...listing,
    });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Remote backup listing failed', 409);
  }
}

export async function handleDownloadAdminRemoteBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { destinationId?: string; path?: string; masterPasswordHash?: string };
  try {
    const parsed = await request.json<{ destinationId?: string; path?: string; masterPasswordHash?: string }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Remote backup download payload is invalid', 400);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>,
    { stepUp: false });
  if (verificationError) return verificationError;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Path + destination validation before the single-use step-up
  // proof, so a stale path/destination does not burn the code.
  let path: string;
  let destination: BackupDestinationRecord;
  try {
    const settings = await loadBackupSettings(storage, env, 'UTC');
    path = ensureRemoteRestoreCandidate(String(body.path || ''));
    destination = requireBackupDestination(settings, body.destinationId || null);
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Remote backup download failed', 409);
  }
  // deep115440: incomplete destination config / host outside
  // BACKUP_ALLOWED_HOSTS fails deterministically in the transfer
  // session; refuse before step-up instead of after it.
  const destinationError = backupDestinationPrecheckError(env, destination);
  if (destinationError) return errorResponse(destinationError, 409);
  const stepUpError = await requireStepUpProof(actorUser, env, body as Record<string, unknown>, stepUpResult);
  if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);
  try {
    const remoteFile = await downloadRemoteBackupFile(destination, path, env.BACKUP_ALLOWED_HOSTS);
    // deep1200: downloading a whole backup archive is as sensitive as
    // exporting one (which is audited); record it before the bytes
    // leave, mirroring admin.backup.export / remote.delete.
    await writeAuditLog(storage, actorUser.id, 'admin.backup.remote.download', 'backup', null, {
      ...getBackupDestinationSummary(destination),
      remotePath: path,
      bytes: remoteFile.bytes.byteLength,
    }, request);
    return attachRotatedRecoveryCode(new Response(remoteFile.bytes, {
      status: 200,
      headers: {
        'Content-Type': sanitizeDownloadContentType(remoteFile.contentType || 'application/zip'),
        'Content-Disposition': contentDispositionAttachment(remoteFile.fileName, 'bitkey_backup.zip'),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Remote backup download failed', 409), stepUpResult);
  }
}

/**
 * deep18240: manifest completeness warnings for remote inspect.
 * The plaintext manifest records two things the admin must see
 * BEFORE confirming a restore: pending attachments skipped at
 * export (the backup is incomplete) and a missing inner
 * encryption layer (restore uploads plaintext). Synthesized from
 * the structured manifest fields — never echoing manifest text,
 * which a forged archive controls — at most four bounded strings,
 * matching the existing warnings: string[] shape the UI joins
 * into the restore guidance. When the signature was not verified
 * (always the case for V4 archives server-side), each warning is
 * labelled unverified so manifest claims are not read as fact.
 */
export function remoteInspectManifestWarnings(
  manifest: BackupManifest | null,
  signatureVerified: boolean
): string[] {
  if (!manifest) return [];
  const prefix = signatureVerified ? '' : 'Unverified manifest: ';
  const warnings: string[] = [];
  // deep49440 C1: an archive exported without attachments restores
  // attachment-less; that must be named before restore, not only
  // discoverable from the structured field below. Only an explicit
  // false counts — a missing/malformed includes object invents
  // nothing.
  if (manifest.includes?.attachments === false) {
    warnings.push(
      `${prefix}This backup was exported without attachments; ` +
      'restoring it does not restore any attachment files');
  }
  const skipped = manifest.skippedPendingAttachments;
  if (typeof skipped === 'number' && Number.isSafeInteger(skipped) && skipped > 0) {
    warnings.push(
      `${prefix}${skipped} pending attachment(s) had no uploaded blob and were skipped ` +
      'at export; this backup does not contain them');
  }
  // deep31440: invalid-id/segment skips are a distinct reason.
  const skippedInvalid = manifest.skippedInvalidAttachments;
  if (typeof skippedInvalid === 'number' && Number.isSafeInteger(skippedInvalid) && skippedInvalid > 0) {
    warnings.push(
      `${prefix}${skippedInvalid} attachment(s) with an invalid id/blob segment were skipped ` +
      'at export; this backup does not contain them');
  }
  if (manifest.innerEncryption !== 'xaes-256-gcm-v1') {
    warnings.push(
      `${prefix}This backup has no inner encryption layer (BACKUP_ENCRYPTION_KEY was ` +
      'not set at export), so restoring it uploads the plaintext restore archive');
  }
  return warnings.slice(0, 4).map((warning) => warning.slice(0, 512));
}

export async function handleInspectAdminRemoteBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { destinationId?: string; path?: string; masterPasswordHash?: string };
  try {
    const parsed = await request.json<{ destinationId?: string; path?: string; masterPasswordHash?: string }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Remote backup integrity payload is invalid', 400);
  }

  const verificationError = await requireBackupUserVerification(actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>, {
    // Integrity inspection returns only checksum metadata (no archive
    // bytes) and runs immediately before restore in the same flow; TOTP
    // counters are single-use, so step-up is enforced on the restore
    // itself rather than consumed here.
    stepUp: false,
  });
  if (verificationError) return verificationError;
  if (String(body.destinationId || '').length > 128 || String(body.path || '').length > 1024) {
    return errorResponse('Remote backup integrity payload is too large', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  try {
    const settings = await loadBackupSettings(storage, env, 'UTC');
    const path = ensureRemoteRestoreCandidate(String(body.path || ''));
    const destination = requireBackupDestination(settings, body.destinationId || null);
    // deep13440: inspect/restore only ever accept archives up to
    // the 64 MiB restore cap; cap the download there instead of
    // buffering up to the generic download cap. (The explicit
    // download endpoint keeps the generic cap: the admin may fetch
    // an oversized archive to decrypt/inspect it locally.)
    const remoteFile = await downloadRemoteBackupFile(
      destination, path, env.BACKUP_ALLOWED_HOSTS, MAX_BACKUP_ARCHIVE_BYTES);
    const integrity = await inspectBackupArchiveFileNameChecksum(remoteFile.bytes, remoteFile.fileName || path);
    // Signature precheck at inspect time too, so the admin sees
    // signatureVerified (and the warning when it fails) before
    // confirming exportedAt or spending a step-up code on restore.
    const signaturePrecheck = await verifyRemoteBackupArchiveSignature(env, remoteFile.bytes);
    // Surface the legacy downgrade BEFORE restore: external attachment
    // blobs whose signed manifest entry carries no SHA-256 can only be
    // size-checked at restore time. Counted from the plaintext
    // manifest alone (deep11040) — no full archive parse / inner
    // decryption just to count legacy blobs. A null manifest leaves
    // the count unknown (null).
    const archiveManifest = readBackupArchiveManifest(remoteFile.bytes);
    const externalAttachments = archiveManifest?.attachmentStorage === 'external';
    // deep37440 C-L1: only external blobs restore with size-only
    // verification; inline blobs are inside the signed archive, so
    // counting their missing manifest hashes warned about a
    // downgrade that does not apply.
    const legacyExternalAttachmentsWithoutHash: number | null = archiveManifest
      ? (externalAttachments
        ? (archiveManifest.attachmentBlobs || []).filter((blob) => !blob.sha256Hex).length
        : 0)
      : null;
    const warnings: string[] = [];
    // Verified-with-warning surfaces too, not only verification
    // failures (BK-01: legacy v4 archives fail verification).
    if (signaturePrecheck.warning) {
      warnings.push(signaturePrecheck.warning);
    }
    if (legacyExternalAttachmentsWithoutHash) {
      warnings.push(
        `${legacyExternalAttachmentsWithoutHash} external attachment blob(s) in this legacy archive have no ` +
        'SHA-256 in the signed manifest and will be restored with size-only verification');
    }
    // deep18240: pending-skip / no-inner-layer completeness
    // warnings from the manifest (labelled unverified for V4,
    // whose signature the server cannot check).
    warnings.push(...remoteInspectManifestWarnings(
      archiveManifest, signaturePrecheck.signatureVerified));
    // deep31440: an inner-layer archive that cannot restore here
    // (BACKUP_ENCRYPTION_KEY unset/malformed) is named at inspect
    // time, before the admin spends a step-up code on restore.
    const inspectInnerKeyError = backupInnerKeyGateError(
      env, signaturePrecheck.hasInner
        || archiveManifest?.innerEncryption === 'xaes-256-gcm-v1');
    if (inspectInnerKeyError) warnings.push(inspectInnerKeyError);
    if (legacyExternalAttachmentsWithoutHash === null && !integrity.encryptedV4) {
      // deep6000: manifest parse failure on a non-V4 archive
      // left the legacy downgrade state unknown with no warning
      // at all (V4 parse failure is expected and already
      // covered by the external guidance).
      warnings.push(
        'Could not parse this archive manifest; whether its external attachment blobs ' +
        'carry SHA-256 hashes is unknown');
    }
    // deep31440: inspect already succeeded; an audit failure must
    // not turn it into a 409.
    await writeAuditLogBestEffort('Remote backup inspect', storage, actorUser.id, 'admin.backup.remote.inspect', 'backup', destination.id, {
      ...getBackupDestinationSummary(destination),
      remotePath: path,
      fileName: remoteFile.fileName || path.split('/').pop() || path,
      externalAttachmentCount: externalAttachments ? (archiveManifest?.attachmentBlobs || []).length : 0,
      legacyExternalAttachmentsWithoutHash,
      signatureVerified: signaturePrecheck.signatureVerified,
      innerKeyError: inspectInnerKeyError,
    }, request);
    return jsonResponse({
      object: 'backup-remote-integrity',
      destinationId: destination.id,
      path,
      fileName: remoteFile.fileName || path.split('/').pop() || path,
      integrity,
      attachmentStorage: archiveManifest?.attachmentStorage || 'inline',
      externalAttachmentCount: externalAttachments
        ? (archiveManifest?.attachmentBlobs || []).length : 0,
      ...(externalAttachments
        ? {
          externalAttachmentGuidance:
            'Attachment bytes are external blobs on this destination. Decrypt the archive with the ' +
            'recovery CLI, then import it with this destination selected (server fetches and ' +
            'hash-verifies the blobs) or merge the downloaded attachments/ blobs via the CLI ' +
            '(--external-blobs-dir). The archive alone does not contain the attachments.',
        }
        : {}),
      legacyExternalAttachmentsWithoutHash,
      // deep18240: structured counterparts of the manifest
      // warnings above (null when the manifest is unreadable);
      // additive fields, existing consumers ignore them.
      // deep49440 C1: includesAttachments likewise (null when the
      // manifest is unreadable or the flag is not a boolean).
      includesAttachments: typeof archiveManifest?.includes?.attachments === 'boolean'
        ? archiveManifest.includes.attachments : null,
      skippedPendingAttachments: archiveManifest
        && typeof archiveManifest.skippedPendingAttachments === 'number'
        && Number.isSafeInteger(archiveManifest.skippedPendingAttachments)
        && archiveManifest.skippedPendingAttachments >= 0
        ? archiveManifest.skippedPendingAttachments : null,
      skippedInvalidAttachments: archiveManifest
        && typeof archiveManifest.skippedInvalidAttachments === 'number'
        && Number.isSafeInteger(archiveManifest.skippedInvalidAttachments)
        && archiveManifest.skippedInvalidAttachments >= 0
        ? archiveManifest.skippedInvalidAttachments : null,
      innerEncryption: typeof archiveManifest?.innerEncryption === 'string'
        ? archiveManifest.innerEncryption.slice(0, 64) : null,
      innerKeyError: inspectInnerKeyError,
      signatureVerified: signaturePrecheck.signatureVerified,
      ...(warnings.length ? { warnings } : {}),
    });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Remote backup integrity inspection failed', 409);
  }
}

export async function handleDeleteAdminRemoteBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { destinationId?: string; path?: string; masterPasswordHash?: string };
  try {
    const parsed = await request.json<{ destinationId?: string; path?: string; masterPasswordHash?: string }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Remote backup delete payload is invalid', 400);
  }

  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>,
    { stepUp: false });
  if (verificationError) return verificationError;

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Path + destination validation before the single-use step-up
  // proof, so a stale path/destination does not burn the code.
  let path: string;
  let destination: BackupDestinationRecord;
  try {
    const settings = await loadBackupSettings(storage, env, 'UTC');
    path = ensureRemoteRestoreCandidate(String(body.path || ''));
    destination = requireBackupDestination(settings, body.destinationId || null);
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Remote backup delete failed', 409);
  }
  // deep115440: same deterministic destination failures as
  // download — refuse before the lease and the step-up proof.
  const destinationError = backupDestinationPrecheckError(env, destination);
  if (destinationError) return errorResponse(destinationError, 409);
  // deep19440: hold the DO maintenance/job lease across the delete
  // so it cannot race a backup run uploading/pruning the same
  // destination. Acquired before step-up so a busy lease (409) does
  // not burn the single-use proof.
  let releaseLease: MaintenanceLeaseHandle | null;
  try {
    releaseLease = await acquireBackupMaintenanceLease(env);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Remote backup delete failed', 409), stepUpResult);
  }
  if (!releaseLease) {
    return attachRotatedRecoveryCode(
      errorResponse('Another backup or restore run is already in progress', 409), stepUpResult);
  }
  try {
    const stepUpError = await requireStepUpProof(actorUser, env, body as Record<string, unknown>, stepUpResult);
    if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);
    // deep20640: lease lost during step-up — abort before deleting
    // unleased (caught below as a 409, nothing deleted).
    releaseLease.assertLeaseHeld();
    await deleteRemoteBackupFile(destination, path, env.BACKUP_ALLOWED_HOSTS);
    // deep122640 C1: a manually deleted registered archive stayed
    // in the signed attachment index forever — retention counted
    // a missing countable archive and orphan-blob cleanup stayed
    // fail-closed behind it. Unregister it now, still under the
    // lease and only after the remote delete is confirmed gone
    // (deleteRemoteBackupFile stats after deleting). Only a
    // top-level canonical archive name can be registered, and
    // only an authenticated index is rewritten: an unauthenticated
    // or corrupt index is never overwritten from here (the next
    // backup run rebuilds it), and the delete still reports
    // success with an indexWarning instead of inviting a re-run.
    let indexWarning: string | null = null;
    let indexUnregistered = false;
    if (!path.includes('/') && /^bitkey_backup_.+\.zip$/i.test(path)) {
      try {
        const session = createRemoteBackupTransferSession(
          destination, env.BACKUP_ALLOWED_HOSTS);
        const index = await loadRemoteAttachmentIndex(
          session, env, backupDestinationBindingIdentity(destination));
        if (index.archives.has(path) || index.archiveRegisteredAt.has(path)) {
          if (!index.authenticated) {
            indexWarning = 'Archive deleted, but the remote attachment index '
              + 'is not authenticated, so its registration was left in place; '
              + 'the next backup run rebuilds the index.';
          } else {
            index.archives.delete(path);
            index.archiveRegisteredAt.delete(path);
            releaseLease.assertLeaseHeld();
            await saveRemoteAttachmentIndex(
              session, index, env, backupDestinationBindingIdentity(destination));
            indexUnregistered = true;
          }
        }
      } catch (error) {
        indexWarning = 'Archive deleted, but its remote attachment index '
          + 'registration could not be removed: '
          + (error instanceof Error ? error.message : String(error));
      }
    }
    // deep19440: the archive is already deleted; audit best-effort.
    await writeAuditLogBestEffort('Remote backup delete', storage, actorUser.id, 'admin.backup.remote.delete', 'backup', null, {
      ...getBackupDestinationSummary(destination),
      remotePath: path,
      indexUnregistered,
      ...(indexWarning ? { indexWarning } : {}),
    }, request);
    return attachRotatedRecoveryCode(jsonResponse({
      object: 'backup-remote-delete',
      deleted: true,
      path,
      indexUnregistered,
      ...(indexWarning ? { indexWarning } : {}),
    }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Remote backup delete failed', 409), stepUpResult);
  } finally {
    await releaseLease().catch(() => undefined);
  }
}

export async function handleRestoreAdminRemoteBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: {
    destinationId?: string;
    path?: string;
    replaceExisting?: boolean;
    allowChecksumMismatch?: boolean;
    confirmedExportedAt?: string;
    masterPasswordHash?: string;
  };
  try {
    const parsed = await request.json<{ destinationId?: string; path?: string; replaceExisting?: boolean }>();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Remote restore payload is invalid', 400);
  }

  // Master password first, step-up later: our own remote backups are V4
  // archives encrypted to the recovery key, which the server can never
  // restore. Detecting that must happen BEFORE the single-use step-up
  // proof (and the daily restore budget) is consumed, or every Restore
  // click on a V4 archive burns both on a guaranteed failure. The
  // integrity-inspection endpoint already downloads under master
  // password alone, so this ordering discloses nothing new.
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body.masterPasswordHash || ''), env, body as Record<string, unknown>,
    { stepUp: false });
  if (verificationError) return verificationError;

  try {
    const path = ensureRemoteRestoreCandidate(String(body.path || ''));
    // Replay guard: the admin must have been shown this archive's
    // exportedAt (remote integrity inspection) and confirmed that exact
    // timestamp. Verify against the archive bytes here, before the daily
    // restore budget is consumed and before the durable runner re-fetches
    // it; a swapped or stale archive fails the confirmation match.
    const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
    const settings = await loadBackupSettings(storage, env, 'UTC');
    const destination = requireBackupDestination(settings, body.destinationId || null);
    const remoteFile = await downloadRemoteBackupFile(
      destination, path, env.BACKUP_ALLOWED_HOSTS, MAX_BACKUP_ARCHIVE_BYTES);
    if (isEncryptedV4BackupArchive(remoteFile.bytes)) {
      return errorResponse(ENCRYPTED_V4_RESTORE_GUIDANCE, 409);
    }
    const confirmedExportedAt = await assertBackupArchiveExportedAtConfirmed(
      remoteFile.bytes, body.confirmedExportedAt);
    // deep2880: filename-checksum check on the bytes already
    // downloaded, BEFORE the single-use step-up proof and the daily
    // restore budget. It used to run only in the durable runner
    // (after both were consumed), so a checksum mismatch burned the
    // code and the day's restore slot on a guaranteed failure. The
    // runner keeps its own check for the archive it re-downloads.
    const checksumOk = await verifyBackupArchiveFileNameChecksum(
      remoteFile.bytes, remoteFile.fileName || path);
    if (!checksumOk && body.allowChecksumMismatch !== true) {
      return errorResponse('Remote backup file checksum does not match its filename', 400);
    }
    // Signature precheck on the same downloaded bytes, still before
    // the single-use step-up proof and the daily restore quota: a
    // forged/tampered archive (manifest signature or signed
    // dbJsonHash not binding the actual db.json/db.inner bytes) is
    // refused explicitly here instead of burning both and failing
    // in the durable runner. The runner/import final signature
    // verification on its re-downloaded bytes is unchanged.
    const signaturePrecheck = await verifyRemoteBackupArchiveSignature(env, remoteFile.bytes);
    if (!signaturePrecheck.signatureVerified) {
      return errorResponse(
        signaturePrecheck.warning || 'Backup signature verification failed', 400);
    }
    // deep23040: inner-layer archive + unset/malformed
    // BACKUP_ENCRYPTION_KEY is a guaranteed failure; refuse 409
    // with the named key error before step-up/quota.
    const innerKeyError = backupInnerKeyGateError(env, signaturePrecheck.hasInner);
    if (innerKeyError) return errorResponse(innerKeyError, 409);
    // deep31440: read-only peek before the single-use step-up
    // proof: a live confirmation stash (409) or an exhausted daily
    // restores quota (429) are deterministic failures that must not
    // burn the code. The authoritative stash CAS + quota consume
    // still run after step-up; the peek only refuses early.
    {
      // deep55440 J3: peek reads anchor to the primary — a lagging
      // replica missing the stash or the exhausted quota row let the
      // single-use step-up proof burn before the authoritative
      // CAS/consume refused deterministically.
      const peekStorage = new StorageService(
        primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
      const existingStash = await peekStorage.getConfigValue(REMOTE_RESTORE_CONFIRMATION_CONFIG_KEY);
      if (existingStash) {
        let stashExpiresAt = NaN;
        try {
          stashExpiresAt = Number(
            (JSON.parse(existingStash) as RemoteRestoreConfirmation)?.expiresAt);
        } catch { /* unparseable row counts as expired/replaceable */ }
        if (Number.isFinite(stashExpiresAt) && stashExpiresAt > Date.now()) {
          return errorResponse(
            'Restore confirmation is already pending for another remote restore; wait for it to finish or expire',
            409);
        }
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = nowSec - (nowSec % 86400);
      const quotaRow = await primaryConsistentDb(env.DB)
        .prepare('SELECT count FROM rate_limit_buckets WHERE bucket_key = ? LIMIT 1')
        .bind(`instance:restores:${windowStart}`)
        .first<{ count: number }>()
        .catch(() => null);
      if (quotaRow && Number(quotaRow.count || 0) >= LIMITS.instanceDaily.restores) {
        // deep55440 J3: the peek 429 carries Retry-After to the
        // daily window end, like the authoritative consume path.
        return errorResponse('Daily instance quota exceeded (restores)', 429, {
          'Retry-After': String(Math.max(1, windowStart + 86400 - nowSec)),
        });
      }
    }
    const stepUpError = await requireStepUpProof(
      actorUser, env, body as Record<string, unknown>, stepUpResult);
    if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);
    const targetDeviceIdentifier = String(request.headers.get('X-NodeWarden-Acting-Device-Id') || '').trim() || null;
    // Bind the confirmation to the exact bytes verified here. The durable
    // runner re-downloads by path; importAndAuditRemoteBackupFile consumes
    // this stash and refuses a swapped archive (exportedAt TOCTOU).
    // deep4320: stash first (CAS) — a concurrent restore already holding
    // the stash is refused 409 BEFORE the daily restore quota is deducted.
    const confirmationValue = await stashRemoteRestoreConfirmation(storage, {
      actorUserId: actorUser.id,
      destinationId: destination.id,
      destinationBinding: backupDestinationBindingIdentity(destination),
      path,
      confirmedExportedAt,
      archiveSha256Hex: await sha256HexOfBytes(remoteFile.bytes),
    });
    const restoreReservation: { bucketKey?: string } = {};
    let denied: Response | null;
    try {
      denied = await enforceInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation);
    } catch (error) {
      await clearRemoteRestoreConfirmation(env, confirmationValue).catch(() => undefined);
      throw error;
    }
    if (denied) {
      await clearRemoteRestoreConfirmation(env, confirmationValue).catch(() => undefined);
      return attachRotatedRecoveryCode(denied, stepUpResult);
    }
    try {
      const imported = await restoreRemoteBackupInDurableObject(env, {
        actorUserId: actorUser.id,
        allowChecksumMismatch: body.allowChecksumMismatch === true,
        auditMetadata: auditRequestMetadata(request),
        destinationId: body.destinationId || null,
        path,
        replaceExisting: body.replaceExisting === true,
        targetDeviceIdentifier,
      });
      if (!imported) {
        await refundInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation.bucketKey);
        return attachRotatedRecoveryCode(
          errorResponse('Another backup or restore run is already in progress', 409), stepUpResult);
      }
      return attachRotatedRecoveryCode(jsonResponse(imported), stepUpResult);
    } catch (error) {
      // Runner 400/403 are pre-execution rejections (payload, actor,
      // re-downloaded checksum); refund the daily slot. A 500 may be
      // mid-import and keeps it — unless the import marked the
      // failure pre-swap (deep31440), which refunds at any status.
      const doStatus = (error as { doStatus?: unknown })?.doStatus;
      const message = error instanceof Error ? error.message : '';
      if (doStatus === 400 || doStatus === 403 || isRestorePreSwapErrorMessage(message)) {
        await refundInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation.bucketKey)
          .catch(() => undefined);
      }
      throw error;
    } finally {
      // No-op once the runner consumed it (or the restore swap cleared
      // config); removes the stash when the runner never started.
      // Cleanup failure must not mask the restore result here; the
      // stash is short-lived and exact-value bound.
      await clearRemoteRestoreConfirmation(env, confirmationValue).catch(() => undefined);
    }
  } catch (error) {
    const rawMessage = error instanceof Error ? error.message : 'Remote backup restore failed';
    const message = stripRestorePreSwapMarker(rawMessage);
    const status = message.includes('Restore confirmation') ? 409 : toImportStatusCode(message);
    return attachRotatedRecoveryCode(errorResponse(message, status), stepUpResult);
  }
}

export async function handleAdminExportBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  // Restore fence: never snapshot a half-swapped instance (same rule
  // as scheduled backups). Checked before step-up so a blocked export
  // does not burn the one-time proof.
  if (await isRestoreQuiesceActive(env.DB)) {
    return errorResponse('Another backup or restore run is already in progress', 409);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const targetDeviceIdentifier = String(request.headers.get('X-NodeWarden-Acting-Device-Id') || '').trim() || null;
  let body: { includeAttachments?: boolean; masterPasswordHash?: string } | null = null;
  try {
    if ((request.headers.get('Content-Type') || '').includes('application/json')) {
      body = await request.json<{ includeAttachments?: boolean; masterPasswordHash?: string }>();
    }
  } catch {
    return errorResponse('Backup export payload is invalid', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  // Password first, then the lease, then step-up (deep19440): a busy
  // lease returns 409 without burning the single-use proof, and an
  // unverified session cannot hold the lease.
  const verificationError = await requireBackupUserVerification(actorUser, String(body?.masterPasswordHash || ''), env, (body || {}) as Record<string, unknown>, { stepUp: false });
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);
  // deep23040: read-only active-hybrid-key precheck before the
  // lease and the single-use step-up proof (local export has no
  // destination config/origin to check).
  const precheckError = await backupRunPrecheckError(env, null);
  if (precheckError) return attachRotatedRecoveryCode(errorResponse(precheckError, 409), stepUpResult);
  // Hold the DO maintenance/job lease for the whole export (archive
  // snapshot + blob reads are two phases; the entry quiesce check
  // alone let a purge/restore start mid-export and delete blobs the
  // snapshot still referenced). Same lease as the scheduled purges.
  let releaseLease: MaintenanceLeaseHandle | null;
  try {
    releaseLease = await acquireBackupMaintenanceLease(env);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Backup export failed', 500), stepUpResult);
  }
  if (!releaseLease) {
    return attachRotatedRecoveryCode(
      errorResponse('Another backup or restore run is already in progress', 409), stepUpResult);
  }
  try {
    const stepUpError = await requireStepUpProof(actorUser, env, (body || {}) as Record<string, unknown>, stepUpResult);
    if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);
    let archive: BackupArchiveBundle;
    try {
      const progress = async (event: {
        step: string;
        fileName?: string;
        stageTitle: string;
        stageDetail: string;
        includeAttachments: boolean;
      }) => {
        await notifyUserBackupProgress(
          env,
          actorUser.id,
          {
            operation: 'backup-export',
            source: 'local',
            step: `export_${event.step}`,
            fileName: event.fileName || '',
            stageTitle: event.stageTitle,
            stageDetail: event.stageDetail,
          },
          targetDeviceIdentifier
        );
      };
      archive = await buildBackupArchive(env, new Date(), {
        includeAttachments: body?.includeAttachments === true,
        progress,
        // SLH-DSA signing runs in the DO (free-plan CPU budget).
        signInDurableObject: true,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Backup export failed';
      await notifyUserBackupProgress(
        env,
        actorUser.id,
        {
          operation: 'backup-export',
          source: 'local',
          step: 'export_failed',
          fileName: '',
          stageTitle: 'txt_backup_export_progress_failed_title',
          stageDetail: 'txt_backup_export_progress_failed_detail',
          done: true,
          ok: false,
          error: message,
        },
        targetDeviceIdentifier
      );
      return attachRotatedRecoveryCode(errorResponse(message, message.includes('blob missing') ? 409 : 500), stepUpResult);
    }

    // deep125040: revalidate trust anchors before delivering bytes —
    // a recovery-key retire/replace, signer reset, or pin change
    // during the build can leave this archive unrestorable (restore
    // is pins-only once pins exist) even though it was valid when
    // signed. Withhold and ask for a retry; an archive whose signer
    // is pinned stays deliverable after a signer reset.
    try {
      const { getActiveBackupPublicKey, listTrustedBackupSignerKeys, readExistingSignerPublicKey, readExistingSlhSignerPublicKey } =
        await import('../services/backup-v4');
      const activeNow = await getActiveBackupPublicKey(env);
      if (!activeNow || activeNow.keyId !== archive.keyId) {
        return attachRotatedRecoveryCode(errorResponse(
          'Active backup recovery key was retired or replaced during the export; retry the export', 409),
          stepUpResult);
      }
      const signerNow = await readExistingSignerPublicKey(env);
      const slhSignerNow = await readExistingSlhSignerPublicKey(env);
      if (signerNow?.keyId !== archive.signerKeyId
          || slhSignerNow?.keyId !== archive.slhSignerKeyId) {
        const pinned = await listTrustedBackupSignerKeys(env);
        const pinnedIds = new Set(pinned.map((key) => key.keyId.toLowerCase()));
        if (!pinnedIds.has(archive.signerKeyId.toLowerCase())
            || !pinnedIds.has(archive.slhSignerKeyId.toLowerCase())) {
          return attachRotatedRecoveryCode(errorResponse(
            'Backup signer key was reset during the export and the archive signer is not pinned; retry the export', 409),
            stepUpResult);
        }
      }
      const signerPinError = await backupSignerPinGateError(
        env, archive.signerKeyId, archive.slhSignerKeyId);
      if (signerPinError) {
        return attachRotatedRecoveryCode(errorResponse(
          `${signerPinError}; retry the export`, 409), stepUpResult);
      }
    } catch (error) {
      return attachRotatedRecoveryCode(errorResponse(
        error instanceof Error
          ? `Backup export could not be revalidated before delivery (${error.message}); retry the export`
          : 'Backup export could not be revalidated before delivery; retry the export', 409),
        stepUpResult);
    }

    await writeAuditLog(storage, actorUser.id, 'admin.backup.export', 'backup', null, {
      users: archive.manifest.tableCounts.users,
      ciphers: archive.manifest.tableCounts.ciphers,
      attachments: archive.manifest.tableCounts.attachments,
      compressedBytes: archive.bytes.byteLength,
      includesAttachments: archive.manifest.includes.attachments,
      // deep5280: a local export that skipped pending attachments is
      // incomplete; surface it in the audit row and (below) to the
      // caller, like the remote run's sizeWarnings already do.
      skippedPendingAttachments: archive.manifest.skippedPendingAttachments || 0,
      skippedInvalidAttachments: archive.manifest.skippedInvalidAttachments || 0,
      sizeWarnings: archive.manifest.sizeWarnings || [],
    }, request);

    // deep20640: lease lost during the build — withhold the bytes
    // rather than release a snapshot taken unleased.
    try {
      releaseLease.assertLeaseHeld();
    } catch (error) {
      return attachRotatedRecoveryCode(
        errorResponse(error instanceof Error ? error.message : 'Backup export failed', 409),
        stepUpResult);
    }
    return attachRotatedRecoveryCode(new Response(archive.bytes, {
      status: 200,
      headers: {
        'Content-Type': 'application/zip',
        'Content-Disposition': contentDispositionAttachment(archive.fileName, 'bitkey_backup.zip'),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Backup-Skipped-Pending-Attachments': String(archive.manifest.skippedPendingAttachments || 0),
        'X-Backup-Skipped-Invalid-Attachments': String(archive.manifest.skippedInvalidAttachments || 0),
      },
    }), stepUpResult);
  } finally {
    await releaseLease().catch(() => undefined);
  }
}

export async function handleDownloadAdminBackupAttachment(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  const stepUpResult: TwoFactorStepUpResult = {};

  try {
    // Read the request body only. Accepting these fields from the query string
    // would put the master-password authentication hash in the URL, where it is
    // captured by request logs, browser history and Referer headers.
    let input: { blobName?: unknown; masterPasswordHash?: unknown };
    try {
      const parsed = await request.json<{ blobName?: unknown; masterPasswordHash?: unknown }>();
      input = parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return errorResponse('Backup attachment download payload is invalid', 400);
    }

    // deep43440 D4: password first, then blobName shape + existence
    // (metadata-only) — a malformed/missing blob must not burn the
    // single-use step-up proof. The body fetch stays after step-up.
    const verificationError = await requireBackupUserVerification(
      actorUser,
      String(input.masterPasswordHash || ''),
      env,
      input as Record<string, unknown>,
      { stepUp: false }
    );
    if (verificationError) return verificationError;

    const blobName = ensureBackupBlobName(String(input.blobName || ''));
    if (!await blobObjectExists(env, blobName)) {
      return errorResponse('Backup attachment blob not found', 404);
    }
    const stepUpError = await requireStepUpProof(
      actorUser, env, input as Record<string, unknown>, stepUpResult);
    if (stepUpError) return attachRotatedRecoveryCode(stepUpError, stepUpResult);

    const object = await getBlobObject(env, blobName);
    if (!object) {
      return attachRotatedRecoveryCode(errorResponse('Backup attachment blob not found', 404), stepUpResult);
    }
    // deep1200: attachment blob downloads carry vault data out of the
    // instance; audit them like backup export/remote download. The
    // storage handle is only for the audit write.
    await writeAuditLog(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY),
      actorUser.id, 'admin.backup.attachment.download', 'backup', null, {
        remotePath: blobName,
        bytes: object.size,
      }, request);
    return attachRotatedRecoveryCode(new Response(object.body, {
      status: 200,
      headers: {
        // The stored type was chosen by whoever uploaded the attachment; never
        // let it become an active same-origin document.
        'Content-Type': sanitizeDownloadContentType(object.contentType),
        'Content-Length': String(object.size),
        'Content-Disposition': contentDispositionAttachment(
          blobName.split('/').pop() || 'attachment.bin', 'attachment.bin'),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(errorResponse(error instanceof Error ? error.message : 'Backup attachment download failed', 400), stepUpResult);
  }
}

export async function handleAdminImportBackup(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  const contentType = request.headers.get('Content-Type') || '';
  if (!contentType.includes('multipart/form-data')) {
    return errorResponse('Content-Type must be multipart/form-data', 400);
  }

  // Cheap declared-size precheck before the single-use step-up
  // proof: an oversized upload must not burn the code. The streamed
  // limit below still bounds bodies without a truthful header.
  const declaredLength = Number(request.headers.get('Content-Length'));
  if (Number.isFinite(declaredLength)
    && declaredLength > getMultipartRequestMaxBytes(MAX_BACKUP_ARCHIVE_BYTES)) {
    return errorResponse(
      `Backup file too large. Maximum size is ${Math.floor(MAX_BACKUP_ARCHIVE_BYTES / (1024 * 1024))}MB`, 413);
  }

  // Verify master password + step-up BEFORE reading any of the body.
  // Verification fields used to ride inside the multipart form, which forced
  // buffering/parsing the whole archive (up to the 64MiB cap) before an
  // unverified admin session could be rejected — and field order inside a
  // multipart body is attacker-controlled, so no in-form ordering can fix
  // that. The proof now travels in headers (never the query string, where it
  // would land in logs/history/Referer; see the download handler above).
  // Form-field proof is no longer accepted: the only caller is the bundled
  // web vault, updated in the same change.
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupUserVerification(
    actorUser,
    String(request.headers.get('X-NodeWarden-Master-Password-Hash') || ''),
    env,
    {
      currentTotpToken: String(request.headers.get('X-NodeWarden-Current-Totp-Token') || ''),
      recoveryCode: String(request.headers.get('X-NodeWarden-Recovery-Code') || ''),
    },
    { stepUpResult }
  );
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);

  // Bound the body before formData parsing; without Content-Length this
  // stream-counts and aborts at the cap instead of buffering unboundedly.
  const limited = await enforceMultipartBodyLimit(request, getMultipartRequestMaxBytes(MAX_BACKUP_ARCHIVE_BYTES));
  if (limited === 'too-large') {
    return attachRotatedRecoveryCode(
      errorResponse(`Backup file too large. Maximum size is ${Math.floor(MAX_BACKUP_ARCHIVE_BYTES / (1024 * 1024))}MB`, 413), stepUpResult);
  }

  let formData: FormData;
  try {
    formData = await limited.formData();
  } catch {
    return attachRotatedRecoveryCode(errorResponse('Content-Type must be multipart/form-data', 400), stepUpResult);
  }

  const file = formData.get('file');
  if (!file || typeof file !== 'object' || !('arrayBuffer' in file)) {
    return attachRotatedRecoveryCode(errorResponse('Backup file is required', 400), stepUpResult);
  }
  if ('size' in file && typeof (file as File).size === 'number' && (file as File).size > MAX_BACKUP_ARCHIVE_BYTES) {
    return attachRotatedRecoveryCode(
      errorResponse(`Backup file too large. Maximum size is ${Math.floor(MAX_BACKUP_ARCHIVE_BYTES / (1024 * 1024))}MB`, 413), stepUpResult);
  }

  const replaceExisting = String(formData.get('replaceExisting') || '').trim() === '1';
  // External-attachment archives (CLI-decrypted V4 with blobs on the
  // destination): the UI sends the destination holding the blobs and
  // the server fetches/hash-verifies them during import (deep360 MH2).
  const externalDestinationId = String(
    formData.get('externalDestinationId') || formData.get('destinationId') || '').trim();
  const allowChecksumMismatch = String(formData.get('allowChecksumMismatch') || '').trim() === '1';
  let archiveBytes: Uint8Array;
  try {
    archiveBytes = new Uint8Array(await (file as { arrayBuffer(): Promise<ArrayBuffer> }).arrayBuffer());
  } catch {
    return attachRotatedRecoveryCode(errorResponse('Unable to read backup file', 400), stepUpResult);
  }

  // deep2640: an undecrypted V4 archive can never import here;
  // say so before burning the daily restore budget (step-up was
  // already consumed by design, before body buffering).
  if (isEncryptedV4BackupArchive(archiveBytes)) {
    return attachRotatedRecoveryCode(errorResponse(ENCRYPTED_V4_RESTORE_GUIDANCE, 409), stepUpResult);
  }

  try {
    const fileName = 'name' in file ? String((file as File).name || '') : '';
    const checksumOk = await verifyBackupArchiveFileNameChecksum(archiveBytes, fileName);
    // Replay guard (see remote restore): confirmedExportedAt must echo the
    // timestamp shown in the restore confirmation dialog for this file.
    await assertBackupArchiveExportedAtConfirmed(
      archiveBytes, String(formData.get('confirmedExportedAt') || ''));
    if (!checksumOk && !allowChecksumMismatch) {
      return attachRotatedRecoveryCode(
        errorResponse('Backup file checksum does not match its filename', 400), stepUpResult);
    }
    // deep12240: signature precheck on the uploaded bytes, after the
    // filename checksum and exportedAt confirmation but BEFORE the
    // daily restore quota (same precheck as remote restore): a
    // forged/tampered archive is refused 400 here instead of burning
    // the day's restore slot and failing inside the durable object.
    // The DO import keeps its own final signature verification.
    const signaturePrecheck = await verifyRemoteBackupArchiveSignature(env, archiveBytes);
    if (!signaturePrecheck.signatureVerified) {
      return attachRotatedRecoveryCode(
        errorResponse(
          signaturePrecheck.warning || 'Backup signature verification failed', 400),
        stepUpResult);
    }
    // deep23040: inner-layer archive + unset/malformed
    // BACKUP_ENCRYPTION_KEY refuses 409 before the daily quota
    // (step-up was already consumed by design, before body reads).
    const innerKeyError = backupInnerKeyGateError(env, signaturePrecheck.hasInner);
    if (innerKeyError) {
      return attachRotatedRecoveryCode(errorResponse(innerKeyError, 409), stepUpResult);
    }
    // deep19440: an external destination id that does not exist in
    // the current settings can never import; refuse it before the
    // daily restore quota is deducted instead of burning the slot
    // and failing inside the durable object. The DO re-validates
    // authoritatively (settings may change in between).
    if (externalDestinationId) {
      try {
        const settings = await loadBackupSettings(
          new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), env, 'UTC');
        requireBackupDestination(settings, externalDestinationId);
      } catch (error) {
        return attachRotatedRecoveryCode(
          errorResponse(error instanceof Error ? error.message : 'Backup destination not found', 409),
          stepUpResult);
      }
    }
    const restoreReservation: { bucketKey?: string } = {};
    const denied = await enforceInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation);
    if (denied) return attachRotatedRecoveryCode(denied, stepUpResult);
    const id = env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner');
    const response = await env.BACKUP_TRANSFER_RUNNER.get(id).fetch('https://backup-transfer/internal/restore-local-backup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Backup-Actor': actorUser.id,
      'X-Backup-File': encodeURIComponent(fileName || 'bitkey_backup.zip'),
        'X-Backup-Replace': replaceExisting ? '1' : '0',
        'X-Backup-Checksum-Mismatch': !checksumOk ? '1' : '0',
        ...(externalDestinationId
          ? { 'X-Backup-External-Destination': encodeURIComponent(externalDestinationId) }
          : {}),
      },
      body: archiveBytes,
    });
    // 409 busy, 403 actor re-check and 413 oversize are all decided
    // before the import executes, so the daily slot is refunded.
    // deep31440: the import also marks pre-swap failures in the
    // error message; those refund at any status and the marker is
    // stripped before the response reaches the user. Post-swap
    // failures keep the slot.
    if (response.status === 409 || response.status === 403 || response.status === 413) {
      await refundInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation.bucketKey);
      return attachRotatedRecoveryCode(response, stepUpResult);
    }
    if (!response.ok) {
      const bodyText = await response.text().catch(() => '');
      let parsedBody: { error?: unknown } | null = null;
      try { parsedBody = JSON.parse(bodyText) as { error?: unknown }; } catch { /* keep raw */ }
      const doMessage = typeof parsedBody?.error === 'string' ? parsedBody.error : '';
      if (isRestorePreSwapErrorMessage(doMessage)) {
        await refundInstanceDailyLimit(env.DB, 'restores', 1, restoreReservation.bucketKey);
        const stripped = JSON.stringify({
          ...(parsedBody as Record<string, unknown>),
          error: stripRestorePreSwapMarker(doMessage),
        });
        return attachRotatedRecoveryCode(new Response(stripped, {
          status: response.status,
          headers: response.headers,
        }), stepUpResult);
      }
      return attachRotatedRecoveryCode(new Response(bodyText, {
        status: response.status,
        headers: response.headers,
      }), stepUpResult);
    }
    return attachRotatedRecoveryCode(response, stepUpResult);
  } catch (error) {
    const rawMessage = error instanceof Error ? error.message : 'Backup import failed';
    const message = stripRestorePreSwapMarker(rawMessage);
    const status = message.includes('Restore confirmation') ? 409 : toImportStatusCode(message);
    return attachRotatedRecoveryCode(errorResponse(message, status), stepUpResult);
  }
}

export async function seedDefaultBackupSettings(env: Env): Promise<void> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const current = await storage.getConfigValue('backup.settings.v1');
  if (current) {
    await loadBackupSettings(storage, env, 'UTC');
    return;
  }
  await saveBackupSettings(storage, env, getDefaultBackupSettings('UTC'));
}

export async function handleRegisterBackupPublicKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: {
    publicKeyJson: string;
    masterPasswordHash?: string;
    userVerificationToken?: string;
    popChallengeId?: string;
    popResponse?: string;
  } | null = null;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Backup public key payload is invalid', 400);
  }

  const publicKeyJson = String(body?.publicKeyJson || '').trim();
  if (!publicKeyJson) return errorResponse('publicKeyJson is required', 400);
  if (publicKeyJson.length > 16384 || String(body?.popResponse || '').length > 8192
    || String(body?.popChallengeId || '').length > 256) {
    return errorResponse('Backup public key payload is too large', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const identityError = await requireBackupRepairVerification(actorUser, body || {}, env, stepUpResult, { stepUp: false });
  if (identityError) return attachRotatedRecoveryCode(identityError, stepUpResult);
  // Eligibility precheck after identity, BEFORE step-up/PoP, so a doomed
  // registration (active key already exists) burns neither. Parse errors
  // are deferred until after step-up (key payload is not parsed for
  // unauthenticated-by-step-up callers beyond eligibility state).
  try {
    const { assertBackupKeyRegistrationEligible } = await import('../services/backup-v4');
    await assertBackupKeyRegistrationEligible(env, publicKeyJson);
  } catch (error) {
    const message = error instanceof Error ? error.message : '';
    if (/already registered|active backup key|superseded/.test(message)) {
      return attachRotatedRecoveryCode(errorResponse(message, 409), stepUpResult);
    }
  }
  const verificationError = await requireStepUpProof(actorUser, env, (body || {}) as Record<string, unknown>, stepUpResult);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);

  try {
    const {
      registerBackupPublicKey,
      verifyAndConsumeBackupKeyPopChallenge,
    } = await import('../services/backup-v4');
    // Proof of possession is mandatory: without decrypting a fresh
    // challenge with the matching recovery private key, registration is
    // refused, so a wrong/foreign public key can never silently become
    // the backup recipient.
    const popVerified = await verifyAndConsumeBackupKeyPopChallenge(env, {
      challengeId: String(body?.popChallengeId || ''),
      userId: actorUser.id,
      publicKeyJson,
      response: String(body?.popResponse || ''),
    });
    if (!popVerified) {
      return attachRotatedRecoveryCode(errorResponse(
        'Backup public key proof of possession failed: request a challenge ' +
        '(POST /api/admin/backup/public-key/challenge) and answer it with the recovery private key',
        400
      ), stepUpResult);
    }
    const result = await registerBackupPublicKey(env, publicKeyJson, actorUser.id);
    // deep20640: registration already committed; a failed audit row
    // must not report failure and invite a needless re-registration
    // (same rule as retire/reset/pin, deep19440).
    await writeAuditBestEffort('Backup public key registration', () => writeAuditEvent(
      new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
        actorUserId: actorUser.id,
        action: 'backup_public_key_registered',
        category: 'security',
        level: 'security',
        targetType: 'backup_public_key',
        targetId: result.keyId,
        metadata: { reactivated: result.reactivated, ...auditRequestMetadata(request) },
      }));
    return attachRotatedRecoveryCode(
      jsonResponse({ object: 'backup-public-key', keyId: result.keyId, reactivated: result.reactivated, reauthenticated: !!result.reauthenticated }),
      stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Backup public key registration failed', 409),
      stepUpResult);
  }
}

/**
 * Issue a registration proof-of-possession challenge for a candidate
 * recovery public key. Master password is required, step-up is not: the
 * response is only a random value encrypted to the candidate key (nothing
 * sensitive is disclosed, and TOTP counters are single-use, so step-up is
 * enforced once, on the registration itself).
 */
export async function handleBackupPublicKeyPopChallenge(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { publicKeyJson?: string; masterPasswordHash?: string } | null = null;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Backup public key challenge payload is invalid', 400);
  }
  const publicKeyJson = String(body?.publicKeyJson || '').trim();
  if (!publicKeyJson) return errorResponse('publicKeyJson is required', 400);
  // deep13440: same 16384 cap as the registration path, enforced
  // before the master-password check so an oversized payload burns
  // no verification budget.
  if (publicKeyJson.length > 16384) {
    return errorResponse('Backup public key payload is too large', 400);
  }
  const verificationError = await requireBackupUserVerification(
    actorUser, String(body?.masterPasswordHash || ''), env,
    (body || {}) as Record<string, unknown>, { stepUp: false });
  if (verificationError) return verificationError;
  try {
    const { assertBackupKeyRegistrationEligible } = await import('../services/backup-v4');
    await assertBackupKeyRegistrationEligible(env, publicKeyJson);
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Backup public key registration is not eligible', 409);
  }
  try {
    const { issueBackupKeyPopChallenge } = await import('../services/backup-v4');
    const challenge = await issueBackupKeyPopChallenge(env, publicKeyJson, actorUser.id);
    return jsonResponse({ object: 'backup-public-key-pop-challenge', ...challenge });
  } catch (error) {
    return errorResponse(
      error instanceof Error ? error.message : 'Backup public key challenge failed', 409);
  }
}

/**
 * Reset the Worker-held backup signer key (master password + step-up).
 * Escape hatch for the sealing-secret deadlock after ACCOUNT_ENCRYPTION_KEY
 * / JWT_SECRET rotation; see resetBackupSignerKey.
 */
export async function handleResetBackupSignerKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: {
    masterPasswordHash?: string;
    userVerificationToken?: string;
    pinPreviousSigner?: boolean;
  } | null = null;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Backup signer reset payload is invalid', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupRepairVerification(actorUser, body || {}, env, stepUpResult);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);

  try {
    // Keygen for both legs runs in the DO (free-plan Worker CPU
    // budget); fixtures without a DO binding run inline.
    const stub = backupSignerStub(env);
    let result: Awaited<ReturnType<typeof import('../services/backup-v4').resetBackupSignerKey>>;
    if (stub) {
      const response = await stub.fetch('https://backup-transfer/internal/reset-backup-signer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({
          actorId: actorUser.id,
          pinPreviousSigner: body?.pinPreviousSigner === true,
        }),
      });
      const payload = await response.json().catch(() => null) as
        (typeof result & { error?: string }) | null;
      if (!response.ok || !payload?.keyId) {
        throw new Error(payload?.error || `Backup signer key reset failed in Durable Object: ${response.status}`);
      }
      result = payload;
    } else {
      const { resetBackupSignerKey } = await import('../services/backup-v4');
      result = await resetBackupSignerKey(env, actorUser.id, {
        pinPreviousSigner: body?.pinPreviousSigner === true,
      });
    }
    // deep19440: operation already committed; audit best-effort.
    await writeAuditBestEffort('Backup signer key reset', () => writeAuditEvent(
      new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
        actorUserId: actorUser.id,
        action: 'backup_signer_key_reset',
        category: 'security',
        level: 'security',
        targetType: 'backup_signer_key',
        targetId: (result as { keyId?: string })?.keyId || null,
        metadata: { pinPreviousSigner: body?.pinPreviousSigner === true, ...auditRequestMetadata(request) },
      }));
    return attachRotatedRecoveryCode(
      jsonResponse({ object: 'backup-signer-key', ...result }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Backup signer key reset failed', 409),
      stepUpResult);
  }
}

export async function handleRetireBackupPublicKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { keyId: string; masterPasswordHash?: string; userVerificationToken?: string } | null = null;
  try {
    body = await request.json<{ keyId: string; masterPasswordHash?: string; userVerificationToken?: string }>();
  } catch {
    return errorResponse('Backup public key retire payload is invalid', 400);
  }

  // Cheap parameter validation before any proof is consumed.
  const keyId = String(body?.keyId || '').trim();
  if (!keyId) return errorResponse('keyId is required', 400);
  if (keyId.length > 128) return errorResponse('keyId is too long', 400);

  const stepUpResult: TwoFactorStepUpResult = {};
  const identityError = await requireBackupRepairVerification(
    actorUser, body || {}, env, stepUpResult, { stepUp: false });
  if (identityError) return attachRotatedRecoveryCode(identityError, stepUpResult);
  // Active-key existence before the single-use step-up proof (the
  // locked path below re-checks authoritatively). An unauthenticated
  // active row defers to the locked path, as before.
  try {
    const { getActiveBackupPublicKey } = await import('../services/backup-v4');
    const activeKeyId = (await getActiveBackupPublicKey(env))?.keyId || null;
    if (activeKeyId !== keyId) {
      return errorResponse('No active backup public key found to retire', 409);
    }
  } catch { /* defer to the locked path */ }
  const verificationError = await requireStepUpProof(
    actorUser, env, (body || {}) as Record<string, unknown>, stepUpResult);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);

  // Serialize against settings saves (see withBackupSettingsLock) and
  // validate the keyId is the current active key BEFORE disabling any
  // schedule, so a wrong/stale keyId never touches the plans.
  try {
    const disabledCount = await withBackupSettingsLock(env, async (assertLockHeld) => {
      const { getActiveBackupPublicKey, retireBackupPublicKey } = await import('../services/backup-v4');
      let activeKeyId: string | null = null;
      try {
        activeKeyId = (await getActiveBackupPublicKey(env))?.keyId || null;
      } catch {
        // Unauthenticated active row (legacy/injected, deep480 #1):
        // retiring it is the escape hatch and must stay possible
        // under step-up; retireBackupPublicKey re-checks the keyId
        // against the stored active row.
        activeKeyId = keyId;
      }
      if (activeKeyId !== keyId) {
        throw new Error('No active backup public key found to retire');
      }
      await assertLockHeld();
      const disabled = await disableAllRemoteBackupSchedules(env);
      try {
        // deep127440 A6: re-assert (and renew) after the disable —
        // it is the long step, and retiring on a lease that lapsed
        // during it would race a settings save that stole the lock.
        // A lost lock lands in the rollback below, restoring the
        // schedules instead of retiring under a foreign holder.
        await assertLockHeld();
        await retireBackupPublicKey(env, keyId, actorUser.id);
      } catch (error) {
        if (disabled.previous && disabled.disabledCount && disabled.disabledRaw) {
          // CAS rollback: restore only if nobody else changed the settings
          // since the disable; never overwrite a concurrent save.
          try {
            await saveBackupSettingsCas(
              new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), env, disabled.previous, disabled.disabledRaw
            );
          } catch { /* keep original retirement error; schedules stay disabled (fail-safe) */ }
        }
        throw error;
      }
      return disabled.disabledCount;
    });
    // deep19440: operation already committed; audit best-effort.
    await writeAuditBestEffort('Backup public key retirement', () => writeAuditEvent(
      new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
        actorUserId: actorUser.id,
        action: 'backup_public_key_retired',
        category: 'security',
        level: 'security',
        targetType: 'backup_public_key',
        targetId: keyId,
        metadata: { disabledScheduleCount: disabledCount, ...auditRequestMetadata(request) },
      }));
    return attachRotatedRecoveryCode(
      jsonResponse({ object: 'backup-public-key', retired: keyId, disabledScheduleCount: disabledCount }),
      stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Backup public key retirement failed', 409),
      stepUpResult);
  }
}

// deep127440 A5: the three session-only backup public-key reads
// below disclosed key material shape with no trace, unlike the
// other admin sensitive reads. Sampled audit per actor + action;
// metadata is request metadata only — never a keyId or public key.
async function auditBackupPublicKeyRead(
  request: Request,
  env: Env,
  actorUser: User,
  action: string
): Promise<void> {
  await safeWriteAuditEventSampled(env, {
    actorUserId: actorUser.id,
    action,
    category: 'security',
    level: 'info',
    targetType: 'backup_public_key',
    targetId: null,
    metadata: auditRequestMetadata(request),
  }, `${action}:${actorUser.id}`);
}

export async function handleGetBackupPublicKeyExport(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  try {
    const { getBackupPublicKeyExport } = await import('../services/backup-v4');
    const result = await getBackupPublicKeyExport(env);
    await auditBackupPublicKeyRead(
      request, env, actorUser, 'admin.backup.public_key.read');
    return jsonResponse({ object: 'backup-public-key', ...result });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Backup public key export failed', 409);
  }
}

export async function handleGetBackupSignerPublicKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  try {
    // Read-only: a GET must not create the signer key. It is created on the
    // explicit backup path (first archive creation); until then this 404s.
    const { getBackupSignerPublicKeyExport } = await import('../services/backup-v4');
    const result = await getBackupSignerPublicKeyExport(env);
    if (!result) {
      return errorResponse('Backup signer key has not been created yet; run a backup first', 404);
    }
    await auditBackupPublicKeyRead(
      request, env, actorUser, 'admin.backup.signer_public_key.read');
    return jsonResponse({ object: 'backup-signer-key', ...result });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Backup signer key export failed', 409);
  }
}

export async function handleListTrustedBackupSignerKeys(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  try {
    const { listTrustedBackupSignerKeys } = await import('../services/backup-v4');
    const keys = await listTrustedBackupSignerKeys(env);
    await auditBackupPublicKeyRead(
      request, env, actorUser, 'admin.backup.trusted_signer_keys.read');
    return jsonResponse({ object: 'backup-trusted-signer-keys', keys });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Trusted signer key list failed', 409);
  }
}

export async function handleAddTrustedBackupSignerKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  let body: {
    keyId?: unknown; publicKey?: unknown;
    slhKeyId?: unknown; slhPublicKey?: unknown;
    masterPasswordHash?: string; userVerificationToken?: string;
  };
  try {
    const parsed = await request.json();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Invalid JSON body', 400);
  }
  // Pure payload validation (format + fingerprint binding) before
  // any proof is consumed; the write path re-validates. The SLH-DSA
  // leg (dual signature) pins in the same request/step-up.
  const keyId = String(body?.keyId || '').trim();
  const slhKeyId = String(body?.slhKeyId || '').trim();
  const hasSlhLeg = !!(slhKeyId || String(body?.slhPublicKey || '').trim());
  if (String(body?.publicKey || '').length > 8192
      || String(body?.slhPublicKey || '').length > 8192) {
    return errorResponse('Signer public key is too large', 400);
  }
  try {
    const {
      validateTrustedBackupSignerPin,
      BACKUP_SIGNER_PIN_MAIN_PUBLIC_KEY_BYTES,
      BACKUP_SIGNER_PIN_SLH_PUBLIC_KEY_BYTES,
    } = await import('../services/backup-v4');
    // closeout P0-2: slot discipline — main slot is the 2592-byte
    // ML-DSA-87 leg, SLH slot the 64-byte SLH-DSA leg, and the two
    // legs must be different keys.
    await validateTrustedBackupSignerPin(
      keyId, String(body?.publicKey || ''), BACKUP_SIGNER_PIN_MAIN_PUBLIC_KEY_BYTES);
    if (hasSlhLeg) {
      if (slhKeyId.toLowerCase() === keyId.toLowerCase()) {
        throw new Error('The ML-DSA and SLH-DSA signer legs must be different keys');
      }
      await validateTrustedBackupSignerPin(
        slhKeyId, String(body?.slhPublicKey || ''), BACKUP_SIGNER_PIN_SLH_PUBLIC_KEY_BYTES);
    }
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Signer pin is invalid', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupRepairVerification(actorUser, body, env, stepUpResult);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);
  try {
    const { addTrustedBackupSignerKeys } = await import('../services/backup-v4');
    // Both legs in one batch: a failure must not leave a
    // single-leg pin set behind.
    await addTrustedBackupSignerKeys(env, [
      { keyId, publicKey: String(body?.publicKey || '') },
      ...(hasSlhLeg
        ? [{ keyId: slhKeyId, publicKey: String(body?.slhPublicKey || '') }]
        : []),
    ]);
    // deep19440: operation already committed; audit best-effort.
    await writeAuditBestEffort('Trusted signer key addition', () => writeAuditEvent(
      new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
        actorUserId: actorUser.id,
        action: 'backup_trusted_signer_key_added',
        category: 'security',
        level: 'security',
        targetType: 'backup_trusted_signer_key',
        targetId: keyId,
        metadata: { keyId },
      }));
    return attachRotatedRecoveryCode(
      jsonResponse({ object: 'backup-trusted-signer-key', keyId, ...(hasSlhLeg ? { slhKeyId } : {}) }), stepUpResult);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Trusted signer key registration failed';
    if (message.includes('UNIQUE constraint failed')) {
      return attachRotatedRecoveryCode(
        errorResponse('A trusted signer key with this key id already exists', 409), stepUpResult);
    }
    return attachRotatedRecoveryCode(
      errorResponse(message, /required|must be|not valid|does not match/.test(message) ? 400 : 409),
      stepUpResult);
  }
}

export async function handleDeleteTrustedBackupSignerKey(request: Request, env: Env, actorUser: User): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  let body: { keyId?: unknown; masterPasswordHash?: string; userVerificationToken?: string };
  try {
    const parsed = await request.json();
    body = parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return errorResponse('Invalid JSON body', 400);
  }
  const keyId = String(body?.keyId || '').trim();
  if (!keyId) return errorResponse('keyId is required', 400);
  // deep6240: same 64-hex fingerprint shape the add path enforces,
  // checked before any proof is consumed — a malformed keyId must
  // not burn step-up or write a garbage tombstone.
  if (!/^[0-9a-f]{64}$/i.test(keyId)) {
    return errorResponse('Signer key id must be a 64-character hex fingerprint', 400);
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  const verificationError = await requireBackupRepairVerification(actorUser, body, env, stepUpResult);
  if (verificationError) return attachRotatedRecoveryCode(verificationError, stepUpResult);
  try {
    const { removeTrustedBackupSignerKey } = await import('../services/backup-v4');
    const removed = await removeTrustedBackupSignerKey(env, keyId);
    if (removed > 0) {
      // deep19440: operation already committed; audit best-effort.
      await writeAuditBestEffort('Trusted signer key removal', () => writeAuditEvent(
        new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
          actorUserId: actorUser.id,
          action: 'backup_trusted_signer_key_removed',
          category: 'security',
          level: 'security',
          targetType: 'backup_trusted_signer_key',
          targetId: keyId,
          metadata: { keyId },
        }));
    }
    if (removed === 0) {
      return attachRotatedRecoveryCode(
        errorResponse('Trusted signer key not found', 404), stepUpResult);
    }
    return attachRotatedRecoveryCode(
      jsonResponse({ object: 'backup-trusted-signer-key', keyId: keyId.toLowerCase(), deleted: true }), stepUpResult);
  } catch (error) {
    return attachRotatedRecoveryCode(
      errorResponse(error instanceof Error ? error.message : 'Trusted signer key deletion failed', 409),
      stepUpResult);
  }
}
