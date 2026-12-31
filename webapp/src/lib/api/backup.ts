import { t } from '../i18n';
import type {
  BackupDestinationConfig,
  BackupDestinationRecord,
  BackupDestinationType,
  BackupRuntimeState,
  BackupScheduleConfig,
  BackupSettings as AdminBackupSettings,
  S3BackupAddressingStyle,
  S3BackupDestination,
  WebDavBackupDestination,
} from '@shared/backup-schema';
import {
  parseContentDispositionFileName,
  parseErrorMessage,
  parseJson,
  type AuthedFetch,
} from './shared';
import { readResponseBytesWithProgress } from '../download';
import type { TwoFactorStepUpProof } from './auth';
import { toBufferSource } from '../crypto';
import { unzipSyncCapped } from '@shared/zip-capped';
import { answerBackupKeyChallenge } from '../backup-recovery';

export type {
  BackupDestinationConfig,
  BackupDestinationRecord,
  BackupDestinationType,
  BackupRuntimeState,
  BackupScheduleConfig,
  AdminBackupSettings,
  S3BackupAddressingStyle,
  S3BackupDestination,
  WebDavBackupDestination,
};

export interface BackupUserVerificationPayload extends TwoFactorStepUpProof {
  masterPasswordHash?: string | null;
  userVerificationToken?: string | null;
}

export interface AdminBackupRunResponse {
  object: 'backup-run';
  result: {
    fileName: string;
    fileSize: number;
    provider: string;
    remotePath: string;
    /** Retention-prune outcome; failures are reported, never hidden. */
    prunedFileCount?: number;
    prunedAttachmentBlobCount?: number;
    pruneFailedFileCount?: number;
    pruneFailedAttachmentBlobCount?: number;
    pruneError?: string | null;
    sizeWarnings?: string[];
  };
  settings: AdminBackupSettings;
}

export interface BackupFileIntegrityCheckResult {
  hasChecksumPrefix: boolean;
  expectedPrefix: string | null;
  actualPrefix: string;
  matches: boolean;
  /** Signed archive export time shown in the restore confirmation. */
  exportedAt?: string | null;
  signedExportedAt?: string | null;
  manifestExportedAt?: string | null;
  exportedAtAgeDays?: number | null;
  /** Old/missing/invalid/future export time: explicit rollback warning. */
  exportedAtStale?: boolean;
  /**
   * V4-encrypted archive (db.enc): encrypted to the recovery key, so the
   * server can never restore it directly. Route to download + local
   * decrypt instead of burning step-up proof and restore quota.
   */
  encryptedV4?: boolean;
  serverRestorable?: boolean;
  /**
   * External-attachment archive (deep360 MH2): attachment bytes live
   * as blobs on a backup destination, not in this file. A local
   * import must name that destination (externalDestinationId) so the
   * server can fetch and hash-verify the blobs, or the CLI must merge
   * them first (--external-blobs-dir).
   */
  attachmentStorage?: 'inline' | 'external';
  externalAttachmentCount?: number;
  /**
   * deep49440 C1: manifest includes.attachments (null when the
   * manifest is unreadable or the flag is not a boolean). A replace
   * restore from an archive without attachments deletes the current
   * attachments, so the confirm dialog must say so.
   */
  includesAttachments?: boolean | null;
  /** Manifest skipped-attachment counts (null when unreadable). */
  skippedPendingAttachments?: number | null;
  skippedInvalidAttachments?: number | null;
  /** Manifest innerEncryption marker (null when absent/unreadable). */
  innerEncryption?: string | null;
}

/** Shown instead of attempting a server-side restore of a V4 archive. */
export const ENCRYPTED_V4_RESTORE_GUIDANCE =
  'This is an encrypted Backup V4 archive: the server holds no recovery private key and cannot restore it directly. ' +
  'Download the archive, decrypt it locally with the Bitkey recovery CLI and your recovery file, ' +
  'then import the resulting plaintext restore archive.';

// --- Cross-call hand-off state -------------------------------------------
// BackupCenterPage props (wired in App.tsx) carry no slot for the restore
// confirmation timestamp or the recovery-key PoP material, so those
// values pass through this module instead. (A rotated recovery code is
// captured and surfaced centrally by authedFetch.) Each
// value is bound to its target (file name / remote path / public key) and
// consumed exactly once by the matching API call.

let pendingRestoreConfirmation: { target: string; exportedAt: string } | null = null;

/** Record the exportedAt the admin confirmed for this file/path. */
export function setPendingRestoreConfirmation(target: string, exportedAt: string): void {
  pendingRestoreConfirmation = { target, exportedAt };
}

function takePendingRestoreConfirmation(target: string): string | null {
  if (!pendingRestoreConfirmation || pendingRestoreConfirmation.target !== target) return null;
  const { exportedAt } = pendingRestoreConfirmation;
  pendingRestoreConfirmation = null;
  return exportedAt;
}

let pendingRecoveryKeyPop: {
  publicKeyJson: string;
  recoveryFileJson: string;
  passphrase: string;
} | null = null;

/** Hand the just-generated recovery material to the registration call. */
export function setPendingRecoveryKeyPop(material: {
  publicKeyJson: string;
  recoveryFileJson: string;
  passphrase: string;
}): void {
  pendingRecoveryKeyPop = material;
}

/** deep2640: drop unconsumed PoP material (failure before the
 *  registration call consumed it must not leave it resident). */
export function clearPendingRecoveryKeyPop(): void {
  pendingRecoveryKeyPop = null;
}

export interface RemoteBackupIntegrityResponse {
  object: 'backup-remote-integrity';
  destinationId: string;
  path: string;
  fileName: string;
  integrity: BackupFileIntegrityCheckResult;
  attachmentStorage?: 'inline' | 'external';
  externalAttachmentCount?: number;
  /** deep49440 C1: top-level manifest includes.attachments. */
  includesAttachments?: boolean | null;
  /** Server guidance for external archives; shown before restore. */
  externalAttachmentGuidance?: string;
  legacyExternalAttachmentsWithoutHash?: number | null;
  /** Manifest signature + signed dbJsonHash binding verified server-side. */
  signatureVerified?: boolean;
  warnings?: string[];
}

export interface RemoteBackupItem {
  path: string;
  name: string;
  isDirectory: boolean;
  size: number | null;
  modifiedAt: string | null;
}

export interface RemoteBackupBrowserResponse {
  object: 'backup-remote-browser';
  destinationId: string;
  destinationName: string;
  provider: BackupDestinationType;
  currentPath: string;
  parentPath: string | null;
  items: RemoteBackupItem[];
}

export interface AdminBackupImportCounts {
  config: number;
  users: number;
  domainSettings?: number;
  userRevisions: number;
  webauthnCredentials?: number;
  folders: number;
  ciphers: number;
  attachments: number;
  attachmentFiles: number;
}

export interface AdminBackupImportSkippedItem {
  kind: 'attachment';
  path: string;
  sizeBytes: number;
}

export interface AdminBackupImportSkipped {
  reason: string | null;
  attachments: number;
  items: AdminBackupImportSkippedItem[];
}

export interface AdminBackupImportResponse {
  object: 'instance-backup-import';
  imported: AdminBackupImportCounts;
  skipped: AdminBackupImportSkipped;
  // deep5520: explicit downgrade/recovery warnings from the restore
  // (legacy size-only blobs, pending-staged retrieval); shown to the
  // operator, never folded into the success toast.
  warnings?: string[];
}

export interface AdminBackupExportPayload {
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
  // deep5280: pending attachments the export skipped (no uploaded
  // blob); the archive does not contain them and the UI must warn.
  skippedPendingAttachments: number;
  // deep43440 D5: invalid-id/blob rows the export skipped
  // (X-Backup-Skipped-Invalid-Attachments); same warn duty.
  skippedInvalidAttachments: number;
}

export interface BackupExportClientProgressEvent {
  operation: 'backup-export';
  source: 'local';
  step: string;
  fileName: string;
  stageTitle: string;
  stageDetail: string;
  done?: boolean;
  ok?: boolean;
  error?: string | null;
}

const BACKUP_FILE_HASH_PREFIX_LENGTH = 5;

export async function exportAdminBackup(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  includeAttachments: boolean = false,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupExportPayload> {
  const resp = await authedFetch('/api/admin/backup/export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ includeAttachments, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_export_failed')));

  // deep1440/deep12240: server archives cap at 64 MiB. Stream the
  // body with that hard cap instead of buffering it whole first, so a
  // missing or understated Content-Length cannot make the tab buffer
  // an unbounded response before the size check runs.
  const MAX_BACKUP_EXPORT_BYTES = 64 * 1024 * 1024;
  const mimeType = String(resp.headers.get('Content-Type') || 'application/zip').trim() || 'application/zip';
  const fileName = parseContentDispositionFileName(resp, 'bitkey_backup.zip');
  let bytes: Uint8Array;
  try {
    bytes = await readResponseBytesWithProgress(resp, undefined, MAX_BACKUP_EXPORT_BYTES);
  } catch (error) {
    if (error instanceof Error && error.message === 'Download exceeds the maximum allowed size') {
      throw new Error(t('txt_backup_export_failed'));
    }
    throw error;
  }
  const skippedHeader = Number(resp.headers.get('X-Backup-Skipped-Pending-Attachments'));
  const skippedPendingAttachments = Number.isInteger(skippedHeader) && skippedHeader > 0
    ? skippedHeader : 0;
  const skippedInvalidHeader = Number(resp.headers.get('X-Backup-Skipped-Invalid-Attachments'));
  const skippedInvalidAttachments = Number.isInteger(skippedInvalidHeader) && skippedInvalidHeader > 0
    ? skippedInvalidHeader : 0;
  return { fileName, mimeType, bytes, skippedPendingAttachments, skippedInvalidAttachments };
}

export async function buildCompleteAdminBackupExport(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  includeAttachments: boolean = false,
  onProgress?: (event: BackupExportClientProgressEvent) => void | Promise<void>,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupExportPayload> {
  const payload = await exportAdminBackup(authedFetch, masterPasswordHash, includeAttachments, stepUp);
  // The server embeds attachment blobs into the archive before signing it, so
  // the browser saves the server bytes as-is. Re-zipping client-side would
  // invalidate the signature and the file-name checksum.
  await onProgress?.({
    operation: 'backup-export',
    source: 'local',
    step: 'export_client_save',
    fileName: payload.fileName,
    stageTitle: 'txt_backup_export_progress_save_title',
    stageDetail: 'txt_backup_export_progress_save_detail',
  });
  return payload;
}

export async function getAdminBackupSettings(authedFetch: AuthedFetch): Promise<AdminBackupSettings> {
  const resp = await authedFetch('/api/admin/backup/settings', { method: 'GET' });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_settings_load_failed')));
  const body = await parseJson<AdminBackupSettings>(resp);
  if (!Array.isArray(body?.destinations)) throw new Error(t('txt_backup_settings_invalid_response'));
  return body;
}

export async function saveAdminBackupSettings(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  settings: AdminBackupSettings,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupSettings> {
  const resp = await authedFetch('/api/admin/backup/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...settings, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_settings_save_failed')));
  const body = await parseJson<AdminBackupSettings>(resp);
  if (!Array.isArray(body?.destinations)) throw new Error(t('txt_backup_settings_invalid_response'));
  return body;
}

export interface BackupPublicKeyResponse {
  object: 'backup-public-key';
  keyId: string;
  json?: string;
  retired?: string;
  /** Remote schedules retirement turned off; they stay off until re-enabled. */
  disabledScheduleCount?: number;
  /** True when registration reactivated a previously retired key. */
  reactivated?: boolean;
}

export async function registerBackupPublicKey(
  authedFetch: AuthedFetch,
  publicKeyJson: string,
  masterPasswordHash?: string,
  userVerificationToken?: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<BackupPublicKeyResponse> {
  // Proof of possession is mandatory server-side: fetch a challenge
  // encrypted to the candidate key and answer it by decrypting locally
  // with the recovery private key. The private key and passphrase never
  // leave the browser.
  const pop = pendingRecoveryKeyPop;
  pendingRecoveryKeyPop = null;
  if (!pop || pop.publicKeyJson !== publicKeyJson) {
    throw new Error(
      'Recovery-key proof of possession is required: generate a key or import ' +
      'an existing recovery file in the recovery key panel and enter its passphrase to register it.'
    );
  }
  const challengeResp = await authedFetch('/api/admin/backup/public-key/challenge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ publicKeyJson, masterPasswordHash }),
  });
  if (!challengeResp.ok) {
    throw new Error(await parseErrorMessage(challengeResp, 'Backup public key challenge failed'));
  }
  const challenge = await parseJson<{ challengeId?: string; container?: string }>(challengeResp);
  if (!challenge?.challengeId || !challenge?.container) {
    throw new Error('Invalid backup public key challenge response');
  }
  const popResponse = await answerBackupKeyChallenge(
    pop.recoveryFileJson, pop.passphrase, challenge.container);
  const resp = await authedFetch('/api/admin/backup/public-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      publicKeyJson,
      masterPasswordHash,
      userVerificationToken,
      popChallengeId: challenge.challengeId,
      popResponse,
      ...stepUp,
    }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_recovery_key_register_failed')));
  const body = await parseJson<BackupPublicKeyResponse>(resp);
  if (!body || body.object !== 'backup-public-key') throw new Error('Invalid backup public key response');
  return body;
}

export async function retireBackupPublicKey(
  authedFetch: AuthedFetch,
  keyId: string,
  masterPasswordHash?: string,
  userVerificationToken?: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<BackupPublicKeyResponse> {
  const resp = await authedFetch('/api/admin/backup/public-key', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ keyId, masterPasswordHash, userVerificationToken, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_recovery_key_retire_failed')));
  const body = await parseJson<BackupPublicKeyResponse>(resp);
  if (!body || body.object !== 'backup-public-key') throw new Error('Invalid backup public key response');
  return body;
}

export async function exportBackupPublicKey(
  authedFetch: AuthedFetch
): Promise<BackupPublicKeyResponse> {
  const resp = await authedFetch('/api/admin/backup/public-key', { method: 'GET' });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Backup public key export failed'));
  const body = await parseJson<BackupPublicKeyResponse>(resp);
  if (!body || body.object !== 'backup-public-key') throw new Error('Invalid backup public key response');
  return body;
}

export interface BackupSignerPublicKeyResponse {
  object: 'backup-signer-key';
  keyId: string;
  /** base64url ML-DSA-87 public key, pinned locally for restore verification. */
  publicKey: string;
  alg?: string;
  /** SLH-DSA leg of the dual backup signature (null until first dual backup). */
  slhKeyId?: string | null;
  slhPublicKey?: string | null;
  slhAlg?: string;
}

export interface BackupSignerPinLegs {
  keyId: string;
  publicKey: string;
  slhKeyId?: string;
  slhPublicKey?: string;
}

export async function exportBackupSignerPublicKey(
  authedFetch: AuthedFetch
): Promise<BackupSignerPublicKeyResponse> {
  const resp = await authedFetch('/api/admin/backup/signer-public-key', { method: 'GET' });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_signer_key_export_failed')));
  const body = await parseJson<BackupSignerPublicKeyResponse>(resp);
  if (!body || body.object !== 'backup-signer-key') throw new Error('Invalid backup signer public key response');
  return body;
}

export interface BackupTrustedSignerKey {
  keyId: string;
  publicKey: string;
  createdAt: string;
}

export interface BackupSignerResetResponse {
  object: 'backup-signer-key';
  keyId: string;
  publicKey: string;
  alg?: string;
  previousKeyId: string | null;
  previousPublicKey: string | null;
  pinnedPreviousSigner: boolean;
  slhKeyId?: string;
  slhPublicKey?: string;
  slhAlg?: string;
  previousSlhKeyId?: string | null;
  previousSlhPublicKey?: string | null;
  pinnedPreviousSlhSigner?: boolean;
}

/**
 * Reset the Worker-held signer key after a sealing-secret rotation
 * (master password + step-up). Optionally pin the previous signer so
 * archives it signed still restore.
 */
export async function resetBackupSignerKey(
  authedFetch: AuthedFetch,
  verification: BackupUserVerificationPayload = {},
  pinPreviousSigner: boolean = false
): Promise<BackupSignerResetResponse> {
  const resp = await authedFetch('/api/admin/backup/signer-key/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...verification, pinPreviousSigner }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Backup signer key reset failed'));
  const body = await parseJson<BackupSignerResetResponse>(resp);
  if (!body || body.object !== 'backup-signer-key') throw new Error('Invalid backup signer key response');
  return body;
}

export async function listTrustedBackupSignerKeys(
  authedFetch: AuthedFetch
): Promise<BackupTrustedSignerKey[]> {
  const resp = await authedFetch('/api/admin/backup/trusted-signer-keys', { method: 'GET' });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Trusted signer key list failed'));
  const body = await parseJson<{ object: string; keys: BackupTrustedSignerKey[] }>(resp);
  if (!body || body.object !== 'backup-trusted-signer-keys' || !Array.isArray(body.keys)) {
    throw new Error('Invalid trusted signer key response');
  }
  return body.keys;
}

export async function addTrustedBackupSignerKey(
  authedFetch: AuthedFetch,
  legs: BackupSignerPinLegs,
  verification: BackupUserVerificationPayload = {}
): Promise<void> {
  const resp = await authedFetch('/api/admin/backup/trusted-signer-keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...legs, ...verification }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_signer_key_pin_failed')));
}

export async function removeTrustedBackupSignerKey(
  authedFetch: AuthedFetch,
  keyId: string,
  verification: BackupUserVerificationPayload = {}
): Promise<void> {
  const resp = await authedFetch('/api/admin/backup/trusted-signer-keys', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ keyId, ...verification }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_signer_key_unpin_failed')));
}

export async function runAdminBackupNow(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId?: string | null,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupRunResponse> {
  const resp = await authedFetch('/api/admin/backup/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(destinationId ? { destinationId, masterPasswordHash, ...stepUp } : { masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_run_failed')));
  const body = await parseJson<AdminBackupRunResponse>(resp);
  if (!body?.result || !body?.settings) throw new Error(t('txt_backup_remote_run_invalid_response'));
  return body;
}

export async function listRemoteBackups(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId: string,
  path: string = ''
): Promise<RemoteBackupBrowserResponse> {
  // POST with the master-password proof in the body: listing spends the
  // stored destination credentials, so the server refuses session-only
  // requests, and the credential must never ride in the URL.
  const resp = await authedFetch('/api/admin/backup/remote', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ destinationId, path, masterPasswordHash }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_load_failed')));
  const body = await parseJson<RemoteBackupBrowserResponse>(resp);
  if (!body?.items || typeof body.currentPath !== 'string' || !body.destinationId) throw new Error(t('txt_backup_remote_invalid_response'));
  return body;
}

export async function downloadRemoteBackup(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId: string,
  path: string,
  onProgress?: (percent: number | null) => void,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupExportPayload> {
  const resp = await authedFetch('/api/admin/backup/remote/download', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ destinationId, path, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_download_failed')));
  const mimeType = String(resp.headers.get('Content-Type') || 'application/zip').trim() || 'application/zip';
  const fileName = parseContentDispositionFileName(resp, 'nodewarden_remote_backup.zip');
  const bytes = await readResponseBytesWithProgress(resp, (progress) => onProgress?.(progress.percent));
  // Remote archives report skipped pending attachments through the
  // run's sizeWarnings at backup time; a later download has no
  // fresh count to surface here.
  return { fileName, mimeType, bytes, skippedPendingAttachments: 0, skippedInvalidAttachments: 0 };
}

export function extractBackupFileChecksumPrefix(fileName: string): string | null {
  const normalized = String(fileName || '').trim();
  const match = normalized.match(/_([0-9a-f]{5})\.zip$/i);
  return match ? match[1].toLowerCase() : null;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', toBufferSource(bytes));
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

const BACKUP_EXPORTED_AT_STALE_DAYS = 7;

function readLocalArchiveExportedAt(bytes: Uint8Array): {
  signedExportedAt: string | null;
  manifestExportedAt: string | null;
  encryptedV4: boolean;
  attachmentStorage: 'inline' | 'external';
  externalAttachmentCount: number;
  includesAttachments: boolean | null;
  skippedPendingAttachments: number | null;
  skippedInvalidAttachments: number | null;
  innerEncryption: string | null;
  archiveBoundsExceeded: boolean;
} {
  let signedExportedAt: string | null = null;
  let manifestExportedAt: string | null = null;
  let encryptedV4 = false;
  let attachmentStorage: 'inline' | 'external' = 'inline';
  let externalAttachmentCount = 0;
  let includesAttachments: boolean | null = null;
  let skippedPendingAttachments: number | null = null;
  let skippedInvalidAttachments: number | null = null;
  let innerEncryption: string | null = null;
  // deep2040: whole-archive precheck from the central directory
  // (the filter sees every entry before anything inflates): entry
  // count, duplicate names and cumulative sizes are bounded like
  // the server import, so a duplicate manifest/signature cannot
  // smuggle a fresher exportedAt past the stale check and a forged
  // archive cannot make the browser walk unbounded metadata.
  let archiveBoundsExceeded = false;
  try {
    const seenNames = new Set<string>();
    let entryCount = 0;
    let totalOriginalSize = 0;
    let totalCompressedSize = 0;
    const files = unzipSyncCapped(bytes, {
      filter: (file) => {
        entryCount += 1;
        totalOriginalSize += Number(file.originalSize) || 0;
        totalCompressedSize += Number(file.size) || 0;
        if (entryCount > 10_000 || seenNames.has(file.name)
          || totalOriginalSize > 64 * 1024 * 1024
          || totalCompressedSize > 64 * 1024 * 1024) {
          archiveBoundsExceeded = true;
          throw new Error('Backup archive exceeds restore bounds');
        }
        seenNames.add(file.name);
        if (file.name === 'db.enc') encryptedV4 = true;
        // Stored entries must declare size === originalSize, and the
        // compressed size is capped too (forged-header guard).
        if (file.compression === 0 && Number(file.size) !== Number(file.originalSize)) return false;
        // deep3120: a large vault's manifest (attachmentBlobs list)
        // legitimately exceeds 1 MiB; capping it there silently
        // dropped exportedAt/external counts and marked every such
        // backup stale. Manifest gets 16 MiB, signature stays 1 MiB.
        if (file.name === 'manifest.json') {
          return Number(file.originalSize) <= 16 * 1024 * 1024
            && Number(file.size) <= 16 * 1024 * 1024;
        }
        return file.name === 'signature.json'
          && Number(file.originalSize) <= 1024 * 1024
          && Number(file.size) <= 1024 * 1024;
      },
    });
    const decoder = new TextDecoder();
    if (files['manifest.json']) {
      const manifest = JSON.parse(decoder.decode(files['manifest.json'])) as {
        exportedAt?: unknown;
        attachmentStorage?: unknown;
        attachmentBlobs?: unknown;
        includes?: { attachments?: unknown } | null;
        skippedPendingAttachments?: unknown;
        skippedInvalidAttachments?: unknown;
        innerEncryption?: unknown;
      };
      const skippedCount = (value: unknown): number | null =>
        typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
          ? value : null;
      skippedPendingAttachments = skippedCount(manifest?.skippedPendingAttachments);
      skippedInvalidAttachments = skippedCount(manifest?.skippedInvalidAttachments);
      innerEncryption = typeof manifest?.innerEncryption === 'string'
        ? manifest.innerEncryption.slice(0, 64) : null;
      // deep49440 C1: only a real boolean counts; anything else
      // stays unknown (null), never guessed as included/excluded.
      if (typeof manifest?.includes?.attachments === 'boolean') {
        includesAttachments = manifest.includes.attachments;
      }
      // deep115440: mirror the server inspect rule — exportedAt
      // over 64 chars is treated as missing (the import path caps
      // it there, so confirming it could only fail later).
      if (typeof manifest?.exportedAt === 'string' && manifest.exportedAt.length <= 64
        && manifest.exportedAt.trim()) {
        manifestExportedAt = manifest.exportedAt.trim();
      }
      if (manifest?.attachmentStorage === 'external') {
        attachmentStorage = 'external';
        externalAttachmentCount = Array.isArray(manifest.attachmentBlobs) ? manifest.attachmentBlobs.length : 0;
      }
    }
    if (files['signature.json']) {
      const signature = JSON.parse(decoder.decode(files['signature.json'])) as {
        signedFields?: { exportedAt?: unknown };
      };
      const value = signature?.signedFields?.exportedAt;
      if (typeof value === 'string' && value.length <= 64 && value.trim()) {
        signedExportedAt = value.trim();
      }
    }
  } catch {
    // Unreadable archive: exportedAt stays null and stale, never guessed.
    if (archiveBoundsExceeded) {
      return {
        signedExportedAt: null, manifestExportedAt: null, encryptedV4,
        attachmentStorage, externalAttachmentCount, includesAttachments,
        skippedPendingAttachments, skippedInvalidAttachments, innerEncryption,
        archiveBoundsExceeded,
      };
    }
  }
  return { signedExportedAt, manifestExportedAt, encryptedV4, attachmentStorage, externalAttachmentCount, includesAttachments, skippedPendingAttachments, skippedInvalidAttachments, innerEncryption, archiveBoundsExceeded };
}

export async function verifyBackupFileIntegrity(bytes: Uint8Array, fileName: string): Promise<BackupFileIntegrityCheckResult> {
  const expectedPrefix = extractBackupFileChecksumPrefix(fileName);
  const actualHash = await sha256Hex(bytes);
  const actualPrefix = actualHash.slice(0, BACKUP_FILE_HASH_PREFIX_LENGTH);
  const { signedExportedAt, manifestExportedAt, encryptedV4, attachmentStorage, externalAttachmentCount, includesAttachments, skippedPendingAttachments, skippedInvalidAttachments, innerEncryption, archiveBoundsExceeded } = readLocalArchiveExportedAt(bytes);
  if (archiveBoundsExceeded) {
    throw new Error(t('txt_backup_archive_bounds_exceeded'));
  }
  if (encryptedV4) {
    // Fail here, before any password/step-up prompt: importing this file
    // server-side can only fail. The V4 flow is local decrypt first.
    throw new Error(ENCRYPTED_V4_RESTORE_GUIDANCE);
  }
  const exportedAt = signedExportedAt || manifestExportedAt;
  const parsed = exportedAt ? Date.parse(exportedAt) : Number.NaN;
  const ageMs = Number.isFinite(parsed) ? Date.now() - parsed : null;
  const exportedAtAgeDays = ageMs === null ? null : Math.floor(ageMs / (24 * 60 * 60 * 1000));
  return {
    hasChecksumPrefix: !!expectedPrefix,
    expectedPrefix,
    actualPrefix,
    matches: !expectedPrefix || expectedPrefix === actualPrefix,
    exportedAt,
    signedExportedAt,
    manifestExportedAt,
    exportedAtAgeDays,
    exportedAtStale: ageMs === null
      || (exportedAtAgeDays ?? 0) > BACKUP_EXPORTED_AT_STALE_DAYS
      || ageMs < -24 * 60 * 60 * 1000,
    encryptedV4,
    serverRestorable: !encryptedV4,
    attachmentStorage,
    externalAttachmentCount,
    includesAttachments,
    skippedPendingAttachments,
    skippedInvalidAttachments,
    innerEncryption,
  };
}

export async function deleteRemoteBackup(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId: string,
  path: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<void> {
  const resp = await authedFetch('/api/admin/backup/remote/file', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ destinationId, path, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_delete_failed')));
}

export async function inspectRemoteBackupIntegrity(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId: string,
  path: string
): Promise<RemoteBackupIntegrityResponse> {
  const resp = await authedFetch('/api/admin/backup/remote/integrity', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ destinationId, path, masterPasswordHash }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_download_failed')));
  const body = await parseJson<RemoteBackupIntegrityResponse>(resp);
  if (!body?.integrity || !body?.fileName) throw new Error(t('txt_backup_remote_invalid_response'));
  if (body.integrity.encryptedV4) {
    // Our own remote backups are V4: stop the restore flow here, before
    // the exportedAt confirmation and before any step-up proof or daily
    // restore quota is consumed on a restore that cannot succeed.
    throw new Error(ENCRYPTED_V4_RESTORE_GUIDANCE);
  }
  return body;
}

export async function restoreRemoteBackup(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  destinationId: string,
  path: string,
  replaceExisting: boolean = false,
  allowChecksumMismatch: boolean = false,
  stepUp: TwoFactorStepUpProof = {}
): Promise<AdminBackupImportResponse> {
  const confirmedExportedAt = takePendingRestoreConfirmation(path);
  const resp = await authedFetch('/api/admin/backup/remote/restore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      destinationId, path, replaceExisting, allowChecksumMismatch,
      confirmedExportedAt, masterPasswordHash, ...stepUp,
    }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_remote_restore_failed')));
  const body = await parseJson<AdminBackupImportResponse>(resp);
  if (!body?.imported) throw new Error(t('txt_backup_remote_restore_invalid_response'));
  return body;
}

export async function importAdminBackup(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  file: File,
  replaceExisting: boolean = false,
  allowChecksumMismatch: boolean = false,
  stepUp: TwoFactorStepUpProof = {},
  externalDestinationId?: string | null
): Promise<AdminBackupImportResponse> {
  const formData = new FormData();
  formData.set('file', file, file.name || 'bitkey_backup.zip');
  if (externalDestinationId) {
    // External-attachment archive: the server fetches and
    // hash-verifies the blobs from this destination during import.
    formData.set('externalDestinationId', externalDestinationId);
  }
  if (replaceExisting) {
    formData.set('replaceExisting', '1');
  }
  if (allowChecksumMismatch) {
    formData.set('allowChecksumMismatch', '1');
  }
  const confirmedExportedAt = takePendingRestoreConfirmation(file.name || '');
  if (confirmedExportedAt) {
    formData.set('confirmedExportedAt', confirmedExportedAt);
  }

  // Verification proof rides in headers, not the multipart form, so the
  // server can check master password + step-up before buffering/parsing
  // the archive body.
  const headers: Record<string, string> = {
    'X-NodeWarden-Master-Password-Hash': masterPasswordHash,
  };
  if (stepUp.currentTotpToken) headers['X-NodeWarden-Current-Totp-Token'] = stepUp.currentTotpToken;
  if (stepUp.recoveryCode) headers['X-NodeWarden-Recovery-Code'] = stepUp.recoveryCode;

  const resp = await authedFetch('/api/admin/backup/import', {
    method: 'POST',
    headers,
    body: formData,
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, t('txt_backup_import_failed')));

  const body = await parseJson<AdminBackupImportResponse>(resp);
  if (!body?.imported) throw new Error(t('txt_backup_import_invalid_response'));
  return body;
}
