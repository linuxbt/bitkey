import { zipSync, type UnzipFileInfo } from 'fflate';
import { unzipSyncCapped } from '../../shared/zip-capped';
import { sha256 } from '@noble/hashes/sha2.js';
import type { Env } from '../types';
import { validateBackupFileQuota } from './storage-quota';
import { APP_VERSION } from '../../shared/app-version';
import { validateKdfConfig } from '../../shared/kdf';
import { assertManifestAttachmentBlobsShape } from '../../shared/backup-schema';
export { assertManifestAttachmentBlobsShape } from '../../shared/backup-schema';
import { readAccountSignatures } from '../../shared/account-signatures';
import { BACKUP_SETTINGS_CONFIG_KEY, isBackupConfigKey } from './backup-config';
import {
  MAX_BACKUP_DB_ENC_BYTES,
  MAX_BACKUP_DB_JSON_BYTES,
  encryptBackupV4Database,
  getActiveBackupPublicKey,
  readExistingSlhSignerPublicKey,
  listTrustedBackupSignerKeys,
  readExistingSignerPublicKey,
  assertPlaintextRestoreSignature,
} from './backup-v4';

// Re-exported for existing importers/tests; the definitions live in
// backup-v4.ts so the offline recovery CLI shares the exact same caps.
export { MAX_BACKUP_DB_ENC_BYTES, MAX_BACKUP_DB_JSON_BYTES, backupV4ContainerOverheadBytes } from './backup-v4';
import { buildAttachmentsDigestInput, type BackupSignature } from '../crypto/backup-signing';
import {
  BACKUP_INNER_ENCRYPTION_ID,
  BACKUP_INNER_LOW_ENTROPY_WARNING,
  assertBackupInnerKeyValid,
  backupInnerEncryptionConfigured,
  backupInnerKeyLowEntropy,
  decryptBackupInner,
  encryptBackupInner,
} from './backup-inner-crypto';
import { openAccountSecret } from './account-secret-crypto';
import {
  getAttachmentObjectKey,
  getBlobObject,
  getBlobStorageKind,
} from './blob-store';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { updateRevisionDate } from './storage-revision-repo';
import {
  ATTACHMENT_UPLOAD_CLAIMED,
  ATTACHMENT_UPLOAD_COMPLETED,
  PENDING_ATTACHMENT_TTL_MS,
  cleanupExpiredPendingAttachments,
  completeClaimedAttachmentUpload,
  deleteExpiredClaimedAttachment,
} from './storage-attachment-repo';

// CONTRACT:
// This file defines the exported instance-backup archive shape. Keep it in lock
// step with src/services/backup-import.ts and webapp/src/lib/api/backup.ts.
//
// WHEN CHANGING THIS:
// - Add persistent tables to BackupPayload, export SQL, manifest tableCounts,
//   and validateBackupPayloadContents().
// - Keep secrets and transient runtime rows sanitized before writing db.json.
// - Runtime authentication state (devices, sessions, auth requests, remembered
//   2FA devices, and one-time tokens) must never enter an instance backup.
// - users.api_key is intentionally not exported.
// - users.user_key_id is not exported; clients backfill it again after a restore.
// - backup.settings.v1 is never exported: provider credentials stay on this
//   instance and are re-entered manually after a restore.
// - Account passkey rows include the ML-KEM hybrid columns
//   (mlkem_public_key, mlkem_encrypted_private_key,
//   mlkem_encrypted_user_key); without them a restored passkey loses its
//   post-quantum unlock path.
// - Attachments still upload_pending (metadata created, bytes never
//   claimed) are skipped with a warning instead of failing the export on
//   their missing blob; expired pending rows are cleaned up first.
//   Claimed rows (upload_pending = 2, claim won but blob write unconfirmed)
//   are reconciled against the blob store: blob present at the declared
//   size promotes the row to completed and exports it, blob missing skips
//   it like pending and deletes it once the claim outlives the TTL. A
//   process death between claim and blob write therefore cannot poison
//   the export with a completed row that has no file.
// - The eight export tables are read in one D1 batch (single transaction),
//   so the archive is a consistent snapshot instead of eight reads that
//   concurrent writes can tear apart (e.g. an attachment whose cipher was
//   deleted between the two reads).
type SqlRow = Record<string, string | number | null>;

const BACKUP_FORMAT_VERSION = 4;
const BACKUP_FILE_HASH_PREFIX_LENGTH = 5;
// Worker-side backup export must stay well below Cloudflare CPU limits.
// Prefer store-only ZIP entries over heavier compression to keep exports reliable.
const BACKUP_TEXT_COMPRESSION_LEVEL = 0;
const BACKUP_JSON_INDENT = 2;
export const MAX_BACKUP_ARCHIVE_BYTES = 64 * 1024 * 1024;
const MAX_BACKUP_ARCHIVE_ENTRY_COUNT = 10_000;
const MAX_BACKUP_EXTRACTED_BYTES = 64 * 1024 * 1024;
// MAX_BACKUP_DB_JSON_BYTES / MAX_BACKUP_DB_ENC_BYTES are defined in
// backup-v4.ts (shared with the recovery CLI) and imported above.
const MAX_BACKUP_PATH_SEGMENT_LENGTH = 128;
// deep4320: single-entry caps for the two JSON entries, enforced in the
// full-archive unzip filter too (selective reads already capped them).
export const MAX_BACKUP_MANIFEST_BYTES = 16 * 1024 * 1024;
export const MAX_BACKUP_SIGNATURE_BYTES = 1024 * 1024;

export interface BackupManifest {
  formatVersion: 4;
  exportedAt: string;
  appVersion: string;
  storageKind: 'r2' | 'kv' | null;
  tableCounts: Record<string, number>;
  includes: {
    attachments: boolean;
  };
  blobSummary: {
    attachmentFiles: number;
    totalBytes: number;
    largestObjectBytes: number;
  };
  attachmentBlobs?: BackupManifestAttachmentBlob[];
  /**
   * Where attachment bytes live: 'inline' inside this archive, or
   * 'external' as separate blobs on the backup destination (used when
   * the attachment total exceeds the inline archive cap). Absent on
   * archives exported before this field existed; those are inline.
   * An 'external' archive alone is NOT self-contained.
   */
  attachmentStorage?: 'inline' | 'external';
  /** Attachment rows skipped because their upload never completed. */
  skippedPendingAttachments?: number;
  /**
   * deep31440: completed/claimed rows skipped because their id or
   * blob segment is invalid (not a pending upload). Absent on
   * archives exported before the split; those folded this count
   * into skippedPendingAttachments.
   */
  skippedInvalidAttachments?: number;
  /**
   * Inner encryption layer inside the outer V4 container:
   * 'xaes-256-gcm-v1' when db.json was encrypted under
   * BACKUP_ENCRYPTION_KEY before the V4 layer, so a restore uploads
   * only inner ciphertext (db.inner). Absent on single-layer archives.
   */
  innerEncryption?: string;
  /** Export-time warnings, e.g. archive size approaching the restore limit. */
  sizeWarnings?: string[];
}

export interface BackupManifestAttachmentBlob {
  cipherId: string;
  attachmentId: string;
  blobName: string;
  sizeBytes: number;
  /** SHA-256 of the external blob bytes, bound by the archive signature. */
  sha256Hex?: string;
}

export interface BackupPayload {
  manifest: BackupManifest;
  db: {
    config: SqlRow[];
    users: SqlRow[];
    domain_settings: SqlRow[];
    user_revisions: SqlRow[];
    folders: SqlRow[];
    ciphers: SqlRow[];
    attachments: SqlRow[];
    webauthn_credentials?: SqlRow[];
  };
}

export interface BackupArchiveBundle {
  bytes: Uint8Array;
  fileName: string;
  manifest: BackupManifest;
  /** Recovery public key id this archive was encrypted to. */
  keyId: string;
  /** Signer key id that signed this archive. */
  signerKeyId: string;
  /** SLH-DSA signer key id (dual signature second leg). */
  slhSignerKeyId: string;
}

export interface BackupFileIntegrityCheckResult {
  hasChecksumPrefix: boolean;
  expectedPrefix: string | null;
  actualPrefix: string;
  matches: boolean;
  /**
   * Archive export time the restore confirmation must echo back. The
   * signed value wins; the unsigned manifest value is reported separately
   * so a mismatch is visible instead of silently trusted.
   */
  exportedAt: string | null;
  signedExportedAt: string | null;
  manifestExportedAt: string | null;
  /** Whole days between exportedAt and now; null when unknown/invalid. */
  exportedAtAgeDays: number | null;
  /**
   * True when the archive is old (or its export time is missing, invalid,
   * or in the future): restoring it rolls the instance back, so the UI
   * must warn explicitly and the user must confirm the exact timestamp.
   */
  exportedAtStale: boolean;
  /**
   * True when the archive carries the V4-encrypted database (db.enc):
   * it is encrypted to the user's recovery public key and the server
   * holds no private key, so a server-side restore can never succeed.
   * The UI must route these to the download + local-decrypt flow instead
   * of burning step-up proof and restore quota on a doomed restore.
   */
  encryptedV4: boolean;
  /** False exactly when encryptedV4: only plaintext archives restore server-side. */
  serverRestorable: boolean;
}

/** Guidance shown instead of attempting a server-side V4 restore. */
export const ENCRYPTED_V4_RESTORE_GUIDANCE =
  'Encrypted Backup V4 archives cannot be restored by the server: it holds no recovery private key. ' +
  'Download the archive, decrypt it locally with the Bitkey recovery CLI and your recovery file, ' +
  'then import the resulting restore archive (with BACKUP_ENCRYPTION_KEY set it carries only inner ' +
  'ciphertext, db.inner, and the server decrypts that layer in memory; without it the archive is ' +
  'plaintext). If the archive stores attachments as external ' +
  'blobs on the backup destination (attachmentStorage: external), either merge the downloaded ' +
  'attachments/ blobs with the CLI (--external-blobs-dir) or import the decrypted archive with that ' +
  'destination selected so the server fetches and hash-verifies the external blobs; the archive alone ' +
  'does not contain the attachment bytes.';

export const EXTERNAL_ATTACHMENT_RESTORE_GUIDANCE =
  'This backup archive stores attachment bytes as external blobs on the backup destination; ' +
  'the archive alone does not contain them and importing it by itself would lose the attachments. ' +
  'Restore by importing the decrypted archive with the backup destination selected (the server ' +
  'fetches and hash-verifies each external blob), or merge the blobs downloaded from the ' +
  'destination into the archive with the recovery CLI (--external-blobs-dir) and import the merged archive.';

/** Archives older than this get an explicit stale-archive warning. */
export const BACKUP_EXPORTED_AT_STALE_DAYS = 7;

export interface BuildBackupArchiveOptions {
  includeAttachments?: boolean;
  /**
   * Remote-destination runs sync attachment blobs externally, so they
   * may switch to external-only storage when the attachment total
   * exceeds the inline archive cap instead of failing. Local download
   * exports must not set this: the downloaded archive has to stay
   * self-contained, so oversized exports fail with guidance instead.
   */
  externalAttachmentsWhenOversized?: boolean;
  progress?: BackupArchiveBuildProgressReporter;
  timeZone?: string;
  /**
   * Delegate the dual signing to the BackupTransferRunner Durable
   * Object (slh-dual): SLH-DSA signing costs ~250ms CPU, over the
   * free-plan ordinary-Worker 10ms budget but trivial inside a DO
   * (30s/request). Worker-context callers (local export) MUST set
   * this; callers already inside the DO sign inline.
   */
  signInDurableObject?: boolean;
}

export interface ParseBackupArchiveOptions {
  allowExternalAttachmentBlobs?: boolean;
}

export interface BackupArchiveBuildProgressEvent {
  step: string;
  fileName?: string;
  stageTitle: string;
  stageDetail: string;
  includeAttachments: boolean;
}

export type BackupArchiveBuildProgressReporter = (event: BackupArchiveBuildProgressEvent) => Promise<void>;

/**
 * Read every export table in a single D1 batch. D1 executes a batch as one
 * transaction, so all statements observe the same snapshot; separate
 * queries could interleave with concurrent writes and produce a torn
 * archive (rows referencing parents that no longer exist, or vice versa).
 */
async function queryExportSnapshot(db: D1Database, statements: string[]): Promise<SqlRow[][]> {
  const results = await db.batch<SqlRow>(statements.map((sql) => db.prepare(sql)));
  return results.map((result) => (result.results || []).map((row) => ({ ...row })));
}

function sanitizeConfigRowsForExport(rows: SqlRow[]): SqlRow[] {
  const sanitized: SqlRow[] = [];
  for (const row of rows) {
    const key = String(row.key || '').trim();
    if (!isBackupConfigKey(key)) continue;

    // Backup settings (provider credentials) never leave the instance.
    if (key === BACKUP_SETTINGS_CONFIG_KEY) continue;

    sanitized.push({ ...row });
  }
  return sanitized;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Hash a blob body incrementally without buffering it: external-only
 * archives may reference a single 100 MiB attachment, which must never
 * be loaded whole just to fill in the manifest hash.
 */
async function sha256HexOfStream(
  body: ReadableStream | null,
  expectedBytes: number
): Promise<string> {
  if (!body) {
    if (expectedBytes === 0) return sha256Hex(new Uint8Array());
    throw new Error('Backup attachment blob body is missing');
  }
  const hash = sha256.create();
  const reader = body.getReader();
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > expectedBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error('Backup attachment size does not match metadata');
    }
    hash.update(value);
  }
  if (total !== expectedBytes) {
    throw new Error('Backup attachment size does not match metadata');
  }
  return Array.from(hash.digest()).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Collect an inline attachment body with the declared size as a hard
 * cap (deep13440): buffering via Response.arrayBuffer() first and
 * checking the length afterwards let a blob whose stored bytes far
 * exceed its metadata row exhaust Worker memory before the mismatch
 * was noticed. The stream is cancelled as soon as it passes the cap.
 */
async function readBlobBytesWithLimit(
  body: ReadableStream | null,
  expectedBytes: number
): Promise<Uint8Array> {
  if (!body) {
    if (expectedBytes === 0) return new Uint8Array();
    throw new Error('Backup attachment size does not match metadata');
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > expectedBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error('Backup attachment size does not match metadata');
    }
    chunks.push(value);
  }
  if (total !== expectedBytes) {
    throw new Error('Backup attachment size does not match metadata');
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

function getDateParts(date: Date, timeZone: string): string {
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const parts = formatter.formatToParts(date);
  const pick = (type: string): string => parts.find((part) => part.type === type)?.value || '';
  return `${pick('year')}${pick('month')}${pick('day')}_${pick('hour')}${pick('minute')}${pick('second')}`;
}

function buildBackupFileNameInTimeZone(
  date: Date = new Date(),
  checksumPrefix: string | null = null,
  timeZone: string = 'UTC'
): string {
  const parts = getDateParts(date, timeZone);
  // closeout P1-9: second-resolution timestamp + 5-hex checksum
  // prefix collided for two backups in the same second (same
  // content prefix, or a 20-bit prefix birthday), and the later
  // upload silently overwrote the earlier archive on the
  // destination. A random segment sits BEFORE the checksum
  // suffix so extractBackupFileChecksumPrefix and the filename
  // recency parser keep matching unchanged.
  const random = Array.from(crypto.getRandomValues(new Uint8Array(6)),
    (byte) => byte.toString(16).padStart(2, '0')).join('');
  const suffix = checksumPrefix ? `_${checksumPrefix}` : '';
  return `bitkey_backup_${parts}_${random}${suffix}.zip`;
}

export function extractBackupFileChecksumPrefix(fileName: string): string | null {
  const normalized = String(fileName || '').trim();
  const match = normalized.match(/_([0-9a-f]{5})\.zip$/i);
  return match ? match[1].toLowerCase() : null;
}

/**
 * Validate one central-directory entry's declared sizes. A stored
 * (uncompressed, method 0) entry must declare compressed size equal to
 * its original size; a mismatch is a forged header that would let the
 * inflated bytes exceed every cap computed from originalSize. Returns
 * both sizes so callers can charge the compressed total against the
 * same cap as the uncompressed total.
 */
export function validateZipEntrySizes(
  file: UnzipFileInfo,
  label: string
): { originalSize: number; compressedSize: number } {
  const originalSize = Number(file.originalSize);
  const compressedSize = Number(file.size);
  if (!Number.isFinite(originalSize) || originalSize < 0
    || !Number.isFinite(compressedSize) || compressedSize < 0) {
    throw new Error(`${label} contains an invalid file size: ${file.name}`);
  }
  if (file.compression === 0 && compressedSize !== originalSize) {
    throw new Error(`${label} contains a stored entry with mismatched sizes: ${file.name}`);
  }
  return { originalSize, compressedSize };
}

/**
 * Guarded selective unzip (deep600 #15). The filter runs per
 * central-directory entry BEFORE that entry is inflated, so rejecting
 * here bounds CPU: duplicate entry names are refused outright (a ZIP
 * repeating manifest.json thousands of times used to inflate every
 * copy — each individually under the per-entry cap — taking ~20s from
 * a ~2MB file), the entry count and the total declared uncompressed
 * size are capped, and only `wanted` entries within their per-entry
 * cap are inflated at all. unzipSyncCapped additionally aborts an
 * accepted entry whose actual expansion exceeds its declared size,
 * so a forged central directory cannot burn inflate CPU past the
 * caps computed here. Throws on any violation (fail closed);
 * callers that treat unreadable archives as untrusted catch it.
 */
export function unzipBackupArchiveEntries(
  bytes: Uint8Array,
  wanted: Record<string, number>,
  onEntry?: (name: string) => void
): Record<string, Uint8Array> {
  const seen = new Set<string>();
  let entryCount = 0;
  let totalDeclaredBytes = 0;
  let totalCompressedBytes = 0;
  let totalInflatedBytes = 0;
  const inflatedCap = Object.values(wanted).reduce((sum, cap) => sum + cap, 0);
  return unzipSyncCapped(bytes, {
    filter: (file) => {
      entryCount += 1;
      if (entryCount > MAX_BACKUP_ARCHIVE_ENTRY_COUNT) {
        throw new Error('Backup archive contains too many files');
      }
      if (!file.name || file.name.length > 512) {
        throw new Error('Backup archive contains an invalid file name');
      }
      if (seen.has(file.name)) {
        throw new Error(`Backup archive contains a duplicate file: ${file.name}`);
      }
      seen.add(file.name);
      const { originalSize, compressedSize } = validateZipEntrySizes(file, 'Backup archive');
      totalDeclaredBytes += originalSize;
      totalCompressedBytes += compressedSize;
      if (totalDeclaredBytes > MAX_BACKUP_EXTRACTED_BYTES
        || totalCompressedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
        throw new Error('Backup archive expands beyond the current restore limit');
      }
      onEntry?.(file.name);
      // deep5040: own-property only — '__proto__'/'constructor' entry
      // names must not resolve through the prototype chain and get
      // inflated as if wanted.
      const cap = Object.prototype.hasOwnProperty.call(wanted, file.name)
        ? wanted[file.name] : undefined;
      if (cap === undefined || originalSize > cap) return false;
      totalInflatedBytes += originalSize;
      if (totalInflatedBytes > inflatedCap) {
        throw new Error('Backup archive expands beyond the current restore limit');
      }
      return true;
    },
  });
}

/**
 * Inline attachments/* entries (name + SHA-256) of an archive, for
 * the registry rebuild's legacy-inline attachmentsHash candidate.
 * Same caps as unzipBackupArchiveEntries: duplicate names refused,
 * entry count and total declared/inflated bytes bounded, only
 * attachments/* entries inflated.
 */
export async function inlineBackupAttachmentEntries(
  bytes: Uint8Array
): Promise<Array<{ name: string; sha256Hex: string }>> {
  const seen = new Set<string>();
  let entryCount = 0;
  let totalDeclaredBytes = 0;
  let totalCompressedBytes = 0;
  let totalInflatedBytes = 0;
  const files = unzipSyncCapped(bytes, {
    filter: (file) => {
      entryCount += 1;
      if (entryCount > MAX_BACKUP_ARCHIVE_ENTRY_COUNT) {
        throw new Error('Backup archive contains too many files');
      }
      if (!file.name || file.name.length > 512) {
        throw new Error('Backup archive contains an invalid file name');
      }
      if (seen.has(file.name)) {
        throw new Error(`Backup archive contains a duplicate file: ${file.name}`);
      }
      seen.add(file.name);
      const { originalSize, compressedSize } = validateZipEntrySizes(file, 'Backup archive');
      totalDeclaredBytes += originalSize;
      totalCompressedBytes += compressedSize;
      if (totalDeclaredBytes > MAX_BACKUP_EXTRACTED_BYTES
        || totalCompressedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
        throw new Error('Backup archive expands beyond the current restore limit');
      }
      if (!file.name.startsWith('attachments/')) return false;
      totalInflatedBytes += originalSize;
      if (totalInflatedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
        throw new Error('Backup archive expands beyond the current restore limit');
      }
      return true;
    },
  });
  const entries: Array<{ name: string; sha256Hex: string }> = [];
  for (const [name, entryBytes] of Object.entries(files)) {
    entries.push({ name, sha256Hex: await sha256Hex(entryBytes) });
  }
  return entries;
}


// deep1440: duplicate top-level keys in manifest.json are refused
// (JSON.parse would silently keep the last), and exportedAt is
// length-capped. Unknown fields stay tolerated for legacy archives.
export function assertManifestShape(manifestBytes: Uint8Array, manifest: unknown): void {
  const text = new TextDecoder().decode(manifestBytes);
  const seen = new Set<string>();
  let depth = 0;
  let inString = false;
  let escaped = false;
  let stringStart = -1;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') {
        inString = false;
        if (depth === 1 && stringStart >= 0) {
          let j = i + 1;
          while (j < text.length && /\s/.test(text[j])) j += 1;
          if (text[j] === ':') {
            // deep1800: compare the JSON-decoded key, so an escaped
            // spelling ("\u0065xportedAt") cannot duplicate a plain one.
            let key = text.slice(stringStart + 1, i);
            try { key = JSON.parse(text.slice(stringStart, i + 1)) as string; } catch { /* raw */ }
            if (seen.has(key)) throw new Error('Backup archive manifest has duplicate keys');
            seen.add(key);
          }
        }
        stringStart = -1;
      }
      continue;
    }
    if (char === '"') { inString = true; stringStart = i; }
    else if (char === '{' || char === '[') depth += 1;
    else if (char === '}' || char === ']') depth -= 1;
  }
  const exportedAt = (manifest as { exportedAt?: unknown } | null)?.exportedAt;
  if (exportedAt !== undefined
    && (typeof exportedAt !== 'string' || exportedAt.length > 64)) {
    throw new Error('Backup archive manifest exportedAt is invalid');
  }
  assertManifestAttachmentBlobsShape(manifest);
}


/**
 * Raw central-directory scan for a db.enc entry name (deep19440).
 * The guarded unzip below throws on the first duplicate/oversized
 * entry in central-directory order, so a V4 archive whose duplicate
 * entry precedes db.enc never reached the onEntry callback and was
 * misdetected as a plaintext archive (burning step-up/quota before
 * the import rejected it). This scan reads only entry names from
 * the central directory — nothing is inflated — and is used only
 * when the guarded unzip failed, so the deflate path is untouched.
 * Any structural anomaly returns false (the archive stays
 * untrusted/stale via the caller's catch path either way).
 */
function archiveCentralDirectoryHasDbEnc(bytes: Uint8Array): boolean {
  try {
    if (bytes.byteLength < 22) return false;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // End of central directory: last 22 bytes plus an optional
    // comment of up to 64KiB. Scan backwards for its signature and
    // require the comment length to land exactly on EOF.
    const scanFloor = Math.max(0, bytes.byteLength - 22 - 0xffff);
    let eocd = -1;
    for (let i = bytes.byteLength - 22; i >= scanFloor; i -= 1) {
      if (view.getUint32(i, true) === 0x06054b50
        && i + 22 + view.getUint16(i + 20, true) === bytes.byteLength) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) return false;
    const entryCount = view.getUint16(eocd + 10, true);
    const directorySize = view.getUint32(eocd + 12, true);
    const directoryOffset = view.getUint32(eocd + 16, true);
    // ZIP64 sentinel values are not produced by our exporter; a
    // forged archive using them stays undetected here and is still
    // rejected by the guarded unzip / import path.
    if (entryCount === 0xffff || directorySize === 0xffffffff
      || directoryOffset === 0xffffffff) return false;
    if (directoryOffset + directorySize > eocd) return false;
    const decoder = new TextDecoder();
    let offset = directoryOffset;
    const directoryEnd = directoryOffset + directorySize;
    for (let entry = 0; entry < entryCount; entry += 1) {
      if (offset + 46 > directoryEnd) return false;
      if (view.getUint32(offset, true) !== 0x02014b50) return false;
      const nameLength = view.getUint16(offset + 28, true);
      const extraLength = view.getUint16(offset + 30, true);
      const commentLength = view.getUint16(offset + 32, true);
      const nameStart = offset + 46;
      const nameEnd = nameStart + nameLength;
      if (nameEnd + extraLength + commentLength > directoryEnd) return false;
      if (decoder.decode(bytes.subarray(nameStart, nameEnd)) === 'db.enc') return true;
      offset = nameEnd + extraLength + commentLength;
    }
    return false;
  } catch {
    return false;
  }
}

function readArchiveExportedAt(bytes: Uint8Array): {
  signedExportedAt: string | null;
  manifestExportedAt: string | null;
  encryptedV4: boolean;
} {
  let signedExportedAt: string | null = null;
  let manifestExportedAt: string | null = null;
  let encryptedV4 = false;
  try {
    // Only the two small JSON entries are inflated; attachment/db entries
    // are skipped by the filter so inspection stays cheap on big archives.
    // The filter still sees every entry name, which is how a V4 archive
    // (db.enc instead of db.json) is detected without inflating it.
    // Duplicate/oversized entry sets throw (deep600 #15) and land in
    // the catch below: exportedAt stays null, stale=true.
    const files = unzipBackupArchiveEntries(
      bytes,
      { 'manifest.json': MAX_BACKUP_MANIFEST_BYTES, 'signature.json': MAX_BACKUP_SIGNATURE_BYTES },
      (name) => { if (name === 'db.enc') encryptedV4 = true; }
    );
    const decoder = new TextDecoder();
    // deep115440: assertManifestShape caps exportedAt at 64 chars
    // on the import path, so a longer value can never restore.
    // Inspect treats it as missing (null + stale) instead of
    // showing/confirming a timestamp the restore then rejects
    // after step-up/quota. Same rule in webapp backup.ts.
    const boundedExportedAt = (value: unknown): string | null =>
      typeof value === 'string' && value.length <= 64 && value.trim()
        ? value.trim()
        : null;
    if (files['manifest.json']) {
      const manifest = JSON.parse(decoder.decode(files['manifest.json'])) as { exportedAt?: unknown };
      manifestExportedAt = boundedExportedAt(manifest?.exportedAt);
    }
    if (files['signature.json']) {
      const signature = JSON.parse(decoder.decode(files['signature.json'])) as {
        signedFields?: { exportedAt?: unknown };
      };
      signedExportedAt = boundedExportedAt(signature?.signedFields?.exportedAt);
    }
  } catch {
    // Not a readable archive: exportedAt stays null and stale=true so the
    // confirmation flow treats it as untrusted instead of guessing.
    // deep19440: the throw may have happened before the db.enc entry
    // was reached (duplicate/oversized entry earlier in central-
    // directory order); fall back to the raw name scan so a V4
    // archive is still detected and refused before quota/step-up.
    if (!encryptedV4) encryptedV4 = archiveCentralDirectoryHasDbEnc(bytes);
  }
  return { signedExportedAt, manifestExportedAt, encryptedV4 };
}

/**
 * True when the archive is a V4-encrypted backup (db.enc payload). Such
 * archives are end-to-end encrypted to the recovery key; the server can
 * never restore them, so callers check this before consuming step-up
 * proof or restore quota.
 */
export function isEncryptedV4BackupArchive(bytes: Uint8Array): boolean {
  return readArchiveExportedAt(bytes).encryptedV4;
}

/**
 * Read only manifest.json from an archive (works for V4 archives too:
 * the manifest is plaintext). Returns null when unreadable. Used to
 * surface external-attachment storage before a restore is attempted.
 */
export function readBackupArchiveManifest(bytes: Uint8Array): BackupManifest | null {
  try {
    const files = unzipBackupArchiveEntries(bytes, { 'manifest.json': MAX_BACKUP_MANIFEST_BYTES });
    if (!files['manifest.json']) return null;
    const parsed = JSON.parse(new TextDecoder().decode(files['manifest.json'])) as unknown;
    // deep115440: inspect-time read of an untrusted manifest — a
    // non-object manifest is unreadable, and a malformed
    // attachmentBlobs (non-array, or null/scalar entries) degrades
    // to the well-formed entries instead of throwing in the
    // inspect handler and 409-ing the whole inspection. The
    // restore/import parse still rejects the shape authoritatively
    // (assertManifestAttachmentBlobsShape); this only keeps the
    // advisory counts computable.
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const manifest = parsed as BackupManifest;
    if (manifest.attachmentBlobs !== undefined) {
      manifest.attachmentBlobs = Array.isArray(manifest.attachmentBlobs)
        ? manifest.attachmentBlobs.filter(
          (blob) => !!blob && typeof blob === 'object' && !Array.isArray(blob))
        : [];
    }
    return manifest;
  } catch {
    return null;
  }
}

export function describeBackupExportedAt(
  signedExportedAt: string | null,
  manifestExportedAt: string | null,
  now: Date = new Date()
): Pick<BackupFileIntegrityCheckResult,
  'exportedAt' | 'signedExportedAt' | 'manifestExportedAt' | 'exportedAtAgeDays' | 'exportedAtStale'> {
  const exportedAt = signedExportedAt || manifestExportedAt;
  const parsed = exportedAt ? Date.parse(exportedAt) : Number.NaN;
  if (!exportedAt || !Number.isFinite(parsed)) {
    return {
      exportedAt: exportedAt || null,
      signedExportedAt,
      manifestExportedAt,
      exportedAtAgeDays: null,
      exportedAtStale: true,
    };
  }
  const ageMs = now.getTime() - parsed;
  const ageDays = Math.floor(ageMs / (24 * 60 * 60 * 1000));
  return {
    exportedAt,
    signedExportedAt,
    manifestExportedAt,
    exportedAtAgeDays: ageDays,
    // A future timestamp is as untrustworthy as an old one (clock skew or
    // a forged manifest); allow one day of skew before warning.
    exportedAtStale: ageDays > BACKUP_EXPORTED_AT_STALE_DAYS || ageMs < -24 * 60 * 60 * 1000,
  };
}

export async function inspectBackupArchiveFileNameChecksum(
  bytes: Uint8Array,
  fileName: string
): Promise<BackupFileIntegrityCheckResult> {
  const expectedPrefix = extractBackupFileChecksumPrefix(fileName);
  const actualHash = await sha256Hex(bytes);
  const actualPrefix = actualHash.slice(0, BACKUP_FILE_HASH_PREFIX_LENGTH);
  const { signedExportedAt, manifestExportedAt, encryptedV4 } = readArchiveExportedAt(bytes);
  return {
    hasChecksumPrefix: !!expectedPrefix,
    expectedPrefix,
    actualPrefix,
    matches: !expectedPrefix || actualPrefix === expectedPrefix,
    ...describeBackupExportedAt(signedExportedAt, manifestExportedAt),
    encryptedV4,
    serverRestorable: !encryptedV4,
  };
}

/**
 * Replay guard for restores: a validly signed OLD archive is still a
 * rollback. The restore request must echo the exact exportedAt the admin
 * was shown at inspect/confirm time; anything else (missing, stale UI
 * state, archive swapped after inspection) is refused before any import.
 */
export async function assertBackupArchiveExportedAtConfirmed(
  bytes: Uint8Array,
  confirmedExportedAt: string | null | undefined
): Promise<string> {
  const { signedExportedAt, manifestExportedAt } = readArchiveExportedAt(bytes);
  const { exportedAt } = describeBackupExportedAt(signedExportedAt, manifestExportedAt);
  const confirmed = String(confirmedExportedAt || '').trim();
  if (!exportedAt) {
    throw new Error('Backup archive has no readable exportedAt timestamp; restore confirmation is required');
  }
  if (!confirmed) {
    throw new Error(
      `Restore confirmation is required: confirm the archive exportedAt (${exportedAt}) before restoring`
    );
  }
  if (confirmed !== exportedAt) {
    throw new Error(
      `Restore confirmation does not match this archive: confirmed ${confirmed}, archive exportedAt is ${exportedAt}`
    );
  }
  return exportedAt;
}

export async function verifyBackupArchiveFileNameChecksum(bytes: Uint8Array, fileName: string): Promise<boolean> {
  const result = await inspectBackupArchiveFileNameChecksum(bytes, fileName);
  return result.matches;
}

function validateArchiveSize(bytes: Uint8Array): void {
  if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) {
    throw new Error(`Backup archive is too large. The current restore limit is ${Math.floor(MAX_BACKUP_ARCHIVE_BYTES / (1024 * 1024))} MiB`);
  }
}

function isSafeBackupPathSegment(value: string): boolean {
  // deep25440 E3: exactly the blob-store segment rule
  // (assertBlobKeySegment). The looser restore rule accepted
  // leading '.'/'-'/'_' and embedded '..' segments that can never
  // form a live blob key, so an archive could pass restore
  // validation and then fail (or strand rows) at promotion.
  if (!value || value.length > MAX_BACKUP_PATH_SEGMENT_LENGTH) return false;
  if (value.includes('..')) return false;
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

export function isSafeBackupAttachmentBlobName(value: unknown): boolean {
  const normalized = String(value ?? '').trim();
  const parts = normalized.split('/');
  return parts.length === 2 && parts.every(isSafeBackupPathSegment);
}

function isSafeBackupAttachmentEntryName(value: string): boolean {
  if (!value.startsWith('attachments/') || !value.endsWith('.bin')) return false;
  const relative = value.slice('attachments/'.length, -'.bin'.length);
  return isSafeBackupAttachmentBlobName(relative);
}

export function validateBackupEntryName(name: string): void {
  const normalized = String(name || '').trim();
  if (normalized !== name || !normalized) {
    throw new Error('Backup archive contains an invalid file name');
  }
  if (normalized.includes('\\') || normalized.includes('\0') || normalized.startsWith('/') || normalized.includes('//')) {
    throw new Error(`Backup archive contains an unsafe file name: ${normalized}`);
  }
  // signature.json is accepted because the plaintext restore path verifies it
  // (assertPlaintextRestoreSignature) before writing any data. db.enc is
  // dropped after decryption; a re-import of our own V4 export keeps its
  // signature so the source-authentication check can run.
  if (
    normalized !== 'manifest.json' &&
    normalized !== 'db.enc' &&
    normalized !== 'db.json' &&
    normalized !== 'db.inner' &&
    normalized !== 'signature.json' &&
    !isSafeBackupAttachmentEntryName(normalized)
  ) {
    throw new Error(`Backup archive contains an unsupported file: ${normalized}`);
  }
}

function createBackupUnzipFilter(): (file: UnzipFileInfo) => boolean {
  let entryCount = 0;
  let totalOriginalBytes = 0;
  let totalCompressedBytes = 0;
  const seen = new Set<string>();
  return (file: UnzipFileInfo): boolean => {
    entryCount += 1;
    if (entryCount > MAX_BACKUP_ARCHIVE_ENTRY_COUNT) {
      throw new Error('Backup archive contains too many files');
    }
    // Duplicate names (deep600 #15): unzip would inflate every copy
    // and the last silently wins, so a repeated-entry ZIP could burn CPU
    // far beyond the extracted-size cap's intent and smuggle a second
    // manifest/db past checks that read the first. Refuse outright,
    // before the duplicate is inflated.
    if (seen.has(file.name)) {
      throw new Error(`Backup archive contains a duplicate file: ${file.name}`);
    }
    seen.add(file.name);
    validateBackupEntryName(file.name);
    const { originalSize, compressedSize } = validateZipEntrySizes(file, 'Backup archive');
    if (file.name === 'db.enc' && originalSize > MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (file.name === 'db.inner' && originalSize > MAX_BACKUP_DB_JSON_BYTES + 1024) {
      throw new Error('Backup archive database payload is too large');
    }
    if (file.name === 'manifest.json' && originalSize > MAX_BACKUP_MANIFEST_BYTES) {
      throw new Error('Backup archive manifest is too large');
    }
    if (file.name === 'signature.json' && originalSize > MAX_BACKUP_SIGNATURE_BYTES) {
      throw new Error('Backup archive signature is too large');
    }
    totalOriginalBytes += originalSize;
    totalCompressedBytes += compressedSize;
    if (totalOriginalBytes > MAX_BACKUP_EXTRACTED_BYTES
      || totalCompressedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
    return true;
  };
}

function getRequiredZipEntries(db: BackupPayload['db']): string[] {
  const entries: string[] = [];
  for (const row of db.attachments) {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    if (!cipherId || !attachmentId) continue;
    entries.push(`attachments/${cipherId}/${attachmentId}.bin`);
  }
  return entries;
}

function ensureRowArray(value: unknown, table: string): SqlRow[] {
  // deep21840: every row must be a plain object. A null / scalar /
  // array / class-instance row used to slip past the array check
  // and surface later as a TypeError or a misleading per-field
  // error; reject it here with the same invalid-archive error as
  // a non-array table.
  if (!Array.isArray(value) || value.some((row) => {
    if (!row || typeof row !== 'object' || Array.isArray(row)) return true;
    const prototype = Object.getPrototypeOf(row);
    return prototype !== Object.prototype && prototype !== null;
  })) {
    throw new Error(`Backup archive table ${table} is invalid`);
  }
  return value as SqlRow[];
}

function normalizeParsedBackupDb(value: unknown): BackupPayload['db'] {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Backup archive database payload is invalid');
  }
  const source = value as Record<string, unknown>;
  // Restore uses an explicit allowlist. Extra tables from old or modified
  // archives, especially runtime authentication state, are intentionally ignored.
  return {
    config: source.config as SqlRow[],
    users: source.users as SqlRow[],
    domain_settings: source.domain_settings as SqlRow[],
    user_revisions: source.user_revisions as SqlRow[],
    folders: source.folders as SqlRow[],
    ciphers: source.ciphers as SqlRow[],
    attachments: source.attachments as SqlRow[],
    webauthn_credentials: source.webauthn_credentials as SqlRow[] | undefined,
  };
}

function createZipEntries(files: Record<string, Uint8Array>): Record<string, Uint8Array | [Uint8Array, { level: 0 | 1 | 6 }]> {
  const entries: Record<string, Uint8Array | [Uint8Array, { level: 0 | 1 | 6 }]> = {};
  for (const [path, bytes] of Object.entries(files)) {
    entries[path] = [bytes, { level: BACKUP_TEXT_COMPRESSION_LEVEL }];
  }
  return entries;
}

export async function parseBackupArchive(
  bytes: Uint8Array,
  env: Env,
  options: ParseBackupArchiveOptions = {}
): Promise<{ payload: BackupPayload; files: Record<string, Uint8Array>; warnings: string[] }> {
  const warnings: string[] = [];
  validateArchiveSize(bytes);
  let zipped: Record<string, Uint8Array>;
  try {
    zipped = unzipSyncCapped(bytes, { filter: createBackupUnzipFilter() });
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('Backup archive ')) {
      throw error;
    }
    throw new Error('Invalid backup archive');
  }

  const entryNames = Object.keys(zipped);
  if (entryNames.length > MAX_BACKUP_ARCHIVE_ENTRY_COUNT) {
    throw new Error('Backup archive contains too many files');
  }

  let totalExtractedBytes = 0;
  for (const entry of entryNames) {
    validateBackupEntryName(entry);
    const entryBytes = zipped[entry];
    totalExtractedBytes += entryBytes.byteLength;
    if (entry === 'db.enc' && entryBytes.byteLength > MAX_BACKUP_DB_ENC_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (entry === 'db.json' && entryBytes.byteLength > MAX_BACKUP_DB_JSON_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    if (entry === 'db.inner' && entryBytes.byteLength > MAX_BACKUP_DB_JSON_BYTES + 1024) {
      throw new Error('Backup archive database payload is too large');
    }
    if (entry === 'manifest.json' && entryBytes.byteLength > MAX_BACKUP_MANIFEST_BYTES) {
      throw new Error('Backup archive manifest is too large');
    }
    if (entry === 'signature.json' && entryBytes.byteLength > MAX_BACKUP_SIGNATURE_BYTES) {
      throw new Error('Backup archive signature is too large');
    }
    if (totalExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
      throw new Error('Backup archive expands beyond the current restore limit');
    }
  }

  const manifestBytes = zipped['manifest.json'];
  if (!manifestBytes) {
    throw new Error('Backup archive is missing manifest.json');
  }
  if (zipped['db.enc']) {
    // V4 backups are end-to-end encrypted to the user's ML-KEM public key.
    // The server never holds the recovery private key, so it cannot decrypt
    // them. Users decrypt locally with the recovery CLI and import the
    // resulting plaintext restore archive.
    throw new Error(ENCRYPTED_V4_RESTORE_GUIDANCE);
  }
  if (zipped['db.json'] && zipped['db.inner']) {
    throw new Error('Backup archive contains both db.json and db.inner; refusing to restore');
  }
  // closeout P1-9: the manifest innerEncryption marker and the
  // actual payload entry must agree. A marker claiming an inner
  // layer over a plaintext db.json (or db.inner with no marker)
  // is a misbuilt/forged archive: warnings and key gates key off
  // the marker, decryption keys off the entry, and the two
  // disagreeing silently downgrades the restore's guarantees.
  {
    let marker: unknown;
    try {
      marker = (JSON.parse(new TextDecoder().decode(manifestBytes)) as {
        innerEncryption?: unknown;
      })?.innerEncryption;
    } catch {
      marker = undefined; // manifest JSON error surfaces below
    }
    const markedInner = marker === BACKUP_INNER_ENCRYPTION_ID;
    if (marker !== undefined && !markedInner) {
      throw new Error('Backup archive manifest declares an unknown inner encryption layer; refusing to restore');
    }
    if (markedInner !== !!zipped['db.inner']) {
      throw new Error(
        'Backup archive manifest innerEncryption marker does not match its db.json/db.inner payload; refusing to restore');
    }
  }
  let dbBytes = zipped['db.json'];
  if (!dbBytes && zipped['db.inner']) {
    // Inner layer: the CLI decrypted only the outer V4 layer locally;
    // decrypt the inner XAES layer here, in memory, with the
    // BACKUP_ENCRYPTION_KEY Secret. Plaintext never crossed the network.
    // files keeps db.inner so the signature check hashes the exact
    // payload bytes that were signed at export. Verify the signature
    // BEFORE inner decryption: an unauthenticated archive must never
    // reach the inner decryptor (no decryption oracle / wasted work
    // on forged payloads).
    await assertPlaintextRestoreSignature(env, zipped);
    dbBytes = await decryptBackupInner(zipped['db.inner'], manifestBytes, env);
    // deep25440: decrypting with a low-entropy key is allowed (the
    // archive predates the gate) but never silent.
    if (backupInnerKeyLowEntropy(env)) warnings.push(BACKUP_INNER_LOW_ENTROPY_WARNING);
    if (dbBytes.byteLength > MAX_BACKUP_DB_JSON_BYTES) {
      throw new Error('Backup archive database payload is too large');
    }
    zipped['db.json'] = dbBytes;
  }
  if (!dbBytes) {
    throw new Error('Backup archive is missing db.json or db.enc');
  }

  const decoder = new TextDecoder();
  let manifest: BackupManifest;
  let rawDb: unknown;
  try {
    manifest = JSON.parse(decoder.decode(manifestBytes)) as BackupManifest;
    assertManifestShape(manifestBytes, manifest);
    rawDb = JSON.parse(decoder.decode(dbBytes));
  } catch {
    throw new Error('Backup archive contains invalid JSON metadata');
  }

  if (manifest?.formatVersion !== BACKUP_FORMAT_VERSION) {
    throw new Error('Unsupported backup format version');
  }
  const db = normalizeParsedBackupDb(rawDb);

  if (manifest.attachmentStorage === 'external' && !options.allowExternalAttachmentBlobs) {
    // A CLI-merged external archive (deep360 MH2) carries every blob
    // inline under attachments/ while keeping the signed manifest
    // untouched; that archive IS self-contained and importable. Only
    // an external archive with blobs actually missing is rejected,
    // with the complete restore paths named instead of a dead end.
    const missingExternal = (manifest.attachmentBlobs || []).filter((item) => {
      const entry = `attachments/${String(item.cipherId || '').trim()}/${String(item.attachmentId || '').trim()}.bin`;
      const inline = zipped[entry];
      return !inline || inline.byteLength !== item.sizeBytes;
    });
    // Attachment rows with no manifest blob entry cannot be merged.
    const manifestKeys = new Set((manifest.attachmentBlobs || []).map(
      (item) => `${String(item.cipherId || '').trim()}/${String(item.attachmentId || '').trim()}`));
    const undeclaredRows = (db.attachments || []).filter((row) => {
      const key = `${String(row.cipher_id || '').trim()}/${String(row.id || '').trim()}`;
      return !manifestKeys.has(key) && !zipped[`attachments/${key}.bin`];
    });
    if (missingExternal.length || undeclaredRows.length) {
      throw new Error(
        `${EXTERNAL_ATTACHMENT_RESTORE_GUIDANCE} ` +
        `(${missingExternal.length + undeclaredRows.length} attachment blob(s) are not inside this archive.)`
      );
    }
  }
  const externalAttachmentKeys = new Set<string>(
    options.allowExternalAttachmentBlobs
      ? (manifest.attachmentBlobs || []).map((item) => `attachments/${String(item.cipherId || '').trim()}/${String(item.attachmentId || '').trim()}.bin`)
      : []
  );
  const requiredEntries = getRequiredZipEntries(db).filter((entry) => !externalAttachmentKeys.has(entry));
  for (const entry of requiredEntries) {
    if (!zipped[entry]) {
      throw new Error(`Backup archive is missing required file: ${entry}`);
    }
  }

  return {
    payload: { manifest, db },
    files: zipped,
    warnings,
  };
}

export interface ValidateBackupPayloadOptions {
  allowExternalAttachmentBlobs?: boolean;
}

// Restore-insert field gates: every NOT NULL column the restore
// inserts verbatim (no default/regeneration in backup-import) must
// already carry a value of the right shape here, or the archive
// builds/signs/prunes as "successful" and only fails mid-restore
// on the shadow-table insert. Errors name table.field only, never
// the value (rows carry hashes/keys). Identity/timestamp text must
// be exact (no surrounding whitespace): restore and every lookup
// key off the verbatim string, so a padded id/email would insert
// as a different identity than the one validation resolved.
// Deliberately NOT gated: nullable columns (users name/hint/
// public_key/totp_*, cipher name/notes/key/favorite/reprompt/
// archived_at/deleted_at, attachment key, custom_equivalent_
// domains), webauthn purpose null (legacy rows normalize to
// 'login' on import), and users.security_stamp (regenerated).
function invalidBackupField(table: string, field: string): Error {
  return new Error(`Backup archive contains an invalid ${table}.${field} value`);
}

function requireExactText(row: SqlRow, table: string, field: string): string {
  const value = row[field];
  if (typeof value !== 'string' || !value || value.trim() !== value) {
    throw invalidBackupField(table, field);
  }
  return value;
}

function requireNonEmptyText(row: SqlRow, table: string, field: string): string {
  const value = row[field];
  if (typeof value !== 'string' || !value) {
    throw invalidBackupField(table, field);
  }
  return value;
}

function requireInt(row: SqlRow, table: string, field: string): number {
  const value = row[field];
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    throw invalidBackupField(table, field);
  }
  return value;
}

export function validateBackupPayloadContents(
  payload: BackupPayload,
  files: Record<string, Uint8Array>,
  options: ValidateBackupPayloadOptions = {}
): void {
  const configRows = ensureRowArray(payload.db.config, 'config');
  const userRows = ensureRowArray(payload.db.users, 'users');
  const revisionRows = ensureRowArray(payload.db.user_revisions, 'user_revisions');
  const domainSettingsRows = ensureRowArray(payload.db.domain_settings || [], 'domain_settings');
  const folderRows = ensureRowArray(payload.db.folders, 'folders');
  const cipherRows = ensureRowArray(payload.db.ciphers, 'ciphers');
  const attachmentRows = ensureRowArray(payload.db.attachments, 'attachments');
  const accountPasskeyRows = ensureRowArray(payload.db.webauthn_credentials || [], 'webauthn_credentials');
  validateBackupFileQuota({ users: userRows, ciphers: cipherRows, attachments: attachmentRows, folderRows, domainSettingsRows });
  // deep840: manifest counts must match the payload rows, and the
  // external blob manifest must not repeat entries or point at a
  // blobName that disagrees with its cipher/attachment ids.
  const tableCounts = payload.manifest.tableCounts || {};
  const actualCounts: Record<string, number> = {
    config: configRows.length,
    users: userRows.length,
    domain_settings: domainSettingsRows.length,
    user_revisions: revisionRows.length,
    folders: folderRows.length,
    ciphers: cipherRows.length,
    attachments: attachmentRows.length,
    webauthn_credentials: accountPasskeyRows.length,
  };
  for (const [table, actual] of Object.entries(actualCounts)) {
    const declared = tableCounts[table];
    if (declared !== undefined && declared !== actual) {
      throw new Error(`Backup archive table count mismatch for ${table}`);
    }
  }
  const manifestBlobs = payload.manifest.attachmentBlobs || [];
  const seenBlobKeys = new Set<string>();
  for (const blob of manifestBlobs) {
    const cipherId = String(blob?.cipherId || '').trim();
    const attachmentId = String(blob?.attachmentId || '').trim();
    const blobName = String(blob?.blobName || '').trim();
    if (!cipherId || !attachmentId || blobName !== `${cipherId}/${attachmentId}`) {
      throw new Error('Backup archive contains an inconsistent attachment blob manifest entry');
    }
    if (seenBlobKeys.has(blobName)) {
      throw new Error(`Backup archive contains duplicate attachment blob manifest entry: ${blobName}`);
    }
    seenBlobKeys.add(blobName);
  }
  const blobSummary = payload.manifest.blobSummary;
  if (blobSummary) {
    const totalBytes = manifestBlobs.reduce((sum, blob) => sum + (Number(blob.sizeBytes) || 0), 0);
    const largest = manifestBlobs.reduce((max, blob) => Math.max(max, Number(blob.sizeBytes) || 0), 0);
    if (blobSummary.attachmentFiles !== manifestBlobs.length
      || blobSummary.totalBytes !== totalBytes
      || blobSummary.largestObjectBytes !== largest) {
      throw new Error('Backup archive blob summary does not match the attachment blob manifest');
    }
  }
  const externalAttachmentKeys = new Set<string>(
    options.allowExternalAttachmentBlobs
      ? (payload.manifest.attachmentBlobs || []).map((item) => `attachments/${String(item.cipherId || '').trim()}/${String(item.attachmentId || '').trim()}.bin`)
      : []
  );

  const userIds = new Set<string>();
  const userEmails = new Set<string>();
  let hasActiveAdmin = false;
  for (const row of userRows) {
    const id = requireExactText(row, 'users', 'id');
    const email = requireExactText(row, 'users', 'email');
    requireNonEmptyText(row, 'users', 'master_password_hash');
    requireNonEmptyText(row, 'users', 'key');
    // Exact enum, no trim: a padded role/status inserts verbatim
    // and then matches neither admin nor active anywhere.
    if (row.role !== 'admin' && row.role !== 'user') {
      throw invalidBackupField('users', 'role');
    }
    if (row.status !== 'active' && row.status !== 'banned') {
      throw invalidBackupField('users', 'status');
    }
    // Import defaults these two to 0 when null/absent (legacy
    // rows); only a present non-integer is unrestorable.
    if (row.verify_devices != null) requireInt(row, 'users', 'verify_devices');
    if (row.yubikey_nfc != null) requireInt(row, 'users', 'yubikey_nfc');
    requireExactText(row, 'users', 'created_at');
    requireExactText(row, 'users', 'updated_at');
    const invalidKdf = validateKdfConfig({
      kdfType: row.kdf_type as number, kdfIterations: row.kdf_iterations as number,
      kdfMemory: row.kdf_memory as number, kdfParallelism: row.kdf_parallelism as number,
    });
    if (invalidKdf) throw new Error(invalidKdf);
    if (!String(row.private_key || '').startsWith('7.')) {
      throw new Error('Instance restore requires Argon2id accounts and XAES-GCM vaults');
    }
    if (row.account_signatures != null) {
      // deep43440 D7: malformed JSON is the same invalid-archive
      // refusal as a well-formed-but-wrong shape, not a raw
      // SyntaxError leaking parser internals.
      let parsedSignatures: unknown = null;
      try { parsedSignatures = JSON.parse(String(row.account_signatures)); } catch { parsedSignatures = null; }
      if (!readAccountSignatures(parsedSignatures)) {
        throw new Error('Backup archive contains invalid account signatures');
      }
    }
    if (userIds.has(id)) throw new Error(`Backup archive contains duplicate user id: ${id}`);
    userIds.add(id);
    if (String(row.role || '') === 'admin' && String(row.status || '') === 'active') {
      hasActiveAdmin = true;
    }
    const emailKey = email.trim().toLowerCase();
    if (userEmails.has(emailKey)) throw new Error(`Backup archive contains duplicate user email: ${emailKey}`);
    userEmails.add(emailKey);
  }

  // deep2640: refuse an archive with no active admin — restoring it
  // bricks every admin/backup endpoint with no UI way back.
  if (!hasActiveAdmin) {
    throw new Error('Backup archive contains no active administrator');
  }

  const configKeys = new Set<string>();
  for (const row of configRows) {
    const key = requireExactText(row, 'config', 'key');
    // value is NOT NULL; the empty string is a legitimate stored
    // value, a finite number binds as its text form on restore.
    if (typeof row.value !== 'string'
      && !(typeof row.value === 'number' && Number.isFinite(row.value))) {
      throw invalidBackupField('config', 'value');
    }
    if (configKeys.has(key)) throw new Error(`Backup archive contains duplicate config key: ${key}`);
    configKeys.add(key);
  }

  const revisionUserIds = new Set<string>();
  for (const row of revisionRows) {
    const userId = requireExactText(row, 'user_revisions', 'user_id');
    requireExactText(row, 'user_revisions', 'revision_date');
    if (!userId || !userIds.has(userId)) {
      throw new Error(`Backup archive contains a revision for an unknown user: ${userId || '(empty)'}`);
    }
    if (revisionUserIds.has(userId)) {
      throw new Error(`Backup archive contains duplicate revision for user: ${userId}`);
    }
    revisionUserIds.add(userId);
  }

  const domainSettingUserIds = new Set<string>();
  for (const row of domainSettingsRows) {
    const userId = requireExactText(row, 'domain_settings', 'user_id');
    requireNonEmptyText(row, 'domain_settings', 'equivalent_domains');
    requireNonEmptyText(row, 'domain_settings', 'excluded_global_equivalent_domains');
    requireExactText(row, 'domain_settings', 'updated_at');
    if (!userId || !userIds.has(userId)) {
      throw new Error(`Backup archive contains domain settings for an unknown user: ${userId || '(empty)'}`);
    }
    if (domainSettingUserIds.has(userId)) {
      throw new Error(`Backup archive contains duplicate domain settings for user: ${userId}`);
    }
    domainSettingUserIds.add(userId);
  }

  const folderIds = new Set<string>();
  const folderOwnerById = new Map<string, string>();
  for (const row of folderRows) {
    const id = requireExactText(row, 'folders', 'id');
    const userId = requireExactText(row, 'folders', 'user_id');
    requireNonEmptyText(row, 'folders', 'name');
    requireExactText(row, 'folders', 'created_at');
    requireExactText(row, 'folders', 'updated_at');
    if (!userIds.has(userId)) throw new Error('Backup archive contains an invalid folder row');
    if (folderIds.has(id)) throw new Error(`Backup archive contains duplicate folder id: ${id}`);
    folderIds.add(id);
    folderOwnerById.set(id, userId);
  }

  const cipherIds = new Set<string>();
  for (const row of cipherRows) {
    const id = requireExactText(row, 'ciphers', 'id');
    const userId = requireExactText(row, 'ciphers', 'user_id');
    requireInt(row, 'ciphers', 'type');
    // folder_id is nullable; a present one must be the exact id
    // (a whitespace-only value is not "no folder", it inserts
    // verbatim and orphans the cipher from every folder lookup).
    const folderId = row.folder_id == null
      ? '' : requireExactText(row, 'ciphers', 'folder_id');
    requireNonEmptyText(row, 'ciphers', 'data');
    requireExactText(row, 'ciphers', 'created_at');
    requireExactText(row, 'ciphers', 'updated_at');
    if (!userIds.has(userId)) throw new Error('Backup archive contains an invalid cipher row');
    if (folderId && !folderIds.has(folderId)) {
      throw new Error(`Backup archive contains a cipher for an unknown folder: ${folderId}`);
    }
    // deep2160: a cipher may only reference its OWN folder; a
    // cross-user reference would file one user's item under
    // another's folder after restore.
    if (folderId && folderOwnerById.get(folderId) !== userId) {
      throw new Error(`Backup archive contains a cipher for another user's folder: ${folderId}`);
    }
    if (cipherIds.has(id)) throw new Error(`Backup archive contains duplicate cipher id: ${id}`);
    cipherIds.add(id);
  }

  const attachmentIds = new Set<string>();
  for (const row of attachmentRows) {
    const id = requireExactText(row, 'attachments', 'id');
    const cipherId = requireExactText(row, 'attachments', 'cipher_id');
    requireNonEmptyText(row, 'attachments', 'file_name');
    requireNonEmptyText(row, 'attachments', 'size_name');
    if (attachmentIds.has(id)) throw new Error(`Backup archive contains duplicate attachment id: ${id}`);
    attachmentIds.add(id);
    if (!isSafeBackupPathSegment(id) || !isSafeBackupPathSegment(cipherId) || !cipherIds.has(cipherId)) {
      throw new Error('Backup archive contains an invalid attachment row');
    }
    const attachmentPath = `attachments/${cipherId}/${id}.bin`;
    if (!files[attachmentPath] && !externalAttachmentKeys.has(attachmentPath)) {
      throw new Error(`Backup archive is missing required file: attachments/${cipherId}/${id}.bin`);
    }
    if (files[attachmentPath] && files[attachmentPath].byteLength !== row.size) {
      throw new Error(`Backup attachment size does not match metadata: ${attachmentPath}`);
    }
  }

  const accountPasskeyIds = new Set<string>();
  const accountPasskeyCredentialIds = new Set<string>();
  for (const row of accountPasskeyRows) {
    const id = requireExactText(row, 'webauthn_credentials', 'id');
    const userId = requireExactText(row, 'webauthn_credentials', 'user_id');
    const purpose = row.purpose == null ? 'login' : String(row.purpose || '').trim();
    requireNonEmptyText(row, 'webauthn_credentials', 'name');
    requireExactText(row, 'webauthn_credentials', 'public_key');
    const credentialId = requireExactText(row, 'webauthn_credentials', 'credential_id');
    requireInt(row, 'webauthn_credentials', 'counter');
    requireInt(row, 'webauthn_credentials', 'supports_prf');
    requireExactText(row, 'webauthn_credentials', 'created_at');
    requireExactText(row, 'webauthn_credentials', 'updated_at');
    if (!userIds.has(userId) || (purpose !== 'login' && purpose !== 'twoFactor')) {
      throw new Error('Backup archive contains an invalid account passkey row');
    }
    if (accountPasskeyIds.has(id)) throw new Error(`Backup archive contains duplicate account passkey id: ${id}`);
    if (accountPasskeyCredentialIds.has(credentialId)) throw new Error(`Backup archive contains duplicate account passkey credential id: ${credentialId}`);
    accountPasskeyIds.add(id);
    accountPasskeyCredentialIds.add(credentialId);
  }

}

/**
 * deep125040: restore verification is pins-only once any trusted
 * signer pin exists (backup-v4 verifyBackupArchiveSignature), so an
 * archive signed by a signer outside the pin list can never restore
 * on an instance with those pins. The classic trap is a signer reset
 * that pins the previous signer but not the new one: backups then
 * reported success and pruned older restorable archives, leaving
 * only unrestorable ones. Refuse to produce such an archive at all.
 * No pins, or the signer pinned, proceeds exactly as before.
 */
export async function backupSignerPinGateError(
  env: Env,
  signerKeyId: string | null,
  slhSignerKeyId?: string | null
): Promise<string | null> {
  const pins = await listTrustedBackupSignerKeys(env);
  if (!pins.length) return null;
  const pinnedIds = new Set(pins.map((pin) => pin.keyId.toLowerCase()));
  const wanted = [signerKeyId, slhSignerKeyId]
    .map((id) => String(id || '').trim().toLowerCase());
  const missing = wanted.filter((id) => !id || !pinnedIds.has(id));
  if (!missing.length) return null;
  return 'Trusted backup signer pins are configured, but the current backup signer '
    + `(${missing.filter(Boolean).join(', ') || 'not created yet'}) `
    + 'is not pinned: a restore would reject every archive it signs. '
    + 'Export the current signer public keys and pin both signer legs before running a backup'
    + (wanted.every(Boolean) ? '' : ' (run a backup once to create the signer keys, then export and pin them)')
    + '. If the signer key cannot be exported (for example after an '
    + 'ACCOUNT_ENCRYPTION_KEY change), reset the backup signer in the '
    + 'admin backup settings, then export and pin the new signer legs';
}

/**
 * Read-only form for the pre-step-up check: never creates a signer.
 * With pins configured and either leg missing/unpinned, the archive
 * a backup would produce cannot restore either, so that is the same
 * guaranteed failure and must not burn the single-use step-up proof.
 */
export async function backupSignerPinPrecheckError(env: Env): Promise<string | null> {
  const existing = await readExistingSignerPublicKey(env);
  // Same deadlock on the ML leg: no authenticated ML signer yet
  // (fresh instance with pins pre-configured, or an unauthenticated
  // signer row after a root-secret change) must not block here —
  // the precheck error told the admin to run a backup to create
  // the signer, but the precheck itself refused every backup, so
  // the signer could never be created. Signing creates/loads it
  // and the in-signing pin gate reports the exact key to pin (or
  // the reset escape) with the same refusal, just after step-up.
  if (!existing) return null;
  const existingSlh = await readExistingSlhSignerPublicKey(env);
  // A not-yet-created SLH leg (first dual backup after upgrade) must
  // not deadlock here: signing creates it and the in-signing pin
  // gate then reports the exact key to export and pin. Only an
  // existing-but-unpinned leg is a guaranteed failure worth
  // blocking before step-up.
  if (!existingSlh) {
    const pins = await listTrustedBackupSignerKeys(env);
    if (!pins.length) return null;
    return backupSignerPinGateError(env, existing.keyId, existing.keyId);
  }
  return backupSignerPinGateError(env, existing.keyId, existingSlh.keyId);
}

export async function buildBackupArchive(
  env: Env,
  date: Date = new Date(),
  options: BuildBackupArchiveOptions = {}
): Promise<BackupArchiveBundle> {
  const includeAttachments = options.includeAttachments !== false;
  await options.progress?.({
    step: 'collect_data',
    fileName: '',
    stageTitle: 'txt_backup_archive_progress_collect_title',
    stageDetail: includeAttachments
      ? 'txt_backup_archive_progress_collect_with_attachments_detail'
      : 'txt_backup_archive_progress_collect_detail',
    includeAttachments,
  });
  const encoder = new TextEncoder();
  // deep5280: deleting expired pending/claimed rows changes the
  // owners' sync payload; collect affected owners so their revision
  // is bumped (coalesced, once per owner) and clients notified
  // below, instead of showing the dead attachment until an
  // unrelated edit. Owners are read before the cleanup delete; a
  // row completed in between only earns its owner a harmless bump.
  const pendingCleanupOwners = new Set<string>();
  let expiredOwnerQueryFailed = false;
  const expiredOwnerRows = await env.DB
    .prepare(
      'SELECT DISTINCT c.user_id AS user_id FROM attachments a ' +
      'INNER JOIN ciphers c ON c.id = a.cipher_id ' +
      'WHERE a.upload_pending = 1 AND a.upload_pending_since IS NOT NULL ' +
      'AND a.upload_pending_since <= ?'
    )
    .bind(date.getTime() - PENDING_ATTACHMENT_TTL_MS)
    .all<{ user_id: string }>()
    .catch(() => {
      expiredOwnerQueryFailed = true;
      return { results: [] as Array<{ user_id: string }> };
    });
  // Abandoned pending uploads must not poison every later backup: drop
  // the expired ones, skip (and report) the rest below. deep23040:
  // when the owner query failed, skip the cleanup this round —
  // deleting rows whose owners are unknown leaves their clients
  // showing the dead attachment with no revision bump; the rows
  // stay pending, are skipped/counted below, and the next export
  // retries the cleanup.
  const expiredPending = expiredOwnerQueryFailed
    ? 0
    : await cleanupExpiredPendingAttachments(env.DB, date.getTime());
  if (expiredPending > 0) {
    console.warn('Backup export removed expired pending attachment rows', { count: expiredPending });
    for (const row of expiredOwnerRows.results || []) {
      if (row.user_id) pendingCleanupOwners.add(String(row.user_id));
    }
  }
  const [configRows, userRows, domainSettingsRows, revisionRows, folderRows, cipherRows, attachmentRows, accountPasskeyRows] = await queryExportSnapshot(env.DB, [
    'SELECT key, value FROM config ORDER BY key ASC',
    'SELECT id, email, name, master_password_hint, master_password_hash, key, private_key, public_key, account_signatures, kdf_type, kdf_iterations, kdf_memory, kdf_parallelism, security_stamp, role, status, verify_devices, totp_secret, totp_recovery_code, yubikey_key1, yubikey_key2, yubikey_key3, yubikey_key4, yubikey_key5, yubikey_nfc, created_at, updated_at FROM users ORDER BY created_at ASC',
    'SELECT user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at FROM domain_settings ORDER BY user_id ASC',
    'SELECT user_id, revision_date FROM user_revisions ORDER BY user_id ASC',
    'SELECT id, user_id, name, created_at, updated_at FROM folders ORDER BY created_at ASC',
    'SELECT id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at FROM ciphers ORDER BY created_at ASC',
    'SELECT id, cipher_id, file_name, size, size_name, key, upload_pending, upload_pending_since FROM attachments ORDER BY cipher_id ASC, id ASC',
    'SELECT id, user_id, purpose, name, public_key, credential_id, counter, type, aa_guid, transports, encrypted_user_key, encrypted_public_key, encrypted_private_key, encrypted_direct_user_key, mlkem_public_key, mlkem_encrypted_private_key, mlkem_encrypted_user_key, supports_prf, created_at, updated_at FROM webauthn_credentials ORDER BY created_at ASC',
  ]);
  const exportedConfigRows = sanitizeConfigRowsForExport(configRows);
  // The authenticated backup has its own key. Do not require the source
  // instance's account key when restoring it onto a new installation.
  for (const row of userRows) {
    for (const field of ['totp_secret', 'totp_recovery_code'] as const) {
      row[field] = await openAccountSecret(row[field] as string | null, env.ACCOUNT_ENCRYPTION_KEY, String(row.id), field);
    }
  }
  // Pending rows have no blob by definition; exporting them would fail
  // the whole archive on the missing blob below (and a restore could not
  // use them anyway). Skip them, warn, and count them in the manifest.
  // Claimed rows (claim won, blob write unconfirmed — the process may have
  // died before writing) are reconciled against the blob store: a blob at
  // the declared size promotes the row to completed and exports it; a
  // missing or size-mismatched blob skips it like pending and deletes it
  // once the claim is older than the pending TTL. A completed row whose
  // blob is missing still fails closed below.
  const completedAttachmentRows: SqlRow[] = [];
  const cipherOwnerById = new Map(cipherRows.map((cipher) => [String(cipher.id), String(cipher.user_id || '')]));
  const skippedAttachmentIds: string[] = [];
  // deep31440: invalid-id/segment rows are not pending uploads;
  // count them apart so the warning names the real reason.
  const skippedInvalidAttachmentIds: string[] = [];
  for (const row of attachmentRows) {
    const state = Number(row.upload_pending || 0);
    const { upload_pending: _uploadPending, upload_pending_since: _uploadPendingSince, ...exported } = row;
    if (state === ATTACHMENT_UPLOAD_COMPLETED) {
      // deep23040: a completed row with an empty attachment/cipher
      // id can never form a blob name (or pass restore validation);
      // skip it into the same skipped-warning count as pending rows
      // instead of failing the whole export on the blob key.
      if (!String(row.id || '').trim() || !String(row.cipher_id || '').trim()) {
        skippedInvalidAttachmentIds.push(String(row.id || ''));
        continue;
      }
      // deep25440 E3: a non-empty but illegal blob segment (legacy /
      // hand-edited row) likewise skips per row instead of throwing
      // in the blob manifest map and failing the whole export; the
      // row would also fail restore validation if exported in db.json.
      try {
        getAttachmentObjectKey(String(row.cipher_id).trim(), String(row.id).trim());
      } catch {
        skippedInvalidAttachmentIds.push(String(row.id || ''));
        continue;
      }
      // deep43440 D8: a completed row whose declared size is not a
      // non-negative safe integer (hand-edited/legacy corruption)
      // would poison manifest totals and fail restore validation;
      // skip it into the invalid count like a bad id.
      if (typeof row.size !== 'number' || !Number.isSafeInteger(row.size) || row.size < 0) {
        skippedInvalidAttachmentIds.push(String(row.id || ''));
        continue;
      }
      completedAttachmentRows.push(exported);
      continue;
    }
    if (state === ATTACHMENT_UPLOAD_CLAIMED && includeAttachments) {
      const cipherId = String(row.cipher_id || '').trim();
      const attachmentId = String(row.id || '').trim();
      // deep25440 E3: illegal segment skips this row (counted below)
      // instead of failing the whole export on the blob key.
      let claimedKey: string | null = null;
      let claimedInvalid = !cipherId || !attachmentId;
      try {
        claimedKey = cipherId && attachmentId ? getAttachmentObjectKey(cipherId, attachmentId) : null;
      } catch {
        claimedKey = null;
        claimedInvalid = true;
      }
      if (claimedInvalid) {
        skippedInvalidAttachmentIds.push(attachmentId);
        continue;
      }
      // deep49440 C3: same declared-size type check as the
      // completed branch (deep43440 D8). Coercing via Number()
      // promoted a claimed row whose size is a string/fraction/
      // null (null matching an empty blob), exporting a row the
      // restore validation then rejects; count it invalid instead.
      if (typeof row.size !== 'number' || !Number.isSafeInteger(row.size) || row.size < 0) {
        skippedInvalidAttachmentIds.push(attachmentId);
        continue;
      }
      const object = claimedKey ? await getBlobObject(env, claimedKey) : null;
      if (object && object.size === row.size) {
        await object.body?.cancel().catch(() => undefined);
        // Housekeeping only: if promotion fails the row stays claimed and
        // the next export re-verifies it; this archive already checked the
        // blob, so it may include the row either way.
        await completeClaimedAttachmentUpload(env.DB, attachmentId).catch((error) => {
          console.warn('Backup export could not promote claimed attachment row', { attachmentId, error: String(error) });
        });
        completedAttachmentRows.push(exported);
        continue;
      }
      await object?.body?.cancel().catch(() => undefined);
      const claimedSince = Number(row.upload_pending_since || 0);
      if (claimedSince > 0 && claimedSince <= date.getTime() - PENDING_ATTACHMENT_TTL_MS) {
        const deleted = await deleteExpiredClaimedAttachment(env.DB, attachmentId, date.getTime() - PENDING_ATTACHMENT_TTL_MS)
          .catch(() => false);
        if (deleted) {
          console.warn('Backup export removed claimed attachment row whose blob never arrived', { attachmentId });
          const owner = cipherOwnerById.get(cipherId);
          if (owner) pendingCleanupOwners.add(String(owner));
        }
      }
    }
    skippedAttachmentIds.push(String(row.id || ''));
  }
  const skippedPendingAttachments = skippedAttachmentIds.length;
  const skippedInvalidAttachments = skippedInvalidAttachmentIds.length;
  if (skippedPendingAttachments > 0) {
    console.warn('Backup export skipped pending attachment rows with no uploaded blob', {
      count: skippedPendingAttachments,
      attachmentIds: skippedAttachmentIds,
    });
  }
  if (skippedInvalidAttachments > 0) {
    console.warn('Backup export skipped attachment rows with invalid id/blob segment', {
      count: skippedInvalidAttachments,
      attachmentIds: skippedInvalidAttachmentIds,
    });
  }
  // deep5280: one revision bump + vault-sync notify per owner whose
  // pending/claimed rows this export deleted. Housekeeping must not
  // fail the backup itself, so a bump failure is warned, not thrown.
  for (const ownerId of pendingCleanupOwners) {
    try {
      const revisionDate = await updateRevisionDate(env.DB, ownerId);
      notifyUserVaultSync(env, ownerId, revisionDate, null);
    } catch (error) {
      console.warn('Backup export could not bump revision after pending cleanup', {
        ownerId, error: String(error),
      });
    }
  }
  const exportedAttachmentRows = includeAttachments ? completedAttachmentRows : [];
  const attachmentBlobs: BackupManifestAttachmentBlob[] = exportedAttachmentRows.map((row) => {
    const cipherId = String(row.cipher_id || '').trim();
    const attachmentId = String(row.id || '').trim();
    return {
      cipherId,
      attachmentId,
      blobName: getAttachmentObjectKey(cipherId, attachmentId),
      sizeBytes: Number(row.size || 0) || 0,
    };
  });

  // Export must never produce an archive the restore path would reject:
  // enforce the same db.json / extracted-total limits here, and warn at
  // 80% so the operator learns about it before backups start failing.
  const dbPayload: BackupPayload['db'] = {
    config: exportedConfigRows,
    users: userRows,
    domain_settings: domainSettingsRows,
    user_revisions: revisionRows,
    folders: folderRows,
    ciphers: cipherRows,
    attachments: exportedAttachmentRows,
    webauthn_credentials: accountPasskeyRows,
  };
  const dbJsonText = JSON.stringify(dbPayload, null, BACKUP_JSON_INDENT);
  const dbJsonByteLength = encoder.encode(dbJsonText).byteLength;
  if (dbJsonByteLength > MAX_BACKUP_DB_JSON_BYTES) {
    throw new Error(
      `Backup database is too large to restore (${Math.ceil(dbJsonByteLength / (1024 * 1024))} MiB). ` +
      `The current restore limit is ${Math.floor(MAX_BACKUP_DB_JSON_BYTES / (1024 * 1024))} MiB; reduce vault size before exporting`
    );
  }
  const declaredAttachmentBytes = includeAttachments
    ? attachmentBlobs.reduce((sum, item) => sum + item.sizeBytes, 0)
    : 0;
  // db.enc is db.json plus a small container overhead; manifest plus
  // the dual signature.json (SLH-DSA leg ~66 KiB base64url) add
  // ~80 KiB. Estimate conservatively so the hard check below and the
  // final extracted-total check agree.
  // deep2640: manifest grows ~384B per attachment blob; without it
  // many-attachment archives near the cap estimated inline, then
  // failed the hard check every run instead of going external.
  // deep2760: +~192B per attachment for ZIP local/central headers.
  const estimatedExtractedBytes = dbJsonByteLength + 192 * 1024
    + (includeAttachments ? attachmentBlobs.length * (384 + 192) : 0)
    + declaredAttachmentBytes;
  // Envelope alignment: one attachment may be 100 MiB and the file quota
  // 256 MiB, but an inline archive caps at 64 MiB extracted — inlining
  // made every backup fail forever once attachments passed the cap.
  // Remote runs already sync blobs externally, so they switch to
  // external-only (manifest-marked, hash-bound) instead of failing.
  // Raising the inline cap is not viable: the archive is assembled in
  // Worker memory. Local exports stay self-contained and fail with
  // reachable guidance.
  // deep3000: manifest + db.enc + signature are 3 entries; more than
  // 9997 inline attachments exceed the 10000-entry restore cap, so
  // such exports must go external (remote) or fail locally with the
  // real reason instead of shipping an unrestorable archive.
  const tooManyInlineEntries = includeAttachments
    && attachmentBlobs.length > MAX_BACKUP_ARCHIVE_ENTRY_COUNT - 3;
  const externalAttachments = includeAttachments
    && options.externalAttachmentsWhenOversized === true
    && (tooManyInlineEntries
      || (declaredAttachmentBytes > 0
        && estimatedExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES));
  if (tooManyInlineEntries && !externalAttachments) {
    throw new Error(
      `${attachmentBlobs.length} attachments exceed the ${MAX_BACKUP_ARCHIVE_ENTRY_COUNT}-entry ` +
      'inline backup archive limit, so this archive cannot contain them. Run a remote backup ' +
      'destination with attachments enabled (attachment blobs are stored externally on the ' +
      'destination), export without attachments, or reduce the attachment count'
    );
  }
  if (estimatedExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES && !externalAttachments) {
    const attachmentMiB = Math.ceil(declaredAttachmentBytes / (1024 * 1024));
    const limitMiB = Math.floor(MAX_BACKUP_EXTRACTED_BYTES / (1024 * 1024));
    throw new Error(
      `Attachments total ${attachmentMiB} MiB, beyond the ${limitMiB} MiB inline backup archive limit, ` +
      'so this archive cannot contain them. Run a remote backup destination with attachments enabled ' +
      '(attachment blobs are stored externally on the destination), export without attachments, ' +
      `or reduce total attachment size below ${limitMiB} MiB`
    );
  }
  const sizeWarnings: string[] = [];
  const innerEncryption = backupInnerEncryptionConfigured(env);
  if (innerEncryption) {
    // Fail before fetching attachment bytes on a malformed key.
    assertBackupInnerKeyValid(env);
  } else {
    sizeWarnings.push(
      'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner encryption layer, ' +
      'so restoring it uploads the plaintext restore archive. Set the Secret to keep ' +
      'plaintext off the network on restore'
    );
  }
  if (includeAttachments && skippedPendingAttachments > 0) {
    // Surface in the manifest/run result, not only console: a backup
    // that skipped pending attachments is incomplete and must not
    // report as a clean success.
    sizeWarnings.push(
      `${skippedPendingAttachments} pending attachment(s) had no uploaded blob and were skipped; ` +
      'this backup does not contain them'
    );
  }
  if (includeAttachments && skippedInvalidAttachments > 0) {
    sizeWarnings.push(
      `${skippedInvalidAttachments} attachment(s) with an invalid id/blob segment were skipped; ` +
      'this backup does not contain them'
    );
  }
  if (externalAttachments) {
    // deep43440 D9: name the actual trigger — a count-driven
    // external switch with tiny attachments must not claim the
    // byte limit was exceeded (and vice versa).
    if (tooManyInlineEntries) {
      sizeWarnings.push(
        `${attachmentBlobs.length} attachments exceed the ${MAX_BACKUP_ARCHIVE_ENTRY_COUNT}-entry ` +
        'inline archive limit: attachment bytes are stored as external blobs on the ' +
        'destination and this archive alone is not self-contained'
      );
    }
    if (declaredAttachmentBytes > 0 && estimatedExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
      sizeWarnings.push(
        `Attachments total ${Math.ceil(declaredAttachmentBytes / (1024 * 1024))} MiB, beyond the ` +
        `${Math.floor(MAX_BACKUP_EXTRACTED_BYTES / (1024 * 1024))} MiB inline archive limit: attachment bytes are ` +
        'stored as external blobs on the destination and this archive alone is not self-contained'
      );
    }
  }
  if (dbJsonByteLength > MAX_BACKUP_DB_JSON_BYTES * 0.8) {
    sizeWarnings.push(`Backup database is at ${Math.round((dbJsonByteLength / MAX_BACKUP_DB_JSON_BYTES) * 100)}% of the ${Math.floor(MAX_BACKUP_DB_JSON_BYTES / (1024 * 1024))} MiB restore limit`);
  }
  if (!externalAttachments && estimatedExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES * 0.8) {
    sizeWarnings.push(`Backup archive is at ${Math.round((estimatedExtractedBytes / MAX_BACKUP_EXTRACTED_BYTES) * 100)}% of the ${Math.floor(MAX_BACKUP_EXTRACTED_BYTES / (1024 * 1024))} MiB restore limit`);
  }
  // Manifest itself caps at 16 MiB on restore (attachmentBlobs grows
  // ~384B/entry): never ship a backup this instance would refuse to
  // read back, and warn at 80% like the other size limits.
  // deep43440 D9: sha256Hex is filled in after the fetch below, so
  // the serialized estimate lacks it; reserve its full field length
  // (`"sha256Hex": "<64 hex>",` plus indent) per blob or a manifest
  // near the cap estimates under and ships unrestorable.
  const estimatedManifestBytes = 4096 + (includeAttachments
    ? encoder.encode(JSON.stringify(attachmentBlobs, null, BACKUP_JSON_INDENT)).byteLength
      + attachmentBlobs.length * 96
    : 0);
  if (estimatedManifestBytes > MAX_BACKUP_MANIFEST_BYTES) {
    throw new Error(
      `Backup manifest is too large to restore (${Math.ceil(estimatedManifestBytes / (1024 * 1024))} MiB). ` +
      `The current restore limit is ${Math.floor(MAX_BACKUP_MANIFEST_BYTES / (1024 * 1024))} MiB; reduce attachment count before exporting`
    );
  }
  if (estimatedManifestBytes > MAX_BACKUP_MANIFEST_BYTES * 0.8) {
    sizeWarnings.push(`Backup manifest is at ${Math.round((estimatedManifestBytes / MAX_BACKUP_MANIFEST_BYTES) * 100)}% of the ${Math.floor(MAX_BACKUP_MANIFEST_BYTES / (1024 * 1024))} MiB restore limit`);
  }
  for (const warning of sizeWarnings) console.warn('Backup export size warning', { warning });

  // Fetch attachment bytes BEFORE the manifest is serialized: the manifest
  // carries each external blob's SHA-256 (the remote-restore path verifies
  // downloaded blobs against it, since external blobs are not covered by
  // the ZIP signature), and db.enc + the archive signature bind the exact
  // manifest bytes. Serializing first and filling sha256Hex in afterwards
  // would ship a manifest without the hashes it claims to carry.
  const attachmentFiles: Record<string, Uint8Array> = {};
  if (includeAttachments && attachmentBlobs.length) {
    await options.progress?.({
      step: 'fetch_attachments',
      fileName: '',
      stageTitle: 'txt_backup_archive_progress_fetch_attachments_title',
      stageDetail: 'txt_backup_archive_progress_fetch_attachments_detail',
      includeAttachments,
    });
    for (const blob of attachmentBlobs) {
      if (!isSafeBackupAttachmentBlobName(blob.blobName)) {
        throw new Error('Backup archive contains an invalid attachment blob name');
      }
      const object = await getBlobObject(env, blob.blobName);
      if (!object) {
        throw new Error(`Backup attachment blob is missing: ${blob.blobName}`);
      }
      if (externalAttachments) {
        // Hash by streaming and discard: the bytes travel as external
        // blobs, and a 100 MiB attachment must not be buffered here.
        // The manifest hash (bound by the archive signature) is what
        // the restore path verifies the external blob against.
        blob.sha256Hex = await sha256HexOfStream(object.body, blob.sizeBytes)
          .catch((error) => {
            throw new Error(
              `Backup attachment size does not match metadata: ${blob.blobName}` +
              (error instanceof Error && error.message.includes('body is missing') ? ' (blob body missing)' : '')
            );
          });
        continue;
      }
      // deep13440: the stored object's own size must agree with the
      // metadata row before any byte is read, and the read itself is
      // capped at the declared size — a swapped/oversized blob must
      // not be buffered whole before the mismatch check.
      if (object.size !== blob.sizeBytes) {
        await object.body?.cancel().catch(() => undefined);
        throw new Error(`Backup attachment size does not match metadata: ${blob.blobName}`);
      }
      const bytes = await readBlobBytesWithLimit(object.body, blob.sizeBytes)
        .catch((error) => {
          if (error instanceof Error
            && error.message === 'Backup attachment size does not match metadata') {
            throw new Error(`Backup attachment size does not match metadata: ${blob.blobName}`);
          }
          throw error;
        });
      blob.sha256Hex = await sha256Hex(bytes);
      attachmentFiles[`attachments/${blob.blobName}.bin`] = bytes;
    }
  }

  const manifestBase = {
    formatVersion: BACKUP_FORMAT_VERSION,
    exportedAt: date.toISOString(),
    appVersion: APP_VERSION,
    storageKind: getBlobStorageKind(env),
    tableCounts: {
      config: exportedConfigRows.length,
      users: userRows.length,
      domain_settings: domainSettingsRows.length,
      user_revisions: revisionRows.length,
      folders: folderRows.length,
      ciphers: cipherRows.length,
      attachments: exportedAttachmentRows.length,
      webauthn_credentials: accountPasskeyRows.length,
    },
    includes: {
      attachments: includeAttachments,
    },
    blobSummary: {
      attachmentFiles: attachmentBlobs.length,
      totalBytes: attachmentBlobs.reduce((sum, item) => sum + item.sizeBytes, 0),
      largestObjectBytes: attachmentBlobs.reduce((max, item) => Math.max(max, item.sizeBytes), 0),
    },
    attachmentBlobs: includeAttachments ? attachmentBlobs : [],
    ...(includeAttachments
      ? { attachmentStorage: externalAttachments ? 'external' as const : 'inline' as const }
      : {}),
    skippedPendingAttachments: includeAttachments ? skippedPendingAttachments : 0,
    skippedInvalidAttachments: includeAttachments ? skippedInvalidAttachments : 0,
    ...(innerEncryption ? { innerEncryption: BACKUP_INNER_ENCRYPTION_ID } : {}),
    ...(sizeWarnings.length ? { sizeWarnings } : {}),
  } satisfies BackupManifest;

  // deep127440 A1: run the restore-side content validation on the
  // exact payload about to be encrypted/signed. Rows the restore
  // path would refuse (orphan attachment/cipher/folder references,
  // duplicate ids/emails, no active admin, non-XAES private key,
  // manifest count/blob disagreement, size mismatch) previously
  // shipped as a "successful" backup and pruned older restorable
  // archives. Failing here fails the whole run before encryption,
  // signing, upload or prune. External blobs are not in
  // attachmentFiles (streamed for hashing only), so they validate
  // under the same allowExternalAttachmentBlobs allowance the
  // remote-restore path uses; inline bytes validate by size.
  validateBackupPayloadContents(
    { manifest: manifestBase, db: dbPayload },
    attachmentFiles,
    { allowExternalAttachmentBlobs: externalAttachments }
  );

  const manifestBytes = encoder.encode(JSON.stringify(manifestBase, null, BACKUP_JSON_INDENT));
  if (manifestBytes.byteLength > MAX_BACKUP_MANIFEST_BYTES) {
    throw new Error('Backup archive manifest is too large to restore; reduce attachment count before exporting');
  }
  const files: Record<string, Uint8Array> = {
    'manifest.json': manifestBytes,
    'db.json': encoder.encode(dbJsonText),
    ...attachmentFiles,
  };
  const activeKeyRecord = await getActiveBackupPublicKey(env);
  if (!activeKeyRecord) {
    throw new Error('No active backup public key: configure Backup encryption before exporting');
  }
  const dbJsonBytes = files['db.json'];
  // Inner layer first (XAES-256-GCM under BACKUP_ENCRYPTION_KEY), then
  // the outer V4 recovery-key layer over the inner container. The
  // signed dbJsonHash binds whichever payload bytes went into the V4
  // container (inner container, or plaintext db.json when unset).
  const dbPayloadBytes = innerEncryption
    ? await encryptBackupInner(dbJsonBytes, files['manifest.json'], env)
    : dbJsonBytes;
  files['db.enc'] = await encryptBackupV4Database(dbPayloadBytes, files['manifest.json'], activeKeyRecord);
  delete files['db.json'];
  if (files['db.enc'].byteLength > MAX_BACKUP_DB_ENC_BYTES) {
    // Same cap the restore parser enforces: never ship an archive this
    // instance would refuse to read back.
    throw new Error(
      `Encrypted backup database exceeds the restore limit (${files['db.enc'].byteLength} bytes); reduce vault size before exporting`
    );
  }

  // Attachment bytes are already inside the archive (fetched above, before
  // the manifest was serialized) so the signature below covers every
  // attachments/ entry; the server never ships a signed archive that the
  // client would have to re-zip afterwards. The restore limit applies to
  // the whole extracted archive, so check the assembled total here too.
  const assembledBytes = Object.values(files).reduce((sum, entry) => sum + entry.byteLength, 0);
  if (assembledBytes > MAX_BACKUP_EXTRACTED_BYTES) {
    throw new Error(
      `Backup archive exceeds the extracted size limit with attachments. The current limit is ${Math.floor(MAX_BACKUP_EXTRACTED_BYTES / (1024 * 1024))} MiB`
    );
  }

  // Sign the archive (Worker-held signer, Option A) so a restore can authenticate
  // its source. The signature covers the encrypted payload, the outer manifest,
  // the V4 key and the timestamp, and is written as a separate entry so the
  // encrypted container stays bound to the exact manifest it was created with.
  const attachmentDigestEntries: Array<{ name: string; sha256Hex: string }> = [];
  if (externalAttachments) {
    // Bind attachmentsHash to the manifest's external blob hashes
    // (deep360 MH2): the signature then covers the external bytes
    // wherever they are fetched from, and a CLI-merged archive keeps
    // verifying without touching manifest or signature.
    for (const blob of attachmentBlobs) {
      if (blob.sha256Hex) {
        attachmentDigestEntries.push({
          name: `attachments/${blob.blobName}.bin`,
          sha256Hex: blob.sha256Hex,
        });
      }
    }
  } else {
    for (const [name, bytes] of Object.entries(files)) {
      if (!name.startsWith('attachments/')) continue;
      attachmentDigestEntries.push({ name, sha256Hex: await sha256Hex(bytes) });
    }
  }
  const baseSignedFields = {
    keyId: activeKeyRecord.keyId,
    exportedAt: manifestBase.exportedAt,
    dbJsonHash: await sha256Hex(dbPayloadBytes),
    archiveManifestHash: await sha256Hex(files['manifest.json']),
    attachmentsHash: await sha256Hex(encoder.encode(buildAttachmentsDigestInput(attachmentDigestEntries))),
  };
  // Dual-sign (ML-DSA-87 + SLH-DSA-SHA2-256f). Signing runs inside
  // the BackupTransferRunner DO: inline when this build already runs
  // there (remote/scheduled backups), delegated over the internal
  // stub from ordinary-Worker callers (local export) so the ~250ms
  // SLH-DSA signing never runs under the free-plan 10ms Worker CPU
  // budget. Private keys never leave the DO on the delegated path —
  // only the hashes to sign and the finished signature cross.
  let dualSigned: {
    signature: BackupSignature; signerKeyId: string; slhSignerKeyId: string;
  };
  if (options.signInDurableObject) {
    const stub = env.BACKUP_TRANSFER_RUNNER.get(
      env.BACKUP_TRANSFER_RUNNER.idFromName('configured-backup-runner'));
    const response = await stub.fetch('https://backup-transfer/internal/sign-backup-archive', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify(baseSignedFields),
    });
    const payload = await response.json().catch(() => null) as {
      signature?: BackupSignature; signerKeyId?: string; slhSignerKeyId?: string; error?: string;
    } | null;
    if (!response.ok || !payload?.signature || !payload.signerKeyId || !payload.slhSignerKeyId) {
      throw new Error(payload?.error || `Backup signing failed in Durable Object: ${response.status}`);
    }
    dualSigned = {
      signature: payload.signature,
      signerKeyId: payload.signerKeyId,
      slhSignerKeyId: payload.slhSignerKeyId,
    };
  } else {
    const { signBackupArchiveDual } = await import('./backup-v4');
    dualSigned = await signBackupArchiveDual(env, baseSignedFields);
  }
  const signerKeyId = dualSigned.signerKeyId;
  const slhSignerKeyId = dualSigned.slhSignerKeyId;
  files['signature.json'] = encoder.encode(JSON.stringify(
    dualSigned.signature, null, BACKUP_JSON_INDENT));

  await options.progress?.({
    step: 'package_archive',
    fileName: '',
    stageTitle: 'txt_backup_archive_progress_package_title',
    stageDetail: includeAttachments
      ? 'txt_backup_archive_progress_package_with_attachments_detail'
      : 'txt_backup_archive_progress_package_detail',
    includeAttachments,
  });
  const extractedBytes = Object.values(files).reduce((sum, entry) => sum + entry.byteLength, 0);
  if (extractedBytes > MAX_BACKUP_EXTRACTED_BYTES) {
    throw new Error(
      `Backup archive exceeds the extracted size limit. The current restore limit is ${Math.floor(MAX_BACKUP_EXTRACTED_BYTES / (1024 * 1024))} MiB`
    );
  }
  const bytes = zipSync(createZipEntries(files));
  if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) {
    throw new Error(
      `Backup archive is too large to restore. The current restore limit is ${Math.floor(MAX_BACKUP_ARCHIVE_BYTES / (1024 * 1024))} MiB`
    );
  }
  const fileHashPrefix = (await sha256Hex(bytes)).slice(0, BACKUP_FILE_HASH_PREFIX_LENGTH);
  // deep1080: filename timestamp is always UTC so retention ordering
  // by name stays chronological across schedule-timezone changes.
  void options.timeZone;
  const fileName = buildBackupFileNameInTimeZone(date, fileHashPrefix, 'UTC');
  await options.progress?.({
    step: 'archive_ready',
    fileName,
    stageTitle: 'txt_backup_archive_progress_ready_title',
    stageDetail: 'txt_backup_archive_progress_ready_detail',
    includeAttachments,
  });

  return {
    bytes,
    fileName,
    manifest: manifestBase,
    keyId: activeKeyRecord.keyId,
    signerKeyId,
    slhSignerKeyId,
  };
}
