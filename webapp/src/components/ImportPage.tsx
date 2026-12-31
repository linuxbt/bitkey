import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { createPortal } from 'preact/compat';
import type { UnzipFileInfo } from 'fflate';
import { unzipSyncCapped } from '@shared/zip-capped';
import { BlobReader, ZipReader, configure as configureZipJs } from '@zip.js/zip.js';
import { Download, FileUp } from 'lucide-preact';
import ConfirmDialog, { useDialogFocusTrap, useDialogLifecycle } from '@/components/ConfirmDialog';
import type { CiphersImportPayload } from '@/lib/api/vault';
import {
  type EncryptedJsonMode,
  derivePasswordProtectedKey,
  EXPORT_FORMATS,
  INVALID_PASSWORD_PROTECTED_SALT_ERROR,
  NODEWARDEN_JSON_MAX_IMPORT_BYTES,
  type ExportFormatId,
  type ExportRequest,
} from '@/lib/export-formats';
import {
  chunkImportPayload,
  countImportDuplicates,
  dedupeImportPayload,
  findOversizedImportFields,
  parseImportPayloadBySource,
} from '@/lib/import-formats';
import { getFileAcceptBySource, IMPORT_SOURCES, type ImportSourceId } from '@/lib/import-format-sources';
import {
  type BitwardenJsonInput,
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '@/lib/import-formats-bitwarden';
import { base64ToBytes, decryptLegacyStr, decryptStr, parseLegacyBw } from '@/lib/crypto';
import { parseNodeWardenAttachmentArray, partitionAmbiguousIdOnlyAttachments, remapImportAttachmentsAfterDedupe, resolveImportAttachmentTarget, sha256HexOfBytes } from '@/lib/import-attachments';
import { decodeImportTextBytes } from '@/lib/import-format-shared';
import { importCipherToDraft } from '@/lib/app-support';
import { getLocale, t } from '@/lib/i18n';
import { installDirtyDraftLinkGuard } from '@/lib/dirty-draft-navigation';
import { validateExportPasswordStrength } from '@/lib/password-security';
import type { Folder } from '@/lib/types';

configureZipJs({ useWebWorkers: false });

export interface ImportAttachmentFile {
  sourceCipherId: string | null;
  sourceCipherIndex: number | null;
  attachmentId?: string | null;
  sha256?: string | null;
  fileName: string;
  bytes: Uint8Array;
}

interface ImportPageProps {
  onImport: (
    payload: CiphersImportPayload,
    options: { folderMode: 'original' | 'none' | 'target'; targetFolderId: string | null; idempotencyKey?: string; importBaseKey?: string; folderSourceIndexes?: number[] },
    attachments?: ImportAttachmentFile[]
  ) => Promise<ImportResultSummary>;
  onImportEncryptedRaw: (
    payload: CiphersImportPayload,
    options: { folderMode: 'original' | 'none' | 'target'; targetFolderId: string | null; idempotencyKey?: string; importBaseKey?: string; folderSourceIndexes?: number[] },
    attachments?: ImportAttachmentFile[]
  ) => Promise<ImportResultSummary>;
  accountKeys?: { encB64: string; macB64: string } | null;
  onNotify: (type: 'success' | 'error', text: string) => void;
  folders: Folder[];
  onExport: (request: ExportRequest) => Promise<{ byteLength?: number } | void>;
}

export interface ImportResultSummary {
  totalItems: number;
  skippedCount: number;
  folderCount: number;
  typeCounts: Array<{ label: string; count: number }>;
  attachmentCount: number;
  importedAttachmentCount: number;
  failedAttachments: Array<{ fileName: string; reason: string }>;
  // Attachments present in the source that this format cannot carry;
  // warned in the summary so they are migrated manually.
  droppedAttachmentCount: number;
  // Passkeys / password-history entries in the source that this import
  // cannot carry; warned in the summary so they are not silently lost.
  droppedPasskeyCount: number;
  droppedHistoryCount: number;
  // Items the server skipped, with its per-item reason.
  serverSkippedItems: Array<{ index: number; reason: string }>;
  // deep5280: folders the server skipped (their items imported
  // unfiled) and folder relationships it could not apply; warned
  // in the summary and deducted from folderCount.
  skippedFolderCount?: number;
  skippedRelationshipCount?: number;
  // Chunk-local skipped folder indexes, remapped to source-folder
  // indexes by the chunk aggregator for distinct counting.
  skippedFolderIndexes?: number[];
  // deep13440: items imported with nested entries dropped by the
  // server (count = affected items), with per-item reasons.
  skippedNestedCount?: number;
  serverSkippedNestedItems?: Array<{ index: number; reason: string }>;
  // Source sections the importer does not support (count + section names).
  unsupportedSectionCount: number;
  unsupportedSections: string[];
  // Additional groupings preserved as custom fields (subset of
  // unsupportedSectionCount); reported with their own message.
  additionalGroupingCount?: number;
  // Exact duplicates detected inside the source file, and whether
  // they were skipped (user option) or imported anyway.
  duplicateCount?: number;
  duplicatesSkipped?: boolean;
  // Precheck: fields whose estimated encrypted length exceeds the
  // server cap, named before import so a skipped long note is
  // expected and identifiable instead of a surprise.
  oversizedWarnings?: string[];
}

interface BitwardenPasswordProtectedInput extends BitwardenJsonInput {
  encrypted: true;
  passwordProtected: true;
  salt?: string;
  kdfIterations?: number;
  kdfMemory?: number;
  kdfParallelism?: number;
  kdfType?: number;
  data?: string;
}

const COMMON_IMPORT_SOURCE_IDS: ImportSourceId[] = [
  'bitwarden_json',
  'bitwarden_csv',
  'bitwarden_zip',
  'nodewarden_json',
  'onepassword_1pux',
  'onepassword_1pif',
  'onepassword_mac_csv',
  'onepassword_win_csv',
  'protonpass_json',
  'chrome',
  'edge',
  'brave',
  'opera',
  'vivaldi',
  'firefox_csv',
  'safari_csv',
  'lastpass',
  'dashlane_csv',
  'dashlane_json',
  'keepass_csv',
  'keepass_xml',
  'keepassx_csv',
];

const MAX_IMPORT_ZIP_BYTES = 256 * 1024 * 1024;
const MAX_IMPORT_ZIP_ENTRY_COUNT = 10_000;
const MAX_IMPORT_TEXT_ENTRY_BYTES = 32 * 1024 * 1024;
// NodeWarden JSON embeds attachment bytes base64-in-JSON, so a vault
// with ~24 MiB of attachments exports past the 32 MiB text cap and
// could not be re-imported at all. That source gets the same 256 MiB
// ceiling as a ZIP bundle (NODEWARDEN_JSON_MAX_IMPORT_BYTES, shared
// with the exporter); other text formats stay at 32 MiB.
const MAX_IMPORT_ATTACHMENT_BYTES = 100 * 1024 * 1024;
const MAX_IMPORT_ATTACHMENT_TOTAL_BYTES = 512 * 1024 * 1024;

// deep115440 batch5: an export larger than the corresponding
// import limit cannot be re-imported as-is; warn after export
// instead of reporting a clean success. Text formats share the
// 32 MiB import-text cap, ZIP bundles the 256 MiB bundle cap,
// and NodeWarden JSON its 256 MiB source cap.
export function exportImportLimitBytes(format: ExportFormatId): number {
  if (format === 'nodewarden_json' || format === 'nodewarden_encrypted_json') {
    return NODEWARDEN_JSON_MAX_IMPORT_BYTES;
  }
  if (format === 'bitwarden_json_zip' || format === 'bitwarden_encrypted_json_zip') {
    return MAX_IMPORT_ZIP_BYTES;
  }
  return MAX_IMPORT_TEXT_ENTRY_BYTES;
}

export function exportExceedsImportLimit(
  format: ExportFormatId, byteLength: number
): boolean {
  return Number.isFinite(byteLength) && byteLength > exportImportLimitBytes(format);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object';
}

function isPasswordProtectedExport(value: unknown): value is BitwardenPasswordProtectedInput {
  return isRecord(value) && value.encrypted === true && value.passwordProtected === true;
}

// An attachment carrying a source cipher index (NodeWarden bundles)
// whose index names no cipher in the payload can never be routed to
// a chunk: chunk routing matches by index range, so it used to vanish
// silently — not imported, not counted as failed. Partition those
// out so the caller reports them as failed attachments. The index is
// the precise identity, so a valid-looking source id does not rescue
// an out-of-range index (index/id disagreement fails loudly, like
// resolveImportAttachmentTarget's mismatch case).
export function partitionOutOfRangeIndexAttachments(
  attachments: ImportAttachmentFile[],
  cipherCount: number
): { mountable: ImportAttachmentFile[]; outOfRange: ImportAttachmentFile[] } {
  const mountable: ImportAttachmentFile[] = [];
  const outOfRange: ImportAttachmentFile[] = [];
  for (const attachment of attachments) {
    const index = attachment.sourceCipherIndex;
    if (index != null && !(Number.isInteger(index) && index >= 0 && index < cipherCount)) {
      outOfRange.push(attachment);
    } else {
      mountable.push(attachment);
    }
  }
  return { mountable, outOfRange };
}

// Bundled attachment bytes offset the dropped-attachment metadata
// count only when they can actually mount. An out-of-range index
// attachment imports nothing, so it must not cancel the warning for
// attachment metadata that really is being dropped.
// deep37440: the same applies to every unmountable shape — an
// ambiguous id-only attachment, an unknown source id, and an
// index/id mismatch all import nothing and must not offset the
// dropped count. Resolution mirrors the mounting resolver.
export function countMountableBundledAttachments(
  attachments: ImportAttachmentFile[],
  cipherCount: number,
  ciphers?: Array<Record<string, unknown>>
): number {
  if (!ciphers) {
    return partitionOutOfRangeIndexAttachments(attachments, cipherCount).mountable.length;
  }
  const cipherMap = ciphers.map((cipher, index) => ({
    index,
    sourceId: String(cipher?.id || '').trim() || null,
    id: String(cipher?.id || '').trim() || `index:${index}`,
  }));
  let count = 0;
  const seenIdentities = new Set<string>();
  for (const attachment of attachments) {
    const resolved = resolveImportAttachmentTarget(attachment, cipherMap);
    if (!resolved.targetCipherId) continue;
    const identity = attachment.attachmentId && attachment.sha256
      ? `${resolved.targetCipherId}\n${attachment.attachmentId}\n${attachment.sha256}`
      : null;
    if (identity) {
      if (seenIdentities.has(identity)) continue;
      seenIdentities.add(identity);
    }
    count += 1;
  }
  return count;
}

export async function derivePasswordProtectedFileKey(
  parsed: BitwardenPasswordProtectedInput,
  password: string
): Promise<{ enc: Uint8Array; mac: Uint8Array }> {
  if (typeof parsed.salt !== 'string' || !parsed.salt.trim()) {
    throw new Error(t('txt_import_invalid_password_protected_file'));
  }
  try {
    return await derivePasswordProtectedKey({
      kdfType: parsed.kdfType ?? -1,
      kdfIterations: parsed.kdfIterations ?? 0,
      kdfMemory: parsed.kdfMemory ?? null,
      kdfParallelism: parsed.kdfParallelism ?? null,
    }, password, parsed.salt);
  } catch (error) {
    // deep4320: an out-of-bounds salt is a malformed file, reported
    // like the missing-salt case above; KDF errors pass through.
    if (error instanceof Error && error.message === INVALID_PASSWORD_PROTECTED_SALT_ERROR) {
      throw new Error(t('txt_import_invalid_password_protected_file'));
    }
    throw error;
  }
}

export async function decryptPasswordProtectedExport(parsed: BitwardenPasswordProtectedInput, password: string): Promise<unknown> {
  const validation = parsed.encKeyValidation_DO_NOT_EDIT;
  if (typeof validation !== 'string' || typeof parsed.data !== 'string' || !parsed.data.startsWith('2.')) {
    throw new Error(t('txt_import_invalid_password_protected_file'));
  }
  if (!password) {
    throw new Error(t('txt_import_file_password_required'));
  }
  try {
    parseLegacyBw(validation);
  } catch {
    throw new Error(t('txt_import_invalid_password_protected_file'));
  }
  const key = await derivePasswordProtectedFileKey(parsed, password);
  try {
    try {
      await decryptLegacyStr(validation, key.enc, key.mac);
    } catch {
      throw new Error(t('txt_invalid_file_password'));
    }
    try {
      return JSON.parse(await decryptLegacyStr(parsed.data, key.enc, key.mac));
    } catch {
      throw new Error(t('txt_import_decrypt_failed'));
    }
  } finally {
    // deep49440 F11: file key wiped after the import decrypt.
    key.enc.fill(0);
    key.mac.fill(0);
  }
}

function isZipPayload(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

function formatMiB(bytes: number): string {
  return String(Math.floor(bytes / (1024 * 1024)));
}

function zipEntryName(rawName: unknown): string {
  return String(rawName || '').trim().replace(/\\/g, '/');
}

// deep25440: duplicate detection runs on the normalized path
// (separators unified, NFC, case-folded): 'a\\export.json' vs
// 'a/export.json', or NFC vs NFD spellings of one name, are the same
// file to every extractor, so the second entry must not silently
// overwrite / shadow the first. Directory entries are exempt (some
// writers repeat them harmlessly).
function zipEntryCollisionKey(name: string): string {
  return name.normalize('NFC').toLowerCase();
}

function assertNoDuplicateZipEntry(seen: Set<string>, name: string): void {
  if (name.endsWith('/')) return;
  const key = zipEntryCollisionKey(name);
  if (seen.has(key)) throw new Error(t('txt_import_zip_duplicate_entry'));
  seen.add(key);
}

function assertSafeZipEntryName(name: string): void {
  if (!name || name.includes('\0') || name.startsWith('/') || name.includes('//')) {
    throw new Error(t('txt_import_zip_unsafe_file_name'));
  }
  const parts = name.split('/');
  if (parts.some((part) => part === '.' || part === '..')) {
    throw new Error(t('txt_import_zip_unsafe_file_name'));
  }
}

function assertImportZipSize(bytes: number): void {
  if (bytes > MAX_IMPORT_ZIP_BYTES) {
    throw new Error(t('txt_import_zip_too_large', { size: formatMiB(MAX_IMPORT_ZIP_BYTES) }));
  }
}

function assertImportTextFileSize(bytes: number, maxBytes: number = MAX_IMPORT_TEXT_ENTRY_BYTES): void {
  if (bytes > maxBytes) {
    throw new Error(t('txt_import_file_too_large', { size: formatMiB(maxBytes) }));
  }
}

function assertImportEntrySize(size: number, maxBytes: number): void {
  if (size > maxBytes) {
    throw new Error(t('txt_import_zip_entry_too_large', { size: formatMiB(maxBytes) }));
  }
}

function isImportTextZipCandidate(source: ImportSourceId, name: string): boolean {
  const lower = name.toLowerCase();
  if (source === 'onepassword_1pux') {
    return lower.endsWith('/export.data') || lower === 'export.data' || lower.endsWith('/export.json') || lower === 'export.json' || lower.endsWith('.json');
  }
  return lower.endsWith('/protonpass.json') || lower === 'protonpass.json' || lower.endsWith('/export.json') || lower === 'export.json' || lower.endsWith('.json');
}

function createImportTextZipFilter(
  source: ImportSourceId,
  onDroppedAttachmentEntry?: () => void,
  onIgnoredEntry?: () => void
): (file: UnzipFileInfo) => boolean {
  let entryCount = 0;
  let totalTextBytes = 0;
  const seenEntryKeys = new Set<string>();
  return (entry: UnzipFileInfo): boolean => {
    entryCount += 1;
    if (entryCount > MAX_IMPORT_ZIP_ENTRY_COUNT) {
      throw new Error(t('txt_import_zip_too_many_files'));
    }
    const name = zipEntryName(entry.name);
    assertSafeZipEntryName(name);
    // The filter sees every entry, including exact duplicates the
    // unzip result record would collapse into one.
    assertNoDuplicateZipEntry(seenEntryKeys, name);
    if (!isImportTextZipCandidate(source, name)) {
      // 1Password/ProtonPass bundles keep attachment bytes under files/
      // (or attachments/); this importer only reads the text payload, so
      // count those entries for the dropped-attachment warning instead
      // of silently discarding them.
      if (/(^|\/)(files|attachments)\//i.test(name) && !name.endsWith('/')) {
        onDroppedAttachmentEntry?.();
      } else if (!name.endsWith('/')) {
        // deep115440 batch5: any other ignored file in the bundle
        // is counted for the summary, not silently discarded.
        onIgnoredEntry?.();
      }
      return false;
    }

    const originalSize = Number(entry.originalSize);
    const compressedSize = Number(entry.size);
    if (!Number.isFinite(originalSize) || originalSize < 0
      || !Number.isFinite(compressedSize) || compressedSize < 0
      || (entry.compression === 0 && compressedSize !== originalSize)) {
      throw new Error(t('txt_import_zip_entry_too_large', { size: formatMiB(MAX_IMPORT_TEXT_ENTRY_BYTES) }));
    }
    assertImportEntrySize(originalSize, MAX_IMPORT_TEXT_ENTRY_BYTES);
    assertImportEntrySize(compressedSize, MAX_IMPORT_TEXT_ENTRY_BYTES);
    totalTextBytes += Math.max(originalSize, compressedSize);
    if (totalTextBytes > MAX_IMPORT_TEXT_ENTRY_BYTES) {
      throw new Error(t('txt_import_zip_expands_too_large', { size: formatMiB(MAX_IMPORT_TEXT_ENTRY_BYTES) }));
    }
    return true;
  };
}

export function readZipText(
  bytes: Uint8Array, source: ImportSourceId
): { text: string; droppedAttachmentCount: number; ignoredEntryCount: number } {
  assertImportZipSize(bytes.byteLength);
  let droppedAttachmentCount = 0;
  let ignoredEntryCount = 0;
  const unzippedRaw = unzipSyncCapped(bytes, {
    filter: createImportTextZipFilter(
      source,
      () => { droppedAttachmentCount += 1; },
      () => { ignoredEntryCount += 1; }
    ),
  });
  const unzipped: Record<string, Uint8Array> = {};
  const seenUnzippedKeys = new Set<string>();
  for (const [rawName, entryBytes] of Object.entries(unzippedRaw)) {
    const name = zipEntryName(rawName);
    assertSafeZipEntryName(name);
    assertNoDuplicateZipEntry(seenUnzippedKeys, name);
    assertImportEntrySize(entryBytes.byteLength, MAX_IMPORT_TEXT_ENTRY_BYTES);
    unzipped[name] = entryBytes;
  }
  const fileNames = Object.keys(unzipped);
  if (!fileNames.length) throw new Error(t('txt_import_empty_zip_archive'));

  const preferred = source === 'onepassword_1pux' ? ['export.data', 'export.json'] : ['protonpass.json', 'export.json'];
  // deep37440: collect every canonical candidate first — two
  // different canonical payloads (export.data AND export.json)
  // are ambiguous, and a bundle with several non-canonical JSON
  // files must refuse instead of silently taking the first.
  const canonicalHits: string[] = [];
  for (const p of preferred) {
    // deep23040: the basename must match exactly (root entry or a
    // '/'-delimited tail) — 'xexport.json' is not the canonical
    // payload — and two same-basename candidates in different
    // folders are ambiguous, so refuse instead of picking the first.
    const hits = fileNames.filter((n) => {
      const lower = n.toLowerCase();
      return lower === p || lower.endsWith(`/${p}`);
    });
    if (hits.length > 1) throw new Error(t('txt_import_zip_duplicate_data_json'));
    canonicalHits.push(...hits);
  }
  if (canonicalHits.length > 1) throw new Error(t('txt_import_zip_duplicate_data_json'));
  if (canonicalHits.length === 1) {
    // Candidate JSON files beside the canonical payload were not
    // read; count them as ignored instead of dropping silently.
    ignoredEntryCount += fileNames.length - 1;
    return { text: decodeImportTextBytes(unzipped[canonicalHits[0]]), droppedAttachmentCount, ignoredEntryCount };
  }

  const jsonCandidates = fileNames.filter(
    (n) => n.toLowerCase().endsWith('.json') || n.toLowerCase().endsWith('.data'));
  if (jsonCandidates.length > 1) throw new Error(t('txt_import_zip_duplicate_data_json'));
  if (jsonCandidates.length === 1) {
    ignoredEntryCount += fileNames.length - 1;
    return { text: decodeImportTextBytes(unzipped[jsonCandidates[0]]), droppedAttachmentCount, ignoredEntryCount };
  }
  throw new Error(t('txt_import_no_json_found_in_zip'));
}

async function readImportText(
  file: File,
  source: ImportSourceId
): Promise<{ text: string; droppedAttachmentCount: number; ignoredEntryCount: number }> {
  if (source !== 'onepassword_1pux' && source !== 'protonpass_json') {
    assertImportTextFileSize(
      file.size,
      source === 'nodewarden_json' ? NODEWARDEN_JSON_MAX_IMPORT_BYTES : MAX_IMPORT_TEXT_ENTRY_BYTES
    );
    // Decode from bytes, not file.text(): UTF-16 CSV/JSON exports
    // must be detected and decoded (or rejected), not turned into
    // NUL-riddled garbage items reported as a successful import.
    return { text: decodeImportTextBytes(new Uint8Array(await file.arrayBuffer())), droppedAttachmentCount: 0, ignoredEntryCount: 0 };
  }
  assertImportZipSize(file.size);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (isZipPayload(bytes)) return readZipText(bytes, source);
  assertImportTextFileSize(bytes.byteLength);
  return { text: decodeImportTextBytes(bytes), droppedAttachmentCount: 0, ignoredEntryCount: 0 };
}

// deep31440: import options are snapshotted when the import starts
// and threaded through every later stage (password dialog, ZIP
// password dialog, chunking, idempotency scope). Changing the form
// while a dialog is open must not silently change what gets imported
// or where it lands.
interface ImportOptionsSnapshot {
  source: ImportSourceId;
  file: File | null;
  folderMode: 'original' | 'none' | 'target';
  targetFolderId: string;
  skipDuplicates: boolean;
}

interface PendingPasswordImportContext {
  parsed: BitwardenPasswordProtectedInput;
  source: 'bitwarden_json' | 'nodewarden_json' | 'bitwarden_zip';
  attachments: ImportAttachmentFile[];
  options: ImportOptionsSnapshot;
  // deep37440: ignored ZIP entries counted before the password
  // dialog must survive it into the summary.
  extraSkippedCount?: number;
}

interface PendingZipImportContext {
  file: File;
  options: ImportOptionsSnapshot;
}

class ZipNeedsPasswordError extends Error {}
class ZipInvalidPasswordError extends Error {}

function looksLikeZipPasswordError(error: unknown): boolean {
  const message = error instanceof Error ? String(error.message || '').toLowerCase() : '';
  if (!message) return false;
  return message.includes('password') || message.includes('encrypted');
}

function bitwardenZipAttachmentMatch(name: string): RegExpMatchArray | null {
  return name.match(/^attachments\/([^/]+)\/(.+)$/i);
}

function zipJsEntrySize(entry: unknown): number | null {
  const size = (entry as { uncompressedSize?: unknown })?.uncompressedSize;
  return typeof size === 'number' && Number.isSafeInteger(size) && size >= 0 ? size : null;
}

function validateBitwardenZipEntries(entries: Awaited<ReturnType<ZipReader<unknown>['getEntries']>>): void {
  if (entries.length > MAX_IMPORT_ZIP_ENTRY_COUNT) {
    throw new Error(t('txt_import_zip_too_many_files'));
  }

  let totalAttachmentBytes = 0;
  let dataJsonCount = 0;
  const seenEntryKeys = new Set<string>();
  for (const entry of entries) {
    if (entry.directory) continue;
    const name = zipEntryName(entry.filename);
    assertSafeZipEntryName(name);
    assertNoDuplicateZipEntry(seenEntryKeys, name);
    const lower = name.toLowerCase();
    if (lower !== 'data.json' && !bitwardenZipAttachmentMatch(name)) continue;
    // deep1320: duplicate data.json entries are ambiguous; refuse
    // instead of silently letting the last one win.
    if (lower === 'data.json' && ++dataJsonCount > 1) {
      throw new Error(t('txt_import_zip_duplicate_data_json'));
    }
    const size = zipJsEntrySize(entry);
    if (size == null) throw new Error(t('txt_import_zip_entry_too_large', { size: formatMiB(MAX_IMPORT_TEXT_ENTRY_BYTES) }));
    if (lower === 'data.json') {
      assertImportEntrySize(size, MAX_IMPORT_TEXT_ENTRY_BYTES);
    } else {
      assertImportEntrySize(size, MAX_IMPORT_ATTACHMENT_BYTES);
      totalAttachmentBytes += size;
      if (totalAttachmentBytes > MAX_IMPORT_ATTACHMENT_TOTAL_BYTES) {
        throw new Error(t('txt_import_zip_expands_too_large', { size: formatMiB(MAX_IMPORT_ATTACHMENT_TOTAL_BYTES) }));
      }
    }
  }
}

export async function readBitwardenZipPayload(
  file: File,
  passwordRaw: string
): Promise<{ jsonText: string; attachments: ImportAttachmentFile[]; ignoredEntryCount: number }> {
  const password = String(passwordRaw || '');
  assertImportZipSize(file.size);
  const reader = new ZipReader(new BlobReader(file), { useWebWorkers: false });
  try {
    const entries = await reader.getEntries();
    if (!entries.length) throw new Error(t('txt_import_empty_zip_archive'));
    validateBitwardenZipEntries(entries);

    let jsonText = '';
    let totalAttachmentBytes = 0;
    // deep37440: entries that are neither data.json nor
    // attachments/<id>/<file> are counted for the summary instead
    // of vanishing silently.
    let ignoredEntryCount = 0;
    const attachments: ImportAttachmentFile[] = [];
    const options = password ? { password } : undefined;

    for (const entry of entries) {
      if (entry.directory) continue;
      const name = zipEntryName(entry.filename);
      if (!name) continue;
      assertSafeZipEntryName(name);

      const lower = name.toLowerCase();
      const attachmentMatch = bitwardenZipAttachmentMatch(name);
      if (lower !== 'data.json' && !attachmentMatch) {
        ignoredEntryCount += 1;
        continue;
      }
      const maxBytes = lower === 'data.json'
        ? Math.min(zipJsEntrySize(entry)!, MAX_IMPORT_TEXT_ENTRY_BYTES)
        : Math.min(zipJsEntrySize(entry)!, MAX_IMPORT_ATTACHMENT_BYTES, MAX_IMPORT_ATTACHMENT_TOTAL_BYTES - totalAttachmentBytes);
      const chunks: Uint8Array[] = [];
      let byteLength = 0;
      await entry.getData(new WritableStream<Uint8Array>({
        write(chunk) {
          byteLength += chunk.byteLength;
          assertImportEntrySize(byteLength, maxBytes);
          chunks.push(chunk.slice());
        },
      }), options);
      const bytes = new Uint8Array(byteLength);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      if (lower === 'data.json') {
        assertImportEntrySize(bytes.byteLength, MAX_IMPORT_TEXT_ENTRY_BYTES);
        jsonText = decodeImportTextBytes(bytes);
        continue;
      }

      if (!attachmentMatch) continue;
      assertImportEntrySize(bytes.byteLength, MAX_IMPORT_ATTACHMENT_BYTES);
      totalAttachmentBytes += bytes.byteLength;
      if (totalAttachmentBytes > MAX_IMPORT_ATTACHMENT_TOTAL_BYTES) {
        throw new Error(t('txt_import_zip_expands_too_large', { size: formatMiB(MAX_IMPORT_ATTACHMENT_TOTAL_BYTES) }));
      }
      const sourceCipherId = String(attachmentMatch[1] || '').trim() || null;
      const fileName = String(attachmentMatch[2] || '').trim() || 'attachment.bin';
      attachments.push({
        sourceCipherId,
        sourceCipherIndex: null,
        fileName,
        bytes,
      });
    }

    if (!jsonText) throw new Error(t('txt_import_data_json_not_found'));
    return { jsonText, attachments, ignoredEntryCount };
  } catch (error) {
    if (looksLikeZipPasswordError(error)) {
      if (!password) throw new ZipNeedsPasswordError(t('txt_import_zip_password_required'));
      throw new ZipInvalidPasswordError(t('txt_import_invalid_zip_password'));
    }
    if (!password && error instanceof Error && /invalid|corrupt|unsupported/.test(error.message.toLowerCase())) {
      throw error;
    }
    throw error;
  } finally {
    await reader.close();
  }
}


// deep55440 E1: a NodeWarden JSON fed to the plain Bitwarden JSON
// (or ZIP) source carries its attachment bytes in
// nodewardenAttachments / nodewardenAttachmentsEnc records. Those
// used to be ignored entirely — the items imported and every
// attachment silently vanished. Detect the records in
// runBitwardenJsonImport and mount them like the NodeWarden
// source does.
export function hasNodeWardenAttachmentRecords(parsed: unknown): boolean {
  if (!isRecord(parsed)) return false;
  return parsed.nodewardenAttachments != null
    || (typeof parsed.nodewardenAttachmentsEnc === 'string'
      && parsed.nodewardenAttachmentsEnc.trim() !== '');
}

// Merge extracted NodeWarden attachments with attachments already
// bundled by another route (a ZIP's attachments/ entries, or the
// NodeWarden source's own extraction) without double-mounting the
// same file: identity is resolved target cipher + content hash.
// ZIP entries carry no recorded hash, so theirs is computed.
// Attachments whose target cannot be resolved uniquely keep a
// coordinate-based identity and are never merged away — they fail
// loudly downstream instead of being guessed onto an item.
export async function mergeImportAttachmentsByTargetHash(
  existing: ImportAttachmentFile[],
  incoming: ImportAttachmentFile[],
  ciphers: Array<Record<string, unknown>>
): Promise<ImportAttachmentFile[]> {
  const targetKey = (attachment: ImportAttachmentFile): string => {
    const index = attachment.sourceCipherIndex;
    if (typeof index === 'number' && Number.isInteger(index) && index >= 0) {
      return `index:${index}`;
    }
    const id = String(attachment.sourceCipherId || '').trim();
    if (id) {
      const matches = ciphers
        .map((cipher, i) => (String(cipher?.id || '').trim() === id ? i : -1))
        .filter((i) => i >= 0);
      if (matches.length === 1) return `index:${matches[0]}`;
      return `id:${id}`;
    }
    return 'unresolved';
  };
  // Only incoming records dedupe against the existing bundle: two
  // identical files on one cipher within a single bundle are two
  // attachments and both mount.
  const identityOf = async (attachment: ImportAttachmentFile): Promise<string> => {
    const hash = String(attachment.sha256 || '').trim().toLowerCase()
      || await sha256HexOfBytes(attachment.bytes);
    return `${targetKey(attachment)}\n${hash}`;
  };
  const existingIdentities = new Set<string>();
  for (const attachment of existing) existingIdentities.add(await identityOf(attachment));
  const out: ImportAttachmentFile[] = [...existing];
  for (const attachment of incoming) {
    if (existingIdentities.has(await identityOf(attachment))) continue;
    out.push(attachment);
  }
  return out;
}

// A file that yields zero items (wrong format selected, empty export, or
// every entry skipped) must fail loudly instead of reporting a successful
// import of nothing.
function assertImportPayloadNotEmpty(payload: CiphersImportPayload): void {
  // deep115440 batch5: a folder-only file (declared empty
  // folders, no items) is a real import, not an empty one.
  if (!payload.ciphers.length && !(payload.folders || []).length) {
    throw new Error(t('txt_import_no_items_found', {
      count: String((payload.skippedCount || 0) + (payload.unsupportedSectionCount || 0)),
    }));
  }
}

export default function ImportPage({ onImport, onImportEncryptedRaw, accountKeys, onNotify, folders, onExport }: ImportPageProps) {
  const [source, setSource] = useState<ImportSourceId>('bitwarden_json');
  const [file, setFile] = useState<File | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isPasswordSubmitting, setIsPasswordSubmitting] = useState(false);
  const [passwordDialogOpen, setPasswordDialogOpen] = useState(false);
  const [importPassword, setImportPassword] = useState('');
  const [pendingPasswordImport, setPendingPasswordImport] = useState<PendingPasswordImportContext | null>(null);
  const [zipPasswordDialogOpen, setZipPasswordDialogOpen] = useState(false);
  const [zipImportPassword, setZipImportPassword] = useState('');
  const [pendingZip, setPendingZip] = useState<PendingZipImportContext | null>(null);
  const [isZipPasswordSubmitting, setIsZipPasswordSubmitting] = useState(false);
  const [folderMode, setFolderMode] = useState<'original' | 'none' | 'target'>('original');
  // Exact duplicates inside one file (same type/name/credentials/
  // notes/fields) are skipped by default so re-importing a file that
  // already contains doubles does not multiply them; unchecking
  // imports every row and the summary still reports the count.
  // Duplicates against the existing vault cannot be detected here
  // (this page never receives vault ciphers).
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const [targetFolderId, setTargetFolderId] = useState('');
  // Default to an encrypted, password-protected export: a plaintext
  // default made the easiest path the one that writes every secret to
  // disk unprotected. Plaintext formats remain selectable explicitly.
  const [exportFormat, setExportFormat] = useState<ExportFormatId>('bitwarden_encrypted_json');
  const [encryptedJsonMode, setEncryptedJsonMode] = useState<EncryptedJsonMode>('password');
  const [exportPassword, setExportPassword] = useState('');
  const [exportPasswordConfirm, setExportPasswordConfirm] = useState('');
  const [zipPassword, setZipPassword] = useState('');
  const [zipPasswordConfirm, setZipPasswordConfirm] = useState('');
  const [isExporting, setIsExporting] = useState(false);
  const [exportAuthDialogOpen, setExportAuthDialogOpen] = useState(false);
  const [exportAuthPassword, setExportAuthPassword] = useState('');
  // deep127440 batchB: a selected import file or a typed
  // import/export password is unsaved page state — a shell link,
  // refresh, or the cross-tab locale reload silently dropped it.
  // Guard navigation like the vault editor; beforeunload covers
  // refresh and the locale reload.
  const [discardDraftConfirmOpen, setDiscardDraftConfirmOpen] = useState(false);
  const pendingDiscardActionRef = useRef<(() => void) | null>(null);
  const importDraftDirty = !!file
    || !!importPassword || !!zipImportPassword
    || !!exportPassword || !!exportPasswordConfirm
    || !!zipPassword || !!zipPasswordConfirm
    || !!exportAuthPassword;
  const importDraftDirtyRef = useRef(false);
  importDraftDirtyRef.current = importDraftDirty;
  const requestDiscardImportDraft = useCallback((action: () => void): void => {
    if (!importDraftDirtyRef.current) {
      action();
      return;
    }
    pendingDiscardActionRef.current = action;
    setDiscardDraftConfirmOpen(true);
  }, []);
  useEffect(() => {
    if (!importDraftDirty || typeof window === 'undefined') return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [importDraftDirty]);
  useEffect(
    () => installDirtyDraftLinkGuard(
      () => importDraftDirtyRef.current,
      requestDiscardImportDraft
    ),
    [requestDiscardImportDraft]
  );
  const [importSummary, setImportSummary] = useState<ImportResultSummary | null>(null);
  // One idempotency key per selected file + source + folder options.
  // Retrying the same import after a failure reuses the key so the
  // server deduplicates rows that already committed; selecting the file
  // again (a new File object) mints a fresh key, so an intentional
  // re-import still creates a new copy.
  const importAttemptRef = useRef<{ file: File; scope: string; key: string } | null>(null);
  const importSubmitInFlightRef = useRef(false);
  const passwordImportInFlightRef = useRef(false);
  const zipImportInFlightRef = useRef(false);
  function snapshotImportOptions(): ImportOptionsSnapshot {
    return { source, file, folderMode, targetFolderId, skipDuplicates };
  }
  function currentImportIdempotencyKey(options: ImportOptionsSnapshot): string {
    const scope = `${options.source}|${options.folderMode}|${options.folderMode === 'target' ? options.targetFolderId : ''}|dup:${options.skipDuplicates ? 'skip' : 'keep'}`;
    const snapshotFile = options.file;
    const current = importAttemptRef.current;
    if (snapshotFile && current && current.file === snapshotFile && current.scope === scope) return current.key;
    const key = typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `import-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
    if (snapshotFile) importAttemptRef.current = { file: snapshotFile, scope, key };
    return key;
  }

  useDialogLifecycle(!!importSummary, importSummary ? () => setImportSummary(null) : null);
  const importSummaryTrap = useDialogFocusTrap<HTMLElement>(!!importSummary);
  const commonSourceSet = new Set<ImportSourceId>(COMMON_IMPORT_SOURCE_IDS);
  const commonSources = IMPORT_SOURCES.filter((item) => commonSourceSet.has(item.id as ImportSourceId));
  const otherSources = IMPORT_SOURCES.filter((item) => !commonSourceSet.has(item.id as ImportSourceId));


  // Single entry point for every import flow: applies the duplicate
  // option, runs the oversized-field precheck, and splits payloads
  // over the server's per-request item limit into sequential chunks
  // (each with its own idempotency key derived from the file key, so
  // a retry deduplicates chunk by chunk). Summaries are aggregated;
  // server skipped-item indexes are mapped back to file coordinates.
  async function runImportWithChunks(
    run: ImportPageProps['onImport'],
    payload: CiphersImportPayload,
    attachments: ImportAttachmentFile[],
    options: ImportOptionsSnapshot,
    plaintextDraftConversion = false
  ): Promise<ImportResultSummary> {
    const oversizedRows = findOversizedImportFields(payload)
      // Folder names only reach the server in 'original' folder mode;
      // warning about them when folders are dropped/replaced would be
      // a false alarm.
      .filter((row) => options.folderMode === 'original' || row.field !== 'folder.name');
    const oversizedWarnings = oversizedRows
      .map(
        (row) => t('txt_import_oversized_field_row', {
          name: row.name,
          field: row.field,
          estimated: String(row.estimatedEncLength),
          limit: String(row.limit),
        })
      );
    let working = payload;
    let workingAttachments = attachments;
    let duplicateCount = 0;
    // Same content filed in different folders is two attributions,
    // not a duplicate — but only when folders are actually imported.
    // In 'none'/'target' mode every copy lands in the same place, so
    // folder distinction must not keep true duplicates apart.
    const dedupeOptions = { folderDistinction: options.folderMode === 'original' };
    if (options.skipDuplicates) {
      const deduped = dedupeImportPayload(payload, dedupeOptions);
      working = deduped.payload;
      duplicateCount = deduped.duplicateCount;
      if (duplicateCount > 0) {
        // Attachments aimed at a skipped duplicate land on the kept
        // copy, by index or by source id, with both coordinates
        // rewritten; otherwise they fail on every retry.
        workingAttachments = remapImportAttachmentsAfterDedupe(
          attachments,
          payload.ciphers,
          deduped.indexMap,
          working.ciphers
        );
      }
    } else {
      duplicateCount = countImportDuplicates(payload, dedupeOptions);
    }

    // Precheck (deep600): an oversized folder name is named in the
    // warnings above and the folder is dropped here, before chunking,
    // so it cannot poison its chunk (and abort every later chunk,
    // losing the summary). Its items import unfiled; relationships to
    // kept folders are remapped to their new indexes. The server
    // applies the same per-folder skip for other clients.
    if (options.folderMode === 'original') {
      const oversizedFolderIndexes = new Set(
        oversizedRows.filter((row) => row.field === 'folder.name').map((row) => row.index)
      );
      if (oversizedFolderIndexes.size > 0 && working.folders?.length) {
        const keptFolderIndex = new Map<number, number>();
        const keptFolders = working.folders.filter((_, index) => {
          if (oversizedFolderIndexes.has(index)) return false;
          keptFolderIndex.set(index, keptFolderIndex.size);
          return true;
        });
        const keptRelationships = (working.folderRelationships || []).flatMap((rel) => {
          const value = keptFolderIndex.get(rel.value);
          return value === undefined ? [] : [{ key: rel.key, value }];
        });
        // deep120240 batchC L5: relationships discarded with an
        // oversized folder are counted for the summary instead
        // of vanishing (items import unfiled).
        const discardedRelationships =
          (working.folderRelationships || []).length - keptRelationships.length;
        working = {
          ...working,
          folders: keptFolders,
          folderRelationships: keptRelationships,
          ...(discardedRelationships > 0
            ? {
                skippedRelationshipCount:
                  (working.skippedRelationshipCount || 0) + discardedRelationships,
              }
            : {}),
        };
      }
    }

    // Hold back id-only attachments whose source id matches several
    // ciphers in the whole payload: chunk routing would otherwise
    // send them with the first match's chunk, where the per-chunk
    // resolver sees a unique id and mounts the file on a guess.
    // They are reported as failed attachments below instead.
    // deep115440 batch5: recheck the 200-field / 100-URI caps
    // after every preservation step. Payload-level excess is
    // truncated and counted here; on the plaintext route the
    // draft conversion preserves unmapped data as extra fields,
    // so its excess is counted too (the draft builder drops only
    // that excess instead of the server skipping the whole item).
    {
      let truncatedFields = 0;
      let truncatedUris = 0;
      working = {
        ...working,
        ciphers: (working.ciphers || []).map((cipher) => {
          let next = cipher;
          if (Array.isArray(cipher.fields) && cipher.fields.length > 200) {
            truncatedFields += cipher.fields.length - 200;
            next = { ...next, fields: cipher.fields.slice(0, 200) };
          }
          const login = cipher.login as Record<string, unknown> | null;
          if (login && Array.isArray(login.uris) && login.uris.length > 100) {
            truncatedUris += login.uris.length - 100;
            next = { ...next, login: { ...login, uris: login.uris.slice(0, 100) } };
          }
          return next;
        }),
      };
      // deep127440 batchB: sealed `data` blobs and unencodable
      // preserved values dropped by draft conversion are counted
      // into the same summary warnings.
      let droppedSealedData = 0;
      let droppedUnencodable = 0;
      if (plaintextDraftConversion) {
        for (const cipher of working.ciphers || []) {
          const draft = importCipherToDraft(cipher, null) as unknown as Record<string, unknown>;
          truncatedFields += Number(draft.droppedFieldCount || 0) || 0;
          truncatedUris += Number(draft.droppedUriCount || 0) || 0;
          droppedSealedData += Number(draft.droppedSealedDataCount || 0) || 0;
          droppedUnencodable += Number(draft.droppedUnencodableCount || 0) || 0;
        }
      }
      if (truncatedFields + truncatedUris + droppedSealedData + droppedUnencodable > 0) {
        working.unsupportedSectionCount =
          (working.unsupportedSectionCount || 0) + truncatedFields + truncatedUris
          + droppedSealedData + droppedUnencodable;
        working.unsupportedSections = [...new Set([
          ...(working.unsupportedSections || []),
          ...(truncatedFields > 0 ? ['custom fields over the 200 limit (truncated)'] : []),
          ...(truncatedUris > 0 ? ['login URIs over the 100 limit (truncated)'] : []),
          ...(droppedSealedData > 0 ? ['sealed item data (not imported)'] : []),
          ...(droppedUnencodable > 0 ? ['deeply nested values (not imported)'] : []),
        ])];
      }
    }

    const partitioned = partitionAmbiguousIdOnlyAttachments(workingAttachments, working.ciphers);
    workingAttachments = partitioned.mountable;
    const ambiguousAttachments = partitioned.ambiguous;

    // Attachments whose source index names no cipher in the payload
    // match no chunk's index range and would silently disappear.
    // Hold them back and report them as failed below.
    const ranged = partitionOutOfRangeIndexAttachments(workingAttachments, working.ciphers.length);
    workingAttachments = ranged.mountable;
    const outOfRangeAttachments = ranged.outOfRange;

    const chunks = chunkImportPayload(working);
    const baseKey = currentImportIdempotencyKey(options);
    const indexBySourceId = new Map<string, number>();
    working.ciphers.forEach((cipher, index) => {
      const id = String((cipher as Record<string, unknown>)?.id || '').trim();
      if (id && !indexBySourceId.has(id)) indexBySourceId.set(id, index);
    });
    const attachmentTargetIndex = (attachment: ImportAttachmentFile): number | null => {
      if (attachment.sourceCipherIndex != null) return attachment.sourceCipherIndex;
      const id = String(attachment.sourceCipherId || '').trim();
      return id && indexBySourceId.has(id) ? indexBySourceId.get(id)! : null;
    };

    let aggregate: ImportResultSummary | null = null;
    // deep5280: a skipped folder rides in every chunk containing
    // its ciphers, so per-chunk skipped counts repeat it; collect
    // distinct source-folder indexes for the summary instead.
    const skippedSourceFolders = new Set<number>();
    for (const [chunkIndex, chunk] of chunks.entries()) {
      const chunkAttachments = workingAttachments
        .filter((attachment) => {
          const target = attachmentTargetIndex(attachment);
          if (target == null) return chunkIndex === 0;
          return target >= chunk.cipherStart && target < chunk.cipherStart + chunk.cipherCount;
        })
        .map((attachment) => attachment.sourceCipherIndex == null
          ? attachment
          : { ...attachment, sourceCipherIndex: attachment.sourceCipherIndex - chunk.cipherStart });
      const summary = await run(
        chunk.payload,
        {
          folderMode: options.folderMode,
          targetFolderId: options.folderMode === 'target' ? options.targetFolderId || null : null,
          idempotencyKey: chunks.length > 1 ? `${baseKey}:${chunkIndex}` : baseKey,
          importBaseKey: baseKey,
          folderSourceIndexes: chunk.folderIndexes,
        },
        chunkAttachments
      );
      const shiftedSkipped = summary.serverSkippedItems.map((row) => ({
        ...row,
        index: row.index + chunk.cipherStart,
      }));
      const shiftedSkippedNested = (summary.serverSkippedNestedItems || []).map((row) => ({
        ...row,
        index: row.index + chunk.cipherStart,
      }));
      for (const localIndex of summary.skippedFolderIndexes || []) {
        const sourceIndex = chunk.folderIndexes[localIndex];
        if (sourceIndex !== undefined) skippedSourceFolders.add(sourceIndex);
      }
      if (!aggregate) {
        aggregate = { ...summary, serverSkippedItems: shiftedSkipped, serverSkippedNestedItems: shiftedSkippedNested };
      } else {
        const typeCounts: Map<string, number> = new Map(aggregate.typeCounts.map((row) => [row.label, row.count] as [string, number]));
        for (const row of summary.typeCounts) typeCounts.set(row.label, (typeCounts.get(row.label) || 0) + row.count);
        aggregate = {
          totalItems: aggregate.totalItems + summary.totalItems,
          skippedCount: aggregate.skippedCount + summary.skippedCount,
          folderCount: aggregate.folderCount + summary.folderCount,
          typeCounts: [...typeCounts.entries()].map(([label, count]) => ({ label, count })),
          attachmentCount: aggregate.attachmentCount + summary.attachmentCount,
          importedAttachmentCount: aggregate.importedAttachmentCount + summary.importedAttachmentCount,
          failedAttachments: [...aggregate.failedAttachments, ...summary.failedAttachments],
          droppedAttachmentCount: aggregate.droppedAttachmentCount + summary.droppedAttachmentCount,
          droppedPasskeyCount: aggregate.droppedPasskeyCount + summary.droppedPasskeyCount,
          droppedHistoryCount: aggregate.droppedHistoryCount + summary.droppedHistoryCount,
          serverSkippedItems: [...aggregate.serverSkippedItems, ...shiftedSkipped],
          unsupportedSectionCount: aggregate.unsupportedSectionCount + summary.unsupportedSectionCount,
          unsupportedSections: [...new Set([...aggregate.unsupportedSections, ...summary.unsupportedSections])],
          additionalGroupingCount: (aggregate.additionalGroupingCount || 0) + (summary.additionalGroupingCount || 0),
          skippedFolderCount: (aggregate.skippedFolderCount || 0) + (summary.skippedFolderCount || 0),
          skippedRelationshipCount: (aggregate.skippedRelationshipCount || 0) + (summary.skippedRelationshipCount || 0),
          skippedFolderIndexes: [],
          skippedNestedCount: (aggregate.skippedNestedCount || 0) + (summary.skippedNestedCount || 0),
          serverSkippedNestedItems: [...(aggregate.serverSkippedNestedItems || []), ...shiftedSkippedNested],
        };
      }
    }
    const result = aggregate!;
    // deep1320: a folder spanning chunks rides in every chunk, so
    // the summed per-chunk folderCount double-counts it; report the
    // distinct source folders instead. deep117840 D3: count by
    // source index, not by id/name — same-name source folders are
    // distinct folders (the server creates each one), and folders
    // with a blank name still count; name-based dedupe undercounted
    // both, and skippedSourceFolders is already index-based.
    // deep120240 batchC L4: the plaintext route merges same-name
    // source folders into one folder per distinct name
    // (importVault keys folders by name), so count distinct
    // names there; the encrypted-raw route creates each source
    // folder entry, so it keeps the per-entry count.
    // plaintextDraftConversion is the existing route flag.
    const distinctFolderNames = new Set(
      (working.folders || [])
        .map((folder) => String((folder as Record<string, unknown>)?.name || '').trim())
        .filter(Boolean)
    );
    result.folderCount = options.folderMode === 'original'
      ? Math.max(0, (plaintextDraftConversion
          ? distinctFolderNames.size
          : (working.folders || []).length) - skippedSourceFolders.size)
      : 0;
    // Distinct source folders skipped, not the per-chunk sum.
    result.skippedFolderCount = options.folderMode === 'original'
      ? skippedSourceFolders.size
      : (result.skippedFolderCount || 0);
    result.skippedFolderIndexes = [];
    const heldBackAttachments = [...ambiguousAttachments, ...outOfRangeAttachments];
    if (heldBackAttachments.length) {
      result.attachmentCount += heldBackAttachments.length;
      result.failedAttachments = [
        ...result.failedAttachments,
        ...heldBackAttachments.map((attachment) => ({
          fileName: String(attachment.fileName || '').trim() || 'attachment.bin',
          reason: t('txt_import_attachment_target_not_found'),
        })),
      ];
    }
    result.duplicateCount = duplicateCount;
    result.duplicatesSkipped = options.skipDuplicates;
    result.oversizedWarnings = oversizedWarnings;
    return result;
  }

  async function runBitwardenJsonImport(
    parsed: unknown,
    attachments: ImportAttachmentFile[],
    extraSkippedCount: number,
    options: ImportOptionsSnapshot,
    nodeWardenAlreadyExtracted = false
  ): Promise<ImportResultSummary> {
    // deep55440 E1: wrong-source NodeWarden records (see
    // hasNodeWardenAttachmentRecords) are extracted and mounted
    // here; the NodeWarden source passes
    // nodeWardenAlreadyExtracted so its records are not read (or
    // their skipped count charged) twice.
    let extractedAttachments: ImportAttachmentFile[] = [];
    let extractedSkippedCount = 0;
    let unmountedEncryptedAttachments = false;
    if (!nodeWardenAlreadyExtracted && hasNodeWardenAttachmentRecords(parsed)) {
      const record = parsed as Record<string, unknown>;
      const hasEncryptedRecords = typeof record.nodewardenAttachmentsEnc === 'string'
        && record.nodewardenAttachmentsEnc.trim() !== '';
      if (hasEncryptedRecords && (!accountKeys?.encB64 || !accountKeys?.macB64)) {
        // No account key to open the encrypted records on this
        // route: import the items and warn, instead of silently
        // dropping the attachments or failing the whole import.
        // Plain records alongside still mount.
        unmountedEncryptedAttachments = true;
        const direct = await parseNodeWardenAttachmentArray(record.nodewardenAttachments);
        extractedAttachments = direct.attachments;
        extractedSkippedCount = direct.skippedCount;
      } else {
        const bundled = await extractNodeWardenAttachments(parsed);
        extractedAttachments = bundled.attachments;
        extractedSkippedCount = bundled.skippedCount;
      }
    }
    const noteUnmountedEncrypted = (payload: CiphersImportPayload): void => {
      if (!unmountedEncryptedAttachments) return;
      payload.droppedAttachmentCount = (payload.droppedAttachmentCount || 0) + 1;
      payload.unsupportedSectionCount = (payload.unsupportedSectionCount || 0) + 1;
      payload.unsupportedSections = [...new Set([
        ...(payload.unsupportedSections || []),
        'nodewardenAttachmentsEnc (encrypted attachment records not imported)',
      ])];
    };
    if (isRecord(parsed) && parsed.encrypted === true) {
      const accountEncrypted = parsed as BitwardenJsonInput;
      if (!accountKeys?.encB64 || !accountKeys?.macB64) {
        throw new Error(t('txt_vault_key_unavailable'));
      }
      const validation = String(accountEncrypted.encKeyValidation_DO_NOT_EDIT || '').trim();
      if (!validation) throw new Error(t('txt_invalid_encrypted_export'));
      const accountEncKey = base64ToBytes(accountKeys.encB64);
      const accountMacKey = base64ToBytes(accountKeys.macB64);
      try {
        await decryptStr(validation, accountEncKey, accountMacKey);
      } catch {
        throw new Error(t('txt_export_belongs_to_another_account'));
      } finally {
        accountEncKey.fill(0);
        accountMacKey.fill(0);
      }
      const encryptedPayload = normalizeBitwardenEncryptedAccountImport(accountEncrypted);
      encryptedPayload.skippedCount = (encryptedPayload.skippedCount || 0)
        + extraSkippedCount + extractedSkippedCount;
      attachments = extractedAttachments.length
        ? await mergeImportAttachmentsByTargetHash(
            attachments, extractedAttachments, encryptedPayload.ciphers)
        : attachments;
      // Attachment metadata only counts as dropped when the bytes are
      // not bundled with this import (ZIP / NodeWarden attachments).
      // Bundled bytes whose cipher index is out of range mount
      // nothing, so they do not offset the dropped warning.
      encryptedPayload.droppedAttachmentCount = Math.max(
        0,
        (encryptedPayload.droppedAttachmentCount || 0) -
          countMountableBundledAttachments(attachments, encryptedPayload.ciphers.length, encryptedPayload.ciphers)
      );
      noteUnmountedEncrypted(encryptedPayload);
      assertImportPayloadNotEmpty(encryptedPayload);
      return runImportWithChunks(onImportEncryptedRaw, encryptedPayload, attachments, options);
    }
    const payload = normalizeBitwardenImport(parsed);
    payload.skippedCount = (payload.skippedCount || 0)
      + extraSkippedCount + extractedSkippedCount;
    attachments = extractedAttachments.length
      ? await mergeImportAttachmentsByTargetHash(attachments, extractedAttachments, payload.ciphers)
      : attachments;
    payload.droppedAttachmentCount = Math.max(
      0,
      (payload.droppedAttachmentCount || 0) -
        countMountableBundledAttachments(attachments, payload.ciphers.length, payload.ciphers)
    );
    noteUnmountedEncrypted(payload);
    assertImportPayloadNotEmpty(payload);
    return runImportWithChunks(onImport, payload, attachments, options, true);
  }

  async function extractNodeWardenAttachments(
    parsed: unknown
  ): Promise<{ attachments: ImportAttachmentFile[]; skippedCount: number }> {
    if (!isRecord(parsed)) return { attachments: [], skippedCount: 0 };
    const direct = await parseNodeWardenAttachmentArray(parsed.nodewardenAttachments);
    const encryptedPayload = String(parsed.nodewardenAttachmentsEnc || '').trim();
    // deep37440: both the plain and encrypted attachment arrays
    // present — the encrypted half used to be silently ignored
    // whenever the plain half had anything in it. Parse both and
    // merge (identical records deduped by identity+hash).
    if (!encryptedPayload) return direct;
    if (!accountKeys?.encB64 || !accountKeys?.macB64) {
      throw new Error(t('txt_vault_key_unavailable'));
    }
    const accountEnc = base64ToBytes(accountKeys.encB64);
    const accountMac = base64ToBytes(accountKeys.macB64);
    let plain: string;
    try {
      plain = await decryptStr(encryptedPayload, accountEnc, accountMac);
    } finally {
      accountEnc.fill(0);
      accountMac.fill(0);
    }
    const unpacked = JSON.parse(plain) as Record<string, unknown>;
    const encrypted = await parseNodeWardenAttachmentArray(unpacked.nodewardenAttachments);
    const seen = new Set<string>();
    const attachments: ImportAttachmentFile[] = [];
    for (const attachment of [...direct.attachments, ...encrypted.attachments]) {
      const identity = attachment.attachmentId && attachment.sha256
        ? `${attachment.sourceCipherId || ''}\n${attachment.sourceCipherIndex ?? ''}\n${attachment.attachmentId}\n${attachment.sha256}`
        : null;
      if (identity) {
        if (seen.has(identity)) continue;
        seen.add(identity);
      }
      attachments.push(attachment);
    }
    return {
      attachments,
      skippedCount: direct.skippedCount + encrypted.skippedCount,
    };
  }

  async function runNodeWardenJsonImport(parsed: unknown, extraAttachments: ImportAttachmentFile[], options: ImportOptionsSnapshot): Promise<ImportResultSummary> {
    const bundled = await extractNodeWardenAttachments(parsed);
    return runBitwardenJsonImport(
      parsed, [...bundled.attachments, ...extraAttachments], bundled.skippedCount, options, true);
  }

  async function processPasswordProtectedImport(ctx: PendingPasswordImportContext): Promise<ImportResultSummary> {
    const parsed = await decryptPasswordProtectedExport(ctx.parsed, importPassword);
    if (ctx.source === 'nodewarden_json') {
      return runNodeWardenJsonImport(parsed, ctx.attachments, ctx.options);
    }
    return runBitwardenJsonImport(parsed, ctx.attachments, ctx.extraSkippedCount || 0, ctx.options);
  }

  async function handleSubmit() {
    if (importSubmitInFlightRef.current) return;
    const options = snapshotImportOptions();
    if (!options.file) {
      onNotify('error', t('txt_please_select_a_file'));
      return;
    }
    const snapshotFile = options.file;
    importSubmitInFlightRef.current = true;
    setIsSubmitting(true);
    try {
      if (options.source === 'bitwarden_zip') {
        try {
          const bundle = await readBitwardenZipPayload(snapshotFile, '');
          let parsed: unknown;
          try {
            parsed = JSON.parse(bundle.jsonText);
          } catch {
            throw new Error(t('txt_import_invalid_json_file'));
          }
          if (isPasswordProtectedExport(parsed)) {
            setPendingPasswordImport({
              parsed,
              source: 'bitwarden_zip',
              attachments: bundle.attachments,
              options,
              extraSkippedCount: bundle.ignoredEntryCount,
            });
            setImportPassword('');
            setPasswordDialogOpen(true);
            return;
          }
          const summary = await runBitwardenJsonImport(parsed, bundle.attachments, bundle.ignoredEntryCount, options);
          setImportSummary(summary);
          setFile(null);
          return;
        } catch (error) {
          if (error instanceof ZipNeedsPasswordError) {
            setPendingZip({ file: snapshotFile, options });
            setZipImportPassword('');
            setZipPasswordDialogOpen(true);
            return;
          }
          throw error;
        }
      }

      const { text, droppedAttachmentCount: zipDroppedAttachmentCount, ignoredEntryCount: zipIgnoredEntryCount } = await readImportText(snapshotFile, options.source);
      if (options.source === 'bitwarden_json' || options.source === 'nodewarden_json') {
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch {
          throw new Error(t('txt_import_invalid_json_file'));
        }
        if (isPasswordProtectedExport(parsed)) {
          setPendingPasswordImport({
            parsed,
            source: options.source,
            attachments: [],
            options,
          });
          setImportPassword('');
          setPasswordDialogOpen(true);
          return;
        }
        const summary =
          options.source === 'nodewarden_json'
            ? await runNodeWardenJsonImport(parsed, [], options)
            : await runBitwardenJsonImport(parsed, [], 0, options);
        setImportSummary(summary);
      } else {
        const payload = parseImportPayloadBySource(options.source, text);
        // deep122640 batch2: attachment references in the text
        // payload and attachment files in the zip bundle are
        // counted separately and added; the old Math.max
        // undercounted whenever both sets were non-empty and
        // only partly overlapping.
        payload.droppedAttachmentCount =
          (payload.droppedAttachmentCount || 0) + zipDroppedAttachmentCount;
        if (zipIgnoredEntryCount > 0) {
          payload.unsupportedSectionCount =
            (payload.unsupportedSectionCount || 0) + zipIgnoredEntryCount;
          payload.unsupportedSections = [...new Set([
            ...(payload.unsupportedSections || []),
            'ignored files in the ZIP bundle (not imported)',
          ])];
        }
        assertImportPayloadNotEmpty(payload);
        const summary = await runImportWithChunks(onImport, payload, [], options, true);
        setImportSummary(summary);
      }
      setFile(null);
    } catch (error) {
      const message = error instanceof Error ? error.message : t('txt_import_failed');
      onNotify('error', message);
    } finally {
      importSubmitInFlightRef.current = false;
      setIsSubmitting(false);
    }
  }

  async function handlePasswordImportConfirm() {
    if (passwordImportInFlightRef.current) return;
    if (!pendingPasswordImport) return;
    passwordImportInFlightRef.current = true;
    setIsPasswordSubmitting(true);
    try {
      const summary = await processPasswordProtectedImport(pendingPasswordImport);
      setImportSummary(summary);
      setFile(null);
      setImportPassword('');
      setPendingPasswordImport(null);
      setPasswordDialogOpen(false);
    } catch (error) {
      const message = error instanceof Error ? error.message : t('txt_import_failed');
      onNotify('error', message);
    } finally {
      passwordImportInFlightRef.current = false;
      setIsPasswordSubmitting(false);
    }
  }

  async function handleZipPasswordImportConfirm() {
    if (zipImportInFlightRef.current) return;
    if (!pendingZip) return;
    const pending = pendingZip;
    const snapshotZipPassword = zipImportPassword;
    zipImportInFlightRef.current = true;
    setIsZipPasswordSubmitting(true);
    try {
      const bundle = await readBitwardenZipPayload(pending.file, snapshotZipPassword);
      let parsed: unknown;
      try {
        parsed = JSON.parse(bundle.jsonText);
      } catch {
        throw new Error(t('txt_import_invalid_json_file'));
      }
      if (isPasswordProtectedExport(parsed)) {
        setPendingPasswordImport({
          parsed,
          source: 'bitwarden_zip',
          attachments: bundle.attachments,
          options: pending.options,
          extraSkippedCount: bundle.ignoredEntryCount,
        });
        setImportPassword('');
        setPasswordDialogOpen(true);
      } else {
        const summary = await runBitwardenJsonImport(parsed, bundle.attachments, bundle.ignoredEntryCount, pending.options);
        setImportSummary(summary);
        setFile(null);
      }
      setZipPasswordDialogOpen(false);
      setPendingZip(null);
      setZipImportPassword('');
    } catch (error) {
      if (error instanceof ZipInvalidPasswordError) {
        onNotify('error', t('txt_import_invalid_zip_password'));
        return;
      }
      const message = error instanceof Error ? error.message : t('txt_import_failed');
      onNotify('error', message);
    } finally {
      zipImportInFlightRef.current = false;
      setIsZipPasswordSubmitting(false);
    }
  }

  const exportNeedsMode =
    exportFormat === 'bitwarden_encrypted_json' ||
    exportFormat === 'bitwarden_encrypted_json_zip' ||
    exportFormat === 'nodewarden_encrypted_json';
  const exportNeedsFilePassword = exportNeedsMode && encryptedJsonMode === 'password';
  const exportIsZip = exportFormat === 'bitwarden_json_zip' || exportFormat === 'bitwarden_encrypted_json_zip';

  async function runExportWithMasterPassword(masterPassword: string): Promise<boolean> {
    const filePassword = exportPassword;
    const zipPass = zipPassword;
    if (exportNeedsFilePassword && !filePassword) {
      onNotify('error', t('txt_import_file_password_required'));
      return false;
    }
    if (exportFormat === 'bitwarden_encrypted_json_zip' && !zipPass) {
      onNotify('error', t('txt_encrypted_zip_password_required'));
      return false;
    }
    // Strength floor + confirmation: a typo'd or weak file/ZIP password
    // either locks the user out of their only backup or leaves the
    // whole vault open to offline guessing.
    if (exportNeedsFilePassword) {
      if (validateExportPasswordStrength(filePassword)) {
        onNotify('error', t('txt_export_password_too_weak'));
        return false;
      }
      if (filePassword !== exportPasswordConfirm) {
        onNotify('error', t('txt_export_passwords_do_not_match'));
        return false;
      }
    }
    if (zipPass) {
      if (validateExportPasswordStrength(zipPass)) {
        onNotify('error', t('txt_export_password_too_weak'));
        return false;
      }
      if (zipPass !== zipPasswordConfirm) {
        onNotify('error', t('txt_export_passwords_do_not_match'));
        return false;
      }
    }

    setIsExporting(true);
    try {
      const exported = await onExport({
        format: exportFormat,
        encryptedJsonMode: exportNeedsMode ? encryptedJsonMode : undefined,
        filePassword: (exportNeedsFilePassword ? exportPassword : undefined),
        zipPassword: exportIsZip ? zipPass : '',
        masterPassword,
      });
      const exportedBytes = exported && typeof exported === 'object'
        ? Number(exported.byteLength || 0) : 0;
      if (exportExceedsImportLimit(exportFormat, exportedBytes)) {
        onNotify('error',
          `Export completed, but the file is ${formatMiB(exportedBytes)} MiB and exceeds `
          + `the ${formatMiB(exportImportLimitBytes(exportFormat))} MiB import limit `
          + 'for this format; it cannot be re-imported as-is.');
      } else {
        onNotify('success', t('txt_export_completed'));
      }
      setExportPassword('');
      setExportPasswordConfirm('');
      setZipPassword('');
      setZipPasswordConfirm('');
      return true;
    } catch (error) {
      const message = error instanceof Error ? error.message : t('txt_export_failed');
      onNotify('error', message);
      return false;
    } finally {
      setIsExporting(false);
    }
  }

  async function handleExportConfirmPassword() {
    if (isExporting) return;
    const masterPassword = String(exportAuthPassword || '');
    if (!masterPassword) {
      onNotify('error', t('txt_master_password_is_required'));
      return;
    }
    const succeeded = await runExportWithMasterPassword(masterPassword);
    if (succeeded) {
      setExportAuthPassword('');
      setExportAuthDialogOpen(false);
    }
  }

  function handleExport() {
    if (exportNeedsFilePassword && validateExportPasswordStrength(exportPassword)) {
      onNotify('error', exportPassword ? t('txt_export_password_too_weak') : t('txt_import_file_password_required'));
      return;
    }
    if (exportNeedsFilePassword && exportPassword !== exportPasswordConfirm) {
      onNotify('error', t('txt_export_passwords_do_not_match'));
      return;
    }
    if (exportFormat === 'bitwarden_encrypted_json_zip' && !zipPassword) {
      onNotify('error', t('txt_encrypted_zip_password_required'));
      return;
    }
    if (zipPassword && validateExportPasswordStrength(zipPassword)) {
      onNotify('error', t('txt_export_password_too_weak'));
      return;
    }
    if (zipPassword && zipPassword !== zipPasswordConfirm) {
      onNotify('error', t('txt_export_passwords_do_not_match'));
      return;
    }
    setExportAuthPassword('');
    setExportAuthDialogOpen(true);
  }

  const importBusy = isSubmitting || isPasswordSubmitting || isZipPasswordSubmitting;
  const exportIsPlaintext =
    exportFormat === 'bitwarden_json' ||
    exportFormat === 'bitwarden_csv' ||
    exportFormat === 'nodewarden_json' ||
    (exportFormat === 'bitwarden_json_zip' && !zipPassword);
  // deep127440 batchB: plain/encrypted Bitwarden JSON carry no
  // attachment files (only ZIP and NodeWarden formats do); CSV
  // already warns about this, JSON silently dropped them.
  const exportExcludesAttachments =
    exportFormat === 'bitwarden_json' || exportFormat === 'bitwarden_encrypted_json';

  return (
    <div className="import-export-page">
      <div className="import-export-panels">
      <section className="card import-export-panel">
        <h3>{t('txt_import')}</h3>
        <p className="backup-inline-note">{t('txt_import_vault_data_hint')}</p>
        <div className="field-grid">
          <label className="field field-span-2">
            <span>{t('txt_format')}</span>
            <select autoComplete="off" className="input" value={source} disabled={importBusy} onChange={(e) => setSource((e.currentTarget as HTMLSelectElement).value as ImportSourceId)}>
              {commonSources.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
              {otherSources.length > 0 && (
                <option disabled value="__separator__">
                  --------------------
                </option>
              )}
              {otherSources.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          <label className="field field-span-2">
            <span>{t('txt_source_file')}</span>
            <input autoComplete="off"
              className="input"
              type="file"
              disabled={importBusy}
              accept={getFileAcceptBySource(source)}
              onChange={(e) => {
                const next = (e.currentTarget as HTMLInputElement).files?.[0] || null;
                setFile(next);
              }}
            />
          </label>

          <label className="field field-span-2">
            <span>{t('txt_folder_handling')}</span>
            <select autoComplete="off"
              className="input"
              value={folderMode}
              disabled={importBusy}
              onChange={(e) => setFolderMode((e.currentTarget as HTMLSelectElement).value as 'original' | 'none' | 'target')}
            >
              <option value="original">{t('txt_import_folder_mode_original')}</option>
              <option value="none">{t('txt_import_folder_mode_none')}</option>
              <option value="target">{t('txt_import_folder_mode_target')}</option>
            </select>
          </label>

          <label className="field field-span-2">
            <span>
              <input autoComplete="off"
                type="checkbox"
                checked={skipDuplicates}
                disabled={importBusy}
                onChange={(e) => setSkipDuplicates((e.currentTarget as HTMLInputElement).checked)}
              />{' '}
              {t('txt_import_skip_duplicates')}
            </span>
            <small className="field-help">
              {t('txt_import_skip_duplicates_help')}
            </small>
          </label>

          {folderMode === 'target' && (
            <label className="field field-span-2">
              <span>{t('txt_target_folder')}</span>
              <select autoComplete="off" className="input" value={targetFolderId} disabled={importBusy} onChange={(e) => setTargetFolderId((e.currentTarget as HTMLSelectElement).value)}>
                <option value="">{t('txt_select_folder_placeholder')}</option>
                {folders
                  .slice()
                  .sort((a, b) => String(a.decName || '').localeCompare(String(b.decName || ''), getLocale()))
                  .map((folder) => (
                    <option key={folder.id} value={folder.id}>
                      {folder.decName || folder.id}
                    </option>
                  ))}
              </select>
            </label>
          )}
        </div>

        <div className="actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={importBusy || (folderMode === 'target' && !targetFolderId)}
            onClick={() => void handleSubmit()}
          >
            <FileUp size={15} /> {isSubmitting ? t('txt_loading') : t('txt_import')}
          </button>
        </div>
      </section>

      <section className="card import-export-panel">
        <h3>{t('txt_export')}</h3>
        <p className="backup-inline-note">{t('txt_export_vault_data_hint')}</p>
        <p className="backup-inline-note" role="note">{t('txt_export_sends_trash_warning')}</p>
        <div className="field-grid">
          <label className="field field-span-2">
            <span>{t('txt_format')}</span>
            <select autoComplete="off"
              className="input"
              value={exportFormat}
              onChange={(e) => {
                const next = (e.currentTarget as HTMLSelectElement).value as ExportFormatId;
                          setExportFormat(next);
              }}
            >
              {EXPORT_FORMATS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          {exportNeedsMode && (
            <label className="field field-span-2">
              <span>{t('txt_encrypted_mode')}</span>
              <select autoComplete="off"
                className="input"
                value={encryptedJsonMode}
                onChange={(e) => setEncryptedJsonMode((e.currentTarget as HTMLSelectElement).value as EncryptedJsonMode)}
              >
                <option value="account">{t('txt_account_verification')}</option>
                <option value="password">{t('txt_password_verification')}</option>
              </select>
            </label>
          )}

          {exportNeedsFilePassword && (
            <label className="field field-span-2">
              <span>{t('txt_file_password')}</span>
              <input
                className="input"
                type="password"
                autoComplete="off"
                value={exportPassword}
                onInput={(e) => setExportPassword((e.currentTarget as HTMLInputElement).value)}
              />
              <small className="field-help">{t('txt_export_password_strength_hint')}</small>
            </label>
          )}
          {exportNeedsFilePassword && (
            <label className="field field-span-2">
              <span>{t('txt_confirm_file_password')}</span>
              <input
                className="input"
                type="password"
                autoComplete="off"
                value={exportPasswordConfirm}
                onInput={(e) => setExportPasswordConfirm((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
          )}

          {exportIsZip && (
            <label className="field field-span-2">
              <span>{exportFormat === 'bitwarden_encrypted_json_zip' ? t('txt_zip_password') : t('txt_zip_password_optional')}</span>
              <input
                className="input"
                type="password"
                autoComplete="off"
                value={zipPassword}
                onInput={(e) => setZipPassword((e.currentTarget as HTMLInputElement).value)}
              />
              {exportFormat === 'bitwarden_encrypted_json_zip' && (
                <small className="field-help">{t('txt_encrypted_zip_attachments_warning')}</small>
              )}
              {!!zipPassword && (
                <small className="field-help">{t('txt_export_password_strength_hint')}</small>
              )}
              {!!zipPassword && (
                <small className="field-help" role="alert">{t('txt_encrypted_zip_kdf_warning')}</small>
              )}
            </label>
          )}
          {exportIsZip && !!zipPassword && (
            <label className="field field-span-2">
              <span>{t('txt_confirm_zip_password')}</span>
              <input
                className="input"
                type="password"
                autoComplete="off"
                value={zipPasswordConfirm}
                onInput={(e) => setZipPasswordConfirm((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
          )}
          {exportIsPlaintext && (
            <p className="backup-inline-note field-span-2" role="alert">{t('txt_export_plaintext_warning')}</p>
          )}
          {exportExcludesAttachments && (
            <p className="backup-inline-note field-span-2" role="alert">{t('txt_export_json_attachments_warning')}</p>
          )}
        </div>

        <div className="actions">
          <button type="button" className="btn btn-primary" disabled={isExporting} onClick={() => void handleExport()}>
            <Download size={15} className="btn-icon" />
            {isExporting ? t('txt_loading') : t('txt_export')}
          </button>
        </div>
      </section>
      </div>

      <ConfirmDialog
        open={exportAuthDialogOpen}
        title={t('txt_export')}
        message={t('txt_enter_master_password_to_view_this_item')}
        confirmText={isExporting ? t('txt_loading') : t('txt_verify')}
        cancelText={t('txt_cancel')}
        showIcon={false}
        confirmDisabled={isExporting}
        cancelDisabled={isExporting}
        onConfirm={() => void handleExportConfirmPassword()}
        onCancel={() => {
          if (isExporting) return;
          setExportAuthDialogOpen(false);
          setExportAuthPassword('');
        }}
      >
        <p className="backup-inline-note" role="note">{t('txt_export_sends_trash_warning')}</p>
        {exportFormat === 'bitwarden_csv' && (
          <p className="backup-inline-note">{t('txt_csv_formula_warning')}</p>
        )}
        {exportExcludesAttachments && (
          <p className="backup-inline-note" role="alert">{t('txt_export_json_attachments_warning')}</p>
        )}
        {exportIsPlaintext && (
          <p className="backup-inline-note" role="alert">{t('txt_export_plaintext_warning')}</p>
        )}
        {exportIsZip && !!zipPassword && (
          <p className="backup-inline-note" role="alert">{t('txt_encrypted_zip_kdf_warning')}</p>
        )}
        <label className="field">
          <span>{t('txt_master_password')}</span>
          <input autoComplete="current-password"
            className="input"
            type="password"
            value={exportAuthPassword}
            onInput={(e) => setExportAuthPassword((e.currentTarget as HTMLInputElement).value)}
          />
        </label>
      </ConfirmDialog>

      <ConfirmDialog
        open={passwordDialogOpen}
        title={t('txt_import_encrypted_file_title')}
        message={t('txt_import_encrypted_file_message')}
        confirmText={isPasswordSubmitting ? t('txt_loading') : t('txt_import')}
        cancelText={t('txt_cancel')}
        showIcon={false}
        confirmDisabled={isPasswordSubmitting}
        cancelDisabled={isPasswordSubmitting}
        onConfirm={() => void handlePasswordImportConfirm()}
        onCancel={() => {
          if (isPasswordSubmitting) return;
          setPasswordDialogOpen(false);
          setImportPassword('');
          setPendingPasswordImport(null);
        }}
      >
        <label className="field">
          <span>{t('txt_file_password')}</span>
          <input autoComplete="off"
            className="input"
            type="password"
            value={importPassword}
            onInput={(e) => setImportPassword((e.currentTarget as HTMLInputElement).value)}
          />
        </label>
      </ConfirmDialog>

      <ConfirmDialog
        open={zipPasswordDialogOpen}
        title={t('txt_import_encrypted_zip_title')}
        message={t('txt_import_encrypted_zip_message')}
        confirmText={isZipPasswordSubmitting ? t('txt_loading') : t('txt_import')}
        cancelText={t('txt_cancel')}
        showIcon={false}
        confirmDisabled={isZipPasswordSubmitting}
        cancelDisabled={isZipPasswordSubmitting}
        onConfirm={() => void handleZipPasswordImportConfirm()}
        onCancel={() => {
          if (isZipPasswordSubmitting) return;
          setZipPasswordDialogOpen(false);
          setZipImportPassword('');
          setPendingZip(null);
        }}
      >
        <label className="field">
          <span>{t('txt_zip_password')}</span>
          <input
            className="input"
            type="password"
            autoComplete="off"
            value={zipImportPassword}
            onInput={(e) => setZipImportPassword((e.currentTarget as HTMLInputElement).value)}
          />
        </label>
      </ConfirmDialog>

      <ConfirmDialog
        open={discardDraftConfirmOpen}
        title={t('txt_discard_unsaved_changes')}
        message={t('txt_discard_unsaved_changes_message')}
        confirmText={t('txt_discard')}
        cancelText={t('txt_cancel')}
        danger
        onConfirm={() => {
          const action = pendingDiscardActionRef.current;
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
          action?.();
        }}
        onCancel={() => {
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
        }}
      />

      {importSummary && typeof document !== 'undefined' ? createPortal((
        <div
          className="dialog-mask"
          onClick={(event) => {
            if (event.target !== event.currentTarget) return;
            setImportSummary(null);
          }}
        >
          <section ref={importSummaryTrap.ref} tabIndex={-1} onKeyDown={importSummaryTrap.onKeyDown} className="dialog-card import-summary-dialog" role="dialog" aria-modal="true" aria-label={importSummary.skippedCount > 0 || (importSummary.skippedFolderCount || 0) > 0 || (importSummary.skippedRelationshipCount || 0) > 0 || importSummary.droppedAttachmentCount > 0 || importSummary.droppedPasskeyCount > 0 || importSummary.droppedHistoryCount > 0 || importSummary.unsupportedSectionCount > 0 || (importSummary.serverSkippedItems.length > 0 || (importSummary.skippedNestedCount || 0) > 0 || (importSummary.duplicateCount || 0) > 0 || (importSummary.oversizedWarnings?.length || 0) > 0) ? t('txt_import_completed_with_warnings') : t('txt_import_success')}>
            <button
              type="button"
              className="import-summary-close"
              onClick={() => setImportSummary(null)}
              aria-label={t('txt_close')}
            >
              X
            </button>
            <h3 className="dialog-title">{importSummary.skippedCount > 0 || (importSummary.skippedFolderCount || 0) > 0 || (importSummary.skippedRelationshipCount || 0) > 0 || importSummary.droppedAttachmentCount > 0 || importSummary.droppedPasskeyCount > 0 || importSummary.droppedHistoryCount > 0 || importSummary.unsupportedSectionCount > 0 || (importSummary.serverSkippedItems.length > 0 || (importSummary.skippedNestedCount || 0) > 0 || (importSummary.duplicateCount || 0) > 0 || (importSummary.oversizedWarnings?.length || 0) > 0) ? t('txt_import_completed_with_warnings') : t('txt_import_success')}</h3>
            <div className="dialog-message">{t('txt_import_success_number_of_items', { count: importSummary.totalItems })}</div>
            {importSummary.skippedCount > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_skipped_warning', { count: String(importSummary.skippedCount) })}
              </div>
            )}
            {(importSummary.skippedFolderCount || 0) > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_skipped_folders_warning', { count: String(importSummary.skippedFolderCount) })}
              </div>
            )}
            {(importSummary.skippedRelationshipCount || 0) > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_skipped_relationships_warning', { count: String(importSummary.skippedRelationshipCount) })}
              </div>
            )}
            {importSummary.droppedAttachmentCount > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_dropped_attachments_warning', { count: String(importSummary.droppedAttachmentCount) })}
              </div>
            )}
            {importSummary.droppedPasskeyCount > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_dropped_passkeys_warning', { count: String(importSummary.droppedPasskeyCount) })}
              </div>
            )}
            {importSummary.droppedHistoryCount > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_dropped_history_warning', { count: String(importSummary.droppedHistoryCount) })}
              </div>
            )}
            {(importSummary.additionalGroupingCount || 0) > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_additional_groupings_preserved', {
                  count: String(importSummary.additionalGroupingCount),
                })}
              </div>
            )}
            {importSummary.unsupportedSectionCount - (importSummary.additionalGroupingCount || 0) > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {t('txt_import_unsupported_sections_warning', {
                  count: String(importSummary.unsupportedSectionCount - (importSummary.additionalGroupingCount || 0)),
                  sections: importSummary.unsupportedSections
                    .filter((section) => !section.includes('preserved as custom fields'))
                    .join(', '),
                })}
              </div>
            )}
            {(importSummary.duplicateCount || 0) > 0 && (
              <div className="dialog-message import-summary-warning" role="alert">
                {importSummary.duplicatesSkipped
                  ? t('txt_import_duplicates_skipped_warning', { count: String(importSummary.duplicateCount) })
                  : t('txt_import_duplicates_imported_warning', { count: String(importSummary.duplicateCount) })}
              </div>
            )}
            {(importSummary.oversizedWarnings?.length || 0) > 0 && (
              <div className="import-summary-failed-list">
                <div className="import-summary-failed-title">
                  {t('txt_import_oversized_fields_title', { count: String(importSummary.oversizedWarnings!.length) })}
                </div>
                <ul>
                  {importSummary.oversizedWarnings!.slice(0, 50).map((row, index) => (
                    <li key={index}>{row}</li>
                  ))}
                </ul>
              </div>
            )}
            {importSummary.serverSkippedItems.length > 0 && (
              <div className="import-summary-failed-list">
                <div className="import-summary-failed-title">
                  {t('txt_import_server_skipped_title', { count: String(importSummary.serverSkippedItems.length) })}
                </div>
                <ul>
                  {importSummary.serverSkippedItems.slice(0, 50).map((row) => (
                    <li key={row.index}>
                      <strong>{`#${row.index + 1}`}</strong>
                      {row.reason ? `: ${row.reason}` : ''}
                    </li>
                  ))}
                </ul>
                {importSummary.serverSkippedItems.length > 50 && (
                  <div className="dialog-message">
                    {t('txt_import_server_skipped_more', { count: String(importSummary.serverSkippedItems.length - 50) })}
                  </div>
                )}
              </div>
            )}
            {(importSummary.skippedNestedCount || 0) > 0 && (
              <div className="import-summary-failed-list">
                <div className="import-summary-failed-title">
                  {t('txt_import_skipped_nested_title', { count: String(importSummary.skippedNestedCount) })}
                </div>
                {(importSummary.serverSkippedNestedItems?.length || 0) > 0 && (
                  <ul>
                    {importSummary.serverSkippedNestedItems!.slice(0, 50).map((row) => (
                      <li key={row.index}>
                        <strong>{`#${row.index + 1}`}</strong>
                        {row.reason ? `: ${row.reason}` : ''}
                      </li>
                    ))}
                  </ul>
                )}
                {(importSummary.serverSkippedNestedItems?.length || 0) > 50 && (
                  <div className="dialog-message">
                    {t('txt_import_server_skipped_more', { count: String(importSummary.serverSkippedNestedItems!.length - 50) })}
                  </div>
                )}
              </div>
            )}
            {importSummary.attachmentCount > 0 && (
              <div className="dialog-message">
                {t('txt_import_attachment_summary', {
                  imported: String(importSummary.importedAttachmentCount),
                  total: String(importSummary.attachmentCount),
                })}
              </div>
            )}
            {importSummary.failedAttachments.length > 0 && (
              <div className="import-summary-failed-list">
                <div className="import-summary-failed-title">
                  {t('txt_import_failed_attachments_title', { count: String(importSummary.failedAttachments.length) })}
                </div>
                <ul>
                  {importSummary.failedAttachments.map((row, index) => (
                    <li key={`${row.fileName}-${index}`}>
                      <strong>{row.fileName}</strong>
                      {`: ${row.reason}`}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="import-summary-table-wrap">
              <table className="import-summary-table">
                <thead>
                  <tr>
                    <th>{t('txt_type')}</th>
                    <th>{t('txt_total')}</th>
                  </tr>
                </thead>
                <tbody>
                  {importSummary.typeCounts.map((row) => (
                    <tr key={row.label}>
                      <td>{row.label}</td>
                      <td>{row.count}</td>
                    </tr>
                  ))}
                  <tr>
                    <td>{t('txt_folder')}</td>
                    <td>{importSummary.folderCount}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <button type="button" className="btn btn-primary dialog-btn" onClick={() => setImportSummary(null)}>
              {t('txt_confirm')}
            </button>
          </section>
        </div>
      ), document.body) : null}
    </div>
  );
}
