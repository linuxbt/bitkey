import { base64ToBytes, requireWebCrypto } from '@/lib/crypto';

export async function sha256HexOfBytes(bytes: Uint8Array): Promise<string> {
  const digest = await requireWebCrypto().subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Attachment mounting for bundled imports (Bitwarden ZIP / NodeWarden
// JSON). Two failure modes are guarded here:
//  - mounting a file on the wrong cipher: a missing source index must
//    never become index 0 (Number(null) === 0), a duplicate source id
//    must never silently resolve to whichever cipher came last, and an
//    index/id pair that disagree must fail instead of guessing;
//  - treating a same-named but different file as already imported on
//    retry: presence is decided by content hash, never by name alone.

export interface ImportAttachmentFileLike {
  sourceCipherId: string | null;
  sourceCipherIndex: number | null;
  attachmentId?: string | null;
  sha256?: string | null;
  fileName: string;
  bytes: Uint8Array;
}

export interface ImportedCipherMapRow {
  index: number;
  sourceId: string | null;
  id: string;
}

export type AttachmentTargetResolution =
  | { targetCipherId: string }
  | { targetCipherId: null; reason: 'not-found' | 'ambiguous' | 'mismatch' };

// Resolve which imported cipher an attachment belongs to. The source
// index is the precise identity when present (it distinguishes items
// that share a source id); the source id is only used when it matches
// exactly one imported cipher. Anything else fails loudly so the
// summary lists the file instead of mounting it on a guessed item.
export function resolveImportAttachmentTarget(
  attachment: Pick<ImportAttachmentFileLike, 'sourceCipherId' | 'sourceCipherIndex'>,
  cipherMap: ImportedCipherMapRow[]
): AttachmentTargetResolution {
  const sourceId = String(attachment.sourceCipherId || '').trim();
  const rawIndex = attachment.sourceCipherIndex;
  const hasIndex = typeof rawIndex === 'number' && Number.isInteger(rawIndex) && rawIndex >= 0;
  if (hasIndex) {
    const row = cipherMap.find((entry) => entry.index === rawIndex);
    if (!row) return { targetCipherId: null, reason: 'not-found' };
    if (sourceId && String(row.sourceId || '').trim() !== sourceId) {
      return { targetCipherId: null, reason: 'mismatch' };
    }
    return { targetCipherId: row.id };
  }
  if (!sourceId) return { targetCipherId: null, reason: 'not-found' };
  const candidates = cipherMap.filter((entry) => String(entry.sourceId || '').trim() === sourceId);
  if (candidates.length === 1) return { targetCipherId: candidates[0].id };
  if (candidates.length > 1) return { targetCipherId: null, reason: 'ambiguous' };
  return { targetCipherId: null, reason: 'not-found' };
}

// Remap attachments after within-file duplicate skipping. An
// attachment aimed at a skipped duplicate must land on the kept copy:
// by index when it carries one, by source id when it does not (ZIP
// bundles carry only the id). Both coordinates are rewritten to the
// kept copy — rewriting only the index left the duplicate's id in
// place, resolveImportAttachmentTarget then reported an index/id
// mismatch, and every retry failed the same way forever; id-only
// attachments were never remapped at all and reported not-found.
// Attachments whose index and id already disagree in the source, or
// whose id matches several distinct kept ciphers, are left untouched
// so they fail loudly in the summary instead of mounting on a guess.
export function remapImportAttachmentsAfterDedupe<T extends ImportAttachmentFileLike>(
  attachments: T[],
  originalCiphers: Array<Record<string, unknown>>,
  indexMap: Map<number, number>,
  keptCiphers: Array<Record<string, unknown>>
): T[] {
  const cipherId = (cipher: Record<string, unknown> | undefined): string | null =>
    String(cipher?.id || '').trim() || null;
  const keptIndexesBySourceId = new Map<string, Set<number>>();
  originalCiphers.forEach((cipher, index) => {
    const id = cipherId(cipher);
    const kept = indexMap.get(index);
    if (!id || kept === undefined) return;
    if (!keptIndexesBySourceId.has(id)) keptIndexesBySourceId.set(id, new Set());
    keptIndexesBySourceId.get(id)!.add(kept);
  });
  return attachments.map((attachment) => {
    const sourceId = String(attachment.sourceCipherId || '').trim() || null;
    const rawIndex = attachment.sourceCipherIndex;
    if (typeof rawIndex === 'number' && Number.isInteger(rawIndex) && rawIndex >= 0) {
      const kept = indexMap.get(rawIndex);
      if (kept === undefined) return attachment;
      const originalId = cipherId(originalCiphers[rawIndex]);
      if (sourceId && originalId && sourceId !== originalId) return attachment;
      return { ...attachment, sourceCipherIndex: kept, sourceCipherId: cipherId(keptCiphers[kept]) };
    }
    if (!sourceId) return attachment;
    const candidates = keptIndexesBySourceId.get(sourceId);
    if (!candidates || candidates.size !== 1) return attachment;
    const kept = [...candidates][0];
    return { ...attachment, sourceCipherIndex: kept, sourceCipherId: cipherId(keptCiphers[kept]) };
  });
}

// Partition attachments before chunked import. An id-only attachment
// (ZIP bundle shape) whose source id matches more than one cipher in
// the whole payload is ambiguous and must fail loudly. Chunking
// destroyed that detection: routing picked the first cipher with the
// id, sent the attachment with only that cipher's chunk, and the
// per-chunk resolver then saw a unique match and mounted the file on
// a guessed item. Ambiguous attachments are therefore held back from
// every chunk and reported as failed by the caller. Attachments
// carrying a source index are precise and never ambiguous here.
export function partitionAmbiguousIdOnlyAttachments<T extends ImportAttachmentFileLike>(
  attachments: T[],
  ciphers: Array<Record<string, unknown>>
): { mountable: T[]; ambiguous: T[] } {
  const countBySourceId = new Map<string, number>();
  for (const cipher of ciphers) {
    const id = String(cipher?.id || '').trim();
    if (id) countBySourceId.set(id, (countBySourceId.get(id) || 0) + 1);
  }
  const mountable: T[] = [];
  const ambiguous: T[] = [];
  for (const attachment of attachments) {
    const rawIndex = attachment.sourceCipherIndex;
    const hasIndex = typeof rawIndex === 'number' && Number.isInteger(rawIndex) && rawIndex >= 0;
    const sourceId = String(attachment.sourceCipherId || '').trim();
    if (!hasIndex && sourceId && (countBySourceId.get(sourceId) || 0) > 1) ambiguous.push(attachment);
    else mountable.push(attachment);
  }
  return { mountable, ambiguous };
}

export interface ExistingAttachmentRef {
  id: string;
  fileName: string;
  // Encrypted size as reported by sync, when known. Only used as a
  // cheap pre-filter for which existing files are worth downloading
  // and hashing; never as proof of identity.
  size?: number | null;
}

// Encrypted attachment size is plaintext size plus a small constant
// overhead (COSE header, IV, GCM tag; legacy format similar). A
// generous window keeps the pre-filter safe across formats.
const EXISTING_SIZE_WINDOW_BYTES = 4096;

// Decide whether the target cipher already holds this exact file
// (import retry after a partial failure). Existing attachments are
// downloaded and hashed; a match consumes that existing attachment so
// two identical incoming files need two existing copies to both skip.
// Same name with different content does not match and is uploaded.
// A download/hash failure also does not match: uploading a duplicate
// is recoverable, silently skipping a distinct file is not.
export async function consumeExistingAttachmentByContent(args: {
  existing: ExistingAttachmentRef[];
  incomingFileName: string;
  incomingBytes: Uint8Array;
  incomingSha256?: string | null;
  consumedIds: Set<string>;
  hashCache: Map<string, string | null>;
  download: (attachmentId: string) => Promise<Uint8Array>;
}): Promise<string | null> {
  const incomingHash = (args.incomingSha256 || '').trim().toLowerCase()
    || await sha256HexOfBytes(args.incomingBytes);
  // Same-name candidates first (the common retry shape), then the
  // rest: a ZIP export uniquifies duplicate names, so the already
  // imported copy may carry a different name than the bundled file.
  const ordered = [...args.existing].sort((a, b) => {
    const aSame = a.fileName === args.incomingFileName ? 0 : 1;
    const bSame = b.fileName === args.incomingFileName ? 0 : 1;
    return aSame - bSame;
  });
  for (const candidate of ordered) {
    if (!candidate.id || args.consumedIds.has(candidate.id)) continue;
    if (typeof candidate.size === 'number' && Number.isFinite(candidate.size)
      && Math.abs(candidate.size - args.incomingBytes.byteLength) > EXISTING_SIZE_WINDOW_BYTES) {
      continue;
    }
    let hash = args.hashCache.get(candidate.id);
    if (!hash) {
      try {
        hash = await sha256HexOfBytes(await args.download(candidate.id));
        args.hashCache.set(candidate.id, hash);
      } catch {
        // deep37440: a download failure is not "file absent" —
        // never cache it, so a later incoming copy (or a retry)
        // re-attempts the download instead of treating the
        // existing file as permanently unmatched/missing.
        hash = null;
        args.hashCache.delete(candidate.id);
      }
    }
    if (hash && hash === incomingHash) {
      args.consumedIds.add(candidate.id);
      return candidate.id;
    }
  }
  return null;
}

// Parse the nodewardenAttachments array of a NodeWarden JSON export.
// Records whose bytes do not match their recorded SHA-256 (when
// present) are skipped and counted, never mounted. A missing
// cipherIndex stays null: Number(null) === 0 previously mounted such
// attachments on the first imported cipher.
export async function parseNodeWardenAttachmentArray(
  raw: unknown
): Promise<{ attachments: ImportAttachmentFileLike[]; skippedCount: number }> {
  // deep43440 E8: a present-but-non-array attachment collection is
  // one dropped collection, not a clean empty import.
  if (!Array.isArray(raw)) {
    return { attachments: [], skippedCount: raw == null ? 0 : 1 };
  }
  const out: ImportAttachmentFileLike[] = [];
  let skippedCount = 0;
  let totalDecodedBytes = 0;
  const MAX_SINGLE_ATTACHMENT_BYTES = 100 * 1024 * 1024;
  const MAX_TOTAL_ATTACHMENT_BYTES = 256 * 1024 * 1024;
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') { skippedCount += 1; continue; }
    const row = entry as Record<string, unknown>;
    const fileName = String(row.fileName || '').trim() || 'attachment.bin';
    const base64 = String(row.data || '').trim();
    const expectedHash = String(row.sha256 || '').trim().toLowerCase();
    // deep37440 D-M2: a zero-byte attachment exports as empty
    // data with size 0 and the empty-input SHA-256; accept exactly
    // that shape so it round-trips. Empty data in any other shape
    // is a missing/corrupt record and stays skipped.
    const isZeroByte = !base64 && row.size === 0
      && expectedHash === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    if (!base64 && !isZeroByte) { skippedCount += 1; continue; }
    // deep43440 E9: estimate decoded size from the base64 length
    // (3 bytes per 4 chars, minus padding) and skip oversized /
    // over-total records BEFORE decoding — decoding first held the
    // whole oversized blob in memory just to reject it.
    if (!isZeroByte) {
      const padding = base64.endsWith('==') ? 2 : base64.endsWith('=') ? 1 : 0;
      const estimatedBytes = Math.max(0, Math.floor(base64.length * 3 / 4) - padding);
      if (estimatedBytes > MAX_SINGLE_ATTACHMENT_BYTES
        || totalDecodedBytes + estimatedBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
        skippedCount += 1;
        continue;
      }
      // deep115440 batch5: the 256 MiB budget is charged only
      // after the record validates (decode/size/hash below) — a
      // corrupt record used to burn budget and starve later
      // valid attachments.
    }
    try {
      const bytes = isZeroByte ? new Uint8Array(0) : base64ToBytes(base64);
      // deep37440: a recorded size must match the decoded bytes —
      // a mismatched record is corrupt/swapped and is counted,
      // never mounted. (Absent size stays legacy-accepted.)
      if (row.size !== undefined && row.size !== null
        && (typeof row.size !== 'number' || !Number.isSafeInteger(row.size)
          || row.size < 0 || row.size !== bytes.byteLength)) {
        skippedCount += 1;
        continue;
      }
      const actualHash = await sha256HexOfBytes(bytes);
      if (expectedHash && expectedHash !== actualHash) { skippedCount += 1; continue; }
      totalDecodedBytes += bytes.byteLength;
      const indexRaw = row.cipherIndex;
      const parsedIndex = typeof indexRaw === 'number'
        ? indexRaw
        : (typeof indexRaw === 'string' && indexRaw.trim() ? Number(indexRaw) : NaN);
      out.push({
        sourceCipherId: String(row.cipherId || '').trim() || null,
        sourceCipherIndex: Number.isInteger(parsedIndex) && parsedIndex >= 0 ? parsedIndex : null,
        attachmentId: String(row.attachmentId || '').trim() || null,
        sha256: actualHash,
        fileName,
        bytes,
      });
    } catch {
      skippedCount += 1;
    }
  }
  return { attachments: out, skippedCount };
}
