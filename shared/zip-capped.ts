// Capped ZIP extraction: a drop-in replacement for fflate's unzipSync
// for untrusted archives.
//
// Why: every caller bounds extraction through the unzip filter, which
// only sees the central directory's *declared* sizes. fflate's
// unzipSync inflates into a buffer of the declared originalSize and
// silently truncates overflow, but it still runs the full inflate:
// an entry declaring a tiny originalSize while actually expanding to
// gigabytes burns CPU (and transient memory) far beyond every cap the
// filter computed. Registry rebuild/prune reads manifest.json from
// unregistered remote archives, so that burn is reachable with a
// planted archive and can stall the run.
//
// This helper parses the end-of-central-directory record and the
// central directory itself, hands each entry to the same filter with
// the same UnzipFileInfo shape (filter throws = abort, filter returns
// false = entry is not inflated at all), and for accepted entries
// streams the compressed bytes through fflate's Inflate in small
// slices, aborting the moment the produced output exceeds the
// declared originalSize instead of expanding the whole stream. The
// final output must equal the declared size exactly.
//
// Deliberate differences from fflate's unzipSync, all fail-closed on
// forged archives and unreachable for well-formed ones:
// - Output larger than declared throws (fflate truncated silently);
//   output smaller than declared throws (fflate returned a short,
//   zero-padded buffer).
// - ZIP64 sentinel values (0xffffffff sizes/offset, 0xffff entry
//   count) are rejected instead of resolved through ZIP64 records;
//   every caller's caps are far below those values.
// - Multi-disk and encrypted entries are rejected when (and only
//   when) the filter accepts them; fflate ignored those flags and
//   inflated ciphertext / wrong-disk bytes as garbage.
// - The local header signature is verified and the compressed data
//   must lie inside the archive; fflate trusted the offsets blindly.
// - No CRC check: fflate's unzipSync never verified CRCs, and adding
//   one now could reject old backups whose CRCs were written by
//   other tools. Integrity comes from the backup signature layer.
//
// Filename decoding matches fflate: UTF-8 when general-purpose flag
// bit 11 is set, Latin-1 otherwise. Duplicate entry names overwrite
// earlier ones exactly like fflate; callers that care reject
// duplicates in their filter before anything inflates.

import { Inflate, type UnzipFileInfo } from 'fflate';

export interface UnzipSyncCappedOptions {
  filter?: (file: UnzipFileInfo) => boolean;
}

const EOCD_SIGNATURE = 0x06054b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const ZIP64_SENTINEL_32 = 0xffffffff;
const ZIP64_SENTINEL_16 = 0xffff;
// Feed compressed data in small slices so a forged entry is aborted
// after at most ~1 MiB of overshoot (deflate's max ratio is ~1032:1)
// instead of after expanding the entire stream.
const INFLATE_FEED_BYTES = 1024;
// fflate's own sanity bound: deflate cannot expand beyond ~1032:1.
const MAX_DEFLATE_RATIO = 1032;

function invalidZip(detail: string): Error {
  return new Error(`Invalid ZIP archive: ${detail}`);
}

function readU16(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]
    | (bytes[offset + 1] << 8)
    | (bytes[offset + 2] << 16)
    | (bytes[offset + 3] << 24)) >>> 0;
}

// Same DOS date/time decoding as fflate, so filter-visible mtime is
// unchanged.
function readDosDateTime(value: number): Date {
  return new Date(
    (value >>> 25) + 1980,
    ((value >>> 21) & 15) - 1,
    (value >>> 16) & 31,
    (value >>> 11) & 31,
    (value >>> 5) & 63,
    (value & 31) << 1
  );
}

const utf8Decoder = new TextDecoder();

function decodeEntryName(nameBytes: Uint8Array, flags: number): string {
  if (flags & 0x0800) return utf8Decoder.decode(nameBytes);
  // Latin-1, matching fflate's non-UTF-8 filename handling.
  let name = '';
  for (let i = 0; i < nameBytes.length; i += 16384) {
    name += String.fromCharCode(...nameBytes.subarray(i, i + 16384));
  }
  return name;
}

interface CentralEntry {
  info: UnzipFileInfo;
  flags: number;
  diskStart: number;
  localHeaderOffset: number;
  nameBytes: Uint8Array;
}

function parseCentralDirectory(bytes: Uint8Array): CentralEntry[] {
  const length = bytes.length;
  if (length < 22) throw invalidZip('archive is too small');
  // Locate the end-of-central-directory record, scanning backwards
  // over the maximum comment size like fflate does.
  let eocd = -1;
  const scanFloor = Math.max(0, length - 22 - 65535);
  for (let i = length - 22; i >= scanFloor; i -= 1) {
    if (readU32(bytes, i) === EOCD_SIGNATURE) {
      // closeout P1-9: the declared comment length must land
      // exactly on EOF. A signature found inside a comment (or
      // trailing garbage after the real EOCD) otherwise lets a
      // forged record shadow the real central directory.
      if (i + 22 + readU16(bytes, i + 20) !== length) continue;
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw invalidZip('missing end of central directory');
  const diskNumber = readU16(bytes, eocd + 4);
  const centralDisk = readU16(bytes, eocd + 6);
  const entriesThisDisk = readU16(bytes, eocd + 8);
  const entryCount = readU16(bytes, eocd + 10);
  const centralSize = readU32(bytes, eocd + 12);
  const centralOffset = readU32(bytes, eocd + 16);
  if (entryCount === ZIP64_SENTINEL_16
    || centralSize === ZIP64_SENTINEL_32
    || centralOffset === ZIP64_SENTINEL_32) {
    throw invalidZip('ZIP64 archives are not supported');
  }
  if (diskNumber !== 0 || centralDisk !== 0 || entriesThisDisk !== entryCount) {
    throw invalidZip('multi-disk archives are not supported');
  }
  if (centralOffset > eocd || centralSize > eocd - centralOffset) {
    throw invalidZip('central directory is out of bounds');
  }
  const centralEnd = centralOffset + centralSize;
  const entries: CentralEntry[] = [];
  let cursor = centralOffset;
  for (let index = 0; index < entryCount; index += 1) {
    if (cursor + 46 > centralEnd) {
      throw invalidZip('central directory is truncated');
    }
    if (readU32(bytes, cursor) !== CENTRAL_SIGNATURE) {
      throw invalidZip('central directory entry has a bad signature');
    }
    const flags = readU16(bytes, cursor + 8);
    const compression = readU16(bytes, cursor + 10);
    const mtime = readDosDateTime(readU32(bytes, cursor + 12));
    const compressedSize = readU32(bytes, cursor + 20);
    const originalSize = readU32(bytes, cursor + 24);
    const nameLength = readU16(bytes, cursor + 28);
    const extraLength = readU16(bytes, cursor + 30);
    const commentLength = readU16(bytes, cursor + 32);
    const diskStart = readU16(bytes, cursor + 34);
    const attrs = readU32(bytes, cursor + 38);
    const localHeaderOffset = readU32(bytes, cursor + 42);
    if (compressedSize === ZIP64_SENTINEL_32
      || originalSize === ZIP64_SENTINEL_32
      || localHeaderOffset === ZIP64_SENTINEL_32) {
      throw invalidZip('ZIP64 archives are not supported');
    }
    const nameStart = cursor + 46;
    const entryEnd = nameStart + nameLength + extraLength + commentLength;
    if (entryEnd > centralEnd) {
      throw invalidZip('central directory entry is out of bounds');
    }
    const name = decodeEntryName(bytes.subarray(nameStart, nameStart + nameLength), flags);
    entries.push({
      info: { name, compression, mtime, attrs, size: compressedSize, originalSize },
      flags,
      diskStart,
      localHeaderOffset,
      nameBytes: bytes.slice(nameStart, nameStart + nameLength),
    });
    cursor = entryEnd;
  }
  return entries;
}

function extractEntry(bytes: Uint8Array, entry: CentralEntry): Uint8Array {
  const { name, compression, size: compressedSize, originalSize } = entry.info;
  // Bit 0: traditional encryption. Bit 6: strong encryption.
  // Bit 13: masked local header values (central directory encryption).
  if (entry.flags & 0x2041) {
    throw invalidZip(`entry is encrypted: ${name}`);
  }
  if (entry.diskStart !== 0) {
    throw invalidZip(`entry starts on another disk: ${name}`);
  }
  const localOffset = entry.localHeaderOffset;
  if (localOffset + 30 > bytes.length
    || readU32(bytes, localOffset) !== LOCAL_SIGNATURE) {
    throw invalidZip(`entry has a bad local header: ${name}`);
  }
  const localFlags = readU16(bytes, localOffset + 6);
  if (localFlags & 0x2041) {
    throw invalidZip(`entry is encrypted: ${name}`);
  }
  // closeout P1-9: the local header name must equal the central
  // directory name byte-for-byte. Tools that read local headers
  // (streaming unzip) and tools that read the central directory
  // otherwise extract different names for the same bytes — a
  // parser differential a forged archive can hide behind.
  const localNameLength = readU16(bytes, localOffset + 26);
  if (localNameLength !== entry.nameBytes.length
      || localOffset + 30 + localNameLength > bytes.length
      || entry.nameBytes.some(
        (byte, index) => bytes[localOffset + 30 + index] !== byte)) {
    throw invalidZip(`entry local header name does not match central directory: ${name}`);
  }
  // The compressed length comes from the central directory, so a
  // data descriptor (flag bit 3) after the data needs no handling.
  const dataStart = localOffset + 30
    + readU16(bytes, localOffset + 26)
    + readU16(bytes, localOffset + 28);
  const dataEnd = dataStart + compressedSize;
  if (dataStart > bytes.length || dataEnd > bytes.length) {
    throw invalidZip(`entry data is out of bounds: ${name}`);
  }
  if (compression === 0) {
    if (compressedSize !== originalSize) {
      throw invalidZip(`stored entry has mismatched sizes: ${name}`);
    }
    return bytes.slice(dataStart, dataEnd);
  }
  if (compression !== 8) {
    throw new Error(`unknown compression type ${compression}`);
  }
  if (originalSize > compressedSize * MAX_DEFLATE_RATIO) {
    throw invalidZip(`entry declares an impossible expansion ratio: ${name}`);
  }
  const output = new Uint8Array(originalSize);
  let produced = 0;
  const inflater = new Inflate((chunk) => {
    if (chunk.length > originalSize - produced) {
      throw invalidZip(`entry expands beyond its declared size: ${name}`);
    }
    output.set(chunk, produced);
    produced += chunk.length;
  });
  for (let offset = dataStart; offset < dataEnd; offset += INFLATE_FEED_BYTES) {
    const end = Math.min(offset + INFLATE_FEED_BYTES, dataEnd);
    inflater.push(bytes.subarray(offset, end), end === dataEnd);
  }
  if (compressedSize === 0) {
    inflater.push(new Uint8Array(0), true);
  }
  if (produced !== originalSize) {
    throw invalidZip(`entry expands to a different size than declared: ${name}`);
  }
  return output;
}

export function unzipSyncCapped(
  bytes: Uint8Array,
  options: UnzipSyncCappedOptions = {}
): Record<string, Uint8Array> {
  const entries = parseCentralDirectory(bytes);
  // Null-prototype record so '__proto__' / 'constructor' entry names
  // are plain own properties, never prototype pollution (fflate's
  // unzipSync returns the same shape).
  const files: Record<string, Uint8Array> = Object.create(null);
  for (const entry of entries) {
    if (options.filter && !options.filter(entry.info)) continue;
    files[entry.info.name] = extractEntry(bytes, entry);
  }
  return files;
}
