/*
 * HKDF adapter with domain separation for Backup V4 (SHA512 v3 / SHA256 legacy v2)
 * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function
 */
import { extract as hkdfExtract, expand as hkdfExpandFn } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { BACKUP_CONTAINER_FORMAT_VERSION, BACKUP_V4 } from './suite.js';

/**
 * Container v3 (new backups) derives with HKDF-SHA512: 64-byte
 * combined secret, PRK and header binding. Legacy v2 containers
 * keep the exact HKDF-SHA256 derivation so old backups restore.
 * The variant is selected only by the authenticated formatVersion
 * (bound into the header binding and the archive signature via the
 * manifest/db hashes), never by caller preference on read.
 */
function isV3(formatVersion: number): boolean {
  // closeout3: only v2 (legacy) and v3 exist; anything else must
  // throw instead of silently deriving with the legacy variant.
  if (formatVersion !== 2 && formatVersion !== BACKUP_CONTAINER_FORMAT_VERSION) {
    throw new Error(`Unsupported backup container format version: ${formatVersion}`);
  }
  return formatVersion === BACKUP_CONTAINER_FORMAT_VERSION;
}

/**
 * Compute the header binding hash used in HKDF info strings.
 * Must be a deterministic encoding of the public header fields.
 */
export async function computeHeaderBinding(header: {
  formatVersion: number;
  suiteId: string;
  keyId: string;
  backupId: Uint8Array;
  kdfSalt: Uint8Array;
  kemCiphertext: Uint8Array;
  /** Ephemeral P-384 SPKI from the hybrid container header. */
  ecdhCiphertext: Uint8Array;
  chunkSize: number;
  chunkCount: number;
}): Promise<Uint8Array> {
  // closeout3: assert every fixed-length field before encoding; a
  // wrong-length field would blur the field boundaries the binding
  // exists to pin.
  if (!Number.isSafeInteger(header.formatVersion)
      || header.backupId.length !== 16
      || header.kdfSalt.length !== BACKUP_V4.kdfSaltBytes
      || header.kemCiphertext.length !== BACKUP_V4.kemCiphertextBytes
      || header.ecdhCiphertext.length !== 120
      || !header.suiteId || header.suiteId.length > 255
      || !header.keyId || header.keyId.length > 0xffff
      || !Number.isSafeInteger(header.chunkSize) || header.chunkSize <= 0
      || !Number.isSafeInteger(header.chunkCount) || header.chunkCount < 0) {
    throw new Error('Invalid backup header field length');
  }
  // Deterministic CBOR-like encoding of the header
  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [];

  // formatVersion (1 byte)
  parts.push(new Uint8Array([header.formatVersion & 0xff]));

  // suiteId length + suiteId
  const suiteIdBytes = encoder.encode(header.suiteId);
  parts.push(new Uint8Array([suiteIdBytes.length & 0xff]));
  parts.push(suiteIdBytes);

  // keyId (hex string)
  const keyIdBytes = encoder.encode(header.keyId);
  parts.push(new Uint8Array([(keyIdBytes.length >> 8) & 0xff, keyIdBytes.length & 0xff]));
  parts.push(keyIdBytes);

  // backupId (16 bytes)
  parts.push(header.backupId);

  // kdfSalt (32 bytes)
  parts.push(header.kdfSalt);

  // kemCiphertext (1568 bytes for ML-KEM-1024)
  parts.push(header.kemCiphertext);

  // ecdhCiphertext (120 bytes ephemeral P-384 SPKI)
  parts.push(header.ecdhCiphertext);

  // chunkSize (4 bytes, big-endian)
  parts.push(new Uint8Array([
    (header.chunkSize >> 24) & 0xff,
    (header.chunkSize >> 16) & 0xff,
    (header.chunkSize >> 8) & 0xff,
    header.chunkSize & 0xff,
  ]));

  // chunkCount (4 bytes, big-endian)
  parts.push(new Uint8Array([
    (header.chunkCount >> 24) & 0xff,
    (header.chunkCount >> 16) & 0xff,
    (header.chunkCount >> 8) & 0xff,
    header.chunkCount & 0xff,
  ]));

  const totalLength = parts.reduce((sum, p) => sum + p.length, 0);
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    combined.set(part, offset);
    offset += part.length;
  }

  const hash = await crypto.subtle.digest(
    isV3(header.formatVersion) ? 'SHA-512' : 'SHA-256', combined);
  return new Uint8Array(hash);
}

/**
 * HKDF-Extract: derive PRK from shared secret and salt
 * PRK = HKDF-Extract(salt = kdfSalt, IKM = sharedSecret)
 */
export async function extractPrk(
  sharedSecret: Uint8Array, kdfSalt: Uint8Array, formatVersion: number
): Promise<Uint8Array> {
  const expectedSecret = isV3(formatVersion) ? 64 : BACKUP_V4.kemSharedSecretBytes;
  if (sharedSecret.length !== expectedSecret) {
    throw new Error('Invalid shared secret length for HKDF extract');
  }
  if (kdfSalt.length !== BACKUP_V4.kdfSaltBytes) {
    throw new Error('Invalid kdfSalt length for HKDF extract');
  }
  return hkdfExtract(isV3(formatVersion) ? sha512 : sha256, sharedSecret, kdfSalt);
}

/**
 * HKDF-Expand with domain separation for manifest key
 * K_manifest = HKDF-Expand(PRK, "BitkeyBackup/V4/manifest" || headerBinding, 32)
 */
const LEGACY_MANIFEST_LABEL = 'BitkeyBackup/V4/manifest';
const LEGACY_CHUNK_LABEL_PREFIX = 'BitkeyBackup/V4/chunk';

export async function deriveManifestKey(
  prk: Uint8Array, headerBinding: Uint8Array, formatVersion: number
): Promise<Uint8Array> {
  const v3 = isV3(formatVersion);
  const expected = v3 ? 64 : 32;
  if (prk.length !== expected || headerBinding.length !== expected) {
    throw new Error('Invalid HKDF input length');
  }
  const label = v3 ? BACKUP_V4.manifestLabel : LEGACY_MANIFEST_LABEL;
  const labelBytes = new TextEncoder().encode(label);
  const info = new Uint8Array(labelBytes.length + headerBinding.length);
  info.set(labelBytes, 0);
  info.set(headerBinding, labelBytes.length);
  return hkdfExpandFn(v3 ? sha512 : sha256, prk, info, BACKUP_V4.xaesKeyBytes);
}

/**
 * HKDF-Expand with domain separation for chunk key
 * K_chunk_i = HKDF-Expand(PRK, "BitkeyBackup/V4/chunk" || headerBinding || UINT32_BE(i), 32)
 */
export async function deriveChunkKey(
  prk: Uint8Array,
  headerBinding: Uint8Array,
  chunkIndex: number,
  formatVersion: number
): Promise<Uint8Array> {
  const v3 = isV3(formatVersion);
  const expected = v3 ? 64 : 32;
  if (prk.length !== expected || headerBinding.length !== expected
    || !Number.isSafeInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('Invalid HKDF input');
  }
  const labelBytes = new TextEncoder().encode(
    v3 ? BACKUP_V4.chunkLabelPrefix : LEGACY_CHUNK_LABEL_PREFIX);
  const indexBytes = new Uint8Array(4);
  indexBytes[0] = (chunkIndex >> 24) & 0xff;
  indexBytes[1] = (chunkIndex >> 16) & 0xff;
  indexBytes[2] = (chunkIndex >> 8) & 0xff;
  indexBytes[3] = chunkIndex & 0xff;

  const info = new Uint8Array(labelBytes.length + headerBinding.length + indexBytes.length);
  info.set(labelBytes, 0);
  info.set(headerBinding, labelBytes.length);
  info.set(indexBytes, labelBytes.length + headerBinding.length);

  return hkdfExpandFn(v3 ? sha512 : sha256, prk, info, BACKUP_V4.xaesKeyBytes);
}
