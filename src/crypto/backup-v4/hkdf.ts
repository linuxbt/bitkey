/*
 * HKDF-SHA256 adapter with domain separation for Backup V4
 * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function
 */
import { extract as hkdfExtract, expand as hkdfExpandFn } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { BACKUP_V4 } from './suite.js';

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

  const hash = await crypto.subtle.digest('SHA-256', combined);
  return new Uint8Array(hash);
}

/**
 * HKDF-Extract: derive PRK from shared secret and salt
 * PRK = HKDF-Extract(salt = kdfSalt, IKM = sharedSecret)
 */
export async function extractPrk(sharedSecret: Uint8Array, kdfSalt: Uint8Array): Promise<Uint8Array> {
  if (sharedSecret.length !== BACKUP_V4.kemSharedSecretBytes) {
    throw new Error('Invalid shared secret length for HKDF extract');
  }
  if (kdfSalt.length !== BACKUP_V4.kdfSaltBytes) {
    throw new Error('Invalid kdfSalt length for HKDF extract');
  }
  return hkdfExtract(sha256, sharedSecret, kdfSalt);
}

/**
 * HKDF-Expand with domain separation for manifest key
 * K_manifest = HKDF-Expand(PRK, "BitkeyBackup/V4/manifest" || headerBinding, 32)
 */
export async function deriveManifestKey(prk: Uint8Array, headerBinding: Uint8Array): Promise<Uint8Array> {
  if (prk.length !== 32 || headerBinding.length !== 32) throw new Error('Invalid HKDF input length');
  const info = new Uint8Array(
    new TextEncoder().encode(BACKUP_V4.manifestLabel).length + headerBinding.length
  );
  info.set(new TextEncoder().encode(BACKUP_V4.manifestLabel), 0);
  info.set(headerBinding, new TextEncoder().encode(BACKUP_V4.manifestLabel).length);
  return hkdfExpandFn(sha256, prk, info, BACKUP_V4.xaesKeyBytes);
}

/**
 * HKDF-Expand with domain separation for chunk key
 * K_chunk_i = HKDF-Expand(PRK, "BitkeyBackup/V4/chunk" || headerBinding || UINT32_BE(i), 32)
 */
export async function deriveChunkKey(
  prk: Uint8Array,
  headerBinding: Uint8Array,
  chunkIndex: number
): Promise<Uint8Array> {
  if (prk.length !== 32 || headerBinding.length !== 32
    || !Number.isSafeInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('Invalid HKDF input');
  }
  const labelBytes = new TextEncoder().encode(BACKUP_V4.chunkLabelPrefix);
  const indexBytes = new Uint8Array(4);
  indexBytes[0] = (chunkIndex >> 24) & 0xff;
  indexBytes[1] = (chunkIndex >> 16) & 0xff;
  indexBytes[2] = (chunkIndex >> 8) & 0xff;
  indexBytes[3] = chunkIndex & 0xff;

  const info = new Uint8Array(labelBytes.length + headerBinding.length + indexBytes.length);
  info.set(labelBytes, 0);
  info.set(headerBinding, labelBytes.length);
  info.set(indexBytes, labelBytes.length + headerBinding.length);

  return hkdfExpandFn(sha256, prk, info, BACKUP_V4.xaesKeyBytes);
}
