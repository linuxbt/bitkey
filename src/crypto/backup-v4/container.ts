/*
 * Backup V4 container format - header, manifest, and chunk encoding/decoding.
 *
 * Layout (all integers big-endian):
 *   header:
 *     magic                10 bytes  "BITKEYBKUP"
 *     formatVersion         1 byte
 *     suiteId length        1 byte   + suiteId bytes, zero padded to 64 bytes
 *     keyId length          1 byte   + keyId bytes,   zero padded to 64 bytes
 *     backupId             16 bytes
 *     kdfSalt              32 bytes
 *     kemCiphertext      1568 bytes (ML-KEM-1024)
 *     ecdhCiphertext      120 bytes (ephemeral P-384 SPKI)
 *     chunkSize             4 bytes
 *     chunkCount            4 bytes
 *     manifestLength        4 bytes
 *   manifest block: uint32 ciphertextLength | uint32 nonceLength | ciphertext | nonce
 *   chunk block:    uint32 ciphertextLength | uint32 nonceLength | ciphertext | nonce
 */
import {
  BACKUP_CLASSICAL, BACKUP_CONTAINER_FORMAT_VERSION,
  BACKUP_CONTAINER_FORMAT_VERSION_LEGACY, BACKUP_KEM_PARAMS, BACKUP_V4, backupSuiteFor,
} from './suite.js';
import { encrypt, decrypt, computeAad } from './xaes.js';

export const V4_MAGIC = new TextEncoder().encode('BITKEYBKUP');
export const V4_MAGIC_LENGTH = V4_MAGIC.length;
/** Suite written by new backups: hybrid KEM + HKDF-SHA512 (container v3). */
export const V4_SUITE_ID = `${BACKUP_V4.kem}+${BACKUP_CLASSICAL.alg}+${BACKUP_V4.aead}+HKDF-SHA512`;
/** Legacy suite (container v2, HKDF-SHA256): read-only. */
export const V4_SUITE_ID_LEGACY = `${BACKUP_V4.kem}+${BACKUP_CLASSICAL.alg}+${BACKUP_V4.aead}`;

export function suiteIdFor(): string {
  return V4_SUITE_ID;
}

/** True only for a hybrid suite id; pure ML-KEM suite ids are rejected. */
export function isHybridSuiteId(suiteId: string): boolean {
  return suiteId === V4_SUITE_ID || suiteId === V4_SUITE_ID_LEGACY;
}

/**
 * formatVersion and suiteId must agree exactly: (3, HKDF-SHA512
 * suite) or (2, legacy suite). A relabelled container — new bytes
 * claiming the legacy suite or vice versa — is rejected before any
 * key derivation, so downgrade relabelling cannot reach decryption.
 */
export function assertContainerVersionSuite(formatVersion: number, suiteId: string): void {
  const ok = (formatVersion === BACKUP_CONTAINER_FORMAT_VERSION && suiteId === V4_SUITE_ID)
    || (formatVersion === BACKUP_CONTAINER_FORMAT_VERSION_LEGACY && suiteId === V4_SUITE_ID_LEGACY);
  if (!ok) throw new Error('Unsupported backup format version/suite combination');
}

const SUITE_ID_SLOT = 64;
const KEY_ID_SLOT = 64;
const V4_HEADER_FIXED_LENGTH =
  V4_MAGIC_LENGTH + 1 + 1 + SUITE_ID_SLOT + 1 + KEY_ID_SLOT +
  BACKUP_V4.backupIdBytes + BACKUP_V4.kdfSaltBytes + 4 + 4 + 4;

export function headerLengthFor(): number {
  return V4_HEADER_FIXED_LENGTH + BACKUP_KEM_PARAMS['ML-KEM-1024'].ciphertextBytes +
    BACKUP_CLASSICAL.ciphertextBytes;
}

export const V4_HEADER_LENGTH = headerLengthFor();

export interface V4Header {
  magic: Uint8Array;
  formatVersion: number;
  suiteId: string;
  keyId: string; // 64 hex chars (SHA-256 of the public key)
  backupId: Uint8Array; // 16 bytes
  kdfSalt: Uint8Array; // 32 bytes
  kemCiphertext: Uint8Array; // 1568 bytes (ML-KEM-1024)
  ecdhCiphertext: Uint8Array; // 120 bytes ephemeral P-384 SPKI
  chunkSize: number;
  chunkCount: number;
  manifestLength: number;
}

export interface V4Manifest {
  formatVersion: number;
  suiteId: string;
  keyId: string;
  backupId: Uint8Array;
  /** SHA-256 hex of the archive-level manifest.json this payload belongs to. */
  archiveManifestHash: string;
  exportedAt: string;
  appVersion: string;
  tableCounts: Record<string, number>;
  includes: { attachments: boolean };
  blobSummary?: {
    attachmentFiles: number;
    totalBytes: number;
    largestObjectBytes: number;
  };
  chunks: {
    count: number;
    size: number;
    hashes: string[]; // SHA-256 hex of each chunk plaintext
  };
}

export interface V4EncryptedBlob {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
}

function writeUint32BE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = (value >>> 24) & 0xff;
  target[offset + 1] = (value >>> 16) & 0xff;
  target[offset + 2] = (value >>> 8) & 0xff;
  target[offset + 3] = value & 0xff;
}

function readUint32BE(view: DataView, offset: number): number {
  return view.getUint32(offset, false);
}

function hexToBytes(hex: string): Uint8Array | null {
  if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Encode the V4 header to its fixed binary layout.
 */
export function encodeHeader(header: V4Header): Uint8Array {
  assertContainerVersionSuite(header.formatVersion, header.suiteId);
  const suite = backupSuiteFor('ML-KEM-1024');
  const suiteIdBytes = new TextEncoder().encode(header.suiteId);
  const keyIdBytes = new TextEncoder().encode(header.keyId);
  if (suiteIdBytes.length > SUITE_ID_SLOT) throw new Error('suiteId too long');
  if (keyIdBytes.length > KEY_ID_SLOT) throw new Error('keyId too long');
  if (header.backupId.length !== suite.backupIdBytes) throw new Error('Invalid backupId length');
  if (header.kdfSalt.length !== suite.kdfSaltBytes) throw new Error('Invalid kdfSalt length');
  if (header.kemCiphertext.length !== suite.kemCiphertextBytes) throw new Error('Invalid KEM ciphertext length');
  const ecdhCiphertext = header.ecdhCiphertext ?? new Uint8Array(0);
  if (ecdhCiphertext.length !== BACKUP_CLASSICAL.ciphertextBytes) {
    throw new Error('Invalid ECDH ciphertext length');
  }

  const out = new Uint8Array(headerLengthFor());
  let offset = 0;
  out.set(V4_MAGIC, offset); offset += V4_MAGIC_LENGTH;
  out[offset] = header.formatVersion & 0xff; offset += 1;
  out[offset] = suiteIdBytes.length; offset += 1;
  out.set(suiteIdBytes, offset); offset += SUITE_ID_SLOT;
  out[offset] = keyIdBytes.length; offset += 1;
  out.set(keyIdBytes, offset); offset += KEY_ID_SLOT;
  out.set(header.backupId, offset); offset += suite.backupIdBytes;
  out.set(header.kdfSalt, offset); offset += suite.kdfSaltBytes;
  out.set(header.kemCiphertext, offset); offset += suite.kemCiphertextBytes;
  out.set(ecdhCiphertext, offset); offset += BACKUP_CLASSICAL.ciphertextBytes;
  writeUint32BE(out, offset, header.chunkSize); offset += 4;
  writeUint32BE(out, offset, header.chunkCount); offset += 4;
  writeUint32BE(out, offset, header.manifestLength); offset += 4;
  if (offset !== out.length) throw new Error('Header encoding length mismatch');
  return out;
}

/**
 * Decode the V4 header from its fixed binary layout.
 * Throws on unknown versions, suites and out-of-range lengths.
 */
export function decodeHeader(bytes: Uint8Array): V4Header {
  if (bytes.length < V4_HEADER_LENGTH) throw new Error('Container too short for V4 header');
  for (let i = 0; i < V4_MAGIC_LENGTH; i += 1) {
    if (bytes[i] !== V4_MAGIC[i]) throw new Error('Invalid container magic');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = V4_MAGIC_LENGTH;
  const formatVersion = bytes[offset]; offset += 1;
  if (formatVersion !== BACKUP_CONTAINER_FORMAT_VERSION
      && formatVersion !== BACKUP_CONTAINER_FORMAT_VERSION_LEGACY) {
    throw new Error(`Unsupported backup format version: ${formatVersion}`);
  }
  const suiteIdLength = bytes[offset]; offset += 1;
  if (suiteIdLength === 0 || suiteIdLength > SUITE_ID_SLOT) throw new Error('Invalid suiteId length');
  const suiteId = new TextDecoder().decode(bytes.subarray(offset, offset + suiteIdLength));
  // deep840: slot padding must be zero, not smuggled bytes.
  if (bytes.subarray(offset + suiteIdLength, offset + SUITE_ID_SLOT).some((b) => b !== 0)) {
    throw new Error('Invalid suiteId padding');
  }
  offset += SUITE_ID_SLOT;
  assertContainerVersionSuite(formatVersion, suiteId);
  const suite = backupSuiteFor('ML-KEM-1024');
  const keyIdLength = bytes[offset]; offset += 1;
  if (keyIdLength === 0 || keyIdLength > KEY_ID_SLOT) throw new Error('Invalid keyId length');
  const keyId = new TextDecoder().decode(bytes.subarray(offset, offset + keyIdLength));
  if (bytes.subarray(offset + keyIdLength, offset + KEY_ID_SLOT).some((b) => b !== 0)) {
    throw new Error('Invalid keyId padding');
  }
  offset += KEY_ID_SLOT;
  const backupId = bytes.slice(offset, offset + suite.backupIdBytes); offset += suite.backupIdBytes;
  const kdfSalt = bytes.slice(offset, offset + suite.kdfSaltBytes); offset += suite.kdfSaltBytes;
  const kemCiphertext = bytes.slice(offset, offset + suite.kemCiphertextBytes); offset += suite.kemCiphertextBytes;
  const ecdhCiphertext = bytes.slice(offset, offset + BACKUP_CLASSICAL.ciphertextBytes);
  offset += BACKUP_CLASSICAL.ciphertextBytes;
  const chunkSize = readUint32BE(view, offset); offset += 4;
  const chunkCount = readUint32BE(view, offset); offset += 4;
  const manifestLength = readUint32BE(view, offset); offset += 4;

  const header: V4Header = {
    magic: V4_MAGIC.slice(),
    formatVersion,
    suiteId,
    keyId,
    backupId,
    kdfSalt,
    kemCiphertext,
    ecdhCiphertext,
    chunkSize,
    chunkCount,
    manifestLength,
  };
  validateHeader(header);
  return header;
}

/**
 * Validate V4 header fields.
 */
export function validateHeader(header: V4Header): void {
  if (!header.magic || header.magic.length !== V4_MAGIC_LENGTH) throw new Error('Invalid magic');
  assertContainerVersionSuite(header.formatVersion, header.suiteId);
  const suite = backupSuiteFor('ML-KEM-1024');
  if (!/^[0-9a-f]{64}$/.test(header.keyId)) throw new Error('Invalid keyId format');
  if (!header.backupId || header.backupId.length !== suite.backupIdBytes) throw new Error('Invalid backupId');
  if (!header.kdfSalt || header.kdfSalt.length !== suite.kdfSaltBytes) throw new Error('Invalid kdfSalt');
  if (!header.kemCiphertext || header.kemCiphertext.length !== suite.kemCiphertextBytes) throw new Error('Invalid KEM ciphertext');
  if (!header.ecdhCiphertext || header.ecdhCiphertext.length !== BACKUP_CLASSICAL.ciphertextBytes) {
    throw new Error('Invalid ECDH ciphertext');
  }
  if (!Number.isSafeInteger(header.chunkSize) || header.chunkSize < 1024 || header.chunkSize > 64 * 1024 * 1024) throw new Error('Invalid chunk size');
  if (!Number.isSafeInteger(header.chunkCount) || header.chunkCount < 1 || header.chunkCount > BACKUP_V4.maxChunkCount) throw new Error('Invalid chunk count');
  if (!Number.isSafeInteger(header.manifestLength) || header.manifestLength < BACKUP_V4.xaesTagBytes + 2 || header.manifestLength > 16 * 1024 * 1024) {
    throw new Error('Invalid manifest length');
  }
}

/**
 * Encode the manifest as JSON. The manifest is always encrypted before it
 * leaves the process, so JSON is used for its strict, dependency-free parser.
 */
export function encodeManifest(manifest: V4Manifest): Uint8Array {
  // deep1320: backupId is exactly the suite length, both directions.
  if (!manifest.backupId || manifest.backupId.length !== BACKUP_V4.backupIdBytes) {
    throw new Error('Invalid manifest backupId length');
  }
  const serializable = {
    formatVersion: manifest.formatVersion,
    suiteId: manifest.suiteId,
    keyId: manifest.keyId,
    backupId: bytesToHex(manifest.backupId),
    amh: manifest.archiveManifestHash,
    exportedAt: manifest.exportedAt,
    appVersion: manifest.appVersion,
    tableCounts: manifest.tableCounts,
    includes: manifest.includes,
    blobSummary: manifest.blobSummary ?? null,
    chunks: manifest.chunks,
  };
  return new TextEncoder().encode(JSON.stringify(serializable));
}

/**
 * Decode and structurally validate a manifest from JSON bytes.
 */
export function decodeManifest(bytes: Uint8Array): V4Manifest {
  if (bytes.length > 16 * 1024 * 1024) throw new Error('Manifest too large');
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8').decode(bytes));
  } catch {
    throw new Error('Invalid manifest encoding');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid manifest');
  const obj = parsed as Record<string, unknown>;
  const backupId = typeof obj.backupId === 'string' ? hexToBytes(obj.backupId) : null;
  if (!backupId || backupId.length !== BACKUP_V4.backupIdBytes) {
    throw new Error('Invalid manifest backupId');
  }
  const chunks = obj.chunks as Record<string, unknown> | undefined;
  if (!chunks || typeof chunks !== 'object' || !Array.isArray(chunks.hashes) ||
      !Number.isSafeInteger(chunks.count) || !Number.isSafeInteger(chunks.size) ||
      chunks.hashes.some((hash) => typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash))) {
    throw new Error('Invalid manifest chunks');
  }
  if (typeof obj.exportedAt !== 'string' || !Number.isFinite(Date.parse(obj.exportedAt))
      || typeof obj.appVersion !== 'string' || obj.appVersion.length > 64
      || typeof obj.suiteId !== 'string' || typeof obj.keyId !== 'string'
      || !/^[0-9a-f]{64}$/.test(obj.keyId)
      || !Number.isSafeInteger(obj.formatVersion)
      || !obj.tableCounts || typeof obj.tableCounts !== 'object' || Array.isArray(obj.tableCounts)
      || Object.keys(obj.tableCounts as Record<string, unknown>).length > 64
      || Object.keys(obj.tableCounts as Record<string, unknown>)
        .some((k) => k.length > 64)
      || Object.values(obj.tableCounts as Record<string, unknown>)
        .some((v) => !Number.isSafeInteger(v) || (v as number) < 0 || (v as number) > 10_000_000)
      || !obj.includes || typeof obj.includes !== 'object'
      || typeof (obj.includes as Record<string, unknown>).attachments !== 'boolean'
      || (chunks.count as number) < 1 || (chunks.count as number) > BACKUP_V4.maxChunkCount
      || (chunks.size as number) < 1024 || (chunks.size as number) > 64 * 1024 * 1024
      || chunks.hashes.length !== chunks.count) {
    throw new Error('Invalid manifest fields');
  }
  if (obj.blobSummary != null) {
    const summary = obj.blobSummary as Record<string, unknown>;
    if (typeof summary !== 'object' || Array.isArray(summary)
      || ['attachmentFiles', 'totalBytes', 'largestObjectBytes']
        .some((k) => !Number.isSafeInteger(summary[k]) || (summary[k] as number) < 0)) {
      throw new Error('Invalid manifest blob summary');
    }
  }
  return {
    formatVersion: obj.formatVersion as number,
    suiteId: obj.suiteId,
    keyId: obj.keyId,
    backupId,
    archiveManifestHash: typeof obj.amh === 'string' && /^[0-9a-f]{64}$/.test(obj.amh)
      ? obj.amh
      : (() => { throw new Error('Invalid manifest archiveManifestHash'); })(),
    exportedAt: obj.exportedAt,
    appVersion: obj.appVersion,
    tableCounts: obj.tableCounts as Record<string, number>,
    includes: obj.includes as { attachments: boolean },
    blobSummary: obj.blobSummary && typeof obj.blobSummary === 'object'
      ? obj.blobSummary as V4Manifest['blobSummary']
      : undefined,
    chunks: {
      count: chunks.count as number,
      size: chunks.size as number,
      hashes: chunks.hashes as string[],
    },
  };
}

/**
 * Validate a manifest against its header.
 */
export function validateManifest(manifest: V4Manifest, header: V4Header): void {
  if (manifest.formatVersion !== header.formatVersion) throw new Error('Manifest format version mismatch');
  if (manifest.suiteId !== header.suiteId) throw new Error('Manifest suite ID mismatch');
  if (manifest.keyId !== header.keyId) throw new Error('Manifest keyId mismatch');
  if (manifest.backupId.length !== header.backupId.length) throw new Error('Manifest backupId length mismatch');
  for (let i = 0; i < manifest.backupId.length; i += 1) {
    if (manifest.backupId[i] !== header.backupId[i]) throw new Error('Manifest backupId mismatch');
  }
  if (manifest.chunks.count !== header.chunkCount) throw new Error('Chunk count mismatch');
  if (manifest.chunks.size !== header.chunkSize) throw new Error('Chunk size mismatch');
  if (manifest.chunks.hashes.length !== manifest.chunks.count) throw new Error('Chunk hash count mismatch');
}

/**
 * Encrypt the manifest with the manifest key and AAD.
 */
export async function encryptManifest(
  manifest: V4Manifest,
  manifestKey: Uint8Array,
  headerBinding: Uint8Array
): Promise<V4EncryptedBlob> {
  const plaintext = encodeManifest(manifest);
  const aad = computeAad(headerBinding, 'manifest', 0, plaintext.length);
  const encrypted = await encrypt(manifestKey, plaintext, aad);
  return { ciphertext: encrypted.ciphertext, nonce: encrypted.nonce };
}

/**
 * Decrypt and validate the manifest with the manifest key and AAD.
 */
export async function decryptManifest(
  blob: V4EncryptedBlob,
  manifestKey: Uint8Array,
  headerBinding: Uint8Array
): Promise<V4Manifest> {
  if (blob.ciphertext.length < BACKUP_V4.xaesTagBytes) throw new Error('Manifest ciphertext too short');
  const plaintextLength = blob.ciphertext.length - BACKUP_V4.xaesTagBytes;
  const aad = computeAad(headerBinding, 'manifest', 0, plaintextLength);
  const plaintext = await decrypt(manifestKey, { ciphertext: blob.ciphertext, nonce: blob.nonce, kid: new Uint8Array(16) }, aad);
  return decodeManifest(plaintext);
}

/**
 * Encrypt a chunk with the chunk key and AAD.
 */
export async function encryptChunk(
  chunkIndex: number,
  plaintext: Uint8Array,
  chunkKey: Uint8Array,
  headerBinding: Uint8Array
): Promise<V4EncryptedBlob> {
  const aad = computeAad(headerBinding, 'chunk', chunkIndex, plaintext.length);
  const encrypted = await encrypt(chunkKey, plaintext, aad);
  return { ciphertext: encrypted.ciphertext, nonce: encrypted.nonce };
}

/**
 * Decrypt a chunk with the chunk key and AAD.
 */
export async function decryptChunk(
  chunkIndex: number,
  blob: V4EncryptedBlob,
  chunkKey: Uint8Array,
  headerBinding: Uint8Array
): Promise<Uint8Array> {
  if (blob.ciphertext.length < BACKUP_V4.xaesTagBytes) throw new Error('Chunk ciphertext too short');
  const plaintextLength = blob.ciphertext.length - BACKUP_V4.xaesTagBytes;
  const aad = computeAad(headerBinding, 'chunk', chunkIndex, plaintextLength);
  return decrypt(chunkKey, { ciphertext: blob.ciphertext, nonce: blob.nonce, kid: new Uint8Array(16) }, aad);
}

export interface V4ContainerInput {
  header: V4Header;
  manifest: V4EncryptedBlob;
  chunks: V4EncryptedBlob[];
}

export interface V4DecodedContainer {
  header: V4Header;
  manifest: V4EncryptedBlob;
  chunks: V4EncryptedBlob[];
}

function readBlob(bytes: Uint8Array, view: DataView, offset: number): { blob: V4EncryptedBlob; offset: number } {
  if (offset + 8 > bytes.length) throw new Error('Truncated container block');
  const ciphertextLength = readUint32BE(view, offset); offset += 4;
  const nonceLength = readUint32BE(view, offset); offset += 4;
  if (ciphertextLength < BACKUP_V4.xaesTagBytes || ciphertextLength > 64 * 1024 * 1024 + BACKUP_V4.xaesTagBytes) {
    throw new Error('Invalid encrypted block length');
  }
  if (nonceLength !== BACKUP_V4.xaesNonceBytes) throw new Error('Invalid encrypted block nonce');
  if (offset + ciphertextLength + nonceLength > bytes.length) throw new Error('Truncated container block payload');
  const ciphertext = bytes.slice(offset, offset + ciphertextLength); offset += ciphertextLength;
  const nonce = bytes.slice(offset, offset + nonceLength); offset += nonceLength;
  return { blob: { ciphertext, nonce }, offset };
}

/**
 * Serialize a complete V4 container.
 */
export function encodeContainer(input: V4ContainerInput): Uint8Array {
  if (input.chunks.length !== input.header.chunkCount) throw new Error('Chunk count does not match header');
  const headerBytes = encodeHeader({ ...input.header, manifestLength: input.manifest.ciphertext.length });
  const blocks = [input.manifest, ...input.chunks];
  let total = headerBytes.length;
  for (const block of blocks) total += 8 + block.ciphertext.length + block.nonce.length;
  const out = new Uint8Array(total);
  out.set(headerBytes, 0);
  let offset = headerBytes.length;
  for (const block of blocks) {
    writeUint32BE(out, offset, block.ciphertext.length); offset += 4;
    writeUint32BE(out, offset, block.nonce.length); offset += 4;
    out.set(block.ciphertext, offset); offset += block.ciphertext.length;
    out.set(block.nonce, offset); offset += block.nonce.length;
  }
  if (offset !== total) throw new Error('Container encoding length mismatch');
  return out;
}

/**
 * Parse a complete V4 container into header and encrypted blocks.
 */
export function decodeContainer(bytes: Uint8Array): V4DecodedContainer {
  const header = decodeHeader(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = headerLengthFor();
  const manifestRead = readBlob(bytes, view, offset);
  if (manifestRead.blob.ciphertext.length !== header.manifestLength) throw new Error('Manifest length mismatch');
  offset = manifestRead.offset;
  const chunks: V4EncryptedBlob[] = [];
  for (let i = 0; i < header.chunkCount; i += 1) {
    const chunkRead = readBlob(bytes, view, offset);
    // deep840: chunk plaintext is 1..chunkSize; anything else is
    // corrupt (producers split at chunkSize, short chunks are legal).
    const plaintextLength = chunkRead.blob.ciphertext.length - BACKUP_V4.xaesTagBytes;
    if (plaintextLength < 1 || plaintextLength > header.chunkSize) {
      throw new Error('Invalid chunk length');
    }
    chunks.push(chunkRead.blob);
    offset = chunkRead.offset;
  }
  if (offset !== bytes.length) throw new Error('Trailing bytes after container');
  return { header, manifest: manifestRead.blob, chunks };
}

/**
 * Decode only the header (for streaming / pre-checks).
 */
export function decodeContainerHeader(bytes: Uint8Array): V4Header {
  return decodeHeader(bytes);
}
