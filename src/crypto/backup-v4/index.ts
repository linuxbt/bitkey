/*
 * Bitkey Backup V4 - Main entry point
 * High-level operations for backup encryption (Worker) and recovery (Browser/CLI)
 */
import { BACKUP_KEM_PARAMS, BACKUP_V4, backupKemFromEnv, normalizeBackupKem, type BackupKemId } from './suite.js';
import {
  generateKeyPair,
  getPublicKey,
  encapsulate,
  decapsulate,
  computeKeyId,
  validatePublicKey,
  validatePrivateKey,
} from './mlkem.js';
import {
  computeHeaderBinding,
  extractPrk,
  deriveManifestKey,
  deriveChunkKey,
} from './hkdf.js';
import {
  encrypt,
  decrypt,
} from './xaes.js';
import {
  encryptPrivateKeyFile,
  decryptPrivateKeyFile,
  type RecoveryFile,
} from './private-key-file.js';
import {
  kemFromSuiteId,
  suiteIdFor,
  type V4Header,
  type V4Manifest,
  type V4EncryptedBlob,
  validateManifest,
  encryptManifest,
  decryptManifest,
  encryptChunk,
  decryptChunk,
  encodeContainer,
  decodeContainer,
} from './container.js';
import { bytesToBase64Url, base64UrlToBytes } from './base64.js';

export { BACKUP_KEM_PARAMS, BACKUP_V4, backupKemFromEnv, backupSuiteFor, normalizeBackupKem, type BackupKemId } from './suite.js';
export {
  computeKeyId,
  decapsulate,
  encapsulate,
  generateKeyPair,
  getPublicKey,
  kemFor,
  validateCiphertext,
  validatePublicKey,
  validatePrivateKey,
  validateSharedSecret,
  type MlkemKeyPair,
  type MlkemEncapsulation,
} from './mlkem.js';
export {
  computeHeaderBinding,
  extractPrk,
  deriveManifestKey,
  deriveChunkKey,
} from './hkdf.js';
export {
  encrypt,
  decrypt,
  computeAad,
  generateXaesKey,
  validateXaesKey,
  validateXaesNonce,
  validateXaesCiphertext,
  type XaesEncryptionResult,
  type XaesDecryptionInput,
} from './xaes.js';
export {
  encryptPrivateKeyFile,
  decryptPrivateKeyFile,
  serializeRecoveryFile,
  parseRecoveryFile,
  type RecoveryFile,
  type RecoveryFileHeader,
} from './private-key-file.js';
export {
  V4_MAGIC,
  V4_MAGIC_LENGTH,
  V4_HEADER_LENGTH,
  V4_SUITE_ID,
  headerLengthFor,
  kemFromSuiteId,
  suiteIdFor,
  type V4Header,
  type V4Manifest,
  type V4EncryptedBlob,
  encodeHeader,
  decodeHeader,
  encodeManifest,
  decodeManifest,
  validateHeader,
  validateManifest,
  encryptManifest,
  decryptManifest,
  encryptChunk,
  decryptChunk,
  encodeContainer,
  decodeContainer,
  decodeContainerHeader,
} from './container.js';

function getGlobalCrypto(): Crypto {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj || !cryptoObj.getRandomValues) {
    throw new Error('Web Crypto API not available');
  }
  return cryptoObj;
}

function buildHeaderFor(
  keyId: string,
  kemCiphertext: Uint8Array,
  chunkSize: number,
  chunkCount: number,
  kem: BackupKemId
): V4Header {
  return {
    magic: new TextEncoder().encode('BITKEYBKUP'),
    formatVersion: BACKUP_V4.formatVersion,
    suiteId: suiteIdFor(kem),
    keyId,
    backupId: getGlobalCrypto().getRandomValues(new Uint8Array(BACKUP_V4.backupIdBytes)),
    kdfSalt: getGlobalCrypto().getRandomValues(new Uint8Array(BACKUP_V4.kdfSaltBytes)),
    kemCiphertext,
    chunkSize,
    chunkCount,
    manifestLength: 0, // set by encodeContainer after the manifest is encrypted
  };
}

/**
 * High-level backup encryption (Worker side).
 * Uses the active ML-KEM-768 public key to encrypt a backup snapshot.
 * Returns a fully serialized V4 container.
 */
export interface BackupEncryptOptions {
  publicKey: Uint8Array; // ML-KEM public key (1568 bytes for 1024, 1184 for 768)
  manifest: Omit<V4Manifest, 'formatVersion' | 'suiteId' | 'keyId' | 'backupId'>;
  chunks: Uint8Array[]; // plaintext chunks to encrypt
  /** KEM suite to encapsulate with. Defaults to the key's suite (or the deployment default). */
  kem?: BackupKemId;
}

export async function encryptBackup(options: BackupEncryptOptions): Promise<Uint8Array> {
  let kem = options.kem;
  if (!kem) {
    // A key id is a SHA-256 fingerprint and cannot reveal the suite, so when the
    // caller did not pin one (e.g. a key registered before ML-KEM agility was
    // available) try the deployment default and let the public key size check
    // fall through to the other known suite.
    for (const candidate of ['ML-KEM-1024', 'ML-KEM-768']) {
      if (validatePublicKey(candidate as BackupKemId, options.publicKey)) {
        kem = candidate as BackupKemId;
        break;
      }
    }
  }
  if (!kem) throw new Error('Invalid public key for backup encryption');
  if (!validatePublicKey(kem, options.publicKey)) throw new Error('Invalid public key for backup encryption');
  if (options.chunks.length === 0) throw new Error('Backup requires at least one chunk');
  if (options.chunks.length > BACKUP_V4.maxChunkCount) throw new Error('Too many backup chunks');
  const chunkSize = BACKUP_V4.defaultChunkSize;
  for (const chunk of options.chunks) {
    if (chunk.length > chunkSize) throw new Error('Backup chunk exceeds the maximum chunk size');
  }

  // 1. KEM encapsulation
  const { ciphertext: kemCiphertext, sharedSecret } = await encapsulate(kem, options.publicKey);

  // 2. Header + key derivation
  const keyId = await computeKeyId(options.publicKey);
  const header = buildHeaderFor(keyId, kemCiphertext, chunkSize, options.chunks.length, kem);
  const manifest: V4Manifest = {
    ...options.manifest,
    formatVersion: header.formatVersion,
    suiteId: header.suiteId,
    keyId: header.keyId,
    backupId: header.backupId,
  };
  const headerBinding = await computeHeaderBinding({
    formatVersion: header.formatVersion,
    suiteId: header.suiteId,
    keyId: header.keyId,
    backupId: header.backupId,
    kdfSalt: header.kdfSalt,
    kemCiphertext: header.kemCiphertext,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
  });
  const prk = await extractPrk(sharedSecret, header.kdfSalt);
  const manifestKey = await deriveManifestKey(prk, headerBinding);

  // 3. Encrypt manifest and chunks, then serialize. All derived key material is
  // wiped on both the success and the error path.
  try {
    const encryptedManifest = await encryptManifest(manifest, manifestKey, headerBinding);
    const encryptedChunks: V4EncryptedBlob[] = [];
    for (let i = 0; i < options.chunks.length; i += 1) {
      const chunkKey = await deriveChunkKey(prk, headerBinding, i);
      try {
        encryptedChunks.push(await encryptChunk(i, options.chunks[i], chunkKey, headerBinding));
      } finally {
        chunkKey.fill(0);
      }
    }
    return encodeContainer({ header, manifest: encryptedManifest, chunks: encryptedChunks });
  } finally {
    sharedSecret.fill(0);
    prk.fill(0);
    manifestKey.fill(0);
  }
}

/**
 * High-level backup decryption (Browser/CLI side).
 * Uses the local ML-KEM-768 private key (from the recovery file) to decrypt a V4 container.
 */
export interface BackupDecryptOptions {
  privateKey: Uint8Array; // ML-KEM decapsulation key (3168 bytes for 1024, 2400 for 768)
  container: Uint8Array; // serialized V4 container
  onProgress?: (stage: 'manifest' | 'chunks', current: number, total: number) => void;
}

export interface BackupDecryptResult {
  manifest: V4Manifest;
  chunks: Uint8Array[];
}

export async function decryptBackup(options: BackupDecryptOptions): Promise<BackupDecryptResult> {
  const decoded = decodeContainer(options.container);
  const { header } = decoded;
  const kem = kemFromSuiteId(header.suiteId);
  if (!kem || !validatePrivateKey(kem, options.privateKey)) throw new Error('Invalid private key for backup decryption');

  // 1. KEM decapsulation
  const sharedSecret = await decapsulate(kem, header.kemCiphertext, options.privateKey);

  // 2. HKDF key derivation
  const headerBinding = await computeHeaderBinding({
    formatVersion: header.formatVersion,
    suiteId: header.suiteId,
    keyId: header.keyId,
    backupId: header.backupId,
    kdfSalt: header.kdfSalt,
    kemCiphertext: header.kemCiphertext,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
  });
  const prk = await extractPrk(sharedSecret, header.kdfSalt);
  const manifestKey = await deriveManifestKey(prk, headerBinding);

  // 3. Decrypt and validate the manifest, then the chunks. Derived key material
  // is wiped on both the success and the error path.
  try {
    options.onProgress?.('manifest', 0, 1);
    const manifest = await decryptManifest(decoded.manifest, manifestKey, headerBinding);
    validateManifest(manifest, header);
    options.onProgress?.('manifest', 1, 1);

    // 4. Decrypt chunks with bounded sequential processing (per-key, per-AAD)
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < decoded.chunks.length; i += 1) {
      const chunkKey = await deriveChunkKey(prk, headerBinding, i);
      try {
        const plaintext = await decryptChunk(i, decoded.chunks[i], chunkKey, headerBinding);
        chunks.push(plaintext);
        options.onProgress?.('chunks', i + 1, decoded.chunks.length);
      } finally {
        chunkKey.fill(0);
      }
    }
    return { manifest, chunks };
  } finally {
    sharedSecret.fill(0);
    prk.fill(0);
    manifestKey.fill(0);
  }
}

/**
 * Generate a new recovery key pair and protected file (for both browser and CLI).
 */
export interface GenerateRecoveryOptions {
  passphrase: string;
}

export interface GenerateRecoveryResult {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  recoveryFile: RecoveryFile;
  keyId: string;
}

export async function generateRecoveryKey(options: GenerateRecoveryOptions): Promise<GenerateRecoveryResult> {
  const kem = backupKemFromEnv((globalThis as { env?: { BITKEY_PQ_SUITE?: string; BITKEY_PQ_KEM?: string } }).env);
  const { publicKey, privateKey } = await generateKeyPair(kem);
  const keyId = await computeKeyId(publicKey);
  const recoveryFile = await encryptPrivateKeyFile(privateKey, options.passphrase, kem);
  return { publicKey, privateKey, recoveryFile, keyId };
}

/**
 * Verify a recovery file and its passphrase (for both browser and CLI).
 */
export interface VerifyRecoveryOptions {
  recoveryFile: RecoveryFile;
  passphrase: string;
}

export interface VerifyRecoveryResult {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  keyId: string;
}

export async function verifyRecoveryFile(options: VerifyRecoveryOptions): Promise<VerifyRecoveryResult> {
  const privateKey = await decryptPrivateKeyFile(options.recoveryFile, options.passphrase);
  // decryptPrivateKeyFile reads the KEM from the recovery file header.
  const kem = normalizeBackupKem(options.recoveryFile.header.kem) ?? BACKUP_V4.kem;
  const publicKey = await getPublicKey(kem, privateKey);
  const keyId = await computeKeyId(publicKey);
  return { privateKey, publicKey, keyId };
}

/**
 * Create a public key export file (backup-public.json).
 */
export interface ExportPublicKeyOptions {
  publicKey: Uint8Array; // ML-KEM public key
}

export interface ExportPublicKeyResult {
  json: string;
  keyId: string;
}

export async function exportPublicKey(options: ExportPublicKeyOptions & { kem?: BackupKemId }): Promise<ExportPublicKeyResult> {
  const kem = options.kem ?? BACKUP_V4.kem;
  const params = BACKUP_KEM_PARAMS[kem];
  if (!validatePublicKey(kem, options.publicKey)) {
    throw new Error('Invalid public key for export');
  }
  const keyId = await computeKeyId(options.publicKey);
  const output = {
    format: 'bitkey-backup-public',
    formatVersion: BACKUP_V4.formatVersion,
    kem,
    publicKeyEncoding: params.publicKeyEncoding,
    publicKey: bytesToBase64Url(options.publicKey),
    keyId,
  };
  return { json: JSON.stringify(output, null, 2), keyId };
}

/**
 * Validate an imported public key file (backup-public.json).
 */
export interface ImportPublicKeyResult {
  publicKey: Uint8Array;
  keyId: string;
  kem: BackupKemId;
}

export async function importPublicKey(json: string): Promise<ImportPublicKeyResult> {
  if (typeof json !== 'string') throw new Error('Invalid public key JSON');
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('Invalid public key JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid public key format');
  const record = parsed as Record<string, unknown>;
  if (record.format !== 'bitkey-backup-public') throw new Error('Invalid public key format');
  if (record.formatVersion !== BACKUP_V4.formatVersion) throw new Error('Unsupported format version');
  const kem = normalizeBackupKem(record.kem);
  if (!kem) throw new Error('Unsupported KEM');
  if (record.publicKeyEncoding !== BACKUP_KEM_PARAMS[kem].publicKeyEncoding) throw new Error('Unsupported encoding');
  if (typeof record.publicKey !== 'string' || typeof record.keyId !== 'string') throw new Error('Invalid public key fields');

  const publicKey = base64UrlToBytes(record.publicKey);
  if (!validatePublicKey(kem, publicKey)) throw new Error('Invalid public key length');

  const keyId = await computeKeyId(publicKey);
  if (keyId !== record.keyId) throw new Error('Public key fingerprint mismatch');

  return { publicKey, keyId, kem };
}
