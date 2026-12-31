/*
 * Bitkey Backup V4 - Main entry point
 * High-level operations for backup encryption (Worker) and recovery (Browser/CLI)
 */
import {
  BACKUP_CLASSICAL,
  BACKUP_CONTAINER_FORMAT_VERSION,
  BACKUP_HYBRID_FORMAT_VERSION,
  BACKUP_KEM_PARAMS,
  BACKUP_V4,
  type BackupKemId,
} from './suite.js';
import {
  getPublicKey,
  computeHybridKeyId,
  probeMlkemPublicKey,
  validatePublicKey,
  validatePrivateKey,
} from './mlkem.js';
import {
  deriveEcdhPublicKey,
  generateHybridKeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
} from '../../utils/hybrid-kem.js';
import {
  computeHeaderBinding,
  extractPrk,
  deriveManifestKey,
  deriveChunkKey,
} from './hkdf.js';
import {
  encryptHybridPrivateKeyFile,
  decryptRecoveryPrivateKeys,
  type RecoveryFile,
} from './private-key-file.js';
import {
  isHybridSuiteId,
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

export { BACKUP_CLASSICAL, BACKUP_CONTAINER_FORMAT_VERSION, BACKUP_CONTAINER_FORMAT_VERSION_LEGACY, BACKUP_HYBRID_FORMAT_VERSION, BACKUP_KEM_PARAMS, BACKUP_V4, backupSuiteFor, type BackupKemId } from './suite.js';
export {
  computeHybridKeyId,
  generateKeyPair,
  getPublicKey,
  validatePublicKey,
  validatePrivateKey,
  type MlkemKeyPair,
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
  encryptHybridPrivateKeyFile,
  decryptRecoveryPrivateKeys,
  HYBRID_PRIVATE_KEY_ENCODING,
  type RecoveryPrivateKeys,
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
  V4_SUITE_ID_LEGACY,
  assertContainerVersionSuite,
  headerLengthFor,
  isHybridSuiteId,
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
  ecdhCiphertext: Uint8Array,
  chunkSize: number,
  chunkCount: number
): V4Header {
  return {
    magic: new TextEncoder().encode('BITKEYBKUP'),
    formatVersion: BACKUP_CONTAINER_FORMAT_VERSION,
    suiteId: suiteIdFor(),
    keyId,
    backupId: getGlobalCrypto().getRandomValues(new Uint8Array(BACKUP_V4.backupIdBytes)),
    kdfSalt: getGlobalCrypto().getRandomValues(new Uint8Array(BACKUP_V4.kdfSaltBytes)),
    kemCiphertext,
    ecdhCiphertext,
    chunkSize,
    chunkCount,
    manifestLength: 0, // set by encodeContainer after the manifest is encrypted
  };
}

/**
 * High-level backup encryption (Worker side).
 * Backups are hybrid ML-KEM-1024 + P-384 ECDH combined with the hybrid-kem
 * v4 HKDF-SHA512 combiner (purpose 'backup'; legacy v2 containers
 * used the v3 HKDF-SHA256 combiner and remain readable). A pure ML-KEM recipient key has no
 * classical leg to encapsulate to and is rejected.
 */
export interface BackupEncryptOptions {
  publicKey: Uint8Array; // ML-KEM-1024 public key (1568 bytes)
  ecdhPublicKey: Uint8Array; // P-384 SPKI public key (120 bytes)
  manifest: Omit<V4Manifest, 'formatVersion' | 'suiteId' | 'keyId' | 'backupId'>;
  chunks: Uint8Array[]; // plaintext chunks to encrypt
}

export async function encryptBackup(options: BackupEncryptOptions): Promise<Uint8Array> {
  if (!validatePublicKey('ML-KEM-1024', options.publicKey)) {
    throw new Error('Invalid ML-KEM-1024 public key for backup encryption');
  }
  if (!options.ecdhPublicKey || options.ecdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes) {
    throw new Error(
      'Hybrid backup recipient required: register a ML-KEM-1024+P-384 backup key ' +
      '(pure ML-KEM backup keys can no longer create new backups)'
    );
  }
  if (options.chunks.length === 0) throw new Error('Backup requires at least one chunk');
  if (options.chunks.length > BACKUP_V4.maxChunkCount) throw new Error('Too many backup chunks');
  const chunkSize = BACKUP_V4.defaultChunkSize;
  for (const chunk of options.chunks) {
    // deep1320: empty chunks are never produced by the splitter and
    // would make the manifest chunk hashes ambiguous.
    if (!chunk || chunk.length === 0) throw new Error('Backup chunk must not be empty');
    if (chunk.length > chunkSize) throw new Error('Backup chunk exceeds the maximum chunk size');
  }

  // 1. Hybrid KEM encapsulation (ML-KEM-1024 + P-384, CFRG combiner)
  // deep43440 D10: every derived secret is wiped in the outer
  // finally, including failures during header/key derivation —
  // previously the try only started after prk/manifestKey existed.
  const { mlkemCiphertext, ecdhCiphertext, sharedSecret } = await hybridEncapsulate(
    options.publicKey,
    options.ecdhPublicKey,
    'backup',
    'sha512'
  );
  let prk!: Uint8Array;
  let manifestKey!: Uint8Array;
  try {
  // 2. Header + key derivation
  const keyId = await computeHybridKeyId(options.publicKey, options.ecdhPublicKey);
  const header = buildHeaderFor(keyId, mlkemCiphertext, ecdhCiphertext, chunkSize, options.chunks.length);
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
    ecdhCiphertext: header.ecdhCiphertext,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
  });
  prk = await extractPrk(sharedSecret, header.kdfSalt, header.formatVersion);
  manifestKey = await deriveManifestKey(prk, headerBinding, header.formatVersion);

  // 3. Encrypt manifest and chunks, then serialize.
    const encryptedManifest = await encryptManifest(manifest, manifestKey, headerBinding);
    const encryptedChunks: V4EncryptedBlob[] = [];
    for (let i = 0; i < options.chunks.length; i += 1) {
      const chunkKey = await deriveChunkKey(prk, headerBinding, i, header.formatVersion);
      try {
        encryptedChunks.push(await encryptChunk(i, options.chunks[i], chunkKey, headerBinding));
      } finally {
        chunkKey.fill(0);
      }
    }
    return encodeContainer({ header, manifest: encryptedManifest, chunks: encryptedChunks });
  } finally {
    sharedSecret.fill(0);
    prk?.fill(0);
    manifestKey?.fill(0);
  }
}

/**
 * High-level backup decryption (Browser/CLI side).
 * Hybrid containers only; both private legs are required.
 */
export interface BackupDecryptOptions {
  privateKey: Uint8Array; // ML-KEM-1024 decapsulation key (3168 bytes)
  ecdhPrivateKey: Uint8Array; // P-384 PKCS#8 private key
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
  if (!isHybridSuiteId(header.suiteId) || !validatePrivateKey('ML-KEM-1024', options.privateKey)) {
    throw new Error('Invalid private key for backup decryption');
  }
  if (!options.ecdhPrivateKey || options.ecdhPrivateKey.length !== BACKUP_CLASSICAL.privateKeyBytes) {
    throw new Error('Hybrid backup requires the P-384 private key from the recovery file');
  }

  // 1. Hybrid KEM decapsulation (CFRG combiner, purpose 'backup')
  const mlkemPublicKey = await getPublicKey('ML-KEM-1024', options.privateKey);
  const ecdhPublicKey = await deriveEcdhPublicKey(options.ecdhPrivateKey);
  const expectedKeyId = await computeHybridKeyId(mlkemPublicKey, ecdhPublicKey);
  if (expectedKeyId !== header.keyId) {
    throw new Error('Recovery key does not match the backup recipient fingerprint');
  }
  let prk!: Uint8Array;
  let manifestKey!: Uint8Array;
  const sharedSecret = await hybridDecapsulate(
    {
      mlkemCiphertext: header.kemCiphertext,
      ecdhCiphertext: header.ecdhCiphertext,
      mlkemPublicKey,
      ecdhPublicKey,
    },
    options.privateKey,
    options.ecdhPrivateKey,
    'backup',
    header.formatVersion === BACKUP_CONTAINER_FORMAT_VERSION ? 'sha512' : 'sha256'
  );

  // deep43440 D10: outer finally wipes sharedSecret/prk/manifestKey
  // even when header binding or HKDF derivation itself throws.
  try {
  // 2. HKDF key derivation
  const headerBinding = await computeHeaderBinding({
    formatVersion: header.formatVersion,
    suiteId: header.suiteId,
    keyId: header.keyId,
    backupId: header.backupId,
    kdfSalt: header.kdfSalt,
    kemCiphertext: header.kemCiphertext,
    ecdhCiphertext: header.ecdhCiphertext,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
  });
  prk = await extractPrk(sharedSecret, header.kdfSalt, header.formatVersion);
  manifestKey = await deriveManifestKey(prk, headerBinding, header.formatVersion);

  // 3. Decrypt and validate the manifest, then the chunks.
    options.onProgress?.('manifest', 0, 1);
    const manifest = await decryptManifest(decoded.manifest, manifestKey, headerBinding);
    validateManifest(manifest, header);
    options.onProgress?.('manifest', 1, 1);

    const chunks: Uint8Array[] = [];
    for (let i = 0; i < decoded.chunks.length; i += 1) {
      const chunkKey = await deriveChunkKey(prk, headerBinding, i, header.formatVersion);
      try {
        const plaintext = await decryptChunk(i, decoded.chunks[i], chunkKey, headerBinding);
        // deep1200: verify each chunk against the authenticated
        // manifest hash list here, in the core decryptor, instead of
        // relying on every caller to re-check (the CLI and server
        // wrapper did; the Web Vault challenge path did not). AEAD
        // already binds chunk index and header; this binds the
        // plaintext to the manifest the signer/exporter committed to.
        const digest = await crypto.subtle.digest('SHA-256', plaintext as BufferSource);
        const actual = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
        if (actual !== manifest.chunks.hashes[i]) {
          throw new Error(`Backup chunk ${i} failed hash verification`);
        }
        chunks.push(plaintext);
        options.onProgress?.('chunks', i + 1, decoded.chunks.length);
      } finally {
        chunkKey.fill(0);
      }
    }
    return { manifest, chunks };
  } finally {
    sharedSecret.fill(0);
    prk?.fill(0);
    manifestKey?.fill(0);
  }
}

/**
 * Generate a new hybrid recovery key pair (ML-KEM-1024 + P-384) and
 * passphrase-protected recovery file (browser and CLI).
 */
export interface GenerateRecoveryOptions {
  passphrase: string;
}

export interface GenerateRecoveryResult {
  publicKey: Uint8Array;
  ecdhPublicKey: Uint8Array;
  privateKey: Uint8Array;
  ecdhPrivateKey: Uint8Array;
  recoveryFile: RecoveryFile;
  keyId: string;
}

export async function generateRecoveryKey(options: GenerateRecoveryOptions): Promise<GenerateRecoveryResult> {
  const pair = await generateHybridKeyPair();
  try {
    const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
    const recoveryFile = await encryptHybridPrivateKeyFile(
      {
        mlkemPrivateKey: pair.mlkemSecretKey,
        ecdhPrivateKey: pair.ecdhPrivateKey,
        ecdhPublicKey: pair.ecdhPublicKey,
      },
      options.passphrase
    );
    return {
      publicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
      privateKey: pair.mlkemSecretKey,
      ecdhPrivateKey: pair.ecdhPrivateKey,
      recoveryFile,
      keyId,
    };
  } catch (error) {
    // deep43440 D10: on failure nothing is returned, so wipe the
    // fresh private pair instead of leaving it in memory. On
    // success the caller owns (and must wipe) the returned keys.
    pair.mlkemSecretKey.fill(0);
    pair.ecdhPrivateKey.fill(0);
    throw error;
  }
}

/**
 * Verify a hybrid recovery file and its passphrase.
 */
export interface VerifyRecoveryOptions {
  recoveryFile: RecoveryFile;
  passphrase: string;
}

export interface VerifyRecoveryResult {
  privateKey: Uint8Array;
  ecdhPrivateKey: Uint8Array;
  publicKey: Uint8Array;
  ecdhPublicKey: Uint8Array;
  keyId: string;
}

export async function verifyRecoveryFile(options: VerifyRecoveryOptions): Promise<VerifyRecoveryResult> {
  const keys = await decryptRecoveryPrivateKeys(options.recoveryFile, options.passphrase);
  return {
    privateKey: keys.mlkemPrivateKey,
    ecdhPrivateKey: keys.ecdhPrivateKey,
    publicKey: keys.publicKey,
    ecdhPublicKey: keys.ecdhPublicKey,
    keyId: keys.keyId,
  };
}

/**
 * Create a hybrid public key export file (backup-public.json).
 */
export interface ExportPublicKeyOptions {
  publicKey: Uint8Array; // ML-KEM-1024 public key
  ecdhPublicKey: Uint8Array; // P-384 SPKI public key
}

export interface ExportPublicKeyResult {
  json: string;
  keyId: string;
}

export async function exportPublicKey(options: ExportPublicKeyOptions): Promise<ExportPublicKeyResult> {
  if (!validatePublicKey('ML-KEM-1024', options.publicKey)) {
    throw new Error('Invalid public key for export');
  }
  if (!options.ecdhPublicKey || options.ecdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes) {
    throw new Error('Hybrid backup recipient required: ML-KEM-1024+P-384 public keys');
  }
  // Fail closed on a malformed SPKI point instead of registering it.
  await probeEcdhPublicKey(options.ecdhPublicKey);
  // deep120240 L3: probe the ML-KEM leg too, as importPublicKey
  // does — a right-length but malformed encapsulation key must
  // fail at export, not at first backup.
  probeMlkemPublicKey(options.publicKey);
  const keyId = await computeHybridKeyId(options.publicKey, options.ecdhPublicKey);
  const output = {
    format: 'bitkey-backup-public',
    formatVersion: BACKUP_HYBRID_FORMAT_VERSION,
    kem: 'ML-KEM-1024',
    classical: BACKUP_CLASSICAL.alg,
    publicKeyEncoding: BACKUP_KEM_PARAMS['ML-KEM-1024'].publicKeyEncoding,
    publicKey: bytesToBase64Url(options.publicKey),
    ecdhPublicKeyEncoding: BACKUP_CLASSICAL.publicKeyEncoding,
    ecdhPublicKey: bytesToBase64Url(options.ecdhPublicKey),
    keyId,
  };
  return { json: JSON.stringify(output, null, 2), keyId };
}

async function probeEcdhPublicKey(spki: Uint8Array): Promise<void> {
  await crypto.subtle.importKey(
    'spki',
    spki as BufferSource,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    []
  );
}

/**
 * Validate an imported hybrid public key file (backup-public.json).
 * Pure ML-KEM exports are rejected.
 */
export interface ImportPublicKeyResult {
  publicKey: Uint8Array;
  ecdhPublicKey: Uint8Array;
  formatVersion: number;
  keyId: string;
  kem: BackupKemId;
}

export async function importPublicKey(json: string): Promise<ImportPublicKeyResult> {
  if (typeof json !== 'string') throw new Error('Invalid public key JSON');
  // deep43440 H12: bound the input before parsing (the real file is
  // ~3 KiB), refuse duplicate keys JSON.parse would silently
  // collapse, and require exactly the producer's key set — extra
  // keys are unauthenticated smuggled content in a trust-anchor file.
  if (new TextEncoder().encode(json).byteLength > 64 * 1024) {
    throw new Error('Invalid public key JSON: file too large');
  }
  {
    const seen = new Set<string>();
    let depth = 0;
    let inString = false;
    let escaped = false;
    let stringStart = -1;
    for (let i = 0; i < json.length; i += 1) {
      const char = json[i];
      if (inString) {
        if (escaped) escaped = false;
        else if (char === '\\') escaped = true;
        else if (char === '"') {
          inString = false;
          if (depth === 1 && stringStart >= 0) {
            let j = i + 1;
            while (j < json.length && /\s/.test(json[j])) j += 1;
            if (json[j] === ':') {
              let key = json.slice(stringStart + 1, i);
              try { key = JSON.parse(json.slice(stringStart, i + 1)) as string; } catch { /* raw */ }
              if (seen.has(key)) throw new Error('Invalid public key JSON: duplicate keys');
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
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('Invalid public key JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid public key format');
  const record = parsed as Record<string, unknown>;
  const expectedKeys = [
    'classical', 'ecdhPublicKey', 'ecdhPublicKeyEncoding', 'format',
    'formatVersion', 'kem', 'keyId', 'publicKey', 'publicKeyEncoding',
  ];
  if (JSON.stringify(Object.keys(record).sort()) !== JSON.stringify(expectedKeys)) {
    throw new Error('Invalid public key format: unexpected fields');
  }
  if (record.format !== 'bitkey-backup-public') throw new Error('Invalid public key format');
  if (record.formatVersion !== BACKUP_HYBRID_FORMAT_VERSION) {
    throw new Error('Unsupported format version');
  }
  if (record.kem !== 'ML-KEM-1024') throw new Error('Unsupported KEM');
  if (record.publicKeyEncoding !== BACKUP_KEM_PARAMS['ML-KEM-1024'].publicKeyEncoding) {
    throw new Error('Unsupported encoding');
  }
  if (typeof record.publicKey !== 'string' || typeof record.keyId !== 'string') {
    throw new Error('Invalid public key fields');
  }
  const publicKey = base64UrlToBytes(record.publicKey);
  if (!validatePublicKey('ML-KEM-1024', publicKey)) throw new Error('Invalid public key length');
  if (record.classical !== BACKUP_CLASSICAL.alg) throw new Error('Unsupported classical leg');
  if (record.ecdhPublicKeyEncoding !== BACKUP_CLASSICAL.publicKeyEncoding) {
    throw new Error('Unsupported encoding');
  }
  if (typeof record.ecdhPublicKey !== 'string') throw new Error('Invalid public key fields');
  const ecdhPublicKey = base64UrlToBytes(record.ecdhPublicKey);
  if (ecdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes) {
    throw new Error('Invalid classical public key length');
  }
  await probeEcdhPublicKey(ecdhPublicKey);
  // deep1320: probe the ML-KEM leg too (encapsulation rejects a
  // malformed public key at registration, not at first backup).
  probeMlkemPublicKey(publicKey);
  const keyId = await computeHybridKeyId(publicKey, ecdhPublicKey);
  if (keyId !== record.keyId) throw new Error('Public key fingerprint mismatch');
  return {
    publicKey,
    ecdhPublicKey,
    formatVersion: BACKUP_HYBRID_FORMAT_VERSION,
    keyId,
    kem: 'ML-KEM-1024',
  };
}
