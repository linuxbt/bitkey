/*
 * Bitkey Backup V4 - Cryptographic suite definitions
 * KEM: ML-KEM-1024 (FIPS 203) + P-384 ECDH hybrid, combined with the same
 *   CFRG-style HKDF combiner as hybrid-kem v3. Pure ML-KEM backup formats
 *   are not read or written.
 * KDF: HKDF-SHA512 (RFC 5869) for new containers (formatVersion 3);
 *   legacy formatVersion 2 containers used HKDF-SHA256 and remain
 *   readable. The recovery-file / public-key record formatVersion
 *   (BACKUP_HYBRID_FORMAT_VERSION) is a separate axis and stays 2.
 * AEAD: XAES-256-GCM (C2SP v1.0.1)
 * Local KDF: Argon2id (RFC 9106)
 *
 * Archives are self-describing: the format version + suite id in the container
 * header name the KEM construction, so decryption never depends on the
 * deployment's current configuration.
 */
export type BackupKemId = 'ML-KEM-1024';

export const BACKUP_KEM_PARAMS: Readonly<Record<BackupKemId, {
  publicKeyBytes: number;
  privateKeyBytes: number;
  ciphertextBytes: number;
  publicKeyEncoding: string;
  privateKeyEncoding: string;
}>> = Object.freeze({
  'ML-KEM-1024': Object.freeze({
    publicKeyBytes: 1568,
    privateKeyBytes: 3168,
    ciphertextBytes: 1568,
    publicKeyEncoding: 'FIPS203-ML-KEM-1024-ek',
    privateKeyEncoding: 'FIPS203-ML-KEM-1024-dk',
  }),
});

export const DEFAULT_BACKUP_KEM: BackupKemId = 'ML-KEM-1024';

export const BACKUP_HYBRID_FORMAT_VERSION = 2;

/** Container format written by new backups: HKDF-SHA512 suite. */
export const BACKUP_CONTAINER_FORMAT_VERSION = 3;
/** Legacy container format (HKDF-SHA256), read-only. */
export const BACKUP_CONTAINER_FORMAT_VERSION_LEGACY = 2;

/** Classical leg of the hybrid backup KEM. */
export const BACKUP_CLASSICAL = Object.freeze({
  alg: 'P-384',
  publicKeyBytes: 120, // SPKI
  privateKeyBytes: 185, // PKCS#8
  ciphertextBytes: 120, // ephemeral SPKI
  publicKeyEncoding: 'SPKI-P-384',
  privateKeyEncoding: 'PKCS8-P-384',
});

const BACKUP_V4_COMMON = Object.freeze({
  format: 'bitkey-backup-v4',
  formatVersion: BACKUP_CONTAINER_FORMAT_VERSION,
  kdf: 'HKDF-SHA512',
  aead: 'XAES-256-GCM',
  kemSharedSecretBytes: 32,
  xaesKeyBytes: 32,
  xaesNonceBytes: 24,
  xaesTagBytes: 16,
  backupIdBytes: 16,
  kdfSaltBytes: 32,
  headerBindingBytes: 64,
  manifestLabel: 'BitkeyBackup/V4/v3/manifest' as const,
  chunkLabelPrefix: 'BitkeyBackup/V4/v3/chunk' as const,
  // Local private key file
  localKdf: 'Argon2id',
  // NOTE: raising parallelism (or any local KDF parameter) changes the profile,
  // so existing recovery files created under the old profile no longer decrypt.
  localKdfProfile: 'argon2id-v1-64m-t3-p4',
  localKdfMemoryKiB: 65536,
  localKdfIterations: 3,
  localKdfParallelism: 4,
  localSaltBytes: 16,
  localKeyBytes: 32,
  // Chunking
  defaultChunkSize: 4 * 1024 * 1024,
  maxChunkCount: 16384,
  maxManifestEntries: 100000,
});

export function backupSuiteFor(kem: BackupKemId) {
  const params = BACKUP_KEM_PARAMS[kem];
  return Object.freeze({
    ...BACKUP_V4_COMMON,
    kem,
    kemPublicKeyBytes: params.publicKeyBytes,
    kemPrivateKeyBytes: params.privateKeyBytes,
    kemCiphertextBytes: params.ciphertextBytes,
  });
}

/** The only backup suite: ML-KEM-1024 + P-384 hybrid. */
export const BACKUP_V4 = backupSuiteFor(DEFAULT_BACKUP_KEM);
export type BackupV4Suite = ReturnType<typeof backupSuiteFor>;

export function assertValidSuiteId(kem: string, aead: string): BackupKemId {
  if (kem !== 'ML-KEM-1024') throw new Error(`Unsupported KEM: ${kem}`);
  if (aead !== BACKUP_V4.aead) throw new Error(`Unsupported AEAD: ${aead}`);
  return 'ML-KEM-1024';
}
