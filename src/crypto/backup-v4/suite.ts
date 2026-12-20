/*
 * Bitkey Backup V4 - Cryptographic suite definitions
 * KEM: ML-KEM-768 or ML-KEM-1024 (FIPS 203)
 * KDF: HKDF-SHA256 (RFC 5869)
 * AEAD: XAES-256-GCM (C2SP v1.0.1)
 * Local KDF: Argon2id (RFC 9106)
 *
 * Archives are self-describing: the suite id in the container header names the
 * KEM, so decryption never depends on the deployment's current configuration.
 */
export type BackupKemId = 'ML-KEM-768' | 'ML-KEM-1024';

export const BACKUP_KEM_PARAMS: Readonly<Record<BackupKemId, {
  publicKeyBytes: number;
  privateKeyBytes: number;
  ciphertextBytes: number;
  publicKeyEncoding: string;
  privateKeyEncoding: string;
}>> = Object.freeze({
  'ML-KEM-768': Object.freeze({
    publicKeyBytes: 1184,
    privateKeyBytes: 2400,
    ciphertextBytes: 1088,
    publicKeyEncoding: 'FIPS203-ML-KEM-768-ek',
    privateKeyEncoding: 'FIPS203-ML-KEM-768-dk',
  }),
  'ML-KEM-1024': Object.freeze({
    publicKeyBytes: 1568,
    privateKeyBytes: 3168,
    ciphertextBytes: 1568,
    publicKeyEncoding: 'FIPS203-ML-KEM-1024-ek',
    privateKeyEncoding: 'FIPS203-ML-KEM-1024-dk',
  }),
});

export const DEFAULT_BACKUP_KEM: BackupKemId = 'ML-KEM-1024';

export function normalizeBackupKem(kem: unknown): BackupKemId | null {
  const value = String(kem || '').trim().toUpperCase();
  if (value === 'ML-KEM-768' || value === 'MLKEM768') return 'ML-KEM-768';
  if (value === 'ML-KEM-1024' || value === 'MLKEM1024') return 'ML-KEM-1024';
  return null;
}

/**
 * Resolve the backup KEM from configuration. `BITKEY_PQ_SUITE=balanced`
 * selects ML-KEM-768, `maximum` (or unset) selects ML-KEM-1024. An explicit
 * `BITKEY_PQ_KEM` value wins when present.
 */
export function backupKemFromEnv(
  env: { BITKEY_PQ_SUITE?: string; BITKEY_PQ_KEM?: string } = {}
): BackupKemId {
  const explicit = normalizeBackupKem(env.BITKEY_PQ_KEM);
  if (explicit) return explicit;
  if (String(env.BITKEY_PQ_SUITE || '').trim().toLowerCase() === 'balanced') return 'ML-KEM-768';
  return DEFAULT_BACKUP_KEM;
}

const BACKUP_V4_COMMON = Object.freeze({
  format: 'bitkey-backup-v4',
  formatVersion: 1,
  kdf: 'HKDF-SHA256',
  aead: 'XAES-256-GCM',
  kemSharedSecretBytes: 32,
  xaesKeyBytes: 32,
  xaesNonceBytes: 24,
  xaesTagBytes: 16,
  backupIdBytes: 16,
  kdfSaltBytes: 32,
  headerBindingBytes: 32,
  manifestLabel: 'BitkeyBackup/V4/manifest' as const,
  chunkLabelPrefix: 'BitkeyBackup/V4/chunk' as const,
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

/** Default suite (ML-KEM-1024 unless the deployment opts into balanced). */
export const BACKUP_V4 = backupSuiteFor(DEFAULT_BACKUP_KEM);
export type BackupV4Suite = ReturnType<typeof backupSuiteFor>;

export function assertValidSuiteId(kem: string, aead: string): BackupKemId {
  const resolved = normalizeBackupKem(kem);
  if (!resolved) throw new Error(`Unsupported KEM: ${kem}`);
  if (aead !== BACKUP_V4.aead) throw new Error(`Unsupported AEAD: ${aead}`);
  return resolved;
}
