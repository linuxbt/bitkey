/*
 * Bitkey Backup V4 - Fixed cryptographic suite constants
 * KEM: ML-KEM-768 (FIPS 203)
 * KDF: HKDF-SHA256 (RFC 5869)
 * AEAD: XAES-256-GCM (C2SP v1.0.1)
 * Local KDF: Argon2id (RFC 9106)
 */
export const BACKUP_V4 = Object.freeze({
  format: 'bitkey-backup-v4',
  formatVersion: 1,
  kem: 'ML-KEM-768',
  kemPublicKeyBytes: 1184,
  kemPrivateKeyBytes: 2400,
  kemCiphertextBytes: 1088,
  kemSharedSecretBytes: 32,
  kdf: 'HKDF-SHA256',
  aead: 'XAES-256-GCM',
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

export type BackupV4Suite = typeof BACKUP_V4;

export function assertValidSuiteId(kem: string, aead: string): void {
  if (kem !== BACKUP_V4.kem) throw new Error(`Unsupported KEM: ${kem}`);
  if (aead !== BACKUP_V4.aead) throw new Error(`Unsupported AEAD: ${aead}`);
}
