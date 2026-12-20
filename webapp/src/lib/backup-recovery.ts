/*
 * Backup V4 recovery-key operations that run entirely in the browser.
 * The ML-KEM private key (1024 by default, 768 for balanced deployments) is
 * generated locally, encrypted with the user's passphrase (Argon2id +
 * XAES-256-GCM) and only ever handed back to the caller as a recovery file.
 * Nothing here touches the network.
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  BACKUP_KEM_PARAMS,
  BACKUP_V4,
  computeKeyId,
  exportPublicKey,
  generateKeyPair,
  getPublicKey,
  parseRecoveryFile,
  serializeRecoveryFile,
  type RecoveryFile,
} from '../../../src/crypto/backup-v4/index';
import { bytesToBase64Url, base64UrlToBytes } from '../../../src/crypto/backup-v4/base64';
import { backupKemFromEnv, normalizeBackupKem } from '../../../src/crypto/backup-v4/suite';
import { RECOVERY_PASSPHRASE_MIN_LENGTH, validateRecoveryPassphrase } from '../../../src/crypto/backup-v4/passphrase-policy';
import { xaes256GcmEncrypt, xaes256GcmDecrypt } from './crypto';

export const BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH = RECOVERY_PASSPHRASE_MIN_LENGTH;

export interface BackupRecoveryKeyMaterial {
  /** backup-private.bitkey contents (JSON). Shown to the user exactly once. */
  recoveryFileJson: string;
  /** backup-public.json contents to register with the server. */
  publicKeyJson: string;
  keyId: string;
}

function recoveryAad(header: RecoveryFile['header']): Uint8Array {
  const parts = [
    header.format,
    String(header.formatVersion),
    header.kem,
    header.privateKeyEncoding,
    header.keyId,
    header.kdf.name,
    header.kdf.profile,
    header.kdf.salt,
    header.aead.name,
  ];
  return new TextEncoder().encode(parts.join('\u0000'));
}

async function deriveKek(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {
  const normalized = passphrase.normalize('NFC');
  const passwordBytes = new TextEncoder().encode(normalized);
  const key = await argon2idAsync(passwordBytes, salt, {
    t: BACKUP_V4.localKdfIterations,
    m: BACKUP_V4.localKdfMemoryKiB,
    p: BACKUP_V4.localKdfParallelism,
    dkLen: BACKUP_V4.localKeyBytes,
    maxmem: BACKUP_V4.localKdfMemoryKiB * 1024 + 1024 * 1024,
    asyncTick: 10,
  });
  passwordBytes.fill(0);
  return key;
}

function validatePassphrase(passphrase: string): void {
  const error = validateRecoveryPassphrase(passphrase);
  if (error) throw new Error(error);
}

/**
 * Generate a new ML-KEM-768 recovery key pair in this browser and wrap the
 * private key into a passphrase-protected recovery file. The private key is
 * wiped before returning; only the encrypted file and public key are kept.
 */
export async function generateBackupRecoveryKey(passphrase: string): Promise<BackupRecoveryKeyMaterial> {
  validatePassphrase(passphrase);
  const kem = backupKemFromEnv((globalThis as { env?: { BITKEY_PQ_SUITE?: string; BITKEY_PQ_KEM?: string } }).env);
  const kemParams = BACKUP_KEM_PARAMS[kem];
  const { publicKey, privateKey } = await generateKeyPair(kem);
  try {
    const keyId = await computeKeyId(publicKey);
    const salt = crypto.getRandomValues(new Uint8Array(BACKUP_V4.localSaltBytes));
    const kek = await deriveKek(passphrase, salt);
    let recoveryFile: RecoveryFile;
    try {
      const header: RecoveryFile['header'] = {
        format: 'bitkey-recovery-private',
        formatVersion: BACKUP_V4.formatVersion,
        kem,
        privateKeyEncoding: kemParams.privateKeyEncoding,
        keyId,
        kdf: {
          name: BACKUP_V4.localKdf,
          profile: BACKUP_V4.localKdfProfile,
          salt: bytesToBase64Url(salt),
        },
        aead: {
          name: BACKUP_V4.aead,
          nonce: '',
        },
      };
      const aad = recoveryAad(header);
      const nonce = crypto.getRandomValues(new Uint8Array(BACKUP_V4.xaesNonceBytes));
      const ciphertext = await xaes256GcmEncrypt(kek, nonce, privateKey, aad);
      header.aead.nonce = bytesToBase64Url(nonce);
      recoveryFile = {
        header,
        ciphertext: bytesToBase64Url(ciphertext),
      };
    } finally {
      kek.fill(0);
    }
    const exported = await exportPublicKey({ publicKey, kem });
    return {
      recoveryFileJson: serializeRecoveryFile(recoveryFile),
      publicKeyJson: exported.json,
      keyId,
    };
  } finally {
    privateKey.fill(0);
  }
}

/**
 * Check a recovery file against its passphrase and return the matching
 * public key fingerprint. Used before registering a key.
 */
export async function verifyBackupRecoveryFile(
  recoveryFileJson: string,
  passphrase: string
): Promise<{ keyId: string; publicKeyJson: string }> {
  const parsed = parseRecoveryFile(recoveryFileJson);
  const { header, ciphertext } = parsed;
  if (header.format !== 'bitkey-recovery-private') throw new Error('Unsupported recovery file format');
  if (header.formatVersion !== BACKUP_V4.formatVersion) throw new Error('Unsupported recovery file version');
  const kem = normalizeBackupKem(header.kem);
  if (!kem) throw new Error('Unsupported KEM in recovery file');
  const kemParams = BACKUP_KEM_PARAMS[kem];
  if (header.privateKeyEncoding !== kemParams.privateKeyEncoding) throw new Error('Unsupported private key encoding');
  if (header.kdf.name !== BACKUP_V4.localKdf || header.kdf.profile !== BACKUP_V4.localKdfProfile) {
    throw new Error('Unsupported KDF in recovery file');
  }
  if (header.aead.name !== BACKUP_V4.aead) throw new Error('Unsupported AEAD in recovery file');
  const salt = base64UrlToBytes(header.kdf.salt);
  if (salt.length !== BACKUP_V4.localSaltBytes) throw new Error('Invalid KDF salt length');
  const nonce = base64UrlToBytes(header.aead.nonce);
  if (nonce.length !== BACKUP_V4.xaesNonceBytes) throw new Error('Invalid AEAD nonce length');
  const ciphertextBytes = base64UrlToBytes(ciphertext);
  if (ciphertextBytes.length < kemParams.privateKeyBytes + BACKUP_V4.xaesTagBytes) {
    throw new Error('Recovery file ciphertext too short');
  }

  const kek = await deriveKek(passphrase, salt);
  let privateKey: Uint8Array;
  try {
    privateKey = await xaes256GcmDecrypt(kek, nonce, ciphertextBytes, recoveryAad(header));
  } catch {
    throw new Error('Recovery file authentication failed: wrong passphrase or corrupted file');
  } finally {
    kek.fill(0);
  }
  try {
    if (privateKey.length !== kemParams.privateKeyBytes) throw new Error('Invalid private key length');
    const publicKey = await getPublicKey(kem, privateKey);
    const keyId = await computeKeyId(publicKey);
    if (keyId !== header.keyId) throw new Error('Recovery file key ID mismatch');
    const exported = await exportPublicKey({ publicKey, kem });
    return { keyId, publicKeyJson: exported.json };
  } finally {
    privateKey.fill(0);
  }
}
