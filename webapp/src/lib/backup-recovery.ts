/*
 * Backup V4 recovery-key operations that run entirely in the browser.
 * New keys are hybrid ML-KEM-1024 + P-384: both private legs are generated
 * locally, bundled and encrypted with the user's passphrase (Argon2id +
 * XAES-256-GCM, recovery file v2) and only ever handed back to the caller as
 * a recovery file. Pure ML-KEM recovery files are rejected.
 * Nothing here touches the network.
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  BACKUP_CLASSICAL,
  BACKUP_HYBRID_FORMAT_VERSION,
  BACKUP_KEM_PARAMS,
  BACKUP_V4,
  computeHybridKeyId,
  decryptBackup,
  decryptRecoveryPrivateKeys,
  exportPublicKey,
  getPublicKey,
  HYBRID_PRIVATE_KEY_ENCODING,
  parseRecoveryFile,
  serializeRecoveryFile,
  type RecoveryFile,
} from '../../../src/crypto/backup-v4/index';
import { deriveEcdhPublicKey, generateHybridKeyPair } from '../../../src/utils/hybrid-kem';
import { bytesToBase64Url, base64UrlToBytes } from '../../../src/crypto/backup-v4/base64';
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
  parts.push(header.classical ?? '', header.ecdhPublicKey ?? '');
  return new TextEncoder().encode(parts.join('\u0000'));
}

function bundlePrivateKeys(mlkemPrivateKey: Uint8Array, ecdhPrivateKey: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + mlkemPrivateKey.length + 4 + ecdhPrivateKey.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, mlkemPrivateKey.length, false);
  out.set(mlkemPrivateKey, 4);
  view.setUint32(4 + mlkemPrivateKey.length, ecdhPrivateKey.length, false);
  out.set(ecdhPrivateKey, 8 + mlkemPrivateKey.length);
  return out;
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
 * Generate a new hybrid ML-KEM-1024 + P-384 recovery key pair in this
 * browser and wrap both private legs into a passphrase-protected v2 recovery
 * file. Private keys are wiped before returning; only the encrypted file and
 * the hybrid public key export are kept.
 */
export async function generateBackupRecoveryKey(passphrase: string): Promise<BackupRecoveryKeyMaterial> {
  validatePassphrase(passphrase);
  const pair = await generateHybridKeyPair();
  const bundle = bundlePrivateKeys(pair.mlkemSecretKey, pair.ecdhPrivateKey);
  try {
    const keyId = await computeHybridKeyId(pair.mlkemPublicKey, pair.ecdhPublicKey);
    const salt = crypto.getRandomValues(new Uint8Array(BACKUP_V4.localSaltBytes));
    const kek = await deriveKek(passphrase, salt);
    let recoveryFile: RecoveryFile;
    try {
      const header: RecoveryFile['header'] = {
        format: 'bitkey-recovery-private',
        formatVersion: BACKUP_HYBRID_FORMAT_VERSION,
        kem: 'ML-KEM-1024',
        classical: BACKUP_CLASSICAL.alg,
        ecdhPublicKey: bytesToBase64Url(pair.ecdhPublicKey),
        privateKeyEncoding: HYBRID_PRIVATE_KEY_ENCODING,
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
      const ciphertext = await xaes256GcmEncrypt(kek, nonce, bundle, aad);
      header.aead.nonce = bytesToBase64Url(nonce);
      recoveryFile = {
        header,
        ciphertext: bytesToBase64Url(ciphertext),
      };
    } finally {
      kek.fill(0);
    }
    const exported = await exportPublicKey({
      publicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    });
    return {
      recoveryFileJson: serializeRecoveryFile(recoveryFile),
      publicKeyJson: exported.json,
      keyId,
    };
  } finally {
    bundle.fill(0);
    pair.mlkemSecretKey.fill(0);
    pair.ecdhPrivateKey.fill(0);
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
  if (header.formatVersion !== BACKUP_HYBRID_FORMAT_VERSION) {
    throw new Error('Unsupported recovery file version');
  }
  if (header.kem !== 'ML-KEM-1024') throw new Error('Unsupported KEM in recovery file');
  const kemParams = BACKUP_KEM_PARAMS['ML-KEM-1024'];
  if (header.privateKeyEncoding !== HYBRID_PRIVATE_KEY_ENCODING) {
    throw new Error('Unsupported private key encoding');
  }
  if (header.classical !== BACKUP_CLASSICAL.alg) throw new Error('Unsupported classical leg in recovery file');
  if (header.kdf.name !== BACKUP_V4.localKdf || header.kdf.profile !== BACKUP_V4.localKdfProfile) {
    throw new Error('Unsupported KDF in recovery file');
  }
  if (header.aead.name !== BACKUP_V4.aead) throw new Error('Unsupported AEAD in recovery file');
  const salt = base64UrlToBytes(header.kdf.salt);
  if (salt.length !== BACKUP_V4.localSaltBytes) throw new Error('Invalid KDF salt length');
  const nonce = base64UrlToBytes(header.aead.nonce);
  if (nonce.length !== BACKUP_V4.xaesNonceBytes) throw new Error('Invalid AEAD nonce length');
  const ciphertextBytes = base64UrlToBytes(ciphertext);
  const plaintextBytes = 8 + kemParams.privateKeyBytes + BACKUP_CLASSICAL.privateKeyBytes;
  if (ciphertextBytes.length !== plaintextBytes + BACKUP_V4.xaesTagBytes) {
    throw new Error('Recovery file ciphertext has invalid length');
  }

  const kek = await deriveKek(passphrase, salt);
  let plaintext: Uint8Array;
  try {
    plaintext = await xaes256GcmDecrypt(kek, nonce, ciphertextBytes, recoveryAad(header));
  } catch {
    throw new Error('Recovery file authentication failed: wrong passphrase or corrupted file');
  } finally {
    kek.fill(0);
  }
  try {
    const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    const mlkemLength = view.getUint32(0, false);
    const ecdhLength = view.getUint32(4 + mlkemLength, false);
    if (mlkemLength !== kemParams.privateKeyBytes ||
        ecdhLength !== BACKUP_CLASSICAL.privateKeyBytes ||
        plaintext.length !== 8 + mlkemLength + ecdhLength) {
      throw new Error('Recovery file private key bundle is malformed');
    }
    const mlkemPrivateKey = plaintext.slice(4, 4 + mlkemLength);
    const ecdhPrivateKey = plaintext.slice(8 + mlkemLength);
    try {
      const publicKey = await getPublicKey('ML-KEM-1024', mlkemPrivateKey);
      const ecdhPublicKey = await deriveEcdhPublicKey(ecdhPrivateKey);
      const headerEcdhPublicKey = header.ecdhPublicKey ? base64UrlToBytes(header.ecdhPublicKey) : new Uint8Array(0);
      if (headerEcdhPublicKey.length !== BACKUP_CLASSICAL.publicKeyBytes ||
          !headerEcdhPublicKey.every((byte, i) => byte === ecdhPublicKey[i])) {
        throw new Error('Recovery file classical public key mismatch');
      }
      const keyId = await computeHybridKeyId(publicKey, ecdhPublicKey);
      if (keyId !== header.keyId) throw new Error('Recovery file key ID mismatch');
      const exported = await exportPublicKey({ publicKey, ecdhPublicKey });
      return { keyId, publicKeyJson: exported.json };
    } finally {
      mlkemPrivateKey.fill(0);
      ecdhPrivateKey.fill(0);
    }
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Answer a registration proof-of-possession challenge: decrypt the
 * server-issued container locally with the recovery private key and
 * return the recovered challenge as hex. The private key is wiped before
 * returning and never leaves the browser.
 */
export async function answerBackupKeyChallenge(
  recoveryFileJson: string,
  passphrase: string,
  containerBase64Url: string
): Promise<string> {
  const parsed = parseRecoveryFile(recoveryFileJson);
  const keys = await decryptRecoveryPrivateKeys(parsed, passphrase);
  try {
    const decrypted = await decryptBackup({
      privateKey: keys.mlkemPrivateKey,
      ecdhPrivateKey: keys.ecdhPrivateKey,
      container: base64UrlToBytes(containerBase64Url),
    });
    const challenge = decrypted.chunks[0];
    if (!challenge || challenge.length !== 32) {
      throw new Error('Invalid proof-of-possession challenge container');
    }
    return Array.from(challenge, (b) => b.toString(16).padStart(2, '0')).join('');
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}
