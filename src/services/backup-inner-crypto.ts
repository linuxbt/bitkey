import type { Env } from '../types';
import { isLowEntropyServerKey, serverSecretsShareBytes } from '../config/known-dummy-secrets';
import { encrypt as xaesEncrypt, decrypt as xaesDecrypt } from '../crypto/backup-v4/xaes';

// CONTRACT: optional inner encryption layer for instance backups.
//
// When BACKUP_ENCRYPTION_KEY is set (independent random 32-byte standard
// Base64, stored as a Cloudflare Secret), backup creation encrypts the
// plaintext db.json with XAES-256-GCM under that key BEFORE the outer
// Backup V4 layer (ML-KEM-1024 + P-384 to the user's recovery public
// key). Restore then never uploads plaintext: the recovery CLI decrypts
// only the outer layer locally and emits a restore archive carrying
// db.inner (this container); the server decrypts the inner layer with
// BACKUP_ENCRYPTION_KEY in memory and restores. Plaintext db.json never
// crosses the network in either direction.
//
// When the variable is unset, backups keep the previous single-layer
// shape (outer V4 only) and restore uploads the plaintext archive as
// before; the manifest carries a warning saying so. An archive that
// HAS the inner layer cannot be restored while the variable is unset
// or wrong — that fails closed with a named error, never a plaintext
// fallback. Losing the key makes inner-layer backups unrestorable, so
// it must be kept offline with the other permanent Secrets.
//
// Container: magic (8 B) || XAES nonce (24 B) || XAES ciphertext+tag.
// AAD binds the exact manifest.json bytes, so an inner container cannot
// be transplanted into another archive.
export const BACKUP_INNER_MAGIC = 'BKINNER1';
export const BACKUP_INNER_ENCRYPTION_ID = 'xaes-256-gcm-v1';
const INNER_NONCE_BYTES = 24;
const INNER_TAG_BYTES = 16;

export class BackupInnerKeyError extends Error {}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let text = '';
  // Chunked fromCharCode: per-byte concatenation is quadratic
  // on multi-megabyte payloads crossing to base64.
  for (let index = 0; index < bytes.length; index += 32768) {
    text += String.fromCharCode(...bytes.subarray(index, index + 32768));
  }
  return btoa(text);
}

/** True when the operator configured the inner-layer key at all. */
export function backupInnerEncryptionConfigured(env: Env): boolean {
  return typeof env.BACKUP_ENCRYPTION_KEY === 'string' && env.BACKUP_ENCRYPTION_KEY.trim().length > 0;
}

// deep25440: encrypting under a low-entropy (constant-byte /
// patterned) BACKUP_ENCRYPTION_KEY is refused — new backups must not
// be sealed with a guessable key. Decryption still accepts it so
// backups made before this gate stay restorable, with a warning the
// restore result surfaces to the operator.
export const BACKUP_INNER_LOW_ENTROPY_WARNING =
  'BACKUP_ENCRYPTION_KEY has low entropy (too few distinct characters): this backup was ' +
  'decrypted with it, but new backups are refused until it is replaced with an independent ' +
  'random 32-byte key encoded as standard Base64. Keep the old value until every backup ' +
  'made with it has been replaced.';

export function backupInnerKeyLowEntropy(env: Env): boolean {
  // Canonical shape first: a missing/malformed value is a plain
  // invalid key (fail-closed everywhere), not a low-entropy one.
  const encoded = (env.BACKUP_ENCRYPTION_KEY || '').trim();
  return /^[A-Za-z0-9+/]{43}=$/.test(encoded) && isLowEntropyServerKey(encoded);
}

function innerKeyBytes(env: Env, purpose: 'encrypt' | 'decrypt'): Uint8Array {
  const encoded = (env.BACKUP_ENCRYPTION_KEY || '').trim();
  if (!encoded) {
    throw new BackupInnerKeyError(
      'This backup has an inner encryption layer: set the BACKUP_ENCRYPTION_KEY Secret ' +
      '(the same value used when the backup was created) before restoring it'
    );
  }
  let decoded: Uint8Array;
  try {
    decoded = base64ToBytes(encoded);
  } catch {
    throw new BackupInnerKeyError('BACKUP_ENCRYPTION_KEY must be an independent base64-encoded random 32-byte key');
  }
  if ((purpose === 'encrypt' && isLowEntropyServerKey(encoded))
      || !/^[A-Za-z0-9+/]{43}=$/.test(encoded) || decoded.length !== 32
      || bytesToBase64(decoded) !== encoded
      || [env.JWT_SECRET, env.ACCOUNT_ENCRYPTION_KEY, env.BACKUP_SETTINGS_ENCRYPTION_KEY, env.ADMIN_SETUP_KEY]
        .some((other) => typeof other === 'string'
          && (other.trim() === encoded
            // deep49440 F4: same bytes in another encoding
            // (base64url/hex/raw) are the same key; refuse on
            // encrypt, keep decrypting existing data.
            || (purpose === 'encrypt' && serverSecretsShareBytes(other, encoded))))) {
    decoded.fill(0);
    throw new BackupInnerKeyError('BACKUP_ENCRYPTION_KEY must be an independent base64-encoded random 32-byte key');
  }
  return decoded;
}

/** Fail early (before expensive export work) on a malformed key. */
export function assertBackupInnerKeyValid(env: Env): void {
  // Pre-flight for backup creation (an encrypt path): low entropy refuses.
  innerKeyBytes(env, 'encrypt').fill(0);
}

/** Restore pre-flight (a decrypt path): a low-entropy key still passes. */
export function assertBackupInnerKeyDecryptable(env: Env): void {
  innerKeyBytes(env, 'decrypt').fill(0);
}

async function innerAad(manifestBytes: Uint8Array): Promise<Uint8Array> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', manifestBytes));
  const domain = new TextEncoder().encode('bitkey.backup-inner.v1\0');
  const aad = new Uint8Array(domain.length + digest.length);
  aad.set(domain, 0);
  aad.set(digest, domain.length);
  return aad;
}

/** Encrypt plaintext db.json bytes into an inner container. */
export async function encryptBackupInner(
  dbJsonBytes: Uint8Array,
  manifestBytes: Uint8Array,
  env: Env
): Promise<Uint8Array> {
  const key = innerKeyBytes(env, 'encrypt');
  try {
    const { ciphertext, nonce } = await xaesEncrypt(key, dbJsonBytes, await innerAad(manifestBytes));
    const magic = new TextEncoder().encode(BACKUP_INNER_MAGIC);
    const container = new Uint8Array(magic.length + nonce.length + ciphertext.length);
    container.set(magic, 0);
    container.set(nonce, magic.length);
    container.set(ciphertext, magic.length + nonce.length);
    return container;
  } finally {
    key.fill(0);
  }
}

export function isBackupInnerContainer(bytes: Uint8Array): boolean {
  if (bytes.byteLength < BACKUP_INNER_MAGIC.length + INNER_NONCE_BYTES + INNER_TAG_BYTES) return false;
  const magic = new TextEncoder().encode(BACKUP_INNER_MAGIC);
  return magic.every((byte, index) => bytes[index] === byte);
}

/** Decrypt an inner container back to plaintext db.json bytes. */
export async function decryptBackupInner(
  container: Uint8Array,
  manifestBytes: Uint8Array,
  env: Env
): Promise<Uint8Array> {
  if (!isBackupInnerContainer(container)) {
    throw new Error('Backup inner payload is not a valid inner-encrypted container');
  }
  const key = innerKeyBytes(env, 'decrypt');
  if (backupInnerKeyLowEntropy(env)) {
    console.warn('Backup inner layer decrypted with a low-entropy BACKUP_ENCRYPTION_KEY');
  }
  try {
    const nonce = container.slice(BACKUP_INNER_MAGIC.length, BACKUP_INNER_MAGIC.length + INNER_NONCE_BYTES);
    const ciphertext = container.slice(BACKUP_INNER_MAGIC.length + INNER_NONCE_BYTES);
    return await xaesDecrypt(
      key,
      { ciphertext, nonce, kid: new Uint8Array(16) },
      await innerAad(manifestBytes)
    );
  } catch (error) {
    if (error instanceof BackupInnerKeyError) throw error;
    throw new Error(
      'Backup inner layer could not be decrypted: BACKUP_ENCRYPTION_KEY does not match ' +
      'the key used when this backup was created, or the archive was tampered with'
    );
  } finally {
    key.fill(0);
  }
}
