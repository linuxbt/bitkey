import type { Env } from '../types';
import { isLowEntropyServerKey, serverSecretsShareBytes } from '../config/known-dummy-secrets';

// CONTRACT:
// Backup settings contain provider credentials. They are stored as a v4
// envelope with a single runtime layer: AES-GCM under the independent
// BACKUP_SETTINGS_ENCRYPTION_KEY, AAD-bound to the backup-settings
// context so the envelope cannot be transplanted into another config
// slot. Legacy v3 (no AAD) and v2 (JWT_SECRET-derived) envelopes still
// read; the next successful read rewrites them as v4.
//
// There is deliberately no portable/recovery layer: settings are not exported
// in instance backups, and losing BACKUP_SETTINGS_ENCRYPTION_KEY means the
// provider credentials must be re-entered manually. Envelopes written by
// older versions may still carry a legacy portable field; it is ignored on
// read and dropped when the envelope is next rewritten (see
// hasLegacyPortableField).
//
// New admin-entered provider secrets, such as mail API keys, should use this
// pattern or a deliberately documented replacement. Do not store provider
// secrets as plain config JSON.
const RUNTIME_SALT = 'nodewarden.backup-settings.runtime.v2';
const RUNTIME_INFO = 'runtime';
const AES_GCM_ALGORITHM = 'AES-GCM';
const AES_GCM_IV_BYTES = 12;

export interface BackupSettingsRuntimeEnvelope {
  iv: string;
  ciphertext: string;
}

export interface BackupSettingsEnvelope {
  version: 2 | 3 | 4;
  runtime: BackupSettingsRuntimeEnvelope;
  /** True when a pre-removal envelope still carries the legacy portable field. */
  hasLegacyPortableField: boolean;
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

function base64ToBytes(value: string): Uint8Array {
  const normalized = String(value || '').trim();
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

async function deriveLegacyRuntimeKey(secret: string): Promise<CryptoKey> {
  if (!secret) throw new Error('JWT_SECRET is required to migrate backup settings');
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    'HKDF',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: encoder.encode(RUNTIME_SALT),
      info: encoder.encode(RUNTIME_INFO),
    },
    keyMaterial,
    256
  );
  return crypto.subtle.importKey('raw', bits, { name: AES_GCM_ALGORITHM }, false, ['decrypt']);
}

export class BackupSettingsKeyError extends Error {}

// deep25440: writing settings under a low-entropy
// BACKUP_SETTINGS_ENCRYPTION_KEY is refused; decrypting an envelope
// written before the gate still works, with a warning, so stored
// provider credentials stay readable until the key is rotated.
export const BACKUP_SETTINGS_LOW_ENTROPY_WARNING =
  'BACKUP_SETTINGS_ENCRYPTION_KEY has low entropy (too few distinct characters): existing ' +
  'backup settings were decrypted with it, but saving settings is refused until it is ' +
  'replaced with an independent random 32-byte key encoded as standard Base64 and the ' +
  'provider credentials are re-entered.';

/**
 * closeout P1-4: the settings key is canonically shaped but its
 * bytes are reused by another server secret in a different
 * encoding (base64url/hex/raw). Encrypt refuses (deep49440 F4)
 * while decrypt of existing envelopes still works, so — like the
 * low-entropy case — a lazy migration rewrite defers and keeps
 * the old envelope instead of making settings unreadable; an
 * explicit save still refuses until the key is made independent.
 */
export function backupSettingsKeyReusedAcrossEncoding(env: Env): boolean {
  const encoded = (env.BACKUP_SETTINGS_ENCRYPTION_KEY || '').trim();
  if (!/^[A-Za-z0-9+/]{43}=$/.test(encoded)) return false;
  return [env.JWT_SECRET, env.ACCOUNT_ENCRYPTION_KEY, env.BACKUP_ENCRYPTION_KEY, env.ADMIN_SETUP_KEY]
    .some((other) => typeof other === 'string'
      && other.trim() !== encoded
      && serverSecretsShareBytes(other, encoded));
}

export function backupSettingsKeyLowEntropy(env: Env): boolean {
  // Canonical shape first: a missing/malformed value is a plain
  // invalid key (fail-closed everywhere), not a low-entropy one.
  const encoded = (env.BACKUP_SETTINGS_ENCRYPTION_KEY || '').trim();
  return /^[A-Za-z0-9+/]{43}=$/.test(encoded) && isLowEntropyServerKey(encoded);
}

function settingsKey(env: Env, purpose: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  const encoded = (env.BACKUP_SETTINGS_ENCRYPTION_KEY || '').trim();
  if ((purpose === 'encrypt' && isLowEntropyServerKey(encoded))
      || !/^[A-Za-z0-9+/]{43}=$/.test(encoded) || bytesToBase64(base64ToBytes(encoded)) !== encoded ||
      [env.JWT_SECRET, env.ACCOUNT_ENCRYPTION_KEY, env.BACKUP_ENCRYPTION_KEY, env.ADMIN_SETUP_KEY]
        .some((other) => typeof other === 'string'
          && (other.trim() === encoded
            // deep49440 F4: same bytes in another encoding
            // (base64url/hex/raw) are the same key; refuse on
            // encrypt, keep decrypting existing data.
            || (purpose === 'encrypt' && serverSecretsShareBytes(other, encoded))))) {
    throw new BackupSettingsKeyError('BACKUP_SETTINGS_ENCRYPTION_KEY must be an independent base64-encoded random 32-byte key');
  }
  return crypto.subtle.importKey('raw', base64ToBytes(encoded), AES_GCM_ALGORITHM, false, ['encrypt', 'decrypt']);
}

const SETTINGS_AAD = new TextEncoder().encode('bitkey.backup-settings.v4');

async function encryptAesGcm(plaintext: Uint8Array, key: CryptoKey): Promise<{ iv: Uint8Array; ciphertext: Uint8Array }> {
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: AES_GCM_ALGORITHM, iv, additionalData: SETTINGS_AAD },
      key,
      plaintext
    )
  );
  return { iv, ciphertext };
}

async function decryptAesGcm(
  ciphertext: Uint8Array, iv: Uint8Array, key: CryptoKey, withAad: boolean,
): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.decrypt(
      withAad
        ? { name: AES_GCM_ALGORITHM, iv, additionalData: SETTINGS_AAD }
        : { name: AES_GCM_ALGORITHM, iv },
      key,
      ciphertext
    )
  );
}

export function parseBackupSettingsEnvelope(raw: string | null): BackupSettingsEnvelope | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!isPlainObject(parsed)) throw new Error();
    if (!(isPlainObject(parsed.runtime) && 'ciphertext' in parsed.runtime) &&
        (parsed.version === undefined || parsed.version === 1) &&
        (Array.isArray(parsed.destinations) || isPlainObject(parsed.destination))) return null;
    if (parsed.version !== 2 && parsed.version !== 3 && parsed.version !== 4) throw new Error();
    // deep840: strict envelope — no unknown fields beyond the legacy
    // portable marker, canonical base64, exact IV, bounded ciphertext.
    for (const key of Object.keys(parsed)) {
      if (!['version', 'runtime', 'portable', 'portableOnly'].includes(key)) throw new Error();
    }
    const runtime = parsed.runtime;
    if (!isPlainObject(runtime)) throw new Error();
    for (const key of Object.keys(runtime)) {
      if (!['iv', 'ciphertext'].includes(key)) throw new Error();
    }
    if (typeof runtime.iv !== 'string' || typeof runtime.ciphertext !== 'string') throw new Error();
    if (runtime.ciphertext.length > 4 * 1024 * 1024) throw new Error();
    const ivBytes = base64ToBytes(runtime.iv);
    const ciphertextBytes = base64ToBytes(runtime.ciphertext);
    if (ivBytes.length !== AES_GCM_IV_BYTES || ciphertextBytes.length < 16
      || bytesToBase64(ivBytes) !== runtime.iv
      || bytesToBase64(ciphertextBytes) !== runtime.ciphertext) throw new Error();
    return {
      version: parsed.version,
      runtime: {
        iv: runtime.iv,
        ciphertext: runtime.ciphertext,
      },
      hasLegacyPortableField: 'portable' in parsed || parsed.portableOnly === true,
    };
  } catch {
    throw new Error('Backup settings envelope is invalid');
  }
}

export async function encryptBackupSettingsEnvelope(plaintext: string, env: Env): Promise<string> {
  const runtime = await encryptAesGcm(new TextEncoder().encode(plaintext), await settingsKey(env, 'encrypt'));
  return JSON.stringify({
    version: 4,
    runtime: { iv: bytesToBase64(runtime.iv), ciphertext: bytesToBase64(runtime.ciphertext) },
  });
}

export async function decryptBackupSettingsRuntime(raw: string, env: Env): Promise<string> {
  const envelope = parseBackupSettingsEnvelope(raw);
  if (!envelope) {
    throw new Error('Backup settings envelope is invalid');
  }
  if (envelope.version !== 2 && backupSettingsKeyLowEntropy(env)) {
    console.warn('Backup settings decrypted with a low-entropy BACKUP_SETTINGS_ENCRYPTION_KEY');
  }
  const runtimeKey = envelope.version === 2 ? await deriveLegacyRuntimeKey(env.JWT_SECRET) : await settingsKey(env, 'decrypt');
  const plaintext = await decryptAesGcm(
    base64ToBytes(envelope.runtime.ciphertext),
    base64ToBytes(envelope.runtime.iv),
    runtimeKey,
    envelope.version === 4
  );
  return new TextDecoder().decode(plaintext);
}
