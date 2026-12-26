import { hashApiKey, isStoredApiKeyHash } from '../utils/api-key';
import { isLowEntropyServerKey } from '../config/known-dummy-secrets';

const PREFIX = 'aesgcm:v1:';

function bytesToBase64Chunked(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

// Configuration/data errors that must surface verbatim to the operator
// instead of a generic "Internal server error": a wrong or rotated
// ACCOUNT_ENCRYPTION_KEY otherwise locks every login with no hint.
export class AccountSecretConfigError extends Error { constructor(message: string) { super(message); this.name = 'AccountSecretConfigError'; } }

export async function migrateAccountCredentials(db: D1Database, secret?: string): Promise<void> {
  while (true) {
    const rows = await db.prepare(
      "SELECT id, totp_secret, totp_recovery_code, api_key FROM users WHERE " +
      "(totp_secret IS NOT NULL AND totp_secret NOT LIKE 'aesgcm:v1:%') OR " +
      "(totp_recovery_code IS NOT NULL AND totp_recovery_code NOT LIKE 'aesgcm:v1:%') OR " +
      "(api_key IS NOT NULL AND api_key NOT LIKE 'sha256:%') LIMIT 50"
    ).all<{ id: string; totp_secret: string | null; totp_recovery_code: string | null; api_key: string | null }>();
    if (!rows.results?.length) return;
    for (const row of rows.results) {
      for (const field of ['totp_secret', 'totp_recovery_code', 'api_key'] as const) {
        const value = row[field];
        if (value === null || (field === 'api_key' ? isStoredApiKeyHash(value) : value.startsWith(PREFIX))) continue;
        // deep1200: an empty legacy value is absence, not a secret
        // to seal/hash — sealing '' made presence predicates report
        // a factor/key that does not exist. Normalize to NULL.
        if (value === '') {
          await db.prepare(`UPDATE users SET ${field} = NULL WHERE id = ? AND ${field} = ''`)
            .bind(row.id).run();
          continue;
        }
        const encrypted = field === 'api_key' ? await hashApiKey(value) : await sealAccountSecret(value, secret, row.id, field);
        // A concurrent credential change must never be overwritten by migration.
        await db.prepare(`UPDATE users SET ${field} = ? WHERE id = ? AND ${field} = ?`)
          .bind(encrypted, row.id, value).run();
      }
    }
  }
}

// deep43440 H1: a constant-byte / patterned ACCOUNT_ENCRYPTION_KEY
// is canonical base64 with almost no guessing cost. Sealing (write)
// under it is refused with a visible config error — the migration
// caller already logs the failure and withholds the schema stamp,
// so it retries instead of silently sealing under a weak key.
// Opening (read) stays allowed so existing sealed secrets remain
// readable until the key is rotated (same rule as the backup keys).
async function keyFor(rawSecret: string | undefined, purpose: 'seal' | 'open'): Promise<CryptoKey> {
  const secret = typeof rawSecret === 'string' ? rawSecret.trim() : rawSecret;
  if (!secret || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) throw new AccountSecretConfigError('ACCOUNT_ENCRYPTION_KEY must be a base64-encoded random 32-byte key');
  const bytes = Uint8Array.from(atob(secret), c => c.charCodeAt(0));
  if (bytes.length !== 32 || btoa(String.fromCharCode(...bytes)) !== secret) throw new AccountSecretConfigError('Invalid ACCOUNT_ENCRYPTION_KEY');
  if (purpose === 'seal' && isLowEntropyServerKey(secret)) {
    throw new AccountSecretConfigError(
      'ACCOUNT_ENCRYPTION_KEY has low entropy (too few distinct characters): sealing new account secrets is refused until it is replaced with an independent random 32-byte key encoded as standard Base64. Existing sealed secrets stay readable with the old value; rotate it only together with re-sealing them.');
  }
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function sealAccountSecret(value: string | null | undefined, secret: string | undefined, userId: string, field: string): Promise<string | null> {
  // deep1200: '' means no secret; never seal it into a present value.
  if (value == null || value === '') return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`${userId}:${field}`) }, await keyFor(secret, 'seal'), new TextEncoder().encode(value)));
  return PREFIX + bytesToBase64Chunked(iv) + ':' + bytesToBase64Chunked(encrypted);
}

export async function openAccountSecret(value: string | null | undefined, secret: string | undefined, userId: string, field: string): Promise<string | null> {
  // deep1200: a legacy '' is absence, not unencrypted secret material.
  if (value == null || value === '') return null;
  if (!value.startsWith(PREFIX)) throw new AccountSecretConfigError('Stored account secret is unencrypted; restart the Worker so migration can seal it, or restore the original ACCOUNT_ENCRYPTION_KEY');
  const parts = value.slice(PREFIX.length).split(':');
  if (parts.length !== 2 || value.length > 8192) throw new AccountSecretConfigError('Invalid encrypted account secret');
  let iv: Uint8Array;
  let encrypted: Uint8Array;
  try {
    iv = Uint8Array.from(atob(parts[0]), c => c.charCodeAt(0));
    encrypted = Uint8Array.from(atob(parts[1]), c => c.charCodeAt(0));
  } catch {
    throw new AccountSecretConfigError('Invalid encrypted account secret');
  }
  // deep840: canonical base64, exact IV, at least a GCM tag.
  if (iv.length !== 12 || encrypted.length < 16
    || bytesToBase64Chunked(iv) !== parts[0] || bytesToBase64Chunked(encrypted) !== parts[1]) {
    throw new AccountSecretConfigError('Invalid encrypted account secret');
  }
  try {
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`${userId}:${field}`) }, await keyFor(secret, 'open'), encrypted));
  } catch (error) {
    if (error instanceof AccountSecretConfigError) throw error;
    throw new AccountSecretConfigError('Cannot decrypt stored account secret: ACCOUNT_ENCRYPTION_KEY does not match the key used when the secret was stored');
  }
}
