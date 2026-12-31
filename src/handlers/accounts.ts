import { Env, User } from '../types';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { normalizeRevisionDate } from '../services/storage-revision-repo';
import { UserWriteConflictError } from '../services/storage-user-repo';
import { AuthService } from '../services/auth';
import { RateLimitService, enforceInstanceDailyLimit, refundInstanceDailyLimit, getClientIdentifier } from '../services/ratelimit';
import {
  attachRotatedRecoveryCode,
  recordMintedRecoveryCode,
  reserveStepUpProofBudget,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../services/two-factor-step-up';
import { INSTANCE_ACCOUNT_QUOTA_ERROR } from '../services/storage-quota';
import { auditRequestMetadata, writeAuditEvent, safeWriteAuditEvent, safeWriteAuditEventSampled } from '../services/audit-events';
import { jsonResponse, errorResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { inviteId, isStoredInviteHash } from '../utils/invite-id';
import { ACCOUNT_KDF, validateKdfConfig } from '../../shared/kdf';
import { readAccountSignatures } from '../../shared/account-signatures';
import { isInviteEnabled } from '../../shared/features';
import { LIMITS } from '../config/limits';
import { constantTimeEquals, hashApiKey } from '../utils/api-key';
import { findMatchingTotpCounter, isTotpEnabled, isTotpSecretStrongEnough, parseTotpInput } from '../utils/totp';
import { createRecoveryCode, recoveryCodeEquals } from '../utils/recovery-code';
import { buildAccountKeys } from '../utils/user-decryption';
import { buildProfileResponse } from '../utils/profile-response';
import { notifyUserLogout, notifyUserVaultSync } from '../durable/notifications-hub';
import { readActingDeviceIdentifier } from '../utils/device';
import { isYubiKeyEnabled, isYubiKeyPublicId, requestYubicoApiCredentials, verifyYubicoCredentialsUsable, verifyYubicoOtp, yubiKeyPublicIdFromOtp, userYubiKeyPublicIds } from '../utils/yubico-otp';
import { freshActorAfterProof } from '../services/sensitive-operation';
import { isCanonicalBase64, isCanonicalBase64UrlSegment, isCanonicalEncString } from '../utils/canonical-base64';
import { anyServerSecretsShareBytes, isLowEntropyServerKey } from '../config/known-dummy-secrets';
import {
  getYubicoCredentials,
  initializeYubicoCredentialsOnce,
  replaceYubicoCredentials,
} from '../services/yubico-config';

export const TWO_FACTOR_PROVIDER_AUTHENTICATOR = 0;
export const TWO_FACTOR_PROVIDER_YUBIKEY = 3;
const TWO_FACTOR_PROVIDER_WEBAUTHN = 7;
const TOTP_USER_VERIFICATION_TOKEN_TTL_MS = 10 * 60 * 1000;
const TOTP_BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// CONTRACT:
// users.master_password_hash is server-side login verification only. It does
// not decrypt vault data. Password changes must keep encrypted user key material,
// securityStamp, refresh-token invalidation, and client compatibility together.
// Password hints are non-secret reminders; never treat them as recovery secrets.
export function looksLikeXaesEncString(value: string): boolean {
  // deep43440 H2: canonical base64 segment, not just the charset.
  // deep55440 H8: minimum length 98 — every caller validates an
  // encryptedPrivateKey (registration, POST /api/accounts/keys,
  // password change), and a real wrapped RSA private key is far
  // longer; a short 7.<base64> stub is not key material and must
  // not be stored as the account private key.
  return value.length >= 98
    && /^7\.[A-Za-z0-9+/]+={0,2}$/.test(value) && isCanonicalEncString(value);
}

export function looksLikeWrappedUserKey(value: string): boolean {
  // 16-byte IV, 80-byte encrypted COSE user key and 32-byte HMAC.
  // deep43440 H2: every segment canonical (zero trailing bits).
  return /^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/]{107}=\|[A-Za-z0-9+/]{43}=$/.test(value)
    && isCanonicalEncString(value);
}

// deep25440 G4: shape alone (392/736 base64 chars) accepts any bytes
// of the right length as an "RSA public key". Probe it for real:
// SPKI import must succeed and the modulus must be exactly 2048 or
// 4096 bits — the sizes the web vault and official clients produce.
// deep117840 G1: the exponent must be 65537 (JWK e "AQAB", the only
// exponent the web vault and official clients generate) and the
// modulus must be odd (a real RSA modulus is a product of two odd
// primes; an even one is fabricated key material).
// Write-side only; a stored key re-sent unchanged is not re-judged.
async function isValidRsaPublicKeySpki(publicKey: string): Promise<boolean> {
  if (!/^(?:[A-Za-z0-9+/]{392}|[A-Za-z0-9+/]{734}==)$/.test(publicKey)) return false;
  try {
    const binary = atob(publicKey);
    // Canonical base64: re-encoding must reproduce the input.
    if (btoa(binary) !== publicKey) return false;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const imported = await crypto.subtle.importKey(
      'spki', bytes, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
    const jwk = await crypto.subtle.exportKey('jwk', imported) as JsonWebKey;
    if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || jwk.e !== 'AQAB') return false;
    const modulus = base64UrlDecodeBytes(jwk.n);
    if (modulus.length !== 256 && modulus.length !== 512) return false;
    if ((modulus[modulus.length - 1] & 1) === 0) return false;
    // Exact bit length: top byte must carry the highest bit.
    let topBits = 0;
    for (let top = modulus[0]; top > 0; top >>= 1) topBits += 1;
    const modulusBits = (modulus.length - 1) * 8 + topBits;
    return modulusBits === 2048 || modulusBits === 4096;
  } catch {
    return false;
  }
}

function normalizeTotpSecret(input: string): string {
  const raw = String(input || '').toUpperCase();
  let out = '';
  for (const char of raw) {
    if (char === ' ' || char === '\t' || char === '\n' || char === '\r' || char === '-') continue;
    out += char;
  }
  while (out.endsWith('=')) {
    out = out.slice(0, -1);
  }
  return out;
}

// deep3840: a legacy stored secret may be a full otpauth:// URI;
// extract the pure secret before normalizing so disclosure returns
// the real key (and the verification token binds to it) and the
// same-secret exemption compares like with like.
function normalizeStoredTotpSecret(stored: string | null | undefined): string {
  return normalizeTotpSecret(parseTotpInput(stored || '').secret);
}

function randomBase32Secret(length: number = 32): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (const byte of bytes) {
    out += TOTP_BASE32_ALPHABET[byte % TOTP_BASE32_ALPHABET.length];
  }
  return out;
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

function base64UrlEncodeBytes(data: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < data.length; i += 0x8000) {
    binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
  }
  const base64 = btoa(binary);
  return stripTrailingEquals(base64.replace(/\+/g, '-').replace(/\//g, '_'));
}

function base64UrlDecodeBytes(input: string): Uint8Array {
  let base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) base64 += '=';
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function hmacSha256(secret: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(secret || '').trim()),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
}

// The token payload is only base64url, so it must never carry the
// TOTP secret itself (deep1200): anyone holding the token could
// decode the secret and mint codes forever. Carry a keyed digest
// of the secret instead and compare digests. Tokens minted before
// this change carry the plaintext key and are refused; they live
// at most TOTP_USER_VERIFICATION_TOKEN_TTL_MS, so an in-flight
// enrollment simply restarts.
async function totpKeyDigest(env: Env, key: string): Promise<string> {
  return base64UrlEncodeBytes(await hmacSha256(env.JWT_SECRET, `totp-user-verification-key:${key}`));
}

// deep6240: keyed digest of the security stamp, never the stamp
// itself — the payload is only base64url, and the stamp is a
// session-revocation secret (same shape as the passkey UVT).
async function totpStampDigest(env: Env, securityStamp: string): Promise<string> {
  return base64UrlEncodeBytes(await hmacSha256(env.JWT_SECRET, `totp-user-verification-stamp:${securityStamp}`));
}

async function createTotpUserVerificationToken(env: Env, user: User, key: string): Promise<string> {
  const now = Date.now();
  const payload = {
    sub: user.id,
    keyDigest: await totpKeyDigest(env, key),
    stampDigest: await totpStampDigest(env, user.securityStamp),
    iat: now,
    exp: now + TOTP_USER_VERIFICATION_TOKEN_TTL_MS,
  };
  const payloadB64 = base64UrlEncodeBytes(new TextEncoder().encode(JSON.stringify(payload)));
  const signatureB64 = base64UrlEncodeBytes(await hmacSha256(env.JWT_SECRET, `bitkey:totp-user-verification-token:v1:${payloadB64}`));
  return `${payloadB64}.${signatureB64}`;
}

async function verifyTotpUserVerificationToken(env: Env, user: User, key: string, token: string): Promise<boolean> {
  try {
    if (String(token || '').length > 4096) return false;
    const segments = String(token || '').split('.');
    if (segments.length !== 2) return false; // deep1080: exactly 2
    const [payloadB64, signatureB64] = segments;
    if (!payloadB64 || !signatureB64) return false;
    // deep49440 F7: canonical unpadded base64url in both segments
    // (the signature compare already pinned its spelling; the
    // payload segment now gets the same rule).
    if (!isCanonicalBase64UrlSegment(payloadB64)
      || !isCanonicalBase64UrlSegment(signatureB64)) return false;
    const expected = base64UrlEncodeBytes(await hmacSha256(env.JWT_SECRET, `bitkey:totp-user-verification-token:v1:${payloadB64}`));
    if (!constantTimeEquals(expected, signatureB64)) return false;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(payloadB64))) as {
      sub?: string;
      keyDigest?: string;
      stampDigest?: string;
      iat?: number;
      exp?: number;
    };
    return (
      payload.sub === user.id &&
      typeof payload.keyDigest === 'string' &&
      constantTimeEquals(payload.keyDigest, await totpKeyDigest(env, key)) &&
      // deep6240: pre-change tokens carry a plaintext stamp and
      // no digest; refused, in-flight enrollment simply restarts
      // (token life is at most TOTP_USER_VERIFICATION_TOKEN_TTL_MS).
      typeof payload.stampDigest === 'string' &&
      constantTimeEquals(payload.stampDigest, await totpStampDigest(env, user.securityStamp)) &&
      typeof payload.iat === 'number' &&
      payload.iat <= Date.now() + 30_000 &&
      typeof payload.exp === 'number' &&
      payload.exp - payload.iat <= TOTP_USER_VERIFICATION_TOKEN_TTL_MS + 30_000 &&
      payload.exp >= Date.now()
    );
  } catch {
    return false;
  }
}

// Cross-IP account budget key for public recovery, mirroring the login
// path's hashed-subject keying (identity.ts accountRateLimitKey) under a
// recovery-specific namespace: rotating source IPs cannot multiply the
// guess budget for one account, and recovery guesses cannot exhaust the
// login budget (or vice versa). The email itself never lands in the
// limiter table.
async function recoverAccountBudgetKey(email: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(`recover-2fa:${email}`)
  );
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `account:recover2fa:${hex}`;
}

function normalizeRecoveryCodeInput(input: string): string {
  return String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
}

// Recovery-code lifecycle:
// - A code exists only while a second factor exists. It is minted fresh
//   when the FIRST factor is enabled (never inherited from a pre-minted or
//   previously-disabled state), cleared when the LAST factor is disabled,
//   and cannot be pre-minted while no factor is enrolled.
// - Using it as step-up proof rotates it (see two-factor-step-up); the
//   replacement is surfaced via the newRecoveryCode field / header.
async function hasAnyTwoFactor(storage: StorageService, user: User): Promise<boolean> {
  if (isTotpEnabled(user.totpSecret) || isYubiKeyEnabled(user)) return true;
  return await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor') > 0;
}

/** Mint a fresh code when enabling the first factor or when none exists. */
function mintRecoveryCodeForEnable(user: User, hadFactorBefore: boolean): boolean {
  if (hadFactorBefore && user.totpRecoveryCode) return false;
  user.totpRecoveryCode = createRecoveryCode();
  return true;
}

function rotatedRecoveryCodeField(
  stepUpResult: TwoFactorStepUpResult,
  user: User
): { newRecoveryCode: string } | Record<string, never> {
  return stepUpResult.newRecoveryCode && user.totpRecoveryCode === stepUpResult.newRecoveryCode
    ? { newRecoveryCode: stepUpResult.newRecoveryCode }
    : {};
}

/** Attach the rotated-code header only while that code is still current. */
function attachRotatedIfCurrent(
  response: Response,
  stepUpResult: TwoFactorStepUpResult,
  user: User
): Response {
  return user.totpRecoveryCode && user.totpRecoveryCode === stepUpResult.newRecoveryCode
    ? attachRotatedRecoveryCode(response, stepUpResult)
    : response;
}

function normalizeMasterPasswordHint(input: string | null | undefined): string | null {
  const normalized = String(input || '').trim();
  return normalized ? normalized : null;
}

function jwtSecretUnsafeReason(env: Env): 'missing' | 'too_short' | null {
  const secret = (env.JWT_SECRET || '').trim();
  if (!secret) return 'missing';
  if (secret.length < LIMITS.auth.jwtSecretMinLength) return 'too_short';
  return null;
}

// deep12240: length alone is not entropy — 32 copies of one character
// (or a short pattern repeated) passed the old minimum. Require a
// floor of distinct characters at first-admin setup. A random hex
// secret (32+ chars, 16-symbol alphabet) falls below 8 distinct
// characters with probability ~3.5e-8 and random base64 far less, so
// generated secrets are unaffected; only hand-typed low-diversity
// values are refused. This gates initial registration only — a live
// instance with accounts is never locked out by it.
const MIN_SERVER_SECRET_DISTINCT_CHARS = 8;

function hasLowCharacterDiversity(secret: string): boolean {
  // deep49440 F8: shared floor — distinct characters plus the
  // periodic-pattern check (a repeated block is low entropy
  // however diverse the block itself looks).
  return isLowEntropyServerKey(secret);
}

// The four server secrets must be independent: reusing one value across
// roles collapses their separation (a leaked setup key would double as the
// JWT signing secret, and so on). Initial registration stays disabled
// while any two configured values are equal, and the setup key itself
// needs the same minimum length as the JWT secret — it is the only thing
// standing between the internet and the first admin account.
// deep14640: the three 32-byte server keys must be canonical
// standard Base64 (44 chars, one pad, re-encoding round-trips —
// the same shape their crypto consumers require) and clear the
// same distinct-character floor: a constant-byte key is canonical
// Base64 yet has almost no entropy, and a hand-typed passphrase
// in one of these slots only failed later, at first use.
function isCanonicalServerKey(value: string): boolean {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value) || hasLowCharacterDiversity(value)) return false;
  try {
    const bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
    return bytes.length === 32 && btoa(String.fromCharCode(...bytes)) === value;
  } catch {
    return false;
  }
}

function serverSecretsUnsafeReason(
  env: Env
): 'setup_key_too_short' | 'setup_key_low_diversity' | 'jwt_secret_low_diversity'
  | 'secrets_not_distinct' | 'account_key_missing' | 'account_key_invalid'
  | 'backup_settings_key_invalid' | 'backup_key_invalid' | null {
  const setupKey = typeof env.ADMIN_SETUP_KEY === 'string' ? env.ADMIN_SETUP_KEY.trim() : '';
  if (setupKey && setupKey.length < LIMITS.auth.jwtSecretMinLength) return 'setup_key_too_short';
  if (setupKey && hasLowCharacterDiversity(setupKey)) return 'setup_key_low_diversity';
  const jwtSecret = typeof env.JWT_SECRET === 'string' ? env.JWT_SECRET.trim() : '';
  if (jwtSecret && hasLowCharacterDiversity(jwtSecret)) return 'jwt_secret_low_diversity';
  const configured = [
    env.JWT_SECRET,
    env.ACCOUNT_ENCRYPTION_KEY,
    env.BACKUP_SETTINGS_ENCRYPTION_KEY,
    env.BACKUP_ENCRYPTION_KEY,
    env.ADMIN_SETUP_KEY,
  ].map((value) => (typeof value === 'string' ? value.trim() : '')).filter(Boolean);
  // deep49440 F4: distinct as bytes, not spellings — the same key
  // in base64 in one slot and base64url/hex/raw in another is one
  // key, and role separation collapses just the same.
  if (new Set(configured).size !== configured.length
    || anyServerSecretsShareBytes(configured)) return 'secrets_not_distinct';
  // deep14640: ACCOUNT_ENCRYPTION_KEY is required before the first
  // admin exists — registering without it leaves 2FA secrets with
  // nothing to seal them under. The backup keys stay optional, but
  // a configured one must already be a real key, not a placeholder
  // that only fails at first backup. This whole check runs only
  // at userCount 0, so a live instance is never locked out by it.
  const accountKey = typeof env.ACCOUNT_ENCRYPTION_KEY === 'string'
    ? env.ACCOUNT_ENCRYPTION_KEY.trim() : '';
  if (!accountKey) return 'account_key_missing';
  if (!isCanonicalServerKey(accountKey)) return 'account_key_invalid';
  const backupSettingsKey = typeof env.BACKUP_SETTINGS_ENCRYPTION_KEY === 'string'
    ? env.BACKUP_SETTINGS_ENCRYPTION_KEY.trim() : '';
  if (backupSettingsKey && !isCanonicalServerKey(backupSettingsKey)) {
    return 'backup_settings_key_invalid';
  }
  const backupKey = typeof env.BACKUP_ENCRYPTION_KEY === 'string'
    ? env.BACKUP_ENCRYPTION_KEY.trim() : '';
  if (backupKey && !isCanonicalServerKey(backupKey)) return 'backup_key_invalid';
  return null;
}

async function verifyUserSecret(
  auth: AuthService,
  user: User,
  secret: string | null | undefined
): Promise<boolean> {
  const normalized = String(secret || '').trim();
  if (!normalized) return false;
  return auth.verifyPassword(normalized, user.masterPasswordHash, user.email, user.id);
}

function readBodyString(body: Record<string, unknown>, names: string[]): string {
  for (const name of names) {
    const value = body[name];
    // An empty or blank alias must not shadow a later valid field;
    // a numeric token is read as its decimal string, not dropped.
    if (typeof value === 'string' && value.trim()) return value;
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return '';
}

export function isBasicEmailAddress(value: string): boolean {
  if (value.length < 3) return false;
  // deep37440 A3: control (Cc) and format (Cf: zero-width, bidi
  // overrides, BOM, soft hyphen) characters make visually identical
  // but distinct account identities and poison logs/headers. The
  // whitespace check below only catches some Cc; Cf passed through.
  if (/[\p{Cc}\p{Cf}]/u.test(value)) return false;
  let atIndex = -1;
  for (let index = 0; index < value.length; index += 1) {
    const char = value[index];
    if (char !== char.trim()) return false;
    if (char !== '@') continue;
    if (atIndex >= 0) return false;
    atIndex = index;
  }
  if (atIndex <= 0 || atIndex >= value.length - 1) return false;
  const dotIndex = value.indexOf('.', atIndex + 1);
  return dotIndex > atIndex + 1 && dotIndex < value.length - 1;
}

function readNestedString(source: unknown, path: string[]): string {
  let current = source;
  for (const key of path) {
    if (!current || typeof current !== 'object') return '';
    const record = current as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(record, key)) return '';
    current = record[key];
  }
  return typeof current === 'string' ? current : '';
}

function readNestedNumber(source: unknown, path: string[]): number | undefined {
  let current = source;
  for (const key of path) {
    if (!current || typeof current !== 'object') return undefined;
    const record = current as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(record, key)) return undefined;
    current = record[key];
  }
  return typeof current === 'number' ? current : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

async function readRequestBody(request: Request): Promise<Record<string, unknown>> {
  const contentType = request.headers.get('content-type') || '';
  if (contentType.includes('application/x-www-form-urlencoded')) {
    const formData = await request.formData();
    return Object.fromEntries(formData.entries()) as Record<string, unknown>;
  }
  const body: unknown = await request.json();
  // deep2880: a JSON null/array/scalar body is a client error; every
  // caller catches this throw as 'Invalid JSON' (400) instead of
  // dereferencing null into a 500.
  if (!isRecord(body)) throw new Error('Request body must be a JSON object');
  return body;
}

// deep2880: only an integer number or a canonical decimal string —
// parseInt also accepted "0junk", [0], " 0 " and "0x0" as a
// two-factor provider type.
function parseStrictProviderType(value: unknown): number | null {
  if (typeof value === 'number') return Number.isSafeInteger(value) ? value : null;
  if (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value)) {
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function masterPasswordPolicyResponse(): Record<string, unknown> {
  return {
    minComplexity: 4,
    minLength: 16,
    requireUpper: true,
    requireLower: true,
    requireNumbers: true,
    requireSpecial: true,
    enforceOnLogin: false,
    object: 'masterPasswordPolicy',
  };
}

function keysResponse(user: User): Record<string, unknown> {
  const accountKeys = buildAccountKeys(user);
  return {
    Key: user.key,
    PublicKey: user.publicKey ?? '',
    PrivateKey: user.privateKey ?? '',
    AccountKeys: accountKeys,
    Object: 'keys',
    key: user.key,
    publicKey: user.publicKey ?? '',
    privateKey: user.privateKey ?? '',
    accountKeys,
    object: 'keys',
  };
}

// deep127440 A5: a registration rollback that fails to hand the
// invite back (revert matched no row, or threw) left the invite
// consumed with no signal. Warn — never the code itself — and
// let the caller return its original response either way.
async function revertInviteUsedBestEffort(
  storage: StorageService,
  inviteCode: string,
  userId: string
): Promise<void> {
  try {
    if (!await storage.revertInviteUsed(inviteCode, userId)) {
      console.warn('Invite rollback did not reactivate the invite after failed registration', { userId });
    }
  } catch (error) {
    console.warn('Invite rollback failed after failed registration', {
      userId,
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

// POST /api/accounts/register
// - Creating the first administrator requires the deployment's temporary setup key.
// - Any subsequent user must provide a valid inviteCode.
export async function handleRegister(request: Request, env: Env): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);

  const unsafe = jwtSecretUnsafeReason(env);
  if (unsafe) {
    const message = unsafe === 'missing'
      ? 'JWT_SECRET is not set'
      : 'JWT_SECRET must be at least 32 characters';
    return errorResponse(message, 400);
  }

  let body: {
    email?: string;
    name?: string;
    masterPasswordHash?: string;
    key?: string;
    kdf?: number;
    kdfIterations?: number;
    kdfMemory?: number;
    kdfParallelism?: number;
    inviteCode?: string;
    adminSetupKey?: string;
    masterPasswordHint?: string;
    keys?: {
      publicKey?: string;
      encryptedPrivateKey?: string;
      signatures?: unknown;
    };
  };

  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Request body must be a JSON object', 400);
  }

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : undefined;
  const name = (typeof body.name === 'string' ? body.name.trim() : '') || email;
  const masterPasswordHash = typeof body.masterPasswordHash === 'string' ? body.masterPasswordHash : undefined;
  const key = typeof body.key === 'string' ? body.key : undefined;
  const keysRecord = body.keys && typeof body.keys === 'object' && !Array.isArray(body.keys)
    ? body.keys
    : undefined;
  const privateKey = typeof keysRecord?.encryptedPrivateKey === 'string'
    ? keysRecord.encryptedPrivateKey
    : undefined;
  const publicKey = typeof keysRecord?.publicKey === 'string' ? keysRecord.publicKey : undefined;
  const inviteCode = typeof body.inviteCode === 'string' ? body.inviteCode.trim() : '';
  const masterPasswordHint = normalizeMasterPasswordHint(
    typeof body.masterPasswordHint === 'string' ? body.masterPasswordHint : null
  );

  if (!email || !masterPasswordHash || !key) {
    return errorResponse('Email, masterPasswordHash, and key are required', 400);
  }
  // deep840 A6: credential field length caps before any hashing.
  if (email.length > 254 || masterPasswordHash.length > 1024 || key.length > 8192
    || (privateKey?.length ?? 0) > 16384 || (publicKey?.length ?? 0) > 4096
    || inviteCode.length > 256 || (typeof body.name === 'string' && body.name.length > 256)
    || (typeof body.adminSetupKey === 'string' && body.adminSetupKey.length > 1024)) {
    return errorResponse('Registration field too long', 400);
  }
  // deep1440: the client master-password hash is canonically 44-char
  // base64 (32 bytes, one pad). Anything else is not a real client
  // hash; refuse before it is stored as the account verifier input.
  if (!/^[A-Za-z0-9+/]{43}=$/.test(masterPasswordHash) || !isCanonicalBase64(masterPasswordHash)) {
    return errorResponse('masterPasswordHash is not a valid client hash', 400);
  }
  // SECURITY FIX [P5]: enforce RFC 5322 basic structure; reject empty local,
  // bare @domain, and obviously invalid forms.
  if (!isBasicEmailAddress(email)) {
    return errorResponse('Invalid email address', 400);
  }
  if (!privateKey || !publicKey) {
    return errorResponse('Private key and public key are required', 400);
  }
  if (!looksLikeWrappedUserKey(key)) {
    return errorResponse('key is not a valid wrapped XAES user key', 400);
  }
  if (!looksLikeXaesEncString(privateKey)) {
    return errorResponse('encryptedPrivateKey is not a valid encrypted string', 400);
  }
  // deep5040: registration publicKey must be a real RSA SPKI
  // (2048: 294 bytes/392 base64 chars; 4096: 550 bytes/736 chars
  // with padding) — the shapes the web vault and official clients
  // produce here. Write-side only; stored keys are never
  // re-judged on read. deep25440 G4: importKey probe + exact
  // modulus size, not shape alone.
  if (!await isValidRsaPublicKeySpki(publicKey)) {
    return errorResponse('publicKey is not a valid base64 public key', 400);
  }
  const accountSignatures = readAccountSignatures(body.keys?.signatures);
  if (body.keys?.signatures !== undefined && !accountSignatures) {
    return errorResponse('Invalid account signatures', 400);
  }
  if (masterPasswordHint && masterPasswordHint.length > 120) {
    return errorResponse('masterPasswordHint must be 120 characters or fewer', 400);
  }

  const { kdf = ACCOUNT_KDF.kdfType, kdfIterations = ACCOUNT_KDF.kdfIterations,
    kdfMemory = ACCOUNT_KDF.kdfMemory, kdfParallelism = ACCOUNT_KDF.kdfParallelism } = body;
  const kdfErr = validateKdfConfig({ kdfType: kdf, kdfIterations, kdfMemory, kdfParallelism });
  if (kdfErr) return errorResponse(kdfErr, 400);

  const userCount = await storage.getUserCount();
  if (userCount === 0) {
    // A stale 'registered' config flag (reused D1 after deleting all
    // users / redeploying) must not lock out first-admin setup forever;
    // ADMIN_SETUP_KEY below is the gate.
    const configuredKey = typeof env.ADMIN_SETUP_KEY === 'string' ? env.ADMIN_SETUP_KEY.trim() : '';
    if (!configuredKey) {
      return errorResponse('Initial registration is disabled until the deployer sets ADMIN_SETUP_KEY', 403);
    }
    const secretsUnsafe = serverSecretsUnsafeReason(env);
    if (secretsUnsafe === 'setup_key_too_short') {
      return errorResponse(`ADMIN_SETUP_KEY must be at least ${LIMITS.auth.jwtSecretMinLength} characters`, 403);
    }
    if (secretsUnsafe === 'setup_key_low_diversity') {
      return errorResponse(
        `ADMIN_SETUP_KEY must be a strong random value with at least ${MIN_SERVER_SECRET_DISTINCT_CHARS} different characters`, 403);
    }
    if (secretsUnsafe === 'jwt_secret_low_diversity') {
      return errorResponse(
        `JWT_SECRET must be a strong random value with at least ${MIN_SERVER_SECRET_DISTINCT_CHARS} different characters`, 403);
    }
    if (secretsUnsafe === 'secrets_not_distinct') {
      return errorResponse('JWT_SECRET, ACCOUNT_ENCRYPTION_KEY, BACKUP_SETTINGS_ENCRYPTION_KEY, BACKUP_ENCRYPTION_KEY and ADMIN_SETUP_KEY must all be distinct values', 403);
    }
    if (secretsUnsafe === 'account_key_missing') {
      return errorResponse('ACCOUNT_ENCRYPTION_KEY must be set to an independent random 32-byte key encoded as standard Base64 before initial registration', 403);
    }
    if (secretsUnsafe === 'account_key_invalid') {
      return errorResponse('ACCOUNT_ENCRYPTION_KEY must be an independent random 32-byte key encoded as standard Base64', 403);
    }
    if (secretsUnsafe === 'backup_settings_key_invalid') {
      return errorResponse('BACKUP_SETTINGS_ENCRYPTION_KEY must be an independent random 32-byte key encoded as standard Base64', 403);
    }
    if (secretsUnsafe === 'backup_key_invalid') {
      return errorResponse('BACKUP_ENCRYPTION_KEY must be an independent random 32-byte key encoded as standard Base64', 403);
    }
    const submittedKey = typeof body.adminSetupKey === 'string' ? body.adminSetupKey.trim() : '';
    if (!submittedKey || !constantTimeEquals(await hashApiKey(submittedKey), await hashApiKey(configuredKey))) {
      // deep15840: guessing at the setup key leaves a sampled audit
      // trace (reason only — never the submitted value). The
      // configuration errors above stay explicit and unaudited:
      // the owner needs them verbatim to fix the deployment.
      await safeWriteAuditEventSampled(env, {
        action: 'user.register.setup_key.failed',
        category: 'security',
        level: 'warn',
        targetType: 'registration',
        metadata: {
          reason: submittedKey ? 'setup_key_invalid' : 'setup_key_missing',
          ...auditRequestMetadata(request),
        },
      }, 'user.register.setup_key.failed');
      return errorResponse('A valid ADMIN_SETUP_KEY is required for initial registration', 403);
    }
  } else if (!isInviteEnabled()) {
    return errorResponse('Registration is disabled', 403);
  } else if (!inviteCode) {
    // deep15840: sampled like the setup-key failure above.
    await safeWriteAuditEventSampled(env, {
      action: 'user.register.invite.failed',
      category: 'security',
      level: 'warn',
      targetType: 'registration',
      metadata: { reason: 'invite_missing', ...auditRequestMetadata(request) },
    }, 'user.register.invite.failed');
    return errorResponse('Invite code is required', 403);
  } else {
    // deep13440: a 64-hex value is the stored invite hash, never a
    // real code (codes are 40 hex); refuse before the pre-check so
    // the hash cannot redeem itself via the legacy plaintext arm.
    // deep840 A6: read-only invite pre-check before the expensive
    // password hashing; markInviteUsed below stays authoritative.
    const invite = isStoredInviteHash(inviteCode) ? null : await storage.getInvite(inviteCode);
    // Fail closed: an unparseable expires_at (Date.parse = NaN) is
    // expired, never immortal — NaN <= now is false.
    if (!invite || invite.status !== 'active' || !(Date.parse(invite.expiresAt) > Date.now())) {
      // deep15840: reason only, never the submitted code.
      await safeWriteAuditEventSampled(env, {
        action: 'user.register.invite.failed',
        category: 'security',
        level: 'warn',
        targetType: 'registration',
        metadata: { reason: 'invite_invalid_or_expired', ...auditRequestMetadata(request) },
      }, 'user.register.invite.failed');
      return errorResponse('Invite code is invalid or expired', 403);
    }
  }

  const now = new Date().toISOString();
  const auth = new AuthService(env);
  const serverHash = await auth.hashPasswordServer(masterPasswordHash);

  const user: User = {
    id: generateUUID(),
    email,
    name: name || email,
    masterPasswordHint,
    masterPasswordHash: serverHash,
    key,
    privateKey,
    publicKey,
    accountSignatures,
    ...ACCOUNT_KDF,
    securityStamp: generateUUID(),
    role: 'user',
    status: 'active',
    verifyDevices: false, // new-device verification requires email delivery (not available)
    totpSecret: null,
    totpRecoveryCode: null,
    yubikeyKey1: null,
    yubikeyKey2: null,
    yubikeyKey3: null,
    yubikeyKey4: null,
    yubikeyKey5: null,
    yubikeyNfc: false,
    // Generate an API key only on an explicit, freshly verified request.
    apiKey: null,
    createdAt: now,
    updatedAt: now,
  };

  if (userCount === 0) {
    user.role = 'admin';
    const created = await storage.createFirstUser(user);
    if (!created) {
      return errorResponse('Registration is temporarily unavailable, retry once', 409);
    }
    await writeAuditEvent(storage, {
      actorUserId: user.id,
      action: 'user.register.first_admin',
      targetType: 'user',
      targetId: user.id,
      category: 'security',
      level: 'security',
      metadata: { email: user.email, ...auditRequestMetadata(request) },
    });
    return jsonResponse({ success: true, role: user.role }, 200);
  }

  const inviteMarked = await storage.markInviteUsed(inviteCode, user.id);
  if (!inviteMarked) {
    // deep15840: lost the race / expired between pre-check and
    // mark — same sampled failure as the pre-check refusal.
    await safeWriteAuditEventSampled(env, {
      action: 'user.register.invite.failed',
      category: 'security',
      level: 'warn',
      targetType: 'registration',
      metadata: { reason: 'invite_invalid_or_expired', ...auditRequestMetadata(request) },
    }, 'user.register.invite.failed');
    return errorResponse('Invite code is invalid or expired', 403);
  }

  let registrationQuotaConsumed = false;
  const registrationReservation: { bucketKey?: string } = {};
  try {
    const denied = await enforceInstanceDailyLimit(env.DB, 'registrations', 1, registrationReservation);
    if (denied) {
      await revertInviteUsedBestEffort(storage, inviteCode, user.id);
      return denied;
    }
    registrationQuotaConsumed = true;
    // deep4320: conditional insert — lands only while this
    // attempt's invite mark and an active admin both still exist.
    // A refused guard inserted nothing: refund the daily unit,
    // hand the invite back, and ask for a retry like the
    // first-admin race above.
    if (!await storage.createInvitedUser(user, inviteCode)) {
      await refundInstanceDailyLimit(env.DB, 'registrations', 1, registrationReservation.bucketKey);
      registrationQuotaConsumed = false;
      await revertInviteUsedBestEffort(storage, inviteCode, user.id);
      return errorResponse('Registration is temporarily unavailable, retry once', 409);
    }
  } catch (error) {
    // deep2760: createUser may have landed despite the error
    // (uncertain outcome). If this user row exists, the invite
    // stays consumed and used_by is assigned below — reverting
    // would hand the invite to a second registration. If the
    // existence check itself fails, do not revert either.
    let landed: User | null = null;
    let existenceCheckFailed = false;
    try {
      landed = await storage.getUserById(user.id) ?? await storage.getUser(user.email);
    } catch {
      existenceCheckFailed = true;
    }
    if (landed?.id !== user.id) {
      if (existenceCheckFailed) throw error;
      // deep1200: the account was not created; refund the daily
      // registration unit alongside the invite revert.
      if (registrationQuotaConsumed) await refundInstanceDailyLimit(env.DB, 'registrations', 1, registrationReservation.bucketKey);
      await revertInviteUsedBestEffort(storage, inviteCode, user.id);
      if (String(error).includes(INSTANCE_ACCOUNT_QUOTA_ERROR)) return errorResponse(INSTANCE_ACCOUNT_QUOTA_ERROR, 409);
      const msg = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
      if (msg.includes('unique') || msg.includes('constraint')) {
        return errorResponse('Email already registered', 409);
      }
      console.error('Registration failed after invite reservation:', error);
      throw error;
    }
    console.error('Registration createUser outcome uncertain but user row exists; keeping invite consumed:', error);
  }

  try {
    const assigned = await storage.assignInviteUsedBy(inviteCode, user.id);
    if (!assigned) {
      console.warn('Invite used_by was not assigned after registration', { inviteId: await inviteId(inviteCode), userId: user.id });
    }
  } catch (error) {
    // The invite is already consumed. Do not reactivate it after the user row exists.
    console.error('Invite used_by assignment failed after registration:', error);
  }

  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'user.register.invite',
    targetType: 'user',
    targetId: user.id,
    category: 'security',
    level: 'info',
    // Hash only: the invite code is a bearer credential and must not
    // land in the audit log (same opaque id as create/delete).
    metadata: { email: user.email, inviteId: await inviteId(inviteCode), ...auditRequestMetadata(request) },
  });

  return jsonResponse({ success: true, role: user.role }, 200);
}

// POST /api/accounts/password-hint
export async function handleGetPasswordHint(request: Request, env: Env): Promise<Response> {
  const clientIdentifier = getClientIdentifier(request);
  if (!clientIdentifier) {
    return errorResponse('Client IP is required', 403);
  }

  let body: { email?: string };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const email = body && typeof body === 'object' && typeof body.email === 'string'
    ? body.email.trim().toLowerCase()
    : '';
  if (!email) {
    return errorResponse('Email is required', 400);
  }
  // deep1440: overlong addresses get the same generic answer without
  // touching budgets or storage (no enumeration oracle either way).
  if (email.length > 254) {
    return jsonResponse({ object: 'passwordHint', hasHint: false, masterPasswordHint: null });
  }

  const rateLimit = new RateLimitService(env.DB);
  const minuteBudget = await rateLimit.consumeStrictBudgetWithWindow(
    `${clientIdentifier}:password-hint`,
    LIMITS.rateLimit.passwordHintRequestsPerMinute,
    60
  );
  if (!minuteBudget.allowed) {
    return new Response(
      JSON.stringify({
        message: `Rate limit exceeded. Try again in ${minuteBudget.retryAfterSeconds || 60} seconds.`,
        error: 'Too many requests',
        error_description: `Rate limit exceeded. Try again in ${minuteBudget.retryAfterSeconds || 60} seconds.`,
      }),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(minuteBudget.retryAfterSeconds || 60),
          'X-RateLimit-Remaining': '0',
        },
      }
    );
  }

  const hourlyBudget = await rateLimit.consumeStrictBudgetWithWindow(
    `${clientIdentifier}:password-hint-hour`,
    LIMITS.rateLimit.passwordHintRequestsPerHour,
    60 * 60
  );
  if (!hourlyBudget.allowed) {
    return new Response(
      JSON.stringify({
        message: `Rate limit exceeded. Try again in ${hourlyBudget.retryAfterSeconds || 3600} seconds.`,
        error: 'Too many requests',
        error_description: `Rate limit exceeded. Try again in ${hourlyBudget.retryAfterSeconds || 3600} seconds.`,
      }),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(hourlyBudget.retryAfterSeconds || 3600),
          'X-RateLimit-Remaining': '0',
        },
      }
    );
  }

  // SECURITY FIX [P4]: always return hasHint=false to prevent email
  // enumeration. Whether the account exists or has a hint is not
  // disclosed. deep1440: the former getUser() result was discarded;
  // the lookup only cost a D1 round trip, so it is gone.
  return jsonResponse({
    object: 'passwordHint',
    hasHint: false,
    masterPasswordHint: null,
  });
}

// GET /api/accounts/profile
export async function handleGetProfile(request: Request, env: Env, userId: string, currentUser?: User): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  // Router already loaded and verified this row; refetching it cost
  // a full remote-D1 round trip on every profile load.
  const user = currentUser && currentUser.id === userId ? currentUser : await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  const [twoFactorPasskeyCount, sendsCount] = await Promise.all([
    storage.countAccountPasskeyCredentialsByUserId(userId, 'twoFactor'),
    storage.countSends(userId).catch(() => 0),
  ]);
  const hasTwoFactorPasskey = twoFactorPasskeyCount > 0;
  // Sends are not part of a vault export: a user migrating by export
  // would silently lose them. Surface the count and an explicit
  // warning on the profile so clients can warn before export/migration
  // (the export itself is client-side). Extra fields are ignored by
  // official clients.
  return jsonResponse({
    ...buildProfileResponse(user, hasTwoFactorPasskey),
    sendsCount,
    sendsMigrationWarning: sendsCount > 0
      ? 'Sends are not included in vault exports. Recreate your Sends after migrating, or they will be lost.'
      : null,
  });
}

// PUT /api/accounts/profile
export async function handleUpdateProfile(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  if (user.status !== 'active') return errorResponse('Account is disabled', 403);

  let body: Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  // deep4080: an omitted hint preserves the stored one (a name-only
  // update used to silently clear it); either spelling counts, and
  // only an explicit string/null updates it — same rule as the
  // change-password path. A bounded string name is actually saved
  // instead of returning 200 with the old name.
  const hintPresent = body.masterPasswordHint !== undefined || body.MasterPasswordHint !== undefined;
  const rawHint = body.masterPasswordHint !== undefined ? body.masterPasswordHint : body.MasterPasswordHint;
  if (hintPresent && rawHint !== null && typeof rawHint !== 'string') {
    return errorResponse('Invalid JSON', 400);
  }
  const masterPasswordHint = hintPresent
    ? normalizeMasterPasswordHint(rawHint as string | null)
    : user.masterPasswordHint;
  if (masterPasswordHint && masterPasswordHint.length > 120) {
    return errorResponse('masterPasswordHint must be 120 characters or fewer', 400);
  }
  const namePresent = body.name !== undefined || body.Name !== undefined;
  const rawName = body.name !== undefined ? body.name : body.Name;
  if (namePresent && rawName !== null && typeof rawName !== 'string') {
    return errorResponse('Invalid JSON', 400);
  }
  const name = namePresent
    ? (typeof rawName === 'string' && rawName.trim() ? rawName.trim() : null)
    : user.name;
  if (name && name.length > 120) {
    return errorResponse('name must be 120 characters or fewer', 400);
  }

  const hintChanged = user.masterPasswordHint !== masterPasswordHint;
  const nameChanged = user.name !== name;
  // deep2280: no-op profile writes must not flood the audit log.
  if (hintChanged || nameChanged) {
  user.masterPasswordHint = masterPasswordHint;
  user.name = name;
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  // deep1080: profile is part of sync; bump revision so the cached
  // sync body cannot keep serving the old hint.
  await storage.updateRevisionDate(userId);
  // deep5040: session-only toggle (name/hint flip-flop) must not
  // flood the audit log unsampled.
  await safeWriteAuditEventSampled(env, {
    actorUserId: user.id,
    action: 'account.profile.update',
    category: 'security',
    level: 'info',
    targetType: 'user',
    targetId: user.id,
    metadata: {
      updatedMasterPasswordHint: hintChanged,
      updatedName: nameChanged,
      ...auditRequestMetadata(request),
    },
  }, `account.profile.update:${user.id}`);
  }

  const hasTwoFactorPasskey = await storage.countAccountPasskeyCredentialsByUserId(userId, 'twoFactor') > 0;
  return jsonResponse(buildProfileResponse(user, hasTwoFactorPasskey));
}

// PUT/POST /api/accounts/verify-devices
// New-device verification requires an email delivery channel which NodeWarden
// does not provide. This endpoint always rejects the request so clients receive
// clear feedback that the feature is unavailable rather than silently ignoring
// the user's preference.
export async function handleSetVerifyDevices(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  // Log the attempt for audit purposes, but do not change state.
  await safeWriteAuditEventSampled(env, {
    actorUserId: user.id,
    action: 'account.verify_devices.update.rejected',
    category: 'security',
    level: 'info',
    targetType: 'user',
    targetId: user.id,
    metadata: {
      reason: 'new-device verification is not supported (no email delivery channel)',
      ...auditRequestMetadata(request),
    },
  }, `verify-devices:${user.id}`);

  return errorResponse('New device verification is not available on this server. Enable TOTP or WebAuthn two-factor authentication instead.', 400);
}

// GET /api/accounts/keys
export async function handleGetKeys(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);

  if (!user) {
    return errorResponse('User not found', 404);
  }

  return jsonResponse(keysResponse(user));
}

/**
 * Invalidate every server-side wrapping of the pre-rotation key
 * material after a user-key / account-key-pair rotation:
 *  - trusted-device copies (devices.encrypted_user_key/public/private)
 *    wrap the old user key for device-trust unlock;
 *  - account-passkey PRF copies (encrypted user/private/direct and the
 *    ML-KEM blob) wrap the old user key for passkey unlock.
 * Leaving either behind means the "rotated" account still unlocks
 * with the old material through a side door — the rotation would be
 * cosmetic. The passkey credential itself stays (it still proves
 * possession for login/2FA); only its key wrappings are cleared, so
 * PRF unlock must be re-enrolled against the new key. Returns counts
 * for the audit event. The rotation itself has already committed when
 * this runs, so a clearing failure must not turn a completed rotation
 * into a 500 the client retries blindly; instead it is logged and
 * flagged in the audit event (`stale_wrapping_clear_failed`) so the
 * residue is visible and can be revoked manually.
 */
export async function clearStaleKeyWrappings(
  storage: StorageService,
  userId: string
): Promise<{ devicesCleared: number; passkeysCleared: number; residue: number }> {
  const devices = await storage.getDevicesByUserId(userId, LIMITS.pagination.maxPageSize + 1);
  const trustedIds = devices
    .filter((d) => d.encryptedUserKey || d.encryptedPublicKey || d.encryptedPrivateKey)
    .map((d) => d.deviceIdentifier);
  const devicesCleared = trustedIds.length ? await storage.clearDeviceKeys(userId, trustedIds) : 0;
  let passkeysCleared = 0;
  let passkeysExpected = 0;
  for (const credential of await storage.getAccountPasskeyCredentialsByUserId(userId, 'login')) {
    if (!credential.encryptedUserKey && !credential.encryptedPublicKey && !credential.encryptedPrivateKey &&
        !credential.encryptedDirectUserKey && !credential.mlkemEncryptedUserKey &&
        !credential.mlkemEncryptedPrivateKey && !credential.mlkemPublicKey) {
      continue;
    }
    passkeysExpected += 1;
    const cleared = await storage.updateAccountPasskeyEncryption(
      userId, credential.credentialId, null, null, null, null, null, null, null
    );
    if (cleared) passkeysCleared += 1;
  }
  // deep6000: partial clearing (no throw) used to be invisible —
  // counts were never compared with what should have cleared.
  // Residue = expected minus cleared on both surfaces; callers
  // flag it in the audit event like a thrown failure.
  const residue = Math.max(0, trustedIds.length - devicesCleared)
    + Math.max(0, passkeysExpected - passkeysCleared);
  return { devicesCleared, passkeysCleared, residue };
}

// POST /api/accounts/keys
export async function handleSetKeys(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);

  if (!user) {
    return errorResponse('User not found', 404);
  }

  let body: {
    masterPasswordHash?: string;
    key?: string;
    encryptedPrivateKey?: string;
    publicKey?: string;
    signatures?: unknown;
  };

  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  // deep840 A4: parameter validation runs before password/step-up so
  // a malformed request never burns a one-time code.
  const stepUpResult: TwoFactorStepUpResult = {};
  // Validate the whole rotation before mutating anything: a
  // half-rotated account (new private key with the old public key, or
  // vice versa) cannot decrypt or verify anything, so the key pair is
  // accepted only as a unit. Present-but-empty/non-string fields are
  // rejected instead of being silently ignored.
  for (const field of ['key', 'encryptedPrivateKey', 'publicKey'] as const) {
    const value = body[field];
    if (value !== undefined && (typeof value !== 'string' || !value.trim())) {
      return attachRotatedIfCurrent(errorResponse(`${field} must be a nonempty string`, 400), stepUpResult, user);
    }
  }
  if (body.key && !looksLikeWrappedUserKey(body.key)) {
    return attachRotatedIfCurrent(errorResponse('key is not a valid encrypted string', 400), stepUpResult, user);
  }
  // Same 16384 cap registration applies: a real wrapped RSA-4096
  // private key is ~3.2k chars; unbounded values only bloat storage.
  if (body.encryptedPrivateKey && (body.encryptedPrivateKey.length > 16384
    || !looksLikeXaesEncString(body.encryptedPrivateKey))) {
    return attachRotatedIfCurrent(errorResponse('encryptedPrivateKey is not a valid encrypted string', 400), stepUpResult, user);
  }
  // deep25440 G4: a NEW public key gets the same SPKI probe +
  // modulus check as registration; re-sending the stored key
  // unchanged (signature completion) is not re-judged.
  if (body.publicKey && body.publicKey !== user.publicKey
    && !await isValidRsaPublicKeySpki(body.publicKey)) {
    return attachRotatedIfCurrent(errorResponse('publicKey is not a valid base64 public key', 400), stepUpResult, user);
  }
  const hasPrivateKey = body.encryptedPrivateKey !== undefined;
  const hasPublicKey = body.publicKey !== undefined;
  if (hasPrivateKey !== hasPublicKey) {
    return attachRotatedIfCurrent(errorResponse(
      'encryptedPrivateKey and publicKey must be provided together', 400
    ), stepUpResult, user);
  }

  // Account signatures bind the account key pair (signedPublicKey) and
  // the signing key wrapped under the user key. Two shapes are valid:
  //  (a) one-time completion: signatures for the *existing* pair, no
  //      key material changes (the original enrollment path);
  //  (b) atomic rotation: a brand-new pair (and optionally a new
  //      wrapped user key) together with fresh signatures over that
  //      new pair, replacing any existing signatures in the same
  //      write. Without (b) a signed account could never rotate its
  //      key pair at all — the binding that protects the pair also
  //      froze it forever, including after a suspected compromise.
  // What stays refused is the mix: changing the pair (or the wrapped
  // user key the signing key is wrapped under) while keeping the old
  // signatures, which would leave signatures vouching for material
  // they never signed.
  const pairChanged =
    (body.publicKey !== undefined && body.publicKey !== user.publicKey) ||
    (body.encryptedPrivateKey !== undefined && body.encryptedPrivateKey !== user.privateKey);
  const wrappedKeyChanged = body.key !== undefined && body.key !== user.key;
  let nextAccountSignatures = user.accountSignatures;
  if (body.signatures !== undefined) {
    const signatures = readAccountSignatures(body.signatures);
    const completingExistingPair =
      !pairChanged && !wrappedKeyChanged &&
      !!user.privateKey?.startsWith('7.') && !!user.publicKey &&
      body.encryptedPrivateKey === user.privateKey && body.publicKey === user.publicKey;
    const rotatingWithFreshSignatures =
      pairChanged &&
      !!body.encryptedPrivateKey?.startsWith('7.') && !!body.publicKey &&
      signatures !== null &&
      JSON.stringify(signatures) !== JSON.stringify(user.accountSignatures ?? null);
    if (!signatures || (!completingExistingPair && !rotatingWithFreshSignatures)) {
      return attachRotatedIfCurrent(errorResponse('Invalid account signature enrollment', 400), stepUpResult, user);
    }
    if (completingExistingPair && user.accountSignatures) {
      return attachRotatedIfCurrent(errorResponse('Account signatures already exist', 409), stepUpResult, user);
    }
    nextAccountSignatures = signatures;
  } else if (user.accountSignatures && (pairChanged || wrappedKeyChanged)) {
    return attachRotatedIfCurrent(errorResponse(
      'Cannot replace a signed key pair or wrapped user key without fresh account signatures', 400
    ), stepUpResult, user);
  }

  // Require password verification before allowing key replacement.
  if (!body.masterPasswordHash) {
    return errorResponse('masterPasswordHash is required', 400);
  }
  const passwordValid = await auth.verifyPassword(body.masterPasswordHash, user.masterPasswordHash, user.email, user.id);
  if (!passwordValid) {
    return errorResponse('Invalid password', 400);
  }
  // Replacing the wrapped user key / account key pair is as sensitive
  // as factor management: with a second factor enrolled, the master
  // password alone must not be enough (garbage keys lock the vault).
  // deep3000: a byte-identical re-submission changes nothing and must
  // not burn a one-time step-up proof.
  const setKeysNoChange = !pairChanged && !wrappedKeyChanged
    && (body.signatures === undefined
      || JSON.stringify(nextAccountSignatures ?? null) === JSON.stringify(user.accountSignatures ?? null));
  if (!setKeysNoChange
    && !await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  const nextKey = body.key ?? user.key;
  const nextPrivateKey = body.encryptedPrivateKey ?? user.privateKey;
  const nextPublicKey = body.publicKey ?? user.publicKey;
  const keyMaterialChanged =
    nextKey !== user.key || nextPrivateKey !== user.privateKey || nextPublicKey !== user.publicKey;

  user.key = nextKey;
  user.privateKey = nextPrivateKey;
  user.publicKey = nextPublicKey;
  user.accountSignatures = nextAccountSignatures;
  if (keyMaterialChanged) {
    // A key rotation must not leave pre-rotation sessions alive: they
    // hold tokens minted against the old wrapped key. Rotate the
    // security stamp in the same CAS-guarded saveUser write (a
    // concurrent account change aborts the whole rotation with 409
    // instead of half-applying), then clear refresh/trusted tokens
    // below, mirroring a password change. Signature enrollment alone
    // changes no key material and keeps sessions.
    user.securityStamp = generateUUID();
    user.apiKey = null;
  }
  user.updatedAt = new Date().toISOString();

  await storage.saveUser(user);
  let staleWrappings = { devicesCleared: 0, passkeysCleared: 0, residue: 0 };
  let staleWrappingClearFailed = false;
  if (keyMaterialChanged) {
    await storage.deleteRefreshTokensByUserId(user.id);
    await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
    // Old wrappings of the previous user key (trusted devices, passkey
    // PRF) must not survive the rotation; see clearStaleKeyWrappings.
    try {
      staleWrappings = await clearStaleKeyWrappings(storage, user.id);
      if (staleWrappings.residue > 0) staleWrappingClearFailed = true;
      // The recorded user-key id describes the old key material.
      await storage.clearUserKeyId(user.id);
    } catch (error) {
      staleWrappingClearFailed = true;
      console.error('Failed to clear stale key wrappings after rotation:', error);
    }
    notifyUserLogout(env, user.id);
  }
  // Wrapped-key material rides the sync payload; any key change must
  // advance the revision (not only signature enrollment) so other
  // clients pick up the new keys instead of syncing against stale ones.
  if (body.key || body.encryptedPrivateKey || body.publicKey || body.signatures !== undefined) {
    const revisionDate = await storage.updateRevisionDate(userId);
    notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  }
  const keysAudit = {
    actorUserId: user.id,
    action: 'account.keys.update',
    category: 'security' as const,
    level: 'security' as const,
    targetType: 'user',
    targetId: user.id,
    metadata: {
      updatedKey: !!body.key,
      updatedPrivateKey: !!body.encryptedPrivateKey,
      updatedPublicKey: !!body.publicKey,
      sessionsRevoked: keyMaterialChanged,
      count: staleWrappings.devicesCleared + staleWrappings.passkeysCleared,
      ...(staleWrappingClearFailed ? { reason: 'stale_wrapping_clear_failed' } : {}),
      ...auditRequestMetadata(request),
    },
  };
  // deep15840: a byte-identical re-submission changes nothing;
  // sample its audit so repeats cannot flood the log. A real
  // rotation / signature enrollment stays unsampled.
  if (setKeysNoChange) {
    await safeWriteAuditEventSampled(env, keysAudit, `account.keys.update:${user.id}`);
  } else {
    await writeAuditEvent(storage, keysAudit);
  }

  return attachRotatedIfCurrent(jsonResponse(keysResponse(user)), stepUpResult, user);
}

// POST/PUT /api/accounts/password
export async function handleChangePassword(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: {
    masterPasswordHash?: string;
    currentPasswordHash?: string;
    newMasterPasswordHash?: string;
    masterPasswordHint?: string | null;
    key?: string;
    newKey?: string;
    encryptedPrivateKey?: string;
    newEncryptedPrivateKey?: string;
    publicKey?: string;
    newPublicKey?: string;
    kdf?: number;
    kdfIterations?: number;
    kdfMemory?: number;
    kdfParallelism?: number;
    authenticationData?: Record<string, unknown>;
    unlockData?: Record<string, unknown>;
  };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  const currentHash = body.currentPasswordHash || body.masterPasswordHash;
  if (!currentHash) return errorResponse('Current password hash is required', 400);
  const valid = await auth.verifyPassword(currentHash, user.masterPasswordHash, user.email, user.id);
  if (!valid) return errorResponse('Invalid password', 400);
  // deep840 A4: all parameter validation below runs before step-up.
  const stepUpResult: TwoFactorStepUpResult = {};
  const kdfError = validateKdfConfig(user);
  if (kdfError) return attachRotatedIfCurrent(errorResponse(kdfError, 400), stepUpResult, user);

  const hasAuthenticationData = isRecord(body.authenticationData);
  const hasUnlockData = isRecord(body.unlockData);
  if (hasAuthenticationData !== hasUnlockData) {
    return attachRotatedIfCurrent(errorResponse('authenticationData and unlockData must be provided together', 400), stepUpResult, user);
  }

  const legacyMasterPasswordHash = typeof body.newMasterPasswordHash === 'string'
    ? body.newMasterPasswordHash.trim()
    : '';
  const legacyKey = typeof body.newKey === 'string' && body.newKey.trim()
    ? body.newKey.trim()
    : typeof body.key === 'string'
      ? body.key.trim()
      : '';
  let newMasterPasswordHash: string;
  let nextKey: string;

  if (hasAuthenticationData && hasUnlockData) {
    newMasterPasswordHash = readNestedString(body, ['authenticationData', 'masterPasswordAuthenticationHash']).trim();
    nextKey = readNestedString(body, ['unlockData', 'masterKeyWrappedUserKey']).trim();
    if (!newMasterPasswordHash || !nextKey) {
      return attachRotatedIfCurrent(errorResponse('authenticationData and unlockData are incomplete', 400), stepUpResult, user);
    }

    const authKdf = readNestedNumber(body, ['authenticationData', 'kdf', 'kdfType']);
    const authIterations = readNestedNumber(body, ['authenticationData', 'kdf', 'iterations']);
    const authMemory = readNestedNumber(body, ['authenticationData', 'kdf', 'memory']);
    const authParallelism = readNestedNumber(body, ['authenticationData', 'kdf', 'parallelism']);
    const unlockKdf = readNestedNumber(body, ['unlockData', 'kdf', 'kdfType']);
    const unlockIterations = readNestedNumber(body, ['unlockData', 'kdf', 'iterations']);
    const unlockMemory = readNestedNumber(body, ['unlockData', 'kdf', 'memory']);
    const unlockParallelism = readNestedNumber(body, ['unlockData', 'kdf', 'parallelism']);
    const authSalt = readNestedString(body, ['authenticationData', 'salt']);
    const unlockSalt = readNestedString(body, ['unlockData', 'salt']);
    const expectedSalt = user.email.trim().toLowerCase();

    if (authKdf === undefined || authIterations === undefined || unlockKdf === undefined || unlockIterations === undefined) {
      return attachRotatedIfCurrent(errorResponse('authenticationData and unlockData must include KDF settings', 400), stepUpResult, user);
    }
    if (
      authKdf !== unlockKdf ||
      authIterations !== unlockIterations ||
      authMemory !== unlockMemory ||
      authParallelism !== unlockParallelism
    ) {
      return attachRotatedIfCurrent(errorResponse('authenticationData and unlockData must use the same KDF settings', 400), stepUpResult, user);
    }
    if (!authSalt || authSalt !== unlockSalt || authSalt !== expectedSalt) {
      return attachRotatedIfCurrent(errorResponse('Invalid master password salt', 400), stepUpResult, user);
    }
    if (
      authKdf !== user.kdfType ||
      authIterations !== user.kdfIterations ||
      (authKdf === 1 && (authMemory !== user.kdfMemory || authParallelism !== user.kdfParallelism))
    ) {
      return attachRotatedIfCurrent(errorResponse('KDF settings cannot be changed with the password endpoint', 400), stepUpResult, user);
    }
  } else {
    if (!legacyMasterPasswordHash || !legacyKey) {
      return attachRotatedIfCurrent(errorResponse('newMasterPasswordHash and key must be provided together', 400), stepUpResult, user);
    }
    newMasterPasswordHash = legacyMasterPasswordHash;
    nextKey = legacyKey;
  }

  const rawNextPrivateKey: unknown = body.newEncryptedPrivateKey || body.encryptedPrivateKey;
  const rawNextPublicKey: unknown = body.newPublicKey || body.publicKey;
  // A numeric key would coerce through the base64 regex below while
  // its undefined length slips past the length bounds; only strings
  // may rotate the pair.
  if ((rawNextPrivateKey && typeof rawNextPrivateKey !== 'string')
    || (rawNextPublicKey && typeof rawNextPublicKey !== 'string')) {
    return attachRotatedIfCurrent(errorResponse('encryptedPrivateKey and publicKey must be strings', 400), stepUpResult, user);
  }
  const nextPrivateKey = typeof rawNextPrivateKey === 'string' ? rawNextPrivateKey : undefined;
  const nextPublicKey = typeof rawNextPublicKey === 'string' ? rawNextPublicKey : undefined;
  // Same rule as POST /api/accounts/keys: a signed account may rotate
  // its pair only together with fresh signatures over the new pair;
  // swapping the pair (or re-wrapping under a new user key) while
  // keeping the old signatures is refused. A plain password change
  // re-wraps the *same* user key, so signatures stay valid and no
  // fresh set is needed.
  const passwordSignatures = (body as Record<string, unknown>).signatures !== undefined
    ? readAccountSignatures((body as Record<string, unknown>).signatures)
    : undefined;
  const pairChanged =
    (!!nextPublicKey && nextPublicKey !== user.publicKey) ||
    (!!nextPrivateKey && nextPrivateKey !== user.privateKey);
  if (passwordSignatures === null) {
    return attachRotatedIfCurrent(errorResponse('Invalid account signatures', 400), stepUpResult, user);
  }
  if (user.accountSignatures && pairChanged && !passwordSignatures) {
    return attachRotatedIfCurrent(errorResponse(
      'Cannot replace a signed key pair without fresh account signatures', 400
    ), stepUpResult, user);
  }
  if (passwordSignatures && !pairChanged) {
    return attachRotatedIfCurrent(errorResponse(
      'Account signatures must accompany a key pair rotation on this endpoint', 400
    ), stepUpResult, user);
  }
  // deep3000: a rotation must carry FRESH signatures, not a replay of
  // the stored set (same rule as POST /api/accounts/keys).
  if (passwordSignatures
    && JSON.stringify(passwordSignatures) === JSON.stringify(user.accountSignatures ?? null)) {
    return attachRotatedIfCurrent(errorResponse(
      'Account signatures must differ from the existing signatures on key pair rotation', 400
    ), stepUpResult, user);
  }
  if (!looksLikeWrappedUserKey(nextKey)) {
    return attachRotatedIfCurrent(errorResponse('new key is not a valid encrypted string', 400), stepUpResult, user);
  }
  if (nextPrivateKey && (nextPrivateKey.length > 16384 || !looksLikeXaesEncString(nextPrivateKey))) {
    return attachRotatedIfCurrent(errorResponse('new encryptedPrivateKey is not a valid encrypted string', 400), stepUpResult, user);
  }
  // deep840 A5: key pair only as a unit, publicKey format checked
  // (same rule as POST /api/accounts/keys).
  if (!!nextPrivateKey !== !!nextPublicKey) {
    return attachRotatedIfCurrent(errorResponse(
      'encryptedPrivateKey and publicKey must be provided together', 400
    ), stepUpResult, user);
  }
  // deep25440 G4: same SPKI probe for a rotated-in key; the stored
  // key re-sent unchanged is not re-judged.
  if (nextPublicKey && nextPublicKey !== user.publicKey
    && !await isValidRsaPublicKeySpki(nextPublicKey)) {
    return attachRotatedIfCurrent(errorResponse('publicKey is not a valid base64 public key', 400), stepUpResult, user);
  }

  if (
    (typeof body.kdf === 'number' && body.kdf !== user.kdfType) ||
    (typeof body.kdfIterations === 'number' && body.kdfIterations !== user.kdfIterations) ||
    (typeof body.kdfMemory === 'number' && body.kdfMemory !== user.kdfMemory) ||
    (typeof body.kdfParallelism === 'number' && body.kdfParallelism !== user.kdfParallelism)
  ) {
    return attachRotatedIfCurrent(errorResponse('KDF settings cannot be changed with the password endpoint', 400), stepUpResult, user);
  }
  const shouldUpdateHint = typeof body.masterPasswordHint === 'string' || body.masterPasswordHint === null;
  const nextMasterPasswordHint = shouldUpdateHint ? normalizeMasterPasswordHint(body.masterPasswordHint) : undefined;
  if (nextMasterPasswordHint && nextMasterPasswordHint.length > 120) {
    return attachRotatedIfCurrent(errorResponse('masterPasswordHint must be 120 characters or fewer', 400), stepUpResult, user);
  }

  // deep1440: same canonical 44-char base64 shape as registration.
  if (!/^[A-Za-z0-9+/]{43}=$/.test(newMasterPasswordHash) || !isCanonicalBase64(newMasterPasswordHash)) {
    return attachRotatedIfCurrent(errorResponse('newMasterPasswordHash is not a valid client hash', 400), stepUpResult, user);
  }

  // Changing the master password rotates the security stamp and clears
  // every session: with a second factor enrolled, require proof of it
  // so a leaked password hash + session cannot lock the owner out.
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  user.masterPasswordHash = await auth.hashPasswordServer(newMasterPasswordHash);
  user.key = nextKey;
  if (nextPrivateKey) user.privateKey = nextPrivateKey;
  if (nextPublicKey) user.publicKey = nextPublicKey;
  if (passwordSignatures) user.accountSignatures = passwordSignatures;
  if (shouldUpdateHint) {
    user.masterPasswordHint = nextMasterPasswordHint ?? null;
  }
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
  let staleWrappingClearFailed = false;
  if (pairChanged) {
    // Pair rotation through the password endpoint invalidates the
    // same stale wrappings as POST /api/accounts/keys.
    try {
      const cleared = await clearStaleKeyWrappings(storage, user.id);
      // deep6000: same audit visibility as the keys endpoint;
      // this path used to swallow partial/total clear failure
      // into console.error only (zero-log deployment: invisible).
      if (cleared.residue > 0) staleWrappingClearFailed = true;
      await storage.clearUserKeyId(user.id);
    } catch (error) {
      staleWrappingClearFailed = true;
      console.error('Failed to clear stale key wrappings after password-endpoint rotation:', error);
    }
  }
  // closeout3: a pair/signatures rotation through the password
  // endpoint changes account key material other clients sync; bump
  // the revision like POST /api/accounts/keys does, or a rotation
  // snapshot taken before it could commit over the new pair.
  if (pairChanged || passwordSignatures) {
    await storage.updateRevisionDate(user.id).catch(() => undefined);
  }
  notifyUserLogout(env, user.id);
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'user.password.change',
    targetType: 'user',
    targetId: user.id,
    category: 'security',
    level: 'security',
    metadata: {
      email: user.email,
      ...(staleWrappingClearFailed ? { reason: 'stale_wrapping_clear_failed' } : {}),
      ...auditRequestMetadata(request),
    },
  });

  return attachRotatedIfCurrent(new Response(null, { status: 200 }), stepUpResult, user);
}

// GET /api/accounts/totp
export async function handleGetTotpStatus(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  return jsonResponse({
    enabled: isTotpEnabled(user.totpSecret),
    object: 'twoFactor',
  });
}

function twoFactorProviderResponse(type: number, enabled: boolean): Record<string, unknown> {
  return {
    Enabled: enabled,
    Type: type,
    Object: 'twoFactorProvider',
  };
}

function twoFactorAuthenticatorResponse(
  enabled: boolean,
  key: string,
  userVerificationToken?: string
): Record<string, unknown> {
  return {
    Enabled: enabled,
    Key: key,
    UserVerificationToken: userVerificationToken ?? null,
    Object: 'twoFactorAuthenticator',
  };
}

function yubiKeyResponse(user: User): Record<string, unknown> {
  return {
    Enabled: isYubiKeyEnabled(user),
    Key1: user.yubikeyKey1,
    Key2: user.yubikeyKey2,
    Key3: user.yubikeyKey3,
    Key4: user.yubikeyKey4,
    Key5: user.yubikeyKey5,
    Nfc: !!user.yubikeyNfc,
    Object: 'twoFactorYubiKey',
  };
}

// New-device verification requires an email delivery channel to send OTP
// challenges to unknown devices. NodeWarden does not integrate with an email
// provider, so this feature is intentionally unavailable. The settings
// response always reports disabled regardless of any legacy DB value.
function deviceVerificationSettingsResponse(_user: User): Record<string, unknown> {
  return {
    Enabled: false,
    enabled: false,
    VerifyDevices: false,
    verifyDevices: false,
    Object: 'deviceVerificationSettings',
    object: 'deviceVerificationSettings',
  };
}

async function yubiKeySettingsResponse(storage: StorageService, env: Env, user: User, options: { includeSecretKey?: boolean; omitKeySlots?: boolean } = {}): Promise<Record<string, unknown>> {
  void storage;
  const credentials = await getYubicoCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const canManageCredentials = user.role === 'admin' && user.status === 'active';
  return {
    // deep43440 A1: the identical-resubmit short-circuit runs
    // without step-up proof, so it confirms state only — the
    // Key1..Key5 slot public ids stay undisclosed there (the
    // step-up-proven read still returns them).
    ...(options.omitKeySlots
      ? { Enabled: isYubiKeyEnabled(user), Nfc: !!user.yubikeyNfc, Object: 'twoFactorYubiKey' }
      : yubiKeyResponse(user)),
    YubicoConfigured: !!credentials?.clientId,
    YubicoCanManage: canManageCredentials,
    ...(canManageCredentials && options.includeSecretKey !== false
      ? {
          YubicoClientId: credentials?.clientId ?? '',
          // deep3240/deep19440: the identical-resubmit short-circuit
          // below runs without step-up proof, so it must not
          // re-disclose the Yubico client id or secret key; only
          // step-up-proven paths include them.
          YubicoSecretKey: credentials?.secretKey ?? '',
        }
      : {}),
  };
}

// GET /api/two-factor
export async function handleGetTwoFactorProviders(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  const data = [];
  if (isTotpEnabled(user.totpSecret)) data.push(twoFactorProviderResponse(TWO_FACTOR_PROVIDER_AUTHENTICATOR, true));
  if (isYubiKeyEnabled(user)) data.push(twoFactorProviderResponse(TWO_FACTOR_PROVIDER_YUBIKEY, true));
  const webAuthnCredentials = await storage.getAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
  if (webAuthnCredentials.length > 0) data.push(twoFactorProviderResponse(TWO_FACTOR_PROVIDER_WEBAUTHN, true));

  return jsonResponse({
    Data: data,
    ContinuationToken: null,
    Object: 'list',
  });
}

// POST /api/two-factor/get-authenticator
export async function handleGetTwoFactorAuthenticator(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  // deep3480: disclosing factor secrets leaves an audit trace
  // (action only, never the secret value). deep15840: with no
  // authenticator enrolled the response carries a fresh random
  // secret, not a stored one — sample that case so repeats cannot
  // flood the log; disclosing the enrolled secret stays unsampled.
  const authenticatorAudit = {
    actorUserId: userId, action: 'two_factor.authenticator.disclose', category: 'security' as const,
    level: 'security' as const, targetType: 'user', targetId: userId,
    metadata: { ...auditRequestMetadata(request) },
  };
  if (isTotpEnabled(user.totpSecret)) {
    await writeAuditEvent(storage, authenticatorAudit);
  } else {
    await safeWriteAuditEventSampled(env, authenticatorAudit,
      `two_factor.authenticator.disclose:${userId}`);
  }
  const key = normalizeStoredTotpSecret(user.totpSecret) || randomBase32Secret();
  const userVerificationToken = await createTotpUserVerificationToken(env, user, key);
  return attachRotatedIfCurrent(jsonResponse({
    ...twoFactorAuthenticatorResponse(isTotpEnabled(user.totpSecret), key, userVerificationToken),
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// POST /api/two-factor/get-yubikey
export async function handleGetTwoFactorYubiKey(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  // The response carries the Yubico clientId/secretKey for admins, so it
  // takes the same step-up bar as the rest of factor management.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  // deep15840: same rule as the authenticator disclose — sample
  // only when nothing real is disclosed (no YubiKey enrolled and
  // no admin Yubico credentials in the response).
  const yubikeyAudit = {
    actorUserId: userId, action: 'two_factor.yubikey.disclose', category: 'security' as const,
    level: 'security' as const, targetType: 'user', targetId: userId,
    metadata: { ...auditRequestMetadata(request) },
  };
  if (isYubiKeyEnabled(user) || (user.role === 'admin' && user.status === 'active')) {
    await writeAuditEvent(storage, yubikeyAudit);
  } else {
    await safeWriteAuditEventSampled(env, yubikeyAudit,
      `two_factor.yubikey.disclose:${userId}`);
  }
  return attachRotatedIfCurrent(jsonResponse({
    ...await yubiKeySettingsResponse(storage, env, user),
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// POST /api/two-factor/get-device-verification-settings
export async function handleGetDeviceVerificationSettings(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  return jsonResponse(deviceVerificationSettingsResponse(user));
}

// PUT/POST /api/two-factor/device-verification-settings
// New-device verification is not supported (no email delivery channel).
// Reject any attempt to enable it; always return disabled state.
export async function handlePutDeviceVerificationSettings(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const rawEnabled = body.enabled ?? body.Enabled ?? body.verifyDevices ?? body.VerifyDevices;

  // Log the attempt for audit purposes — never change state.
  await safeWriteAuditEventSampled(env, {
    actorUserId: user.id,
    action: 'account.verify_devices.update.rejected',
    category: 'security',
    level: 'info',
    targetType: 'user',
    targetId: user.id,
    metadata: {
      requested: rawEnabled,
      reason: 'new-device verification is not supported (no email delivery channel)',
      source: 'two-factor.device-verification-settings',
      ...auditRequestMetadata(request),
    },
  }, `verify-devices:${user.id}`);

  if (rawEnabled === true) {
    return errorResponse('New device verification is not available on this server. Enable TOTP or WebAuthn two-factor authentication instead.', 400);
  }

  // Setting to false is the only supported state — return it.
  return jsonResponse(deviceVerificationSettingsResponse(user));
}

// PUT/POST /api/two-factor/authenticator
// No step-up check here: userVerificationToken is only issued by
// handleGetTwoFactorAuthenticator after master-password + step-up
// verification, and it is bound to this key, user and security stamp.
export async function handlePutTwoFactorAuthenticator(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const key = normalizeTotpSecret(readBodyString(body, ['key', 'Key']));
  const token = readBodyString(body, ['token', 'Token']).trim();
  const userVerificationToken = readBodyString(body, ['userVerificationToken', 'UserVerificationToken']);
  if (!key || !token || !userVerificationToken) {
    return errorResponse('Key, token and userVerificationToken are required', 400);
  }
  if (!await verifyTotpUserVerificationToken(env, user, key, userVerificationToken)) {
    return errorResponse('User verification failed.', 400);
  }
  if (!isTotpSecretStrongEnough(key)) return errorResponse('Invalid TOTP secret: at least 16 base32 characters (80 bits) are required', 400);
  // deep3120: re-submitting the already-enrolled secret while a
  // recovery code exists changes nothing — do not consume the
  // token counter, rotate the stamp or log every device out.
  // (No recovery code yet: fall through so one is minted.)
  if (isTotpEnabled(user.totpSecret)
    && normalizeStoredTotpSecret(user.totpSecret) === key
    && user.totpRecoveryCode) {
    // deep3240: the no-op path still verifies a guessable code, so it
    // draws on the step-up budget like the same-secret exemption in
    // handleSetTotpStatus (refunded on success).
    const budget = await reserveStepUpProofBudget(env, user.id);
    if (budget && !budget.allowed) return errorResponse('Invalid token.', 400);
    if (await findMatchingTotpCounter(key, token) == null) {
      return errorResponse('Invalid token.', 400);
    }
    if (budget) await budget.refund();
    return jsonResponse(twoFactorAuthenticatorResponse(true, key));
  }
  // deep4080: the enrollment code guess draws on the step-up budget
  // like the no-op path above (refunded on success); the UVT alone
  // must not allow unbudgeted guessing within its lifetime.
  const enrollBudget = await reserveStepUpProofBudget(env, user.id);
  if (enrollBudget && !enrollBudget.allowed) return errorResponse('Invalid token.', 400);
  const matchedCounter = await findMatchingTotpCounter(key, token);
  if (matchedCounter == null || !await storage.consumeTotpLoginCounter(user.id, matchedCounter)) {
    return errorResponse('Invalid token.', 400);
  }
  if (enrollBudget) await enrollBudget.refund();

  const hadFactorBefore = await hasAnyTwoFactor(storage, user);
  user.totpSecret = key;
  user.securityStamp = generateUUID();
  user.apiKey = null;
  const mintedRecoveryCode = mintRecoveryCodeForEnable(user, hadFactorBefore);
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  // Record the minted code once persisted (like account-passkeys):
  // a later delete/audit failure must not lose it to a generic 500.
  if (mintedRecoveryCode && user.totpRecoveryCode) recordMintedRecoveryCode(user.totpRecoveryCode);
  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
  notifyUserLogout(env, user.id);
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'account.totp.enable',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: auditRequestMetadata(request),
  });

  return jsonResponse({
    ...twoFactorAuthenticatorResponse(true, key),
    ...(mintedRecoveryCode ? { recoveryCode: user.totpRecoveryCode } : {}),
  });
}

// PUT/POST /api/two-factor/yubikey
export async function handlePutTwoFactorYubiKey(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // deep3000: OTP shape validation runs before password/step-up, so a
  // malformed key never burns a one-time proof. Duplicate public ids
  // collapse to their first slot (the same key listed twice is one
  // factor, not two).
  const keys = [
    readBodyString(body, ['key1', 'Key1']),
    readBodyString(body, ['key2', 'Key2']),
    readBodyString(body, ['key3', 'Key3']),
    readBodyString(body, ['key4', 'Key4']),
    readBodyString(body, ['key5', 'Key5']),
  ];
  const seenPublicIds = new Set<string>();
  for (let i = 0; i < keys.length; i += 1) {
    const trimmed = keys[i].trim();
    if (!trimmed) continue;
    const publicId = yubiKeyPublicIdFromOtp(trimmed);
    if (!publicId) return errorResponse('Invalid YubiKey OTP.', 400);
    if (seenPublicIds.has(publicId)) keys[i] = '';
    else seenPublicIds.add(publicId);
  }
  if (!seenPublicIds.size) {
    return errorResponse('At least one YubiKey OTP is required.', 400);
  }
  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  // deep3120: re-submitting the identical key slots + NFC flag
  // while a recovery code exists changes nothing — skip step-up
  // (no one-time code burned), OTP re-validation, stamp rotation
  // and the forced logout. Slot order still matters (a reorder is
  // a real change and takes the full path).
  const submittedPublicIds = keys.map((key) => {
    const trimmed = key.trim();
    return trimmed ? yubiKeyPublicIdFromOtp(trimmed) : null;
  });
  const submittedNfc = [body.nfc, body.Nfc].some(
    (value) => value === true || value === 1
      || (typeof value === 'string' && ['true', '1'].includes(value.trim().toLowerCase()))
  );
  const storedPublicIds = [user.yubikeyKey1, user.yubikeyKey2, user.yubikeyKey3, user.yubikeyKey4, user.yubikeyKey5];
  if (user.totpRecoveryCode
    && submittedNfc === !!user.yubikeyNfc
    && submittedPublicIds.every((publicId, index) => publicId === (storedPublicIds[index] ?? null))) {
    return jsonResponse(await yubiKeySettingsResponse(storage, env, user, { includeSecretKey: false, omitKeySlots: true }));
  }
  // deep3600: pure local checks before step-up, so a doomed
  // registration never burns a one-time proof — a public-id-only
  // value for a key that is not already registered, and the
  // admin-only Yubico-credentials bootstrap. Online OTP
  // verification stays after step-up; the post-proof checks in
  // the loop below remain authoritative for races.
  const registeredPublicIds = userYubiKeyPublicIds(user);
  let needsYubicoCredentials = false;
  for (const key of keys) {
    const trimmed = key.trim();
    if (!trimmed) continue;
    if (isYubiKeyPublicId(trimmed)) {
      if (!registeredPublicIds.includes(yubiKeyPublicIdFromOtp(trimmed)!)) {
        return errorResponse('A full YubiKey OTP is required to register a new key.', 400);
      }
    } else {
      needsYubicoCredentials = true;
    }
  }
  if (needsYubicoCredentials && user.role !== 'admin'
    && !await getYubicoCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY)) {
    return errorResponse('An administrator must configure Yubico validation credentials.', 403);
  }
  // Replacing the whole YubiKey set (or first-enabling it while another
  // factor exists) needs proof of the existing factor, not just the
  // master password. First enable with no factor is not blocked.
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }
  const hadFactorBefore = await hasAnyTwoFactor(storage, user);
  // Step-up may have consumed and rotated the recovery code; every error
  // return below must surface the replacement (attachRotatedIfCurrent) or
  // a validation failure would silently destroy the user's recovery path.

  const publicIds: Array<string | null> = [];
  let credentials = await getYubicoCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  let apiKeyBootstrapOtpIndex: number | null = null;
  for (const key of keys) {
    const trimmed = key.trim();
    if (!trimmed) {
      publicIds.push(null);
      continue;
    }
    const publicId = yubiKeyPublicIdFromOtp(trimmed);
    if (!publicId) return attachRotatedIfCurrent(errorResponse('Invalid YubiKey OTP.', 400), stepUpResult, user);
    if (isYubiKeyPublicId(trimmed)) {
      if (!userYubiKeyPublicIds(user).includes(publicId)) {
        return attachRotatedIfCurrent(errorResponse('A full YubiKey OTP is required to register a new key.', 400), stepUpResult, user);
      }
      publicIds.push(publicId);
      continue;
    }
    if (!credentials) {
      if (user.role !== 'admin') return attachRotatedIfCurrent(errorResponse('An administrator must configure Yubico validation credentials.', 403), stepUpResult, user);
      const initialized = await initializeYubicoCredentialsOnce(env.DB, user.email, trimmed, env.ACCOUNT_ENCRYPTION_KEY);
      if (!initialized) return attachRotatedIfCurrent(errorResponse('Unable to initialize Yubico validation credentials.', 400), stepUpResult, user);
      credentials = initialized.credentials;
      if (initialized.created) apiKeyBootstrapOtpIndex = publicIds.length;
    }
    if (apiKeyBootstrapOtpIndex !== publicIds.length && !await verifyYubicoOtp(env, trimmed, credentials)) {
      return attachRotatedIfCurrent(errorResponse('Invalid YubiKey OTP.', 400), stepUpResult, user);
    }
    publicIds.push(publicId);
  }
  if (!publicIds.some(Boolean)) return attachRotatedIfCurrent(errorResponse('At least one YubiKey OTP is required.', 400), stepUpResult, user);
  // deep5040: actor freshness re-check after proof + online OTP
  // verification, before the write; adopt the fresh row so a
  // recovery code rotated during step-up is not resurrected stale.
  const freshYubiActor = await freshActorAfterProof(storage, user);
  if (!freshYubiActor) return attachRotatedIfCurrent(errorResponse('Account changed during verification; retry', 409), stepUpResult, user);
  Object.assign(user, freshYubiActor);

  user.yubikeyKey1 = publicIds[0] ?? null;
  user.yubikeyKey2 = publicIds[1] ?? null;
  user.yubikeyKey3 = publicIds[2] ?? null;
  user.yubikeyKey4 = publicIds[3] ?? null;
  user.yubikeyKey5 = publicIds[4] ?? null;
  // deep1800: strict boolean — the string "false" must not enable NFC.
  user.yubikeyNfc = [body.nfc, body.Nfc].some(
    (value) => value === true || value === 1
      || (typeof value === 'string' && ['true', '1'].includes(value.trim().toLowerCase()))
  );
  user.securityStamp = generateUUID();
  user.apiKey = null;
  const mintedRecoveryCode = mintRecoveryCodeForEnable(user, hadFactorBefore);
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  // Record the minted code once persisted (like account-passkeys):
  // a later delete/audit failure must not lose it to a generic 500.
  if (mintedRecoveryCode && user.totpRecoveryCode) recordMintedRecoveryCode(user.totpRecoveryCode);
  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
  notifyUserLogout(env, user.id);
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'account.yubikey.enable',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: auditRequestMetadata(request),
  });

  return attachRotatedIfCurrent(jsonResponse({
    ...await yubiKeySettingsResponse(storage, env, user),
    ...(mintedRecoveryCode ? { recoveryCode: user.totpRecoveryCode } : {}),
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// Replacing the system Yubico validation credentials is a
// factor-trust change like every other credential replacement in
// this family: rotate the actor's security stamp (CAS save first,
// so a write conflict leaves the old credentials in place), clear
// the API key, then swap the credentials and revoke refresh +
// trusted-device tokens. It was the one exception — sessions
// minted under the old validation trust survived the swap.
async function replaceYubicoCredentialsRevokingSessions(
  env: Env,
  storage: StorageService,
  user: User,
  credentials: { clientId: string; secretKey: string }
): Promise<void> {
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  await storage.saveUser(user);
  await replaceYubicoCredentials(env.DB, credentials, env.ACCOUNT_ENCRYPTION_KEY);
  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
  notifyUserLogout(env, user.id);
}

// PUT/POST /api/two-factor/yubikey/config
export async function handlePutTwoFactorYubiKeyConfig(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  if (user.role !== 'admin' || user.status !== 'active') return errorResponse('Forbidden', 403);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // deep2280: validate shape before burning a one-time step-up proof;
  // an over-long secret would seal into an unreadable config row.
  const clientId = readBodyString(body, ['yubicoClientId', 'YubicoClientId', 'clientId', 'ClientId']).trim();
  const secretKey = readBodyString(body, ['yubicoSecretKey', 'YubicoSecretKey', 'secretKey', 'SecretKey']).trim();
  if (!/^\d{1,20}$/.test(clientId) || !/^[A-Za-z0-9+/=]{1,128}$/.test(secretKey)) {
    return errorResponse('Yubico Client ID and Secret Key are required.', 400);
  }
  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  // Usability proof before the swap (after step-up, like the
  // online OTP check in YubiKey enrollment): unproven credentials
  // must never replace working ones — a typo'd secret otherwise
  // persistently breaks YubiKey login for the whole instance.
  // The probe reuses the configured validation endpoints; on
  // failure the previous credentials stay in place.
  if (!await verifyYubicoCredentialsUsable(env, { clientId, secretKey })) {
    return attachRotatedIfCurrent(
      errorResponse('Yubico credentials could not be verified; previous credentials were kept.', 400),
      stepUpResult, user);
  }
  // deep5040: actor freshness re-check after proof, before the write.
  const freshActor = await freshActorAfterProof(storage, user);
  if (!freshActor) {
    return attachRotatedIfCurrent(errorResponse('Account changed during verification; retry', 409), stepUpResult, user);
  }
  Object.assign(user, freshActor);
  await replaceYubicoCredentialsRevokingSessions(env, storage, user, { clientId, secretKey });
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'system.yubico.credentials.update',
    category: 'security',
    level: 'security',
    targetType: 'system',
    targetId: 'yubico',
    metadata: auditRequestMetadata(request),
  });

  return attachRotatedIfCurrent(jsonResponse({
    ...await yubiKeySettingsResponse(storage, env, user),
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// POST /api/two-factor/yubikey/bootstrap
export async function handleBootstrapTwoFactorYubiKeyConfig(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  if (user.role !== 'admin' || user.status !== 'active') return errorResponse('Forbidden', 403);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  // deep3000: OTP shape before password/step-up (see put handler).
  const otp = readBodyString(body, ['otp', 'OTP', 'token', 'Token']).trim();
  if (!yubiKeyPublicIdFromOtp(otp)) return errorResponse('Invalid YubiKey OTP.', 400);
  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  const credentials = await requestYubicoApiCredentials(user.email, otp);
  if (!credentials?.clientId || !credentials.secretKey) {
    return attachRotatedIfCurrent(errorResponse('Unable to initialize Yubico validation credentials.', 400), stepUpResult, user);
  }
  // deep5040: actor freshness re-check after proof + online request.
  // Credentials issued by Yubico itself need no usability probe;
  // the session revocation matches the manual-config path.
  const freshActor = await freshActorAfterProof(storage, user);
  if (!freshActor) {
    return attachRotatedIfCurrent(errorResponse('Account changed during verification; retry', 409), stepUpResult, user);
  }
  Object.assign(user, freshActor);
  await replaceYubicoCredentialsRevokingSessions(env, storage, user, credentials);

  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'system.yubico.credentials.reconfigure',
    category: 'security',
    level: 'security',
    targetType: 'system',
    targetId: 'yubico',
    metadata: auditRequestMetadata(request),
  });

  return attachRotatedIfCurrent(jsonResponse({
    ...await yubiKeySettingsResponse(storage, env, user),
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// DELETE /api/two-factor/authenticator, DELETE /api/two-factor/yubikey and
// PUT/POST /api/two-factor/disable. The per-provider DELETE routes pin the
// provider via forcedType: their bodies carry no type, so defaulting to the
// authenticator would disable TOTP when the owner asked to remove YubiKey
// (and a body-supplied type must not redirect a per-provider route either).
// Only the generic /disable route reads the type from the body.
export async function handleDisableTwoFactorProvider(
  request: Request,
  env: Env,
  userId: string,
  forcedType?: number
): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readRequestBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const typeRaw = forcedType ?? body.type ?? body.Type ?? TWO_FACTOR_PROVIDER_AUTHENTICATOR;
  const type = parseStrictProviderType(typeRaw);
  if (type === null || ![TWO_FACTOR_PROVIDER_AUTHENTICATOR, TWO_FACTOR_PROVIDER_YUBIKEY, TWO_FACTOR_PROVIDER_WEBAUTHN].includes(type)) {
    return errorResponse('Two-factor provider is not supported by this server.', 400);
  }

  const secret = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret']);
  const verified = await verifyUserSecret(auth, user, secret);
  if (!verified) return errorResponse('User verification failed.', 400);
  // deep1320: disabling a provider that is not enabled is a no-op —
  // no stamp rotation, no forced logout, no step-up consumption.
  const providerEnabled = type === TWO_FACTOR_PROVIDER_AUTHENTICATOR
    ? isTotpEnabled(user.totpSecret)
    : type === TWO_FACTOR_PROVIDER_YUBIKEY
      ? isYubiKeyEnabled(user)
      : await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor') > 0;
  if (!providerEnabled) {
    return jsonResponse({ ...twoFactorProviderResponse(type, false), recoveryCodeCleared: false });
  }
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  let webAuthnCredentials: Awaited<ReturnType<typeof storage.getAccountPasskeyCredentialsByUserId>> = [];
  if (type === TWO_FACTOR_PROVIDER_AUTHENTICATOR) {
    user.totpSecret = null;
  } else if (type === TWO_FACTOR_PROVIDER_YUBIKEY) {
    user.yubikeyKey1 = null;
    user.yubikeyKey2 = null;
    user.yubikeyKey3 = null;
    user.yubikeyKey4 = null;
    user.yubikeyKey5 = null;
    user.yubikeyNfc = false;
  } else {
    webAuthnCredentials = await storage.getAccountPasskeyCredentialsByUserId(user.id, 'twoFactor');
  }
  // The recovery code dies with the last factor: re-enabling later must
  // mint a fresh code, never resurrect the one from before the disable.
  const passkeyFactorRemains = type === TWO_FACTOR_PROVIDER_WEBAUTHN
    ? false
    : await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor') > 0;
  let recoveryCodeCleared = !isTotpEnabled(user.totpSecret)
    && !isYubiKeyEnabled(user) && !passkeyFactorRemains;
  // deep2760: when passkey rows still have to be deleted, the
  // recovery code is cleared only after every deletion succeeds —
  // a failed delete keeps the code (and the retry path) instead of
  // stranding a live factor with no recovery code.
  const deferRecoveryCodeClear = recoveryCodeCleared && webAuthnCredentials.length > 0;
  if (recoveryCodeCleared && !deferRecoveryCodeClear) user.totpRecoveryCode = null;
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  // Rotate the stamp (CAS save) before deleting credential rows: a write
  // conflict leaves the factor fully intact instead of deleted-but-not-
  // revoked. Credential deletion is idempotent, so a retry converges.
  await storage.saveUser(user);
  for (const credential of webAuthnCredentials) {
    await storage.deleteAccountPasskeyCredential(user.id, credential.id, 'twoFactor');
  }
  if (deferRecoveryCodeClear) {
    user.totpRecoveryCode = null;
    user.updatedAt = new Date().toISOString();
    try {
      await storage.saveUser(user);
    } catch (error) {
      // Credentials are already gone; a lingering code on a
      // factor-less account is never inherited (first-factor
      // enrollment mints fresh), so report it, do not fail the
      // completed disable.
      recoveryCodeCleared = false;
      console.error('Recovery code clear after passkey disable failed:', error);
    }
  }
  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
  notifyUserLogout(env, user.id);
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: type === TWO_FACTOR_PROVIDER_AUTHENTICATOR
      ? 'account.totp.disable'
      : type === TWO_FACTOR_PROVIDER_YUBIKEY
        ? 'account.yubikey.disable'
        : 'account.webauthn_2fa.disable',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: auditRequestMetadata(request),
  });

  return attachRotatedIfCurrent(jsonResponse({
    ...twoFactorProviderResponse(type, false),
    recoveryCodeCleared,
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// PUT /api/accounts/totp
// enable: { enabled: true, secret: "...", token: "123456", masterPasswordHash?: "...", userVerificationToken?: "..." }
// disable: { enabled: false, masterPasswordHash: "..." }
export async function handleSetTotpStatus(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: {
    enabled?: boolean;
    secret?: string;
    token?: string;
    masterPasswordHash?: string;
    userVerificationToken?: string;
  };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }

  if (body.enabled === true) {
    const stepUpResult: TwoFactorStepUpResult = {};
    const hadFactorBefore = await hasAnyTwoFactor(storage, user);
    const normalizedSecret = normalizeTotpSecret(body.secret || '');
    const masterPasswordHash = readBodyString(body, ['masterPasswordHash', 'MasterPasswordHash']);
    const userVerificationToken = readBodyString(body, ['userVerificationToken', 'UserVerificationToken']);
    if (!isTotpSecretStrongEnough(normalizedSecret)) {
      return errorResponse('Invalid TOTP secret: at least 16 base32 characters (80 bits) are required', 400);
    }
    if (typeof body.token !== 'string' || !body.token) {
      return errorResponse('TOTP token is required', 400);
    }
    let verifiedUser = false;
    let verifiedViaToken = false;
    if (userVerificationToken) {
      verifiedViaToken = await verifyTotpUserVerificationToken(env, user, normalizedSecret, userVerificationToken);
      verifiedUser = verifiedViaToken;
    }
    if (!verifiedUser && masterPasswordHash) {
      verifiedUser = await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id);
    }
    if (!verifiedUser) {
      return errorResponse('User verification failed.', 400);
    }
    // deep3120: same-secret re-submit with a recovery code already
    // present is a no-op (see authenticator endpoint): no counter
    // consumption, stamp rotation or forced logout.
    if (isTotpEnabled(user.totpSecret)
      && normalizeStoredTotpSecret(user.totpSecret) === normalizedSecret
      && user.totpRecoveryCode) {
      // deep3240: see authenticator endpoint — budget the guess.
      const budget = await reserveStepUpProofBudget(env, user.id);
      if (budget && !budget.allowed) return errorResponse('Invalid TOTP token', 400);
      if (await findMatchingTotpCounter(normalizedSecret, body.token) == null) {
        return errorResponse('Invalid TOTP token', 400);
      }
      if (budget) await budget.refund();
      return jsonResponse({ enabled: true, object: 'twoFactor' });
    }
    // A userVerificationToken is only issued after step-up at
    // get-authenticator and is bound to the security stamp, which rotates
    // on any factor change, so it already carries the step-up proof.
    const sameSecretExempt = !verifiedViaToken
      && isTotpEnabled(user.totpSecret)
      && normalizeStoredTotpSecret(user.totpSecret) === normalizedSecret;
    if (!verifiedViaToken && !sameSecretExempt) {
      // Replacing an existing authenticator, or first-enabling TOTP while
      // another factor exists, needs proof of the existing factor, not
      // just the master password / verification token. Re-enabling the
      // same secret is exempt (the token below already proves possession
      // of it, and a step-up code would consume the same counter), and
      // first enable with no factor passes inside the step-up check.
      if (!await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
        return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
      }
    }
    // deep2160: the same-secret exemption skips step-up, so the
    // token guess itself reserves the account step-up budget
    // (refunded on success, counted on failure). deep4080: the
    // userVerificationToken path skips step-up the same way, so it
    // reserves the same budget instead of guessing unbudgeted.
    const totpBudget = sameSecretExempt || verifiedViaToken
      ? await reserveStepUpProofBudget(env, user.id)
      : null;
    if (totpBudget && !totpBudget.allowed) {
      return attachRotatedIfCurrent(errorResponse('Invalid TOTP token', 400), stepUpResult, user);
    }
    const matchedCounter = await findMatchingTotpCounter(normalizedSecret, body.token);
    if (matchedCounter == null || !await storage.consumeTotpLoginCounter(user.id, matchedCounter)) {
      return attachRotatedIfCurrent(errorResponse('Invalid TOTP token', 400), stepUpResult, user);
    }
    if (totpBudget) await totpBudget.refund();
    user.totpSecret = normalizedSecret;
    user.securityStamp = generateUUID();
    user.apiKey = null;
    const mintedRecoveryCode = mintRecoveryCodeForEnable(user, hadFactorBefore);
    user.updatedAt = new Date().toISOString();
    await storage.saveUser(user);
    if (mintedRecoveryCode && user.totpRecoveryCode) recordMintedRecoveryCode(user.totpRecoveryCode);
    await storage.deleteRefreshTokensByUserId(user.id);
    await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
    notifyUserLogout(env, user.id);
    await writeAuditEvent(storage, {
      actorUserId: user.id,
      action: 'account.totp.enable',
      category: 'security',
      level: 'security',
      targetType: 'user',
      targetId: user.id,
      metadata: auditRequestMetadata(request),
    });
    return attachRotatedIfCurrent(jsonResponse({
      enabled: true,
      // deep840 A1: only a freshly minted code is returned; an existing
      // code is never re-disclosed by the legacy enable endpoint.
      ...(mintedRecoveryCode ? { recoveryCode: user.totpRecoveryCode } : {}),
      object: 'twoFactor',
      ...rotatedRecoveryCodeField(stepUpResult, user),
    }), stepUpResult, user);
  }

  if (body.enabled === false) {
    if (!body.masterPasswordHash) {
      return errorResponse('masterPasswordHash is required to disable TOTP', 400);
    }
    const valid = await auth.verifyPassword(body.masterPasswordHash, user.masterPasswordHash, user.email, user.id);
    if (!valid) return errorResponse('Invalid password', 400);
    // deep1800: disabling TOTP that was never enrolled is a no-op —
    // no step-up consumption, stamp rotation or forced logout (the
    // provider-disable endpoint already behaves this way).
    if (!user.totpSecret) {
      return jsonResponse({ enabled: false, object: 'twoFactor', recoveryCodeCleared: false });
    }
    const stepUpResult: TwoFactorStepUpResult = {};
    if (!await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
      return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
    }

    user.totpSecret = null;
    const recoveryCodeCleared = !isYubiKeyEnabled(user)
      && await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor') === 0;
    if (recoveryCodeCleared) user.totpRecoveryCode = null;
    user.securityStamp = generateUUID();
    user.apiKey = null;
    user.updatedAt = new Date().toISOString();
    await storage.saveUser(user);
    await storage.deleteRefreshTokensByUserId(user.id);
    await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
    notifyUserLogout(env, user.id);
    await writeAuditEvent(storage, {
      actorUserId: user.id,
      action: 'account.totp.disable',
      category: 'security',
      level: 'security',
      targetType: 'user',
      targetId: user.id,
      metadata: auditRequestMetadata(request),
    });
    return attachRotatedIfCurrent(jsonResponse({
      enabled: false,
      object: 'twoFactor',
      recoveryCodeCleared,
      ...rotatedRecoveryCodeField(stepUpResult, user),
    }), stepUpResult, user);
  }

  return errorResponse('enabled must be true or false', 400);
}

// POST /api/accounts/totp/recovery-code
export async function handleGetTotpRecoveryCode(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, string | undefined>;
  try {
    const contentType = request.headers.get('content-type') || '';
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const formData = await request.formData();
      body = Object.fromEntries(formData.entries()) as Record<string, string>;
    } else {
      body = await request.json();
    }
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  const currentHash = String(body.masterPasswordHash || body.master_password_hash || body.password || '').trim();
  if (!currentHash) return errorResponse('masterPasswordHash is required', 400);
  const valid = await auth.verifyPassword(currentHash, user.masterPasswordHash, user.email, user.id);
  if (!valid) return errorResponse('Invalid password', 400);
  const stepUpResult: TwoFactorStepUpResult = {};
  if (!await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  // No pre-minting: a recovery code must not exist before any factor is
  // enrolled (it would be inherited, possibly exposed, by the first
  // factor enabled later). Enabling the first factor mints a fresh one.
  if (!await hasAnyTwoFactor(storage, user)) {
    return attachRotatedIfCurrent(errorResponse(
      'Enable a two-factor provider before requesting a recovery code', 400), stepUpResult, user);
  }
  if (!user.totpRecoveryCode) {
    user.totpRecoveryCode = createRecoveryCode();
    user.updatedAt = new Date().toISOString();
    await storage.saveUser(user);
    // deep14640: a code minted here is persisted before it is
    // surfaced; record it like the enrollment mints so a throw
    // after this point still delivers it via the tracked header
    // instead of leaving a live code the user never saw.
    recordMintedRecoveryCode(user.totpRecoveryCode);
  }

  await writeAuditEvent(storage, {
    actorUserId: userId, action: 'two_factor.recovery_code.disclose', category: 'security',
    level: 'security', targetType: 'user', targetId: userId,
    metadata: { ...auditRequestMetadata(request) },
  });
  // When step-up consumed the recovery code, user.totpRecoveryCode is
  // already the rotated replacement: that is the code returned here.
  return attachRotatedIfCurrent(jsonResponse({
    Code: user.totpRecoveryCode,
    code: user.totpRecoveryCode,
    Object: 'twoFactorRecover',
    object: 'twoFactorRecover',
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// POST /identity/accounts/recover-2fa
// Strip every factor by recovery code + password; the code dies with them.
export async function handleRecoverTwoFactor(request: Request, env: Env): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const rateLimit = new RateLimitService(env.DB);

  let body: Record<string, string | undefined>;
  try {
    const contentType = request.headers.get('content-type') || '';
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const formData = await request.formData();
      body = Object.fromEntries(formData.entries()) as Record<string, string>;
    } else {
      body = await request.json();
    }
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const bodyRecord = body && typeof body === 'object' && !Array.isArray(body)
    ? body as Record<string, unknown>
    : {};
  const email = readBodyString(bodyRecord, ['email', 'username']).trim().toLowerCase();
  const masterPasswordHash = readBodyString(bodyRecord, ['masterPasswordHash', 'password']).trim();
  const recoveryCode = normalizeRecoveryCodeInput(
    readBodyString(bodyRecord, ['recoveryCode', 'twoFactorToken', 'recovery_code']));
  // deep840 A8: field validation before any rate-limit reservation.
  if (!email || !masterPasswordHash || !recoveryCode) {
    return errorResponse('Email, masterPasswordHash and recoveryCode are required', 400);
  }
  if (email.length > 254 || masterPasswordHash.length > 1024 || recoveryCode.length > 256
    || !isBasicEmailAddress(email)) {
    return errorResponse('Invalid credentials or recovery code', 400);
  }
  const clientIdentifier = getClientIdentifier(request);
  if (!clientIdentifier) {
    return errorResponse('Client IP is required', 403);
  }
  // deep2040: the per-IP lock is scoped to the submitted account
  // (hashed) too, so failures against one account do not lock a
  // shared-NAT address out of recovering a different account. The
  // cross-IP account budget below is unchanged.
  const accountBudgetKey = await recoverAccountBudgetKey(email);
  const recoverLimitKey = `${clientIdentifier}:recover-2fa:${accountBudgetKey.slice('account:recover2fa:'.length)}`;

  const recoverAttemptCheck = await rateLimit.checkLoginAttempt(recoverLimitKey);
  if (!recoverAttemptCheck.allowed) {
    // deep55440 J3: 429s carry Retry-After (seconds), like the
    // identity endpoint; the message alone is not machine-readable.
    return errorResponse(
      `Too many failed recovery attempts. Try again in ${Math.ceil((recoverAttemptCheck.retryAfterSeconds || 60) / 60)} minutes.`,
      429,
      { 'Retry-After': String(Math.ceil(recoverAttemptCheck.retryAfterSeconds || 60)) }
    );
  }

  // Cross-IP account budget, reserved atomically BEFORE verification
  // (5/hour cap): the per-IP budget above
  // alone lets an attacker who knows the master password guess the
  // recovery code from rotating IPs without bound. Success refunds the
  // reservation; failure keeps it counted. Keyed by the submitted email
  // (hashed), so unknown accounts draw from their own bucket and the
  // response does not reveal whether the account exists.
  const accountCheck = await rateLimit.reserveAccountLoginAttempt(accountBudgetKey);
  if (!accountCheck.allowed) {
    await rateLimit.refundLoginReservation(recoverAttemptCheck.reservationKey);
    return errorResponse(
      `Too many failed recovery attempts. Try again in ${Math.ceil((accountCheck.retryAfterSeconds || 60) / 60)} minutes.`,
      429,
      { 'Retry-After': String(Math.ceil(accountCheck.retryAfterSeconds || 60)) }
    );
  }
  const user = await storage.getUser(email);
  // Missing/inactive accounts verify against a null verifier, which pays the
  // same dummy KDF cost as a real check (mirroring the login path), so the
  // response time does not reveal whether the account exists.
  const validPassword = await auth.verifyPassword(
    masterPasswordHash,
    user && user.status === 'active' ? user.masterPasswordHash : null,
    user?.email ?? email
  );
  // Failed recovery is audited like a failed login (deep1200):
  // sampled per account (unknown accounts share one bucket, keyed
  // by nothing attacker-controlled), reason only — never the
  // submitted password hash or recovery code. The response stays
  // the same generic error for every reason. Malformed/overlong
  // requests and budget-exhausted 429s return earlier and are not
  // logged per attempt, so this cannot become a write amplifier.
  const failRecover = async (reason: string): Promise<Response> => {
    await rateLimit.recordFailedLogin(recoverLimitKey);
    await safeWriteAuditEventSampled(env, {
      actorUserId: user?.id ?? null,
      action: 'account.totp.recover.failed',
      category: 'security',
      level: 'warn',
      targetType: 'user',
      targetId: user?.id ?? null,
      metadata: { reason, ...auditRequestMetadata(request) },
    }, `account.totp.recover.failed:${user?.id ?? 'unknown'}`);
    return errorResponse('Invalid credentials or recovery code', 400);
  };
  if (!user || user.status !== 'active') {
    return failRecover(user ? 'user_inactive' : 'user_unknown');
  }
  if (!validPassword) {
    return failRecover('bad_password');
  }

  if (!recoveryCodeEquals(recoveryCode, user.totpRecoveryCode)) {
    return failRecover('bad_recovery_code');
  }

  const previousSecurityStamp = user.securityStamp;
  user.totpSecret = null;
  user.yubikeyKey1 = null;
  user.yubikeyKey2 = null;
  user.yubikeyKey3 = null;
  user.yubikeyKey4 = null;
  user.yubikeyKey5 = null;
  user.yubikeyNfc = false;
  // Recovery strips every factor, so the recovery code dies with them
  // (the same invariant as disabling the last factor): a freshly minted
  // code left on a factor-less account would linger indefinitely and be
  // inherited by the first factor enrolled later, however exposed it
  // became in between. Enabling the first factor mints a fresh code.
  user.totpRecoveryCode = null;
  user.securityStamp = generateUUID();
  user.apiKey = null;
  user.updatedAt = new Date().toISOString();
  // One D1 batch: clear the recovery code/stamp and user-row factors
  // first, then delete passkey credentials (both purposes — a login-purpose
  // passkey planted before factors were enabled would otherwise keep
  // bypassing password + 2FA), refresh and trusted-device tokens. CAS on
  // the previous stamp makes a concurrent change abort the whole batch.
  try {
    await storage.applyTwoFactorRecovery(user, previousSecurityStamp);
  } catch (error) {
    if (error instanceof UserWriteConflictError) {
      // CAS conflict: the password+code were CORRECT, a concurrent
      // change won the stamp race. Refund both budget slots —
      // charging them would let concurrent account activity burn
      // the owner's 5/hour recovery budget on valid attempts.
      await rateLimit.refundLoginReservation(recoverAttemptCheck.reservationKey)
        .catch(() => undefined);
      await rateLimit.refundAccountLoginAttempt(
        accountBudgetKey, { windowAnchor: accountCheck.windowAnchor })
        .catch(() => undefined);
      return errorResponse(
        'Account changed concurrently; retry the recovery', 409);
    }
    throw error;
  }
  notifyUserLogout(env, user.id);
  // Recovery has already landed: clearing/refunding the attempt budgets
  // is best-effort and must not turn a successful recovery into an error.
  try {
    await rateLimit.clearLoginAttempts(recoverLimitKey, recoverAttemptCheck.reservationKey);
  } catch {
    // Best-effort only; the budget expires on its own window.
  }
  try {
    await rateLimit.refundAccountLoginAttempt(accountBudgetKey, { windowAnchor: accountCheck.windowAnchor });
  } catch {
    // Best-effort only; the budget expires on its own window.
  }
  await safeWriteAuditEvent(env, {
    actorUserId: user.id,
    action: 'account.totp.recover',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: auditRequestMetadata(request),
  });

  return jsonResponse({
    success: true,
    twoFactorEnabled: false,
    newRecoveryCode: user.totpRecoveryCode,
    object: 'twoFactorRecovery',
  });
}

// GET /api/accounts/revision-date
export async function handleGetRevisionDate(request: Request, env: Env, userId: string): Promise<Response> {
  void request;
  // editfix: the Web Vault validates its cached snapshot against this
  // stamp; a lagging replica returning the old stamp legitimized a
  // stale snapshot (old revisionDates, nameless items) indefinitely,
  // so every edit then conflicted. Read from the primary, like sync.
  const storage = new StorageService(primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
  const revisionDate = await storage.getRevisionDate(userId);

  // Return as milliseconds timestamp (Bitwarden format).
  // deep55440 B3/J1: same normalization as /api/sync — a garbage/
  // epoch/far-future stored revision must not stamp 0/NaN or a
  // pinned-future time here while sync reports something else.
  const timestamp = new Date(normalizeRevisionDate(revisionDate)).getTime();
  return jsonResponse(timestamp);
}

// POST /api/accounts/key-management/user-key-id
// Bitwarden clients (bw CLI >= 2026.9) record the id of the current user key once
// after login and fail the login when this endpoint is missing. The id is
// client-reported metadata; it cannot decrypt anything.
export async function handleSetUserKeyId(request: Request, env: Env, userId: string): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Request body must be a JSON object', 400);
  }
  const payload = body as Record<string, unknown>;
  const userKeyId = payload.userKeyId ?? payload.UserKeyId;
  if (typeof userKeyId !== 'string' || !/^[0-9a-f]{32}$/.test(userKeyId)) {
    return errorResponse('userKeyId must be a 32-character lowercase hex string', 400);
  }

  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);
  if (user.userKeyId === userKeyId) return new Response(null, { status: 200 });

  const stepUpResult: TwoFactorStepUpResult = {};
  if (user.userKeyId) {
    // Overwriting a recorded id rebinds the account to a different
    // user key: a stolen session must not do that, so it takes the
    // master-password + step-up bar. Official clients send no proof
    // and are refused with Web Vault guidance; the first recording
    // (below) stays session-only so client login keeps working.
    const masterPasswordHash = payload.masterPasswordHash ?? payload.MasterPasswordHash;
    const auth = new AuthService(env);
    const valid = typeof masterPasswordHash === 'string' && masterPasswordHash.trim()
      ? await auth.verifyPassword(masterPasswordHash.trim(), user.masterPasswordHash, user.email, user.id)
      : false;
    if (!valid || !await verifyExistingTwoFactorStepUp(env, storage, user, payload, stepUpResult)) {
      return attachRotatedRecoveryCode(errorResponse(
        'User key id is already set. Replacing it requires master-password and two-factor proof in the Web Vault.',
        400
      ), stepUpResult);
    }
    if (!(await storage.replaceUserKeyId(userId, user.userKeyId, userKeyId))) {
      const currentUser = await storage.getUserById(userId);
      if (!currentUser) return attachRotatedRecoveryCode(errorResponse('User not found', 404), stepUpResult);
      if (currentUser.userKeyId === userKeyId) {
        return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
      }
      return attachRotatedRecoveryCode(errorResponse('User key id changed concurrently; retry.', 409), stepUpResult);
    }
    await writeAuditEvent(storage, {
      actorUserId: user.id,
      action: 'account.user_key_id.replace',
      category: 'security',
      level: 'security',
      targetType: 'user',
      targetId: user.id,
      metadata: { changed: true, ...auditRequestMetadata(request) },
    });
  } else {
    if (!(await storage.setUserKeyId(userId, userKeyId, user.securityStamp))) {
      // Another client may have recorded the same id after our initial read.
      const currentUser = await storage.getUserById(userId);
      if (!currentUser) return errorResponse('User not found', 404);
      if (currentUser.userKeyId === userKeyId) return new Response(null, { status: 200 });
      if (!currentUser.userKeyId) {
        // Still unset: the stamp predicate refused — a rotation or
        // password change landed after our read, so this id belongs
        // to the previous key generation. Say so (409) instead of
        // the misleading "already set".
        return errorResponse(
          'Account changed concurrently (key rotation or password change); sync and retry.', 409);
      }
      return errorResponse(
        'User key id is already set. Replacing it requires master-password and two-factor proof in the Web Vault.',
        400
      );
    }
    // deep18240: first binding is session-only (client login), so
    // the audit trail is the record it happened — same shape as
    // the replace event above.
    await writeAuditEvent(storage, {
      actorUserId: user.id,
      action: 'account.user_key_id.set',
      category: 'security',
      level: 'security',
      targetType: 'user',
      targetId: user.id,
      metadata: { changed: true, ...auditRequestMetadata(request) },
    });
  }

  // /api/sync is cached per revision date; bump it so the next sync carries the id.
  await storage.updateRevisionDate(userId);
  return attachRotatedRecoveryCode(new Response(null, { status: 200 }), stepUpResult);
}

// POST /api/accounts/verify-password
export async function handleVerifyPassword(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);

  if (!user) {
    return errorResponse('User not found', 404);
  }

  let body: { masterPasswordHash?: string; authenticationData?: Record<string, unknown> };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  const masterPasswordHash =
    body.masterPasswordHash ||
    readNestedString(body, ['authenticationData', 'masterPasswordAuthenticationHash']);
  if (!masterPasswordHash) {
    return errorResponse('masterPasswordHash is required', 400);
  }

  const valid = await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email, user.id);
  if (!valid) {
    return errorResponse('Invalid password', 400);
  }

  return jsonResponse(masterPasswordPolicyResponse());
}

// POST /api/accounts/api-key
export async function handleGetApiKey(request: Request, env: Env, userId: string): Promise<Response> {
  return apiKey(request, env, userId, false);
}

// POST /api/accounts/rotate-api-key
export async function handleRotateApiKey(request: Request, env: Env, userId: string): Promise<Response> {
  return apiKey(request, env, userId, true);
}

async function apiKey(request: Request, env: Env, userId: string, rotate: boolean): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, string | undefined>;
  try {
    const contentType = request.headers.get('content-type') || '';
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const formData = await request.formData();
      body = Object.fromEntries(formData.entries()) as Record<string, string>;
    } else {
      body = await request.json();
    }
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  if (!isRecord(body)) {
    return errorResponse('Invalid JSON', 400);
  }
  const currentHash = String(body.masterPasswordHash || body.master_password_hash || body.password || '').trim();
  if (!currentHash) return errorResponse('masterPasswordHash is required', 400);
  const valid = await auth.verifyPassword(currentHash, user.masterPasswordHash, user.email, user.id);
  if (!valid) return errorResponse('Invalid password', 400);
  // Minting/rotating the API key creates a credential that logs in
  // without 2FA: same step-up bar as factor management. deep3000:
  // viewing an existing key reveals nothing (hasApiKey only), so it
  // must not burn a one-time step-up proof.
  const stepUpResult: TwoFactorStepUpResult = {};
  if ((rotate || !user.apiKey)
    && !await verifyExistingTwoFactorStepUp(env, storage, user, body as Record<string, unknown>, stepUpResult)) {
    return attachRotatedIfCurrent(errorResponse('Two-factor step-up verification failed.', 400), stepUpResult, user);
  }

  let auditAction = 'account.api_key.view';
  let generatedKey: string | null = null;
  if (rotate || !user.apiKey) {
    generatedKey = randomStringAlphanum(LIMITS.auth.clientSecretLength);
    user.apiKey = await hashApiKey(generatedKey);
    if (rotate) user.securityStamp = generateUUID();
    user.updatedAt = new Date().toISOString();
    await storage.saveUser(user);
    if (rotate) {
      await storage.deleteRefreshTokensByUserId(user.id);
      await storage.deleteTrustedTwoFactorTokensByUserId(user.id);
      notifyUserLogout(env, user.id);
    }
    auditAction = rotate ? 'account.api_key.rotate' : 'account.api_key.create';
  }
  const apiKeyAudit = {
    actorUserId: user.id,
    action: auditAction,
    category: 'security' as const,
    level: rotate ? 'security' as const : 'info' as const,
    targetType: 'user',
    targetId: user.id,
    metadata: auditRequestMetadata(request),
  };
  // deep15840: viewing (hasApiKey only, nothing minted) is sampled
  // so repeats cannot flood the log; create/rotate stay unsampled.
  if (auditAction === 'account.api_key.view') {
    await safeWriteAuditEventSampled(env, apiKeyAudit, `account.api_key.view:${user.id}`);
  } else {
    await writeAuditEvent(storage, apiKeyAudit);
  }

  return attachRotatedIfCurrent(jsonResponse({
    apiKey: generatedKey,
    hasApiKey: !!user.apiKey,
    revisionDate: user.updatedAt,
    object: 'apiKey',
    ...rotatedRecoveryCodeField(stepUpResult, user),
  }), stepUpResult, user);
}

// Generate a random alphanumeric string of the given length using crypto.getRandomValues.
function randomStringAlphanum(length: number): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  const maxUnbiased = Math.floor(256 / chars.length) * chars.length;
  const bytes = new Uint8Array(Math.max(16, length));

  while (result.length < length) {
    crypto.getRandomValues(bytes);
    for (const value of bytes) {
      if (value >= maxUnbiased) continue;
      result += chars[value % chars.length];
      if (result.length >= length) break;
    }
  }

  return result;
}
