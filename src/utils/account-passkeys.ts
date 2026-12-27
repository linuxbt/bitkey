import type {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  RegistrationResponseJSON,
  WebAuthnCredential,
} from '@simplewebauthn/server';
import type {
  AccountPasskeyChallengeScope,
  AccountPasskeyCredential,
  AccountPasskeyPrfStatus,
  Env,
  WebAuthnPrfDecryptionOption,
} from '../types';
import { base64UrlToBytes, bytesToBase64Url } from './passkey';
import { isCanonicalBase64UrlSegment } from './canonical-base64';
import { getConfiguredWebAuthnAllowedOrigins, isAllowedWebAuthnOrigin } from './origins';

const ACCOUNT_PASSKEY_TOKEN_TYPE = 'nodewarden.account-passkey.challenge.v1';
const ACCOUNT_PASSKEY_TOKEN_TTL_MS = 17 * 60 * 1000;
// deep1560: authentication ceremonies get 5 minutes (the WebAuthn
// timeout itself is 60s); creation keeps 7 and UpdateKeySet keeps 17.
const ACCOUNT_PASSKEY_AUTH_TOKEN_TTL_MS = 5 * 60 * 1000;
const ACCOUNT_PASSKEY_CREATE_TOKEN_TTL_MS = 7 * 60 * 1000;
const DEFAULT_RP_NAME = 'Bitkey';

interface AccountPasskeyTokenPayload {
  typ: typeof ACCOUNT_PASSKEY_TOKEN_TYPE;
  scope: AccountPasskeyChallengeScope;
  challenge: string;
  userId: string | null;
  rpId: string;
  iat: number;
  exp: number;
}

function textBytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function hexByte(value: number): string {
  return value.toString(16).padStart(2, '0');
}

function dotNetGuidBytesToUuid(bytes: Uint8Array): string | null {
  if (bytes.length !== 16) return null;
  return [
    [bytes[3], bytes[2], bytes[1], bytes[0]].map(hexByte).join(''),
    [bytes[5], bytes[4]].map(hexByte).join(''),
    [bytes[7], bytes[6]].map(hexByte).join(''),
    [bytes[8], bytes[9]].map(hexByte).join(''),
    Array.from(bytes.slice(10, 16)).map(hexByte).join(''),
  ].join('-');
}

function uuidToDotNetGuidBytes(value: string): Uint8Array | null {
  const match = String(value || '').trim().match(
    /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})$/i
  );
  if (!match) return null;
  const hex = match.slice(1).join('');
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return new Uint8Array([
    bytes[3], bytes[2], bytes[1], bytes[0],
    bytes[5], bytes[4],
    bytes[7], bytes[6],
    bytes[8], bytes[9],
    bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
  ]);
}

function normalizeWebAuthnBase64(value: unknown): string {
  let normalized = String(value || '').replaceAll('+', '-').replaceAll('/', '_');
  while (normalized.endsWith('=')) normalized = normalized.slice(0, -1);
  return normalized;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', textBytes(String(secret || '').trim()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function hmacSha256(secret: string, data: string): Promise<Uint8Array> {
  const key = await importHmacKey(secret);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, textBytes(data)));
}

function encodeJson(value: unknown): string {
  return bytesToBase64Url(textBytes(JSON.stringify(value)));
}

function decodeJson<T>(value: string): T | null {
  try {
    return JSON.parse(new TextDecoder().decode(base64UrlToBytes(value))) as T;
  } catch {
    return null;
  }
}

export async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', textBytes(value));
  return bytesToBase64Url(new Uint8Array(digest));
}

export function accountPasskeyTokenTtlMs(scope: AccountPasskeyChallengeScope): number {
  if (scope === 'CreateCredential' || scope === 'TwoFactorCreate') {
    return ACCOUNT_PASSKEY_CREATE_TOKEN_TTL_MS;
  }
  if (scope === 'Authentication' || scope === 'TwoFactorAuthentication') {
    return ACCOUNT_PASSKEY_AUTH_TOKEN_TTL_MS;
  }
  return ACCOUNT_PASSKEY_TOKEN_TTL_MS;
}

export async function createAccountPasskeyToken(
  env: Env,
  input: {
    scope: AccountPasskeyChallengeScope;
    challenge: string;
    userId?: string | null;
    rpId: string;
    ttlMs?: number;
  }
): Promise<string> {
  const now = Date.now();
  const payload: AccountPasskeyTokenPayload = {
    typ: ACCOUNT_PASSKEY_TOKEN_TYPE,
    scope: input.scope,
    challenge: input.challenge,
    userId: input.userId ?? null,
    rpId: input.rpId,
    iat: now,
    exp: now + (input.ttlMs ?? accountPasskeyTokenTtlMs(input.scope)),
  };
  const header = { alg: 'HS256', typ: 'JWT' };
  const data = `${encodeJson(header)}.${encodeJson(payload)}`;
  const signature = bytesToBase64Url(await hmacSha256(env.JWT_SECRET, data));
  return `${data}.${signature}`;
}

export async function verifyAccountPasskeyToken(
  env: Env,
  token: string,
  scope: AccountPasskeyChallengeScope
): Promise<AccountPasskeyTokenPayload | null> {
  try {
    if (String(token || '').length > 4096) return null;
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    // deep55440 H3: canonical unpadded base64url in every segment
    // (same rule JWT/UVT already enforce) — padded, standard-
    // alphabet or nonzero-trailing-bit spellings of the same signed
    // bytes are refused, not normalized. The header must be exactly
    // the producer's {alg, typ} set; extra header fields (kid, crit,
    // ...) are never minted here and must not ride a valid signature.
    if (!parts.every((part) => isCanonicalBase64UrlSegment(part))) return null;
    const header = decodeJson<Record<string, unknown>>(parts[0]);
    if (!header || typeof header !== 'object' || Array.isArray(header)
      || Object.keys(header).sort().join(',') !== 'alg,typ'
      || header.alg !== 'HS256' || header.typ !== 'JWT') return null;
    const data = `${parts[0]}.${parts[1]}`;
    const expected = await hmacSha256(env.JWT_SECRET, data);
    const actual = base64UrlToBytes(parts[2]);
    if (actual.length !== expected.length) return null;
    let diff = 0;
    for (let i = 0; i < actual.length; i += 1) diff |= actual[i] ^ expected[i];
    if (diff !== 0) return null;

    const payload = decodeJson<AccountPasskeyTokenPayload>(parts[1]);
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)
      || Object.keys(payload).sort().join(',') !== 'challenge,exp,iat,rpId,scope,typ,userId'
      || payload.typ !== ACCOUNT_PASSKEY_TOKEN_TYPE || payload.scope !== scope) return null;
    if (typeof payload.challenge !== 'string' || !payload.challenge
      || typeof payload.rpId !== 'string' || !payload.rpId
      || (payload.userId !== null && typeof payload.userId !== 'string')
      || !Number.isFinite(payload.exp)) return null;
    // deep1320: iat must exist, not be in the future, and the
    // lifetime must not exceed the scope TTL (+ skew).
    if (!Number.isFinite(payload.iat) || payload.iat > Date.now() + 30_000) return null;
    if (payload.exp - payload.iat > accountPasskeyTokenTtlMs(scope) + 30_000) return null;
    if (payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

// An RP ID is a bare registrable hostname: no scheme, port, path,
// userinfo, wildcard or trailing dot. A malformed configured value
// (operator pasted the full origin) must never become the rpId or
// derive an allowed origin; fall back to the request hostname.
export function isValidWebAuthnRpId(value: string): boolean {
  if (!value || value.length > 253 || value !== value.toLowerCase()) return false;
  if (/[\s/:@?#\[\]\\_*]/.test(value) || value.startsWith('.') || value.endsWith('.')) return false;
  return value.split('.').every((label) =>
    label.length >= 1 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label));
}

export function getAccountPasskeyRpConfig(request: Request, env: Env): { rpId: string; rpName: string; origins: string[] } {
  const url = new URL(request.url);
  const rawConfiguredRpId = String(env.WEBAUTHN_RP_ID || '').trim().toLowerCase();
  const configuredRpId = isValidWebAuthnRpId(rawConfiguredRpId) ? rawConfiguredRpId : '';
  if (rawConfiguredRpId && !configuredRpId) {
    console.warn('WEBAUTHN_RP_ID is not a bare hostname; ignoring it');
  }
  const rpId = configuredRpId || url.hostname;
  const rpName = String(env.WEBAUTHN_RP_NAME || '').trim() || DEFAULT_RP_NAME;
  // Expected origins come only from configuration plus the canonical
  // official-client constants — never from the request. Trusting
  // url.origin would let any hostname that reaches this Worker (alternate
  // domain, Host-header routing) mint or satisfy passkey ceremonies for
  // itself. Operators must list their web-vault origin in
  // WEBAUTHN_ALLOWED_ORIGINS (or set WEBAUTHN_RP_ID, whose https origin is
  // derived here) for browser passkeys to verify.
  const origins = new Set<string>(getConfiguredWebAuthnAllowedOrigins(env));
  if (configuredRpId) {
    const rpOrigin = `https://${configuredRpId}`;
    if (isAllowedWebAuthnOrigin(rpOrigin)) origins.add(rpOrigin);
  }
  return { rpId, rpName, origins: Array.from(origins) };
}

export function userIdToWebAuthnUserId(userId: string): Uint8Array {
  return uuidToDotNetGuidBytes(userId) || textBytes(userId);
}

export function userHandleToUserId(userHandle: string | undefined): string | null {
  if (!userHandle) return null;
  try {
    const bytes = base64UrlToBytes(userHandle);
    const officialGuid = dotNetGuidBytesToUuid(bytes);
    if (officialGuid) return officialGuid;
    const decoded = new TextDecoder().decode(bytes);
    return decoded.trim() || null;
  } catch {
    return null;
  }
}

export function accountPasskeyPrfStatus(credential: AccountPasskeyCredential): AccountPasskeyPrfStatus {
  if (!credential.supportsPrf) return 2;
  if (credential.encryptedDirectUserKey?.startsWith('7.') && isSerializedEncString(credential.encryptedDirectUserKey)) return 0;
  // deep1200: whitespace-only legacy values are not PRF material.
  if (credential.mlkemEncryptedUserKey?.trim() && credential.mlkemEncryptedPrivateKey?.trim()) return 0;
  return 1;
}

export function buildWebAuthnPrfOption(
  credential: AccountPasskeyCredential,
  bitkeyWeb = false
): WebAuthnPrfDecryptionOption | null {
  if (!credential.supportsPrf) return null;
  const { encryptedDirectUserKey } = credential;
  const direct = bitkeyWeb && encryptedDirectUserKey?.startsWith('7.') && isSerializedEncString(encryptedDirectUserKey);
  const mlkem = bitkeyWeb && credential.mlkemEncryptedUserKey?.trim() && credential.mlkemEncryptedPrivateKey?.trim();
  if (!direct && !mlkem) return null;
  return {
    // Bitkey Web unlock paths only: direct PRF/XAES wrap and the
    // ML-KEM-1024 + P-384 hybrid blob. No RSA fields exist anymore.
    ...(direct ? { BitkeyEncryptedUserKey: encryptedDirectUserKey } : {}),
    ...(mlkem ? {
      MlkemEncryptedUserKey: credential.mlkemEncryptedUserKey!,
      MlkemEncryptedPrivateKey: credential.mlkemEncryptedPrivateKey!,
    } : {}),
    CredentialId: credential.credentialId,
    Transports: credential.transports || [],
    Object: 'webAuthnPrfDecryptionOption',
  };
}

export function accountPasskeyCredentialToResponse(credential: AccountPasskeyCredential): Record<string, unknown> {
  const prfStatus = accountPasskeyPrfStatus(credential);
  return {
    Id: credential.id,
    id: credential.id,
    Name: credential.name,
    name: credential.name,
    PrfStatus: prfStatus,
    prfStatus,
    EncryptedPublicKey: null,
    encryptedPublicKey: null,
    EncryptedUserKey: null,
    encryptedUserKey: null,
    CreationDate: credential.createdAt,
    RevisionDate: credential.updatedAt,
    Object: 'webauthnCredential',
    object: 'webauthnCredential',
  };
}

export function toSimpleWebAuthnCredential(credential: AccountPasskeyCredential): WebAuthnCredential {
  return {
    id: credential.credentialId,
    publicKey: Uint8Array.from(base64UrlToBytes(credential.publicKey)),
    counter: credential.counter,
    transports: (credential.transports || undefined) as AuthenticatorTransportFuture[] | undefined,
  };
}

// deep2880: every wire field must actually be a string within a
// generous cap before it reaches the verifier / storage. Caps are
// far above official-client sizes (credential ids <= 1024 bytes,
// attestation objects a few KB with a cert chain) so no real
// ceremony is refused; non-strings used to be String()-coerced
// ("[object Object]") and unbounded strings rode into parsing.
function boundedWebAuthnString(value: unknown, maxLength: number): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLength
    ? normalizeWebAuthnBase64(value)
    : null;
}

function normalizeClientExtensionResults(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  // deep115440 batch11: allowlist, not pass-through — only the
  // appid boolean (U2F appId verification) and the prf enabled
  // flag survive. PRF results are key material and largeBlob
  // blobs are authenticator storage; neither belongs in a
  // server-bound response, and arbitrary extension payloads must
  // not ride into the verifier/storage.
  const input = value as Record<string, unknown>;
  const normalized: Record<string, unknown> = {};
  if (typeof input.appid === 'boolean') normalized.appid = input.appid;
  const prf = input.prf;
  if (prf && typeof prf === 'object' && !Array.isArray(prf)
    && typeof (prf as Record<string, unknown>).enabled === 'boolean') {
    normalized.prf = { enabled: (prf as Record<string, unknown>).enabled };
  }
  return normalized;
}

function normalizeAuthenticatorAttachment(value: unknown): string | undefined {
  return typeof value === 'string' && value.length <= 64 ? value : undefined;
}

export function normalizeRegistrationResponse(raw: unknown): RegistrationResponseJSON | null {
  const input = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, any> : null;
  const response = input?.response && typeof input.response === 'object' && !Array.isArray(input.response)
    ? input.response as Record<string, any> : null;
  if (!input || !response) return null;
  const id = boundedWebAuthnString(input.id, 4096);
  const rawId = boundedWebAuthnString(input.rawId, 4096);
  const clientDataJSON = boundedWebAuthnString(response.clientDataJSON ?? response.clientDataJson, 16384);
  const attestationObject = boundedWebAuthnString(response.attestationObject, 131072);
  if (!id || !rawId || !clientDataJSON || !attestationObject) return null;
  const authenticatorData = response.authenticatorData == null
    ? undefined : boundedWebAuthnString(response.authenticatorData, 16384);
  const publicKey = response.publicKey == null
    ? undefined : boundedWebAuthnString(response.publicKey, 16384);
  if (authenticatorData === null || publicKey === null) return null;
  return {
    id,
    rawId,
    type: 'public-key',
    authenticatorAttachment: normalizeAuthenticatorAttachment(input.authenticatorAttachment) as RegistrationResponseJSON['authenticatorAttachment'],
    clientExtensionResults: normalizeClientExtensionResults(input.clientExtensionResults ?? input.extensions),
    response: {
      attestationObject,
      clientDataJSON,
      authenticatorData,
      // Truncate before mapping: a hostile array must not be walked whole.
      transports: Array.isArray(response.transports)
        ? response.transports.slice(0, 32)
          .filter((item: unknown): item is string => typeof item === 'string' && item.length <= 64) as AuthenticatorTransportFuture[]
        : undefined,
      publicKey,
      publicKeyAlgorithm: Number.isInteger(response.publicKeyAlgorithm) ? response.publicKeyAlgorithm : undefined,
    },
  };
}

export function normalizeAuthenticationResponse(raw: unknown): AuthenticationResponseJSON | null {
  const input = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, any> : null;
  const response = input?.response && typeof input.response === 'object' && !Array.isArray(input.response)
    ? input.response as Record<string, any> : null;
  if (!input || !response) return null;
  const id = boundedWebAuthnString(input.id, 4096);
  const rawId = boundedWebAuthnString(input.rawId, 4096);
  const clientDataJSON = boundedWebAuthnString(response.clientDataJSON ?? response.clientDataJson, 16384);
  const authenticatorData = boundedWebAuthnString(response.authenticatorData, 16384);
  const signature = boundedWebAuthnString(response.signature, 4096);
  if (!id || !rawId || !clientDataJSON || !authenticatorData || !signature) return null;
  const userHandle = response.userHandle == null
    ? undefined : boundedWebAuthnString(response.userHandle, 4096);
  if (userHandle === null) return null;
  return {
    id,
    rawId,
    type: 'public-key',
    authenticatorAttachment: normalizeAuthenticatorAttachment(input.authenticatorAttachment) as AuthenticationResponseJSON['authenticatorAttachment'],
    clientExtensionResults: normalizeClientExtensionResults(input.clientExtensionResults ?? input.extensions),
    response: {
      authenticatorData,
      clientDataJSON,
      signature,
      userHandle,
    },
  };
}

export function normalizeAccountPasskeyName(value: unknown): string {
  const normalized = typeof value === 'string' ? value.trim() : '';
  // Code-point slice: a UTF-16 slice can split a surrogate pair and
  // store a lone surrogate that strict JSON parsers reject.
  return Array.from(normalized || 'Account passkey').slice(0, 128).join('');
}

const AUTHENTICATOR_TRANSPORTS = new Set([
  'usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card', 'cable',
]);

export function normalizeTransports(value: unknown): string[] | null {
  if (!Array.isArray(value)) return null;
  // deep1080: whitelist only; arbitrary client strings must not be
  // stored and echoed back into WebAuthn allowCredentials.
  // Truncate before mapping so a hostile array is never walked whole.
  const transports = [...new Set(value.slice(0, 32)
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => AUTHENTICATOR_TRANSPORTS.has(item)))];
  return transports.length ? transports.slice(0, 12) : null;
}

export function isSerializedEncString(value: unknown): value is string {
  const text = String(value || '').trim();
  if (!text) return false;
  const parts = text.split('.');
  if (parts.length !== 2) return false;
  const type = Number(parts[0]);
  if (parts[0] === '7') return /^[A-Za-z0-9+/]+={0,2}$/.test(parts[1]);
  const bodyParts = parts[1].split('|');
  if (type === 2) return bodyParts.length === 3 && bodyParts.every(Boolean);
  if (type === 3 || type === 4) return bodyParts.length === 1 && !!bodyParts[0];
  if (type === 5 || type === 6) return bodyParts.length === 2 && bodyParts.every(Boolean);
  return false;
}
