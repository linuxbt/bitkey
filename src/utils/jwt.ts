import type { JWTPayload } from '../types';
import { LIMITS } from '../config/limits';
import { isCanonicalBase64UrlSegment } from './canonical-base64';
import { constantTimeEquals } from './api-key';

const ISSUER = 'nodewarden';
const AUDIENCES = {
  access: 'bitkey-api',
  attachment_download: 'bitkey-attachment-download',
  attachment_upload: 'bitkey-attachment-upload',
  send_download: 'bitkey-send-download',
  send_upload: 'bitkey-send-upload',
  send_access: 'bitkey-send-access',
} as const;
type Purpose = keyof typeof AUDIENCES;

// Cache the settled key, never the import promise: a promise
// created by an ended request can never settle under
// handle_cross_request_promise_resolution.
const hmacKeyCache = new Map<string, CryptoKey>();
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

function base64UrlEncode(data: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < data.length; i += 0x8000) {
    binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
  }
  const base64 = btoa(binary);
  return stripTrailingEquals(base64.replace(/\+/g, '-').replace(/\//g, '_'));
}

function base64UrlDecode(str: string): Uint8Array {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function getHmacKey(rawSecret: string): Promise<CryptoKey> {
  // deep1080: trim uniformly (router/config checks trim; signing with
  // an untrimmed secret diverged from every other consumer).
  const secret = String(rawSecret || '').trim();
  const secretBytes = encoder.encode(secret);
  try {
    // deep1440: cache by digest, never by the raw secret string, so
    // the long-lived map does not retain secret material as keys.
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', secretBytes));
    const cacheKey = [...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('');
    const cached = hmacKeyCache.get(cacheKey);
    if (cached) return cached;
    const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    // deep840: bound the cache so rotated secrets do not accumulate.
    if (hmacKeyCache.size >= 4) hmacKeyCache.clear();
    hmacKeyCache.set(cacheKey, key);
    return key;
  } finally {
    secretBytes.fill(0);
  }
}

function tokenLifetime(purpose: Purpose): number {
  if (purpose === 'access') return LIMITS.auth.accessTokenTtlSeconds;
  if (purpose === 'send_access') return LIMITS.auth.sendAccessTokenTtlSeconds;
  return LIMITS.auth.fileDownloadTokenTtlSeconds;
}

async function signToken(purpose: Purpose, claims: object, secret: string, ttl = tokenLifetime(purpose)): Promise<string> {
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const payload = { ...claims, iss: ISSUER, aud: AUDIENCES[purpose], typ: purpose, iat: now, exp: now + ttl };
  const data = `${base64UrlEncode(encoder.encode(JSON.stringify(header)))}.${base64UrlEncode(encoder.encode(JSON.stringify(payload)))}`;
  const signature = await crypto.subtle.sign('HMAC', await getHmacKey(secret), encoder.encode(data));
  return `${data}.${base64UrlEncode(new Uint8Array(signature))}`;
}

function validId(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value === value.trim();
}

async function verifyToken<T>(token: string, secret: string, purpose: Purpose): Promise<T | null> {
  try {
    // deep840: length cap before any decoding/verification work.
    if (typeof token !== 'string' || token.length === 0 || token.length > 8192) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    if (parts[0].length > 256 || parts[1].length > 4096 || parts[2].length !== 43) return null;
    // deep49440 F7: canonical unpadded base64url in every segment —
    // padded/standard-alphabet/nonzero-trailing-bit spellings of the
    // same signed bytes are refused, not normalized.
    if (!parts.every((part) => isCanonicalBase64UrlSegment(part))) return null;
    const [headerB64, payloadB64, signatureB64] = parts;
    const header = JSON.parse(decoder.decode(base64UrlDecode(headerB64)));
    if (header?.alg !== 'HS256' || header.typ !== 'JWT') return null;
    const data = encoder.encode(`${headerB64}.${payloadB64}`);
    if (!await crypto.subtle.verify('HMAC', await getHmacKey(secret), base64UrlDecode(signatureB64), data)) return null;

    const claims = JSON.parse(decoder.decode(base64UrlDecode(payloadB64)));
    if (claims?.iss !== ISSUER || claims.aud !== AUDIENCES[purpose] || claims.typ !== purpose) return null;
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) ||
        claims.iat < 0 || claims.iat > now + 30 || claims.exp <= now || claims.exp - claims.iat > tokenLifetime(purpose) + 30) return null; // deep1080: 30s clock-skew leeway
    return claims;
  } catch {
    return null;
  }
}

type AccessInput = Omit<JWTPayload, 'iat' | 'exp' | 'iss' | 'aud' | 'typ' | 'premium' | 'email_verified' | 'amr'>;

export function createJWT(payload: AccessInput, secret: string, expiresIn = tokenLifetime('access')): Promise<string> {
  return signToken('access', { ...payload, email_verified: true, amr: ['Application'], premium: true }, secret, expiresIn);
}

export async function verifyJWT(token: string, secret: string): Promise<JWTPayload | null> {
  const claims = await verifyToken<JWTPayload>(token, secret, 'access');
  if (!claims || !validId(claims.sub) || !validId(claims.sstamp)) return null;
  if (claims.did !== undefined || claims.dstamp !== undefined) {
    if (!validId(claims.did) || !validId(claims.dstamp)) return null;
  }
  return claims;
}

export function createRefreshToken(): string {
  const bytes = new Uint8Array(LIMITS.auth.refreshTokenRandomBytes);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

// deep115440 batch11: file tokens (attachment upload/download,
// Send upload) carry an HMAC digest of the owner's security stamp
// at mint time, and the public use points compare it against the
// owner's CURRENT stamp. Rotating the stamp (password change, 2FA
// change, session revocation) therefore kills already-issued file
// tokens instead of leaving them usable for their remaining TTL.
// The raw stamp never rides in the token. Legacy tokens minted
// before this claim existed are refused outright rather than
// grandfathered: they live at most 5 minutes, an in-flight
// upload/download simply re-requests (renew / fresh download URL,
// the pending row is untouched), and accepting claim-less tokens
// would keep exactly the pre-rotation tokens this closes usable
// after a post-deploy rotation.
export async function fileTokenStampDigest(secret: string, securityStamp: string): Promise<string> {
  const signature = await crypto.subtle.sign(
    'HMAC', await getHmacKey(secret), encoder.encode(`bitkey-file-token-stamp:${securityStamp}`));
  return base64UrlEncode(new Uint8Array(signature));
}

export async function fileTokenStampMatches(
  claimDigest: unknown, secret: string, securityStamp: string | null | undefined
): Promise<boolean> {
  if (!validId(claimDigest) || !validId(securityStamp)) return false;
  return constantTimeEquals(claimDigest, await fileTokenStampDigest(secret, securityStamp));
}

export interface FileDownloadClaims {
  cipherId: string;
  attachmentId: string;
  jti: string;
  stampDigest: string;
  exp: number;
}

export interface AttachmentUploadClaims {
  userId: string;
  cipherId: string;
  attachmentId: string;
  stampDigest: string;
  exp: number;
}

export async function createFileDownloadToken(
  cipherId: string, attachmentId: string, secret: string, securityStamp: string
): Promise<string> {
  return signToken('attachment_download', {
    cipherId, attachmentId, jti: createRefreshToken(),
    stampDigest: await fileTokenStampDigest(secret, securityStamp),
  }, secret);
}

export async function verifyFileDownloadToken(token: string, secret: string): Promise<FileDownloadClaims | null> {
  const claims = await verifyToken<FileDownloadClaims>(token, secret, 'attachment_download');
  return claims && validId(claims.cipherId) && validId(claims.attachmentId) && validId(claims.jti)
    && validId(claims.stampDigest) ? claims : null;
}

export async function createAttachmentUploadToken(
  userId: string, cipherId: string, attachmentId: string, secret: string, securityStamp: string
): Promise<string> {
  return signToken('attachment_upload', {
    userId, cipherId, attachmentId,
    stampDigest: await fileTokenStampDigest(secret, securityStamp),
  }, secret);
}

export async function verifyAttachmentUploadToken(token: string, secret: string): Promise<AttachmentUploadClaims | null> {
  const claims = await verifyToken<AttachmentUploadClaims>(token, secret, 'attachment_upload');
  return claims && validId(claims.userId) && validId(claims.cipherId) && validId(claims.attachmentId)
    && validId(claims.stampDigest) ? claims : null;
}

export interface SendFileDownloadClaims {
  passwordVersion?: string;
  sendId: string;
  fileId: string;
  jti: string;
  exp: number;
}

export interface SendFileUploadClaims {
  userId: string;
  sendId: string;
  fileId: string;
  stampDigest: string;
  exp: number;
}

export function createSendFileDownloadToken(sendId: string, fileId: string, secret: string, passwordVersion?: string): Promise<string> {
  return signToken('send_download', { passwordVersion, sendId, fileId, jti: createRefreshToken() }, secret);
}

export async function verifySendFileDownloadToken(token: string, secret: string): Promise<SendFileDownloadClaims | null> {
  const claims = await verifyToken<SendFileDownloadClaims>(token, secret, 'send_download');
  return claims && validId(claims.sendId) && validId(claims.fileId) && validId(claims.jti) ? claims : null;
}

export async function createSendFileUploadToken(
  userId: string, sendId: string, fileId: string, secret: string, securityStamp: string
): Promise<string> {
  return signToken('send_upload', {
    userId, sendId, fileId,
    stampDigest: await fileTokenStampDigest(secret, securityStamp),
  }, secret);
}

export async function verifySendFileUploadToken(token: string, secret: string): Promise<SendFileUploadClaims | null> {
  const claims = await verifyToken<SendFileUploadClaims>(token, secret, 'send_upload');
  return claims && validId(claims.userId) && validId(claims.sendId) && validId(claims.fileId)
    && validId(claims.stampDigest) ? claims : null;
}

export interface SendAccessTokenClaims {
  passwordVersion?: string;
  sub: string;
  typ: 'send_access';
  iat: number;
  exp: number;
}

export function createSendAccessToken(sendId: string, secret: string, passwordVersion?: string): Promise<string> {
  return signToken('send_access', { passwordVersion, sub: sendId }, secret);
}

export async function verifySendAccessToken(token: string, secret: string): Promise<SendAccessTokenClaims | null> {
  const claims = await verifyToken<SendAccessTokenClaims>(token, secret, 'send_access');
  return claims && validId(claims.sub) ? claims : null;
}
