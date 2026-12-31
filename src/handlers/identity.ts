import { Env, TokenResponse, User } from '../types';
import { ACCOUNT_KDF, validateKdfConfig } from '../../shared/kdf';
import { isApiKeyEnabled, isSendEnabled } from '../../shared/features';
import { StorageService, primaryConsistentDb } from '../services/storage';
import { UserWriteConflictError } from '../services/storage-user-repo';
import { AuthService } from '../services/auth';
import { RateLimitService, getClientIdentifier } from '../services/ratelimit';
import { jsonResponse, errorResponse, identityErrorResponse } from '../utils/response';
import { getRefreshTokenSlidingTtlMs, LIMITS } from '../config/limits';
import { findMatchingTotpCounter, isTotpEnabled } from '../utils/totp';
import { createRefreshToken } from '../utils/jwt';
import { readAuthRequestDeviceInfo } from '../utils/device';
import { recoveryCodeEquals } from '../utils/recovery-code';
import { generateUUID } from '../utils/uuid';
import { issueSendAccessToken } from './sends';
import { persistPushTokenAndVerify } from './devices';
import {
  buildAccountKeys,
  buildUserDecryptionOptions,
} from '../utils/user-decryption';
import { auditRequestMetadata, safeWriteAuditEvent, safeWriteAuditEventSampled } from '../services/audit-events';
import {
  assertAccountPasskeyCredential,
  assertTwoFactorPasskeyCredential,
  buildAccountPasskeyTokenUserDecryptionOption,
  buildTwoFactorPasskeyAssertionOptions,
} from './account-passkeys';
import { createPasskeyUserVerificationToken } from '../utils/user-verification-token';
import { constantTimeEquals, verifyApiKey } from '../utils/api-key';
import { isYubiKeyEnabled, userYubiKeyPublicIds, verifyYubicoOtp, yubiKeyPublicIdFromOtp } from '../utils/yubico-otp';
import { getYubicoCredentials, initializeYubicoCredentialsOnce } from '../services/yubico-config';
import { notifyUserLogout } from '../durable/notifications-hub';
import { isConfiguredWebAuthnAllowedOrigin, normalizeOrigin } from '../utils/origins';

const TWO_FACTOR_REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const TWO_FACTOR_PROVIDER_AUTHENTICATOR = 0;
const TWO_FACTOR_PROVIDER_YUBIKEY = 3;
const TWO_FACTOR_PROVIDER_REMEMBER = 5;
const TWO_FACTOR_PROVIDER_WEBAUTHN = 7;
const TWO_FACTOR_PROVIDER_RECOVERY_CODE = 8;
const WEB_REFRESH_COOKIE = 'nodewarden_web_refresh';
const DUMMY_API_KEY_HASH = 'sha256:0000000000000000000000000000000000000000000000000000000000000000';
const WEB_TRUST_COOKIE = '__Secure-bitkey_2fa';
// Some UI surfaces use -1 for the recovery-code settings dialog. Login itself follows
// the official Identity provider enum (RecoveryCode = 8), while request parsing remains
// compatible with older/local provider values.
const TWO_FACTOR_PROVIDER_RECOVERY_CODE_RESPONSE = '-1';
const TWO_FACTOR_PROVIDER_RECOVERY_CODE_ANDROID_REQUEST = 100;
// SECURITY FIX [P1]: reject plaintext HTTP on the token endpoint to prevent
// interception of access_token + PrivateKey + Key. Cloudflare terminates TLS,
// so we check X-Forwarded-Proto (set by the edge) or the URL scheme.
async function requireHttpsOrReject(request: Request): Promise<Response | null> {
  const forwarded = String(request.headers.get('X-Forwarded-Proto') || '').trim().toLowerCase();
  const urlProtocol = new URL(request.url).protocol;
  if (forwarded === 'https' || urlProtocol === 'https:') return null;
  return new Response(
    JSON.stringify({ error: 'https_required', error_description: 'This endpoint requires HTTPS.' }),
    {
      status: 403,
      headers: {
        'Content-Type': 'application/json',
        'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      },
    }
  );
}

function identityJsonResponse(data: unknown, status: number = 200): Response {
  return jsonResponse(data, status, { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
}

function resolveTotpSecret(userSecret: string | null): string | null {
  if (userSecret && isTotpEnabled(userSecret)) {
    return userSecret;
  }
  return null;
}

function resolveRefreshClientType(request: Request, body: Record<string, string>): string {
  if (shouldUseWebSession(request)) return 'web';
  const clientId = String(body.client_id || '').trim().toLowerCase();
  if (clientId === 'mobile') return 'mobile';
  if (clientId === 'browser' || clientId === 'desktop' || clientId === 'cli' || clientId === 'web') return clientId;
  // deep1320: whitelist only; an arbitrary client_id must not be
  // stored verbatim on the refresh-token record.
  return 'other';
}

async function persistAndResolveDeviceSession(
  storage: StorageService,
  userId: string,
  deviceInfo: ReturnType<typeof readAuthRequestDeviceInfo>
): Promise<{ identifier: string; sessionStamp: string } | null | 'banned' | 'revoked'> {
  if (!deviceInfo.deviceIdentifier) return null;
  const existing = await storage.getDevice(userId, deviceInfo.deviceIdentifier);
  // deep1680: banned devices are refused at login issuance too
  // (access/refresh refusal lives in AuthService).
  if (existing?.banned) return 'banned';
  const sessionStamp = String(existing?.sessionStamp || '').trim() || generateUUID();
  const saved = await storage.upsertDevice(
    userId,
    deviceInfo.deviceIdentifier,
    deviceInfo.deviceName,
    deviceInfo.deviceType,
    sessionStamp,
    { knownExisting: existing }
  );
  if (saved && existing) {
    // Upsert preserves an existing session stamp, so the final
    // stamp is known without a read-back round trip.
    return { identifier: deviceInfo.deviceIdentifier, sessionStamp };
  }
  if (saved) {
    // deep2520: first login of this device — a concurrent first
    // login may have won the upsert and preserved ITS stamp over
    // this candidate; re-read the stored stamp (first login only).
    // deep2760: a row deleted, banned or stamp-less at re-read is
    // a revocation — never fall back to the candidate stamp, which
    // no stored row backs.
    const persisted = await storage.getDevice(userId, deviceInfo.deviceIdentifier);
    const storedStamp = String(persisted?.sessionStamp || '').trim();
    if (!persisted || persisted.banned || !storedStamp) return 'revoked';
    return { identifier: deviceInfo.deviceIdentifier, sessionStamp: storedStamp };
  }
  const persisted = await storage.getDevice(userId, deviceInfo.deviceIdentifier);
  // deep2640: the row existed at lookup but the guarded upsert did
  // not land and it is gone (or recreated): it was deleted mid-login.
  // Refuse instead of issuing an unbound session that outlives the
  // revocation.
  if (existing && (!persisted || persisted.createdAt !== existing.createdAt)) return 'revoked';
  // deep2760: banned mid-login is refused the same way.
  if (persisted?.banned) return 'banned';
  // deep3600: the guarded upsert did not land and the stamp the
  // lookup saw has been rotated (or cleared) — adopting the new
  // stamp would hand this login a session the rotation meant to
  // kill. A lookup with an empty stamp may still adopt a stamp a
  // concurrent first fill landed.
  if (existing && String(existing.sessionStamp || '').trim() && persisted
    && String(persisted.sessionStamp || '').trim() !== sessionStamp) return 'revoked';
  // At the per-user device cap a brand-new device gets no device row (and
  // therefore no trust material or acting-device binding), but login
  // itself still succeeds: filling the cap must not lock the owner out
  // of a new client. Removing a device in the Web Vault frees a slot.
  if (!persisted) return null;
  if (!persisted.sessionStamp) throw new Error('Failed to persist device session');
  return { identifier: persisted.deviceIdentifier, sessionStamp: persisted.sessionStamp };
}

// deep3840: WebAuthn / client_credentials issuance re-check, mirroring
// the password grant's same-batch guard delete (deep3600). The refresh
// insert and a guard delete ride ONE D1 batch: the guard removes
// exactly the just-inserted token (keyed by its stored digest, the
// same sha256: form StorageService.refreshTokenKey writes) unless the
// user is still active with the verified security stamp, the verified
// credential still stands (caller-supplied predicate), and a bound
// device is still present, unbanned and on the session stamp this
// login resolved. A nonzero guard change count means a revocation
// landed mid-login: the caller refuses before any Key/PrivateKey is
// returned and no refresh token is left behind. Other sessions of the
// same user/device are never touched.
async function issueGuardedRefreshToken(
  env: Env,
  storage: StorageService,
  auth: AuthService,
  user: User,
  deviceSession: { identifier: string; sessionStamp: string } | null,
  clientType: string,
  credentialGuard: { userPredicate?: string; userBinds?: unknown[]; existsSql?: string; existsBinds?: unknown[] }
): Promise<string | null> {
  const prepared = await auth.prepareRefreshToken(user, deviceSession, clientType);
  const tokenKey = `sha256:${await sha256Hex(prepared.token)}`;
  const binds: unknown[] = [
    tokenKey, user.id, user.securityStamp, ...(credentialGuard.userBinds ?? []),
    ...(credentialGuard.existsBinds ?? []),
  ];
  let deviceSql = '';
  if (deviceSession) {
    deviceSql = " AND EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ? " +
      'AND banned = 0 AND session_stamp = ?)';
    binds.push(user.id, deviceSession.identifier, deviceSession.sessionStamp);
  }
  const guard = env.DB
    .prepare(
      'DELETE FROM refresh_tokens WHERE token = ? AND NOT (' +
      "EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?" +
      `${credentialGuard.userPredicate ?? ''})${credentialGuard.existsSql ?? ''}${deviceSql})`
    )
    .bind(...binds);
  const results = await storage.batchStatements([prepared.statement, guard]);
  return Number(results[1]?.meta?.changes ?? 0) > 0 ? null : prepared.token;
}

function readDevicePushToken(body: Record<string, string>): string {
  const value = readBodyValue(body, ['devicePushToken', 'DevicePushToken', 'device_push_token']);
  return typeof value === 'string' ? value.trim() : '';
}

async function persistIdentityDevicePushToken(
  env: Env,
  storage: StorageService,
  userId: string,
  deviceSession: { identifier: string; sessionStamp: string } | null,
  deviceType: number,
  body: Record<string, string>,
  request: Request
): Promise<void> {
  if (!deviceSession) return;
  const pushToken = readDevicePushToken(body);
  // deep1200: oversized tokens are dropped, never stored/relayed;
  // login itself is unaffected.
  if (!pushToken || pushToken.length > LIMITS.device.maxPushTokenLength) return;

  const device = await storage.getDevice(userId, deviceSession.identifier);
  if (!device) return;

  const pushUuid = device.pushUuid || generateUUID();
  const tokenChanged = pushToken !== String(device.pushToken || '')
    || pushUuid !== String(device.pushUuid || '');
  // deep3120: if the device row vanished concurrently the update
  // lands nowhere — do not register a relay installation for a
  // pushUuid nothing references.
  // deep5280: a failed relay registration rolls the stored token
  // back so the next login retries; login itself never fails here.
  // deep55440 I1: bind the write to the device incarnation read
  // above (createdAt) and reuse the device endpoint's re-read
  // verification — a device deleted/recreated (or banned/re-pointed)
  // during relay registration must not inherit this login's push
  // token; the helper unregisters and rolls back on mismatch.
  const registered = await persistPushTokenAndVerify(env, storage, {
    userId,
    deviceIdentifier: deviceSession.identifier,
    type: device.type || deviceType,
    pushUuid,
    pushToken,
    expectedCreatedAt: device.createdAt ?? null,
    previousPushToken: device.pushToken ?? null,
  });
  console.info('Mobile push token updated from identity token request', {
    userId,
    deviceIdentifier: deviceSession.identifier,
    deviceType: device.type || deviceType,
    pushUuid,
    pushTokenLength: pushToken.length,
    relayRegistered: registered,
  });
  // deep15840: same sampled audit as the device token endpoint —
  // only a persisted change, never the token value, no new budget.
  if (tokenChanged && registered) {
    await safeWriteAuditEventSampled(env, {
      actorUserId: userId,
      action: 'device.push_token.update',
      category: 'device',
      level: 'info',
      targetType: 'device',
      targetId: deviceSession.identifier,
      metadata: auditRequestMetadata(request),
    }, `device.push_token.update:${userId}:${deviceSession.identifier}`);
  }
}

function shouldUseWebSession(request: Request): boolean {
  return String(request.headers.get('X-NodeWarden-Web-Session') || '').trim() === '1';
}

function parseCookieValue(request: Request, name: string): string | null {
  const rawCookie = String(request.headers.get('Cookie') || '').trim();
  if (!rawCookie) return null;
  for (const part of rawCookie.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key !== name) continue;
    const value = rest.join('=').trim();
    if (!value) return null;
    try {
      return decodeURIComponent(value);
    } catch {
      return null;
    }
  }
  return null;
}

function readBodyValue(body: Record<string, string>, names: string[]): string | undefined {
  for (const name of names) {
    const value: unknown = body[name];
    // JSON bodies can carry non-strings despite the Record type;
    // downstream .trim()/comparisons must never see them. An empty
    // or blank alias must not shadow a later valid field, and a
    // numeric provider/token (e.g. twoFactorProvider: 0) is read
    // as its decimal string instead of being dropped.
    if (typeof value === 'string' && value.trim()) return value;
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return undefined;
}

function readBodyStringField(body: Record<string, string>, name: string): string {
  const value = body[name];
  return typeof value === 'string' ? value.trim() : '';
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Remember tokens are bound to the security stamp at issuance: the token
// carries a truncated hash tag of the stamp, and validation compares it
// against the user's current stamp before the stored-token lookup. Any
// stamp rotation (password/factor change, recovery, restore) therefore
// invalidates outstanding remember tokens even if a rotation path missed
// deleting the stored rows. The tag is a hash, so the stamp itself is not
// disclosed, and the random part still has to match the stored digest, so
// the tag cannot be forged onto a token the server never issued. Tokens
// issued before this binding carry no tag and are rejected, forcing one
// fresh 2FA challenge.
async function rememberTokenStampTag(securityStamp: string): Promise<string> {
  return (await sha256Hex(`bitkey-remember-stamp:${securityStamp}`)).slice(0, 32);
}

async function createRememberToken(securityStamp: string): Promise<string> {
  return `${createRefreshToken()}.${await rememberTokenStampTag(securityStamp)}`;
}

async function rememberTokenMatchesStamp(token: string, securityStamp: string): Promise<boolean> {
  const separator = token.lastIndexOf('.');
  if (separator <= 0) return false;
  const tag = token.slice(separator + 1);
  return constantTimeEquals(tag, await rememberTokenStampTag(securityStamp));
}

async function loginRateLimitKey(clientIdentifier: string, grantType: string, subject: string): Promise<string> {
  const subjectHash = await sha256Hex(`${grantType}:${String(subject || '').trim() || 'unknown'}`);
  return `${clientIdentifier}:login:${grantType}:${subjectHash}`;
}

async function accountRateLimitKey(grantType: string, subject: string): Promise<string> {
  const subjectHash = await sha256Hex(`${grantType}:${String(subject || '').trim() || 'unknown'}`);
  return `account:login:${grantType}:${subjectHash}`;
}

function buildRefreshCookie(request: Request, refreshToken: string, maxAgeSeconds: number): string {
  const isHttps = new URL(request.url).protocol === 'https:';
  const parts = [
    `${WEB_REFRESH_COOKIE}=${encodeURIComponent(refreshToken)}`,
    'Path=/identity/connect',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function buildClearedRefreshCookie(request: Request): string {
  return buildRefreshCookie(request, '', 0);
}

function setWebTrustCookie(response: Response, token: string | null): void {
  const maxAge = token ? TWO_FACTOR_REMEMBER_TTL_MS / 1000 : 0;
  response.headers.append('Set-Cookie',
    `${WEB_TRUST_COOKIE}=${encodeURIComponent(token ?? '')}; Path=/identity/connect; Secure; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`);
}

function withWebRefreshCookie(request: Request, response: Response, refreshToken: string | null): Response {
  const headers = new Headers(response.headers);
  headers.append(
    'Set-Cookie',
    refreshToken
      ? buildRefreshCookie(request, refreshToken, Math.floor(getRefreshTokenSlidingTtlMs('web') / 1000))
      : buildClearedRefreshCookie(request)
  );
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function buildPreloginResponse(email: string): Record<string, unknown> {
  const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = ACCOUNT_KDF;
  return {
    kdf: kdfType,
    kdfIterations,
    kdfMemory,
    kdfParallelism,
    // Current official servers expose the consolidated KDF model alongside
    // the legacy flat fields. Keep both shapes while clients migrate.
    kdfSettings: {
      kdfType,
      iterations: kdfIterations,
      memory: kdfMemory,
      parallelism: kdfParallelism,
    },
    salt: null,
    // Preserve the historic NodeWarden aliases for older integrations.
    KdfSettings: {
      KdfType: kdfType,
      Iterations: kdfIterations,
      Memory: kdfMemory,
      Parallelism: kdfParallelism,
    },
    Salt: email.toLowerCase(),
  };
}

function masterPasswordPolicyResponse(): TokenResponse['MasterPasswordPolicy'] {
  return {
    minComplexity: 4,
    minLength: 16,
    requireUpper: true,
    requireLower: true,
    requireNumbers: true,
    // Matches the Web UI gate (validateMasterPasswordStrength): all four
    // character classes, including a special character, are required.
    requireSpecial: true,
    enforceOnLogin: false,
    Object: 'masterPasswordPolicy',
    object: 'masterPasswordPolicy',
  };
}

async function twoFactorRequiredResponse(
  request: Request,
  env: Env,
  storage: StorageService,
  user?: User,
  message: string = 'Two factor required.',
  preloadedCredentials?: Awaited<ReturnType<StorageService['getAccountPasskeyCredentialsByUserId']>>
): Promise<Response> {
  // Match Bitwarden Identity: TwoFactorProviders2 lists enabled 2FA providers only.
  // Clients expose recovery-code entry points themselves; Android 2026.4 fails to
  // parse the challenge if an unknown recovery provider key such as "8" is included.
  const providers: string[] = [];
  let webAuthnOptions: Record<string, unknown> | null = null;
  if (!user || resolveTotpSecret(user.totpSecret)) providers.push(String(TWO_FACTOR_PROVIDER_AUTHENTICATOR));
  if (user && isYubiKeyEnabled(user)) providers.push(String(TWO_FACTOR_PROVIDER_YUBIKEY));
  if (user) {
    webAuthnOptions = await buildTwoFactorPasskeyAssertionOptions(request, env, storage, user, preloadedCredentials) as Record<string, unknown> | null;
    if (webAuthnOptions) providers.push(String(TWO_FACTOR_PROVIDER_WEBAUTHN));
  }
  const providers2: Record<string, Record<string, unknown> | null> = {};
  for (const provider of providers) {
    providers2[provider] = provider === String(TWO_FACTOR_PROVIDER_YUBIKEY)
      ? { Nfc: user?.yubikeyNfc ?? false }
      : provider === String(TWO_FACTOR_PROVIDER_WEBAUTHN) && webAuthnOptions
        ? webAuthnOptions
        : null;
  }
  const customResponse = {
    TwoFactorProviders: providers,
    TwoFactorProviders2: providers2,
    SsoEmail2faSessionToken: null,
    MasterPasswordPolicy: masterPasswordPolicyResponse(),
  };

  // Bitwarden clients rely on these fields to trigger the 2FA UI flow.
  return identityJsonResponse(
    {
      error: 'invalid_grant',
      error_description: message,
      Error: 'invalid_grant',
      ErrorDescription: message,
      ErrorMessage: message,
      TwoFactorProviders: customResponse.TwoFactorProviders,
      TwoFactorProviders2: customResponse.TwoFactorProviders2,
      // Required by current Android parser (nullable value is acceptable).
      SsoEmail2faSessionToken: customResponse.SsoEmail2faSessionToken,
      MasterPasswordPolicy: customResponse.MasterPasswordPolicy,
      CustomResponse: customResponse,
      ErrorModel: {
        Message: message,
        Object: 'error',
      },
    },
    400
  );
}

// deep49440 H7: every identity 429 carries Retry-After (seconds,
// at least 1) so clients back off instead of hammering the budget.
function retryAfterHeader(retryAfterSeconds: number | undefined | null): Record<string, string> {
  const seconds = Math.max(1, Math.ceil(Number(retryAfterSeconds) || 0));
  return { 'Retry-After': String(seconds) };
}

function failedLoginResponse(
  result: { locked: boolean; retryAfterSeconds?: number },
  message: string
): Response {
  // The login and account-budget slots were reserved before
  // verification; a failure simply keeps them counted.
  if (result.locked) {
    return identityErrorResponse(
      `Too many failed login attempts. Account locked for ${Math.ceil(result.retryAfterSeconds! / 60)} minutes.`,
      'TooManyRequests',
      429,
      retryAfterHeader(result.retryAfterSeconds)
    );
  }
  return identityErrorResponse(message, 'invalid_grant', 400);
}

async function recordFailedTwoFactorAndBuildResponse(
  env: Env,
  request: Request,
  rateLimit: RateLimitService,
  loginIdentifier: string,
  user: User,
  provider: string,
  reason: string,
  deviceIdentifier: string | null | undefined
): Promise<Response> {
  const failed = await rateLimit.recordFailedLogin(loginIdentifier);
  // A correct password followed by repeated bad second factors is the
  // clearest signal of a leaked master password, yet it used to leave
  // no audit trace at all (only bad passwords were logged). Record it
  // sampled like bad-password failures — repeats coalesce into a
  // count, the locking failure always writes — with provider/reason
  // only: never the submitted token, OTP, recovery code or assertion.
  // deep1800: the provider string is attacker-controlled; an unknown
  // value must not mint unbounded audit sample keys / metadata.
  const auditProvider = ['0', '3', '5', '7', '8', '-1', '100'].includes(provider.trim())
    ? provider.trim()
    : 'unsupported';
  await safeWriteAuditEventSampled(env, {
    actorUserId: user.id,
    action: 'auth.login.failed.bad_two_factor',
    category: 'auth',
    level: 'warn',
    targetType: 'user',
    targetId: user.id,
    metadata: {
      grantType: 'password',
      provider: auditProvider,
      reason,
      deviceIdentifier: deviceIdentifier ?? undefined,
      ...auditRequestMetadata(request),
    },
  }, `auth.login.failed.bad_two_factor:${user.id}:${auditProvider}`, { force: failed.locked });
  if (failed.locked) {
    return identityErrorResponse(
      `Too many failed login attempts. Account locked for ${Math.ceil(failed.retryAfterSeconds! / 60)} minutes.`,
      'TooManyRequests',
      429,
      retryAfterHeader(failed.retryAfterSeconds)
    );
  }
  return identityErrorResponse('Two-step token is invalid. Try again.', 'invalid_grant', 400);
}

// POST /identity/connect/token
export async function handleToken(request: Request, env: Env): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const rateLimit = new RateLimitService(env.DB);

  let body: Record<string, string>;
  const contentType = request.headers.get('content-type') || '';
  try {
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const formData = await request.formData();
      body = Object.fromEntries(formData.entries()) as Record<string, string>;
    } else {
      body = await request.json();
    }
  } catch {
    return identityErrorResponse('Invalid request payload', 'invalid_request', 400);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return identityErrorResponse('Invalid request payload', 'invalid_request', 400);
  }

  // SECURITY FIX [P1]: enforce HTTPS before issuing credentials.
  const httpsCheck = await requireHttpsOrReject(request);
  if (httpsCheck) return httpsCheck;

  const grantType = body.grant_type;
  // deep1320: web-session Origin check unified for every grant
  // (password, webauthn, refresh, client_credentials, send_access):
  // an explicit cross-origin Origin/Referer is refused. Absent
  // headers stay allowed (non-browser clients, existing tests).
  if (shouldUseWebSession(request)) {
    const selfOrigin = new URL(request.url).origin;
    const origin = request.headers.get('Origin');
    const referer = request.headers.get('Referer');
    let refererOrigin: string | null = null;
    if (referer) {
      try { refererOrigin = new URL(referer).origin; } catch { refererOrigin = 'invalid'; }
    }
    if ((origin && origin !== selfOrigin) || (refererOrigin && refererOrigin !== selfOrigin)) {
      return identityErrorResponse('Invalid web origin', 'invalid_request', 403);
    }
  }
  // deep1320: credential field length caps before hashing/parsing.
  const credentialCaps: Array<[unknown, number]> = [
    // deep17040: each alias capped separately — a short first
    // spelling must not shadow an overlong second one (readBodyValue
    // skips blank aliases, so the huge one can still be the token).
    [body.twoFactorToken, 16384],
    [body.TwoFactorToken, 16384],
    [body.refresh_token, 4096],
    [body.client_secret, 4096],
    [body.token, 8192],
    [body.client_id, 128],
  ];
  for (const [value, cap] of credentialCaps) {
    if (typeof value === 'string' && value.length > cap) {
      return identityErrorResponse('Invalid request payload', 'invalid_request', 400);
    }
  }
  const clientIdentifier = getClientIdentifier(request);
  if (!clientIdentifier && grantType !== 'refresh_token') {
    await safeWriteAuditEventSampled(env, {
      action: 'auth.client_ip.missing',
      category: 'auth',
      level: 'error',
      targetType: 'tokenEndpoint',
      metadata: { grantType, reason: 'client_ip_missing', ...auditRequestMetadata(request) },
    }, 'auth.client_ip.missing:tokenEndpoint');
    return identityErrorResponse(
      'Authentication is temporarily unavailable',
      'temporarily_unavailable',
      503,
      { 'Retry-After': '5' }
    );
  }

  if (grantType === 'password') {
    // Login with password
    const webSession = shouldUseWebSession(request);
    const trustCookie = webSession ? parseCookieValue(request, WEB_TRUST_COOKIE) : null;
    const email = typeof body.username === 'string' ? body.username.trim().toLowerCase() : undefined;
    const passwordHash = typeof body.password === 'string' ? body.password : undefined;
    const authRequestId = readBodyValue(body, ['authRequest', 'AuthRequest']);
    const twoFactorToken = readBodyValue(body, ['twoFactorToken', 'TwoFactorToken']);
    const twoFactorProvider = readBodyValue(body, ['twoFactorProvider', 'TwoFactorProvider']);
    const twoFactorRemember = readBodyValue(body, ['twoFactorRemember', 'TwoFactorRemember']);
    const deviceInfo = readAuthRequestDeviceInfo(body, request);

    if (!email || !passwordHash) {
      // Bitwarden clients expect OAuth-style error fields.
      return identityErrorResponse('Email and password are required', 'invalid_request', 400);
    }
    // Length caps before any rate-limit key hashing, user lookup or
    // password KDF (deep1200), matching recover-2fa: a real email
    // fits 254 chars and a real master-password hash is a short
    // base64 string, so an overlong value can never authenticate —
    // refuse it with the generic credential error instead of
    // hashing/querying attacker-sized input.
    if (email.length > 254 || passwordHash.length > 1024) {
      return identityErrorResponse('Username or password is incorrect. Try again', 'invalid_grant', 400);
    }
    const loginIdentifier = await loginRateLimitKey(clientIdentifier!, grantType, email);
    const accountIdentifier = await accountRateLimitKey(grantType, email);

    // Reserve both guess-budget slots before user lookup (reduces
    // user-enumeration signal) and concurrently: each is an atomic
    // upsert on its own row, and over remote D1 serial reservations
    // added a full round trip to every login. Cross-IP account
    // budget: rotating source IPs must not multiply the guess budget
    // for one account; success refunds both slots.
    // One D1 batch for both reservations (one remote round trip).
    // speedfix: the user lookup is independent of the reservation
    // outcome (verification below still waits for both, and a
    // denied budget still refunds and refuses before any password
    // work), so both ride one stage instead of two serial trips.
    const [{ login: loginCheck, account: accountCheck }, lookup] = await Promise.all([
      rateLimit.reserveLoginBudgets(loginIdentifier, accountIdentifier),
      storage.getLoginLookup(email, deviceInfo.deviceIdentifier),
    ]);
    if (!loginCheck.allowed || !accountCheck.allowed) {
      await Promise.all([
        loginCheck.allowed ? rateLimit.refundLoginReservation(loginCheck.reservationKey) : Promise.resolve(),
        accountCheck.allowed
          ? rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor })
          : Promise.resolve(),
      ]);
      const retryAfterSeconds = !loginCheck.allowed
        ? loginCheck.retryAfterSeconds!
        : accountCheck.retryAfterSeconds!;
      return identityErrorResponse(
        `Too many failed login attempts. Try again in ${Math.ceil(retryAfterSeconds / 60)} minutes.`,
        'TooManyRequests',
        429,
        retryAfterHeader(retryAfterSeconds)
      );
    }
    const user = lookup.user;
    let valid = false;
    let passwordValid = false;
    let effectiveWebAuthnCredentials = lookup.twoFactorCredentials;
    const normalizedAuthRequestId = String(authRequestId || '').trim();
    if (normalizedAuthRequestId) {
      // Auth-request (login approval) key exchange was RSA-based and
      // has been deleted; such grants are never valid. Pay the same
      // KDF cost so the rejection is not a timing oracle.
      await auth.performDummyPasswordWork(passwordHash);
      valid = false;
    } else {
      passwordValid =
        await auth.verifyPassword(passwordHash, user?.masterPasswordHash ?? null, user?.email ?? email);
      valid = !!user && user.status === 'active' && passwordValid && !lookup.device?.banned;
    }
    if (!valid || !user || validateKdfConfig(user)) {
      // deep6000: a CORRECT password refused only for banned
      // device / inactive account / invalid KDF config is not a
      // guess: refund the cross-IP account slot (the IP failure
      // below still records), or a banned stolen device that
      // knows the password can burn the owner's 5/hour account
      // budget and lock password login on every other device.
      if (passwordValid && user) {
        await rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor })
          .catch(() => undefined);
      }
      const failed = await rateLimit.recordFailedLogin(loginIdentifier);
      // deep1800: a correct password from a banned device is its own
      // audit signal, not a bad-password failure.
      const action = user && user.status !== 'active'
        ? 'auth.login.failed.user_inactive'
        : passwordValid && lookup.device?.banned
          ? 'auth.login.failed.device_banned'
          : normalizedAuthRequestId ? 'auth.login.failed.bad_auth_request' : 'auth.login.failed.bad_password';
      // Sampled: repeated failures against one account (or unknown
      // accounts as one bucket) coalesce into a count instead of one
      // D1 audit insert per guess; the locking failure always writes.
      await safeWriteAuditEventSampled(env, {
        actorUserId: user?.id,
        action,
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user?.id,
        metadata: {
          grantType,
          deviceIdentifier: deviceInfo.deviceIdentifier,
          ...auditRequestMetadata(request),
        },
      }, `${action}:${user?.id ?? 'unknown'}`, { force: failed.locked });
      return failedLoginResponse(failed, 'Username or password is incorrect. Try again');
    }

    // Optional 2FA: enabled by any supported per-user provider.
    let trustedTwoFactorTokenToReturn: string | undefined;
    let passedByRememberToken = false;
    // deep14640: captured for the login-success audit row below —
    // which provider actually passed (or remember-token trust, and
    // whether a fresh remember token is about to be issued) was
    // previously invisible in the success record.
    let loginTwoFactorProvider: string | null = null;
    // deep2760: remember-token issuance is deferred until the
    // device session is resolved below.
    let rememberTokenPending = false;
    const effectiveTotpSecret = resolveTotpSecret(user.totpSecret);
    const effectiveYubiKeyPublicIds = userYubiKeyPublicIds(user);
    if (effectiveTotpSecret || effectiveYubiKeyPublicIds.length > 0 || effectiveWebAuthnCredentials.length > 0) {
      const normalizedTwoFactorProvider = String(twoFactorProvider ?? '').trim();
      loginTwoFactorProvider = normalizedTwoFactorProvider || null;
      const usingRememberProvider = normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_REMEMBER);
      const normalizedTwoFactorToken = webSession && usingRememberProvider
        ? trustCookie ?? ''
        : String(twoFactorToken ?? '').trim();
      let rememberRequested = ['1', 'true', 'True', 'TRUE', 'on', 'yes', 'Yes', 'YES'].includes(String(twoFactorRemember || '').trim());
      const hasProvider = normalizedTwoFactorProvider.length > 0;
      const hasToken = normalizedTwoFactorToken.length > 0;

      // Upstream-compatible behavior: if 2FA is required and either provider or token is missing,
      // respond with a 2FA challenge payload.
      if (!hasProvider || !hasToken) {
        // Refunds ride one batch, concurrent with the challenge
        // response (which may save a passkey challenge row).
        const [, challenge] = await Promise.all([
          storage.batchStatements(
            rateLimit.loginRefundStatements(loginIdentifier, loginCheck.reservationKey, accountIdentifier, accountCheck.windowAnchor)
          ),
          twoFactorRequiredResponse(request, env, storage, user, 'Two factor required.', effectiveWebAuthnCredentials),
        ]);
        return challenge;
      }

      const failTwoFactor = async (reason: string) => {
          return recordFailedTwoFactorAndBuildResponse(
          env, request, rateLimit, loginIdentifier, user,
          normalizedTwoFactorProvider, reason, deviceInfo.deviceIdentifier
        );
      };

      if (usingRememberProvider) {
        if (deviceInfo.deviceIdentifier && await rememberTokenMatchesStamp(normalizedTwoFactorToken, user.securityStamp)) {
          const trustedUserId = await storage.getTrustedTwoFactorDeviceTokenUserId(
            normalizedTwoFactorToken,
            deviceInfo.deviceIdentifier,
            webSession
          );
          passedByRememberToken = trustedUserId === user.id;
        }

        // Remember token missing/invalid/expired should re-enter the 2FA challenge flow.
        if (!passedByRememberToken) {
          // deep25440 A-L2: a presented remember token that fails
          // validation (stale stamp tag, wrong device/user, expired)
          // deletes its own server row by digest instead of leaving
          // it to linger until expiry — the stamp check above used
          // to short-circuit before any lookup, so rotated-stamp
          // rows were never cleaned. Best-effort: the re-challenge
          // below is unchanged either way.
          if (normalizedTwoFactorToken && normalizedTwoFactorToken.length <= 4096) {
            await storage.deleteTrustedTwoFactorDeviceToken(
              normalizedTwoFactorToken, webSession).catch(() => undefined);
          }
          // Probing with forged/expired remember tokens is invisible
          // otherwise; audit it sampled (the token itself is never
          // recorded) without changing the re-challenge behavior.
          await safeWriteAuditEventSampled(env, {
            actorUserId: user.id,
            action: 'auth.login.failed.bad_two_factor',
            category: 'auth',
            level: 'warn',
            targetType: 'user',
            targetId: user.id,
            metadata: {
              grantType: 'password',
              provider: normalizedTwoFactorProvider,
              reason: 'remember_token_invalid',
              deviceIdentifier: deviceInfo.deviceIdentifier ?? undefined,
              ...auditRequestMetadata(request),
            },
          }, `auth.login.failed.bad_two_factor:${user.id}:${normalizedTwoFactorProvider}`);
          // deep1320: an invalid remember token keeps the account
          // reservation charged; only the IP slot is refunded, so
          // forged/expired remember probing across IPs still counts
          // against the account budget.
          const [, challenge] = await Promise.all([
            storage.batchStatements(
              rateLimit.loginIpRefundStatements(loginIdentifier, loginCheck.reservationKey)
            ),
            twoFactorRequiredResponse(request, env, storage, user, 'Two factor required.', effectiveWebAuthnCredentials),
          ]);
          if (webSession) setWebTrustCookie(challenge, null);
          return challenge;
        }
      } else if (normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_AUTHENTICATOR)) {
        if (!effectiveTotpSecret) {
          return failTwoFactor('totp_not_enrolled');
        }
        // TOTP guesses draw on their own 5/hour account budget
        // (totpMaxAttemptsPerHour), reserved before verification and
        // refunded on success; the 5/hour master-password budget
        // above is unchanged. Exhaustion refunds the login/account
        // slots (the code was never checked) and refuses with 429,
        // so other second factors stay usable.
        const totpBudgetKey = `account:totp:${await sha256Hex(user.id)}`;
        const totpBudget = await rateLimit.reserveAccountLoginAttempt(totpBudgetKey, {
          maxAttempts: LIMITS.rateLimit.totpMaxAttemptsPerHour,
        });
        if (!totpBudget.allowed) {
          await storage.batchStatements(
            rateLimit.loginRefundStatements(loginIdentifier, loginCheck.reservationKey, accountIdentifier, accountCheck.windowAnchor)
          ).catch(() => undefined);
              return identityErrorResponse(
            `Too many failed two-factor attempts. Try again in ${Math.ceil((totpBudget.retryAfterSeconds ?? 3600) / 60)} minutes.`,
            'TooManyRequests',
            429,
            retryAfterHeader(totpBudget.retryAfterSeconds ?? 3600)
          );
        }
        const matchedCounter = await findMatchingTotpCounter(effectiveTotpSecret, normalizedTwoFactorToken);
        if (matchedCounter == null) {
          return failTwoFactor('totp_invalid');
        }
        const consumed = await storage.consumeTotpLoginCounter(user.id, matchedCounter);
        if (!consumed) {
          return failTwoFactor('totp_replayed');
        }
        await rateLimit.refundAccountLoginAttempt(totpBudgetKey, { windowAnchor: totpBudget.windowAnchor })
          .catch(() => undefined);
      } else if (normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_YUBIKEY)) {
        const publicId = yubiKeyPublicIdFromOtp(normalizedTwoFactorToken);
        if (!publicId || !effectiveYubiKeyPublicIds.includes(publicId)) {
          return failTwoFactor('yubikey_unknown_key');
        }
        let credentials = await getYubicoCredentials(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
        let initializedWithCurrentOtp = false;
        if (!credentials) {
          if (user.role !== 'admin') {
            return failTwoFactor('yubikey_init_requires_admin');
          }
          const initialized = await initializeYubicoCredentialsOnce(env.DB, user.email, normalizedTwoFactorToken, env.ACCOUNT_ENCRYPTION_KEY);
          if (!initialized) {
            return failTwoFactor('yubikey_init_failed');
          }
          credentials = initialized.credentials;
          initializedWithCurrentOtp = initialized.created;
        }
        if (!initializedWithCurrentOtp && !await verifyYubicoOtp(env, normalizedTwoFactorToken, credentials)) {
          return failTwoFactor('yubikey_invalid');
        }
      } else if (normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_WEBAUTHN)) {
        if (!effectiveWebAuthnCredentials.length) {
          return failTwoFactor('webauthn_not_enrolled');
        }
        let deviceResponse: unknown;
        try {
          deviceResponse = JSON.parse(normalizedTwoFactorToken);
        } catch {
          return failTwoFactor('webauthn_malformed');
        }
        try {
          await assertTwoFactorPasskeyCredential(request, env, storage, user, deviceResponse);
        } catch {
          return failTwoFactor('webauthn_invalid');
        }
      } else if (
        normalizedTwoFactorProvider === TWO_FACTOR_PROVIDER_RECOVERY_CODE_RESPONSE ||
        normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_RECOVERY_CODE) ||
        normalizedTwoFactorProvider === String(TWO_FACTOR_PROVIDER_RECOVERY_CODE_ANDROID_REQUEST)
      ) {
        if (!recoveryCodeEquals(normalizedTwoFactorToken, user.totpRecoveryCode)) {
          return failTwoFactor('recovery_code_invalid');
        }
        const previousSecurityStamp = user.securityStamp;
        user.totpSecret = null;
        user.yubikeyKey1 = null;
        user.yubikeyKey2 = null;
        user.yubikeyKey3 = null;
        user.yubikeyKey4 = null;
        user.yubikeyKey5 = null;
        user.yubikeyNfc = false;
        // No residual recovery code: all factors are stripped, so a fresh
        // code would linger and be inherited by the next first factor.
        // The next first-factor enrollment mints a new code.
        user.totpRecoveryCode = null;
        user.apiKey = null;
        user.securityStamp = generateUUID();
        user.updatedAt = new Date().toISOString();
        // One D1 batch: clear recovery code, rotate stamp and clear user-row
        // factors first, then delete passkey credentials (both purposes —
        // a planted login-purpose passkey would otherwise keep bypassing
        // password + 2FA), refresh and trusted-device tokens. CAS on the
        // previous stamp makes a concurrent change abort the whole batch
        // instead of leaving a half-recovered account.
        try {
          await storage.applyTwoFactorRecovery(user, previousSecurityStamp);
        } catch (error) {
          if (error instanceof UserWriteConflictError) {
            // Correct password+code, lost stamp race: refund the
            // login/account budget slots instead of charging a
            // valid attempt against the 5/hour budgets.
            await storage.batchStatements(
              rateLimit.loginRefundStatements(
                loginIdentifier, loginCheck.reservationKey,
                accountIdentifier, accountCheck.windowAnchor)
            ).catch(() => undefined);
            return identityErrorResponse(
              'Account changed concurrently; retry the login',
              'invalid_grant', 409);
          }
          throw error;
        }
        notifyUserLogout(env, user.id);
        // Stripping every second factor via the recovery code is one
        // of the most security-relevant events on the account; it must
        // be visible in the audit log as its own event, not only as a
        // later ordinary login success. No code material is recorded.
        await safeWriteAuditEvent(env, {
          actorUserId: user.id,
          action: 'auth.two_factor.recovery_code.used',
          category: 'security',
          level: 'security',
          targetType: 'user',
          targetId: user.id,
          metadata: {
            grantType: 'password',
            provider: normalizedTwoFactorProvider,
            reason: 'all_factors_stripped',
            deviceIdentifier: deviceInfo.deviceIdentifier ?? undefined,
            ...auditRequestMetadata(request),
          },
        });
        rememberRequested = false;
      } else {
        // Unsupported provider for this server profile behaves as an invalid 2FA attempt.
        return failTwoFactor('unsupported_provider');
      }

      // Upstream behavior: do not issue a new remember token when auth itself used remember provider.
      // deep2760: only mark it pending here — the device row is not
      // upserted yet, so saving now could mint trust for a device
      // that is deleted/banned (or never lands) before the session
      // is resolved. Issuance happens after deviceSession below.
      if (rememberRequested && !passedByRememberToken && deviceInfo.deviceIdentifier) {
        rememberTokenPending = true;
      }
    }

    if (!normalizedAuthRequestId) {
      await auth.upgradePasswordVerifier(user, passwordHash);
    }

    // Persist device only after successful password + (optional) 2FA
    // verification. The device upsert and both budget clears ride
    // ONE D1 batch (one remote round trip); the success audit write
    // runs concurrently and stays failure-isolated. The presenting
    // device row came from the login lookup batch, so no re-read.
    const candidateStamp = String(lookup.device?.sessionStamp || '').trim() || generateUUID();
    const finalStatements: D1PreparedStatement[] = [];
    if (deviceInfo.deviceIdentifier) {
      finalStatements.push(storage.deviceUpsertStatement(
        lookup.device, user.id, deviceInfo.deviceIdentifier,
        deviceInfo.deviceName, deviceInfo.deviceType, candidateStamp
      ));
    }
    finalStatements.push(
      ...rateLimit.loginSuccessClearStatements(loginIdentifier, loginCheck.reservationKey, accountIdentifier, accountCheck.windowAnchor)
    );
    // Refresh-token insert rides the same batch. Its device binding
    // uses the predicted session: the presenting row already exists,
    // or the lookup count shows room under the device cap, so the
    // upsert in this batch will persist it. A concurrent registration
    // filling the cap in between only costs this refresh token its
    // device binding validity (re-login), never access.
    const predictedDeviceSession = deviceInfo.deviceIdentifier
      && (lookup.device || lookup.deviceCount < LIMITS.device.maxDevicesPerUser)
      ? { identifier: deviceInfo.deviceIdentifier, sessionStamp: candidateStamp }
      : null;
    const preparedRefresh = await auth.prepareRefreshToken(
      user, predictedDeviceSession, resolveRefreshClientType(request, body)
    );
    finalStatements.push(preparedRefresh.statement);
    // deep3600: user banned or security stamp rotated after the
    // login lookup must not leave this batch having minted a
    // session. The refresh insert itself is unguarded, so a
    // same-batch guard delete rides right behind it: it removes
    // the just-inserted token (and any equally stale same-stamp
    // tokens) only while the user is no longer active with the
    // stamp this login verified. No extra round trip; a nonzero
    // change count below refuses the login before Key issuance.
    const refreshGuardIndex = finalStatements.length;
    finalStatements.push(env.DB
      .prepare(
        'DELETE FROM refresh_tokens WHERE user_id = ? AND security_stamp = ? ' +
        "AND NOT EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?)"
      )
      .bind(user.id, user.securityStamp, user.id, user.securityStamp));
    // Success audit is written after deviceSession resolution
    // below: a batch failure or a refused login must not leave a
    // login-success audit row behind.
    const finalResults = await storage.batchStatements(finalStatements);
    if (Number(finalResults[refreshGuardIndex]?.meta?.changes ?? 0) > 0) {
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    let deviceSession: { identifier: string; sessionStamp: string } | null = null;
    if (deviceInfo.deviceIdentifier) {
      const upsertChanges = Number(finalResults[0]?.meta?.changes ?? 0);
      const lookupStamp = String(lookup.device?.sessionStamp || '').trim();
      if (upsertChanges > 0 && lookup.device && lookupStamp) {
        // Upsert preserves an existing session stamp, so the final
        // stamp is known without a read-back round trip.
        deviceSession = { identifier: deviceInfo.deviceIdentifier, sessionStamp: candidateStamp };
      } else if (upsertChanges > 0) {
        // deep2520: first login of this device — a concurrent first
        // login may have won the upsert, in which case ITS stamp was
        // preserved and this login's candidate never landed. Issuing
        // tokens bound to the candidate would hand back a session
        // that is invalid on first use. Re-read the stored stamp
        // (first login only) and rebind the refresh token to it.
        // deep23040: an existing row whose lookup stamp was empty
        // is the same race (concurrent first fill), so it takes
        // this re-read + rebind path too instead of assuming the
        // candidate landed.
        const persisted = await storage.getDevice(user.id, deviceInfo.deviceIdentifier);
        const storedStamp = String(persisted?.sessionStamp || '').trim();
        // deep2760: deleted, banned or stamp-less at re-read is a
        // revocation — drop the refresh token minted in the batch
        // and refuse instead of issuing an unbound access token.
        // deep23040: for the empty-stamp existing row, a recreated
        // row (different created_at) is likewise a revocation.
        if (!persisted || persisted.banned || !storedStamp
          || (lookup.device && persisted.createdAt !== lookup.device.createdAt)) {
          await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
          return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
        }
        if (storedStamp !== candidateStamp) {
          // deep2760: confirm the row being rebound to is still the
          // same row (created_at + stamp, not banned) — a delete +
          // recreate in between must not inherit this refresh token.
          const confirm = await storage.getDevice(user.id, deviceInfo.deviceIdentifier);
          if (!confirm || confirm.banned || confirm.createdAt !== persisted.createdAt
            || String(confirm.sessionStamp || '').trim() !== storedStamp) {
            await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
            return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
          }
          const rebound = await storage.rebindRefreshTokenDeviceStamp(
            preparedRefresh.token, candidateStamp, storedStamp
          ).catch(() => false);
          if (!rebound) {
            await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
            return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
          }
        }
        deviceSession = { identifier: deviceInfo.deviceIdentifier, sessionStamp: storedStamp };
      } else if (lookup.device) {
        // Row vanished mid-login (concurrent delete): re-read once.
        // deep2640: if it is gone (or recreated), the delete was a
        // revocation — drop the refresh token minted in the batch
        // and refuse this login instead of issuing an unbound
        // session that outlives it.
        const persisted = await storage.getDevice(user.id, deviceInfo.deviceIdentifier);
        if (!persisted || persisted.createdAt !== lookup.device.createdAt) {
          await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
          return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
        }
        // deep2760: banned or stamp-less after the batch refuses
        // the same way instead of issuing an unbound session.
        if (persisted.banned || !String(persisted.sessionStamp || '').trim()) {
          await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
          return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
        }
        // deep3600: stamp rotated mid-login (guarded upsert did
        // not land) refuses instead of adopting the new stamp.
        // An empty lookup stamp may still adopt a concurrent fill.
        if (lookupStamp
          && String(persisted.sessionStamp || '').trim() !== candidateStamp) {
          await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
          return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
        }
        // deep23040: empty lookup stamp + concurrent first fill —
        // the guarded upsert did not land precisely because the
        // fill's stamp is neither empty nor this candidate.
        // Adopting it for the access token while the refresh token
        // stays pre-bound to the candidate hands back a session
        // dead on first refresh; rebind like the first-login path.
        if (persisted.sessionStamp !== candidateStamp) {
          const confirm = await storage.getDevice(user.id, deviceInfo.deviceIdentifier);
          if (!confirm || confirm.banned || confirm.createdAt !== persisted.createdAt
            || confirm.sessionStamp !== persisted.sessionStamp) {
            await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
            return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
          }
          const rebound = await storage.rebindRefreshTokenDeviceStamp(
            preparedRefresh.token, candidateStamp, persisted.sessionStamp
          ).catch(() => false);
          if (!rebound) {
            await storage.deleteRefreshToken(preparedRefresh.token).catch(() => undefined);
            return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
          }
        }
        deviceSession = { identifier: persisted.deviceIdentifier, sessionStamp: persisted.sessionStamp };
      }
      // At the per-user device cap a brand-new device gets no device
      // row (and therefore no trust material or acting-device
      // binding), but login itself still succeeds: filling the cap
      // must not lock the owner out of a new client.
    }
    // deep11040: success audit only now that deviceSession
    // resolution passed — a login refused above (deleted/banned/
    // stamp-rotated device) must not leave a login-success row.
    // Budget clears in the final batch are unchanged.
    await safeWriteAuditEvent(env, {
      actorUserId: user.id,
      action: 'auth.login.success',
      category: 'auth',
      level: 'info',
      targetType: 'user',
      targetId: user.id,
      metadata: {
        grantType,
        webSession: shouldUseWebSession(request),
        deviceIdentifier: deviceInfo.deviceIdentifier,
        deviceType: deviceInfo.deviceType,
        twoFactorProvider: loginTwoFactorProvider,
        passedByRememberToken,
        rememberTokenPending,
        ...auditRequestMetadata(request),
      },
    });
    // deep2760: remember token issuance, now that the device
    // session is resolved. Guard on fresh state — user still
    // active with the stamp the token is bound to, device row
    // present, not banned, session stamp matching this login.
    // Any miss (including no device row at the cap) simply skips
    // the token; the login itself is unaffected.
    if (rememberTokenPending && deviceSession) {
      // deep20640: primary-anchored guard reads — a lagging replica
      // could miss a just-landed ban/stamp rotation and mint (or keep)
      // remember trust the fresh state already revoked.
      const primaryStorage = new StorageService(
        primaryConsistentDb(env.DB), env.ACCOUNT_ENCRYPTION_KEY);
      const guardHolds = async (): Promise<boolean> => {
        const [freshUser, freshDevice] = await Promise.all([
          primaryStorage.getUserById(user.id),
          primaryStorage.getDevice(user.id, deviceSession.identifier),
        ]);
        return !!freshUser && freshUser.status === 'active'
          && freshUser.securityStamp === user.securityStamp
          && !!freshDevice && !freshDevice.banned
          && String(freshDevice.sessionStamp || '').trim() === deviceSession.sessionStamp;
      };
      if (await guardHolds().catch(() => false)) {
        const rememberToken = await createRememberToken(user.securityStamp);
        const rememberSaved = await storage.saveTrustedTwoFactorDeviceToken(
          rememberToken,
          user.id,
          deviceSession.identifier,
          Date.now() + TWO_FACTOR_REMEMBER_TTL_MS,
          webSession
        ).catch(() => false);
        if (rememberSaved) {
          // Re-check after the save: state that flipped during it
          // (ban/delete/stamp rotation) retires the token just
          // minted instead of leaving live trust behind.
          if (await guardHolds().catch(() => false)) {
            trustedTwoFactorTokenToReturn = rememberToken;
          } else {
            await storage.deleteTrustedTwoFactorTokensByDevice(user.id, deviceSession.identifier)
              .catch(() => undefined);
          }
        }
      }
    }
    if (deviceSession) {
      // Best-effort: login already committed; a push-token write
      // failure must not turn it into a 500.
      await persistIdentityDevicePushToken(env, storage, user.id, deviceSession, deviceInfo.deviceType, body, request)
        .catch(() => undefined);
    }
    const accessToken = await auth.generateAccessToken(user, deviceSession);
    const refreshToken = preparedRefresh.token;
    const accountKeys = buildAccountKeys(user);
    const userDecryptionOptions = buildUserDecryptionOptions(user);

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: LIMITS.auth.accessTokenTtlSeconds,
      token_type: 'Bearer',
      ...(shouldUseWebSession(request) ? { web_session: true } : { refresh_token: refreshToken }),
      ...(!webSession && trustedTwoFactorTokenToReturn ? { TwoFactorToken: trustedTwoFactorTokenToReturn } : {}),
      Key: user.key,
      PrivateKey: user.privateKey,
      AccountKeys: accountKeys,
      accountKeys: accountKeys,
      Kdf: user.kdfType,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ForcePasswordReset: false,
      ResetMasterPassword: false,
      MasterPasswordPolicy: masterPasswordPolicyResponse(),
      ApiUseKeyConnector: false,
      scope: 'api offline_access',
      unofficialServer: true,
      UserDecryptionOptions: userDecryptionOptions,
      userDecryptionOptions: userDecryptionOptions,
    };

    const baseResponse = identityJsonResponse(response);
    if (!webSession) return baseResponse;
    const webResponse = withWebRefreshCookie(request, baseResponse, refreshToken);
    if (!passedByRememberToken && (trustCookie || trustedTwoFactorTokenToReturn)) {
      if (trustCookie) await storage.revokeWebDeviceTrust(trustCookie).catch(() => undefined);
      setWebTrustCookie(webResponse, trustedTwoFactorTokenToReturn ?? null);
    }
    return webResponse;

  } else if (grantType === 'webauthn') {
    const token = readBodyStringField(body, 'token');
    // deep1080: constant subject — keying by the per-challenge token
    // gave every attempt a fresh failure budget.
    const loginIdentifier = await loginRateLimitKey(clientIdentifier!, grantType, 'passkey');
    const loginCheck = await rateLimit.checkLoginAttempt(loginIdentifier);
    if (!loginCheck.allowed) {
      return identityErrorResponse(
        `Too many failed login attempts. Try again in ${Math.ceil(loginCheck.retryAfterSeconds! / 60)} minutes.`,
        'TooManyRequests',
        429,
        retryAfterHeader(loginCheck.retryAfterSeconds)
      );
    }

    let deviceResponse: unknown = body.deviceResponse;
    if (typeof deviceResponse === 'string') {
      try {
        deviceResponse = JSON.parse(deviceResponse);
      } catch {
        return identityErrorResponse('Invalid passkey response', 'invalid_request', 400);
      }
    }
    if (!token || !deviceResponse) {
      return identityErrorResponse('Passkey token and deviceResponse are required', 'invalid_request', 400);
    }

    let asserted: Awaited<ReturnType<typeof assertAccountPasskeyCredential>>;
    try {
      asserted = await assertAccountPasskeyCredential(request, env, storage, {
        token,
        deviceResponse,
        scope: 'Authentication',
      });
    } catch (error) {
      const failed = await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: null,
        action: 'auth.passkey.login.failed',
        category: 'auth',
        level: 'warn',
        targetType: 'accountPasskey',
        targetId: null,
        metadata: {
          grantType,
          reason: error instanceof Error ? error.message : 'assertion_failed',
          ...auditRequestMetadata(request),
        },
      }, 'auth.passkey.login.failed:unknown', { force: failed.locked });
      return identityErrorResponse('Passkey is invalid. Try again', 'invalid_grant', 400);
    }

    const { user, credential } = asserted;
    if (user.status !== 'active' || validateKdfConfig(user)) {
      await rateLimit.recordFailedLogin(loginIdentifier);
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }

    const deviceInfo = readAuthRequestDeviceInfo(body, request);
    const deviceSession = await persistAndResolveDeviceSession(storage, user.id, deviceInfo);
    if (deviceSession === 'banned' || deviceSession === 'revoked') {
      await rateLimit.recordFailedLogin(loginIdentifier);
      // deep1800: banned-device refusals are audit-visible.
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.device_banned',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: { grantType, deviceIdentifier: deviceInfo.deviceIdentifier, ...auditRequestMetadata(request) },
      }, `auth.login.failed.device_banned:${user.id}`);
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    // deep3840: guarded issuance — a ban, stamp rotation, credential
    // deletion or device ban/delete/stamp rotation that landed after
    // the assertion verified refuses here, before Key/PrivateKey.
    const refreshToken = await issueGuardedRefreshToken(
      env, storage, auth, user, deviceSession, resolveRefreshClientType(request, body),
      {
        existsSql: " AND EXISTS (SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ? " +
          "AND purpose = 'login' AND credential_id = ? AND public_key = ?)",
        existsBinds: [credential.id, user.id, credential.credentialId, credential.publicKey],
      }
    );
    if (!refreshToken) {
      await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.revoked_mid_login',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: { grantType, deviceIdentifier: deviceInfo.deviceIdentifier, ...auditRequestMetadata(request) },
      }, `auth.login.failed.revoked_mid_login:${user.id}`);
      return identityErrorResponse('Passkey is invalid. Try again', 'invalid_grant', 400);
    }
    if (deviceSession) {
      // Best-effort: login already committed; a push-token write
      // failure must not turn it into a 500.
      await persistIdentityDevicePushToken(env, storage, user.id, deviceSession, deviceInfo.deviceType, body, request)
        .catch(() => undefined);
    }

    await rateLimit.clearLoginAttempts(loginIdentifier, loginCheck.reservationKey);

    const accessToken = await auth.generateAccessToken(user, deviceSession);
    // deep1680: the passkey UVT is a Web Vault step-up shortcut
    // (backup.settings.repair); only mint it for web sessions, never
    // hand it to official-client logins that have no use for it.
    const userVerificationToken = shouldUseWebSession(request)
      ? await createPasskeyUserVerificationToken(env, user.id, 'backup.settings.repair', user.securityStamp)
      : null;
    const accountKeys = buildAccountKeys(user);
    const webAuthnPrfOption = buildAccountPasskeyTokenUserDecryptionOption(credential, shouldUseWebSession(request));
    const userDecryptionOptions = buildUserDecryptionOptions(user, webAuthnPrfOption);
    await safeWriteAuditEvent(env, {
      actorUserId: user.id,
      action: 'auth.passkey.login.success',
      category: 'auth',
      level: 'info',
      targetType: 'accountPasskey',
      targetId: credential.id,
      metadata: {
        grantType,
        webSession: shouldUseWebSession(request),
        deviceIdentifier: deviceSession?.identifier ?? deviceInfo.deviceIdentifier,
        deviceType: deviceInfo.deviceType,
        ...auditRequestMetadata(request),
      },
    });

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: LIMITS.auth.accessTokenTtlSeconds,
      token_type: 'Bearer',
      ...(shouldUseWebSession(request) ? { web_session: true } : { refresh_token: refreshToken }),
      Key: user.key,
      PrivateKey: user.privateKey,
      AccountKeys: accountKeys,
      accountKeys: accountKeys,
      Kdf: user.kdfType,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ForcePasswordReset: false,
      ResetMasterPassword: false,
      MasterPasswordPolicy: masterPasswordPolicyResponse(),
      ApiUseKeyConnector: false,
      scope: 'api offline_access',
      unofficialServer: true,
      ...(userVerificationToken
        ? { UserVerificationToken: userVerificationToken, userVerificationToken }
        : {}),
      UserDecryptionOptions: userDecryptionOptions,
      userDecryptionOptions: userDecryptionOptions,
    };

    const baseResponse = identityJsonResponse(response);
    return shouldUseWebSession(request)
      ? withWebRefreshCookie(request, baseResponse, refreshToken)
      : baseResponse;

  } else if (grantType === 'client_credentials' && isApiKeyEnabled()) {
    // Login with client credentials
    const clientId = body.client_id;
    const clientSecret = body.client_secret;
    const scope = body.scope;
    const deviceInfo = readAuthRequestDeviceInfo(body, request);

    const parmValid = checkClientCredentialsParam(clientId, clientSecret, scope);
    if (!parmValid) {
      // deep840 A9: one uniform failure for every client_credentials
      // rejection, with dummy work + delay, so responses do not reveal
      // which part was wrong or whether the account exists.
      await verifyApiKey(String(clientSecret || ''), DUMMY_API_KEY_HASH);
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    const uid = clientId.slice(5);
    const loginIdentifier = await loginRateLimitKey(clientIdentifier!, grantType, uid);
    const accountIdentifier = await accountRateLimitKey(grantType, uid);

    // Reserve both the per-IP slot and the cross-IP per-account budget
    // before user lookup (same as the password grant): rotating source
    // IPs must not multiply API-key guessing for one account.
    const { login: loginCheck, account: accountCheck } =
      await rateLimit.reserveLoginBudgets(loginIdentifier, accountIdentifier);
    if (!loginCheck.allowed || !accountCheck.allowed) {
      await Promise.all([
        loginCheck.allowed ? rateLimit.refundLoginReservation(loginCheck.reservationKey) : Promise.resolve(),
        accountCheck.allowed
          ? rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor })
          : Promise.resolve(),
      ]);
      const retryAfterSeconds = !loginCheck.allowed
        ? loginCheck.retryAfterSeconds!
        : accountCheck.retryAfterSeconds!;
      return identityErrorResponse(
        `Too many failed login attempts. Try again in ${Math.ceil(retryAfterSeconds / 60)} minutes.`,
        'TooManyRequests',
        429,
        retryAfterHeader(retryAfterSeconds)
      );
    }

    const user = await storage.getUserById(uid);
    if (!user || validateKdfConfig(user)) {
      await verifyApiKey(clientSecret, DUMMY_API_KEY_HASH);
      await rateLimit.recordFailedLogin(loginIdentifier);
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    if (user.status !== 'active') {
      const failed = await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.user_inactive',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: {
          grantType,
          deviceIdentifier: deviceInfo.deviceIdentifier,
          ...auditRequestMetadata(request),
        },
      }, `auth.login.failed.user_inactive:${user.id}`, { force: failed.locked });
      // deep1080: uniform failure (same as bad key) so a disabled
      // account is not distinguishable before credentials verify.
      await verifyApiKey(clientSecret, DUMMY_API_KEY_HASH);
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }

    if (!user.apiKey || !(await verifyApiKey(clientSecret, user.apiKey))) {
      if (!user.apiKey) await verifyApiKey(clientSecret, DUMMY_API_KEY_HASH);
      const failed = await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.bad_api_key',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: {
          grantType,
          deviceIdentifier: deviceInfo.deviceIdentifier,
          ...auditRequestMetadata(request),
        },
      }, `auth.login.failed.bad_api_key:${user.id}`, { force: failed.locked });
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }

    // Persist device only after successful client credential verification.
    const deviceSession = await persistAndResolveDeviceSession(storage, user.id, deviceInfo);
    if (deviceSession === 'banned' || deviceSession === 'revoked') {
      // deep6240: the API key already verified, so this refusal is
      // not a guess — refund the cross-IP account slot (the IP
      // failure below still records), mirroring the password
      // grant's deep6000 banned-device refund. Otherwise a banned
      // device holding the key burns the owner's account budget.
      await rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor })
        .catch(() => undefined);
      await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.device_banned',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: { grantType, deviceIdentifier: deviceInfo.deviceIdentifier, ...auditRequestMetadata(request) },
      }, `auth.login.failed.device_banned:${user.id}`);
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    // deep3840: guarded issuance — a ban, stamp rotation, API-key
    // rotation/removal or device ban/delete/stamp rotation that
    // landed after the key verified refuses here, before
    // Key/PrivateKey, with the same uniform failure as a bad key.
    const refreshToken = await issueGuardedRefreshToken(
      env, storage, auth, user, deviceSession, resolveRefreshClientType(request, body),
      { userPredicate: ' AND api_key = ?', userBinds: [user.apiKey] }
    );
    if (!refreshToken) {
      // deep6240: key verified, refusal is a mid-login ban/revoke,
      // not a guess — refund the account slot like above.
      await rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor })
        .catch(() => undefined);
      const failed = await rateLimit.recordFailedLogin(loginIdentifier);
      await safeWriteAuditEventSampled(env, {
        actorUserId: user.id,
        action: 'auth.login.failed.revoked_mid_login',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: user.id,
        metadata: {
          grantType,
          deviceIdentifier: deviceInfo.deviceIdentifier,
          ...auditRequestMetadata(request),
        },
      }, `auth.login.failed.revoked_mid_login:${user.id}`, { force: failed.locked });
      await new Promise((resolve) => setTimeout(resolve, 250));
      return identityErrorResponse('ClientId or clientSecret is incorrect. Try again', 'invalid_grant', 400);
    }
    if (deviceSession) {
      // Best-effort: login already committed; a push-token write
      // failure must not turn it into a 500.
      await persistIdentityDevicePushToken(env, storage, user.id, deviceSession, deviceInfo.deviceType, body, request)
        .catch(() => undefined);
    }

    // Successful login - clear failed attempts and refund this
    // attempt's account-budget reservation.
    await rateLimit.clearLoginAttempts(loginIdentifier, loginCheck.reservationKey);
    await rateLimit.refundAccountLoginAttempt(accountIdentifier, { windowAnchor: accountCheck.windowAnchor });

    const accessToken = await auth.generateAccessToken(user, deviceSession);
    const accountKeys = buildAccountKeys(user);
    const userDecryptionOptions = buildUserDecryptionOptions(user);
    await safeWriteAuditEvent(env, {
      actorUserId: user.id,
      action: 'auth.login.success',
      category: 'auth',
      level: 'info',
      targetType: 'user',
      targetId: user.id,
      metadata: {
        grantType,
        webSession: shouldUseWebSession(request),
        deviceIdentifier: deviceSession?.identifier ?? deviceInfo.deviceIdentifier,
        deviceType: deviceInfo.deviceType,
        ...auditRequestMetadata(request),
      },
    });

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: LIMITS.auth.accessTokenTtlSeconds,
      token_type: 'Bearer',
      ...(shouldUseWebSession(request) ? { web_session: true } : { refresh_token: refreshToken }),
      Key: user.key,
      PrivateKey: user.privateKey,
      AccountKeys: accountKeys,
      accountKeys: accountKeys,
      Kdf: user.kdfType,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ForcePasswordReset: false,
      ResetMasterPassword: false,
      MasterPasswordPolicy: masterPasswordPolicyResponse(),
      ApiUseKeyConnector: false,
      scope: 'api offline_access',
      unofficialServer: true,
      UserDecryptionOptions: userDecryptionOptions,
      userDecryptionOptions: userDecryptionOptions,
    };

    const baseResponse = identityJsonResponse(response);
    return shouldUseWebSession(request)
      ? withWebRefreshCookie(request, baseResponse, refreshToken)
      : baseResponse;

  } else if (grantType === 'send_access' && isSendEnabled()) {
    // deep3840: Origin-if-present — a browser context that declares a
    // cross-origin Origin gets no Send token (and burns no budget);
    // absent Origin (official non-browser clients) and same-origin /
    // configured official origins (extension, desktop, configured
    // WEBAUTHN_ALLOWED_ORIGINS, via the shared origins helper) pass.
    const sendOriginHeader = request.headers.get('Origin');
    if (sendOriginHeader) {
      const sendOrigin = normalizeOrigin(sendOriginHeader);
      if (!sendOrigin
        || (sendOrigin !== new URL(request.url).origin
          && !isConfiguredWebAuthnAllowedOrigin(env, sendOrigin))) {
        return identityErrorResponse('Invalid origin', 'invalid_request', 403);
      }
    }
    // deep43440 C6: alias spellings of the same field must agree.
    // send_id vs sendId (or the four password-hash spellings)
    // carrying different values is ambiguous — refuse before the
    // budget below is consumed, never silently pick one spelling.
    // Empty spellings do not shadow a filled one; identical values
    // pass.
    const aliasedSendValues = (names: string[]): string[] => Array.from(new Set(
      names.map((name) => String(body[name] ?? '').trim()).filter(Boolean)
    ));
    const sendIdValues = aliasedSendValues(['send_id', 'sendId']);
    const passwordHashValues = aliasedSendValues([
      'password_hash_b64', 'passwordHashB64', 'passwordHash', 'password_hash',
    ]);
    if (sendIdValues.length > 1 || passwordHashValues.length > 1) {
      return identityErrorResponse(
        'Conflicting send_access fields', 'invalid_request', 400
      );
    }
    // Dedicated budget: Send password guessing stays at 15/min per IP instead
    // of sharing the wider general public bucket.
    const sendAccessLimit = await rateLimit.consumeBudget(
      `${clientIdentifier}:send-access-grant`,
      LIMITS.rateLimit.sendAccessGrantPerMinute
    );
    if (!sendAccessLimit.allowed) {
      return identityErrorResponse(
        `Rate limit exceeded. Try again in ${sendAccessLimit.retryAfterSeconds} seconds.`,
        'TooManyRequests',
        429,
        retryAfterHeader(sendAccessLimit.retryAfterSeconds)
      );
    }

    const sendId = sendIdValues[0] ?? '';
    if (!sendId) {
      return identityJsonResponse(
        {
          error: 'invalid_request',
          error_description: 'send_id is required',
          send_access_error_type: 'invalid_send_id',
          ErrorModel: {
            Message: 'send_id is required',
            Object: 'error',
          },
        },
        400
      );
    }

    const passwordHashB64 = passwordHashValues[0] ?? null;
    const password = typeof body.password === 'string' && body.password.length ? body.password : null;

    const result = await issueSendAccessToken(
      env,
      sendId,
      passwordHashB64,
      password,
      rateLimit,
      clientIdentifier || undefined
    );
    if ('error' in result) {
      return result.error;
    }

    return identityJsonResponse({
      access_token: result.token,
      expires_in: LIMITS.auth.sendAccessTokenTtlSeconds,
      token_type: 'Bearer',
      scope: 'api.send',
      unofficialServer: true,
    });
  } else if (grantType === 'refresh_token') {
    const presentedToken = readBodyStringField(body, 'refresh_token') || (
      shouldUseWebSession(request)
        ? parseCookieValue(request, WEB_REFRESH_COOKIE)
        : null
    );
    // deep17040: the cookie fallback gets the same 4096 cap the body
    // field has above; an overlong cookie token is refused before
    // any budget-key hashing or lookup, like an overlong body one.
    if (presentedToken && presentedToken.length > 4096) {
      return identityErrorResponse('Invalid request payload', 'invalid_request', 400);
    }
    if (!presentedToken) {
      return identityErrorResponse('Refresh token is required', 'invalid_request', 400);
    }

    try {
      const ipLimit = clientIdentifier
        ? await rateLimit.consumeBudget(
            `refresh-ip:${clientIdentifier}`,
            LIMITS.rateLimit.refreshTokenRequestsPerIpMinute
          )
        : null;
      if (ipLimit && !ipLimit.allowed) {
        const retryAfter = Math.max(1, ipLimit.retryAfterSeconds || 1);
        return identityErrorResponse(
          `Rate limit exceeded. Try again in ${retryAfter} seconds.`,
          'temporarily_unavailable',
          429,
          { 'Retry-After': String(retryAfter) }
        );
      }

      const budgetKey = await storage.refreshTokenBudgetKey(presentedToken);
      const sessionLimit = await rateLimit.consumeBudget(
        `refresh-session:${budgetKey}`,
        LIMITS.rateLimit.refreshTokenRequestsPerMinute
      );
      if (!sessionLimit.allowed) {
        const retryAfter = Math.max(1, sessionLimit.retryAfterSeconds || 1);
        return identityErrorResponse(
          `Rate limit exceeded. Try again in ${retryAfter} seconds.`,
          'temporarily_unavailable',
          429,
          { 'Retry-After': String(retryAfter) }
        );
      }
    } catch (error) {
      await safeWriteAuditEventSampled(env, {
        action: 'auth.refresh.failed.rate_limit_unavailable',
        category: 'auth',
        level: 'error',
        targetType: 'refreshToken',
        metadata: { grantType, reason: 'rate_limit_unavailable', error: error instanceof Error ? error.message : String(error), ...auditRequestMetadata(request) },
      }, 'auth.refresh.failed.rate_limit_unavailable:unknown');
      return identityErrorResponse(
        'Session refresh is temporarily unavailable',
        'temporarily_unavailable',
        503,
        { 'Retry-After': '5' }
      );
    }

    if (!clientIdentifier) {
      await safeWriteAuditEventSampled(env, {
        action: 'auth.client_ip.missing',
        category: 'auth',
        level: 'warn',
        targetType: 'refreshToken',
        metadata: { grantType, reason: 'client_ip_missing', webSession: shouldUseWebSession(request), ...auditRequestMetadata(request) },
      }, 'auth.client_ip.missing:refreshToken');
    }

    let result: Awaited<ReturnType<AuthService['refreshAccessTokenDetailed']>>;
    try {
      result = await auth.refreshAccessTokenDetailed(presentedToken);
    } catch (error) {
      await safeWriteAuditEventSampled(env, {
        action: 'auth.refresh.failed.temporarily_unavailable',
        category: 'auth',
        level: 'error',
        targetType: 'refreshToken',
        metadata: { grantType, reason: 'storage_or_worker_error', error: error instanceof Error ? error.message : String(error), webSession: shouldUseWebSession(request), ...auditRequestMetadata(request) },
      }, 'auth.refresh.failed.temporarily_unavailable:unknown');
      return identityErrorResponse(
        'Session refresh is temporarily unavailable',
        'temporarily_unavailable',
        503,
        { 'Retry-After': '5' }
      );
    }
    if (!result.ok) {
      if (result.reason === 'refresh_in_progress') {
        // A parallel tab may already have received the replacement cookie.
        return identityErrorResponse('Session refresh in progress', 'temporarily_unavailable', 503, { 'Retry-After': '1' });
      }
      await safeWriteAuditEventSampled(env, {
        actorUserId: result.userId ?? null,
        action: `auth.refresh.failed.${result.reason}`,
        category: 'auth',
        level: 'warn',
        targetType: result.deviceIdentifier ? 'device' : 'refreshToken',
        targetId: result.deviceIdentifier ?? null,
        metadata: {
          grantType,
          reason: result.reason,
          webSession: shouldUseWebSession(request),
          ...auditRequestMetadata(request),
        },
      }, `auth.refresh.failed.${result.reason}:${result.userId ?? 'unknown'}`);
      if (result.reason === 'token_reused' && result.userId) {
        // deep840 A2: a reused refresh token is a compromise signal —
        // kill the device session stamp and push logout, not just the
        // token family.
        // deep25440 A-L1: the same device's trusted 2FA remember
        // tokens die too — otherwise the compromised device could
        // still skip 2FA on the next password login. Best-effort:
        // the invalid_grant answer below is unchanged either way.
        if (result.deviceIdentifier) {
          await storage.rotateDeviceSessionStamp(result.userId, result.deviceIdentifier, generateUUID())
            .catch(() => undefined);
          await storage.deleteTrustedTwoFactorTokensByDevice(
            result.userId, result.deviceIdentifier).catch(() => undefined);
        }
        notifyUserLogout(env, result.userId, result.deviceIdentifier ?? null);
      }
      const invalidResponse = identityErrorResponse('Invalid refresh token', 'invalid_grant', 400);
      if (!shouldUseWebSession(request)) return invalidResponse;
      const webInvalidResponse = withWebRefreshCookie(request, invalidResponse, null);
      // deep25440 A-L1: clear the web trust cookie alongside the
      // refresh cookie on a reused token, so the browser stops
      // presenting trust the server just revoked.
      if (result.reason === 'token_reused') setWebTrustCookie(webInvalidResponse, null);
      return webInvalidResponse;
    }

    const { accessToken, refreshToken, user, device } = result;
    if (device?.identifier) {
      await storage.touchDeviceLastSeen(user.id, device.identifier).catch(() => console.warn('Device last-seen update deferred'));
    }
    const accountKeys = buildAccountKeys(user);
    const userDecryptionOptions = buildUserDecryptionOptions(user);

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: LIMITS.auth.accessTokenTtlSeconds,
      token_type: 'Bearer',
      ...(shouldUseWebSession(request) ? { web_session: true } : { refresh_token: refreshToken }),
      Key: user.key,
      PrivateKey: user.privateKey,
      AccountKeys: accountKeys,
      accountKeys: accountKeys,
      Kdf: user.kdfType,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ForcePasswordReset: false,
      ResetMasterPassword: false,
      MasterPasswordPolicy: masterPasswordPolicyResponse(),
      ApiUseKeyConnector: false,
      scope: 'api offline_access',
      unofficialServer: true,
      UserDecryptionOptions: userDecryptionOptions,
      userDecryptionOptions: userDecryptionOptions,
    };

    const baseResponse = identityJsonResponse(response);
    return shouldUseWebSession(request)
      ? withWebRefreshCookie(request, baseResponse, refreshToken)
      : baseResponse;
  }

  return identityErrorResponse('Unsupported grant type', 'unsupported_grant_type', 400);
}

// POST /identity/accounts/prelogin
export async function handlePrelogin(request: Request): Promise<Response> {
  let body: { email?: string };
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!email) {
    return errorResponse('Email is required', 400);
  }
  // Same cap as login (deep1200): the address is echoed back as
  // the KDF salt, so an overlong value is pure reflection.
  if (email.length > 254) {
    return errorResponse('Email is too long', 400);
  }

  return identityJsonResponse(buildPreloginResponse(email));
}

// POST /identity/connect/revocation
// Best-effort OAuth token revocation endpoint.
// RFC 7009 allows returning 200 even if token is unknown.
export async function handleRevocation(request: Request, env: Env): Promise<Response> {
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  let body: Record<string, string>;
  const contentType = request.headers.get('content-type') || '';
  try {
    if (contentType.includes('application/x-www-form-urlencoded')) {
      const formData = await request.formData();
      body = Object.fromEntries(formData.entries()) as Record<string, string>;
    } else {
      body = await request.json();
    }
  } catch {
    // deep25440 H3: a malformed body is treated as no body token,
    // not as a finished revocation — the cookie fallback below
    // still revokes the refresh/trust tokens and clears both
    // cookies before the RFC 7009 200.
    body = {};
  }

  const rawToken = body && typeof body === 'object' && !Array.isArray(body)
    ? readBodyStringField(body, 'token')
    : '';
  // deep3120: an over-long token is invalid, never looked up (real
  // refresh tokens are far below this); the RFC 7009 answer stays
  // 200 either way. Only an absent token falls back to the cookie.
  // deep17040: the cookie fallback gets the same 4096 cap — an
  // overlong cookie token is never looked up either.
  const cookieToken = !rawToken && shouldUseWebSession(request)
    ? (parseCookieValue(request, WEB_REFRESH_COOKIE) || '')
    : '';
  const token = rawToken.length > 4096 || cookieToken.length > 4096
    ? ''
    : rawToken || cookieToken;
  if (token) {
    // deep840 A2: revoking a refresh token also rotates the device
    // session stamp (access tokens die immediately) and pushes logout.
    // deep4320: a spent (already rotated) token deletes the family
    // too, so it must resolve the family owner the same way —
    // otherwise the live access token / socket outlive revocation.
    const record = await storage.getRefreshTokenRecord(token).catch(() => null)
      ?? await storage.getSpentRefreshTokenRecord(token).catch(() => null);
    // Best-effort: RFC 7009 revocation still clears cookies and
    // returns 200 even if the delete itself fails.
    // deep31440: a failed delete is no longer silent — the token
    // may still be live, so leave a sampled audit trace (per
    // account when known, one shared bucket otherwise) while the
    // RFC 7009 answer stays 200.
    const refreshDeleted = await storage.deleteRefreshToken(token)
      .then(() => true, () => false);
    if (!refreshDeleted) {
      await safeWriteAuditEventSampled(env, {
        actorUserId: record?.userId ?? null,
        action: 'auth.token.revocation_failed',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: record?.userId ?? null,
        metadata: {
          reason: 'refresh_token_delete_failed',
          deviceIdentifier: record?.deviceIdentifier ?? undefined,
          ...auditRequestMetadata(request),
        },
      }, `auth.token.revocation_failed:${record?.userId ?? 'unknown'}`);
    }
    if (record?.userId) {
      if (record.deviceIdentifier) {
        await storage.rotateDeviceSessionStamp(record.userId, record.deviceIdentifier, generateUUID())
          .catch(() => undefined);
      }
      notifyUserLogout(env, record.userId, record.deviceIdentifier ?? null);
      // deep14640: a revocation that actually hit a live (or spent)
      // token leaves an audit trace — sampled per account so a
      // replayed token cannot flood the log. Unknown tokens stay
      // silent and the RFC 7009 200 answer is unchanged either way.
      await safeWriteAuditEventSampled(env, {
        actorUserId: record.userId,
        action: 'auth.token.revoked',
        category: 'auth',
        level: 'info',
        targetType: 'user',
        targetId: record.userId,
        metadata: {
          deviceIdentifier: record.deviceIdentifier ?? undefined,
          ...auditRequestMetadata(request),
        },
      }, `auth.token.revoked:${record.userId}`);
    }
  }

  const baseResponse = new Response(null, {
    status: 200,
    headers: { 'Cache-Control': 'no-store', Pragma: 'no-cache' },
  });
  if (!shouldUseWebSession(request)) return baseResponse;
  const trustCookie = parseCookieValue(request, WEB_TRUST_COOKIE);
  // Best-effort per item: still clear cookies and return 200 below.
  // deep31440: a failed trust revoke leaves the same sampled
  // audit trace as a failed refresh-token delete above.
  if (trustCookie) {
    const trustRevoked = await storage.revokeWebDeviceTrust(trustCookie)
      .then(() => true, () => false);
    if (!trustRevoked) {
      await safeWriteAuditEventSampled(env, {
        actorUserId: null,
        action: 'auth.token.revocation_failed',
        category: 'auth',
        level: 'warn',
        targetType: 'user',
        targetId: null,
        metadata: {
          reason: 'device_trust_revoke_failed',
          ...auditRequestMetadata(request),
        },
      }, 'auth.token.revocation_failed:unknown');
    }
  }
  const webResponse = withWebRefreshCookie(request, baseResponse, null);
  setWebTrustCookie(webResponse, null);
  return webResponse;
}

export function checkClientCredentialsParam(clientId: unknown, clientSecret: unknown, scope: unknown): boolean {
  if (scope !== 'api') {
    return false;
  }
  if (typeof clientId !== 'string' || !clientId.startsWith('user.') || clientId.length <= 5) {
    return false;
  }
  if (typeof clientSecret !== 'string' || !clientSecret) {
    return false;
  }
  return true;
}
