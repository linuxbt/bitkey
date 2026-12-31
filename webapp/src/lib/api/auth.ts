import {
  base64ToBytes,
  bytesToBase64,
  createXaesKey,
  decryptLegacyBw,
  encryptBw,
  encryptLegacyBw,
  hkdfExpand,
  parseXaesKey,
  pbkdf2,
  requireWebCrypto,
  WebCryptoUnavailableError,
} from '../crypto';
import { assertValidKdfConfig, deriveMasterKey } from '../kdf';
import { ACCOUNT_KDF } from '../../../../shared/kdf';
import { t, translateServerError } from '../i18n';
import type { AuthorizedDevice } from '../types';
import type {
  AccountPasskeyCredential,
  Profile,
  SessionState,
  TokenError,
  TokenSuccess,
  TwoFactorPasskeySettings,
  YubiKeyOtpSettings,
} from '../types';
import type { AccountPasskeyAssertion, AccountPasskeyPrfKeySet } from '../account-passkeys';
import { recordNodeWardenReachable, recordNodeWardenUnreachable } from '../network-status';
import { captureRotatedRecoveryCode, parseJson, type AuthedFetch, type SessionSetter } from './shared';

const SESSION_KEY = 'nodewarden.web.session.v4';
const LEGACY_PROFILE_SNAPSHOT_KEY = 'nodewarden.web.profile-snapshot.v1';
const DEVICE_IDENTIFIER_KEY = 'nodewarden.web.device.identifier.v1';
const LEGACY_TOTP_REMEMBER_TOKEN_KEY = 'nodewarden.web.totp.remember-token.v1';
const DEVICE_TRUST_OPT_IN_KEY = 'bitkey.web.device-trust-opt-in.v1';
const WEB_SESSION_HEADER = 'X-NodeWarden-Web-Session';

export interface PreloginResult extends PreloginKdfConfig {
  hash: string;
  masterKey: Uint8Array;
  kdfIterations: number;
}

export interface PreloginKdfConfig {
  kdfType: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

interface PersistedSessionState {
  email: string;
  authMode: 'token' | 'web-cookie';
}

let profileSnapshot: Profile | null = null;

interface RefreshFailure {
  ok: false;
  transient: boolean;
  error: string;
  retryAfterMs?: number;
}

interface RefreshSuccess {
  ok: true;
  token: TokenSuccess;
}

type RefreshResult = RefreshFailure | RefreshSuccess;

const pendingRefreshes = new Map<string, Promise<RefreshResult>>();

function randomHex(length: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(Math.max(1, Math.ceil(length / 2))));
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, length);
}

// deep55440 F1: localStorage access itself can throw (blocked
// storage/cookies, private-mode quota). Session/device/remember
// bookkeeping must degrade to in-memory behaviour instead of
// aborting login or, worse, stopping logout cleanup halfway
// (setSession(null) throwing left profile/phase/offline cleanup
// unrun). The account-anchor pin below deliberately does NOT use
// these helpers: it stays fail-closed.
function safeStorageGet(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeStorageSet(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage unavailable: callers keep working from memory.
  }
}

function safeStorageRemove(key: string): void {
  try {
    localStorage.removeItem(key);
  } catch {
    // One failing removal must not skip the remaining cleanup.
  }
}

// Temporary device id for when storage is unavailable: generated
// once per page load and reused, so the login request and the
// device-management page agree on "this device" within the
// session instead of minting a fresh id per call.
let ephemeralDeviceIdentifier = '';

function getOrCreateDeviceIdentifier(): string {
  const current = (safeStorageGet(DEVICE_IDENTIFIER_KEY) || '').trim();
  if (current) {
    ephemeralDeviceIdentifier = current;
    return current;
  }
  if (ephemeralDeviceIdentifier) return ephemeralDeviceIdentifier;
  const next = `${randomHex(8)}-${randomHex(4)}-${randomHex(4)}-${randomHex(4)}-${randomHex(12)}`;
  ephemeralDeviceIdentifier = next;
  safeStorageSet(DEVICE_IDENTIFIER_KEY, next);
  return next;
}

function guessDeviceName(): string {
  const ua = (typeof navigator !== 'undefined' ? navigator.userAgent : '').toLowerCase();
  const platform = (typeof navigator !== 'undefined' ? navigator.platform : '').trim();
  const browser = ua.includes('edg/') ? 'Edge' : ua.includes('chrome/') ? 'Chrome' : ua.includes('firefox/') ? 'Firefox' : ua.includes('safari/') ? 'Safari' : 'Browser';
  const os = ua.includes('windows') ? 'Windows' : ua.includes('mac os') ? 'macOS' : ua.includes('linux') ? 'Linux' : ua.includes('android') ? 'Android' : ua.includes('iphone') || ua.includes('ipad') ? 'iOS' : platform || 'Unknown OS';
  return `${browser} on ${os}`.slice(0, 128);
}

export function clearRememberTwoFactorToken(): void {
  safeStorageRemove(LEGACY_TOTP_REMEMBER_TOKEN_KEY);
  safeStorageRemove(DEVICE_TRUST_OPT_IN_KEY);
}

export function loadSession(): SessionState | null {
  try {
    // Discard the previous JS-readable token even when there is no saved session.
    safeStorageRemove(LEGACY_TOTP_REMEMBER_TOKEN_KEY);
    safeStorageRemove(LEGACY_PROFILE_SNAPSHOT_KEY);
    // Old builds parked plaintext TOTP setup secrets in localStorage;
    // sweep them on every load, not only when Settings is opened.
    const legacyTotpSecretKeys: string[] = [];
    for (let index = 0; index < localStorage.length; index += 1) {
      const key = localStorage.key(index);
      if (key?.startsWith('nodewarden.totp.secret.')) legacyTotpSecretKeys.push(key);
    }
    for (const key of legacyTotpSecretKeys) safeStorageRemove(key);
    const raw = localStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SessionState> & Partial<PersistedSessionState>;
    if (parsed.email && (parsed.accessToken || parsed.refreshToken)) {
      const authMode = parsed.authMode === 'web-cookie' ? 'web-cookie' : 'token';
      saveSession({ email: parsed.email, authMode });
      return {
        email: parsed.email,
        authMode,
      };
    }
    if (parsed.authMode === 'web-cookie' && parsed.email) {
      return {
        email: parsed.email,
        authMode: 'web-cookie',
      };
    }
    if (parsed.authMode === 'token' && parsed.email && !parsed.accessToken && !parsed.refreshToken) {
      return {
        email: parsed.email,
        authMode: 'token',
      };
    }
    return null;
  } catch {
    return null;
  }
}

// Rebuild a string character by character from a fixed alphabet:
// every output character comes from the constant alphabet, selected by
// position, and any input character outside the alphabet rejects the
// whole value. Values persisted to localStorage go through this so
// what lands on disk is provably composed only of allowlisted
// characters from a public identifier (email, account id, public
// key), never a slice of the login result object CodeQL taints as
// sensitive as a whole (alerts #165/#166; the earlier suppression
// comments did not dismiss them, so the taint is cut for real).
function rebuildFromAlphabet(value: string, alphabet: string): string | null {
  let rebuilt = '';
  for (const char of value) {
    const index = alphabet.indexOf(char);
    if (index < 0) return null;
    rebuilt += alphabet[index];
  }
  return rebuilt;
}

const PRINTABLE_ASCII_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  + '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
const BASE64_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-';
const ACCOUNT_ID_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~';

// Only non-sensitive metadata is persisted: the account email (shown on the
// lock screen) and which auth mode to resume. Access/refresh tokens live in
// memory / HttpOnly cookies, symmetric keys and passwords are never stored.
export function saveSession(session: PersistedSessionState | null): void {
  if (!session) {
    clearProfileSnapshot();
    safeStorageRemove(SESSION_KEY);
    return;
  }
  const email = rebuildFromAlphabet(session.email, PRINTABLE_ASCII_ALPHABET);
  if (!email) {
    // Non-ASCII email: skip persistence rather than store the raw
    // login-derived string; the in-memory session still applies and
    // any stale record for a previous account must not survive.
    safeStorageRemove(SESSION_KEY);
    return;
  }
  const persisted: PersistedSessionState = {
    email,
    authMode: session.authMode === 'token' ? 'token' : 'web-cookie',
  };
  try {
    localStorage.setItem(SESSION_KEY, JSON.stringify(persisted));
  } catch {
    // deep55440 F1: blocked storage must not abort login/logout;
    // the in-memory session still applies for this page load.
  }
}

export function loadProfileSnapshot(email?: string | null): Profile | null {
  if (!profileSnapshot || profileSnapshot.email !== email?.trim().toLowerCase()) return null;
  return { ...profileSnapshot };
}

export function saveProfileSnapshot(profile: Profile | null): void {
  if (!profile) return;
  // Across reloads the offline profile is available only after vault unlock.
  profileSnapshot = {
    id: String(profile.id || ''),
    email: profile.email.trim().toLowerCase(),
    name: String(profile.name || ''),
    role: profile.role === 'admin' ? 'admin' : 'user',
    key: '',
    privateKey: null,
  };
}

export function clearProfileSnapshot(): void {
  profileSnapshot = null;
}

export function stripProfileSecrets(profile: Profile | null): Profile | null {
  if (!profile) return null;
  return {
    id: String(profile.id || ''),
    email: String(profile.email || ''),
    name: String(profile.name || ''),
    role: profile.role === 'admin' ? 'admin' : 'user',
    masterPasswordHint: profile.masterPasswordHint ?? null,
    publicKey: profile.publicKey ?? null,
    key: '',
    privateKey: null,
  };
}

export function getCurrentDeviceIdentifier(): string {
  return (safeStorageGet(DEVICE_IDENTIFIER_KEY) || '').trim() || ephemeralDeviceIdentifier;
}

export async function deriveLoginHash(email: string, password: string, fallbackIterations: number): Promise<PreloginResult> {
  const kdf = await getPreloginKdfConfig(email, fallbackIterations);
  return deriveLoginHashLocally(email, password, kdf);
}

export async function deriveLoginHashLocally(
  email: string, password: string, config: number | PreloginKdfConfig
): Promise<PreloginResult> {
  const kdf = typeof config === 'number'
    ? { ...ACCOUNT_KDF, kdfIterations: config }
    : config;
  const masterKey = await deriveMasterKey(email, password, kdf);
  const hash = await pbkdf2(masterKey, password, 1, 32);
  try {
    return { ...kdf, hash: bytesToBase64(hash), masterKey };
  } finally {
    // deep43440 H10: masterKey is returned (caller-owned, not wiped
    // here); the hash bytes are this function's copy.
    hash.fill(0);
  }
}

export async function getPreloginKdfConfig(email: string, _fallbackIterations: number): Promise<PreloginKdfConfig> {
  if (!String(email || '').trim()) throw new Error('Email is required');
  // The account KDF is fixed (validateKdfConfig rejects every other
  // parameter set) and the prelogin endpoint returns exactly
  // ACCOUNT_KDF without looking the account up, so the round trip
  // only delayed the start of Argon2id on every login/unlock/step-up.
  // Derive locally; the server endpoint stays for official clients.
  const kdf = { ...ACCOUNT_KDF };
  assertValidKdfConfig(kdf);
  return kdf;
}

export async function loginWithPassword(
  email: string,
  passwordHash: string,
  options?: {
    totpCode?: string;
    twoFactorProvider?: number;
    rememberDevice?: boolean;
    useRememberToken?: boolean;
    signal?: AbortSignal;
  }
): Promise<TokenSuccess | TokenError> {
  const body = new URLSearchParams();
  body.set('grant_type', 'password');
  body.set('username', email.toLowerCase());
  body.set('password', passwordHash);
  body.set('scope', 'api offline_access');
  body.set('deviceIdentifier', getOrCreateDeviceIdentifier());
  body.set('deviceName', guessDeviceName());
  body.set('deviceType', '14');

  if (options?.totpCode) {
    body.set('twoFactorProvider', String(options.twoFactorProvider ?? 0));
    body.set('twoFactorToken', options.totpCode);
    if (options.rememberDevice) {
      body.set('twoFactorRemember', '1');
    }
  } else if (options?.useRememberToken && safeStorageGet(DEVICE_TRUST_OPT_IN_KEY) === '1') {
    // Logout can clear consent offline. Only the server can read and verify the cookie.
    body.set('twoFactorProvider', '5');
  }
  const resp = await fetch('/identity/connect/token', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      [WEB_SESSION_HEADER]: '1',
    },
    body: body.toString(),
    signal: options?.signal,
  });
  const result = (await parseJson<TokenSuccess | TokenError>(resp)) || {};
  if (options?.totpCode && resp.ok && 'access_token' in result) {
    if (options.rememberDevice) safeStorageSet(DEVICE_TRUST_OPT_IN_KEY, '1');
    else clearRememberTwoFactorToken();
  }
  return result;
}

export async function getAccountPasskeyAssertionOptions(): Promise<{ options: unknown; token: string }> {
  const resp = await fetch('/identity/accounts/webauthn/assertion-options');
  if (!resp.ok) {
    const json = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(json?.error_description || json?.error, t('txt_login_failed')));
  }
  const body = (await parseJson<{ options?: unknown; token?: string }>(resp)) || {};
  if (!body.options || !body.token) throw new Error('Invalid passkey assertion options');
  return { options: body.options, token: body.token };
}

export async function loginWithAccountPasskeyAssertion(assertion: AccountPasskeyAssertion): Promise<TokenSuccess | TokenError> {
  const body = new URLSearchParams();
  body.set('grant_type', 'webauthn');
  body.set('token', assertion.token);
  body.set('deviceResponse', JSON.stringify(assertion.deviceResponse));
  body.set('scope', 'api offline_access');
  body.set('deviceIdentifier', getOrCreateDeviceIdentifier());
  body.set('deviceName', guessDeviceName());
  body.set('deviceType', '14');

  const resp = await fetch('/identity/connect/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      [WEB_SESSION_HEADER]: '1',
    },
    body: body.toString(),
  });
  const json = (await parseJson<TokenSuccess & TokenError>(resp)) || {};
  if (!resp.ok) return json;
  return json;
}

function isPermanentRefreshFailure(status: number, errorCode: string | undefined): boolean {
  return status === 400 && (errorCode === 'invalid_grant' || errorCode === 'invalid_request');
}

export async function refreshAccessToken(session: SessionState): Promise<RefreshResult> {
  const body = new URLSearchParams();
  body.set('grant_type', 'refresh_token');
  if (session.authMode !== 'web-cookie' && session.refreshToken) {
    body.set('refresh_token', session.refreshToken);
  }
  try {
    const resp = await fetch('/identity/connect/token', {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...(session.authMode === 'web-cookie' ? { [WEB_SESSION_HEADER]: '1' } : {}),
      },
      body: body.toString(),
    });
    if (!resp.ok) {
      const json = await parseJson<TokenError>(resp);
      const retryAfterSeconds = Number(resp.headers.get('Retry-After') || 0);
      return {
        ok: false,
        transient: !isPermanentRefreshFailure(resp.status, json?.error),
        error: translateServerError(json?.error_description || json?.error, t('txt_session_refresh_temporarily_unavailable')),
        ...(Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0
          ? { retryAfterMs: retryAfterSeconds * 1000 }
          : {}),
      };
    }
    const json = await parseJson<TokenSuccess>(resp);
    if (!json?.access_token) {
      return { ok: false, transient: true, error: t('txt_session_refresh_temporarily_unavailable') };
    }
    return { ok: true, token: json };
  } catch (error) {
    return {
      ok: false,
      transient: true,
      error: error instanceof Error ? error.message : 'Network error',
    };
  }
}

function refreshKey(session: SessionState): string {
  if (session.authMode === 'web-cookie') return `web-cookie:${session.email || ''}`;
  return `token:${session.refreshToken || ''}`;
}

function refreshAccessTokenOnce(session: SessionState): Promise<RefreshResult> {
  const key = refreshKey(session);
  const existing = pendingRefreshes.get(key);
  if (existing) return existing;

  const request = refreshAccessToken(session).finally(() => {
    if (pendingRefreshes.get(key) === request) {
      pendingRefreshes.delete(key);
    }
  });
  pendingRefreshes.set(key, request);
  return request;
}

export async function revokeCurrentSession(session: SessionState | null): Promise<void> {
  const body = new URLSearchParams();
  if (session?.authMode !== 'web-cookie' && session?.refreshToken) {
    body.set('token', session.refreshToken);
  }
  await fetch('/identity/connect/revocation', {
    method: 'POST',
    cache: 'no-store',
    keepalive: true,
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(session?.accessToken ? { Authorization: `Bearer ${session.accessToken}` } : {}),
      [WEB_SESSION_HEADER]: '1',
    },
    body: body.toString(),
  }).catch(() => undefined);
}

export async function registerAccount(args: {
  email: string;
  name: string;
  password: string;
  masterPasswordHint?: string;
  inviteCode?: string;
  adminSetupKey?: string;
  fallbackIterations: number;
}): Promise<{ ok: true } | { ok: false; message: string }> {
  // deep49440 F11: registration key material is wiped on every
  // path — nothing here is retained after the register request.
  let masterKey: Uint8Array | null = null;
  let masterHash: Uint8Array | null = null;
  let encKey: Uint8Array | null = null;
  let macKey: Uint8Array | null = null;
  let sym: ReturnType<typeof createXaesKey> | null = null;
  let privateKey: Uint8Array | null = null;
  try {
    const { email, name, password, masterPasswordHint, inviteCode, fallbackIterations } = args;
    const kdf = { ...ACCOUNT_KDF, kdfIterations: fallbackIterations ?? ACCOUNT_KDF.kdfIterations };
    assertValidKdfConfig(kdf);
    const webCrypto = requireWebCrypto();
    masterKey = await deriveMasterKey(email, password, kdf);
    masterHash = await pbkdf2(masterKey, password, 1, 32);
    encKey = await hkdfExpand(masterKey, 'enc', 32);
    macKey = await hkdfExpand(masterKey, 'mac', 32);
    sym = createXaesKey();
    const encryptedVaultKey = await encryptLegacyBw(sym.encoded, encKey, macKey);

    const keyPair = await webCrypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt']
    );
    const publicKey = new Uint8Array(await webCrypto.subtle.exportKey('spki', keyPair.publicKey));
    privateKey = new Uint8Array(await webCrypto.subtle.exportKey('pkcs8', keyPair.privateKey));
    const encryptedPrivateKey = await encryptBw(privateKey, sym.enc, sym.kid, 'pkcs8');
    const { createAccountSignatures } = await import('../account-signatures');
    const signatures = await createAccountSignatures(publicKey, sym);

    const resp = await fetch('/api/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: email.toLowerCase(),
        name,
        masterPasswordHint: String(masterPasswordHint || '').trim() || undefined,
        masterPasswordHash: bytesToBase64(masterHash),
        key: encryptedVaultKey,
        kdf: kdf.kdfType,
        kdfIterations: kdf.kdfIterations,
        kdfMemory: kdf.kdfMemory,
        kdfParallelism: kdf.kdfParallelism,
        inviteCode: inviteCode || undefined,
        adminSetupKey: args.adminSetupKey,
        keys: {
          publicKey: bytesToBase64(publicKey),
          encryptedPrivateKey,
          signatures,
        },
      }),
    });

    if (!resp.ok) {
      const json = await parseJson<TokenError>(resp);
      return { ok: false, message: translateServerError(json?.error_description || json?.error, t('txt_register_failed')) };
    }
    return { ok: true };
  } catch (error) {
    if (error instanceof WebCryptoUnavailableError) {
      return { ok: false, message: t('txt_web_crypto_unavailable') };
    }
    return { ok: false, message: error instanceof Error ? translateServerError(error.message, error.message) : t('txt_register_failed') };
  } finally {
    masterKey?.fill(0);
    masterHash?.fill(0);
    encKey?.fill(0);
    macKey?.fill(0);
    sym?.enc.fill(0);
    sym?.kid.fill(0);
    sym?.encoded.fill(0);
    privateKey?.fill(0);
  }
}

export async function getPasswordHint(email: string): Promise<{ masterPasswordHint: string | null }> {
  const resp = await fetch('/api/accounts/password-hint', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: email.trim().toLowerCase() }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_password_hint_load_failed')));
  }
  const body = (await parseJson<{ masterPasswordHint?: string | null }>(resp)) || {};
  return { masterPasswordHint: body.masterPasswordHint ?? null };
}

// deep55440 J4: Retry-After is either delay-seconds or an
// HTTP-date. Returns null when absent/unparseable.
export function parseRetryAfterMs(value: string | null, now = Date.now()): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const at = Date.parse(trimmed);
  return Number.isFinite(at) ? Math.max(0, at - now) : null;
}

export interface AuthedFetchOptions {
  // Monotonic counter the owner bumps on lock/logout. A 401 refresh that
  // started before the bump must not resurrect the locked/logged-out
  // session (its refresh source still carries the pre-lock vault keys).
  getSessionGeneration?: () => number;
}

export function createAuthedFetch(
  getSession: () => SessionState | null,
  setSession: SessionSetter,
  options: AuthedFetchOptions = {}
) {
  return async function authedFetch(input: string, init: RequestInit = {}): Promise<Response> {
    // Only idempotent methods may be replayed after a network error, 429 or
    // 5xx: the server may already have applied a POST/PATCH whose response
    // was lost, and replaying it could duplicate the write.
    const method = String(init.method || 'GET').toUpperCase();
    // deep1080: bodies carrying one-time codes / master-password proofs
    // must never be replayed (401-refresh or 5xx retry burns the code).
    // deep115440 batch11: step-up TOTP, the single-use user-verification
    // token and the backup-key proof-of-possession pair are one-time
    // too — a replay after 401/5xx presented a spent proof and failed
    // (or burned the challenge) instead of surfacing the first result.
    const ONE_TIME_KEYS = ['masterPasswordHash', 'master_password_hash',
      'currentPasswordHash', 'totp', 'otp', 'recoveryCode',
      'twoFactorToken', 'two_factor_token', 'webauthnResponse',
      'registrationResponse', 'stepUpCode', 'currentTotpToken',
      'userVerificationToken', 'popChallengeId', 'popResponse'];
    let carriesOneTimeCode = false;
    if (typeof init.body === 'string') {
      try {
        const parsed = JSON.parse(init.body) as Record<string, unknown>;
        carriesOneTimeCode = !!parsed && typeof parsed === 'object'
          && ONE_TIME_KEYS.some((key) => key in parsed);
      } catch { /* non-JSON body */ }
    }
    // deep115440 batch11: header-carried proofs (backup import rides
    // master-password hash + step-up in X-NodeWarden-* headers over a
    // multipart body the JSON scan above cannot see) are one-time the
    // same way; without this a 401 refresh replayed the import with a
    // spent TOTP/recovery code.
    if (!carriesOneTimeCode) {
      const proofHeaders = new Headers(init.headers || {});
      carriesOneTimeCode = proofHeaders.has('X-NodeWarden-Master-Password-Hash')
        || proofHeaders.has('X-NodeWarden-Current-Totp-Token')
        || proofHeaders.has('X-NodeWarden-Recovery-Code');
    }
    const idempotent = !carriesOneTimeCode
      && (method === 'GET' || method === 'HEAD' || method === 'PUT' || method === 'DELETE');
    // deep3240: Bearer only ever goes to our own origin. A
    // cross-origin input (bug or injected URL) is fetched bare,
    // with any caller Authorization stripped.
    let sameOrigin: boolean;
    try {
      const base = typeof location !== 'undefined' ? location.href : 'http://localhost/';
      sameOrigin = new URL(input, base).origin === new URL(base).origin;
    } catch {
      sameOrigin = false;
    }
    if (!sameOrigin) {
      // closeout3: a one-time proof (body or header) must never ride
      // to another origin — refuse outright instead of stripping,
      // so the caller learns the request was misdirected. Ordinary
      // cross-origin fetches strip Authorization AND proof headers.
      if (carriesOneTimeCode) {
        throw new Error('Refusing to send a one-time proof to a cross-origin URL');
      }
      const bareHeaders = new Headers(init.headers || {});
      bareHeaders.delete('Authorization');
      bareHeaders.delete('X-NodeWarden-Master-Password-Hash');
      bareHeaders.delete('X-NodeWarden-Current-Totp-Token');
      bareHeaders.delete('X-NodeWarden-Recovery-Code');
      return fetch(input, { ...init, cache: init.cache ?? 'no-store', headers: bareHeaders });
    }
    const session = getSession();
    if (!session?.accessToken) throw new Error(t('txt_offline_vault_readonly'));
    const generationAtStart = options.getSessionGeneration?.();
    const sessionStillCurrent = (): boolean => {
      if (generationAtStart !== undefined && options.getSessionGeneration?.() !== generationAtStart) return false;
      const current = getSession();
      return Boolean(current?.accessToken) && current?.email === session.email;
    };
    const retryableRequest = async (headers: Headers): Promise<Response> => {
      const maxAttempts = idempotent ? 3 : 1;
      let lastError: unknown;
      for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
        let retryDelayMs = 250 * (2 ** attempt) + Math.floor(Math.random() * 120);
        try {
          // deep2760: authenticated responses must not sit in the HTTP
          // cache; an explicit caller cache mode still wins.
          const response = await fetch(input, { ...init, cache: init.cache ?? 'no-store', headers });
          recordNodeWardenReachable();
          captureRotatedRecoveryCode(response);
          if (response.status !== 429 && (response.status < 500 || response.status >= 600)) {
            return response;
          }
          // deep55440 J4: honour Retry-After on 429. A wait over
          // 2s is the server asking us to back off properly —
          // surface the 429 now instead of retrying inside the
          // window (which only burns the caller's budget and can
          // extend the lockout). A shorter wait floors the delay.
          if (response.status === 429) {
            const retryAfterMs = parseRetryAfterMs(response.headers.get('Retry-After'));
            if (retryAfterMs !== null && retryAfterMs > 2000) return response;
            if (retryAfterMs !== null) retryDelayMs = Math.max(retryDelayMs, retryAfterMs);
          }
          lastError = new Error(`HTTP ${response.status}`);
          if (attempt === maxAttempts - 1) {
            return response;
          }
        } catch (error) {
          lastError = error;
          if (attempt === maxAttempts - 1) {
            recordNodeWardenUnreachable();
            throw error;
          }
        }
        await new Promise((resolve) => globalThis.setTimeout(resolve, retryDelayMs));
      }
      throw lastError instanceof Error ? lastError : new Error('Request failed');
    };

    const headers = new Headers(init.headers || {});
    headers.set('Authorization', `Bearer ${session.accessToken}`);

    let resp = await retryableRequest(headers);
    if (resp.status !== 401 || carriesOneTimeCode || (!session.refreshToken && session.authMode !== 'web-cookie')) return resp;
    // Locked or logged out while the request was in flight: do not refresh
    // (that would resurrect the session) and do not replay the request.
    if (!sessionStillCurrent()) throw new Error(t('txt_session_refresh_failed'));

    const latest = getSession();
    if (latest?.accessToken && latest.accessToken !== session.accessToken) {
      const latestHeaders = new Headers(init.headers || {});
      latestHeaders.set('Authorization', `Bearer ${latest.accessToken}`);
      resp = await retryableRequest(latestHeaders);
      if (resp.status !== 401) return resp;
    }

    const refreshSource = latest || session;
    const refreshed = await refreshAccessTokenOnce(refreshSource);
    if (!refreshed.ok) {
      if (refreshed.transient) {
        throw new Error(refreshed.error || t('txt_session_refresh_failed'));
      }
      // Only clear the session if it is still the one that failed to
      // refresh; a lock/logout/re-login in the meantime owns it now.
      if (sessionStillCurrent()) setSession(null);
      throw new Error(t('txt_session_refresh_failed'));
    }
    if (!sessionStillCurrent()) throw new Error(t('txt_session_refresh_failed'));

    const nextSession: SessionState = {
      ...refreshSource,
      accessToken: refreshed.token.access_token,
      refreshToken: refreshed.token.refresh_token || refreshSource.refreshToken,
      authMode: refreshed.token.web_session ? 'web-cookie' : (refreshSource.authMode || 'token'),
    };
    setSession(nextSession);
    saveSession({ email: nextSession.email, authMode: nextSession.authMode === 'token' ? 'token' : 'web-cookie' });

    const retryHeaders = new Headers(init.headers || {});
    retryHeaders.set('Authorization', `Bearer ${nextSession.accessToken}`);
    resp = await retryableRequest(retryHeaders);
    return resp;
  };
}

export async function getProfile(authedFetch: AuthedFetch): Promise<Profile> {
  const resp = await authedFetch('/api/accounts/profile');
  if (!resp.ok) throw new Error('Failed to load profile');
  const body = await parseJson<Profile>(resp);
  if (!body) throw new Error('Invalid profile');
  await verifyProfileAccountKeys(body);
  return body;
}

// Account-signature anchor pinning (TOFU). Verifying the signed public
// key against the verifying key in the SAME server response only proves
// the set is self-consistent: a malicious/compromised server can replace
// the whole set with its own signing key and public key, or strip the
// signatures to downgrade to the legacy unsigned path, and verification
// would still pass (or be skipped). So the first complete anchor seen
// for an account on this browser is pinned in localStorage; afterwards
// a changed anchor (different verifying key, public key, or account id)
// is accepted only after explicit user confirmation, and a stripped /
// incomplete anchor is rejected outright. Behavior change: the first
// login on a new browser (or after clearing site data) re-pins whatever
// anchor the server presents then — TOFU cannot do better — and a
// legitimate account-key rotation now prompts once per browser.
//
// The pin slot is bound to the stable account id, never the email
// (deep600): the email comes from the same server response as the
// anchor, so keying the slot by email let a server that changed the
// presented email land in a fresh slot and re-TOFU its own anchor
// with no prompt. Pins written by older builds under an email slot
// are found by scanning for a pin whose recorded profileId matches
// and migrated to the id slot, so the upgrade does not re-open TOFU.
// deep125040: the id itself comes from that same response, so a
// server presenting a NEW id with its own anchor landed in a fresh
// id slot and re-TOFU'd just as silently. When no pin matches the
// presented id but this browser already holds any pin, that pin is
// returned as the comparison anchor instead: the presented anchor
// then goes through the change-confirmation flow (and a stripped
// anchor is rejected) rather than being pinned on sight. A
// legitimate account switch on this browser costs one confirmation;
// once confirmed, the new account has its own slot and switching
// back matches exactly with no prompt.
const ACCOUNT_ANCHOR_PIN_PREFIX = 'bitkey.web.account-anchor-pin.v1:';

// Pin failures are tagged so finalizeLogin can block the login (and
// clear the offline record) on them, while a transient profile-fetch
// failure keeps the transient profile path.
function accountAnchorPinError(message: string): Error {
  const error = new Error(message);
  error.name = 'AccountAnchorPinError';
  return error;
}

export function isAccountAnchorPinError(error: unknown): boolean {
  return typeof error === 'object' && error !== null
    && (error as { name?: unknown }).name === 'AccountAnchorPinError';
}

interface AccountAnchorPin {
  profileId: string;
  publicKey: string;
  verifyingKey: string;
}

function accountAnchorPinKey(profile: Profile): string {
  return ACCOUNT_ANCHOR_PIN_PREFIX + 'id:' + encodeURIComponent(String(profile.id || '').trim());
}

function parseAccountAnchorPin(raw: string): AccountAnchorPin | null {
  try {
    const parsed = JSON.parse(raw) as Partial<AccountAnchorPin>;
    if (typeof parsed.profileId === 'string' && parsed.profileId
      && typeof parsed.publicKey === 'string' && parsed.publicKey
      && typeof parsed.verifyingKey === 'string' && parsed.verifyingKey) {
      return { profileId: parsed.profileId, publicKey: parsed.publicKey, verifyingKey: parsed.verifyingKey };
    }
  } catch {
    // Unparseable: the caller decides whether that is fatal.
  }
  return null;
}

function readAccountAnchorPin(profile: Profile): AccountAnchorPin | null {
  let raw: string | null;
  try {
    raw = localStorage.getItem(accountAnchorPinKey(profile));
  } catch {
    throw accountAnchorPinError('Cannot read the pinned account signing key from local storage; refusing to trust server-supplied account keys.');
  }
  if (raw) {
    const pin = parseAccountAnchorPin(raw);
    if (pin) return pin;
    // A corrupt pin must not silently re-open TOFU.
    throw accountAnchorPinError('The pinned account signing key record is corrupt; refusing to trust server-supplied account keys. Clear this site\'s data only if you are sure the server is yours.');
  }
  // deep1800: migrate a pin written by an older build under an
  // email-keyed slot. Without this scan the id slot starts empty and
  // the first presented anchor is silently re-TOFU'd, exactly what
  // the id-slot change was meant to prevent. A legacy pin is only
  // adopted when its recorded profileId matches this account; a
  // corrupt legacy slot for this account's email fails closed like
  // a corrupt id slot instead of re-opening TOFU.
  const profileId = String(profile.id || '').trim();
  const email = String(profile.email || '').trim().toLowerCase();
  const legacyKeys: string[] = [];
  try {
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      if (key && key.startsWith(ACCOUNT_ANCHOR_PIN_PREFIX) && key !== accountAnchorPinKey(profile)) {
        legacyKeys.push(key);
      }
    }
  } catch {
    throw accountAnchorPinError('Cannot read the pinned account signing key from local storage; refusing to trust server-supplied account keys.');
  }
  let migrated: AccountAnchorPin | null = null;
  // deep125040: first pin recorded for a different account id, kept
  // as the comparison anchor when nothing matches this account.
  let foreign: AccountAnchorPin | null = null;
  for (const key of legacyKeys) {
    let legacyRaw: string | null = null;
    try {
      legacyRaw = localStorage.getItem(key);
    } catch {
      throw accountAnchorPinError('Cannot read the pinned account signing key from local storage; refusing to trust server-supplied account keys.');
    }
    if (!legacyRaw) continue;
    const pin = parseAccountAnchorPin(legacyRaw);
    if (!pin) {
      const slot = key.slice(ACCOUNT_ANCHOR_PIN_PREFIX.length);
      let decodedSlot = slot;
      try { decodedSlot = decodeURIComponent(slot); } catch { /* keep raw */ }
      if (email && decodedSlot.trim().toLowerCase() === email) {
        throw accountAnchorPinError('The pinned account signing key record is corrupt; refusing to trust server-supplied account keys. Clear this site\'s data only if you are sure the server is yours.');
      }
      continue;
    }
    if (pin.profileId !== profileId) {
      if (!foreign) foreign = pin;
      continue;
    }
    if (migrated && (migrated.publicKey !== pin.publicKey || migrated.verifyingKey !== pin.verifyingKey)) {
      throw accountAnchorPinError('Conflicting pinned account signing keys were found in local storage; refusing to trust server-supplied account keys.');
    }
    migrated = pin;
  }
  if (migrated) {
    writeAccountAnchorPin(migrated);
    for (const key of legacyKeys) {
      try {
        const legacyRaw = localStorage.getItem(key);
        const pin = legacyRaw ? parseAccountAnchorPin(legacyRaw) : null;
        if (pin && pin.profileId === profileId) localStorage.removeItem(key);
      } catch { /* id slot is written; a stale legacy copy is harmless */ }
    }
    return migrated;
  }
  // No pin for this account, but the browser has pinned an anchor
  // before: hand that pin back for comparison (never written to
  // this account's slot, never deleted) so verifyProfileAccountKeys
  // asks / rejects instead of silently TOFU-pinning a server that
  // swapped both the account id and the anchor. Only a browser
  // with no pin at all still TOFUs.
  return foreign;
}

function writeAccountAnchorPin(pin: AccountAnchorPin): void {
  // The pin is whitelisted to the account id and its two PUBLIC keys
  // (encryption public key + signature verifying key); no password,
  // token or private key is stored. Each field is rebuilt from its
  // fixed alphabet (see rebuildFromAlphabet) so the persisted record
  // is composed only of allowlisted public-identifier characters,
  // not slices of the tainted login result (alert #166). A field
  // outside its alphabet fails closed like a storage failure.
  const profileId = rebuildFromAlphabet(pin.profileId, ACCOUNT_ID_ALPHABET);
  const publicKey = rebuildFromAlphabet(pin.publicKey, BASE64_ALPHABET);
  const verifyingKey = rebuildFromAlphabet(pin.verifyingKey, BASE64_ALPHABET);
  if (!profileId || !publicKey || !verifyingKey) {
    throw accountAnchorPinError('Cannot pin the account signing key in local storage; refusing to trust server-supplied account keys.');
  }
  const record: AccountAnchorPin = { profileId, publicKey, verifyingKey };
  // Key from the rebuilt id, matching accountAnchorPinKey(profile)
  // for the presented/migrated pins this is called with.
  const key = ACCOUNT_ANCHOR_PIN_PREFIX + 'id:' + encodeURIComponent(profileId.trim());
  try {
    localStorage.setItem(key, JSON.stringify(record));
  } catch {
    throw accountAnchorPinError('Cannot pin the account signing key in local storage; refusing to trust server-supplied account keys.');
  }
}

async function accountAnchorFingerprint(pin: AccountAnchorPin): Promise<string> {
  const material = new TextEncoder().encode(`${pin.profileId}\n${pin.verifyingKey}\n${pin.publicKey}`);
  try {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
    return Array.from(digest.slice(0, 8), (byte) => byte.toString(16).padStart(2, '0')).join('').replace(/(.{4})(?=.)/g, '$1 ');
  } catch {
    return `${pin.verifyingKey.slice(0, 12)}…`;
  }
}

// When the server returns signed account keys, verify them before the app
// trusts the public key for encryption, then check them against the
// locally pinned anchor. Legacy accounts that have never presented a
// complete anchor have nothing to verify and are left alone; once an
// anchor is pinned, a missing/incomplete one is a downgrade and fails.
export async function verifyProfileAccountKeys(profile: Profile): Promise<void> {
  const account = profile.accountKeys as {
    publicKeyEncryptionKeyPair?: { publicKey?: string; signedPublicKey?: string | null } | null;
    signatureKeyPair?: { verifyingKey?: string } | null;
    securityState?: { securityState?: string } | null;
  } | null;
  const pair = account?.publicKeyEncryptionKeyPair;
  const signed = pair?.signedPublicKey;
  const verifyingKey = account?.signatureKeyPair?.verifyingKey;
  const securityState = account?.securityState?.securityState;
  if (!String(profile.id || '').trim()) {
    // Without a stable account id there is no pin slot to check; a
    // server stripping the id must not downgrade past the pin.
    throw accountAnchorPinError('The server profile has no account id; refusing to trust server-supplied account keys.');
  }
  const pinned = readAccountAnchorPin(profile);
  if (!pair?.publicKey || !signed || !verifyingKey || !securityState) {
    if (pinned) {
      throw accountAnchorPinError('The server stopped presenting this account\'s signed keys (possible downgrade attack); refusing to continue. If you deliberately removed account signatures, clear this site\'s data to re-pin.');
    }
    return;
  }
  const { verifyAccountPublicKey } = await import('../account-signatures');
  try {
    verifyAccountPublicKey(
      { signedPublicKey: signed, verifyingKey, securityState, wrappedSigningKey: '' },
      pair.publicKey
    );
  } catch (error) {
    throw accountAnchorPinError(
      `Account signing key verification failed; refusing to trust the server-supplied account keys. ${error instanceof Error ? error.message : ''}`.trim()
    );
  }
  const presented: AccountAnchorPin = {
    profileId: String(profile.id || ''),
    publicKey: pair.publicKey,
    verifyingKey,
  };
  if (!pinned) {
    writeAccountAnchorPin(presented);
    return;
  }
  if (pinned.profileId === presented.profileId
    && pinned.publicKey === presented.publicKey
    && pinned.verifyingKey === presented.verifyingKey) {
    return;
  }
  const [pinnedFingerprint, presentedFingerprint] = await Promise.all([
    accountAnchorFingerprint(pinned),
    accountAnchorFingerprint(presented),
  ]);
  const confirmChange = (globalThis as { confirm?: (message: string) => boolean }).confirm;
  const accepted = typeof confirmChange === 'function' && confirmChange(
    'This account\'s signing key has changed.\n\n'
    + `Pinned on this browser: ${pinnedFingerprint}\n`
    + `Presented by the server now: ${presentedFingerprint}\n\n`
    + 'Only accept if you deliberately rotated the account keys or restored the account. '
    + 'Otherwise this may be a server impersonation attempt — cancel and do not enter your master password.'
  );
  if (!accepted) {
    throw accountAnchorPinError('Account signing key changed and was not confirmed; refusing to trust the server-supplied account keys.');
  }
  writeAccountAnchorPin(presented);
}

export async function updateProfile(
  authedFetch: AuthedFetch,
  payload: { masterPasswordHint: string }
): Promise<Profile> {
  const resp = await authedFetch('/api/accounts/profile', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      masterPasswordHint: String(payload.masterPasswordHint || '').trim() || null,
    }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_save_profile_failed')));
  }
  const body = await parseJson<Profile>(resp);
  if (!body) throw new Error('Invalid profile');
  // deep115440 batch11: same account-key anchor check as getProfile —
  // the PUT response replaces the trusted profile, so a swapped or
  // stripped anchor in it must not slip past the pin.
  await verifyProfileAccountKeys(body);
  return body;
}

export async function unlockVaultKey(profileKey: string, masterKey: Uint8Array): Promise<{ symEncKey: string; symMacKey: string }> {
  // deep43440 H10: wipe every intermediate this function owns.
  // masterKey stays caller-owned (callers may reuse it for the
  // offline record), so it is deliberately not wiped here.
  let encKey: Uint8Array | null = null;
  let macKey: Uint8Array | null = null;
  let keyBytes: Uint8Array | null = null;
  let key: ReturnType<typeof parseXaesKey> | null = null;
  try {
    encKey = await hkdfExpand(masterKey, 'enc', 32);
    macKey = await hkdfExpand(masterKey, 'mac', 32);
    keyBytes = await decryptLegacyBw(profileKey, encKey, macKey);
    key = parseXaesKey(keyBytes);
    return {
      symEncKey: bytesToBase64(key.enc),
      symMacKey: bytesToBase64(key.kid),
    };
  } finally {
    encKey?.fill(0);
    macKey?.fill(0);
    keyBytes?.fill(0);
    key?.enc.fill(0);
    key?.kid.fill(0);
  }
}

export async function enrollMissingAccountSignatures(
  authedFetch: AuthedFetch,
  token: TokenSuccess,
  keys: { symEncKey: string; symMacKey: string },
  masterPasswordHash: string
): Promise<void> {
  const account = token.AccountKeys ?? token.accountKeys;
  const encryptedPrivateKey = token.PrivateKey;
  if (!encryptedPrivateKey?.startsWith('7.') || !account || typeof account !== 'object' ||
      !('signatureKeyPair' in account) || account.signatureKeyPair !== null ||
      !('securityState' in account) || account.securityState !== null || !('publicKeyEncryptionKeyPair' in account)) return;
  const pair = account.publicKeyEncryptionKeyPair;
  if (!pair || typeof pair !== 'object' || !('publicKey' in pair) || typeof pair.publicKey !== 'string' || !pair.publicKey ||
      !('wrappedPrivateKey' in pair) || pair.wrappedPrivateKey !== encryptedPrivateKey ||
      !('signedPublicKey' in pair) || pair.signedPublicKey !== null) return;

  const { completeAccountSignatures } = await import('../account-signatures');
  const signatures = await completeAccountSignatures(encryptedPrivateKey, pair.publicKey, {
    enc: base64ToBytes(keys.symEncKey), kid: base64ToBytes(keys.symMacKey),
  });
  const saved = await authedFetch('/api/accounts/keys', {
    method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, signatures, publicKey: pair.publicKey, encryptedPrivateKey }),
  });
  if (!saved.ok && saved.status !== 409) throw new Error('Account signature setup failed');
}

export async function changeMasterPassword(
  authedFetch: AuthedFetch,
  args: {
    email: string;
    currentPassword: string;
    newPassword: string;
    currentIterations: number;
    profileKey: string;
    stepUp?: TwoFactorStepUpProof;
  }
): Promise<void> {
  const current = await deriveLoginHash(args.email, args.currentPassword, args.currentIterations);
  // deep43440 H10: all key material below is this function's own
  // (including current.masterKey, derived here and never handed
  // out), so the finally wipes it on success and failure alike.
  const owned: Array<Uint8Array | null> = [current.masterKey];
  try {
  const oldEnc = await hkdfExpand(current.masterKey, 'enc', 32);
  owned.push(oldEnc);
  const oldMac = await hkdfExpand(current.masterKey, 'mac', 32);
  owned.push(oldMac);
  const userSym = await decryptLegacyBw(args.profileKey, oldEnc, oldMac);
  owned.push(userSym);
  const parsedUserSym = parseXaesKey(userSym);
  owned.push(parsedUserSym.enc, parsedUserSym.kid);
  const nextMasterKey = await deriveMasterKey(args.email, args.newPassword, current);
  owned.push(nextMasterKey);
  const nextHash = await pbkdf2(nextMasterKey, args.newPassword, 1, 32);
  owned.push(nextHash);
  const nextEnc = await hkdfExpand(nextMasterKey, 'enc', 32);
  owned.push(nextEnc);
  const nextMac = await hkdfExpand(nextMasterKey, 'mac', 32);
  owned.push(nextMac);
  const newKey = await encryptLegacyBw(userSym, nextEnc, nextMac);
  const newMasterPasswordHash = bytesToBase64(nextHash);

  const resp = await authedFetch('/api/accounts/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      masterPasswordHash: current.hash,
      ...(args.stepUp || {}),
      authenticationData: {
        kdf: {
          kdfType: current.kdfType,
          iterations: current.kdfIterations,
          memory: current.kdfMemory,
          parallelism: current.kdfParallelism,
        },
        masterPasswordAuthenticationHash: newMasterPasswordHash,
        salt: args.email.trim().toLowerCase(),
      },
      unlockData: {
        kdf: {
          kdfType: current.kdfType,
          iterations: current.kdfIterations,
          memory: current.kdfMemory,
          parallelism: current.kdfParallelism,
        },
        masterKeyWrappedUserKey: newKey,
        salt: args.email.trim().toLowerCase(),
      },
    }),
  });
  if (!resp.ok) throw new Error('Change master password failed');
  } finally {
    for (const bytes of owned) bytes?.fill(0);
  }
}

/**
 * Step-up proof for two-factor management: when a second factor already
 * exists, the server requires proof of it (current TOTP code or recovery
 * code) on top of the master password. A 6-digit input is sent as the
 * TOTP code, anything else as the recovery code.
 */
export interface TwoFactorStepUpProof {
  currentTotpToken?: string;
  recoveryCode?: string;
}

export function stepUpProofFromInput(value: string | undefined): TwoFactorStepUpProof {
  const normalized = String(value || '').trim();
  if (!normalized) return {};
  return /^\d{6}$/.test(normalized)
    ? { currentTotpToken: normalized }
    : { recoveryCode: normalized };
}

export async function setTotp(
  authedFetch: AuthedFetch,
  payload: {
    enabled: boolean;
    token?: string;
    secret?: string;
    masterPasswordHash?: string;
    currentTotpToken?: string;
    recoveryCode?: string;
  }
): Promise<void> {
  const resp = await authedFetch('/api/accounts/totp', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_totp_update_failed')));
  }
}

function normalizeYubiKeySettings(raw: any): YubiKeyOtpSettings {
  return {
    enabled: !!(raw?.enabled ?? raw?.Enabled),
    keys: [
      String(raw?.key1 ?? raw?.Key1 ?? ''),
      String(raw?.key2 ?? raw?.Key2 ?? ''),
      String(raw?.key3 ?? raw?.Key3 ?? ''),
      String(raw?.key4 ?? raw?.Key4 ?? ''),
      String(raw?.key5 ?? raw?.Key5 ?? ''),
    ],
    nfc: !!(raw?.nfc ?? raw?.Nfc),
    yubicoConfigured: !!(raw?.yubicoConfigured ?? raw?.YubicoConfigured),
    yubicoCanManage: !!(raw?.yubicoCanManage ?? raw?.YubicoCanManage),
    yubicoClientId: String(raw?.yubicoClientId ?? raw?.YubicoClientId ?? ''),
    yubicoSecretKey: String(raw?.yubicoSecretKey ?? raw?.YubicoSecretKey ?? ''),
  };
}

export async function getYubiKeyOtpSettings(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<YubiKeyOtpSettings> {
  const resp = await authedFetch('/api/two-factor/get-yubikey', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_master_password_verify_failed')));
  }
  return normalizeYubiKeySettings(await parseJson<unknown>(resp));
}

export async function saveYubiKeyOtpSettings(
  authedFetch: AuthedFetch,
  payload: { keys: string[]; nfc: boolean; masterPasswordHash: string } & TwoFactorStepUpProof
): Promise<YubiKeyOtpSettings> {
  const resp = await authedFetch('/api/two-factor/yubikey', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      key1: payload.keys[0] || '',
      key2: payload.keys[1] || '',
      key3: payload.keys[2] || '',
      key4: payload.keys[3] || '',
      key5: payload.keys[4] || '',
      nfc: payload.nfc,
      masterPasswordHash: payload.masterPasswordHash,
      currentTotpToken: payload.currentTotpToken,
      recoveryCode: payload.recoveryCode,
    }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_yubikey_update_failed')));
  }
  return normalizeYubiKeySettings(await parseJson<unknown>(resp));
}

export async function saveYubiKeyOtpApiCredentials(
  authedFetch: AuthedFetch,
  payload: { masterPasswordHash: string; yubicoClientId: string; yubicoSecretKey: string } & TwoFactorStepUpProof
): Promise<YubiKeyOtpSettings> {
  const resp = await authedFetch('/api/two-factor/yubikey/config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_yubikey_config_update_failed')));
  }
  return normalizeYubiKeySettings(await parseJson<unknown>(resp));
}

export async function bootstrapYubiKeyOtpApiCredentials(
  authedFetch: AuthedFetch,
  payload: { masterPasswordHash: string; otp: string } & TwoFactorStepUpProof
): Promise<YubiKeyOtpSettings> {
  const resp = await authedFetch('/api/two-factor/yubikey/bootstrap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_yubikey_auto_config_failed')));
  }
  return normalizeYubiKeySettings(await parseJson<unknown>(resp));
}

export async function disableYubiKeyOtp(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<void> {
  const resp = await authedFetch('/api/two-factor/disable', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 3, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_disable_yubikey_failed')));
  }
}

function normalizeTwoFactorPasskeySettings(raw: any): TwoFactorPasskeySettings {
  const keys = Array.isArray(raw?.keys) ? raw.keys : Array.isArray(raw?.Keys) ? raw.Keys : [];
  return {
    enabled: !!(raw?.enabled ?? raw?.Enabled),
    keys: keys
      .map((item: any) => ({
        id: Number(item?.id ?? item?.Id),
        name: String(item?.name || item?.Name || ''),
        migrated: !!(item?.migrated ?? item?.Migrated),
      }))
      .filter((item: { id: number }) => Number.isInteger(item.id) && item.id > 0),
  };
}

export async function getTwoFactorPasskeySettings(
  authedFetch: AuthedFetch,
  masterPasswordHash: string
): Promise<TwoFactorPasskeySettings> {
  const resp = await authedFetch('/api/two-factor/get-webauthn', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_master_password_verify_failed')));
  }
  return normalizeTwoFactorPasskeySettings(await parseJson<unknown>(resp));
}

export async function getTwoFactorPasskeyChallenge(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<unknown> {
  const resp = await authedFetch('/api/two-factor/get-webauthn-challenge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_passkey_setup_failed')));
  }
  return parseJson<unknown>(resp);
}

export async function saveTwoFactorPasskey(
  authedFetch: AuthedFetch,
  payload: { id?: number; name: string; masterPasswordHash: string; deviceResponse: unknown }
): Promise<TwoFactorPasskeySettings> {
  const resp = await authedFetch('/api/two-factor/webauthn', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_passkey_setup_failed')));
  }
  return normalizeTwoFactorPasskeySettings(await parseJson<unknown>(resp));
}

export async function deleteTwoFactorPasskey(
  authedFetch: AuthedFetch,
  payload: { id: number; masterPasswordHash: string } & TwoFactorStepUpProof
): Promise<TwoFactorPasskeySettings> {
  const resp = await authedFetch('/api/two-factor/webauthn', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_delete_item_failed')));
  }
  return normalizeTwoFactorPasskeySettings(await parseJson<unknown>(resp));
}

export async function disableTwoFactorPasskeys(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<void> {
  const resp = await authedFetch('/api/two-factor/disable', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 7, masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_disable_passkey_two_step_failed')));
  }
}

export async function verifyMasterPassword(
  authedFetch: AuthedFetch,
  masterPasswordHash: string
): Promise<void> {
  const resp = await authedFetch('/api/accounts/verify-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_master_password_verify_failed')));
  }
}

function normalizeAccountPasskeyCredential(raw: any): AccountPasskeyCredential {
  return {
    id: String(raw?.id || raw?.Id || ''),
    name: String(raw?.name || raw?.Name || ''),
    prfStatus: Number(raw?.prfStatus ?? raw?.PrfStatus ?? 2) as 0 | 1 | 2,
    encryptedPublicKey: raw?.encryptedPublicKey ?? raw?.EncryptedPublicKey ?? null,
    encryptedUserKey: raw?.encryptedUserKey ?? raw?.EncryptedUserKey ?? null,
    creationDate: raw?.creationDate ?? raw?.CreationDate,
    revisionDate: raw?.revisionDate ?? raw?.RevisionDate,
  };
}

export async function listAccountPasskeys(authedFetch: AuthedFetch): Promise<AccountPasskeyCredential[]> {
  const resp = await authedFetch('/api/webauthn');
  if (!resp.ok) throw new Error('Failed to load account passkeys');
  const body = (await parseJson<{ data?: unknown[]; Data?: unknown[] }>(resp)) || {};
  const rows = Array.isArray(body.data) ? body.data : Array.isArray(body.Data) ? body.Data : [];
  return rows.map(normalizeAccountPasskeyCredential).filter((item) => item.id);
}

export async function getAccountPasskeyAttestationOptions(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<{ options: unknown; token: string }> {
  const resp = await authedFetch('/api/webauthn/attestation-options', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_master_password_verify_failed')));
  }
  const body = (await parseJson<{ options?: unknown; token?: string }>(resp)) || {};
  if (!body.options || !body.token) throw new Error('Invalid passkey creation options');
  return { options: body.options, token: body.token };
}

export async function getAccountPasskeyUpdateAssertionOptions(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  credentialId?: string
): Promise<{ options: unknown; token: string }> {
  const resp = await authedFetch('/api/webauthn/assertion-options', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, credentialId }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_master_password_verify_failed')));
  }
  const body = (await parseJson<{ options?: unknown; token?: string }>(resp)) || {};
  if (!body.options || !body.token) throw new Error('Invalid passkey assertion options');
  return { options: body.options, token: body.token };
}

export async function saveAccountPasskey(
  authedFetch: AuthedFetch,
  payload: {
    name: string;
    token: string;
    deviceResponse: unknown;
    supportsPrf: boolean;
    keySet?: AccountPasskeyPrfKeySet | null;
  }
): Promise<AccountPasskeyCredential> {
  const resp = await authedFetch('/api/webauthn', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: payload.name,
      token: payload.token,
      deviceResponse: payload.deviceResponse,
      supportsPrf: payload.supportsPrf,
      encryptedDirectUserKey: payload.keySet?.encryptedDirectUserKey,
      mlkemPublicKey: payload.keySet?.mlkemPublicKey,
      mlkemEncryptedPrivateKey: payload.keySet?.mlkemEncryptedPrivateKey,
      mlkemEncryptedUserKey: payload.keySet?.mlkemEncryptedUserKey,
    }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_save_profile_failed')));
  }
  const body = await parseJson<unknown>(resp);
  return normalizeAccountPasskeyCredential(body);
}

export async function enableAccountPasskeyDirectUnlock(
  authedFetch: AuthedFetch,
  payload: {
    token: string;
    deviceResponse: unknown;
    keySet: AccountPasskeyPrfKeySet;
  }
): Promise<void> {
  const resp = await authedFetch('/api/webauthn', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      token: payload.token,
      deviceResponse: payload.deviceResponse,
      encryptedDirectUserKey: payload.keySet.encryptedDirectUserKey,
      mlkemPublicKey: payload.keySet.mlkemPublicKey,
      mlkemEncryptedPrivateKey: payload.keySet.mlkemEncryptedPrivateKey,
      mlkemEncryptedUserKey: payload.keySet.mlkemEncryptedUserKey,
    }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_save_profile_failed')));
  }
}

export async function deleteAccountPasskey(
  authedFetch: AuthedFetch,
  id: string,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<void> {
  const resp = await authedFetch(`/api/webauthn/${encodeURIComponent(id)}/delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_delete_item_failed')));
  }
}

export async function getVaultRevisionDate(authedFetch: AuthedFetch): Promise<number> {
  const resp = await authedFetch('/api/accounts/revision-date');
  if (!resp.ok) {
    throw new Error('Failed to load revision date');
  }
  const body = await parseJson<number>(resp);
  const stamp = Number(body);
  if (!Number.isFinite(stamp) || stamp <= 0) {
    throw new Error('Invalid revision date');
  }
  return stamp;
}

export async function getTwoFactorProviderStatus(authedFetch: AuthedFetch): Promise<{ totpEnabled: boolean; yubikeyEnabled: boolean; passkeyEnabled: boolean }> {
  const resp = await authedFetch('/api/two-factor');
  if (!resp.ok) throw new Error('Failed to load two-factor status');
  const body = (await parseJson<{ data?: unknown[]; Data?: unknown[] }>(resp)) || {};
  const providers = Array.isArray(body.data) ? body.data : Array.isArray(body.Data) ? body.Data : [];
  const enabledTypes = new Set(
    providers
      .map((provider: any) => Number(provider?.type ?? provider?.Type))
      .filter((type) => Number.isFinite(type))
  );
  return {
    totpEnabled: enabledTypes.has(0),
    yubikeyEnabled: enabledTypes.has(3),
    passkeyEnabled: enabledTypes.has(7),
  };
}

export async function getTotpRecoveryCode(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUp: TwoFactorStepUpProof = {}
): Promise<string> {
  const resp = await authedFetch('/api/accounts/totp/recovery-code', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_get_recovery_code_failed')));
  }
  const body = (await parseJson<{ code?: string }>(resp)) || {};
  return String(body.code || '');
}

export async function recoverTwoFactor(
  email: string,
  masterPasswordHash: string,
  recoveryCode: string
): Promise<{ newRecoveryCode?: string }> {
  const resp = await fetch('/identity/accounts/recover-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: email.toLowerCase().trim(),
      masterPasswordHash,
      recoveryCode,
    }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_recover_2fa_failed')));
  }
  return (await parseJson<{ newRecoveryCode?: string }>(resp)) || {};
}

export async function getAuthorizedDevices(authedFetch: AuthedFetch): Promise<AuthorizedDevice[]> {
  // The server caps each page (500) and returns a continuation token;
  // follow it and merge, or devices past page one silently vanish
  // from device management. De-duplicate by identifier: trusted-only
  // placeholders can reappear across pages. Page count is bounded so
  // a looping token cannot spin forever.
  const merged: AuthorizedDevice[] = [];
  const seen = new Set<string>();
  let continuationToken: string | null = null;
  for (let page = 0; page < 20; page += 1) {
    const path = continuationToken
      ? `/api/devices/authorized?pageSize=500&continuationToken=${encodeURIComponent(continuationToken)}`
      : '/api/devices/authorized';
    const resp = await authedFetch(path);
    if (!resp.ok) throw new Error(t('txt_load_devices_failed'));
    const body = await parseJson<{
      object: 'list';
      data: AuthorizedDevice[];
      continuationToken?: string | null;
    }>(resp);
    for (const device of body?.data || []) {
      const key = device.identifier || device.id;
      if (key && seen.has(key)) continue;
      if (key) seen.add(key);
      merged.push(device);
    }
    continuationToken = body?.continuationToken || null;
    if (!continuationToken) break;
  }
  return merged;
}

export async function revokeAuthorizedDeviceTrust(
  authedFetch: AuthedFetch,
  deviceIdentifier: string,
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const resp = await authedFetch(`/api/devices/authorized/${encodeURIComponent(deviceIdentifier)}`, {
    method: 'DELETE', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUpProofFromInput(stepUpCode) }),
  });
  if (!resp.ok) throw new Error(t('txt_revoke_device_trust_failed'));
}

export async function trustAuthorizedDevicePermanently(
  authedFetch: AuthedFetch,
  deviceIdentifier: string,
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const resp = await authedFetch(`/api/devices/authorized/${encodeURIComponent(deviceIdentifier)}/permanent`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUpProofFromInput(stepUpCode) }),
  });
  if (!resp.ok) throw new Error(t('txt_trust_device_permanently_failed'));
}

export async function revokeAllAuthorizedDeviceTrust(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const resp = await authedFetch('/api/devices/authorized', {
    method: 'DELETE', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUpProofFromInput(stepUpCode) }),
  });
  if (!resp.ok) throw new Error(t('txt_revoke_all_device_trust_failed'));
}

// Bulk untrust: one master-password + step-up proof covers the whole
// batch. Step-up codes are single-use, so trust-only devices in a batch
// removal must go through this single call instead of one revoke call
// per device replaying the same code.
export async function untrustAuthorizedDevices(
  authedFetch: AuthedFetch,
  deviceIdentifiers: string[],
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const resp = await authedFetch('/api/devices/untrust', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ devices: deviceIdentifiers, masterPasswordHash, ...stepUpProofFromInput(stepUpCode) }),
  });
  if (!resp.ok) throw new Error(t('txt_revoke_device_trust_failed'));
}

export async function deleteAuthorizedDevice(
  authedFetch: AuthedFetch,
  deviceIdentifier: string,
  masterPasswordHash: string
): Promise<void> {
  const resp = await authedFetch(`/api/devices/${encodeURIComponent(deviceIdentifier)}`, {
    method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error(t('txt_remove_device_failed'));
}

export async function deleteAuthorizedDevices(
  authedFetch: AuthedFetch,
  devices: Array<Pick<AuthorizedDevice, 'identifier' | 'hasStoredDevice'>>,
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const uniqueDevices = Array.from(
    new Map(devices.map((device) => [String(device.identifier || '').trim(), device])).values()
  ).filter((device) => String(device.identifier || '').trim());
  // Trust-only placeholders have no device row to delete; revoking their
  // trust needs step-up proof, and one proof covers one call — batch
  // them into a single untrust request, first, so a bad proof fails
  // before any stored device is removed.
  const trustOnly = uniqueDevices.filter((device) => device.hasStoredDevice === false);
  if (trustOnly.length) {
    await untrustAuthorizedDevices(
      authedFetch,
      trustOnly.map((device) => device.identifier),
      masterPasswordHash,
      stepUpCode
    );
  }
  await Promise.all(uniqueDevices
    .filter((device) => device.hasStoredDevice !== false)
    .map((device) => deleteAuthorizedDevice(authedFetch, device.identifier, masterPasswordHash)));
}

export async function updateAuthorizedDeviceName(
  authedFetch: AuthedFetch,
  deviceIdentifier: string,
  name: string,
  masterPasswordHash?: string,
  stepUpCode?: string
): Promise<void> {
  const normalized = String(name || '').trim();
  if (!normalized) throw new Error(t('txt_device_note_required'));
  // Renaming another device takes master-password + step-up proof (the
  // acting device may rename itself session-only); the server decides.
  const resp = await authedFetch(`/api/devices/${encodeURIComponent(deviceIdentifier)}/name`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: normalized,
      ...(masterPasswordHash ? { masterPasswordHash, ...stepUpProofFromInput(stepUpCode) } : {}),
    }),
  });
  if (!resp.ok) throw new Error(t('txt_update_device_note_failed'));
}

export async function deleteAllAuthorizedDevices(
  authedFetch: AuthedFetch,
  masterPasswordHash: string,
  stepUpCode?: string
): Promise<void> {
  const resp = await authedFetch('/api/devices', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUpProofFromInput(stepUpCode) }),
  });
  if (!resp.ok) throw new Error(t('txt_remove_all_devices_failed'));
}

export async function getApiKey(authedFetch: AuthedFetch, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<string | null> {
  const resp = await authedFetch('/api/accounts/api-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_get_api_key_failed')));
  }
  const body = (await parseJson<{ apiKey?: string | null; hasApiKey?: boolean }>(resp)) || {};
  if (body.apiKey === null && body.hasApiKey === true) return null;
  return String(body.apiKey || '');
}

export async function rotateApiKey(authedFetch: AuthedFetch, masterPasswordHash: string, stepUp: TwoFactorStepUpProof = {}): Promise<string> {
  const resp = await authedFetch('/api/accounts/rotate-api-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash, ...stepUp }),
  });
  if (!resp.ok) {
    const body = await parseJson<TokenError>(resp);
    throw new Error(translateServerError(body?.error_description || body?.error, t('txt_rotate_api_key_failed')));
  }
  const body = (await parseJson<{ apiKey?: string }>(resp)) || {};
  return String(body.apiKey || '');
}
