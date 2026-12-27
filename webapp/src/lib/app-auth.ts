import {
  createAuthedFetch,
  deriveLoginHashLocally,
  deriveLoginHash,
  enrollMissingAccountSignatures,
  getAccountPasskeyAssertionOptions,
  getProfile,
  loadProfileSnapshot,
  loadSession,
  loginWithAccountPasskeyAssertion,
  loginWithPassword,
  refreshAccessToken,
  recoverTwoFactor,
  registerAccount,
  unlockVaultKey,
  verifyProfileAccountKeys,
} from '@/lib/api/auth';
import {
  assertAccountPasskey,
  unlockVaultKeyWithAccountPasskeyPrf,
} from '@/lib/account-passkeys';
import { readInviteCodeFromUrl } from '@/lib/app-support';
import { t, translateServerError } from '@/lib/i18n';
import {
  getOfflineUnlockKdfConfig,
  hasOfflineUnlockExpired,
  hasOfflineUnlockRecord,
  kdfIterationsFromLogin,
  saveOfflineUnlockRecord,
  unlockOfflineVaultWithMasterKey,
} from '@/lib/offline-auth';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';
import { probeNodeWardenService } from '@/lib/network-status';
import { setWebsiteIconsEnabled } from '@/lib/website-icon-settings';
import type { AccountPasskeyPrfOption, AppPhase, Profile, SessionState, TokenSuccess, WebBootstrapResponse } from '@/lib/types';

export interface PendingTotp {
  email: string;
  passwordHash: string;
  masterKey: Uint8Array;
  kdfIterations: number;
  providerType: number;
  providerData?: unknown;
  availableProviders: number[];
  providerDataByType: Record<number, unknown>;
}

export interface PendingPasskeyPassword {
  token: TokenSuccess;
  email: string;
  kdfIterations: number;
}

export type JwtUnsafeReason = 'missing' | 'too_short';

export interface BootstrapAppResult {
  defaultKdfIterations: number;
  registrationInviteRequired?: boolean;
  websiteIconsEnabled: boolean;
  jwtWarning: { reason: JwtUnsafeReason; minLength: number } | null;
  session: SessionState | null;
  profile: Profile | null;
  phase: AppPhase;
  needsBackgroundHydration?: boolean;
}

export interface InitialAppBootstrapState {
  defaultKdfIterations: number;
  registrationInviteRequired?: boolean;
  websiteIconsEnabled: boolean;
  jwtWarning: { reason: JwtUnsafeReason; minLength: number } | null;
  session: SessionState | null;
  phase: AppPhase;
}

export interface CompletedLogin {
  session: SessionState;
  profile: Profile;
  profilePromise: Promise<Profile>;
  freshMasterPasswordHash?: string | null;
  freshUserVerificationToken?: string | null;
}

const TWO_FACTOR_PROVIDER_AUTHENTICATOR = 0;
const TWO_FACTOR_PROVIDER_YUBIKEY = 3;
const TWO_FACTOR_PROVIDER_WEBAUTHN = 7;
const SUPPORTED_TWO_FACTOR_PROVIDERS = [
  TWO_FACTOR_PROVIDER_WEBAUTHN,
  TWO_FACTOR_PROVIDER_YUBIKEY,
  TWO_FACTOR_PROVIDER_AUTHENTICATOR,
] as const;

function readTokenUserVerificationToken(token: TokenSuccess): string | null {
  return String(token.UserVerificationToken || token.userVerificationToken || '').trim() || null;
}

type TwoFactorTokenError = {
  TwoFactorProviders?: unknown;
  TwoFactorProviders2?: unknown;
  CustomResponse?: {
    TwoFactorProviders?: unknown;
    TwoFactorProviders2?: unknown;
  };
  error_description?: string;
  error?: string;
};

function readTwoFactorProviders(error: TwoFactorTokenError): unknown {
  return error.TwoFactorProviders ?? error.CustomResponse?.TwoFactorProviders ?? error.TwoFactorProviders2 ?? error.CustomResponse?.TwoFactorProviders2;
}

function readTwoFactorProviderData(error: TwoFactorTokenError, providerType: number): unknown {
  const providers2 = error.TwoFactorProviders2 ?? error.CustomResponse?.TwoFactorProviders2;
  if (!providers2 || typeof providers2 !== 'object') return undefined;
  const record = providers2 as Record<string, unknown>;
  return record[String(providerType)] ?? (providerType === TWO_FACTOR_PROVIDER_WEBAUTHN ? record.WebAuthn : undefined);
}

function twoFactorProviderTypeFromValue(value: unknown): number | null {
  const raw = value && typeof value === 'object'
    ? (value as Record<string, unknown>).Type ?? (value as Record<string, unknown>).type
    : value;
  const text = String(raw ?? '').trim();
  if (!text) return null;
  const normalized = text.toLowerCase();
  const numeric = Number(text);
  const provider = Number.isFinite(numeric)
    ? numeric
    : normalized === 'webauthn'
      ? TWO_FACTOR_PROVIDER_WEBAUTHN
      : normalized === 'yubikey' || normalized === 'yubikeyotp'
        ? TWO_FACTOR_PROVIDER_YUBIKEY
        : normalized === 'authenticator' || normalized === 'totp'
          ? TWO_FACTOR_PROVIDER_AUTHENTICATOR
          : Number.NaN;
  return SUPPORTED_TWO_FACTOR_PROVIDERS.includes(provider as any) ? provider : null;
}

function sortTwoFactorProviders(providerTypes: number[]): number[] {
  const unique = new Set(providerTypes);
  return SUPPORTED_TWO_FACTOR_PROVIDERS.filter((provider) => unique.has(provider));
}

function readTwoFactorProviderTypes(providers: unknown): number[] {
  const providerTypes: number[] = [];
  if (Array.isArray(providers)) {
    for (const provider of providers) {
      const providerType = twoFactorProviderTypeFromValue(provider);
      if (providerType != null) providerTypes.push(providerType);
    }
  } else if (providers && typeof providers === 'object') {
    for (const [key, value] of Object.entries(providers as Record<string, unknown>)) {
      if (value === false) continue;
      const providerType = twoFactorProviderTypeFromValue(key);
      if (providerType != null) providerTypes.push(providerType);
    }
  }
  return sortTwoFactorProviders(providerTypes);
}

function readTwoFactorProviderDataMap(error: TwoFactorTokenError): Record<number, unknown> {
  const providers2 = error.TwoFactorProviders2 ?? error.CustomResponse?.TwoFactorProviders2;
  if (!providers2 || typeof providers2 !== 'object') return {};
  const out: Record<number, unknown> = {};
  for (const [key, value] of Object.entries(providers2 as Record<string, unknown>)) {
    const providerType = twoFactorProviderTypeFromValue(key);
    if (providerType != null) out[providerType] = value;
  }
  return out;
}

function resolvePendingTwoFactorProvider(providers: unknown): number {
  return readTwoFactorProviderTypes(providers)[0] ?? TWO_FACTOR_PROVIDER_AUTHENTICATOR;
}

export type PasswordLoginResult =
  | { kind: 'success'; login: CompletedLogin }
  | { kind: 'totp'; pendingTotp: PendingTotp }
  | { kind: 'error'; message: string };

export type PasskeyLoginResult =
  | { kind: 'success'; login: CompletedLogin }
  | { kind: 'password'; pendingPasskeyPassword: PendingPasskeyPassword }
  | { kind: 'error'; message: string };

export interface RecoverTwoFactorResult {
  login: CompletedLogin | null;
  newRecoveryCode: string | null;
}

function decodeJwtExp(accessToken: string | undefined): number | null {
  try {
    if (!accessToken) return null;
    const parts = accessToken.split('.');
    if (parts.length < 2) return null;
    const payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = payload.padEnd(Math.ceil(payload.length / 4) * 4, '=');
    const json = JSON.parse(atob(padded)) as { exp?: unknown };
    const exp = Number(json.exp);
    return Number.isFinite(exp) ? exp : null;
  } catch {
    return null;
  }
}

type SessionRefreshOutcome =
  | { kind: 'success'; session: SessionState }
  | { kind: 'transient'; session: SessionState; message: string; retryAfterMs?: number }
  | { kind: 'expired' };

async function maybeRefreshSession(session: SessionState): Promise<SessionRefreshOutcome> {
  if (!session.refreshToken && session.authMode !== 'web-cookie') {
    return session.accessToken ? { kind: 'success', session } : { kind: 'expired' };
  }
  const exp = decodeJwtExp(session.accessToken);
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (session.accessToken && exp !== null && exp - nowSeconds > 60) {
    return { kind: 'success', session };
  }

  const refreshed = await refreshAccessToken(session);
  if (!refreshed.ok) {
    if (refreshed.transient) {
      return {
        kind: 'transient',
        session,
        message: refreshed.error || t('txt_session_refresh_temporarily_unavailable'),
        retryAfterMs: refreshed.retryAfterMs,
      };
    }
    return { kind: 'expired' };
  }

  return {
    kind: 'success',
    session: {
      ...session,
      accessToken: refreshed.token.access_token,
      refreshToken: refreshed.token.refresh_token || session.refreshToken,
      authMode: refreshed.token.web_session ? 'web-cookie' : (session.authMode || 'token'),
    },
  };
}

function browserReportsOffline(): boolean {
  return typeof navigator !== 'undefined' && navigator.onLine === false;
}

function readWindowBootstrap(): WebBootstrapResponse {
  if (typeof window === 'undefined') return {};
  const raw = (window as Window & { __NW_BOOT__?: WebBootstrapResponse }).__NW_BOOT__;
  return raw && typeof raw === 'object' ? raw : {};
}

function normalizeBootstrapResponse(boot: WebBootstrapResponse): Pick<InitialAppBootstrapState, 'defaultKdfIterations' | 'registrationInviteRequired' | 'websiteIconsEnabled' | 'jwtWarning'> {
  const defaultKdfIterations = Number(boot.defaultKdfIterations || 6);
  const registrationInviteRequired =
    typeof boot.registrationInviteRequired === 'boolean' ? boot.registrationInviteRequired : undefined;
  const websiteIconsEnabled = boot.websiteIconsEnabled === true;
  const jwtUnsafeReason = boot.jwtUnsafeReason || null;
  const jwtWarning = jwtUnsafeReason
    ? {
        reason: jwtUnsafeReason,
        minLength: Number(boot.jwtSecretMinLength || 32),
      }
    : null;

  return {
    defaultKdfIterations,
    registrationInviteRequired,
    websiteIconsEnabled,
    jwtWarning,
  };
}

async function fetchBootstrapConfig(): Promise<WebBootstrapResponse> {
  try {
    const resp = await fetch('/api/web-bootstrap', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) return {};
    return ((await resp.json()) as WebBootstrapResponse) || {};
  } catch {
    return {};
  }
}

interface AccessTokenClaims {
  sub?: string;
  email?: string;
  name?: string | null;
  premium?: boolean;
}

function decodeAccessTokenClaims(accessToken: string): AccessTokenClaims {
  try {
    const parts = accessToken.split('.');
    if (parts.length < 2) return {};
    const payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = payload.padEnd(Math.ceil(payload.length / 4) * 4, '=');
    return (JSON.parse(atob(padded)) as AccessTokenClaims) || {};
  } catch {
    return {};
  }
}

function buildTransientProfile(token: TokenSuccess, email: string, fallbackProfile: Profile | null = null): Profile {
  const claims = decodeAccessTokenClaims(token.access_token);
  const normalizedEmail = String(claims.email || email || '').trim().toLowerCase();
  const accountKeys = token.accountKeys ?? token.AccountKeys ?? null;
  return {
    id: String(claims.sub || ''),
    email: normalizedEmail,
    name: String(claims.name || normalizedEmail || ''),
    key: String(token.Key || ''),
    privateKey: token.PrivateKey ?? null,
    role: fallbackProfile?.role === 'admin' ? 'admin' : 'user',
    premium: !!claims.premium,
    accountKeys,
    masterPasswordHint: fallbackProfile?.masterPasswordHint ?? null,
    publicKey: fallbackProfile?.publicKey ?? null,
    object: 'profile',
  };
}

function resolveUnauthenticatedPhase(registrationInviteRequired: boolean | undefined, fallback: AppPhase): AppPhase {
  return registrationInviteRequired === false ? 'register' : fallback;
}

export function readInitialAppBootstrapState(): InitialAppBootstrapState {
  const { defaultKdfIterations, registrationInviteRequired, websiteIconsEnabled, jwtWarning } = normalizeBootstrapResponse(readWindowBootstrap());
  setWebsiteIconsEnabled(websiteIconsEnabled);
  const session = loadSession();
  const hasInviteCode = !!readInviteCodeFromUrl();
  // Landing directly on /register (or refreshing there) is a manual choice:
  // start in register so the async bootstrap cannot bounce back to login.
  const onRegisterPath = typeof window !== 'undefined' && window.location.pathname === '/register';
  const unauthenticatedPhase = hasInviteCode || onRegisterPath ? 'register' : 'login';

  return {
    defaultKdfIterations,
    registrationInviteRequired,
    websiteIconsEnabled,
    jwtWarning,
    session,
    phase: session ? 'locked' : resolveUnauthenticatedPhase(registrationInviteRequired, jwtWarning ? 'login' : unauthenticatedPhase),
  };
}

export async function bootstrapAppSession(initial: InitialAppBootstrapState = readInitialAppBootstrapState()): Promise<BootstrapAppResult> {
  const remoteBoot = await fetchBootstrapConfig();
  const normalizedBoot = normalizeBootstrapResponse(remoteBoot);
  const defaultKdfIterations = normalizedBoot.defaultKdfIterations || initial.defaultKdfIterations;
  const registrationInviteRequired = normalizedBoot.registrationInviteRequired ?? initial.registrationInviteRequired;
  const websiteIconsEnabled = normalizedBoot.websiteIconsEnabled === true;
  setWebsiteIconsEnabled(websiteIconsEnabled);
  const jwtWarning = normalizedBoot.jwtWarning ?? initial.jwtWarning;

  if (jwtWarning) {
    return {
      defaultKdfIterations,
      registrationInviteRequired,
      websiteIconsEnabled,
      jwtWarning,
      session: null,
      profile: null,
      // First setup still lands on the register form even before
      // JWT_SECRET is set; submitting stays blocked server-side
      // until the secrets are configured.
      phase: resolveUnauthenticatedPhase(registrationInviteRequired, 'login'),
    };
  }

  const loaded = initial.session;
  if (!loaded) {
    return {
      defaultKdfIterations,
      registrationInviteRequired,
      websiteIconsEnabled,
      jwtWarning: null,
      session: null,
      profile: null,
      phase: resolveUnauthenticatedPhase(registrationInviteRequired, initial.phase),
    };
  }

  const cachedProfile = loadProfileSnapshot(loaded.email);
  if (cachedProfile) {
    return {
      defaultKdfIterations,
      registrationInviteRequired,
      websiteIconsEnabled,
      jwtWarning: null,
      session: loaded,
      profile: cachedProfile,
      phase: 'locked',
      needsBackgroundHydration: true,
    };
  }

  return {
    defaultKdfIterations,
    registrationInviteRequired,
    websiteIconsEnabled,
    jwtWarning: null,
    session: loaded,
    profile: null,
    phase: 'locked',
    needsBackgroundHydration: true,
  };
}

export async function hydrateLockedSession(
  session: SessionState,
  fallbackProfile: Profile | null = null
): Promise<
  | { kind: 'ready'; session: SessionState; profile: Profile | null }
  | { kind: 'transient'; session: SessionState; profile: Profile | null; message: string; retryAfterMs?: number }
  | { kind: 'expired'; session: null; profile: null }
> {
  const hasOfflineUnlock = hasOfflineUnlockRecord(session.email);
  // deep55440 F5: confirm a browser-reported offline state with a
  // fresh probe before skipping the online refresh entirely.
  if (hasOfflineUnlock && browserReportsOffline()
    && !(await probeNodeWardenService({ force: true }))) {
    return {
      kind: 'ready',
      session,
      profile: fallbackProfile,
    };
  }

  const refreshOutcome = await maybeRefreshSession(session);
  if (refreshOutcome.kind === 'expired') {
    return { kind: 'expired', session: null, profile: null };
  }
  if (refreshOutcome.kind === 'transient') {
    if (hasOfflineUnlock && !(await probeNodeWardenService({ force: true }))) {
      return {
        kind: 'ready',
        session,
        profile: fallbackProfile,
      };
    }
    return {
      kind: 'transient',
      session,
      profile: fallbackProfile,
      message: refreshOutcome.message,
      retryAfterMs: refreshOutcome.retryAfterMs,
    };
  }
  const refreshedSession = refreshOutcome.session;
  try {
    const profile = await getProfile(
      createAuthedFetch(
        () => refreshedSession,
        () => {}
      )
    );
    return {
      kind: 'ready',
      session: refreshedSession,
      profile,
    };
  } catch {
    return {
      kind: 'ready',
      session: refreshedSession,
      profile: fallbackProfile,
    };
  }
}

// Per-segment login timings in the browser console ([login] ...ms),
// alongside the existing [kdf] line, so a slow sign-in on a given
// machine can be attributed to a segment instead of guessed at.
function loginTiming(label: string, started: number): void {
  console.info(`[login] ${label} ${Math.round(performance.now() - started)}ms`);
}

function timeProfileFetch(profilePromise: Promise<Profile>): void {
  const started = performance.now();
  // The rejection branch only prevents an unhandled rejection if
  // unlock throws first; finalizeLogin still awaits the promise.
  profilePromise.then(
    () => loginTiming('profile', started),
    () => loginTiming('profile-failed', started)
  );
}

// Account-signature enrollment is synchronous ML-DSA CPU work in
// noble: merely dropping the await would still freeze the vault UI
// right after entering it. Run it when the main thread is idle
// (capped wait); a failure keeps the existing retry-on-next-password-
// login semantics.
const pendingBackground = new Set<Promise<void>>();
function trackBackground(promise: Promise<void>): void {
  pendingBackground.add(promise);
  void promise.finally(() => pendingBackground.delete(promise));
}
// Tests (and logout) can await deferred login work deterministically.
export async function flushLoginBackground(): Promise<void> {
  while (pendingBackground.size) await Promise.allSettled([...pendingBackground]);
}
function deferBackground(task: () => Promise<void>): void {
  // deep127440 batchB: the task closure captures the vault keys and
  // session token; if the vault locks/logs out before the idle slot
  // fires, running it would resurrect key material (and an authed
  // enrollment POST) behind the lock screen. Capture the lock
  // generation now and skip the task if it moved.
  const generation = getLockGeneration();
  let started: Promise<void> | null = null;
  const run = () => {
    if (!isLockGenerationCurrent(generation)) return;
    started = task();
    trackBackground(started);
  };
  trackBackground(new Promise<void>((resolve) => {
    const requestIdle = (globalThis as { requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => void }).requestIdleCallback;
    if (requestIdle) requestIdle(() => { run(); resolve(); }, { timeout: 10_000 });
    else setTimeout(() => { run(); resolve(); }, 2_000);
  }));
}

function saveOfflineInBackground(
  args: Parameters<typeof saveOfflineUnlockRecord>[0],
  keys: Parameters<typeof saveOfflineUnlockRecord>[1]
): Promise<void> {
  const started = performance.now();
  // Start now, just do not await: saveOfflineUnlockRecord captures
  // its write generation synchronously, so a clearOfflineUnlockRecord
  // landing while the write is in flight (anchor-pin failure in
  // finalizeLogin, logout, opting out) aborts the pending write
  // instead of being overwritten by it.
  const saving = saveOfflineUnlockRecord(args, keys).then(
    () => loginTiming('save-offline-background', started),
    () => loginTiming('save-offline-failed', started)
  );
  trackBackground(saving);
  return saving;
}

// deep15840: the record above is saved with the transient profile
// (name falls back to the email, role to the cached snapshot), so
// offline unlock would restore that stale name/role. Once the real
// profile hydrates, rewrite the record with it. Guards against
// resurrecting a record cleared in the meantime (logout / lock /
// opt-out): the lock generation must be unchanged and a record for
// this account must still exist; a clear landing after that check
// still aborts the write via saveOfflineUnlockRecord's own
// generation/previous-value checks. A hydrated profile for a
// different email never rewrites (and never clears) the record.
function saveOfflineThenRefreshWithHydratedProfile(
  args: Parameters<typeof saveOfflineUnlockRecord>[0],
  keys: Parameters<typeof saveOfflineUnlockRecord>[1],
  profilePromise: Promise<Profile>
): void {
  const generation = getLockGeneration();
  const initialSave = saveOfflineInBackground(args, keys);
  trackBackground(
    initialSave
      .then(() => profilePromise)
      .then((hydratedProfile) => {
        if (!isLockGenerationCurrent(generation)) return;
        if (hydratedProfile.email.trim().toLowerCase() !== args.email) return;
        if (!hasOfflineUnlockRecord(args.email)) return;
        saveOfflineInBackground(
          { ...args, profile: hydratedProfile, profileKey: hydratedProfile.key || args.profileKey },
          keys
        );
      })
      .catch(() => {
        // Profile hydration failed (finalizeLogin handles pin
        // failures); the transient-profile record stays as saved.
      })
  );
}

export async function completeLogin(
  token: TokenSuccess,
  email: string,
  masterKey: Uint8Array,
  fallbackKdfIterations: number,
  freshMasterPasswordHash?: string | null
): Promise<CompletedLogin> {
  const loginStarted = performance.now();
  const normalizedEmail = email.trim().toLowerCase();
  const fallbackProfile = loadProfileSnapshot(normalizedEmail);
  const baseSession: SessionState = {
    accessToken: token.access_token,
    refreshToken: token.refresh_token,
    email: normalizedEmail,
    authMode: token.web_session ? 'web-cookie' : 'token',
  };
  const tempFetch = createAuthedFetch(
    () => baseSession,
    () => {}
  );
  const profile = buildTransientProfile(token, normalizedEmail, fallbackProfile);
  if (!profile.key) {
    throw new Error('Missing profile key');
  }
  // Anchor-pin check on the token's own accountKeys (same material the
  // profile endpoint returns): local crypto only, so finalizeLogin no
  // longer waits on the profile round trip before entering the app.
  // A pin failure throws here, before any offline record is written.
  await verifyProfileAccountKeys(profile);
  // Start the profile fetch (with its anchor-pin check) now so its
  // round trip overlaps vault-key unlock/enrollment below instead of
  // starting only after them; finalizeLogin still awaits it before
  // entering the app. The catch branch only prevents an unhandled
  // rejection if unlock throws first.
  const profilePromise = getProfile(tempFetch);
  timeProfileFetch(profilePromise);
  const unlockStarted = performance.now();
  const keys = await unlockVaultKey(profile.key, masterKey);
  loginTiming('unlock-vault-key', unlockStarted);
  if (freshMasterPasswordHash) {
    // Background only: enrollment (ML-DSA keygen/sign + POST) must not
    // hold up entering the vault. ~0ms in the log means the account
    // was already enrolled and enrollment was skipped; seconds on
    // every login means enrollment keeps failing and retrying.
    deferBackground(() => {
      const enrollStarted = performance.now();
      return enrollMissingAccountSignatures(tempFetch, token, keys, freshMasterPasswordHash).then(
        () => loginTiming('enroll-background', enrollStarted),
        () => {
          loginTiming('enroll-failed', enrollStarted);
          // A 2.0 vault is already unlocked. Retry enrollment on the next password login.
          console.warn('Bitwarden account signature setup deferred until the next password login.');
        }
      );
    });
  }
  saveOfflineThenRefreshWithHydratedProfile({
    email: normalizedEmail,
    profile,
    profileKey: profile.key,
    kdfIterations: kdfIterationsFromLogin(token, fallbackKdfIterations),
    kdfType: token.Kdf ?? 1,
    kdfMemory: token.KdfMemory ?? null,
    kdfParallelism: token.KdfParallelism ?? null,
  }, keys, profilePromise);
  loginTiming('completeLogin', loginStarted);
  return {
    session: { ...baseSession, ...keys },
    profile,
    profilePromise,
    freshMasterPasswordHash: freshMasterPasswordHash || null,
    freshUserVerificationToken: readTokenUserVerificationToken(token),
  };
}

function readPasskeyPrfOption(token: TokenSuccess): AccountPasskeyPrfOption | null {
  const options = (token.UserDecryptionOptions || token.userDecryptionOptions || null) as any;
  return options?.WebAuthnPrfOption || options?.webAuthnPrfOption || null;
}

async function completeLoginWithVaultKeys(
  token: TokenSuccess,
  email: string,
  keys: { symEncKey: string; symMacKey: string },
  fallbackKdfIterations: number,
  freshMasterPasswordHash?: string | null
): Promise<CompletedLogin> {
  const loginStarted = performance.now();
  const normalizedEmail = email.trim().toLowerCase();
  const fallbackProfile = loadProfileSnapshot(normalizedEmail);
  const baseSession: SessionState = {
    accessToken: token.access_token,
    refreshToken: token.refresh_token,
    email: normalizedEmail,
    authMode: token.web_session ? 'web-cookie' : 'token',
  };
  const tempFetch = createAuthedFetch(
    () => baseSession,
    () => {}
  );
  const profile = buildTransientProfile(token, normalizedEmail, fallbackProfile);
  await verifyProfileAccountKeys(profile);
  const profilePromise = getProfile(tempFetch);
  timeProfileFetch(profilePromise);
  saveOfflineThenRefreshWithHydratedProfile({
    email: normalizedEmail,
    profile,
    profileKey: profile.key,
    kdfIterations: kdfIterationsFromLogin(token, fallbackKdfIterations),
    kdfType: token.Kdf ?? 1,
    kdfMemory: token.KdfMemory ?? null,
    kdfParallelism: token.KdfParallelism ?? null,
  }, keys, profilePromise);
  loginTiming('completeLogin', loginStarted);
  return {
    session: { ...baseSession, ...keys },
    profile,
    profilePromise,
    freshMasterPasswordHash: freshMasterPasswordHash || null,
    freshUserVerificationToken: readTokenUserVerificationToken(token),
  };
}

export async function performPasswordLogin(
  email: string,
  password: string,
  fallbackIterations: number,
  totpCode?: string
): Promise<PasswordLoginResult> {
  const normalizedEmail = email.trim().toLowerCase();
  const derived = await deriveLoginHash(normalizedEmail, password, fallbackIterations);
  // Optional same-form TOTP: when filled, password+TOTP go in ONE token
  // request, skipping the challenge round trip. A wrong/expired code
  // still returns the two-factor challenge below, so the existing
  // pending-TOTP flow remains the fallback. Empty keeps the old flow
  // (including remember-device provider).
  const trimmedTotp = String(totpCode || '').trim();
  const token = await loginWithPassword(normalizedEmail, derived.hash, trimmedTotp
    ? { totpCode: trimmedTotp, twoFactorProvider: 0 }
    : { useRememberToken: true });

  if ('access_token' in token && token.access_token) {
    return {
      kind: 'success',
      login: await completeLogin(token, normalizedEmail, derived.masterKey, derived.kdfIterations, derived.hash),
    };
  }

  const tokenError = token as TwoFactorTokenError;
  const providers = readTwoFactorProviders(tokenError);
  if (providers) {
    const providerType = resolvePendingTwoFactorProvider(providers);
    const availableProviders = readTwoFactorProviderTypes(providers);
    const providerDataByType = readTwoFactorProviderDataMap(tokenError);
    return {
      kind: 'totp',
      pendingTotp: {
        email: normalizedEmail,
        passwordHash: derived.hash,
        masterKey: derived.masterKey,
        kdfIterations: derived.kdfIterations,
        providerType,
        providerData: providerDataByType[providerType] ?? readTwoFactorProviderData(tokenError, providerType),
        availableProviders: availableProviders.length ? availableProviders : [providerType],
        providerDataByType,
      },
    };
  }

  return {
    kind: 'error',
    message: translateServerError(tokenError.error_description || tokenError.error, t('txt_login_failed')),
  };
}

export async function performPasskeyLogin(fallbackIterations: number, expectedEmail?: string): Promise<PasskeyLoginResult> {
  try {
    const options = await getAccountPasskeyAssertionOptions();
    const assertion = await assertAccountPasskey(options);
    const token = await loginWithAccountPasskeyAssertion(assertion);

    if (!('access_token' in token) || !token.access_token) {
      const tokenError = token as { error_description?: string; error?: string };
      return {
        kind: 'error',
        message: translateServerError(tokenError.error_description || tokenError.error, t('txt_login_failed')),
      };
    }

    const email = (decodeAccessTokenClaims(token.access_token).email || '').trim().toLowerCase();
    if (!email) {
      return { kind: 'error', message: t('txt_login_failed') };
    }
    const normalizedExpectedEmail = String(expectedEmail || '').trim().toLowerCase();
    if (normalizedExpectedEmail && email !== normalizedExpectedEmail) {
      return { kind: 'error', message: t('txt_passkey_not_for_locked_account') };
    }

    const prfOption = readPasskeyPrfOption(token);
    if (prfOption && assertion.prfKey) {
      const keys = await unlockVaultKeyWithAccountPasskeyPrf(assertion.prfKey, prfOption);
      return {
        kind: 'success',
        login: await completeLoginWithVaultKeys(token, email, keys, fallbackIterations),
      };
    }

    return {
      kind: 'password',
      pendingPasskeyPassword: {
        token,
        email,
        kdfIterations: kdfIterationsFromLogin(token, fallbackIterations),
      },
    };
  } catch (error) {
    return {
      kind: 'error',
      message: error instanceof Error ? translateServerError(error.message, error.message) : t('txt_login_failed'),
    };
  }
}

export async function completePasskeyPasswordLogin(
  pending: PendingPasskeyPassword,
  password: string
): Promise<CompletedLogin> {
  const derived = await deriveLoginHashLocally(pending.email, password, {
    kdfType: pending.token.Kdf ?? 1, kdfIterations: pending.kdfIterations,
    kdfMemory: pending.token.KdfMemory ?? null, kdfParallelism: pending.token.KdfParallelism ?? null,
  });
  return completeLogin(pending.token, pending.email, derived.masterKey, pending.kdfIterations, derived.hash);
}

export async function performTotpLogin(
  pendingTotp: PendingTotp,
  totpCode: string,
  rememberDevice: boolean
): Promise<CompletedLogin> {
  const token = await loginWithPassword(pendingTotp.email, pendingTotp.passwordHash, {
    totpCode: totpCode.trim(),
    twoFactorProvider: pendingTotp.providerType,
    rememberDevice,
  });
  if ('access_token' in token && token.access_token) {
    return completeLogin(token, pendingTotp.email, pendingTotp.masterKey, pendingTotp.kdfIterations, pendingTotp.passwordHash);
  }
  const tokenError = token as { error_description?: string; error?: string };
  const fallback = pendingTotp.providerType === TWO_FACTOR_PROVIDER_WEBAUTHN
    ? t('txt_passkey_verification_failed')
    : t('txt_totp_verify_failed');
  throw new Error(translateServerError(tokenError.error_description || tokenError.error, fallback));
}

export async function performRecoverTwoFactorLogin(
  email: string,
  password: string,
  recoveryCode: string,
  fallbackIterations: number
): Promise<RecoverTwoFactorResult> {
  const normalizedEmail = email.trim().toLowerCase();
  const derived = await deriveLoginHash(normalizedEmail, password, fallbackIterations);
  const recovered = await recoverTwoFactor(normalizedEmail, derived.hash, recoveryCode.trim());
  // Recovery has already landed server-side: a failure in the follow-up
  // login must not lose the new recovery code, so surface it with a null
  // login instead of throwing.
  try {
    const token = await loginWithPassword(normalizedEmail, derived.hash, { useRememberToken: false });

    if ('access_token' in token && token.access_token) {
      return {
        login: await completeLogin(token, normalizedEmail, derived.masterKey, derived.kdfIterations, derived.hash),
        newRecoveryCode: recovered.newRecoveryCode || null,
      };
    }
  } catch {
    return {
      login: null,
      newRecoveryCode: recovered.newRecoveryCode || null,
    };
  }

  return {
    login: null,
    newRecoveryCode: recovered.newRecoveryCode || null,
  };
}

export async function performRegistration(args: {
  email: string;
  name: string;
  password: string;
  masterPasswordHint: string;
  inviteCode: string;
  adminSetupKey?: string;
  fallbackIterations: number;
}) {
  return registerAccount({
    email: args.email.trim().toLowerCase(),
    name: args.name.trim(),
    password: args.password,
    masterPasswordHint: args.masterPasswordHint.trim(),
    inviteCode: args.inviteCode.trim(),
    adminSetupKey: args.adminSetupKey,
    fallbackIterations: args.fallbackIterations,
  });
}

export async function performUnlock(
  session: SessionState,
  profile: Profile | null,
  password: string,
  fallbackIterations: number
): Promise<PasswordLoginResult> {
  const normalizedEmail = (profile?.email || session.email).trim().toLowerCase();
  const offlineKdf = getOfflineUnlockKdfConfig(normalizedEmail);
  const hasOfflineUnlock = !!offlineKdf;
  // Expired offline material was deleted; say so instead of blaming the
  // password, and require an online sign-in to re-enable offline unlock.
  const offlineExpired = !hasOfflineUnlock && hasOfflineUnlockExpired(normalizedEmail);
  if (offlineExpired && browserReportsOffline()
    && !(await probeNodeWardenService({ force: true }))) {
    return { kind: 'error', message: t('txt_offline_unlock_expired') };
  }
  let derived;
  if (offlineKdf && browserReportsOffline()) {
    derived = await deriveLoginHashLocally(normalizedEmail, password, offlineKdf);
  } else {
    try { derived = await deriveLoginHash(normalizedEmail, password, fallbackIterations); }
    catch (error) {
      if (!offlineKdf) {
        if (offlineExpired && !(await probeNodeWardenService({ force: true }))) {
          return { kind: 'error', message: t('txt_offline_unlock_expired') };
        }
        throw error;
      }
      derived = await deriveLoginHashLocally(normalizedEmail, password, offlineKdf);
    }
  }
  const unlockOffline = async (): Promise<PasswordLoginResult> => {
    try {
      const offline = await unlockOfflineVaultWithMasterKey(session, profile, derived.masterKey);
      return {
        kind: 'success',
        login: {
          session: offline.session,
          profile: offline.profile,
          profilePromise: Promise.resolve(offline.profile),
          freshMasterPasswordHash: null,
        },
      };
    } catch {
      return {
        kind: 'error',
        message: hasOfflineUnlockExpired(normalizedEmail)
          ? t('txt_offline_unlock_expired')
          : t('txt_unlock_failed_master_password_is_incorrect'),
      };
    }
  };

  if (hasOfflineUnlock && browserReportsOffline()
    && !(await probeNodeWardenService({ force: true }))) {
    return unlockOffline();
  }

  let token: TokenSuccess | TwoFactorTokenError;
  try {
    token = await loginWithPassword(normalizedEmail, derived.hash, {
      useRememberToken: true,
    });
  } catch {
    if (hasOfflineUnlock && !(await probeNodeWardenService({ force: true }))) {
      return unlockOffline();
    }
    return {
      kind: 'error',
      message: offlineExpired && !(await probeNodeWardenService({ force: true }))
        ? t('txt_offline_unlock_expired')
        : t('txt_unlock_failed_master_password_is_incorrect'),
    };
  }

  if ('access_token' in token && token.access_token) {
    return {
      kind: 'success',
      login: await completeLogin(token, normalizedEmail, derived.masterKey, derived.kdfIterations, derived.hash),
    };
  }

  const tokenError = token as TwoFactorTokenError;
  const providers = readTwoFactorProviders(tokenError);
  if (providers) {
    const providerType = resolvePendingTwoFactorProvider(providers);
    const availableProviders = readTwoFactorProviderTypes(providers);
    const providerDataByType = readTwoFactorProviderDataMap(tokenError);
    return {
      kind: 'totp',
      pendingTotp: {
        email: normalizedEmail,
        passwordHash: derived.hash,
        masterKey: derived.masterKey,
        kdfIterations: derived.kdfIterations,
        providerType,
        providerData: providerDataByType[providerType] ?? readTwoFactorProviderData(tokenError, providerType),
        availableProviders: availableProviders.length ? availableProviders : [providerType],
        providerDataByType,
      },
    };
  }

  return {
    kind: 'error',
    message: translateServerError(tokenError.error_description || tokenError.error, t('txt_unlock_failed')),
  };
}

