import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { useLocation } from 'wouter';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import AppAuthenticatedShell from '@/components/AppAuthenticatedShell';
import AppGlobalOverlays, { type AppConfirmState } from '@/components/AppGlobalOverlays';
import AuthViews from '@/components/AuthViews';
import NotFoundPage from '@/components/NotFoundPage';
import PublicSendPage from '@/components/PublicSendPage';
import RecoverTwoFactorPage from '@/components/RecoverTwoFactorPage';
import JwtWarningPage from '@/components/JwtWarningPage';
import {
  createAuthedFetch,
  deriveLoginHash,
  getAuthorizedDevices,
  clearProfileSnapshot,
  clearRememberTwoFactorToken,
  getCurrentDeviceIdentifier,
  getPasswordHint,
  getProfile,
  isAccountAnchorPinError,
  loadProfileSnapshot,
  saveProfileSnapshot,
  refreshAccessToken,
  revokeCurrentSession,
  getTwoFactorProviderStatus,
  saveSession,
  stripProfileSecrets,
  stepUpProofFromInput,
} from '@/lib/api/auth';
import { clearAuditLogs, getAuditLogSettings, listAdminInvites, listAdminUsers, listAuditLogs, saveAuditLogSettings, type AuditLogFilters } from '@/lib/api/admin';
import { getDomainRules, saveDomainRules } from '@/lib/api/domains';
import { getSendById, getSends } from '@/lib/api/send';
import { clearRotatedRecoveryCode } from '@/lib/api/shared';
import { clearRepairScanCache, getCipherById, getFolderById, repairCipherKeyMismatches, repairCipherUriChecksums } from '@/lib/api/vault';
import { getCachedVaultCoreSnapshot, invalidateVaultCoreSyncSnapshot, loadVaultCoreSyncSnapshot, saveIncrementalVaultCoreSnapshot } from '@/lib/api/vault-sync';
import { isOwnNotificationContext } from '@/lib/notification-context';
import {
  parseSignalRTextFrames,
  readInviteCodeFromUrl, clearCachedInviteCode,
} from '@/lib/app-support';
import { preloadAuthenticatedWorkspace, preloadDemoExperience } from '@/lib/app-preload';
import {
  bootstrapAppSession,
  type CompletedLogin,
  readInitialAppBootstrapState,
  completePasskeyPasswordLogin,
  performPasswordLogin,
  performPasskeyLogin,
  performRecoverTwoFactorLogin,
  performRegistration,
  performTotpLogin,
  hydrateLockedSession,
  performUnlock,
  type JwtUnsafeReason,
  type PendingPasskeyPassword,
  type PendingTotp,
} from '@/lib/app-auth';
import { assertTwoFactorPasskey } from '@/lib/account-passkeys';
import useAccountSecurityActions from '@/hooks/useAccountSecurityActions';
import useAdminActions from '@/hooks/useAdminActions';
import useBackupActions from '@/hooks/useBackupActions';
import useVaultSendActions from '@/hooks/useVaultSendActions';
import { useToastManager } from '@/hooks/useToastManager';
import { t } from '@/lib/i18n';
import { APP_NOTIFY_EVENT, type AppNotifyDetail } from '@/lib/app-notify';
import { dispatchBackupProgress, type BackupProgressDetail } from '@/lib/backup-restore-progress';
import { clearOfflineUnlockRecord } from '@/lib/offline-auth';
import { broadcastLockSync, subscribeLockSync, type LockSyncAction } from '@/lib/lock-sync';
import { clearCopiedClipboardNow } from '@/lib/clipboard';
import { browserReportsOffline, setCurrentNetworkStatus } from '@/lib/network-status';
import { bumpLockGeneration, getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';
import { clearPasswordSecurityCache } from '@/lib/password-security-cache';
import { clearWebsiteIconCache } from '@/lib/website-icon-cache';
import { validateMasterPasswordBreached, validateMasterPasswordStrength } from '@/lib/password-security';
import { decryptSends, decryptVaultCore } from '@/lib/vault-decrypt';
import { decryptSendsInWorker, decryptVaultCoreInWorker, isVaultWorkerTerminatedError, terminateVaultWorker } from '@/lib/vault-worker';
import { terminateKdfWorker } from '@/lib/kdf';
import {
  DEMO_CIPHERS,
  DEMO_ADMIN_INVITES,
  DEMO_ADMIN_USERS,
  DEMO_AUTHORIZED_DEVICES,
  DEMO_FOLDERS,
  DEMO_SENDS,
  createDemoBackupSettings,
  IS_DEMO_MODE,
  createDemoCompletedLogin,
  createDemoInitialBootstrapState,
  createDemoMainRoutesProps,
} from '@/lib/demo';
import type { AdminBackupSettings } from '@/lib/api/backup';
import type { AdminInvite, AdminUser, AppPhase, AuditLogSettings, AuthorizedDevice, Cipher, CustomEquivalentDomain, DomainRules, Folder as VaultFolder, Profile, Send, SessionState } from '@/lib/types';
import type { VaultCoreSnapshot } from '@/lib/vault-cache';

// deep960: backup-browser cache and generator settings do not survive
// lock/logout on a shared machine. Both storages are swept: the backup
// browser falls back to sessionStorage when localStorage is unavailable,
// so clearing only localStorage could leave a copy behind.
// deep1800: a malformed percent-encoding in a Send link must land on
// NotFound, not throw out of render.
function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function clearBackupAndGeneratorCaches(): void {
  for (const getStorage of [() => window.localStorage, () => window.sessionStorage]) {
    try {
      const storage = getStorage();
      for (let i = storage.length - 1; i >= 0; i -= 1) {
        const key = storage.key(i) || '';
        if (key.startsWith('nodewarden.backup.remote-browser')
          || key.startsWith('nodewarden.passwordGenerator.settings')) {
          storage.removeItem(key);
        }
      }
    } catch { /* storage unavailable */ }
  }
}

function isBackupProgressDetail(value: unknown): value is BackupProgressDetail {
  if (!value || typeof value !== 'object') return false;
  const detail = value as Record<string, unknown>;
  const operation = detail.operation;
  return (
    (operation === 'backup-restore' || operation === 'backup-export' || operation === 'backup-remote-run')
    && typeof detail.step === 'string'
    && typeof detail.fileName === 'string'
  );
}

const IMPORT_ROUTE = '/backup/import-export';
const IMPORT_ROUTE_PATHS = [IMPORT_ROUTE, '/tools/import', '/tools/import-export', '/tools/import-data', '/import', '/import-export'] as const;
const IMPORT_ROUTE_ALIASES: ReadonlySet<string> = new Set(IMPORT_ROUTE_PATHS.filter((path) => path !== IMPORT_ROUTE));
const SETTINGS_HOME_ROUTE = '/settings';
const SETTINGS_ACCOUNT_ROUTE = '/settings/account';
const SETTINGS_DOMAIN_RULES_ROUTE = '/settings/domain-rules';
const DEVICE_MANAGEMENT_ROUTE = '/settings/security/device-management';
const LEGACY_DEVICE_MANAGEMENT_ROUTE = '/security/devices';
const AUTH_ROUTE_PATHS = ['/', '/login', '/register', '/lock', '/recover-2fa'] as const;
const APP_ROUTE_PATHS = [
  '/',
  '/vault',
  '/vault/totp',
  '/security/password-health',
  '/generator',
  ...(__BITKEY_ENABLE_SEND__ ? ['/sends'] : []),
  '/admin',
  '/logs',
  LEGACY_DEVICE_MANAGEMENT_ROUTE,
  DEVICE_MANAGEMENT_ROUTE,
  '/backup',
  '/settings',
  SETTINGS_ACCOUNT_ROUTE,
  SETTINGS_DOMAIN_RULES_ROUTE,
  '/help',
  ...IMPORT_ROUTE_PATHS,
] as const;
const AUTH_ROUTES: ReadonlySet<string> = new Set(AUTH_ROUTE_PATHS);
const APP_ROUTES: ReadonlySet<string> = new Set(APP_ROUTE_PATHS);

function isAdminProfile(profile: Profile | null): profile is Profile {
  return String(profile?.role || '').toLowerCase() === 'admin';
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any slash run.
function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}

function normalizeRoutePath(path: string): string {
  const pathOnly = String(path || '/').split('?')[0].split('#')[0];
  const normalized = pathOnly.startsWith('/') ? pathOnly : `/${pathOnly}`;
  return normalized.length > 1 ? stripTrailingSlashes(normalized) : '/';
}
const THEME_STORAGE_KEY = 'nodewarden.theme.preference.v1';
const SIGNALR_RECORD_SEPARATOR = String.fromCharCode(0x1e);
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_UPDATE = 0;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_CREATE = 1;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_DELETE = 3;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHERS = 4;
const SIGNALR_UPDATE_TYPE_SYNC_VAULT = 5;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_CREATE = 7;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_UPDATE = 8;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_DELETE = 9;
const SIGNALR_UPDATE_TYPE_LOG_OUT = 11;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_CREATE = 12;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_UPDATE = 13;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_DELETE = 14;
const SIGNALR_UPDATE_TYPE_DEVICE_STATUS = 101;
const SIGNALR_UPDATE_TYPE_BACKUP_RESTORE_PROGRESS = 102;
const TWO_FACTOR_PROVIDER_YUBIKEY = 3;
const TWO_FACTOR_PROVIDER_WEBAUTHN = 7;

type ThemePreference = 'system' | 'light' | 'dark';
type LockTimeoutMinutes = 0 | 1 | 5 | 15 | 30;
type SessionTimeoutAction = 'lock' | 'logout';

const LOCK_TIMEOUT_STORAGE_KEY = 'nodewarden.lock.timeout-minutes.v1';
const SESSION_TIMEOUT_ACTION_STORAGE_KEY = 'nodewarden.session.timeout-action.v1';
// Last user activity in ANY tab, shared so an idle background tab does
// not auto-lock (and broadcast the lock to) a tab the user is actively
// using. Carries only a timestamp, throttled writes.
const LAST_ACTIVITY_STORAGE_KEY = 'nodewarden.lock.last-activity.v1';
const LOCK_TIMEOUT_VALUES = new Set<LockTimeoutMinutes>([0, 1, 5, 15, 30]);
// deep25440: localStorage access itself can throw (blocked cookies/
// storage, private-mode quotas). These readers run in state
// initializers, so an unguarded throw took the whole app down
// instead of falling back to defaults.
function safeLocalStorageGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeLocalStorageSet(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Storage unavailable: the in-memory value still applies.
  }
}

function safeLocalStorageRemove(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Storage unavailable: nothing persisted to remove.
  }
}

function readThemePreference(): ThemePreference {
  if (typeof window === 'undefined') return 'system';
  const stored = String(safeLocalStorageGet(THEME_STORAGE_KEY) || '').trim();
  if (stored === 'light' || stored === 'dark' || stored === 'system') return stored;
  return 'system';
}

function resolveSystemTheme(): 'light' | 'dark' {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return 'light';
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function readLockTimeoutMinutes(): LockTimeoutMinutes {
  if (typeof window === 'undefined') return 15;
  const stored = safeLocalStorageGet(LOCK_TIMEOUT_STORAGE_KEY);
  if (stored === null || stored.trim() === '') return 15;
  const value = Number(stored);
  return LOCK_TIMEOUT_VALUES.has(value as LockTimeoutMinutes) ? (value as LockTimeoutMinutes) : 15;
}

function readSessionTimeoutAction(): SessionTimeoutAction {
  if (typeof window === 'undefined') return 'lock';
  const value = String(safeLocalStorageGet(SESSION_TIMEOUT_ACTION_STORAGE_KEY) || '').trim();
  return value === 'logout' ? 'logout' : 'lock';
}

export default function App() {
  const initialBootstrap = useMemo(
    () => (IS_DEMO_MODE ? createDemoInitialBootstrapState() : readInitialAppBootstrapState()),
    []
  );
  const initialInviteCode = useMemo(() => readInviteCodeFromUrl(), []);
  const initialProfileSnapshot = useMemo(
    () => (IS_DEMO_MODE ? null : loadProfileSnapshot(initialBootstrap.session?.email)),
    [initialBootstrap]
  );
  const queryClient = useQueryClient();
  const [pendingAuthAction, setPendingAuthAction] = useState<'login' | 'passkey' | 'register' | 'unlock' | null>(null);
  const [location, navigate] = useLocation();
  const [phase, setPhase] = useState<AppPhase>(initialBootstrap.phase);
  const [session, setSessionState] = useState<SessionState | null>(initialBootstrap.session);
  const [profile, setProfile] = useState<Profile | null>(initialProfileSnapshot);
  const [defaultKdfIterations, setDefaultKdfIterations] = useState(initialBootstrap.defaultKdfIterations);
  const [registrationInviteRequired, setRegistrationInviteRequired] = useState(initialBootstrap.registrationInviteRequired);
  const [jwtWarning, setJwtWarning] = useState<{ reason: JwtUnsafeReason; minLength: number } | null>(initialBootstrap.jwtWarning);

  const [loginValues, setLoginValues] = useState({ email: '', password: '', totpCode: '' });
  const [registerValues, setRegisterValues] = useState({
    name: '',
    email: '',
    password: '',
    password2: '',
    passwordHint: '',
    inviteCode: initialInviteCode,
  });
  const [loginHintState, setLoginHintState] = useState<{
    email: string;
    loading: boolean;
    hint: string | null;
  }>({
    email: '',
    loading: false,
    hint: null,
  });
  const [inviteCodeFromUrl, setInviteCodeFromUrl] = useState(initialInviteCode);
  const [hashPathRaw, setHashPathRaw] = useState(() => (typeof window !== 'undefined' ? window.location.hash || '' : ''));
  const [unlockPassword, setUnlockPassword] = useState('');
  const [pendingTotp, setPendingTotp] = useState<PendingTotp | null>(null);
  const [, setPendingTotpMode] = useState<'login' | 'unlock' | null>(null);
  const [pendingPasskeyPassword, setPendingPasskeyPassword] = useState<PendingPasskeyPassword | null>(null);
  const [passkeyPassword, setPasskeyPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [rememberDevice, setRememberDevice] = useState(false);
  const [totpSubmitting, setTotpSubmitting] = useState(false);
  const [recoverSubmitting, setRecoverSubmitting] = useState(false);

  const [disableTotpOpen, setDisableTotpOpen] = useState(false);
  const [disableTotpPassword, setDisableTotpPassword] = useState('');
  const [disableTotpStepUpCode, setDisableTotpStepUpCode] = useState('');
  const [disableTotpSubmitting, setDisableTotpSubmitting] = useState(false);
  const [recoverValues, setRecoverValues] = useState({ email: '', password: '', recoveryCode: '' });
  const [themePreference, setThemePreference] = useState<ThemePreference>(() => readThemePreference());
  const [systemTheme, setSystemTheme] = useState<'light' | 'dark'>(() => resolveSystemTheme());
  const [lockTimeoutMinutes, setLockTimeoutMinutesState] = useState<LockTimeoutMinutes>(() => readLockTimeoutMinutes());
  const [sessionTimeoutAction, setSessionTimeoutActionState] = useState<SessionTimeoutAction>(() => readSessionTimeoutAction());
  const [unlockPreparing, setUnlockPreparing] = useState(() => initialBootstrap.phase === 'locked' && !initialBootstrap.session?.email);
  const [lockedSessionRefreshError, setLockedSessionRefreshError] = useState('');
  const [lockedSessionRetryKey, setLockedSessionRetryKey] = useState(0);

  const [confirm, setConfirm] = useState<AppConfirmState | null>(null);
  const [mobileLayout, setMobileLayout] = useState(false);
  const [mobileSidebarToggleKey, setMobileSidebarToggleKey] = useState(0);
  const [decryptedFolders, setDecryptedFolders] = useState<VaultFolder[]>([]);
  const [decryptedCiphers, setDecryptedCiphers] = useState<Cipher[]>([]);
  const [decryptedSends, setDecryptedSends] = useState<Send[]>([]);
  const [demoUsers, setDemoUsers] = useState<AdminUser[]>(() => DEMO_ADMIN_USERS.map((user) => ({ ...user })));
  const [demoInvites, setDemoInvites] = useState<AdminInvite[]>(() => DEMO_ADMIN_INVITES.map((invite) => ({ ...invite })));
  const [demoAuthorizedDevices, setDemoAuthorizedDevices] = useState<AuthorizedDevice[]>(() => DEMO_AUTHORIZED_DEVICES.map((device) => ({ ...device })));
  const [demoBackupSettings, setDemoBackupSettings] = useState<AdminBackupSettings>(() => createDemoBackupSettings());
  const [cachedVaultCore, setCachedVaultCore] = useState<VaultCoreSnapshot | null>(null);
  // Which vaultCacheKey the IndexedDB snapshot load has completed for,
  // so 'no snapshot' is distinguishable from 'snapshot still loading'.
  const [cachedVaultCoreLoadedKey, setCachedVaultCoreLoadedKey] = useState('');
  const [vaultInitialDecryptDone, setVaultInitialDecryptDone] = useState(false);
  const [vaultDecryptError, setVaultDecryptError] = useState('');
  const [sendsDecryptDone, setSendsDecryptDone] = useState(false);
  const sessionRef = useRef<SessionState | null>(initialBootstrap.session);
  // Lock generation (lib/lock-generation) is bumped on lock/logout so
  // in-flight async work started before the lock — a 401 refresh, a
  // notification upsert, an export — cannot resurrect the session, decrypted
  // vault data, or a plaintext download after the vault is locked.
  // A cross-tab lock/logout that arrived while an unlock/login was in
  // flight. It is applied immediately (and bumps the lock generation, so
  // the in-flight attempt's completion is dropped as stale), and recorded
  // here so the dropped completion can re-apply it: performUnlock may
  // have re-saved the offline-unlock record after the remote logout
  // cleared it, and only re-running the cleanup keeps that from
  // resurrecting offline unlock after logout.
  const pendingRemoteLockRef = useRef<LockSyncAction | null>(null);
  // 401 forced logout (refresh failure) must run the exact logoutNow
  // cleanup — confirm, disable-TOTP dialog, decrypted data, query cache —
  // not just drop the session. logoutNow is declared below authedFetch,
  // so the callback reaches it through this ref, refreshed every render.
  const forcedLogoutRef = useRef<() => void>(() => {});
  const lockedSessionRetryAttemptRef = useRef(0);
  const silentRefreshVaultRef = useRef<() => Promise<void>>(async () => {});
  const offlineHealInFlightRef = useRef(false);
  const vaultCoreQueryErrorRef = useRef(false);
  const refreshAuthorizedDevicesRef = useRef<() => Promise<void>>(async () => {});
  const pendingVaultCoreQueryRefreshRef = useRef<Promise<{ data?: VaultCoreSnapshot } | unknown> | null>(null);
  const pendingVaultCoreRefreshRef = useRef<Promise<unknown> | null>(null);
  const notificationRefreshTimerRef = useRef<number | null>(null);
  const domainRulesSaveSeqRef = useRef(0);
  const loginEmailRef = useRef(loginValues.email);
  // Set when the user manually picks login/register before the async
  // bootstrap resolves; bootstrap must not yank them to the other form.
  const manualAuthPhaseRef = useRef<'login' | 'register' | null>(null);
  const loginHintRequestSeqRef = useRef(0);
  const { toasts, pushToast, removeToast, clearToasts } = useToastManager();

  useEffect(() => {
    const handleAppNotify = (event: Event) => {
      const detail = (event as CustomEvent<AppNotifyDetail>).detail;
      if (!detail?.text) return;
      pushToast(detail.type, detail.text, { persistent: detail.persistent === true });
    };

    window.addEventListener(APP_NOTIFY_EVENT, handleAppNotify as EventListener);
    return () => window.removeEventListener(APP_NOTIFY_EVENT, handleAppNotify as EventListener);
  }, [pushToast]);

  useEffect(() => {
    const syncUrlState = () => {
      setInviteCodeFromUrl(readInviteCodeFromUrl());
      setHashPathRaw(window.location.hash || '');
    };
    syncUrlState();
    window.addEventListener('hashchange', syncUrlState);
    window.addEventListener('popstate', syncUrlState);
    return () => {
      window.removeEventListener('hashchange', syncUrlState);
      window.removeEventListener('popstate', syncUrlState);
    };
  }, []);

  useEffect(() => {
    if (!inviteCodeFromUrl) return;
    setRegisterValues((prev) => (prev.inviteCode === inviteCodeFromUrl ? prev : { ...prev, inviteCode: inviteCodeFromUrl }));
  }, [inviteCodeFromUrl]);

  useEffect(() => {
    loginEmailRef.current = loginValues.email;
    const normalizedEmail = loginValues.email.trim().toLowerCase();
    setLoginHintState((prev) => (
      prev.email && prev.email !== normalizedEmail
        ? { email: '', loading: false, hint: null }
        : prev
    ));
  }, [loginValues.email]);

  useEffect(() => {
    if (!inviteCodeFromUrl) return;
    if (phase === 'locked' || phase === 'app') return;
    setPhase('register');
    if (location !== '/register') navigate('/register');
    if (typeof window !== 'undefined' && typeof window.history?.replaceState === 'function') {
      window.history.replaceState(null, '', '/register');
    }
    setInviteCodeFromUrl('');
    clearCachedInviteCode();
  }, [inviteCodeFromUrl, phase, location, navigate]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia('(max-width: 1180px)');
    const sync = () => setMobileLayout(media.matches);
    sync();
    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', sync);
      return () => media.removeEventListener('change', sync);
    }
    media.addListener(sync);
    return () => media.removeListener(sync);
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const sync = () => setSystemTheme(media.matches ? 'dark' : 'light');
    sync();
    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', sync);
      return () => media.removeEventListener('change', sync);
    }
    media.addListener(sync);
    return () => media.removeListener(sync);
  }, []);

  const resolvedTheme = themePreference === 'system' ? systemTheme : themePreference;

  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.documentElement.dataset.theme = resolvedTheme;
    document.documentElement.style.colorScheme = resolvedTheme;
  }, [resolvedTheme]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    safeLocalStorageSet(THEME_STORAGE_KEY, themePreference);
  }, [themePreference]);

  useEffect(() => {
    if (IS_DEMO_MODE) return;
    saveProfileSnapshot(profile);
  }, [profile]);

  useEffect(() => {
    if (phase === 'locked' && session?.email) {
      setUnlockPreparing(false);
    }
  }, [phase, profile, session]);

  useEffect(() => {
    if (phase !== 'app') clearPasswordSecurityCache();
  }, [phase]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    safeLocalStorageSet(LOCK_TIMEOUT_STORAGE_KEY, String(lockTimeoutMinutes));
  }, [lockTimeoutMinutes]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    safeLocalStorageSet(SESSION_TIMEOUT_ACTION_STORAGE_KEY, sessionTimeoutAction);
  }, [sessionTimeoutAction]);

  // Lock settings changed in another tab apply here too: without this a
  // tab kept its stale timeout (and auto-locked on the old schedule)
  // until reload. The write effects above re-store the same value,
  // which is a no-op for the originating tab.
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY || event.key === null) {
        // Theme changed in another tab applies here without reload;
        // the write effect re-stores the same value (no-op there).
        setThemePreference(readThemePreference());
      }
      if (event.key === LOCK_TIMEOUT_STORAGE_KEY) {
        const next = readLockTimeoutMinutes();
        // A storage write carries no proof: apply tightening (or the
        // same value) live, but never a relaxation — above all to
        // "never" — into an already-unlocked tab (deep360 #22). A
        // relaxation proved in another tab applies on next load,
        // where unlocking itself is the proof.
        const rank = (minutes: number) => (minutes === 0 ? Number.POSITIVE_INFINITY : minutes);
        setLockTimeoutMinutesState((prev) => (rank(next) <= rank(prev) ? next : prev));
      } else if (event.key === SESSION_TIMEOUT_ACTION_STORAGE_KEY) {
        const next = readSessionTimeoutAction();
        setSessionTimeoutActionState((prev) => (prev === 'logout' && next === 'lock' ? prev : next));
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  function handleToggleTheme() {
    setThemePreference((prev) => {
      const current = prev === 'system' ? systemTheme : prev;
      return current === 'dark' ? 'light' : 'dark';
    });
  }

  function setSession(next: SessionState | null) {
    sessionRef.current = next;
    setSessionState(next);
    saveSession(next ? { email: next.email, authMode: next.authMode === 'token' ? 'token' : 'web-cookie' } : null);
  }

  function setLockTimeoutMinutes(next: LockTimeoutMinutes) {
    setLockTimeoutMinutesState(next);
    pushToast('success', t('txt_session_timeout_updated'));
  }

  function setSessionTimeoutAction(next: SessionTimeoutAction) {
    setSessionTimeoutActionState(next);
    pushToast('success', t('txt_session_timeout_updated'));
  }

  const authedFetch = useMemo(
    () =>
      createAuthedFetch(
        () => sessionRef.current,
        (next) => {
          if (!next) {
            // Forced logout on 401/refresh failure: same full cleanup as
            // a manual logout (confirm + disable-TOTP dialogs, decrypted
            // vault, query/password-security caches, offline record),
            // minus revoke (the session is already dead) and broadcast.
            // Previously this only nulled session/profile/phase, leaving
            // a confirm closure (possibly capturing entered passwords)
            // and decrypted data alive on the login screen.
            forcedLogoutRef.current();
            return;
          }
          setSession(next);
        },
        { getSessionGeneration: getLockGeneration }
      ),
    []
  );
  const importAuthedFetch = useMemo(
    () => async (input: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers || {});
      headers.set('X-NodeWarden-Import', '1');
      return authedFetch(input, { ...init, headers });
    },
    [authedFetch]
  );
  const vaultCacheKey = String(profile?.id || session?.email || '').trim();
  const backupActions = useBackupActions({
    authedFetch,
    onImported: () => {
      window.setTimeout(() => {
        logoutNow();
      }, 200);
    },
    onRestored: () => {
      window.setTimeout(() => {
        logoutNow();
      }, 200);
    },
  });

  useEffect(() => {
    if (IS_DEMO_MODE) {
      const currentHashPath = typeof window !== 'undefined'
        ? (window.location.hash || '').replace(/^#/, '').split('?')[0].split('#')[0]
        : '';
      const normalizedCurrentHashPath = stripTrailingSlashes(currentHashPath.replace(/^\/+/, ''));
      const isDemoPublicSendRoute = __BITKEY_ENABLE_SEND__ && /^send\/[^/]+(?:\/[^/]+)?$/i.test(normalizedCurrentHashPath);
      setDefaultKdfIterations(initialBootstrap.defaultKdfIterations);
      setRegistrationInviteRequired(initialBootstrap.registrationInviteRequired);
      setJwtWarning(null);
      setSession(null);
      setProfile(null);
      setPhase('login');
      setUnlockPreparing(false);
      if (!isDemoPublicSendRoute && location !== '/login') navigate('/login');
      return;
    }

    let mounted = true;
    const generationAtStart = getLockGeneration();
    (async () => {
      const boot = await bootstrapAppSession(initialBootstrap);
      if (!mounted) return;
      // A cross-tab lock/logout (or forced logout) landed while bootstrap
      // was in flight; its result must not resurrect the session/phase.
      if (!isLockGenerationCurrent(generationAtStart)) return;
      if (sessionRef.current?.symEncKey || sessionRef.current?.symMacKey) return;
      setDefaultKdfIterations(boot.defaultKdfIterations);
      setRegistrationInviteRequired(boot.registrationInviteRequired);
      setJwtWarning(boot.jwtWarning);
      setSession(boot.session);
      setProfile(boot.profile);
      // First-deploy race: bootstrap resolves seconds after load and used to
      // force its phase even if the user had already clicked "create
      // account", bouncing them back to login mid-registration. A manual
      // login/register choice wins over the unauthenticated bootstrap phase;
      // session/locked and JWT-warning results still take precedence.
      const manualAuthPhase = manualAuthPhaseRef.current;
      // Consume the manual choice exactly once: leaving it set would let a
      // stale 'register' bounce a user who already finished registering
      // (and was moved to login) back to the register form.
      manualAuthPhaseRef.current = null;
      const nextPhase = manualAuthPhase && !boot.session && (boot.phase === 'login' || boot.phase === 'register')
        ? manualAuthPhase
        : boot.phase;
      setPhase(nextPhase);
      setUnlockPreparing(nextPhase === 'locked' && !boot.session?.email);
    })();

    return () => {
      mounted = false;
    };
  }, [initialBootstrap]);

  useEffect(() => {
    if (phase !== 'locked' || !session) return;
    if (IS_DEMO_MODE) return;
    let cancelled = false;
    let retryTimerId: number | null = null;
    const generationAtStart = getLockGeneration();
    void (async () => {
      const result = await hydrateLockedSession(session, profile);
      if (cancelled) return;
      // Remote lock/logout during hydration wins over the hydrated
      // session (the phase-change cleanup may not have run yet).
      if (!isLockGenerationCurrent(generationAtStart)) return;
      if (result.kind === 'expired') {
        setSession(null);
        setProfile(null);
        setUnlockPreparing(false);
        setLockedSessionRefreshError('');
        setPhase('login');
        if (location !== '/login') navigate('/login');
        return;
      }
      setSession(result.session);
      if (result.profile) {
        setProfile(stripProfileSecrets(result.profile));
      }
      if (result.kind === 'transient') {
        setUnlockPreparing(false);
        setLockedSessionRefreshError(result.message || t('txt_session_refresh_temporarily_unavailable'));
        const retrySchedule = [2_000, 5_000, 15_000, 30_000, 60_000];
        const scheduledDelay = retrySchedule[Math.min(lockedSessionRetryAttemptRef.current, retrySchedule.length - 1)];
        lockedSessionRetryAttemptRef.current += 1;
        const retryAfterMs = Math.min(60_000, Math.max(scheduledDelay, result.retryAfterMs || 0));
        retryTimerId = window.setTimeout(() => {
          setLockedSessionRetryKey((value) => value + 1);
        }, retryAfterMs);
        return;
      }
      lockedSessionRetryAttemptRef.current = 0;
      setLockedSessionRefreshError('');
    })();
    return () => {
      cancelled = true;
      if (retryTimerId !== null) window.clearTimeout(retryTimerId);
    };
  }, [phase, session?.email, location, navigate, lockedSessionRetryKey]);

  useEffect(() => {
    if (!lockedSessionRefreshError || phase !== 'locked') return;
    const retryNow = () => {
      lockedSessionRetryAttemptRef.current = 0;
      setLockedSessionRetryKey((value) => value + 1);
    };
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') retryNow();
    };
    window.addEventListener('online', retryNow);
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      window.removeEventListener('online', retryNow);
      document.removeEventListener('visibilitychange', handleVisibility);
    };
  }, [lockedSessionRefreshError, phase]);

  function clearAuthFormState() {
    setLoginValues({ email: '', password: '', totpCode: '' });
    setRegisterValues({ name: '', email: '', password: '', password2: '', passwordHint: '', inviteCode: '' });
    setRecoverValues({ email: '', password: '', recoveryCode: '' });
    setUnlockPassword('');
    setPasskeyPassword('');
    setPendingPasskeyPassword(null);
    setPendingTotp(null);
    setPendingTotpMode(null);
    setTotpCode('');
    setDisableTotpOpen(false);
    setDisableTotpPassword('');
    // deep3120: the URL invite must not re-inject itself into the
    // register form via the inviteCodeFromUrl effect after a clear.
    setInviteCodeFromUrl('');
    clearCachedInviteCode();
    loginEmailRef.current = '';
    loginHintRequestSeqRef.current += 1;
    setLoginHintState({ email: '', loading: false, hint: null });
  }

  // Every unlock/login attempt captures the lock generation at start. A
  // cross-tab lock/logout (or a 401 forced logout) during the attempt
  // bumps the generation; the attempt's completion is then stale and must
  // be dropped instead of resurrecting an unlocked vault the other tab
  // just locked. Starting a fresh attempt clears the recorded remote
  // action: the user is present and explicitly unlocking again.
  function beginAuthAttempt(): number {
    pendingRemoteLockRef.current = null;
    return getLockGeneration();
  }

  function dropStaleAuthAttempt(generation: number): boolean {
    if (isLockGenerationCurrent(generation)) return false;
    const pending = pendingRemoteLockRef.current;
    pendingRemoteLockRef.current = null;
    // Re-apply the remote action: the dropped attempt may have re-saved
    // offline-unlock material after the remote logout cleared it.
    if (pending === 'logout') {
      logoutNow({ broadcast: false, revoke: false });
    } else if (pending === 'lock' && sessionRef.current) {
      lockCurrentSession({ broadcast: false });
    }
    return true;
  }

  async function finalizeLogin(login: CompletedLogin, generation?: number) {
    if (generation !== undefined && dropStaleAuthAttempt(generation)) return;
    clearAuthFormState();
    // The anchor-pin check already ran locally on the token's own
    // accountKeys inside completeLogin (same material as the profile
    // endpoint), so entering the app no longer waits on the profile
    // round trip. The profile fetch settles in the background: it
    // seeds the profile query cache, and if the server presents a
    // DIFFERENT anchor there than in the token (pin failure), the
    // session is torn down and the offline record cleared. A
    // transient profile-fetch failure keeps the transient profile.
    void login.profilePromise.then(
      (hydratedProfile) => {
        if (generation !== undefined && !isLockGenerationCurrent(generation)) return;
        queryClient.setQueryData(
          ['profile', String(hydratedProfile.id || login.session.email || '').trim()],
          hydratedProfile
        );
        setProfile((prev) => (prev && prev.id === hydratedProfile.id ? hydratedProfile : prev));
      },
      (error) => {
        if (isAccountAnchorPinError(error)) {
          clearOfflineUnlockRecord();
          logoutNow({ broadcast: false });
          pushToast('error', error instanceof Error ? error.message : t('txt_login_failed'));
        }
      }
    );
    setSession(login.session);
    setProfile(login.profile);
    setUnlockPreparing(false);
    setLockedSessionRefreshError('');
    setPendingTotp(null);
    setPendingTotpMode(null);
    setPendingPasskeyPassword(null);
    setTotpCode('');
    setPasskeyPassword('');
    setUnlockPassword('');
    setPhase('app');
    if (location === '/' || location === '/login' || location === '/register' || location === '/lock' || location === '/recover-2fa') {
      navigate('/vault');
    }
  }

  async function handleLogin() {
    if (pendingAuthAction) return;
    if (IS_DEMO_MODE) {
      setPendingAuthAction('login');
      try {
        await finalizeLogin(createDemoCompletedLogin(loginValues.email));
      } finally {
        setPendingAuthAction(null);
      }
      return;
    }
    if (!loginValues.email || !loginValues.password) {
      pushToast('error', t('txt_please_input_email_and_password'));
      return;
    }
    setPendingAuthAction('login');
    const generation = beginAuthAttempt();
    try {
      const result = await performPasswordLogin(loginValues.email, loginValues.password, defaultKdfIterations, loginValues.totpCode);
      if (result.kind === 'success') {
        await finalizeLogin(result.login, generation);
        return;
      }
      if (dropStaleAuthAttempt(generation)) return;
      if (result.kind === 'totp') {
        setLoginValues((prev) => ({ ...prev, password: '', totpCode: '' }));
        setUnlockPassword('');
        setPendingTotp(result.pendingTotp);
        setPendingTotpMode('login');
        setTotpCode('');
        setRememberDevice(false);
        return;
      }
      pushToast('error', result.message || t('txt_login_failed'));
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : t('txt_login_failed'));
      }
    } finally {
      setPendingAuthAction(null);
    }
  }

  async function handlePasskeyLogin() {
    if (pendingAuthAction) return;
    if (IS_DEMO_MODE) {
      pushToast('warning', t('txt_demo_readonly_message'));
      return;
    }
    setPendingAuthAction('passkey');
    const generation = beginAuthAttempt();
    try {
      const result = await performPasskeyLogin(defaultKdfIterations);
      if (result.kind === 'success') {
        await finalizeLogin(result.login, generation);
        return;
      }
      if (dropStaleAuthAttempt(generation)) return;
      if (result.kind === 'password') {
        setPendingPasskeyPassword(result.pendingPasskeyPassword);
        setLoginValues({ email: result.pendingPasskeyPassword.email, password: '', totpCode: '' });
        setPasskeyPassword('');
        pushToast('warning', t('txt_passkey_requires_master_password'));
        return;
      }
      pushToast('error', result.message || t('txt_login_failed'));
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : t('txt_login_failed'));
      }
    } finally {
      setPendingAuthAction(null);
    }
  }

  async function handlePasskeyUnlock() {
    if (pendingAuthAction) return;
    const expectedEmail = (profile?.email || session?.email || '').trim().toLowerCase();
    if (!expectedEmail) return;
    if (IS_DEMO_MODE) {
      pushToast('warning', t('txt_demo_readonly_message'));
      return;
    }
    setPendingAuthAction('passkey');
    const generation = beginAuthAttempt();
    try {
      const result = await performPasskeyLogin(defaultKdfIterations, expectedEmail);
      if (result.kind === 'success') {
        await finalizeLogin(result.login, generation);
        return;
      }
      if (dropStaleAuthAttempt(generation)) return;
      if (result.kind === 'password') {
        pushToast('error', t('txt_account_passkey_direct_unlock_unavailable_error'));
        return;
      }
      pushToast('error', result.message || t('txt_unlock_failed_master_password_is_incorrect'));
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : t('txt_unlock_failed_master_password_is_incorrect'));
      }
    } finally {
      setPendingAuthAction(null);
    }
  }

  async function handlePasskeyPasswordLogin() {
    if (pendingAuthAction || !pendingPasskeyPassword) return;
    if (!passkeyPassword) {
      pushToast('error', t('txt_please_input_master_password'));
      return;
    }
    setPendingAuthAction('login');
    const generation = beginAuthAttempt();
    try {
      const login = await completePasskeyPasswordLogin(pendingPasskeyPassword, passkeyPassword);
      await finalizeLogin(login, generation);
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : t('txt_unlock_failed_master_password_is_incorrect'));
      }
    } finally {
      setPendingAuthAction(null);
    }
  }

  function handleSelectTotpProvider(providerType: number) {
    if (totpSubmitting) return;
    setPendingTotp((current) => {
      if (!current || current.providerType === providerType) return current;
      const canUseProvider = current.availableProviders.includes(providerType);
      if (!canUseProvider) return current;
      return {
        ...current,
        providerType,
        providerData: current.providerDataByType[providerType],
      };
    });
    setTotpCode('');
  }

  async function handleTotpVerify() {
    if (totpSubmitting) return;
    if (!pendingTotp) return;
    const isPasskeyTwoFactor = pendingTotp.providerType === TWO_FACTOR_PROVIDER_WEBAUTHN;
    if (!isPasskeyTwoFactor && !totpCode.trim()) {
      pushToast('error', pendingTotp.providerType === TWO_FACTOR_PROVIDER_YUBIKEY ? t('txt_please_input_yubikey_otp') : t('txt_please_input_totp_code'));
      return;
    }
    setTotpSubmitting(true);
    const generation = beginAuthAttempt();
    try {
      const token = isPasskeyTwoFactor
        ? await assertTwoFactorPasskey(pendingTotp.providerData)
        : totpCode;
      const login = await performTotpLogin(pendingTotp, token, rememberDevice);
      await finalizeLogin(login, generation);
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : pendingTotp.providerType === 3 ? t('txt_yubikey_verify_failed') : isPasskeyTwoFactor ? t('txt_passkey_verification_failed') : t('txt_totp_verify_failed'));
      }
    } finally {
      setTotpSubmitting(false);
    }
  }

  async function handleRecoverTwoFactorSubmit() {
    // closeout3: busy guard — a double submit raced two recoveries
    // (the code rotates on first use, so the second failed or, worse,
    // consumed the replacement flow).
    if (recoverSubmitting) return;
    const email = recoverValues.email.trim().toLowerCase();
    const password = recoverValues.password;
    const recoveryCode = recoverValues.recoveryCode.trim();
    if (!email || !password || !recoveryCode) {
      pushToast('error', t('txt_email_password_and_recovery_code_are_required'));
      return;
    }
    setRecoverSubmitting(true);
    const generation = beginAuthAttempt();
    try {
      const recovered = await performRecoverTwoFactorLogin(email, password, recoveryCode, defaultKdfIterations);
      if (recovered.login) {
        await finalizeLogin(recovered.login, generation);
        if (dropStaleAuthAttempt(generation)) return;
        if (recovered.newRecoveryCode) {
          pushToast('success', t('txt_text_2fa_recovered_new_recovery_code_code', { code: recovered.newRecoveryCode }));
        } else {
          pushToast('success', t('txt_text_2fa_recovered'));
        }
        return;
      }
      if (dropStaleAuthAttempt(generation)) return;
      pushToast('error', t('txt_recovered_but_auto_login_failed_please_sign_in'));
      navigate('/login');
    } catch (error) {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', error instanceof Error ? error.message : t('txt_recover_2fa_failed'));
      }
    } finally {
      setRecoverSubmitting(false);
    }
  }

  async function handleRegister(adminSetupKey?: string) {
    if (pendingAuthAction) return;
    if (IS_DEMO_MODE) {
      pushToast('warning', t('txt_demo_readonly_message'));
      setPhase('login');
      navigate('/login');
      return;
    }
    if (!registerValues.email || !registerValues.password) {
      pushToast('error', t('txt_please_input_email_and_password'));
      return;
    }
    const passwordIssue = validateMasterPasswordStrength(
      registerValues.password,
      `${registerValues.email} ${registerValues.name}`
    );
    if (passwordIssue) {
      pushToast('error', t(passwordIssue));
      return;
    }
    if (registerValues.password !== registerValues.password2) {
      pushToast('error', t('txt_passwords_do_not_match'));
      return;
    }
    // closeout3: claim the pending slot BEFORE the async breach
    // check; setting it after left a double-submit window.
    setPendingAuthAction('register');
    try {
      const breachIssue = await validateMasterPasswordBreached(registerValues.password);
      if (breachIssue) {
        pushToast('error', t(breachIssue));
        return;
      }
      const resp = await performRegistration({
        email: registerValues.email,
        name: registerValues.name,
        password: registerValues.password,
        masterPasswordHint: registerValues.passwordHint,
        inviteCode: registrationInviteRequired === false ? '' : registerValues.inviteCode,
        adminSetupKey,
        fallbackIterations: defaultKdfIterations,
      });
      if (!resp.ok) {
        pushToast('error', resp.message);
        return;
      }
      setRegistrationInviteRequired(true);
      clearAuthFormState();
      setLoginValues({ email: registerValues.email.toLowerCase(), password: '', totpCode: '' });
      // Registration finished: the latest chosen auth phase is now login.
      // If the async bootstrap has not resolved yet, it must apply this
      // instead of the earlier manual 'register' and bounce back here.
      manualAuthPhaseRef.current = 'login';
      setPhase('login');
      navigate('/login');
      pushToast('success', t('txt_registration_succeeded_please_sign_in'));
    } finally {
      setPendingAuthAction(null);
    }
  }

  function openPasswordHintDialog(hint: string | null) {
    setConfirm({
      title: t('txt_password_hint'),
      message: hint || t('txt_password_hint_not_set'),
      showIcon: false,
      confirmText: t('txt_close'),
      hideCancel: true,
      // Benign dialog opened from the login/lock screen itself.
      allowWhenLocked: true,
      onConfirm: () => setConfirm(null),
    });
  }

  async function handleTogglePasswordHint() {
    if (pendingAuthAction) return;
    if (IS_DEMO_MODE) {
      openPasswordHintDialog(t('txt_demo_master_password_hint'));
      return;
    }
    const email = loginValues.email.trim().toLowerCase();
    if (!email) return;

    if (loginHintState.email === email && !loginHintState.loading) {
      openPasswordHintDialog(loginHintState.hint);
      return;
    }

    const requestSeq = ++loginHintRequestSeqRef.current;
    setLoginHintState({
      email,
      loading: true,
      hint: null,
    });

    try {
      const result = await getPasswordHint(email);
      if (loginHintRequestSeqRef.current !== requestSeq || loginEmailRef.current.trim().toLowerCase() !== email) return;
      openPasswordHintDialog(result.masterPasswordHint);
      setLoginHintState({
        email,
        loading: false,
        hint: result.masterPasswordHint,
      });
    } catch (error) {
      if (loginHintRequestSeqRef.current !== requestSeq || loginEmailRef.current.trim().toLowerCase() !== email) return;
      setLoginHintState({
        email: '',
        loading: false,
        hint: null,
      });
      pushToast('error', error instanceof Error ? error.message : t('txt_password_hint_load_failed'));
    }
  }

  async function handleShowLockedPasswordHint() {
    if (pendingAuthAction) return;
    if (IS_DEMO_MODE) {
      openPasswordHintDialog(t('txt_demo_master_password_hint'));
      return;
    }
    if (profile?.masterPasswordHint) {
      openPasswordHintDialog(profile.masterPasswordHint);
      return;
    }
    const email = profile?.email || session?.email;
    if (!email) {
      openPasswordHintDialog(null);
      return;
    }
    try {
      const result = await getPasswordHint(email);
      openPasswordHintDialog(result.masterPasswordHint);
    } catch (error) {
      pushToast('error', error instanceof Error ? error.message : t('txt_password_hint_load_failed'));
    }
  }

  async function handleUnlock() {
    if (pendingAuthAction) return;
    if (!session?.email) return;
    if (IS_DEMO_MODE) {
      setPendingAuthAction('unlock');
      try {
        await finalizeLogin(createDemoCompletedLogin(session.email));
      } finally {
        setPendingAuthAction(null);
      }
      return;
    }
    if (!unlockPassword) {
      pushToast('error', t('txt_please_input_master_password'));
      return;
    }
    setPendingAuthAction('unlock');
    const generation = beginAuthAttempt();
    try {
      const result = await performUnlock(session, profile, unlockPassword, defaultKdfIterations);
      if (result.kind === 'success') {
        await finalizeLogin(result.login, generation);
        return;
      }
      // Cross-tab lock/logout during unlock: do not surface a TOTP prompt
      // (or an error toast) on the lock/login screen it just produced.
      if (dropStaleAuthAttempt(generation)) return;
      if (result.kind === 'totp') {
        setLoginValues((prev) => ({ ...prev, password: '' }));
        setUnlockPassword('');
        setPendingTotp(result.pendingTotp);
        setPendingTotpMode('unlock');
        setTotpCode('');
        setRememberDevice(false);
        return;
      }
      pushToast('error', result.message || t('txt_unlock_failed_master_password_is_incorrect'));
    } catch {
      if (!dropStaleAuthAttempt(generation)) {
        pushToast('error', t('txt_unlock_failed_master_password_is_incorrect'));
      }
    } finally {
      setPendingAuthAction(null);
    }
  }

  function lockCurrentSession(options: { broadcast?: boolean } = {}) {
    // deep117840 E4: kill the decrypt worker even if there is no
    // session left to lock — nothing decrypted outlives the lock.
    terminateVaultWorker();
    terminateKdfWorker(); // deep122640 E2: same for the KDF worker
    // deep125040 E6: the shared last-activity stamp must not
    // outlive the lock (it timestamps the user's last use on a
    // shared machine); entering the unlocked app rewrites it.
    safeLocalStorageRemove(LAST_ACTIVITY_STORAGE_KEY);
    const currentSession = sessionRef.current;
    if (!currentSession) return;
    bumpLockGeneration();
    // A copied secret must not outlive the lock on the clipboard.
    void clearCopiedClipboardNow();
    const nextSession = { ...currentSession };
    delete nextSession.symEncKey;
    delete nextSession.symMacKey;
    setSession(nextSession);
    setProfile((prev) => stripProfileSecrets(prev));
    setDecryptedFolders([]);
    setDecryptedCiphers([]);
    setDecryptedSends([]);
    setCachedVaultCore(null);
    // Drop cached queries as well: they can hold the profile (with its
    // wrapped key) and decrypted vault data from before the lock.
    queryClient.clear();
    clearPasswordSecurityCache();
    clearBackupAndGeneratorCaches();
    clearWebsiteIconCache();
    // deep115440 batch9: the repair-scan cache (cipher ids +
    // revision stamps) must not outlive the lock; the next unlock
    // re-scans from scratch.
    clearRepairScanCache();
    if (options.broadcast !== false && !IS_DEMO_MODE) broadcastLockSync('lock');
    // Drop any pending confirm (its closure may capture entered passwords,
    // e.g. change-master-password) and the disable-TOTP dialog so neither
    // stays executable on the lock screen or reappears after unlock.
    setConfirm(null);
    setDisableTotpOpen(false);
    setDisableTotpPassword('');
    setDisableTotpStepUpCode('');
    setUnlockPassword('');
    setPendingTotp(null);
    setPendingTotpMode(null);
    setTotpCode('');
    setUnlockPreparing(false);
    setLockedSessionRefreshError('');
    clearAuthFormState();
    clearToasts(); // deep1080: no vault-content toast survives lock
    clearRotatedRecoveryCode();
    setPhase('locked');
    navigate('/lock');
  }

  function handleLock() {
    lockCurrentSession();
  }

  function logoutNow(options: { broadcast?: boolean; revoke?: boolean } = {}) {
    terminateVaultWorker(); // deep117840 E4, as in lockCurrentSession
    terminateKdfWorker(); // deep122640 E2, as in lockCurrentSession
    safeLocalStorageRemove(LAST_ACTIVITY_STORAGE_KEY); // deep125040 E6, as in lock
    bumpLockGeneration();
    void clearCopiedClipboardNow();
    clearAuthFormState();
    if (!IS_DEMO_MODE && options.revoke !== false) {
      void revokeCurrentSession(sessionRef.current);
    }
    if (options.broadcast !== false && !IS_DEMO_MODE) broadcastLockSync('logout');
    setConfirm(null);
    clearToasts(); // deep2640: same as lock — no vault toast on login page
    clearRotatedRecoveryCode();
    setDisableTotpOpen(false);
    setDisableTotpPassword('');
    setDisableTotpStepUpCode('');
    setDecryptedFolders([]);
    setDecryptedCiphers([]);
    setDecryptedSends([]);
    setCachedVaultCore(null);
    queryClient.clear();
    // deep55440 F1: storage-touching cleanup steps are isolated —
    // one throwing (blocked localStorage) must not abort the rest
    // of logout and leave profile/phase/decrypted state behind.
    for (const cleanup of [
      () => setSession(null),
      () => clearProfileSnapshot(),
      () => clearOfflineUnlockRecord(),
      () => clearRememberTwoFactorToken(),
      () => clearPasswordSecurityCache(),
      () => clearBackupAndGeneratorCaches(),
      () => clearWebsiteIconCache(),
      () => clearRepairScanCache(),
    ]) {
      try { cleanup(); } catch { /* keep cleaning up */ }
    }
    // deep960: the encrypted vault snapshot must not outlive logout
    // (lock keeps it for fast unlock; logout drops it entirely).
    // deep2760: vaultCacheKey is profile.id once the profile loads but
    // the email before that, so a snapshot may sit under either key;
    // invalidate both or the email-keyed copy survives logout.
    for (const cacheKey of new Set([
      vaultCacheKey,
      String(profile?.id || '').trim(),
      String(session?.email || '').trim(),
      String(profile?.email || '').trim(),
    ])) {
      if (cacheKey) void invalidateVaultCoreSyncSnapshot(cacheKey);
    }
    setProfile(null);
    setUnlockPreparing(false);
    setPendingTotp(null);
    setPendingTotpMode(null);
    setPhase('login');
    navigate('/login');
  }

  // 401 forced logout runs this exact cleanup (see authedFetch above).
  forcedLogoutRef.current = () => {
    logoutNow({ broadcast: false, revoke: false });
  };

  function handleLogout() {
    setConfirm({
      title: t('txt_log_out'),
      message: t('txt_are_you_sure_you_want_to_log_out'),
      showIcon: false,
      onConfirm: () => {
        logoutNow();
      },
    });
  }

  // Another tab locking/logging out locks this tab too, clearing its
  // in-memory vault keys and decrypted data. Remote logout does not revoke
  // again (the originating tab already did) and never re-broadcasts.
  //
  // The action is never discarded — in particular not while an unlock is
  // in flight in this tab (phase 'locked', no vault keys yet), which the
  // old phase/keys condition silently dropped, letting the unlock finish
  // and resurrect the vault the other tab had just locked. Applying it
  // bumps the lock generation, so the in-flight attempt's completion is
  // dropped as stale (see beginAuthAttempt/dropStaleAuthAttempt), and the
  // action is recorded as pending so that dropped completion re-applies
  // the cleanup over any offline material it re-saved meanwhile. With no
  // session at all (login in flight) there is nothing to lock, but the
  // generation bump + pending record still invalidate the attempt.
  const lockSyncHandlerRef = useRef<(action: LockSyncAction) => void>(() => {});
  lockSyncHandlerRef.current = (action: LockSyncAction) => {
    pendingRemoteLockRef.current = action;
    if (!sessionRef.current) {
      bumpLockGeneration();
      return;
    }
    if (action === 'logout') {
      logoutNow({ broadcast: false, revoke: false });
    } else {
      lockCurrentSession({ broadcast: false });
    }
  };
  useEffect(() => {
    if (IS_DEMO_MODE) return;
    return subscribeLockSync((action) => lockSyncHandlerRef.current(action));
  }, []);

  // Idle tracking is split in two (deep360 #22): activity recording
  // runs whenever the vault is unlocked (even with timeout "never",
  // so switching to a finite timeout measures idleness from the last
  // real activity), and the timer effect below only schedules against
  // that recorded activity. Changing the timeout/action therefore
  // never resets the idle clock — tightening past the already-idle
  // time locks immediately instead of granting a fresh full timeout.
  const lastActivityAtRef = useRef(0);
  // deep5760: monotonic twin of the activity stamp — a wall-clock
  // rollback must not stretch the idle deadline (clamping alone
  // re-grants a full timeout at every recheck).
  const lastActivityMonoRef = useRef<number | null>(null);
  const lastSharedActivityWriteAtRef = useRef(0);
  const readSharedActivityAt = (): number => {
    try {
      const value = Number(window.localStorage.getItem(LAST_ACTIVITY_STORAGE_KEY));
      if (!Number.isFinite(value) || value <= 0) return 0;
      // Clamp clock skew / tampered future values to now.
      return Math.min(value, Date.now());
    } catch {
      return 0;
    }
  };
  // deep5520: clamp the in-tab stamp to now like the shared one — a
  // wall-clock rollback otherwise leaves lastActivity in the future
  // and stretches the idle deadline by the rollback amount.
  const newestActivityAt = (): number => Math.max(
    Math.min(lastActivityAtRef.current, Date.now()), readSharedActivityAt());

  useEffect(() => {
    if (phase !== 'app' || typeof window === 'undefined') return;
    // Entering the unlocked app in this tab is itself activity.
    lastActivityAtRef.current = Date.now();
    lastActivityMonoRef.current = performance.now();
    lastSharedActivityWriteAtRef.current = lastActivityAtRef.current;
    try {
      window.localStorage.setItem(LAST_ACTIVITY_STORAGE_KEY, String(lastActivityAtRef.current));
    } catch {
      // Storage unavailable: this tab still locks on its own activity.
    }
    const markActivity = () => {
      const now = Date.now();
      if (now >= lastActivityAtRef.current && now - lastActivityAtRef.current < 1000) return;
      lastActivityAtRef.current = now;
      lastActivityMonoRef.current = performance.now();
      if (now < lastSharedActivityWriteAtRef.current || now - lastSharedActivityWriteAtRef.current >= 5000) {
        lastSharedActivityWriteAtRef.current = now;
        try {
          window.localStorage.setItem(LAST_ACTIVITY_STORAGE_KEY, String(now));
        } catch {
          // See above.
        }
      }
    };
    const handleStorage = (event: StorageEvent) => {
      if (event.key !== LAST_ACTIVITY_STORAGE_KEY) return;
      const sharedAt = readSharedActivityAt();
      if (sharedAt > lastActivityAtRef.current || lastActivityAtRef.current > Date.now()) {
        lastActivityAtRef.current = sharedAt;
        lastActivityMonoRef.current = performance.now() - (Date.now() - sharedAt);
      }
    };
    window.addEventListener('pointerdown', markActivity, { passive: true });
    window.addEventListener('keydown', markActivity);
    // deep43440 F10: capture — scroll does not bubble from inner
    // scroll containers, so a bubble-phase window listener missed
    // activity inside the vault list/detail panes.
    window.addEventListener('scroll', markActivity, { passive: true, capture: true });
    // deep117840 E1: wheel over a non-scrollable pane (or at its
    // scroll edge) fires no scroll event, so a user reading with
    // the wheel alone looked idle and got auto-locked mid-read.
    // Wheel is deliberate input like pointerdown; mousemove is
    // deliberately not activity (a bumped desk must not hold the
    // vault open).
    window.addEventListener('wheel', markActivity, { passive: true });
    window.addEventListener('touchstart', markActivity, { passive: true });
    window.addEventListener('storage', handleStorage);
    return () => {
      window.removeEventListener('pointerdown', markActivity);
      window.removeEventListener('keydown', markActivity);
      window.removeEventListener('scroll', markActivity, { capture: true });
      window.removeEventListener('wheel', markActivity);
      window.removeEventListener('touchstart', markActivity);
      window.removeEventListener('storage', handleStorage);
    };
  }, [phase]);

  useEffect(() => {
    if (phase !== 'app' || lockTimeoutMinutes === 0) return;
    if (typeof window === 'undefined') return;

    let timerId: number | null = null;
    const timeoutMs = lockTimeoutMinutes * 60 * 1000;
    const clearTimer = () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };
    const runTimeoutAction = () => {
      if (sessionTimeoutAction === 'logout') {
        logoutNow();
        return;
      }
      if (sessionRef.current?.symEncKey || sessionRef.current?.symMacKey) {
        lockCurrentSession();
      }
    };
    // Activity is shared across tabs: this tab may be idle in the
    // background while the user is actively using the vault in another
    // tab. Auto-locking from here would broadcast a lock to that active
    // tab and kill the session mid-use, so the deadline is always
    // computed from the newest activity in any tab. The timer does
    // not need rescheduling on activity: at the old deadline it
    // rechecks and reschedules only the remaining idle time.
    const scheduleTimeout = () => {
      clearTimer();
      const now = Date.now();
      const sharedAt = readSharedActivityAt();
      if (sharedAt > lastActivityAtRef.current) {
        lastActivityAtRef.current = sharedAt;
        lastActivityMonoRef.current = performance.now() - (now - sharedAt);
      }
      const wallElapsedMs = now - newestActivityAt();
      const monoElapsedMs = lastActivityMonoRef.current === null
        ? wallElapsedMs
        : performance.now() - lastActivityMonoRef.current;
      const elapsedMs = Math.max(wallElapsedMs, monoElapsedMs);
      if (elapsedMs >= timeoutMs) {
        runTimeoutAction();
        return;
      }
      timerId = window.setTimeout(() => {
        timerId = null;
        scheduleTimeout();
      }, timeoutMs - elapsedMs);
    };
    // Returning to the tab/window is not activity: background timers
    // are throttled or suspended, so first check how long the user
    // was away (in every tab). Past the timeout, lock/log out
    // immediately instead of granting a fresh full timeout.
    const handleReturn = () => {
      scheduleTimeout();
    };
    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') handleReturn();
    };

    scheduleTimeout();
    window.addEventListener('focus', handleReturn);
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      clearTimer();
      window.removeEventListener('focus', handleReturn);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [phase, lockTimeoutMinutes, sessionTimeoutAction]);

  function renderPassiveOverlays() {
    return (
      <AppGlobalOverlays
        toasts={toasts}
        onCloseToast={removeToast}
        confirm={null}
        confirmLocked
        onCancelConfirm={() => {}}
        pendingTotpOpen={false}
        pendingTotpProviderType={0}
        pendingTotpAvailableProviders={[]}
        totpCode=""
        rememberDevice={false}
        onTotpCodeChange={() => {}}
        onRememberDeviceChange={() => {}}
        onConfirmTotp={() => {}}
        onSelectTotpProvider={() => {}}
        onCancelTotp={() => {}}
        onUseRecoveryCode={() => {}}
        totpSubmitting={false}
        disableTotpOpen={false}
        disableTotpPassword=""
        disableTotpStepUpCode=""
        onDisableTotpStepUpCodeChange={() => {}}
        onDisableTotpPasswordChange={() => {}}
        onConfirmDisableTotp={() => {}}
        onCancelDisableTotp={() => {}}
        disableTotpSubmitting={false}
      />
    );
  }

  useEffect(() => {
    if (!IS_DEMO_MODE) return;
    if (phase !== 'app') {
      setDecryptedFolders([]);
      setDecryptedCiphers([]);
      setDecryptedSends([]);
      setDemoUsers(DEMO_ADMIN_USERS.map((user) => ({ ...user })));
      setDemoInvites(DEMO_ADMIN_INVITES.map((invite) => ({ ...invite })));
      setDemoAuthorizedDevices(DEMO_AUTHORIZED_DEVICES.map((device) => ({ ...device })));
      setDemoBackupSettings(createDemoBackupSettings());
      setVaultInitialDecryptDone(false);
      setSendsDecryptDone(false);
      return;
    }
    setDecryptedFolders(DEMO_FOLDERS.map((folder) => ({ ...folder })));
    setDecryptedCiphers(DEMO_CIPHERS.map((cipher) => ({ ...cipher })));
    if (__BITKEY_ENABLE_SEND__) setDecryptedSends(DEMO_SENDS.map((send) => ({ ...send })));
    setDemoUsers(DEMO_ADMIN_USERS.map((user) => ({ ...user })));
    setDemoInvites(DEMO_ADMIN_INVITES.map((invite) => ({ ...invite })));
    setDemoAuthorizedDevices(DEMO_AUTHORIZED_DEVICES.map((device) => ({ ...device })));
    setDemoBackupSettings(createDemoBackupSettings());
    setVaultDecryptError('');
    setVaultInitialDecryptDone(true);
    setSendsDecryptDone(true);
  }, [phase]);

  useEffect(() => {
    if (IS_DEMO_MODE) {
      setCachedVaultCore(null);
      return;
    }
    let cancelled = false;
    if (phase !== 'app' || !session?.symEncKey || !session?.symMacKey || !vaultCacheKey) {
      setCachedVaultCore(null);
      setCachedVaultCoreLoadedKey('');
      return;
    }
    void (async () => {
      let snapshot: VaultCoreSnapshot | null = null;
      try {
        // Snapshot integrity secret is always the vault encryption key
        // (vault-cache derives the MAC key from it); session.symMacKey is
        // the public kid and must never key the snapshot MAC (deep600).
        snapshot = await getCachedVaultCoreSnapshot(vaultCacheKey, session.symEncKey);
      } catch {
        snapshot = null;
      }
      if (!cancelled) {
        setCachedVaultCore(snapshot);
        setCachedVaultCoreLoadedKey(vaultCacheKey);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [phase, session?.symEncKey, session?.symMacKey, vaultCacheKey]);

  async function refetchVaultCoreData() {
    if (pendingVaultCoreQueryRefreshRef.current) {
      return pendingVaultCoreQueryRefreshRef.current;
    }
    const request = vaultCoreQuery.refetch().finally(() => {
      if (pendingVaultCoreQueryRefreshRef.current === request) {
        pendingVaultCoreQueryRefreshRef.current = null;
      }
    });
    pendingVaultCoreQueryRefreshRef.current = request;
    return request;
  }

  const vaultCoreQuery = useQuery({
    queryKey: ['vault-core', vaultCacheKey],
    queryFn: () => loadVaultCoreSyncSnapshot(authedFetch, vaultCacheKey, { integritySecret: session?.symEncKey }),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && !!session?.symEncKey && !!session?.symMacKey && !!vaultCacheKey,
    staleTime: 30_000,
  });
  const encryptedVaultCore = vaultCoreQuery.data || cachedVaultCore;
  vaultCoreQueryErrorRef.current = vaultCoreQuery.isError;

  // Offline unlock with no local snapshot (never synced on this device,
  // snapshot expired, or IndexedDB cleared): there is nothing to decrypt
  // and no access token to fetch with, so finish loading with an
  // explicit error instead of spinning forever. Reconnecting heals the
  // session (below), after which the sync query loads the vault.
  useEffect(() => {
    if (IS_DEMO_MODE) return;
    if (phase !== 'app' || session?.accessToken) return;
    if (!session?.symEncKey || !session?.symMacKey || !vaultCacheKey) return;
    if (cachedVaultCoreLoadedKey !== vaultCacheKey || cachedVaultCore || vaultCoreQuery.data) return;
    setVaultDecryptError(t('txt_offline_no_vault_snapshot'));
    setVaultInitialDecryptDone(true);
  }, [phase, session?.accessToken, session?.symEncKey, session?.symMacKey, vaultCacheKey, cachedVaultCoreLoadedKey, cachedVaultCore, vaultCoreQuery.data]);
  const encryptedFolders = encryptedVaultCore?.folders;
  const encryptedCiphers = encryptedVaultCore?.ciphers;
  const encryptedSendsFromSync = __BITKEY_ENABLE_SEND__ ? encryptedVaultCore?.sends : undefined;
  const sendsQueryKey = useMemo(() => ['sends', vaultCacheKey || session?.email] as const, [vaultCacheKey, session?.email]);
  const sendsQuery = useQuery({
    queryKey: sendsQueryKey,
    queryFn: () => getSends(authedFetch),
    enabled: __BITKEY_ENABLE_SEND__ && !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && !!session?.symEncKey && !!session?.symMacKey && location === '/sends' && !encryptedSendsFromSync,
    staleTime: 30_000,
  });
  const encryptedSends = __BITKEY_ENABLE_SEND__ ? sendsQuery.data || encryptedSendsFromSync : undefined;
  async function refetchSendsFromVaultCore() {
    const result = await refetchVaultCoreData() as { data?: VaultCoreSnapshot };
    const sends = Array.isArray(result.data?.sends) ? result.data.sends : [];
    queryClient.setQueryData(sendsQueryKey, sends);
    return { data: sends };
  }
  useEffect(() => {
    if (!Array.isArray(encryptedSendsFromSync)) return;
    queryClient.setQueryData(sendsQueryKey, encryptedSendsFromSync);
  }, [queryClient, sendsQueryKey, encryptedSendsFromSync]);
  const profileQuery = useQuery({
    queryKey: ['profile', vaultCacheKey || session?.email],
    queryFn: () => getProfile(authedFetch),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken,
    staleTime: 30_000,
  });
  useEffect(() => {
    if (!profileQuery.data) return;
    setProfile(profileQuery.data);
  }, [profileQuery.data]);

  const isAdmin = isAdminProfile(profile);
  const usersQuery = useQuery({
    queryKey: ['admin-users', vaultCacheKey],
    queryFn: () => listAdminUsers(authedFetch),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && isAdmin && vaultInitialDecryptDone && location === '/admin',
    staleTime: 30_000,
  });
  const invitesQuery = useQuery({
    queryKey: ['admin-invites', vaultCacheKey],
    queryFn: () => listAdminInvites(authedFetch),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && isAdmin && vaultInitialDecryptDone && location === '/admin',
    staleTime: 30_000,
  });
  const twoFactorStatusQuery = useQuery({
    queryKey: ['two-factor-status', vaultCacheKey || session?.email],
    queryFn: () => getTwoFactorProviderStatus(authedFetch),
    // Only settings/backup/logs/admin surfaces read 2FA status; fetching
    // it on vault entry added a remote round trip to every login.
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && vaultInitialDecryptDone
      && (location.startsWith('/settings') || location === '/backup' || location === '/logs' || location === '/admin'),
    staleTime: 30_000,
  });
  const authorizedDevicesQuery = useQuery({
    queryKey: ['authorized-devices', vaultCacheKey || session?.email],
    queryFn: () => getAuthorizedDevices(authedFetch),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && vaultInitialDecryptDone && location.startsWith('/settings'),
    staleTime: 30_000,
  });
  const domainRulesQueryKey = useMemo(() => ['domain-rules', vaultCacheKey || session?.email] as const, [vaultCacheKey, session?.email]);
  const domainRulesQuery = useQuery({
    queryKey: domainRulesQueryKey,
    queryFn: () => getDomainRules(authedFetch),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && vaultInitialDecryptDone && location.startsWith('/settings'),
    staleTime: 30_000,
  });

  async function deriveCurrentMasterPasswordHash(masterPassword: string): Promise<string> {
    const email = String(profile?.email || session?.email || '').trim().toLowerCase();
    if (!email) throw new Error(t('txt_profile_unavailable'));
    const normalizedPassword = String(masterPassword || '');
    if (!normalizedPassword) throw new Error(t('txt_master_password_is_required'));
    const derived = await deriveLoginHash(email, normalizedPassword, defaultKdfIterations);
    return derived.hash;
  }
  async function handleSaveDomainRules(customEquivalentDomains: CustomEquivalentDomain[], excludedGlobalEquivalentDomains: number[], masterPassword: string, stepUpCode?: string): Promise<void> {
    const equivalentDomains = customEquivalentDomains.filter((rule) => !rule.excluded).map((rule) => rule.domains);
    const excludedGlobalTypes = new Set(excludedGlobalEquivalentDomains);
    const currentRules = queryClient.getQueryData<DomainRules>(domainRulesQueryKey) || domainRulesQuery.data;
    const optimisticRules: DomainRules = {
      object: 'domains',
      equivalentDomains,
      customEquivalentDomains,
      globalEquivalentDomains: (currentRules?.globalEquivalentDomains || []).map((rule) => ({
        ...rule,
        excluded: excludedGlobalTypes.has(rule.type),
      })),
    };
    const saveSeq = ++domainRulesSaveSeqRef.current;
    queryClient.setQueryData(domainRulesQueryKey, optimisticRules);

    try {
      const updated = await saveDomainRules(authedFetch, {
        customEquivalentDomains,
        equivalentDomains,
        excludedGlobalEquivalentDomains,
        masterPasswordHash: await deriveCurrentMasterPasswordHash(masterPassword),
        ...stepUpProofFromInput(stepUpCode),
      });
      if (domainRulesSaveSeqRef.current !== saveSeq) return;
      queryClient.setQueryData(domainRulesQueryKey, updated);
      void queryClient.invalidateQueries({ queryKey: ['vault-core', vaultCacheKey] });
    } catch (error) {
      if (domainRulesSaveSeqRef.current === saveSeq) void domainRulesQuery.refetch();
      throw error;
    }
  }
  useQuery({
    queryKey: ['admin-backup-settings', vaultCacheKey],
    queryFn: () => backupActions.loadSettings(),
    enabled: !IS_DEMO_MODE && phase === 'app' && !!session?.accessToken && isAdmin && vaultInitialDecryptDone && location === '/backup',
    staleTime: 30_000,
  });

  useEffect(() => {
    if (!IS_DEMO_MODE) return;
    return preloadDemoExperience();
  }, []);

  useEffect(() => {
    if (IS_DEMO_MODE) return;
    if (phase !== 'app' || !vaultInitialDecryptDone) return;
    void preloadAuthenticatedWorkspace(isAdmin);
  }, [phase, vaultInitialDecryptDone, isAdmin]);

  useEffect(() => {
    if (IS_DEMO_MODE) return;
    if (!session?.symEncKey || !session?.symMacKey) {
      setDecryptedFolders([]);
      setDecryptedCiphers([]);
      setDecryptedSends([]);
      setVaultInitialDecryptDone(false);
      setVaultDecryptError('');
      setSendsDecryptDone(false);
      return;
    }
    if (!encryptedFolders || !encryptedCiphers) return;

    let active = true;
    (async () => {
      try {
        setVaultDecryptError('');
        let result;
        try {
          result = await decryptVaultCoreInWorker({
            folders: encryptedFolders,
            ciphers: encryptedCiphers,
            symEncKeyB64: session.symEncKey!,
            symMacKeyB64: session.symMacKey!,
          });
        } catch (workerError) {
          // deep117840 E4: lock/logout terminated the worker —
          // do not fall back to main-thread decrypt with the
          // captured keys; the outer catch stays silent too.
          if (isVaultWorkerTerminatedError(workerError)) throw workerError;
          result = await decryptVaultCore({
            folders: encryptedFolders,
            ciphers: encryptedCiphers,
            symEncKeyB64: session.symEncKey!,
            symMacKeyB64: session.symMacKey!,
          });
        }

        if (!active) return;
        setDecryptedFolders(result.folders);
        setDecryptedCiphers(result.ciphers);
        setVaultInitialDecryptDone(true);
        if (!session.accessToken) return;
        // deep115440 batch9: the repair scans cache already-scanned
        // ciphers module-side (vaultCacheKey + id:revisionDate), so
        // re-running the chain after every decrypt only scans new or
        // changed ciphers instead of the whole vault whenever any
        // single cipher (or the access token) changed. Cleared on
        // lock/logout.
        void repairCipherKeyMismatches(authedFetch, session, result.ciphers, vaultCacheKey)
          .then(async (keyMismatchCount) => {
            if (keyMismatchCount > 0) {
              await invalidateVaultCoreSyncSnapshot(vaultCacheKey);
              void refetchVaultCoreData();
              return;
            }
            const uriChecksumCount = await repairCipherUriChecksums(authedFetch, session, result.ciphers, vaultCacheKey);
            if (uriChecksumCount > 0) {
              await invalidateVaultCoreSyncSnapshot(vaultCacheKey);
              void refetchVaultCoreData();
            }
          })
          .catch(() => {
            // Best-effort compatibility repair must not interrupt normal vault loading.
          });
      } catch (error) {
        if (!active || isVaultWorkerTerminatedError(error)) return;
        const message = error instanceof Error ? error.message : t('txt_decrypt_failed_2');
        setVaultDecryptError(message);
        setVaultInitialDecryptDone(true);
        pushToast('error', message);
      }
    })();

    return () => {
      active = false;
    };
  }, [session?.symEncKey, session?.symMacKey, vaultCacheKey, encryptedFolders, encryptedCiphers]);

  useEffect(() => {
    if (IS_DEMO_MODE) return;
    if (!session?.symEncKey || !session?.symMacKey) {
      setDecryptedSends([]);
      setSendsDecryptDone(false);
      return;
    }
    if (!encryptedSends) {
      setSendsDecryptDone(false);
      return;
    }
    if (!encryptedSends.length) {
      setDecryptedSends([]);
      setSendsDecryptDone(true);
      return;
    }

    let active = true;
    setSendsDecryptDone(false);
    (async () => {
      try {
        let sends;
        try {
          sends = await decryptSendsInWorker({
            sends: encryptedSends,
            symEncKeyB64: session.symEncKey!,
            symMacKeyB64: session.symMacKey!,
            origin: window.location.origin,
          });
        } catch (workerError) {
          if (isVaultWorkerTerminatedError(workerError)) throw workerError;
          sends = await decryptSends({
            sends: encryptedSends,
            symEncKeyB64: session.symEncKey!,
            symMacKeyB64: session.symMacKey!,
            origin: window.location.origin,
          });
        }

        if (!active) return;
        setDecryptedSends(sends);
        setSendsDecryptDone(true);
      } catch (error) {
        if (!active || isVaultWorkerTerminatedError(error)) return;
        setSendsDecryptDone(true);
        pushToast('error', error instanceof Error ? error.message : t('txt_decrypt_failed_2'));
      }
    })();

    return () => {
      active = false;
    };
  }, [session?.symEncKey, session?.symMacKey, encryptedSends]);

  async function refreshVaultSilently() {
    if (pendingVaultCoreRefreshRef.current) {
      await pendingVaultCoreRefreshRef.current;
      return;
    }
    const request = refetchVaultCoreData().finally(() => {
      if (pendingVaultCoreRefreshRef.current === request) {
        pendingVaultCoreRefreshRef.current = null;
      }
    });
    pendingVaultCoreRefreshRef.current = request;
    await request;
  }

  silentRefreshVaultRef.current = refreshVaultSilently;

  // Reconnect self-healing. Two stuck states recover here without a
  // manual lock/unlock cycle:
  // 1. Offline-unlocked session (vault keys, no access token): when the
  //    network returns, refresh the access token from the web-session
  //    cookie / refresh token. That re-enables the sync query and
  //    writes. A permanent refresh failure (session revoked/expired)
  //    leaves the read-only offline vault alone — no forced logout.
  // 2. Online session whose initial sync failed (e.g. loaded while
  //    offline with no snapshot): refetch on reconnect. The
  //    notification socket's online handler only exists after the first
  //    decrypt, so it cannot cover this state.
  useEffect(() => {
    if (IS_DEMO_MODE || phase !== 'app') return;
    let disposed = false;
    let retryTimer: number | null = null;
    let retryDelayMs = 5_000;

    const clearRetry = () => {
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
    };
    const scheduleRetry = () => {
      if (disposed || browserReportsOffline()) return;
      clearRetry();
      retryTimer = window.setTimeout(() => {
        retryTimer = null;
        void heal();
      }, retryDelayMs);
      retryDelayMs = Math.min(60_000, retryDelayMs * 2);
    };

    const heal = async (): Promise<void> => {
      if (disposed || browserReportsOffline()) return;
      const current = sessionRef.current;
      if (!current?.symEncKey || !current?.symMacKey) return;
      if (current.accessToken) {
        if (vaultCoreQueryErrorRef.current) {
          void silentRefreshVaultRef.current();
        }
        return;
      }
      if (current.authMode !== 'web-cookie' && !current.refreshToken) return;
      if (offlineHealInFlightRef.current) return;
      offlineHealInFlightRef.current = true;
      const generation = getLockGeneration();
      try {
        const result = await refreshAccessToken(current);
        if (disposed || !isLockGenerationCurrent(generation)) return;
        const latest = sessionRef.current;
        // Locked, logged out, switched account or already healed while
        // the refresh was in flight: the result must not resurrect or
        // overwrite that newer session state.
        if (!latest || latest.accessToken || latest.email !== current.email ||
            latest.symEncKey !== current.symEncKey || latest.symMacKey !== current.symMacKey) return;
        if (!result.ok) {
          if (result.transient) scheduleRetry();
          return;
        }
        retryDelayMs = 5_000;
        setCurrentNetworkStatus('online');
        setSession({
          ...latest,
          accessToken: result.token.access_token,
          refreshToken: result.token.refresh_token || latest.refreshToken,
          authMode: result.token.web_session ? 'web-cookie' : (latest.authMode || 'token'),
        });
        pushToast('success', t('txt_reconnected_vault_online'));
      } catch {
        scheduleRetry();
      } finally {
        offlineHealInFlightRef.current = false;
      }
    };

    const handleOnline = () => {
      retryDelayMs = 5_000;
      void heal();
    };
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') void heal();
    };
    window.addEventListener('online', handleOnline);
    document.addEventListener('visibilitychange', handleVisibility);
    // The network may already be back (online event fired while locked,
    // or the unlock probe failed transiently): try once on entering the
    // offline-unlocked app instead of waiting for the next event.
    if (!sessionRef.current?.accessToken) void heal();
    return () => {
      disposed = true;
      clearRetry();
      window.removeEventListener('online', handleOnline);
      document.removeEventListener('visibilitychange', handleVisibility);
    };
  }, [phase, session?.accessToken, session?.email]);

  function normalizeVaultCoreSnapshot(snapshot?: Partial<VaultCoreSnapshot> | null): VaultCoreSnapshot {
    return {
      ciphers: Array.isArray(snapshot?.ciphers) ? snapshot.ciphers : [],
      folders: Array.isArray(snapshot?.folders) ? snapshot.folders : [],
      sends: Array.isArray(snapshot?.sends) ? snapshot.sends : [],
    };
  }

  function upsertById<T extends { id: string }>(items: T[], nextItem: T): T[] {
    const nextId = String(nextItem.id || '').trim();
    if (!nextId) return items;
    const index = items.findIndex((item) => String(item.id || '').trim() === nextId);
    if (index < 0) return [...items, nextItem];
    const next = items.slice();
    next[index] = nextItem;
    return next;
  }

  function removeById<T extends { id: string }>(items: T[], id: string): T[] {
    const normalizedId = String(id || '').trim();
    if (!normalizedId) return items;
    return items.filter((item) => String(item.id || '').trim() !== normalizedId);
  }

  // Incremental patches are stored dirty (no revision stamp): they cannot
  // prove the snapshot includes changes missed while disconnected or in
  // another tab, so the next load must revalidate with a full sync.
  function patchVaultCoreSnapshot(
    updater: (snapshot: VaultCoreSnapshot) => VaultCoreSnapshot
  ): void {
    if (!vaultCacheKey) return;
    // Locked/logged out: a stale closure from an in-flight action must not
    // write a snapshot back into memory or IndexedDB after lock cleared it.
    if (!sessionRef.current?.symEncKey || !sessionRef.current?.symMacKey) return;
    let nextSnapshot: VaultCoreSnapshot | null = null;
    queryClient.setQueryData(['vault-core', vaultCacheKey], (previous?: VaultCoreSnapshot) => {
      const base = normalizeVaultCoreSnapshot(previous || cachedVaultCore);
      nextSnapshot = updater(base);
      return nextSnapshot;
    });
    if (nextSnapshot) {
      setCachedVaultCore(nextSnapshot);
      void saveIncrementalVaultCoreSnapshot(vaultCacheKey, nextSnapshot, sessionRef.current.symEncKey);
    }
  }

  function upsertEncryptedCipher(cipher: Cipher): void {
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      ciphers: upsertById(snapshot.ciphers, cipher),
    }));
  }

  function deleteCipherLocally(cipherId: string): void {
    const id = String(cipherId || '').trim();
    if (!id) return;
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      ciphers: removeById(snapshot.ciphers, id),
    }));
    setDecryptedCiphers((current) => removeById(current, id));
  }

  function upsertEncryptedFolder(folder: VaultFolder): void {
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      folders: upsertById(snapshot.folders, folder),
    }));
  }

  function deleteFolderLocally(folderId: string): void {
    const id = String(folderId || '').trim();
    if (!id) return;
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      folders: removeById(snapshot.folders, id),
      ciphers: snapshot.ciphers.map((cipher) => (
        String(cipher.folderId || '').trim() === id ? { ...cipher, folderId: null } : cipher
      )),
    }));
    setDecryptedFolders((current) => removeById(current, id));
    setDecryptedCiphers((current) => current.map((cipher) => (
      String(cipher.folderId || '').trim() === id ? { ...cipher, folderId: null } : cipher
    )));
  }

  function upsertEncryptedSend(send: Send): void {
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      sends: upsertById(snapshot.sends, send),
    }));
    queryClient.setQueryData(sendsQueryKey, (previous?: Send[]) => upsertById(Array.isArray(previous) ? previous : [], send));
  }

  function deleteSendLocally(sendId: string): void {
    const id = String(sendId || '').trim();
    if (!id) return;
    patchVaultCoreSnapshot((snapshot) => ({
      ...snapshot,
      sends: removeById(snapshot.sends, id),
    }));
    queryClient.setQueryData(sendsQueryKey, (previous?: Send[]) => removeById(Array.isArray(previous) ? previous : [], id));
    setDecryptedSends((current) => removeById(current, id));
  }

  async function upsertCipherFromNotification(cipherId: string): Promise<void> {
    const id = String(cipherId || '').trim();
    if (!id || !session?.symEncKey || !session?.symMacKey) return;
    const generation = getLockGeneration();
    try {
      const encrypted = await getCipherById(authedFetch, id);
      // Locked while fetching: drop the result instead of resurrecting the
      // snapshot (IndexedDB) and decrypted cipher (memory) after lock.
      if (!isLockGenerationCurrent(generation)) return;
      upsertEncryptedCipher(encrypted);
      const result = await decryptVaultCore({
        folders: [],
        ciphers: [encrypted],
        symEncKeyB64: session.symEncKey,
        symMacKeyB64: session.symMacKey,
      });
      const decrypted = result.ciphers[0];
      if (decrypted && isLockGenerationCurrent(generation)) {
        setDecryptedCiphers((current) => upsertById(current, decrypted));
      }
    } catch (error) {
      if (!isLockGenerationCurrent(generation)) return;
      if ((error as { status?: number }).status === 404) {
        deleteCipherLocally(id);
        return;
      }
      console.warn('Failed to upsert cipher from notification:', error);
    }
  }

  async function upsertFolderFromNotification(folderId: string): Promise<void> {
    const id = String(folderId || '').trim();
    if (!id || !session?.symEncKey || !session?.symMacKey) return;
    const generation = getLockGeneration();
    try {
      const encrypted = await getFolderById(authedFetch, id);
      if (!isLockGenerationCurrent(generation)) return;
      upsertEncryptedFolder(encrypted);
      const result = await decryptVaultCore({
        folders: [encrypted],
        ciphers: [],
        symEncKeyB64: session.symEncKey,
        symMacKeyB64: session.symMacKey,
      });
      const decrypted = result.folders[0];
      if (decrypted && isLockGenerationCurrent(generation)) {
        setDecryptedFolders((current) => upsertById(current, decrypted));
      }
    } catch (error) {
      if (!isLockGenerationCurrent(generation)) return;
      if ((error as { status?: number }).status === 404) {
        deleteFolderLocally(id);
        return;
      }
      console.warn('Failed to upsert folder from notification:', error);
    }
  }

  async function upsertSendFromNotification(sendId: string): Promise<void> {
    const id = String(sendId || '').trim();
    if (!id || !session?.symEncKey || !session?.symMacKey) return;
    const generation = getLockGeneration();
    try {
      const encrypted = await getSendById(authedFetch, id);
      if (!isLockGenerationCurrent(generation)) return;
      upsertEncryptedSend(encrypted);
      const sends = await decryptSends({
        sends: [encrypted],
        symEncKeyB64: session.symEncKey,
        symMacKeyB64: session.symMacKey,
        origin: window.location.origin,
      });
      const decrypted = sends[0];
      if (decrypted && isLockGenerationCurrent(generation)) {
        setDecryptedSends((current) => upsertById(current, decrypted));
      }
    } catch (error) {
      if (!isLockGenerationCurrent(generation)) return;
      if ((error as { status?: number }).status === 404) {
        deleteSendLocally(id);
        return;
      }
      console.warn('Failed to upsert send from notification:', error);
    }
  }

  useEffect(() => {
    if (IS_DEMO_MODE) return;
    if (phase !== 'app' || !session?.accessToken || !session?.symEncKey || !session?.symMacKey || !vaultInitialDecryptDone) return;

    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let reconnectAttempts = 0;

    const handleOnline = () => {
      if (disposed) return;
      void silentRefreshVaultRef.current();
    };
    window.addEventListener('online', handleOnline);

    const clearReconnectTimer = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      clearReconnectTimer();
      const delay = Math.min(10000, 1000 * Math.max(1, reconnectAttempts + 1));
      reconnectAttempts += 1;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (disposed) return;
      const accessToken = session.accessToken;
      if (!accessToken) return;
      try {
        const negotiateResponse = await fetch('/notifications/hub/negotiate?negotiateVersion=1', {
          method: 'POST',
          headers: { Authorization: `Bearer ${accessToken}` },
        });
        if (!negotiateResponse.ok) throw new Error('Notification negotiation failed');
        const negotiation = (await negotiateResponse.json()) as { connectionToken?: string };
        if (!negotiation.connectionToken || disposed) throw new Error('Notification connection token missing');

        const hubUrl = new URL('/notifications/hub', window.location.origin);
        hubUrl.searchParams.set('id', negotiation.connectionToken);
        hubUrl.protocol = hubUrl.protocol === 'https:' ? 'wss:' : 'ws:';
        socket = new WebSocket(hubUrl.toString());
      } catch {
        scheduleReconnect();
        return;
      }

      let pingTimer: number | null = null;

      const clearPingTimer = () => {
        if (pingTimer !== null) {
          window.clearInterval(pingTimer);
          pingTimer = null;
        }
      };

      socket.addEventListener('open', () => {
        reconnectAttempts = 0;
        void refreshAuthorizedDevicesRef.current();
        // (Re)connect resync: notifications missed while disconnected are
        // gone for good, so revalidate the snapshot against the server
        // revision (full sync when dirty or behind) instead of trusting it.
        void silentRefreshVaultRef.current();
        try {
          socket?.send(`{"protocol":"json","version":1}${SIGNALR_RECORD_SEPARATOR}`);
        } catch {
          socket?.close();
          return;
        }
        clearPingTimer();
        pingTimer = window.setInterval(() => {
          try {
            socket?.send(`{"type":6}${SIGNALR_RECORD_SEPARATOR}`);
          } catch {
            // send failure will trigger close event
          }
        }, 15_000);
      });

      socket.addEventListener('message', (event) => {
        if (disposed) return;
        if (typeof event.data !== 'string') return;

        const frames = parseSignalRTextFrames(event.data);
        for (const frame of frames) {
          if (frame.type !== 1 || frame.target !== 'ReceiveMessage') continue;
          const message = frame.arguments?.[0] as Record<string, unknown> | undefined;
          const updateType = Number(message?.Type || 0);
          const contextId = String(message?.ContextId || '').trim();
          const payload = message?.Payload;
          const payloadRecord = payload && typeof payload === 'object' ? payload as Record<string, unknown> : null;
          const resourceId = String(payloadRecord?.Id || payloadRecord?.id || '').trim();
          if (updateType === SIGNALR_UPDATE_TYPE_LOG_OUT) {
            logoutNow();
            return;
          }
          if (updateType === SIGNALR_UPDATE_TYPE_DEVICE_STATUS) {
            void refreshAuthorizedDevicesRef.current();
            continue;
          }
          if (updateType === SIGNALR_UPDATE_TYPE_BACKUP_RESTORE_PROGRESS) {
            if (isBackupProgressDetail(payload)) dispatchBackupProgress(payload);
            continue;
          }
          if (isOwnNotificationContext(contextId)) continue;
          if (updateType === SIGNALR_UPDATE_TYPE_SYNC_CIPHERS || updateType === SIGNALR_UPDATE_TYPE_SYNC_VAULT) {
            if (notificationRefreshTimerRef.current !== null) {
              window.clearTimeout(notificationRefreshTimerRef.current);
            }
            notificationRefreshTimerRef.current = window.setTimeout(() => {
              notificationRefreshTimerRef.current = null;
              void silentRefreshVaultRef.current();
            }, 250);
            continue;
          }
          if ((updateType === SIGNALR_UPDATE_TYPE_SYNC_CIPHER_CREATE || updateType === SIGNALR_UPDATE_TYPE_SYNC_CIPHER_UPDATE) && resourceId) {
            void upsertCipherFromNotification(resourceId);
            continue;
          }
          if (updateType === SIGNALR_UPDATE_TYPE_SYNC_CIPHER_DELETE && resourceId) {
            deleteCipherLocally(resourceId);
            continue;
          }
          if ((updateType === SIGNALR_UPDATE_TYPE_SYNC_FOLDER_CREATE || updateType === SIGNALR_UPDATE_TYPE_SYNC_FOLDER_UPDATE) && resourceId) {
            void upsertFolderFromNotification(resourceId);
            continue;
          }
          if (updateType === SIGNALR_UPDATE_TYPE_SYNC_FOLDER_DELETE && resourceId) {
            deleteFolderLocally(resourceId);
            continue;
          }
          if (!__BITKEY_ENABLE_SEND__) continue;
          if ((updateType === SIGNALR_UPDATE_TYPE_SYNC_SEND_CREATE || updateType === SIGNALR_UPDATE_TYPE_SYNC_SEND_UPDATE) && resourceId) {
            void upsertSendFromNotification(resourceId);
            continue;
          }
          if (updateType === SIGNALR_UPDATE_TYPE_SYNC_SEND_DELETE && resourceId) {
            deleteSendLocally(resourceId);
            continue;
          }
        }
      });

      socket.addEventListener('close', () => {
        socket = null;
        clearPingTimer();
        void refreshAuthorizedDevicesRef.current();
        scheduleReconnect();
      });

      socket.addEventListener('error', () => {
        try {
          socket?.close();
        } catch {
          // ignore close races
        }
      });
    };

    void connect();

    return () => {
      disposed = true;
      window.removeEventListener('online', handleOnline);
      if (notificationRefreshTimerRef.current !== null) {
        window.clearTimeout(notificationRefreshTimerRef.current);
        notificationRefreshTimerRef.current = null;
      }
      clearReconnectTimer();
      if (socket) {
        const s = socket;
        socket = null;
        try {
          s.close();
        } catch {
          // ignore close races
        }
      }
    };
  }, [phase, session?.accessToken, session?.symEncKey, session?.symMacKey, vaultInitialDecryptDone]);

  const vaultSendActions = useVaultSendActions({
    authedFetch,
    importAuthedFetch,
    session,
    profile,
    defaultKdfIterations,
    encryptedCiphers,
    encryptedFolders,
    decryptedCipherCount: decryptedCiphers.length,
    decryptedFolderCount: decryptedFolders.length,
    vaultDecryptDone: vaultInitialDecryptDone,
    vaultDecryptError: !!vaultDecryptError,
    refreshVaultSnapshot: async () => {
      if (!vaultCacheKey) return null;
      try {
        const snapshot = await loadVaultCoreSyncSnapshot(authedFetch, vaultCacheKey, { strict: true, integritySecret: session?.symEncKey });
        queryClient.setQueryData(['vault-core', vaultCacheKey], snapshot);
        setCachedVaultCore(snapshot);
        return { folders: snapshot.folders, ciphers: snapshot.ciphers };
      } catch {
        return null;
      }
    },
    refetchCiphers: async (options?: { force?: boolean }) => {
      if (options?.force && vaultCacheKey) {
        const snapshot = await loadVaultCoreSyncSnapshot(authedFetch, vaultCacheKey, { force: true, integritySecret: session?.symEncKey });
        queryClient.setQueryData(['vault-core', vaultCacheKey], snapshot);
        setCachedVaultCore(snapshot);
        return { data: snapshot.ciphers };
      }
      const result = await refetchVaultCoreData() as { data?: VaultCoreSnapshot };
      return { data: result.data?.ciphers };
    },
    refetchFolders: async () => {
      const result = await refetchVaultCoreData() as { data?: VaultCoreSnapshot };
      return { data: result.data?.folders };
    },
    refetchSends: refetchSendsFromVaultCore,
    onNotify: pushToast,
    patchEncryptedCiphers: (updater) => {
      patchVaultCoreSnapshot((snapshot) => ({
        ...snapshot,
        ciphers: updater(snapshot.ciphers),
      }));
    },
    patchEncryptedFolders: (updater) => {
      patchVaultCoreSnapshot((snapshot) => ({
        ...snapshot,
        folders: updater(snapshot.folders),
      }));
    },
    patchEncryptedSends: (updater) => {
      let nextSends: Send[] = [];
      patchVaultCoreSnapshot((snapshot) => {
        nextSends = updater(snapshot.sends);
        return {
          ...snapshot,
          sends: nextSends,
        };
      });
      queryClient.setQueryData(sendsQueryKey, nextSends);
    },
    // Guarded so an in-flight action resolving after lock cannot put
    // decrypted data back into memory while the vault is locked.
    patchDecryptedCiphers: (updater) => {
      if (sessionRef.current?.symEncKey && sessionRef.current?.symMacKey) setDecryptedCiphers(updater);
    },
    patchDecryptedFolders: (updater) => {
      if (sessionRef.current?.symEncKey && sessionRef.current?.symMacKey) setDecryptedFolders(updater);
    },
    patchDecryptedSends: (updater) => {
      if (sessionRef.current?.symEncKey && sessionRef.current?.symMacKey) setDecryptedSends(updater);
    },
  });
  const accountSecurityActions = useAccountSecurityActions({
    authedFetch,
    profile,
    session,
    defaultKdfIterations,
    disableTotpPassword,
    disableTotpStepUpCode,
    clearDisableTotpDialog: () => {
      setDisableTotpOpen(false);
      setDisableTotpPassword('');
      setDisableTotpStepUpCode('');
    },
    onLogoutNow: logoutNow,
    onNotify: pushToast,
    onProfileUpdated: setProfile,
    onSetConfirm: setConfirm,
    refetchTwoFactorStatus: twoFactorStatusQuery.refetch,
    refetchAuthorizedDevices: authorizedDevicesQuery.refetch,
  });
  const adminActions = useAdminActions({
    authedFetch,
    email: String(profile?.email || session?.email || ''),
    defaultKdfIterations,
    onNotify: pushToast,
    onSetConfirm: setConfirm,
    refetchUsers: usersQuery.refetch,
    refetchInvites: invitesQuery.refetch,
    stepUpRequired: !!(twoFactorStatusQuery.data?.totpEnabled
      || twoFactorStatusQuery.data?.yubikeyEnabled
      || twoFactorStatusQuery.data?.passkeyEnabled),
  });

  refreshAuthorizedDevicesRef.current = async () => {
    if (!vaultInitialDecryptDone) return;
    await authorizedDevicesQuery.refetch();
  };

  const hashPath = hashPathRaw.startsWith('#') ? hashPathRaw.slice(1) : hashPathRaw;
  const hashPathOnly = String(hashPath || '').split('?')[0].split('#')[0];
  const trimmedHashPath = stripTrailingSlashes(hashPathOnly.replace(/^\/+/, ''));
  const normalizedHashPath = trimmedHashPath ? `/${trimmedHashPath}` : '/';
  const isImportHashRoute = IMPORT_ROUTE_ALIASES.has(normalizedHashPath);
  const normalizedLocation = normalizeRoutePath(location);
  const routeLocation = hashPath.startsWith('/') ? normalizedHashPath : normalizedLocation;
  const effectiveLocation = routeLocation;
  const publicSendMatch = __BITKEY_ENABLE_SEND__ && effectiveLocation.match(/^\/send\/([^/]+)(?:\/([^/]+))?\/?$/i);
  const isRecoverTwoFactorRoute = effectiveLocation === '/recover-2fa';
  const isPublicSendRoute = !!publicSendMatch;
  const isMalformedSendRoute = /^\/send(?:\/|$)/i.test(effectiveLocation) && !publicSendMatch;
  const isKnownAuthRoute = AUTH_ROUTES.has(routeLocation) || isPublicSendRoute || isRecoverTwoFactorRoute;
  const isKnownAppRoute = APP_ROUTES.has(routeLocation) || isPublicSendRoute || isImportHashRoute;
  const isUnknownRoute = isMalformedSendRoute || (phase === 'app' ? !isKnownAppRoute : !isKnownAuthRoute && !APP_ROUTES.has(routeLocation));
  const isImportRoute = routeLocation === IMPORT_ROUTE || IMPORT_ROUTE_ALIASES.has(routeLocation);
  const showSidebarToggle = mobileLayout && location === '/sends';
  const sidebarToggleTitle = location === '/vault' ? t('txt_folders') : t('txt_type');
  const demoDomainRules = useMemo<DomainRules>(() => ({
    equivalentDomains: [
      ['bitkey.example', 'bk.example'],
      ['staging.bitkey.example', 'preview.bitkey.example'],
    ],
    customEquivalentDomains: [
      { id: 'demo-custom-1', domains: ['bitkey.example', 'bk.example'], excluded: false },
      { id: 'demo-custom-2', domains: ['staging.bitkey.example', 'preview.bitkey.example'], excluded: false },
    ],
    globalEquivalentDomains: [
      { type: 0, domains: ['youtube.com', 'google.com', 'gmail.com'], excluded: false },
      { type: 1, domains: ['apple.com', 'icloud.com'], excluded: false },
      { type: 10, domains: ['microsoft.com', 'office.com', 'xbox.com'], excluded: true },
      { type: -10001, domains: ['bitkey.example', 'bk.example'], excluded: false },
    ],
    object: 'domains',
  }), []);
  const mobilePrimaryRoute =
    location === '/sends'
      ? '/sends'
      : location === '/generator'
        ? '/generator'
      : location === '/vault/totp'
        ? '/vault/totp'
        : location === '/vault'
          ? '/vault'
          : '/settings';
  const currentPageTitle = (() => {
    if (location === '/security/password-health') return t('txt_password_security');
    if (location === '/vault/totp') return t('txt_verification_code');
    if (location === '/generator') return t('txt_password_generator');
    if (location === '/sends') return t('nav_sends');
    if (location === '/admin') return t('nav_admin_panel');
    if (location === '/logs') return t('nav_log_center');
    if (location === LEGACY_DEVICE_MANAGEMENT_ROUTE || location === DEVICE_MANAGEMENT_ROUTE) return t('nav_device_management');
    if (location === SETTINGS_DOMAIN_RULES_ROUTE) return t('nav_domain_rules');
    if (location === '/backup') return t('nav_backup_strategy');
    if (isImportRoute) return t('nav_import_export');
    if (location === SETTINGS_ACCOUNT_ROUTE) return t('nav_account_settings');
    if (location === SETTINGS_HOME_ROUTE) return t('txt_settings');
    return t('nav_my_vault');
  })();

  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.title = phase === 'app' ? `${currentPageTitle} · Bitkey` : 'Bitkey';
  }, [currentPageTitle, phase]);

  useEffect(() => {
    if (phase !== 'app') return;
    if (!hashPath.startsWith('/')) return;
    if (normalizedHashPath !== DEVICE_MANAGEMENT_ROUTE && normalizedHashPath !== LEGACY_DEVICE_MANAGEMENT_ROUTE) return;
    if (typeof window !== 'undefined' && typeof window.history?.replaceState === 'function') {
      window.history.replaceState(null, '', DEVICE_MANAGEMENT_ROUTE);
    }
    if (location !== DEVICE_MANAGEMENT_ROUTE) navigate(DEVICE_MANAGEMENT_ROUTE);
  }, [phase, hashPath, normalizedHashPath, location, navigate]);

  // deep2040: a path-form Send link (/send/<id>/<key>) puts the
  // decryption key in the request path (server logs, history,
  // referrers). Scrub it into the hash form the share URL already
  // uses, preserving any query string.
  useEffect(() => {
    if (!publicSendMatch || hashPath.startsWith('/send/')) return;
    if (typeof window === 'undefined' || typeof window.history?.replaceState !== 'function') return;
    const [, accessId, keyPart] = publicSendMatch;
    const next = `/#/send/${accessId}${keyPart ? `/${keyPart}` : ''}${window.location.search || ''}`;
    window.history.replaceState(null, '', next);
    setHashPathRaw(window.location.hash || '');
  }, [publicSendMatch, hashPath]);

  useEffect(() => {
    // closeout3: an unlocked session landing on any auth route goes
    // to the vault, not just '/'.
    if (phase === 'app' && !isPublicSendRoute
      && (location === '/' || location === '/login' || location === '/register'
        || location === '/lock' || location === '/recover-2fa')) navigate('/vault');
  }, [phase, location, isPublicSendRoute, navigate]);

  useEffect(() => {
    if (phase === 'register' && (location === '/' || location === '/login') && !isPublicSendRoute) {
      navigate('/register');
    }
  }, [phase, location, isPublicSendRoute, navigate]);

  useEffect(() => {
    if (phase === 'app' && isImportHashRoute && location !== IMPORT_ROUTE) {
      navigate(IMPORT_ROUTE);
    }
  }, [phase, isImportHashRoute, location, navigate]);

  useEffect(() => {
    if (phase === 'app' && !isAdminProfile(profile) && (location === '/backup' || location === '/logs' || location === '/admin') && !profileQuery.isFetching) {
      navigate('/vault');
    }
  }, [phase, profile?.role, profileQuery.isFetching, location, navigate]);

  useEffect(() => {
    if (phase === 'app' && !mobileLayout && location === SETTINGS_HOME_ROUTE) {
      navigate(SETTINGS_ACCOUNT_ROUTE);
    }
  }, [phase, mobileLayout, location, navigate]);

  const mainRoutesProps = {
    profile,
    profileLoading: profileQuery.isFetching && !profile,
    session,
    mobileLayout,
    mobileSidebarToggleKey,
    themePreference,
    importRoute: IMPORT_ROUTE,
    settingsHomeRoute: SETTINGS_HOME_ROUTE,
    settingsAccountRoute: SETTINGS_ACCOUNT_ROUTE,
    decryptedCiphers,
    decryptedFolders,
    decryptedSends,
    vaultError: vaultCoreQuery.isError && !encryptedVaultCore ? t('txt_load_vault_failed') : vaultDecryptError,
    ciphersLoading: !(vaultCoreQuery.isError && !encryptedVaultCore) && !vaultDecryptError && !vaultInitialDecryptDone,
    foldersLoading: !(vaultCoreQuery.isError && !encryptedVaultCore) && !vaultDecryptError && !vaultInitialDecryptDone,
    sendsLoading: (sendsQuery.isFetching && !encryptedSends) || (!!encryptedSends && !sendsDecryptDone),
    users: usersQuery.data || [],
    invites: invitesQuery.data || [],
    adminLoading: (usersQuery.isFetching && !usersQuery.data) || (invitesQuery.isFetching && !invitesQuery.data),
    adminError: usersQuery.isError || invitesQuery.isError ? t('txt_load_admin_data_failed') : '',
    totpEnabled: !!twoFactorStatusQuery.data?.totpEnabled,
    yubikeyEnabled: !!twoFactorStatusQuery.data?.yubikeyEnabled,
    passkey2faEnabled: !!twoFactorStatusQuery.data?.passkeyEnabled,
    lockTimeoutMinutes,
    sessionTimeoutAction,
    authorizedDevices: authorizedDevicesQuery.data || [],
    currentDeviceIdentifier: getCurrentDeviceIdentifier(),
    authorizedDevicesLoading: authorizedDevicesQuery.isFetching,
    authorizedDevicesError: authorizedDevicesQuery.isError && !authorizedDevicesQuery.data ? t('txt_load_devices_failed') : '',
    domainRules: IS_DEMO_MODE ? demoDomainRules : domainRulesQuery.data || null,
    domainRulesLoading: domainRulesQuery.isFetching && !domainRulesQuery.data,
    domainRulesError: domainRulesQuery.isError && !domainRulesQuery.data ? t('txt_domain_rules_load_failed') : '',
    onNavigate: navigate,
    onLogout: handleLogout,
    onNotify: pushToast,
    onThemePreferenceChange: setThemePreference,
    onImport: vaultSendActions.importVault,
    onImportEncryptedRaw: vaultSendActions.importEncryptedRaw,
    onExport: vaultSendActions.exportVault,
    onCreateVaultItem: vaultSendActions.createVaultItem,
    onUpdateVaultItem: vaultSendActions.updateVaultItem,
    onDeleteVaultItem: vaultSendActions.deleteVaultItem,
    onArchiveVaultItem: vaultSendActions.archiveVaultItem,
    onUnarchiveVaultItem: vaultSendActions.unarchiveVaultItem,
    onRestoreVaultItems: vaultSendActions.bulkRestoreVaultItems,
    onBulkDeleteVaultItems: vaultSendActions.bulkDeleteVaultItems,
    onBulkPermanentDeleteVaultItems: vaultSendActions.bulkPermanentDeleteVaultItems,
    onBulkRestoreVaultItems: vaultSendActions.bulkRestoreVaultItems,
    onBulkArchiveVaultItems: vaultSendActions.bulkArchiveVaultItems,
    onBulkUnarchiveVaultItems: vaultSendActions.bulkUnarchiveVaultItems,
    onBulkMoveVaultItems: vaultSendActions.bulkMoveVaultItems,
    onVerifyMasterPassword: vaultSendActions.verifyMasterPassword,
    onCreateFolder: vaultSendActions.createFolder,
    onRenameFolder: vaultSendActions.renameFolder,
    onDeleteFolder: vaultSendActions.deleteFolder,
    onBulkDeleteFolders: vaultSendActions.bulkDeleteFolders,
    onDownloadVaultAttachment: vaultSendActions.downloadVaultAttachment,
    downloadingAttachmentKey: vaultSendActions.downloadingAttachmentKey,
    attachmentDownloadPercent: vaultSendActions.attachmentDownloadPercent,
    uploadingAttachmentName: vaultSendActions.uploadingAttachmentName,
    attachmentUploadPercent: vaultSendActions.attachmentUploadPercent,
    onRefreshVault: vaultSendActions.refreshVault,
    onCreateSend: vaultSendActions.createSend,
    onUpdateSend: vaultSendActions.updateSend,
    onDeleteSend: vaultSendActions.deleteSend,
    onBulkDeleteSends: vaultSendActions.bulkDeleteSends,
    uploadingSendFileName: vaultSendActions.uploadingSendFileName,
    sendUploadPercent: vaultSendActions.sendUploadPercent,
    onChangePassword: accountSecurityActions.changePassword,
    onRotateUserKey: async (currentPassword: string, stepUpCode?: string, onSuccess?: () => void) => {
      const email = String(profile?.email || session?.email || '').trim().toLowerCase();
      if (!email || !session?.symEncKey || !session?.symMacKey) {
        throw new Error(t('txt_profile_unavailable'));
      }
      const [{ buildRotationPayload, generateUserKey, wrapUserKeyForMaster },
        { base64ToBytes, hkdfExpand }] = await Promise.all([
        import('@/lib/user-key-rotation'),
        import('@/lib/crypto'),
      ]);
      const snapshotResponse = await authedFetch(
        '/api/accounts/key-management/rotation-snapshot');
      if (!snapshotResponse.ok) throw new Error('Rotation snapshot failed');
      const snapshot = await snapshotResponse.json() as {
        revision: string;
        ciphers: never[]; folders: never[]; sends: never[]; attachments: never[];
        encryptedPrivateKey: string | null;
        accountSignatures: Record<string, unknown> | null;
      };
      const oldKey = {
        enc: base64ToBytes(session.symEncKey),
        kid: base64ToBytes(session.symMacKey),
      };
      const newKey = generateUserKey();
      let rotatedRecoveryCode: string | null = null;
      try {
        const payload = await buildRotationPayload({
          ciphers: snapshot.ciphers,
          folders: snapshot.folders,
          sends: snapshot.sends,
          attachmentRows: snapshot.attachments,
          encryptedPrivateKey: snapshot.encryptedPrivateKey,
          accountSignatures: snapshot.accountSignatures,
          oldKey,
          newKey,
        });
        const derived = await deriveLoginHash(email, currentPassword, defaultKdfIterations);
        try {
          const masterEnc = await hkdfExpand(derived.masterKey, 'enc', 32);
          const masterMac = await hkdfExpand(derived.masterKey, 'mac', 32);
          try {
            const wrappedNewKey = await wrapUserKeyForMaster(
              newKey.encoded, masterEnc, masterMac);
            const response = await authedFetch(
              '/api/accounts/key-management/rotate-user-key', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  masterPasswordHash: derived.hash,
                  ...stepUpProofFromInput(stepUpCode),
                  expectedRevision: snapshot.revision,
                  newKey: wrappedNewKey,
                  newPrivateKey: payload.newPrivateKey,
                  signatures: payload.signatures ?? undefined,
                  ciphers: payload.ciphers,
                  folders: payload.folders,
                  sends: payload.sends,
                  attachments: payload.attachments,
                }),
              });
            rotatedRecoveryCode =
              response.headers.get('X-NodeWarden-New-Recovery-Code');
            if (!response.ok) {
              const detail = await response.json().catch(() => null) as
                { message?: string } | null;
              throw new Error(detail?.message || 'User key rotation failed');
            }
          } finally {
            masterEnc.fill(0);
            masterMac.fill(0);
          }
        } finally {
          derived.masterKey.fill(0);
        }
      } finally {
        oldKey.enc.fill(0);
        oldKey.kid.fill(0);
        newKey.enc.fill(0);
        newKey.kid.fill(0);
        newKey.encoded.fill(0);
      }
      // A recovery code spent as step-up was rotated; the reload
      // below would swallow the persistent toast authedFetch just
      // dispatched, so the replacement is shown blocking first.
      if (rotatedRecoveryCode) {
        window.alert(t('txt_backup_recovery_code_rotated', { code: rotatedRecoveryCode }));
      }
      // Sessions were revoked server-side; force a fresh login so
      // this client unlocks with the new user key. Clear every
      // old-key local artifact BEFORE the reload: the offline
      // unlock record and the encrypted vault snapshot are wrapped
      // under the old key, and leaving them (or the password fields
      // / unsaved-edit guard, via onSuccess) risks a blocked reload
      // stranding a zombie session on revoked credentials.
      try { onSuccess?.(); } catch { /* keep cleaning up */ }
      // closeout3: other tabs still hold the old user key decrypted;
      // broadcast logout (as logoutNow does) and clear any copied
      // secret before this tab reloads.
      if (!IS_DEMO_MODE) broadcastLockSync('logout');
      void clearCopiedClipboardNow();
      for (const cleanup of [
        () => clearOfflineUnlockRecord(),
        () => clearProfileSnapshot(),
        () => clearRememberTwoFactorToken(),
        () => clearPasswordSecurityCache(),
        () => clearBackupAndGeneratorCaches(),
        () => queryClient.clear(),
        () => setCachedVaultCore(null),
        () => setDecryptedCiphers([]),
        () => setDecryptedFolders([]),
        () => setDecryptedSends([]),
      ]) {
        try { cleanup(); } catch { /* keep cleaning up */ }
      }
      for (const cacheKey of new Set([
        vaultCacheKey,
        String(profile?.id || '').trim(),
        String(session?.email || '').trim(),
        String(profile?.email || '').trim(),
      ])) {
        if (cacheKey) await invalidateVaultCoreSyncSnapshot(cacheKey).catch(() => null);
      }
      window.location.reload();
    },
    onSavePasswordHint: accountSecurityActions.savePasswordHint,
    onEnableTotp: async (secret: string, token: string, masterPassword: string, stepUpCode?: string) => {
      await accountSecurityActions.enableTotp(secret, token, masterPassword, stepUpCode);
      await twoFactorStatusQuery.refetch();
    },
    onOpenDisableTotp: () => setDisableTotpOpen(true),
    onGetYubiKeySettings: accountSecurityActions.getYubiKeySettings,
    onSaveYubiKeySettings: accountSecurityActions.saveYubiKeySettings,
    onSaveYubiKeyApiCredentials: accountSecurityActions.saveYubiKeyApiCredentials,
    onBootstrapYubiKeyApiCredentials: accountSecurityActions.bootstrapYubiKeyApiCredentials,
    onDisableYubiKey: accountSecurityActions.disableYubiKey,
    onGetTwoFactorPasskeySettings: accountSecurityActions.getTwoFactorPasskeySettings,
    onCreateTwoFactorPasskey: accountSecurityActions.createTwoFactorPasskey,
    onDeleteTwoFactorPasskey: accountSecurityActions.deleteTwoFactorPasskey,
    onDisableTwoFactorPasskeys: accountSecurityActions.disableTwoFactorPasskeys,
    onGetRecoveryCode: accountSecurityActions.getRecoveryCode,
    onGetApiKey: accountSecurityActions.getApiKey,
    onRotateApiKey: accountSecurityActions.rotateApiKey,
    onListAccountPasskeys: accountSecurityActions.listAccountPasskeys,
    onCreateAccountPasskey: accountSecurityActions.createAccountPasskey,
    onEnableAccountPasskeyDirectUnlock: accountSecurityActions.enableAccountPasskeyDirectUnlock,
    onDeleteAccountPasskey: accountSecurityActions.deleteAccountPasskey,
    onRefreshTwoFactorStatus: async () => {
      await twoFactorStatusQuery.refetch();
    },
    onLockTimeoutChange: setLockTimeoutMinutes,
    onSessionTimeoutActionChange: setSessionTimeoutAction,
    onRefreshAuthorizedDevices: accountSecurityActions.refreshAuthorizedDevices,
    onRefreshDomainRules: () => {
      void domainRulesQuery.refetch();
    },
    onSaveDomainRules: handleSaveDomainRules,
    onRenameAuthorizedDevice: accountSecurityActions.renameAuthorizedDevice,
    onRevokeDeviceTrust: accountSecurityActions.openRevokeDeviceTrust,
    onTrustDevicePermanently: accountSecurityActions.openTrustDevicePermanently,
    onRemoveDevice: accountSecurityActions.openRemoveDevice,
    onRemoveSelectedDevices: accountSecurityActions.openRemoveSelectedDevices,
    onRevokeAllDeviceTrust: accountSecurityActions.openRevokeAllDeviceTrust,
    onRemoveAllDevices: accountSecurityActions.openRemoveAllDevices,
    onRefreshAdmin: adminActions.refreshAdmin,
    onCreateInvite: adminActions.createInvite,
    onDeleteInvalidInvites: adminActions.deleteInvalidInvites,
    onDeleteAllInvites: adminActions.deleteAllInvites,
    onToggleUserStatus: adminActions.toggleUserStatus,
    onDeleteUser: adminActions.deleteUser,
    onDeleteInvite: adminActions.deleteInvite,
    onLoadAuditLogs: (filters: AuditLogFilters) => listAuditLogs(authedFetch, filters),
    onLoadAuditLogSettings: () => getAuditLogSettings(authedFetch),
    onSaveAuditLogSettings: async (settings: AuditLogSettings, masterPassword: string, stepUpCode?: string) => saveAuditLogSettings(authedFetch, settings, await deriveCurrentMasterPasswordHash(masterPassword), stepUpProofFromInput(stepUpCode)),
    onClearAuditLogs: async (masterPassword: string, stepUpCode?: string) => clearAuditLogs(authedFetch, await deriveCurrentMasterPasswordHash(masterPassword), stepUpProofFromInput(stepUpCode)),
    onExportBackup: async (masterPassword: string, includeAttachments?: boolean, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.exportBackup(hash, includeAttachments, stepUpCode);
    },
    onImportBackup: async (masterPassword: string, file: File, replaceExisting?: boolean, stepUpCode?: string, externalDestinationId?: string | null) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.importBackup(hash, file, replaceExisting, stepUpCode, externalDestinationId);
    },
    onImportBackupAllowingChecksumMismatch: async (masterPassword: string, file: File, replaceExisting?: boolean, stepUpCode?: string, externalDestinationId?: string | null) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.importBackupAllowingChecksumMismatch(hash, file, replaceExisting, stepUpCode, externalDestinationId);
    },
    onLoadBackupSettings: () => queryClient.ensureQueryData({
      queryKey: ['admin-backup-settings', vaultCacheKey],
      queryFn: () => backupActions.loadSettings(),
      staleTime: 30_000,
    }),
    onSaveBackupSettings: async (masterPassword: string, settings: AdminBackupSettings, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      const saved = await backupActions.saveSettings(hash, settings, stepUpCode);
      queryClient.setQueryData(['admin-backup-settings', vaultCacheKey], saved);
      return saved;
    },
    onRunRemoteBackup: async (masterPassword: string, destinationId?: string | null, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      const result = await backupActions.runRemoteBackup(hash, destinationId, stepUpCode);
      queryClient.setQueryData(['admin-backup-settings', vaultCacheKey], result.settings);
      return result;
    },
    onListRemoteBackups: async (masterPassword: string, destinationId: string, path: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.listRemoteBackups(hash, destinationId, path);
    },
    onDownloadRemoteBackup: async (masterPassword: string, destinationId: string, path: string, onProgress?: (percent: number | null) => void, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.downloadRemoteBackup(hash, destinationId, path, onProgress, stepUpCode);
    },
    onInspectRemoteBackup: async (masterPassword: string, destinationId: string, path: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.inspectRemoteBackup(hash, destinationId, path);
    },
    onDeleteRemoteBackup: async (masterPassword: string, destinationId: string, path: string, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.deleteRemoteBackup(hash, destinationId, path, stepUpCode);
    },
    onRestoreRemoteBackup: async (masterPassword: string, destinationId: string, path: string, replaceExisting?: boolean, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.restoreRemoteBackup(hash, destinationId, path, replaceExisting, stepUpCode);
    },
    onRestoreRemoteBackupAllowingChecksumMismatch: async (masterPassword: string, destinationId: string, path: string, replaceExisting?: boolean, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.restoreRemoteBackupAllowingChecksumMismatch(hash, destinationId, path, replaceExisting, stepUpCode);
    },
    onLoadBackupPublicKey: backupActions.loadBackupPublicKey,
    onExportBackupSignerPublicKey: backupActions.exportBackupSignerPublicKey,
    onListPinnedBackupSignerKeys: backupActions.listPinnedBackupSignerKeys,
    onPinBackupSignerKey: async (legs: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string }, masterPassword: string, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.pinBackupSignerKey(legs, hash, stepUpCode);
    },
    onRemovePinnedBackupSignerKey: async (keyId: string, masterPassword: string, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.removePinnedBackupSignerKey(keyId, hash, stepUpCode);
    },
    onRegisterBackupPublicKey: async (publicKeyJson: string, masterPassword: string, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.registerBackupPublicKey(publicKeyJson, hash, stepUpCode);
    },
    onRetireBackupPublicKey: async (keyId: string, masterPassword: string, stepUpCode?: string) => {
      const hash = await deriveCurrentMasterPasswordHash(masterPassword);
      return backupActions.retireBackupPublicKey(keyId, hash, stepUpCode);
    },
  };
  const effectiveMainRoutesProps = IS_DEMO_MODE
    ? createDemoMainRoutesProps(mainRoutesProps, pushToast, {
        ciphers: decryptedCiphers,
        folders: decryptedFolders,
        sends: decryptedSends,
        users: demoUsers,
        invites: demoInvites,
        authorizedDevices: demoAuthorizedDevices,
        backupSettings: demoBackupSettings,
        setCiphers: setDecryptedCiphers,
        setFolders: setDecryptedFolders,
        setSends: setDecryptedSends,
        setUsers: setDemoUsers,
        setInvites: setDemoInvites,
        setAuthorizedDevices: setDemoAuthorizedDevices,
        setBackupSettings: setDemoBackupSettings,
      })
    : mainRoutesProps;

  if (jwtWarning && phase !== 'register') {
    return <JwtWarningPage reason={jwtWarning.reason} minLength={jwtWarning.minLength} />;
  }

  if (publicSendMatch) {
    const accessId = safeDecodeURIComponent(publicSendMatch[1]);
    const keyPart = publicSendMatch[2] ? safeDecodeURIComponent(publicSendMatch[2]) : null;
    if (!accessId || (publicSendMatch[2] && !keyPart)) {
      return (
        <>
          <NotFoundPage />
          {renderPassiveOverlays()}
        </>
      );
    }
    return (
      <>
        <PublicSendPage accessId={accessId} keyPart={keyPart} />
        {renderPassiveOverlays()}
      </>
    );
  }

  if (isUnknownRoute) {
    return (
      <>
        <NotFoundPage />
        {renderPassiveOverlays()}
      </>
    );
  }

  if (isRecoverTwoFactorRoute && phase !== 'app') {
    return (
      <>
        <RecoverTwoFactorPage
          values={recoverValues}
          onChange={setRecoverValues}
          onSubmit={() => void handleRecoverTwoFactorSubmit()}
          onCancel={() => {
            setRecoverValues({ email: '', password: '', recoveryCode: '' });
            navigate('/login');
          }}
        />
        {renderPassiveOverlays()}
      </>
    );
  }

  if (phase === 'register' || phase === 'login' || phase === 'locked') {
    return (
      <>
        <AuthViews
          mode={phase}
          pendingAction={pendingAuthAction}
          relaxedLoginInput={IS_DEMO_MODE}
          authPlaceholder={IS_DEMO_MODE ? t('txt_demo_auth_placeholder') : undefined}
          unlockPlaceholder={IS_DEMO_MODE ? t('txt_demo_unlock_placeholder') : undefined}
          unlockReady={!!session?.email}
          unlockPreparing={unlockPreparing}
          sessionRefreshError={lockedSessionRefreshError}
          loginValues={loginValues}
          pendingPasskeyPasswordEmail={pendingPasskeyPassword?.email || null}
          passkeyPassword={passkeyPassword}
          registerValues={registerValues}
          registrationInviteRequired={registrationInviteRequired}
          unlockPassword={unlockPassword}
          emailForLock={profile?.email || session?.email || ''}
          loginHintLoading={loginHintState.loading}
          onChangeLogin={setLoginValues}
          onChangePasskeyPassword={setPasskeyPassword}
          onChangeRegister={setRegisterValues}
          onChangeUnlock={setUnlockPassword}
          onSubmitLogin={() => void handleLogin()}
          onSubmitPasskey={() => void handlePasskeyLogin()}
          onSubmitPasskeyUnlock={() => void handlePasskeyUnlock()}
          onSubmitPasskeyPassword={() => void handlePasskeyPasswordLogin()}
          onSubmitRegister={(key) => void handleRegister(key)}
          onSubmitUnlock={() => void handleUnlock()}
          onGotoLogin={() => {
            manualAuthPhaseRef.current = 'login';
            setPendingPasskeyPassword(null);
            setPasskeyPassword('');
            setPhase('login');
            navigate('/login');
          }}
          onGotoRegister={() => {
            if (IS_DEMO_MODE) {
              pushToast('warning', t('txt_demo_readonly_message'));
              return;
            }
            if (inviteCodeFromUrl) {
              setRegisterValues((prev) => ({ ...prev, inviteCode: inviteCodeFromUrl }));
            }
            manualAuthPhaseRef.current = 'register';
            setPendingPasskeyPassword(null);
            setPasskeyPassword('');
            setPhase('register');
            navigate('/register');
          }}
          onLogout={logoutNow}
          onTogglePasswordHint={() => void handleTogglePasswordHint()}
          onShowLockedPasswordHint={handleShowLockedPasswordHint}
          onRetrySessionRefresh={() => {
            lockedSessionRetryAttemptRef.current = 0;
            setLockedSessionRefreshError('');
            setLockedSessionRetryKey((value) => value + 1);
          }}
        />
        <AppGlobalOverlays
          toasts={toasts}
          onCloseToast={removeToast}
          confirm={confirm}
          confirmLocked
          onCancelConfirm={() => setConfirm(null)}
          pendingTotpOpen={!!pendingTotp}
          pendingTotpProviderType={pendingTotp?.providerType ?? 0}
          pendingTotpAvailableProviders={pendingTotp?.availableProviders ?? []}
          totpCode={totpCode}
          rememberDevice={rememberDevice}
          onTotpCodeChange={setTotpCode}
          onRememberDeviceChange={setRememberDevice}
          onConfirmTotp={() => void handleTotpVerify()}
          onSelectTotpProvider={handleSelectTotpProvider}
          onCancelTotp={() => {
            if (totpSubmitting) return;
            setPendingTotp(null);
            setPendingTotpMode(null);
            setTotpCode('');
            setRememberDevice(false);
          }}
          onUseRecoveryCode={() => {
            if (totpSubmitting) return;
            setPendingTotp(null);
            setPendingTotpMode(null);
            setTotpCode('');
            setRememberDevice(false);
            navigate('/recover-2fa');
          }}
          totpSubmitting={totpSubmitting}
          disableTotpOpen={false}
          disableTotpPassword=""
          onDisableTotpPasswordChange={() => {}}
          disableTotpStepUpCode=""
          onDisableTotpStepUpCodeChange={() => {}}
          onConfirmDisableTotp={() => {}}
          onCancelDisableTotp={() => {}}
          disableTotpSubmitting={false}
        />
      </>
    );
  }

  return (
    <>
      <AppAuthenticatedShell
        profile={profile}
        location={location}
        mobilePrimaryRoute={mobilePrimaryRoute}
        currentPageTitle={currentPageTitle}
        showSidebarToggle={showSidebarToggle}
        sidebarToggleTitle={sidebarToggleTitle}
        settingsAccountRoute={SETTINGS_ACCOUNT_ROUTE}
        importRoute={IMPORT_ROUTE}
        isImportRoute={isImportRoute}
        darkMode={resolvedTheme === 'dark'}
        themeToggleTitle={resolvedTheme === 'dark' ? t('txt_switch_to_light_mode') : t('txt_switch_to_dark_mode')}
        onLock={handleLock}
        onLogout={handleLogout}
        onToggleTheme={handleToggleTheme}
        onToggleMobileSidebar={() => setMobileSidebarToggleKey((key) => key + 1)}
        mainRoutesProps={effectiveMainRoutesProps}
      />

      <AppGlobalOverlays
        toasts={toasts}
        onCloseToast={removeToast}
        confirm={confirm}
        onCancelConfirm={() => setConfirm(null)}
        pendingTotpOpen={false}
        pendingTotpProviderType={0}
        pendingTotpAvailableProviders={[]}
        totpCode=""
        rememberDevice={false}
        onTotpCodeChange={() => {}}
        onRememberDeviceChange={() => {}}
        onConfirmTotp={() => {}}
        onSelectTotpProvider={() => {}}
        onCancelTotp={() => {}}
        onUseRecoveryCode={() => {}}
        totpSubmitting={false}
        disableTotpOpen={disableTotpOpen}
        disableTotpPassword={disableTotpPassword}
        onDisableTotpPasswordChange={setDisableTotpPassword}
        disableTotpStepUpCode={disableTotpStepUpCode}
        onDisableTotpStepUpCodeChange={setDisableTotpStepUpCode}
        onConfirmDisableTotp={() => {
          if (disableTotpSubmitting) return;
          void (async () => {
            setDisableTotpSubmitting(true);
            try {
              await accountSecurityActions.disableTotp();
            } finally {
              setDisableTotpSubmitting(false);
            }
          })();
        }}
        onCancelDisableTotp={() => {
          if (disableTotpSubmitting) return;
          setDisableTotpOpen(false);
          setDisableTotpPassword('');
          setDisableTotpStepUpCode('');
        }}
        disableTotpSubmitting={disableTotpSubmitting}
      />
    </>
  );
}
