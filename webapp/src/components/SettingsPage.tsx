import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Clipboard, KeyRound, QrCode, RefreshCw, ShieldCheck, ShieldOff, Trash2 } from 'lucide-preact';
import { copyTextToClipboard } from '@/lib/clipboard';
import qrcode from 'qrcode-generator';
import type { AccountPasskeyCredential, Profile, TwoFactorPasskeyCredential, TwoFactorPasskeySettings, YubiKeyOtpSettings } from '@/lib/types';
import { AVAILABLE_LOCALES, getLocale, setLocale, t, type Locale } from '@/lib/i18n';
import KdfSettings from '@/components/KdfSettings';
import ConfirmDialog from '@/components/ConfirmDialog';
import SecretInput from '@/components/SecretInput';
import { isOfflineUnlockEnabled, OFFLINE_UNLOCK_OPT_IN_KEY, setOfflineUnlockEnabled } from '@/lib/offline-auth';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';
import { installDirtyDraftLinkGuard } from '@/lib/dirty-draft-navigation';

interface SettingsPageProps {
  profile: Profile;
  totpEnabled: boolean;
  yubikeyEnabled: boolean;
  passkey2faEnabled: boolean;
  themePreference: ThemePreference;
  lockTimeoutMinutes: 0 | 1 | 5 | 15 | 30;
  sessionTimeoutAction: 'lock' | 'logout';
  onThemePreferenceChange: (preference: ThemePreference) => void;
  onVerifyMasterPassword: (email: string, password: string) => Promise<void>;
  onChangePassword: (currentPassword: string, nextPassword: string, nextPassword2: string, stepUpCode?: string) => Promise<void>;
  onRotateUserKey: (currentPassword: string, stepUpCode?: string, onSuccess?: () => void) => Promise<void>;
  onSavePasswordHint: (masterPasswordHint: string) => Promise<void>;
  onEnableTotp: (secret: string, token: string, masterPassword: string, stepUpCode?: string) => Promise<void>;
  onOpenDisableTotp: () => void;
  onGetYubiKeySettings: (masterPassword: string, stepUpCode?: string) => Promise<YubiKeyOtpSettings>;
  onSaveYubiKeySettings: (keys: string[], nfc: boolean, masterPassword: string, stepUpCode?: string) => Promise<YubiKeyOtpSettings>;
  onSaveYubiKeyApiCredentials: (clientId: string, secretKey: string, masterPassword: string, stepUpCode?: string) => Promise<YubiKeyOtpSettings>;
  onBootstrapYubiKeyApiCredentials: (otp: string, masterPassword: string, stepUpCode?: string) => Promise<YubiKeyOtpSettings>;
  onDisableYubiKey: (masterPassword: string, stepUpCode?: string) => Promise<void>;
  onGetTwoFactorPasskeySettings: (masterPassword: string) => Promise<TwoFactorPasskeySettings>;
  onCreateTwoFactorPasskey: (name: string, masterPassword: string, stepUpCode?: string) => Promise<TwoFactorPasskeySettings>;
  onDeleteTwoFactorPasskey: (id: number, masterPassword: string, stepUpCode?: string) => Promise<TwoFactorPasskeySettings>;
  onDisableTwoFactorPasskeys: (masterPassword: string, stepUpCode?: string) => Promise<void>;
  onGetRecoveryCode: (masterPassword: string, stepUpCode?: string) => Promise<string>;
  onGetApiKey: (masterPassword: string, stepUpCode?: string) => Promise<string | null>;
  onRotateApiKey: (masterPassword: string, stepUpCode?: string) => Promise<string>;
  onListAccountPasskeys: () => Promise<AccountPasskeyCredential[]>;
  onCreateAccountPasskey: (name: string, masterPassword: string, directUnlock: boolean, stepUpCode?: string) => Promise<AccountPasskeyCredential | null>;
  onEnableAccountPasskeyDirectUnlock: (id: string, masterPassword: string) => Promise<void>;
  onDeleteAccountPasskey: (id: string, masterPassword: string, stepUpCode?: string) => Promise<void>;
  onRefreshTwoFactorStatus: () => Promise<void>;
  onLockTimeoutChange: (minutes: 0 | 1 | 5 | 15 | 30) => void;
  onSessionTimeoutActionChange: (action: 'lock' | 'logout') => void;
  onNotify?: (type: 'success' | 'error' | 'warning', text: string) => void;
}

type ThemePreference = 'system' | 'light' | 'dark';
type SettingsSection = 'appearance' | 'session' | 'masterPassword' | 'twoStep' | 'keys';

type MasterPasswordPromptAction =
  | 'enableTotp'
  | 'recovery'
  | 'apiKey'
  | 'rotateApiKey'
  | 'manageTotp'
  | 'manageYubiKey'
  | 'managePasskey2fa'
  | 'createPasskey'
  | 'enablePasskeyDirectUnlock'
  | 'deletePasskey'
  | 'relaxLockTimeout'
  | 'relaxSessionTimeoutAction'
  | 'enableOfflineUnlock';

const LOCK_TIMEOUT_OPTIONS = [
  { value: 1, labelKey: 'txt_timeout_1_minute' },
  { value: 5, labelKey: 'txt_timeout_5_minutes' },
  { value: 15, labelKey: 'txt_timeout_15_minutes' },
  { value: 30, labelKey: 'txt_timeout_30_minutes' },
  { value: 0, labelKey: 'txt_timeout_never' },
] as const;

const EMPTY_YUBIKEY_KEYS: [string, string, string, string, string] = ['', '', '', '', ''];

function formatStoredYubiKey(value: string): string {
  if (!value) return '';
  if (value.length >= 44) return value;
  return `${value}${'•'.repeat(44 - value.length)}`;
}

function normalizeYubiKeyFieldValue(value: string): string {
  return value.replace(/\s+/g, '').toLowerCase();
}

function randomBase32Secret(length: number): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '';
  const maxUnbiasedByte = Math.floor(256 / alphabet.length) * alphabet.length;
  while (out.length < length) {
    const random = crypto.getRandomValues(new Uint8Array(length));
    for (const x of random) {
      if (x >= maxUnbiasedByte) continue;
      out += alphabet[x % alphabet.length];
      if (out.length >= length) break;
    }
  }
  return out;
}

function buildOtpUri(email: string, secret: string): string {
  const issuer = 'Bitkey';
  return `otpauth://totp/${encodeURIComponent(`${issuer}:${email}`)}?secret=${encodeURIComponent(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

function formatDateTime(value: string | null | undefined): string {
  if (!value) return t('txt_dash');
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return t('txt_dash');
  return date.toLocaleString(getLocale());
}

export default function SettingsPage(props: SettingsPageProps) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newPassword2, setNewPassword2] = useState('');
  const [passwordHint, setPasswordHint] = useState(props.profile.masterPasswordHint || '');
  const [secret, setSecret] = useState(() => randomBase32Secret(32));
  const [token, setToken] = useState('');
  const [totpLocked, setTotpLocked] = useState(props.totpEnabled);
  const [recoveryCode, setRecoveryCode] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [offlineUnlock, setOfflineUnlock] = useState(() => isOfflineUnlockEnabled(props.profile.email));
  const [accountPasskeys, setAccountPasskeys] = useState<AccountPasskeyCredential[]>([]);
  const [accountPasskeysLoading, setAccountPasskeysLoading] = useState(false);
  const [accountPasskeyName, setAccountPasskeyName] = useState(t('txt_account_passkey'));
  const [accountPasskeyDirectUnlock, setAccountPasskeyDirectUnlock] = useState(true);
  const [accountPasskeyPromptId, setAccountPasskeyPromptId] = useState<string | null>(null);
  const [createPasskeyDialogOpen, setCreatePasskeyDialogOpen] = useState(false);
  const [createPasskeyMasterPassword, setCreatePasskeyMasterPassword] = useState('');
  const [rotateApiKeyConfirmOpen, setRotateApiKeyConfirmOpen] = useState(false);
  const [apiKeyDialogOpen, setApiKeyDialogOpen] = useState(false);
  const [totpManageDialogOpen, setTotpManageDialogOpen] = useState(false);
  const [showTotpQr, setShowTotpQr] = useState(false);
  const [yubiKeyDialogOpen, setYubiKeyDialogOpen] = useState(false);
  const [yubiKeyMasterPassword, setYubiKeyMasterPassword] = useState('');
  const [yubiKeyEnabled, setYubiKeyEnabled] = useState(props.yubikeyEnabled || !!props.profile.yubikeyEnabled);
  const [yubiKeyKeys, setYubiKeyKeys] = useState<[string, string, string, string, string]>(EMPTY_YUBIKEY_KEYS);
  const [yubiKeyStoredKeys, setYubiKeyStoredKeys] = useState<[string, string, string, string, string]>(EMPTY_YUBIKEY_KEYS);
  const [yubiKeyNfc, setYubiKeyNfc] = useState(false);
  const [yubiKeyYubicoConfigured, setYubiKeyYubicoConfigured] = useState(false);
  const [yubiKeyYubicoCanManage, setYubiKeyYubicoCanManage] = useState(false);
  const [yubiKeyYubicoClientId, setYubiKeyYubicoClientId] = useState('');
  const [yubiKeyYubicoSecretKey, setYubiKeyYubicoSecretKey] = useState('');
  const [yubiKeyBootstrapOtp, setYubiKeyBootstrapOtp] = useState('');
  const [yubiKeyConfigOpen, setYubiKeyConfigOpen] = useState(false);
  const [yubiKeySubmitting, setYubiKeySubmitting] = useState(false);
  const [twoFactorPasskeyEnabled, setTwoFactorPasskeyEnabled] = useState(props.passkey2faEnabled);
  const [twoFactorPasskeys, setTwoFactorPasskeys] = useState<TwoFactorPasskeyCredential[]>([]);
  const [twoFactorPasskeyDialogOpen, setTwoFactorPasskeyDialogOpen] = useState(false);
  const [twoFactorPasskeyMasterPassword, setTwoFactorPasskeyMasterPassword] = useState('');
  const [twoFactorPasskeyName, setTwoFactorPasskeyName] = useState(t('txt_passkey'));
  const [twoFactorPasskeySubmitting, setTwoFactorPasskeySubmitting] = useState(false);
  const [twoFactorStatusRefreshing, setTwoFactorStatusRefreshing] = useState(false);
  const [recoveryCodeDialogOpen, setRecoveryCodeDialogOpen] = useState(false);
  const [totpManagePassword, setTotpManagePassword] = useState('');
  const [masterPasswordPrompt, setMasterPasswordPrompt] = useState<MasterPasswordPromptAction | null>(null);
  const [masterPasswordPromptValue, setMasterPasswordPromptValue] = useState('');
  const [masterPasswordPromptSubmitting, setMasterPasswordPromptSubmitting] = useState(false);
  // deep31440: state alone cannot stop a fast double-click (both
  // clicks land before the re-render disables the button), so the
  // TOTP-enable / master-password prompt / change-password submits
  // also take a synchronous ref guard.
  const masterPasswordPromptInFlightRef = useRef(false);
  const totpEnableInFlightRef = useRef(false);
  const [totpEnableSubmitting, setTotpEnableSubmitting] = useState(false);
  const changePasswordInFlightRef = useRef(false);
  const [changePasswordSubmitting, setChangePasswordSubmitting] = useState(false);
  const rotateUserKeyInFlightRef = useRef(false);
  const [rotateUserKeySubmitting, setRotateUserKeySubmitting] = useState(false);
  const [stepUpCode, setStepUpCode] = useState('');
  const [pendingLockTimeout, setPendingLockTimeout] = useState<0 | 1 | 5 | 15 | 30 | null>(null);
  // Lock generation captured when the sensitive prompt opened. If the
  // vault locks (manual, cross-tab, timeout, forced logout) while the
  // prompt or its async action is in flight, the generation moves and
  // the completion must not land: no recovery/API key dialog, no
  // master password parked in dialog state, and above all no relaxed
  // auto-lock persisted after the lock it was supposed to precede.
  const masterPasswordPromptGenerationRef = useRef<number | null>(null);
  const [selectedLocale, setSelectedLocale] = useState<Locale>(() => getLocale());
  const [activeSection, setActiveSection] = useState<SettingsSection>('appearance');
  // deep127440 batchB: typed passwords/keys and an expanded TOTP
  // QR are unsaved page state — a shell link, refresh, or the
  // locale-switch reload silently dropped them (a half-enrolled
  // TOTP secret the user already scanned is the worst case).
  // Guard navigation like the vault editor; beforeunload also
  // covers the cross-tab locale reload. Loaded Yubico credentials
  // are baselined in applyYubiKeySettings so merely viewing them
  // is not dirty.
  const yubicoBaselineRef = useRef({ clientId: '', secretKey: '' });
  const [discardDraftConfirmOpen, setDiscardDraftConfirmOpen] = useState(false);
  const pendingDiscardActionRef = useRef<(() => void) | null>(null);
  const settingsDraftDirty = showTotpQr
    || !!currentPassword || !!newPassword || !!newPassword2
    || passwordHint !== (props.profile.masterPasswordHint || '')
    || !!token || !!recoveryCode || !!apiKey
    || !!createPasskeyMasterPassword || !!yubiKeyMasterPassword
    || yubiKeyKeys.some((key, index) => key !== yubiKeyStoredKeys[index])
    || yubiKeyYubicoClientId !== yubicoBaselineRef.current.clientId
    || yubiKeyYubicoSecretKey !== yubicoBaselineRef.current.secretKey
    || !!yubiKeyBootstrapOtp || !!twoFactorPasskeyMasterPassword
    || !!totpManagePassword || !!masterPasswordPromptValue || !!stepUpCode;
  const settingsDraftDirtyRef = useRef(false);
  // Set once the user confirms discarding (or starts the locale
  // reload) so beforeunload does not ask a second time.
  const discardApprovedRef = useRef(false);
  settingsDraftDirtyRef.current = settingsDraftDirty && !discardApprovedRef.current;
  const requestDiscardSettingsDraft = useCallback((action: () => void): void => {
    if (!settingsDraftDirtyRef.current) {
      action();
      return;
    }
    pendingDiscardActionRef.current = action;
    setDiscardDraftConfirmOpen(true);
  }, []);
  useEffect(() => {
    if (!settingsDraftDirty || typeof window === 'undefined') return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (settingsDraftDirtyRef.current) event.preventDefault();
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [settingsDraftDirty]);
  useEffect(
    () => installDirtyDraftLinkGuard(
      () => settingsDraftDirtyRef.current,
      requestDiscardSettingsDraft
    ),
    [requestDiscardSettingsDraft]
  );

  useEffect(() => {
    if (!props.totpEnabled) {
      setTotpLocked(false);
      return;
    }
    setTotpLocked(true);
  }, [props.totpEnabled]);

  // The opt-in tag is per-account local state: re-read it when the
  // account changes or another tab toggles it, so the checkbox never
  // shows a stale checked state for the wrong account/tab.
  useEffect(() => {
    const sync = () => setOfflineUnlock(isOfflineUnlockEnabled(props.profile.email));
    sync();
    const onStorage = (event: StorageEvent) => {
      if (event.key === OFFLINE_UNLOCK_OPT_IN_KEY || event.key === null) sync();
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [props.profile.email]);

  useEffect(() => {
    setPasswordHint(props.profile.masterPasswordHint || '');
  }, [props.profile.masterPasswordHint]);

  useEffect(() => {
    setYubiKeyEnabled(props.yubikeyEnabled || !!props.profile.yubikeyEnabled);
  }, [props.yubikeyEnabled, props.profile.yubikeyEnabled]);

  useEffect(() => {
    setTwoFactorPasskeyEnabled(props.passkey2faEnabled);
  }, [props.passkey2faEnabled]);

  useEffect(() => {
    void refreshAccountPasskeys();
  }, [props.profile.id]);

  const qrDataUrl = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(buildOtpUri(props.profile.email, secret));
    qr.make();
    // Keep a visible quiet zone so authenticator apps can scan reliably in both themes.
    const svg = qr.createSvgTag({ scalable: true, margin: 4 });
    return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  }, [props.profile.email, secret]);

  async function refreshAccountPasskeys(generation?: number): Promise<void> {
    setAccountPasskeysLoading(true);
    try {
      const credentials = await props.onListAccountPasskeys();
      if (generation !== undefined && !isLockGenerationCurrent(generation)) return;
      setAccountPasskeys(credentials);
    } catch (error) {
      if (generation !== undefined && !isLockGenerationCurrent(generation)) return;
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_account_passkeys_load_failed'));
    } finally {
      setAccountPasskeysLoading(false);
    }
  }

  function openMasterPasswordPrompt(action: MasterPasswordPromptAction, credentialId?: string): void {
    masterPasswordPromptGenerationRef.current = getLockGeneration();
    setMasterPasswordPrompt(action);
    setAccountPasskeyPromptId(credentialId || null);
    setMasterPasswordPromptValue('');
    setStepUpCode('');
  }

  function closeMasterPasswordPrompt(): void {
    if (masterPasswordPromptSubmitting) return;
    masterPasswordPromptGenerationRef.current = null;
    setPendingLockTimeout(null);
    setMasterPasswordPrompt(null);
    setAccountPasskeyPromptId(null);
    setMasterPasswordPromptValue('');
    setStepUpCode('');
  }

  async function submitMasterPasswordPrompt(): Promise<void> {
    if (!masterPasswordPrompt || masterPasswordPromptInFlightRef.current) return;
    masterPasswordPromptInFlightRef.current = true;
    const masterPassword = masterPasswordPromptValue;
    const snapshotSecret = secret;
    const snapshotToken = token;
    const snapshotStepUpCode = stepUpCode;
    // Generation captured at prompt open (falling back to now for a
    // prompt state that predates the ref): a lock at any point after
    // the prompt opened invalidates this submission, including a
    // lock+unlock cycle before the user pressed continue.
    const generation = masterPasswordPromptGenerationRef.current ?? getLockGeneration();
    const stillUnlocked = () => isLockGenerationCurrent(generation);
    if (!stillUnlocked()) {
      masterPasswordPromptInFlightRef.current = false;
      masterPasswordPromptGenerationRef.current = null;
      setPendingLockTimeout(null);
      setMasterPasswordPrompt(null);
      setAccountPasskeyPromptId(null);
      setMasterPasswordPromptValue('');
      setStepUpCode('');
      return;
    }
    setMasterPasswordPromptSubmitting(true);
    try {
      // Every branch re-checks the generation after its await and
      // before landing any state or persisted setting. The server
      // action itself may already have run; what must not happen is
      // its result (secrets, parked master password, relaxed
      // auto-lock) taking effect in a vault that has since locked.
      if (masterPasswordPrompt === 'enableTotp') {
        await props.onEnableTotp(snapshotSecret, snapshotToken, masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        setTotpLocked(true);
      } else if (masterPasswordPrompt === 'recovery') {
        const code = await props.onGetRecoveryCode(masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        setRecoveryCode(code);
        setRecoveryCodeDialogOpen(true);
        props.onNotify?.('success', t('txt_recovery_code_loaded'));
      } else if (masterPasswordPrompt === 'apiKey') {
        const key = await props.onGetApiKey(masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        if (key === null) {
          setApiKey('');
          props.onNotify?.('warning', t('txt_api_key_shown_once'));
        } else {
          setApiKey(key);
          setApiKeyDialogOpen(true);
        }
      } else if (masterPasswordPrompt === 'rotateApiKey') {
        const key = await props.onRotateApiKey(masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        setApiKey(key);
        setApiKeyDialogOpen(true);
        props.onNotify?.('success', t('txt_api_key_rotated'));
      } else if (masterPasswordPrompt === 'manageTotp') {
        await props.onVerifyMasterPassword(props.profile.email, masterPassword);
        if (!stillUnlocked()) return;
        setTotpManagePassword(masterPassword);
        setTotpManageDialogOpen(true);
      } else if (masterPasswordPrompt === 'manageYubiKey') {
        const settings = await props.onGetYubiKeySettings(masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        setYubiKeyMasterPassword(masterPassword);
        applyYubiKeySettings(settings);
        setYubiKeyConfigOpen(false);
        setYubiKeyDialogOpen(true);
      } else if (masterPasswordPrompt === 'managePasskey2fa') {
        const settings = await props.onGetTwoFactorPasskeySettings(masterPassword);
        if (!stillUnlocked()) return;
        setTwoFactorPasskeyMasterPassword(masterPassword);
        applyTwoFactorPasskeySettings(settings);
        setTwoFactorPasskeyName(t('txt_passkey'));
        setTwoFactorPasskeyDialogOpen(true);
      } else if (masterPasswordPrompt === 'createPasskey') {
        await props.onVerifyMasterPassword(props.profile.email, masterPassword);
        if (!stillUnlocked()) return;
        setCreatePasskeyMasterPassword(masterPassword);
        setCreatePasskeyDialogOpen(true);
      } else if (masterPasswordPrompt === 'enablePasskeyDirectUnlock') {
        if (!accountPasskeyPromptId) throw new Error(t('txt_account_passkey_not_found'));
        await props.onEnableAccountPasskeyDirectUnlock(accountPasskeyPromptId, masterPassword);
        if (!stillUnlocked()) return;
        await refreshAccountPasskeys(generation);
      } else if (masterPasswordPrompt === 'relaxLockTimeout') {
        // Relaxing auto-lock (longer timeout, above all "never") is a
        // security downgrade a stolen unlocked session must not make
        // alone (deep360 #22): master-password proof first, exactly
        // like removing an item's reprompt. Tightening stays free.
        // The proof completing after a lock must not persist the
        // relaxation into the locked (or re-unlocked) session.
        await props.onVerifyMasterPassword(props.profile.email, masterPassword);
        if (!stillUnlocked()) return;
        if (pendingLockTimeout !== null) props.onLockTimeoutChange(pendingLockTimeout);
        setPendingLockTimeout(null);
      } else if (masterPasswordPrompt === 'relaxSessionTimeoutAction') {
        await props.onVerifyMasterPassword(props.profile.email, masterPassword);
        if (!stillUnlocked()) return;
        props.onSessionTimeoutActionChange('lock');
      } else if (masterPasswordPrompt === 'enableOfflineUnlock') {
        // Enabling offline unlock persists an unlockable copy on
        // this device — a security relaxation a stolen unlocked
        // session must not make alone. Same master-password proof
        // as relaxing auto-lock; disabling stays free.
        await props.onVerifyMasterPassword(props.profile.email, masterPassword);
        if (!stillUnlocked()) return;
        setOfflineUnlock(setOfflineUnlockEnabled(props.profile.email, true));
      } else if (masterPasswordPrompt === 'deletePasskey') {
        if (!accountPasskeyPromptId) throw new Error(t('txt_account_passkey_not_found'));
        await props.onDeleteAccountPasskey(accountPasskeyPromptId, masterPassword, snapshotStepUpCode);
        if (!stillUnlocked()) return;
        await refreshAccountPasskeys(generation);
      }
      if (!stillUnlocked()) return;
      masterPasswordPromptGenerationRef.current = null;
      setMasterPasswordPrompt(null);
      setAccountPasskeyPromptId(null);
      setMasterPasswordPromptValue('');
      setStepUpCode('');
    } catch (error) {
      if (stillUnlocked()) {
        props.onNotify?.('error', error instanceof Error ? error.message : t('txt_master_password_is_required_2'));
      }
    } finally {
      masterPasswordPromptInFlightRef.current = false;
      setMasterPasswordPromptSubmitting(false);
      if (!stillUnlocked()) {
        // Locked mid-flight: drop the prompt and every secret it was
        // carrying so nothing resurfaces on the lock screen or after
        // a later unlock.
        masterPasswordPromptGenerationRef.current = null;
        setPendingLockTimeout(null);
        setMasterPasswordPrompt(null);
        setAccountPasskeyPromptId(null);
        setMasterPasswordPromptValue('');
        setStepUpCode('');
        setRecoveryCode('');
        setRecoveryCodeDialogOpen(false);
        setApiKey('');
        setApiKeyDialogOpen(false);
        setTotpManagePassword('');
        setTotpManageDialogOpen(false);
        setYubiKeyMasterPassword('');
        setYubiKeyDialogOpen(false);
        setTwoFactorPasskeyMasterPassword('');
        setTwoFactorPasskeyDialogOpen(false);
        setCreatePasskeyMasterPassword('');
        setCreatePasskeyDialogOpen(false);
      }
    }
  }

  function handleLockTimeoutChange(next: 0 | 1 | 5 | 15 | 30): void {
    const rank = (minutes: number) => (minutes === 0 ? Number.POSITIVE_INFINITY : minutes);
    if (rank(next) > rank(props.lockTimeoutMinutes)) {
      setPendingLockTimeout(next);
      openMasterPasswordPrompt('relaxLockTimeout');
      return;
    }
    props.onLockTimeoutChange(next);
  }

  function handleSessionTimeoutActionChange(next: 'lock' | 'logout'): void {
    // Log out -> lock keeps the session alive past the timeout: also
    // a relaxation, same proof. Lock -> log out tightens, free.
    if (props.sessionTimeoutAction === 'logout' && next === 'lock') {
      openMasterPasswordPrompt('relaxSessionTimeoutAction');
      return;
    }
    props.onSessionTimeoutActionChange(next);
  }

  // Step-up: with a second factor already enrolled, factor management
  // also needs proof of that factor (current TOTP code, or the recovery
  // code when only YubiKey/passkey 2FA is enrolled).
  const stepUpRequired = props.totpEnabled || props.passkey2faEnabled || props.yubikeyEnabled
    || yubiKeyEnabled || twoFactorPasskeyEnabled;
  const stepUpField = stepUpRequired ? (
    <label className="field">
      <span>{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
      <input
        className="input"
        type="password"
        autoComplete="one-time-code"
        value={stepUpCode}
        onInput={(e) => setStepUpCode((e.currentTarget as HTMLInputElement).value)}
      />
    </label>
  ) : null;

  const masterPasswordPromptTitle =
    masterPasswordPrompt === 'enableTotp'
      ? t('txt_enable_totp')
      : masterPasswordPrompt === 'recovery'
      ? t('txt_view_recovery_code')
      : masterPasswordPrompt === 'rotateApiKey'
        ? t('txt_rotate_api_key')
        : masterPasswordPrompt === 'manageTotp'
          ? t('txt_totp')
          : masterPasswordPrompt === 'manageYubiKey'
            ? 'YubiKey'
            : masterPasswordPrompt === 'managePasskey2fa'
              ? t('txt_two_step_passkeys')
            : masterPasswordPrompt === 'createPasskey'
            ? t('txt_add_account_passkey')
            : masterPasswordPrompt === 'relaxLockTimeout' || masterPasswordPrompt === 'relaxSessionTimeoutAction'
              ? t('txt_session_timeout')
            : masterPasswordPrompt === 'enableOfflineUnlock'
              ? t('txt_offline_unlock_opt_in')
            : masterPasswordPrompt === 'enablePasskeyDirectUnlock'
              ? t('txt_enable_passkey_direct_unlock')
              : masterPasswordPrompt === 'deletePasskey'
                ? t('txt_delete_account_passkey')
                : t('txt_view_api_key');

  function accountPasskeyStatusText(credential: AccountPasskeyCredential): string {
    if (credential.prfStatus === 0) return t('txt_direct_unlock');
    if (credential.prfStatus === 1) return t('txt_login_only');
    return t('txt_prf_not_supported');
  }

  async function changeLocale(next: Locale): Promise<void> {
    if (next === getLocale()) return;
    // deep127440 batchB: the locale switch reloads the page, so
    // it goes through the same discard confirmation as leaving.
    if (settingsDraftDirtyRef.current) {
      requestDiscardSettingsDraft(() => { void applyLocaleChange(next); });
      return;
    }
    await applyLocaleChange(next);
  }

  async function applyLocaleChange(next: Locale): Promise<void> {
    discardApprovedRef.current = true;
    setSelectedLocale(next);
    await setLocale(next);
    // deep17040: a superseded or failed (English-fallback) switch
    // must not reload — the newer choice reloads when it lands, and
    // reloading after a fallback would discard it. Reflect the
    // locale actually in effect instead.
    if (getLocale() === next) window.location.reload();
    else {
      // No reload happened: the draft is still here and still guarded.
      discardApprovedRef.current = false;
      setSelectedLocale((current) => (current === next ? getLocale() : current));
    }
  }

  function closeTotpManageDialog(): void {
    setStepUpCode('');
    setTotpManageDialogOpen(false);
    setShowTotpQr(false);
    setToken('');
    setTotpManagePassword('');
  }

  function applyYubiKeySettings(settings: YubiKeyOtpSettings): void {
    setYubiKeyEnabled(settings.enabled);
    setYubiKeyKeys(settings.keys);
    setYubiKeyStoredKeys(settings.keys);
    setYubiKeyNfc(settings.nfc);
    setYubiKeyYubicoConfigured(settings.yubicoConfigured);
    setYubiKeyYubicoCanManage(settings.yubicoCanManage);
    setYubiKeyYubicoClientId(settings.yubicoClientId);
    setYubiKeyYubicoSecretKey(settings.yubicoSecretKey);
    yubicoBaselineRef.current = {
      clientId: settings.yubicoClientId,
      secretKey: settings.yubicoSecretKey,
    };
  }

  function closeYubiKeyDialog(): void {
    if (yubiKeySubmitting) return;
    setStepUpCode('');
    setYubiKeyDialogOpen(false);
    setYubiKeyMasterPassword('');
    setYubiKeyKeys(EMPTY_YUBIKEY_KEYS);
    setYubiKeyStoredKeys(EMPTY_YUBIKEY_KEYS);
    setYubiKeyNfc(false);
    setYubiKeyYubicoConfigured(false);
    setYubiKeyYubicoCanManage(false);
    setYubiKeyYubicoClientId('');
    setYubiKeyYubicoSecretKey('');
    setYubiKeyBootstrapOtp('');
    setYubiKeyConfigOpen(false);
  }

  function updateYubiKey(index: number, value: string): void {
    setYubiKeyKeys((current) => {
      const next = [...current] as [string, string, string, string, string];
      next[index] = value;
      return next;
    });
  }

  async function saveYubiKeyDialog(): Promise<void> {
    if (yubiKeySubmitting) return;
    setYubiKeySubmitting(true);
    try {
      const settings = await props.onSaveYubiKeySettings(yubiKeyKeys.map((value) => value.trim()), yubiKeyNfc, yubiKeyMasterPassword, stepUpCode);
      applyYubiKeySettings(settings);
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_yubikey_update_failed'));
    } finally {
      setYubiKeySubmitting(false);
    }
  }

  async function bootstrapYubiKeyConfigDialog(): Promise<void> {
    if (yubiKeySubmitting || !yubiKeyBootstrapOtp.trim()) return;
    const bootstrapOtp = yubiKeyBootstrapOtp.trim().toLowerCase();
    setYubiKeySubmitting(true);
    try {
      const settings = await props.onBootstrapYubiKeyApiCredentials(bootstrapOtp, yubiKeyMasterPassword, stepUpCode);
      applyYubiKeySettings(settings);
      setYubiKeyKeys(settings.keys);
      setYubiKeyBootstrapOtp('');
      setYubiKeyConfigOpen(false);
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_yubikey_auto_config_failed'));
    } finally {
      setYubiKeySubmitting(false);
    }
  }

  async function saveYubiKeyConfigDialog(): Promise<void> {
    if (yubiKeySubmitting || !yubiKeyYubicoClientId.trim()) return;
    setYubiKeySubmitting(true);
    try {
      const settings = await props.onSaveYubiKeyApiCredentials(yubiKeyYubicoClientId.trim(), yubiKeyYubicoSecretKey.trim(), yubiKeyMasterPassword, stepUpCode);
      applyYubiKeySettings(settings);
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_yubikey_config_update_failed'));
    } finally {
      setYubiKeySubmitting(false);
    }
  }

  async function disableYubiKeyDialog(): Promise<void> {
    if (yubiKeySubmitting || !yubiKeyMasterPassword) return;
    setYubiKeySubmitting(true);
    try {
      await props.onDisableYubiKey(yubiKeyMasterPassword, stepUpCode);
      setYubiKeyEnabled(false);
      setYubiKeyKeys(EMPTY_YUBIKEY_KEYS);
      setYubiKeyStoredKeys(EMPTY_YUBIKEY_KEYS);
      setYubiKeyNfc(false);
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_disable_yubikey_failed'));
    } finally {
      setYubiKeySubmitting(false);
    }
  }

  function applyTwoFactorPasskeySettings(settings: TwoFactorPasskeySettings): void {
    setTwoFactorPasskeyEnabled(settings.enabled);
    setTwoFactorPasskeys(settings.keys);
  }

  function closeTwoFactorPasskeyDialog(): void {
    if (twoFactorPasskeySubmitting) return;
    setStepUpCode('');
    setTwoFactorPasskeyDialogOpen(false);
    setTwoFactorPasskeyMasterPassword('');
    setTwoFactorPasskeyName(t('txt_passkey'));
  }

  async function createTwoFactorPasskeyDialog(): Promise<void> {
    if (twoFactorPasskeySubmitting || !twoFactorPasskeyMasterPassword) return;
    setTwoFactorPasskeySubmitting(true);
    try {
      const settings = await props.onCreateTwoFactorPasskey(twoFactorPasskeyName, twoFactorPasskeyMasterPassword, stepUpCode);
      applyTwoFactorPasskeySettings(settings);
      setTwoFactorPasskeyName(t('txt_passkey'));
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_passkey_setup_failed'));
    } finally {
      setTwoFactorPasskeySubmitting(false);
    }
  }

  async function deleteTwoFactorPasskeyDialog(id: number): Promise<void> {
    if (twoFactorPasskeySubmitting || !twoFactorPasskeyMasterPassword || twoFactorPasskeys.length < 2) return;
    setTwoFactorPasskeySubmitting(true);
    try {
      applyTwoFactorPasskeySettings(await props.onDeleteTwoFactorPasskey(id, twoFactorPasskeyMasterPassword, stepUpCode));
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_delete_item_failed'));
    } finally {
      setTwoFactorPasskeySubmitting(false);
    }
  }

  async function disableTwoFactorPasskeysDialog(): Promise<void> {
    if (twoFactorPasskeySubmitting || !twoFactorPasskeyMasterPassword || !twoFactorPasskeyEnabled) return;
    setTwoFactorPasskeySubmitting(true);
    try {
      await props.onDisableTwoFactorPasskeys(twoFactorPasskeyMasterPassword, stepUpCode);
      applyTwoFactorPasskeySettings({ enabled: false, keys: [] });
      setTwoFactorPasskeyDialogOpen(false);
      setTwoFactorPasskeyMasterPassword('');
      setStepUpCode('');
      setTwoFactorPasskeyName(t('txt_passkey'));
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_disable_passkey_two_step_failed'));
    } finally {
      setTwoFactorPasskeySubmitting(false);
    }
  }

  async function refreshTwoFactorStatus(): Promise<void> {
    if (twoFactorStatusRefreshing) return;
    setTwoFactorStatusRefreshing(true);
    try {
      await props.onRefreshTwoFactorStatus();
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_load_failed'));
    } finally {
      setTwoFactorStatusRefreshing(false);
    }
  }

  async function enableTotpFromManageDialog(): Promise<void> {
    if (totpLocked || totpEnableInFlightRef.current) return;
    const snapshotSecret = secret;
    const snapshotToken = token;
    const snapshotPassword = totpManagePassword;
    const snapshotStepUpCode = stepUpCode;
    if (!snapshotSecret.trim() || !snapshotToken.trim()) {
      props.onNotify?.('error', t('txt_secret_and_code_are_required'));
      return;
    }
    totpEnableInFlightRef.current = true;
    setTotpEnableSubmitting(true);
    try {
      await props.onEnableTotp(snapshotSecret, snapshotToken, snapshotPassword, snapshotStepUpCode);
      setTotpLocked(true);
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_enable_totp_failed'));
    } finally {
      totpEnableInFlightRef.current = false;
      setTotpEnableSubmitting(false);
    }
  }

  async function submitChangePassword(): Promise<void> {
    if (changePasswordInFlightRef.current) return;
    const snapshotCurrent = currentPassword;
    const snapshotNext = newPassword;
    const snapshotNext2 = newPassword2;
    const snapshotStepUpCode = stepUpCode;
    changePasswordInFlightRef.current = true;
    setChangePasswordSubmitting(true);
    try {
      await props.onChangePassword(snapshotCurrent, snapshotNext, snapshotNext2, snapshotStepUpCode);
    } finally {
      changePasswordInFlightRef.current = false;
      setChangePasswordSubmitting(false);
    }
  }

  function closeCreatePasskeyDialog(): void {
    setStepUpCode('');
    setCreatePasskeyDialogOpen(false);
    setCreatePasskeyMasterPassword('');
    setAccountPasskeyName(t('txt_account_passkey'));
    setAccountPasskeyDirectUnlock(true);
  }

  async function submitCreatePasskeyDialog(): Promise<void> {
    if (!createPasskeyMasterPassword || masterPasswordPromptInFlightRef.current) return;
    masterPasswordPromptInFlightRef.current = true;
    const snapshotName = accountPasskeyName;
    const snapshotPassword = createPasskeyMasterPassword;
    const snapshotDirectUnlock = accountPasskeyDirectUnlock;
    const snapshotStepUpCode = stepUpCode;
    setMasterPasswordPromptSubmitting(true);
    try {
      const credential = await props.onCreateAccountPasskey(snapshotName, snapshotPassword, snapshotDirectUnlock, snapshotStepUpCode);
      if (credential) await refreshAccountPasskeys();
      closeCreatePasskeyDialog();
    } catch (error) {
      props.onNotify?.('error', error instanceof Error ? error.message : t('txt_account_passkeys_load_failed'));
    } finally {
      masterPasswordPromptInFlightRef.current = false;
      setMasterPasswordPromptSubmitting(false);
    }
  }

  const settingsSections: Array<{ id: SettingsSection; label: string }> = [
    { id: 'appearance', label: t('txt_settings_appearance') },
    { id: 'session', label: t('txt_session_timeout') },
    { id: 'masterPassword', label: t('txt_master_password') },
    { id: 'twoStep', label: t('txt_two_step_login') },
  ];
  if (__BITKEY_ENABLE_API_KEY__) settingsSections.push({ id: 'keys', label: t('txt_keys') });

  // Roving tabindex: only the selected tab is in the tab order.
  // ArrowLeft/ArrowRight/Home/End move focus and select (automatic
  // activation, matching click).
  const handleSettingsTabKeyDown = (event: KeyboardEvent, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % settingsSections.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + settingsSections.length) % settingsSections.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = settingsSections.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const next = settingsSections[nextIndex];
    setActiveSection(next.id);
    document.getElementById(`settings-tab-${next.id}`)?.focus();
  };

  return (
    <div className="settings-page-categorized">
      <div className="settings-category-layout">
        <div className="settings-category-tabs" role="tablist" aria-label={t('nav_account_settings')}>
          {settingsSections.map((section, index) => (
            <button
              key={section.id}
              type="button"
              role="tab"
              id={`settings-tab-${section.id}`}
              aria-selected={activeSection === section.id}
              aria-controls={`settings-panel-${section.id}`}
              tabIndex={activeSection === section.id ? 0 : -1}
              className={`settings-category-tab ${activeSection === section.id ? 'active' : ''}`}
              onClick={() => setActiveSection(section.id)}
              onKeyDown={(event) => handleSettingsTabKeyDown(event, index)}
            >
              {section.label}
            </button>
          ))}
        </div>

        <section className="settings-category-panel" role="tabpanel" id={`settings-panel-${activeSection}`} aria-labelledby={`settings-tab-${activeSection}`}>
          {activeSection === 'appearance' && (
            <div className="settings-section-stack">
              <section className="settings-submodule">
                {/* deep25440: field-help sits outside <label> so it is
                    not part of the control's accessible name and
                    clicking the help text does not focus/toggle it. */}
                <label className="field">
                  <span>{t('txt_theme')}</span>
                  <select autoComplete="off"
                    className="input"
                    value={props.themePreference}
                    onInput={(e) => props.onThemePreferenceChange((e.currentTarget as HTMLSelectElement).value as ThemePreference)}
                  >
                    <option value="system">{t('txt_use_system_theme')}</option>
                    <option value="light">{t('txt_light_theme')}</option>
                    <option value="dark">{t('txt_dark_theme')}</option>
                  </select>
                </label>
                <div className="field-help">{t('txt_theme_saved_locally')}</div>
              </section>

              <section className="settings-submodule">
                <label className="field">
                  <span>{t('txt_display_language')}</span>
                  <select autoComplete="off"
                    className="input"
                    value={selectedLocale}
                    onInput={(e) => void changeLocale((e.currentTarget as HTMLSelectElement).value as Locale)}
                  >
                    {AVAILABLE_LOCALES.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="field-help">{t('txt_display_language_help')}</div>
              </section>
            </div>
          )}

          {activeSection === 'session' && (
            <div className="settings-section-stack">
              <section className="settings-submodule">
                <label className="field">
                  <span><input autoComplete="off" type="checkbox" checked={offlineUnlock} onChange={(event) => {
                    if (event.currentTarget.checked) {
                      // Proof first (see enableOfflineUnlock branch);
                      // the checkbox stays on the persisted state
                      // until the prompt succeeds.
                      openMasterPasswordPrompt('enableOfflineUnlock');
                      return;
                    }
                    // deep55440 F1: render the persisted state, not
                    // the requested one, when storage is blocked.
                    setOfflineUnlock(setOfflineUnlockEnabled(props.profile.email, false));
                  }} /> {t('txt_offline_unlock_opt_in')}</span>
                </label>
                <div className="field-help">{t('txt_offline_unlock_opt_in_help')}</div>
              </section>
              <section className="settings-submodule">
                <div className="session-timeout-fields">
                  <label className="field">
                    <span>{t('txt_timeout_time')}</span>
                    <select autoComplete="off"
                      className="input"
                      value={String(props.lockTimeoutMinutes)}
                      onInput={(e) => handleLockTimeoutChange(Number((e.currentTarget as HTMLSelectElement).value) as 0 | 1 | 5 | 15 | 30)}
                    >
                      {LOCK_TIMEOUT_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>
                          {t(option.labelKey)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="field">
                    <span>{t('txt_timeout_action')}</span>
                    <select autoComplete="off"
                      className="input"
                      value={props.sessionTimeoutAction}
                      onInput={(e) => handleSessionTimeoutActionChange((e.currentTarget as HTMLSelectElement).value === 'logout' ? 'logout' : 'lock')}
                    >
                      <option value="logout">{t('txt_timeout_action_logout')}</option>
                      <option value="lock">{t('txt_timeout_action_lock')}</option>
                    </select>
                  </label>
                </div>
                <div className="field-help">{t('txt_timeout_relax_requires_password')}</div>
              </section>
            </div>
          )}

          {activeSection === 'masterPassword' && (
            <div className="settings-section-stack">
              <KdfSettings />
              <section className="settings-submodule">
                <h3>{t('txt_change_master_password')}</h3>
                <label className="field">
                  <span>{t('txt_current_password')}</span>
                  <input autoComplete="current-password"
                    className="input"
                    type="password"
                    value={currentPassword}
                    onInput={(e) => setCurrentPassword((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <div className="settings-vertical-fields">
                  <label className="field">
                    <span>{t('txt_new_password')}</span>
                    <input autoComplete="new-password" className="input" type="password" value={newPassword} onInput={(e) => setNewPassword((e.currentTarget as HTMLInputElement).value)} />
                  </label>
                  <label className="field">
                    <span>{t('txt_confirm_password')}</span>
                    <input autoComplete="new-password" className="input" type="password" value={newPassword2} onInput={(e) => setNewPassword2((e.currentTarget as HTMLInputElement).value)} />
                  </label>
                </div>
                {stepUpField}
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={changePasswordSubmitting}
                  onClick={() => void submitChangePassword()}
                >
                  <KeyRound size={14} className="btn-icon" />
                  {t('txt_change_password')}
                </button>
              </section>

              <section className="settings-submodule">
                <h3>{t('txt_rotate_user_key')}</h3>
                <div className="field-help">{t('txt_rotate_user_key_help')}</div>
                {stepUpField}
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={changePasswordSubmitting || rotateUserKeySubmitting || !currentPassword}
                  onClick={() => {
                    if (rotateUserKeyInFlightRef.current) return;
                    if (!window.confirm(t('txt_rotate_user_key_confirm'))) return;
                    rotateUserKeyInFlightRef.current = true;
                    setRotateUserKeySubmitting(true);
                    const snapshotStepUpCode = stepUpCode;
                    setStepUpCode('');
                    void (async () => {
                      try {
                        await props.onRotateUserKey(currentPassword, snapshotStepUpCode, () => {
                          // Rotation committed: drop the password/
                          // step-up fields and approve discarding
                          // unsaved settings edits, so the forced
                          // reload is not blocked by beforeunload
                          // leaving a zombie old-key session.
                          discardApprovedRef.current = true;
                          setCurrentPassword('');
                          setStepUpCode('');
                        });
                      } catch (error) {
                        props.onNotify?.('error',
                          `${t('txt_rotate_user_key_failed')}${error instanceof Error && error.message ? ` ${error.message}` : ''}`);
                      } finally {
                        rotateUserKeyInFlightRef.current = false;
                        setRotateUserKeySubmitting(false);
                      }
                    })();
                  }}
                >
                  <KeyRound size={14} className="btn-icon" />
                  {t('txt_rotate_user_key')}
                </button>
              </section>

              <section className="settings-submodule">
                <label className="field">
                  <span>{t('txt_password_hint_optional')}</span>
                  <input autoComplete="off"
                    className="input"
                    maxLength={120}
                    value={passwordHint}
                    placeholder={t('txt_password_hint_placeholder')}
                    onInput={(e) => setPasswordHint((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <div className="field-help">{t('txt_password_hint_register_help')}</div>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void props.onSavePasswordHint(passwordHint)}
                >
                  {t('txt_save')}
                </button>
              </section>

              <section className="settings-submodule account-passkeys-module">
                <div className="settings-module-head">
                  <h3>{t('txt_account_passkeys')}</h3>
                  <button
                    type="button"
                    className="btn btn-secondary small"
                    disabled={accountPasskeysLoading}
                    title={t('txt_refresh')}
                    aria-label={t('txt_refresh')}
                    onClick={() => void refreshAccountPasskeys()}
                  >
                    <RefreshCw size={14} className="btn-icon" />
                    {t('txt_refresh')}
                  </button>
                </div>
                <p className="muted-inline settings-field-note">{t('txt_account_passkey_login_only_help')}</p>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={masterPasswordPromptSubmitting}
                    onClick={() => openMasterPasswordPrompt('createPasskey')}
                  >
                    <KeyRound size={14} className="btn-icon" />
                    {t('txt_add_account_passkey')}
                  </button>
                </div>
                <div className="account-passkeys-list">
                  {accountPasskeysLoading ? (
                    <div className="settings-module-placeholder">
                      <RefreshCw size={20} />
                      <span>{t('txt_loading')}</span>
                    </div>
                  ) : accountPasskeys.length === 0 ? (
                    <div className="settings-module-placeholder">
                      <KeyRound size={20} />
                      <span>{t('txt_no_account_passkeys')}</span>
                    </div>
                  ) : (
                    accountPasskeys.map((credential) => (
                      <div key={credential.id} className="account-passkey-row">
                        <div className="account-passkey-main">
                          <strong>{credential.name || t('txt_account_passkey')}</strong>
                          <small>{t('txt_created_value', { value: formatDateTime(credential.creationDate) })}</small>
                        </div>
                        <span className={`account-passkey-status account-passkey-status-${credential.prfStatus}`}>
                          {accountPasskeyStatusText(credential)}
                        </span>
                        <div className="actions account-passkey-actions">
                          {credential.prfStatus === 1 && (
                            <button
                              type="button"
                              className="btn btn-secondary small"
                              disabled={masterPasswordPromptSubmitting}
                              onClick={() => openMasterPasswordPrompt('enablePasskeyDirectUnlock', credential.id)}
                            >
                              <ShieldCheck size={14} className="btn-icon" />
                              {t('txt_enable_passkey_direct_unlock')}
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-danger small"
                            disabled={masterPasswordPromptSubmitting}
                            onClick={() => openMasterPasswordPrompt('deletePasskey', credential.id)}
                          >
                            <Trash2 size={14} className="btn-icon" />
                            {t('txt_delete')}
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </div>
          )}

          {activeSection === 'twoStep' && (
            <div className="settings-section-stack">
              <section className="settings-submodule two-step-recovery-warning">
                <div className="two-step-warning-head">
                  <ShieldOff size={16} aria-hidden="true" />
                  <strong>{t('txt_warning')}</strong>
                </div>
                <p>{t('txt_two_step_recovery_code_warning')}</p>
                <button type="button" className="btn btn-danger" onClick={() => openMasterPasswordPrompt('recovery')}>
                  {t('txt_view_recovery_code')}
                </button>
              </section>

              <section className="settings-submodule two-step-providers-module">
                <div className="settings-module-head">
                  <h3>{t('txt_providers')}</h3>
                  <button
                    type="button"
                    className="btn btn-secondary small"
                    disabled={twoFactorStatusRefreshing}
                    onClick={() => void refreshTwoFactorStatus()}
                  >
                    <RefreshCw size={14} className="btn-icon" />
                    {t('txt_refresh_status')}
                  </button>
                </div>
                <div className="two-step-provider-list">
                  <div className="two-step-provider-row">
                    <div className="two-step-provider-icon">
                      <ShieldCheck size={28} />
                    </div>
                    <div className="two-step-provider-copy">
                      <div className="two-step-provider-title">
                        <strong>{t('txt_authenticator_app')}</strong>
                        {totpLocked && <span className="two-step-enabled-badge">{t('txt_enabled')}</span>}
                      </div>
                      <span>{t('txt_authenticator_app_help')}</span>
                    </div>
                    <button type="button" className="btn btn-secondary" onClick={() => openMasterPasswordPrompt('manageTotp')}>
                      {t('txt_manage')}
                    </button>
                  </div>

                  <div className="two-step-provider-row">
                    <div className="two-step-provider-icon">
                      <KeyRound size={28} />
                    </div>
                    <div className="two-step-provider-copy">
                      <div className="two-step-provider-title">
                        <strong>{t('txt_passkeys')}</strong>
                        {twoFactorPasskeyEnabled && <span className="two-step-enabled-badge">{t('txt_enabled')}</span>}
                      </div>
                      <span>{t('txt_passkey_provider_help')}</span>
                    </div>
                    <button type="button" className="btn btn-secondary" onClick={() => openMasterPasswordPrompt('managePasskey2fa')}>
                      {t('txt_manage')}
                    </button>
                  </div>

                  <div className="two-step-provider-row">
                    <div className="two-step-provider-icon two-step-provider-yubico">yubico</div>
                    <div className="two-step-provider-copy">
                      <div className="two-step-provider-title">
                        <strong>{t('txt_yubico_otp_security_key')}</strong>
                        {yubiKeyEnabled && <span className="two-step-enabled-badge">{t('txt_enabled')}</span>}
                      </div>
                      <span>{t('txt_yubico_otp_security_key_help')}</span>
                    </div>
                    <button type="button" className="btn btn-secondary" onClick={() => openMasterPasswordPrompt('manageYubiKey')}>
                      {t('txt_manage')}
                    </button>
                  </div>
                </div>
              </section>
            </div>
          )}

          {__BITKEY_ENABLE_API_KEY__ && activeSection === 'keys' && (
            <div className="settings-section-stack">
              <section className="settings-submodule sensitive-action">
                <div>
                  <h3>{t('txt_api_key')}</h3>
                  <p className="muted-inline settings-field-note">{t('txt_api_key_dialog_intro')}</p>
                </div>
                <div className="actions">
                  <button type="button" className="btn btn-secondary" onClick={() => openMasterPasswordPrompt('apiKey')}>
                    <KeyRound size={14} className="btn-icon" />
                    {t('txt_view_api_key')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => setRotateApiKeyConfirmOpen(true)}
                  >
                    <RefreshCw size={14} className="btn-icon" />
                    {t('txt_rotate_api_key')}
                  </button>
                </div>
              </section>
            </div>
          )}
        </section>
      </div>
      <ConfirmDialog
        open={masterPasswordPrompt !== null}
        title={masterPasswordPromptTitle}
        message={t('txt_enter_master_password_to_continue')}
        confirmText={t('txt_continue')}
        cancelText={t('txt_cancel')}
        confirmDisabled={masterPasswordPromptSubmitting || !masterPasswordPromptValue}
        cancelDisabled={masterPasswordPromptSubmitting}
        onConfirm={() => void submitMasterPasswordPrompt()}
        onCancel={closeMasterPasswordPrompt}
      >
        <label className="field">
          <span>{t('txt_master_password')}</span>
          <input
            className="input"
            type="password"
            autoComplete="current-password"
            value={masterPasswordPromptValue}
            onInput={(e) => setMasterPasswordPromptValue((e.currentTarget as HTMLInputElement).value)}
          />
        </label>
        {(masterPasswordPrompt === 'recovery' || masterPasswordPrompt === 'enableTotp' || masterPasswordPrompt === 'deletePasskey' || masterPasswordPrompt === 'apiKey' || masterPasswordPrompt === 'rotateApiKey') && stepUpField}
      </ConfirmDialog>
      <ConfirmDialog
        open={totpManageDialogOpen}
        title={t('txt_totp')}
        message={totpLocked ? t('txt_totp_enabled') : t('txt_totp_manage_intro')}
        hideCancel
        hideConfirm
        closeButton
        onConfirm={() => {}}
        onCancel={closeTotpManageDialog}
      >
        <div className="totp-manage-dialog-body">
          <div className="totp-grid">
            {/* deep2640: when TOTP is already enabled the secret in
                state is a fresh random one never registered; showing
                its QR invites backing up a useless code. */}
            {!totpLocked && (
            <div className="totp-qr">
              {showTotpQr && <img src={qrDataUrl} alt={t('txt_totp_qr_code_alt')} width={220} height={220} />}
              <button type="button" className="btn btn-secondary small" aria-expanded={showTotpQr} onClick={() => setShowTotpQr(!showTotpQr)}>
                <QrCode size={16} /> {showTotpQr ? t('txt_hide') : t('txt_reveal')} QR
              </button>
            </div>
            )}
            <div>
              <label className="field">
                <span>{t('txt_authenticator_key')}</span>
                <div className="totp-secret-input-wrap">
                  <input className="input totp-secret-input" type="password" autoComplete="off" value={secret} disabled={totpLocked} onInput={(e) => setSecret((e.currentTarget as HTMLInputElement).value.toUpperCase())} />
                  <div className="totp-secret-actions">
                    <button
                      type="button"
                      className="btn btn-secondary small totp-secret-icon-btn"
                      disabled={totpLocked}
                      title={t('txt_regenerate')}
                      aria-label={t('txt_regenerate')}
                      onClick={() => setSecret(randomBase32Secret(32))}
                    >
                      <RefreshCw size={14} className="btn-icon" />
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary small totp-secret-icon-btn"
                      disabled={totpLocked}
                      title={t('txt_copy_secret')}
                      aria-label={t('txt_copy_secret')}
                      onClick={() => {
                        void copyTextToClipboard(secret, { successMessage: t('txt_secret_copied') });
                      }}
                    >
                      <Clipboard size={14} className="btn-icon" />
                    </button>
                  </div>
                </div>
              </label>
              <label className="field">
                <span>{t('txt_verification_code')}</span>
                <input className="input" type="password" inputMode="numeric" autoComplete="one-time-code" value={token} disabled={totpLocked} onInput={(e) => setToken((e.currentTarget as HTMLInputElement).value)} />
              </label>
              {!totpLocked && stepUpField}
              <div className="actions">
                {totpLocked ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => {
                      closeTotpManageDialog();
                      props.onOpenDisableTotp();
                    }}
                  >
                    <ShieldOff size={14} className="btn-icon" />
                    {t('txt_disable_totp')}
                  </button>
                ) : (
                  <button type="button" className="btn btn-primary" disabled={!totpManagePassword || totpEnableSubmitting} onClick={() => void enableTotpFromManageDialog()}>
                    <ShieldCheck size={14} className="btn-icon" />
                    {t('txt_enable_totp')}
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={yubiKeyDialogOpen}
        title={`${t('txt_two_step_login')} YubiKey`}
        message={!yubiKeyYubicoConfigured ? '' : yubiKeyEnabled ? t('txt_yubikey_enabled') : t('txt_disabled')}
        hideConfirm
        hideCancel
        closeButton
        onConfirm={() => {
          if (yubiKeySubmitting) return;
          if (yubiKeyYubicoConfigured) {
            void saveYubiKeyDialog();
          } else {
            void bootstrapYubiKeyConfigDialog();
          }
        }}
        onCancel={closeYubiKeyDialog}
        afterActions={(
          <>
            {yubiKeyYubicoConfigured && (
              <button type="button" className="btn btn-primary dialog-btn" disabled={yubiKeySubmitting} onClick={() => void saveYubiKeyDialog()}>
                {t('txt_save')}
              </button>
            )}
            {yubiKeyEnabled && (
              <button type="button" className="btn btn-secondary dialog-btn" disabled={yubiKeySubmitting} onClick={() => void disableYubiKeyDialog()}>
                {t('txt_disable_all_keys')}
              </button>
            )}
          </>
        )}
      >
        <div className="yubikey-manage-dialog-body">
          {stepUpField}
          {!yubiKeyYubicoConfigured && (
            <section className="settings-submodule yubikey-config-panel">
              <h3>{t('txt_yubikey_config_required')}</h3>
              <p className="muted-inline settings-field-note">{t('txt_yubikey_config_required_help')}</p>
              <label className="field">
                <span>{t('txt_otp_from_yubikey')}</span>
                <input
                  className="input"
                  type="password"
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect="off"
                  inputMode="verbatim"
                  spellcheck={false}
                  value={yubiKeyBootstrapOtp}
                  onInput={(e) => setYubiKeyBootstrapOtp(normalizeYubiKeyFieldValue((e.currentTarget as HTMLInputElement).value))}
                />
              </label>
              <button type="button" className="btn btn-primary" disabled={yubiKeySubmitting || !yubiKeyBootstrapOtp.trim()} onClick={() => void bootstrapYubiKeyConfigDialog()}>
                {t('txt_yubikey_auto_configure')}
              </button>
            </section>
          )}

          {yubiKeyYubicoConfigured && yubiKeyYubicoCanManage && (
              <section className="settings-submodule yubikey-config-panel">
                <div className="settings-module-head">
                  <h3>{t('txt_yubikey_validation_credentials')}</h3>
                  <button type="button" className="btn btn-secondary small" aria-expanded={yubiKeyConfigOpen} onClick={() => setYubiKeyConfigOpen((open) => !open)}>
                    {yubiKeyConfigOpen ? t('txt_hide') : t('txt_view')}
                  </button>
                </div>
                {yubiKeyConfigOpen && (
                  <div className="settings-vertical-fields">
                    <label className="field">
                      <span>{t('txt_yubikey_client_id')}</span>
                      <input autoComplete="off" className="input" value={yubiKeyYubicoClientId} onInput={(e) => setYubiKeyYubicoClientId((e.currentTarget as HTMLInputElement).value)} />
                    </label>
                    <label className="field">
                      <span>{t('txt_yubikey_secret_key')}</span>
                      <SecretInput autoComplete="off" value={yubiKeyYubicoSecretKey} onInput={(e) => setYubiKeyYubicoSecretKey(e.currentTarget.value)} />
                    </label>
                    <label className="field">
                      <span>{t('txt_otp_from_yubikey')}</span>
                      <input
                        className="input"
                        type="password"
                        autoComplete="off"
                        autoCapitalize="none"
                        autoCorrect="off"
                        inputMode="verbatim"
                        spellcheck={false}
                        value={yubiKeyBootstrapOtp}
                        onInput={(e) => setYubiKeyBootstrapOtp(normalizeYubiKeyFieldValue((e.currentTarget as HTMLInputElement).value))}
                      />
                    </label>
                    <div className="field-help">{t('txt_yubikey_reconfigure_help')}</div>
                    <div className="actions">
                      <button type="button" className="btn btn-secondary" disabled={yubiKeySubmitting || !yubiKeyYubicoClientId.trim()} onClick={() => void saveYubiKeyConfigDialog()}>
                        {t('txt_save')}
                      </button>
                      <button type="button" className="btn btn-secondary" disabled={yubiKeySubmitting || !yubiKeyBootstrapOtp.trim()} onClick={() => void bootstrapYubiKeyConfigDialog()}>
                        {t('txt_yubikey_auto_configure_again')}
                      </button>
                    </div>
                  </div>
                )}
              </section>
          )}

          {yubiKeyYubicoConfigured && (
            <>
              <ol className="settings-plain-steps">
                <li>{t('txt_yubikey_plug_in')}</li>
                <li>{t('txt_yubikey_select_empty_field')}</li>
                <li>{t('txt_yubikey_touch_button')}</li>
              </ol>
              <div className="settings-vertical-fields">
                {yubiKeyKeys.map((keyValue, index) => (
                  <label className="field" key={index}>
                    <span>{t('txt_yubikey_x').replace('{index}', String(index + 1))}</span>
                    <div className="yubikey-input-row">
                      {yubiKeyStoredKeys[index] && keyValue === yubiKeyStoredKeys[index] ? (
                        <span className="yubikey-stored-key">{formatStoredYubiKey(keyValue)}</span>
                      ) : (
                        <input
                          className="input"
                          type="password"
                          autoComplete="off"
                          autoCapitalize="none"
                          autoCorrect="off"
                          inputMode="verbatim"
                          spellcheck={false}
                          value={keyValue}
                          onInput={(e) => updateYubiKey(index, normalizeYubiKeyFieldValue((e.currentTarget as HTMLInputElement).value))}
                        />
                      )}
                      {keyValue && (
                        <button
                          type="button"
                          className="btn btn-danger small yubikey-remove-btn"
                          title={t('txt_remove')}
                          aria-label={t('txt_remove')}
                          onClick={() => updateYubiKey(index, '')}
                        >
                          <Trash2 size={14} className="btn-icon" />
                        </button>
                      )}
                    </div>
                  </label>
                ))}
              </div>
              <div className="settings-checkbox-block">
                <strong>{t('txt_nfc_support')}</strong>
                <label className="checkbox-inline">
                  <input autoComplete="off" type="checkbox" checked={yubiKeyNfc} onInput={(e) => setYubiKeyNfc((e.currentTarget as HTMLInputElement).checked)} />
                  <span>{t('txt_yubikey_supports_nfc')}</span>
                </label>
                {t('txt_yubikey_supports_nfc_desc') && <div className="field-help">{t('txt_yubikey_supports_nfc_desc')}</div>}
              </div>
            </>
          )}
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={twoFactorPasskeyDialogOpen}
        title={t('txt_two_step_passkeys')}
        message={t('txt_two_step_passkeys_help')}
        hideConfirm
        hideCancel
        closeButton
        cancelDisabled={twoFactorPasskeySubmitting}
        onConfirm={() => {}}
        onCancel={closeTwoFactorPasskeyDialog}
      >
        <div className="settings-vertical-fields">
          <div className="field">
            <label htmlFor="two-factor-passkey-name">{t('txt_passkey_name')}</label>
            <div className="two-factor-passkey-register-row">
              <input autoComplete="off"
                id="two-factor-passkey-name"
                className="input"
                maxLength={128}
                value={twoFactorPasskeyName}
                placeholder={t('txt_two_step_passkey_name_placeholder')}
                onInput={(e) => setTwoFactorPasskeyName((e.currentTarget as HTMLInputElement).value)}
              />
              <button
                type="button"
                className="btn btn-primary"
                disabled={twoFactorPasskeySubmitting}
                onClick={() => void createTwoFactorPasskeyDialog()}
              >
                <KeyRound size={14} className="btn-icon" />
                {t('txt_register')}
              </button>
            </div>
          </div>

          <div className="two-factor-passkey-list-block">
            <div className="settings-list-label">{t('txt_key_list')}</div>
            {twoFactorPasskeys.length > 0 ? (
              <div className="account-passkey-list">
                {twoFactorPasskeys.map((credential, index) => (
                  <div key={credential.id} className="account-passkey-row two-factor-passkey-row">
                    <span className="account-passkey-index">{index + 1}</span>
                    <div className="account-passkey-main">
                      <strong>{credential.name || t('txt_dash')}</strong>
                    </div>
                    <button
                      type="button"
                      className="btn btn-danger small"
                      disabled={twoFactorPasskeySubmitting || twoFactorPasskeys.length < 2}
                      title={twoFactorPasskeys.length < 2 ? t('txt_remove_last_passkey_hint') : t('txt_delete')}
                      onClick={() => void deleteTwoFactorPasskeyDialog(credential.id)}
                    >
                      <Trash2 size={14} className="btn-icon" />
                      {t('txt_delete')}
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted-inline settings-field-note">{t('txt_no_two_step_passkeys')}</p>
            )}
          </div>

          {stepUpField}
          <div className="actions two-factor-passkey-danger-actions">
            {twoFactorPasskeyEnabled && (
              <button
                type="button"
                className="btn btn-danger"
                disabled={twoFactorPasskeySubmitting}
                onClick={() => void disableTwoFactorPasskeysDialog()}
              >
                {t('txt_disable_all_keys')}
              </button>
            )}
          </div>
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={recoveryCodeDialogOpen}
        title={`${t('txt_two_step_login')} ${t('txt_recovery_code')}`}
        message={t('txt_your_two_step_recovery_code')}
        hideConfirm
        hideCancel
        closeButton
        onConfirm={() => {}}
        onCancel={() => { setRecoveryCodeDialogOpen(false); setRecoveryCode(''); }}
        afterActions={(
          <button
            type="button"
            className="btn btn-primary dialog-btn"
            disabled={!recoveryCode}
            onClick={() => {
              void copyTextToClipboard(recoveryCode, { successMessage: t('txt_recovery_code_copied') });
            }}
          >
            <Clipboard size={14} className="btn-icon" />
            {t('txt_copy_code')}
          </button>
        )}
      >
        <div className="two-step-recovery-code-dialog-value">
          <SecretInput autoComplete="off" readOnly aria-label={t('txt_recovery_code')} value={recoveryCode} />
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={createPasskeyDialogOpen}
        title={t('txt_add_account_passkey')}
        message={t('txt_name_account_passkey_after_verification')}
        confirmText={t('txt_save')}
        cancelText={t('txt_cancel')}
        confirmDisabled={masterPasswordPromptSubmitting}
        cancelDisabled={masterPasswordPromptSubmitting}
        onConfirm={() => void submitCreatePasskeyDialog()}
        onCancel={closeCreatePasskeyDialog}
      >
        <label className="field">
          <span>{t('txt_passkey_name')}</span>
          <input autoComplete="off"
            className="input"
            maxLength={128}
            value={accountPasskeyName}
            placeholder={t('txt_account_passkey_name_placeholder')}
            onInput={(e) => setAccountPasskeyName((e.currentTarget as HTMLInputElement).value)}
          />
        </label>
        <div className="field-help">{t('txt_account_passkey_name_help')}</div>
        {stepUpField}
        <div className="field account-passkey-mode-field">
          <span>{t('txt_account_passkey_mode')}</span>
          <label className="account-passkey-toggle">
            <input autoComplete="off"
              type="checkbox"
              checked={accountPasskeyDirectUnlock}
              onInput={(e) => setAccountPasskeyDirectUnlock((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>{t('txt_account_passkey_direct_unlock_mode')}</span>
          </label>
          <div className="field-help">
            {accountPasskeyDirectUnlock ? t('txt_account_passkey_direct_unlock_help') : t('txt_account_passkey_login_only_help')}
          </div>
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={apiKeyDialogOpen}
        title={t('txt_api_key')}
        message={t('txt_api_key_dialog_intro')}
        hideCancel
        confirmText={t('txt_close')}
        onConfirm={() => { setApiKeyDialogOpen(false); setApiKey(''); }}
        onCancel={() => { setApiKeyDialogOpen(false); setApiKey(''); }}
      >
        <div className="api-key-warning-panel">
          <div className="api-key-warning-title">{t('txt_warning')}</div>
          <div className="api-key-warning-body">{t('txt_api_key_warning_body')}</div>
          <div className="api-key-warning-body">{t('txt_api_key_shown_once')}</div>
        </div>

        <div className="api-key-credentials-panel">
          <div className="api-key-credentials-title">
            <KeyRound size={15} />
            <span>{t('txt_oauth_client_credentials')}</span>
          </div>
          {([
            [t('txt_client_id'), `user.${props.profile.id}`],
            [t('txt_client_secret'), apiKey, true],
            [t('txt_scope'), 'api'],
            [t('txt_grant_type'), 'client_credentials'],
          ] as [string, string, boolean?][]).map(([label, value, sensitive]) => (
            <label key={label} className="field">
              <span>{label}</span>
              <div className="api-key-credential-row">
                {sensitive ? <SecretInput autoComplete="off" readOnly value={value} onFocus={(e) => e.currentTarget.select()} /> : (
                  <input autoComplete="off" className="input" readOnly value={value} onFocus={(e) => e.currentTarget.select()} />
                )}
                <button
                  type="button"
                  className="btn btn-secondary small"
                  onClick={() => void copyTextToClipboard(value, { successMessage: t('txt_copied'), secret: !!sensitive })}
                >
                  <Clipboard size={14} className="btn-icon" />
                  {t('txt_copy')}
                </button>
              </div>
            </label>
          ))}
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={rotateApiKeyConfirmOpen}
        title={t('txt_rotate_api_key')}
        message={t('txt_rotate_api_key_confirm')}
        danger
        onConfirm={() => {
          setRotateApiKeyConfirmOpen(false);
          openMasterPasswordPrompt('rotateApiKey');
        }}
        onCancel={() => setRotateApiKeyConfirmOpen(false)}
      />
      <ConfirmDialog
        open={discardDraftConfirmOpen}
        title={t('txt_discard_unsaved_changes')}
        message={t('txt_discard_unsaved_changes_message')}
        confirmText={t('txt_discard')}
        cancelText={t('txt_cancel')}
        danger
        onConfirm={() => {
          const action = pendingDiscardActionRef.current;
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
          discardApprovedRef.current = true;
          action?.();
        }}
        onCancel={() => {
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
        }}
      />
    </div>
  );
}
