import { useEffect, useRef, useState } from 'preact/hooks';
import { AlertTriangle, ArrowLeft, Eye, EyeOff, KeyRound, LogIn, LogOut, Unlock, UserPlus } from 'lucide-preact';
import NetworkStatusBadge from '@/components/NetworkStatusBadge';
import StandalonePageFrame from '@/components/StandalonePageFrame';
import { t } from '@/lib/i18n';
import { getCurrentNetworkStatus, subscribeNetworkStatus, type NetworkStatus } from '@/lib/network-status';

interface LoginValues {
  email: string;
  password: string;
  totpCode: string;
}

interface RegisterValues {
  name: string;
  email: string;
  password: string;
  password2: string;
  passwordHint: string;
  inviteCode: string;
}

interface AuthViewsProps {
  mode: 'login' | 'register' | 'locked';
  relaxedLoginInput?: boolean;
  authPlaceholder?: string;
  unlockPlaceholder?: string;
  pendingAction: 'login' | 'passkey' | 'register' | 'unlock' | null;
  unlockReady: boolean;
  unlockPreparing: boolean;
  sessionRefreshError?: string;
  loginValues: LoginValues;
  pendingPasskeyPasswordEmail?: string | null;
  passkeyPassword: string;
  registerValues: RegisterValues;
  registrationInviteRequired?: boolean;
  unlockPassword: string;
  emailForLock: string;
  loginHintLoading: boolean;
  onChangeLogin: (next: LoginValues) => void;
  onChangePasskeyPassword: (password: string) => void;
  onChangeRegister: (next: RegisterValues) => void;
  onChangeUnlock: (password: string) => void;
  onSubmitLogin: () => void;
  onSubmitPasskey: () => void;
  onSubmitPasskeyUnlock: () => void;
  onSubmitPasskeyPassword: () => void;
  onSubmitRegister: (adminSetupKey?: string) => void;
  onSubmitUnlock: () => void;
  onGotoLogin: () => void;
  onGotoRegister: () => void;
  onLogout: () => void;
  onTogglePasswordHint: () => void;
  onShowLockedPasswordHint: () => void;
  onRetrySessionRefresh: () => void;
}

function PasswordField(props: {
  label: string;
  value: string;
  onInput: (v: string) => void;
  autoFocus?: boolean;
  autoComplete?: string;
  placeholder?: string;
  // deep37440: which auth context this field belongs to (login /
  // register / register-confirm / passkey-password / locked). The
  // field is reused positionally across mode switches, so the
  // reveal state must reset when the context changes — revealing
  // the login password must not leave the register master password
  // (or the unlock password) typing in plaintext.
  resetKey: string;
}) {
  // deep115440: bind the reveal to the (value, resetKey) snapshot
  // taken when it was revealed and judge it during render, like
  // VaultPage's revealCurrent — an effect-only reset paints the new
  // context's password as text for one frame on a mode/account
  // switch. Typing while revealed updates the snapshot, so typing
  // stays revealed; any other value, or the same value under a
  // different resetKey, is masked on its first frame.
  const [revealSnapshot, setRevealSnapshot] = useState<{ value: string; resetKey: string } | null>(null);
  const show = !!revealSnapshot
    && revealSnapshot.resetKey === props.resetKey
    && revealSnapshot.value === props.value;
  const setShow = (next: boolean) => {
    setRevealSnapshot(next ? { value: props.value, resetKey: props.resetKey } : null);
  };
  // deep37440: same rule as SecretInput — an external value change
  // (parent cleared the password after submit/logout, account
  // switch) re-masks; typing while revealed does not.
  const lastTypedRef = useRef<string | null>(null);
  useEffect(() => {
    setShow(false);
    lastTypedRef.current = props.value;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.resetKey]);
  useEffect(() => {
    if (lastTypedRef.current !== null && props.value !== lastTypedRef.current) {
      setShow(false);
    }
    lastTypedRef.current = props.value;
  }, [props.value]);
  return (
    <label className="field">
      <span>{props.label}</span>
      <div className="password-wrap">
        <input
          className="input"
          type={show ? 'text' : 'password'}
          spellcheck={false}
          autoCapitalize="none"
          autoCorrect="off"
          value={props.value}
          onInput={(e) => {
            const next = (e.currentTarget as HTMLInputElement).value;
            lastTypedRef.current = next;
            if (show) setRevealSnapshot({ value: next, resetKey: props.resetKey });
            props.onInput(next);
          }}
          autoFocus={props.autoFocus}
          autoComplete={props.autoComplete}
          placeholder={props.placeholder}
        />
        <button
          type="button"
          className="eye-btn"
          aria-label={show ? t('txt_hide') : t('txt_reveal')}
          aria-pressed={show}
          onClick={() => setShow(!show)}
        >
          {show ? <EyeOff size={16} /> : <Eye size={16} />}
        </button>
      </div>
    </label>
  );
}

function OfflineModeNotice() {
  const [status, setStatus] = useState<NetworkStatus>(getCurrentNetworkStatus);

  useEffect(() => subscribeNetworkStatus(setStatus), []);

  if (status !== 'offline') return null;

  return (
    <div className="offline-mode-notice" role="alert" aria-live="assertive">
      <div>
        <strong>{t('txt_offline_mode_notice_title')}</strong>
        <div className="offline-shortcut-list">
          <div className="offline-shortcut-row">
            <span className="offline-shortcut-label">{t('txt_offline_mode_notice_windows')}</span>
            <span className="offline-shortcut-value">
              <span className="offline-shortcut-chord"><kbd>Ctrl</kbd><span>+</span><kbd>F5</kbd></span>
            </span>
          </div>
          <div className="offline-shortcut-row">
            <span className="offline-shortcut-label">{t('txt_offline_mode_notice_macos')}</span>
            <span className="offline-shortcut-value">
              <span className="offline-shortcut-chord"><kbd>Command</kbd><span>+</span><kbd>Shift</kbd><span>+</span><kbd>R</kbd></span>
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function AuthViews(props: AuthViewsProps) {
  const loginBusy = props.pendingAction === 'login';
  const passkeyBusy = props.pendingAction === 'passkey';
  const registerBusy = props.pendingAction === 'register';
  const unlockBusy = props.pendingAction === 'unlock';
  const passkeyPasswordPending = !!props.pendingPasskeyPasswordEmail;
  // deep3840: only an explicit false means first-admin setup.
  // Undefined is bootstrap-unknown (fetch failed): show both the
  // setup-key and invite entries instead of hiding the invite path
  // behind a required setup key the instance may not even accept.
  const initialSetup = props.registrationInviteRequired === false;
  const bootstrapUnknown = props.registrationInviteRequired === undefined;

  if (props.mode === 'locked') {
    return (
      <div className="auth-page">
        <StandalonePageFrame title={t('txt_unlock_vault')} titleAccessory={<NetworkStatusBadge />}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              props.onSubmitUnlock();
            }}
          >
            <OfflineModeNotice />
            <p className="muted standalone-muted">{props.emailForLock}</p>
            <input type="text" value={props.emailForLock} autoComplete="username" readOnly hidden tabIndex={-1} aria-hidden="true" />
            <PasswordField
              label={t('txt_master_password')}
              value={props.unlockPassword}
              resetKey="locked"
              autoFocus
              autoComplete="current-password"
              placeholder={props.unlockPlaceholder}
              onInput={props.onChangeUnlock}
            />
            <div className="auth-support-row">
              <span />
              <button
                type="button"
                className="auth-link-btn"
                onClick={props.onShowLockedPasswordHint}
                disabled={unlockBusy || props.unlockPreparing}
              >
                {t('txt_show_password_hint')}
              </button>
            </div>
            {props.unlockPreparing ? (
              <p className="muted standalone-muted">{t('txt_loading')}</p>
            ) : null}
            {props.sessionRefreshError ? (
              <div className="offline-mode-notice" role="alert" aria-live="polite">
                <AlertTriangle size={18} />
                <div>
                  <strong>{props.sessionRefreshError}</strong>
                  <div>
                    <button type="button" className="auth-link-btn" onClick={props.onRetrySessionRefresh}>
                      {t('txt_refresh')}
                    </button>
                  </div>
                </div>
              </div>
            ) : null}
            <button type="submit" className="btn btn-primary full" disabled={unlockBusy || passkeyBusy || props.unlockPreparing || !props.unlockReady} aria-busy={unlockBusy || passkeyBusy || props.unlockPreparing}>
              <Unlock size={16} className="btn-icon" />
              {unlockBusy ? t('txt_unlocking') : props.unlockPreparing ? t('txt_loading') : t('txt_unlock')}
            </button>
            <button
              type="button"
              className="btn btn-secondary full"
              onClick={props.onSubmitPasskeyUnlock}
              disabled={unlockBusy || passkeyBusy || props.unlockPreparing || !props.unlockReady}
            >
              <KeyRound size={16} className="btn-icon" />
              {passkeyBusy ? t('txt_unlocking') : t('txt_unlock_with_passkey')}
            </button>
            <div className="or">{t('txt_or')}</div>
            <button type="button" className="btn btn-secondary full" onClick={props.onLogout} disabled={unlockBusy || passkeyBusy}>
              <LogOut size={16} className="btn-icon" />
              {t('txt_log_out')}
            </button>
          </form>
        </StandalonePageFrame>
      </div>
    );
  }

  if (props.mode === 'register') {
    return (
      <div className="auth-page">
        <StandalonePageFrame title={t('txt_create_account')} titleAccessory={<NetworkStatusBadge />}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const key = initialSetup || bootstrapUnknown ? new FormData(e.currentTarget).get('adminSetupKey') : null;
              const trimmedKey = typeof key === 'string' ? key.trim() : '';
              props.onSubmitRegister(trimmedKey || undefined);
            }}
          >
            <label className="field">
              <span>{t('txt_name')}</span>
              <input
                className="input"
                value={props.registerValues.name}
                autoComplete="name"
                onInput={(e) =>
                  props.onChangeRegister({ ...props.registerValues, name: (e.currentTarget as HTMLInputElement).value })
                }
              />
            </label>
            <label className="field">
              <span>{t('txt_email')}</span>
              <input
                className="input"
                type="email"
                value={props.registerValues.email}
                autoComplete="email"
                onInput={(e) =>
                  props.onChangeRegister({ ...props.registerValues, email: (e.currentTarget as HTMLInputElement).value })
                }
              />
            </label>
            <PasswordField
              label={t('txt_master_password')}
              value={props.registerValues.password}
              resetKey="register"
              autoComplete="new-password"
              onInput={(v) => props.onChangeRegister({ ...props.registerValues, password: v })}
            />
            <PasswordField
              label={t('txt_confirm_master_password')}
              value={props.registerValues.password2}
              resetKey="register-confirm"
              autoComplete="new-password"
              onInput={(v) => props.onChangeRegister({ ...props.registerValues, password2: v })}
            />
            <label className="field">
              <span>{t('txt_password_hint_optional')}</span>
              {/* deep2760: the hint often echoes the master password. */}
              <input
                autoComplete="off"
                spellcheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                className="input"
                maxLength={120}
                value={props.registerValues.passwordHint}
                placeholder={t('txt_password_hint_register_placeholder')}
                onInput={(e) =>
                  props.onChangeRegister({ ...props.registerValues, passwordHint: (e.currentTarget as HTMLInputElement).value })
                }
              />
            </label>
            {initialSetup || bootstrapUnknown ? (
              <label className="field" key="setup">
                <span>ADMIN_SETUP_KEY</span>
                {/* deep3840: setup keys may be long passphrases. */}
                <input className="input" name="adminSetupKey" type="password" autoComplete="off" required={initialSetup} maxLength={1024} />
              </label>
            ) : null}
            {!initialSetup && __BITKEY_ENABLE_INVITES__ ? (
              <label className="field">
                <span>{t('txt_invite_code_required')}</span>
                <input
                  className="input"
                  value={props.registerValues.inviteCode}
                  autoComplete="off"
                  onInput={(e) =>
                    props.onChangeRegister({ ...props.registerValues, inviteCode: (e.currentTarget as HTMLInputElement).value })
                  }
                />
              </label>
            ) : !initialSetup && !bootstrapUnknown ? (
              <label className="field">
                <span>{t('txt_registration_disabled')}</span>
              </label>
            ) : null}
            <button type="submit" className="btn btn-primary full" disabled={registerBusy} aria-busy={registerBusy}>
              <UserPlus size={16} className="btn-icon" />
              {registerBusy ? t('txt_registering') : t('txt_create_account')}
            </button>
            <div className="or">{t('txt_or')}</div>
            <button type="button" className="btn btn-secondary full" onClick={props.onGotoLogin} disabled={registerBusy}>
              <ArrowLeft size={16} className="btn-icon" />
              {t('txt_back_to_login')}
            </button>
          </form>
        </StandalonePageFrame>
      </div>
    );
  }

  return (
    <div className="auth-page">
      <StandalonePageFrame title={t('txt_log_in')} titleAccessory={<NetworkStatusBadge />}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (passkeyPasswordPending) {
              props.onSubmitPasskeyPassword();
              return;
            }
            props.onSubmitLogin();
          }}
        >
          <OfflineModeNotice />
          {passkeyPasswordPending ? (
            <>
              <p className="muted standalone-muted">{props.pendingPasskeyPasswordEmail}</p>
              <input type="text" value={props.pendingPasskeyPasswordEmail || ''} autoComplete="username" readOnly hidden tabIndex={-1} aria-hidden="true" />
              <PasswordField
                label={t('txt_master_password')}
                value={props.passkeyPassword}
                resetKey="passkey-password"
                autoFocus
                autoComplete="current-password"
                placeholder={props.authPlaceholder}
                onInput={props.onChangePasskeyPassword}
              />
              <button type="submit" className="btn btn-primary full" disabled={loginBusy} aria-busy={loginBusy}>
                <Unlock size={16} className="btn-icon" />
                {loginBusy ? t('txt_unlocking') : t('txt_unlock')}
              </button>
              <div className="or">{t('txt_or')}</div>
              <button type="button" className="btn btn-secondary full" onClick={props.onGotoLogin} disabled={loginBusy}>
                <ArrowLeft size={16} className="btn-icon" />
                {t('txt_back_to_login')}
              </button>
            </>
          ) : (
            <>
          <label className="field">
            <span>{t('txt_email')}</span>
            <input
              className="input"
              type={props.relaxedLoginInput ? 'text' : 'email'}
              value={props.loginValues.email}
              autoComplete="username"
              placeholder={props.authPlaceholder}
              autoFocus
              onInput={(e) => props.onChangeLogin({ ...props.loginValues, email: (e.currentTarget as HTMLInputElement).value })}
            />
          </label>
          <PasswordField
            label={t('txt_master_password')}
            value={props.loginValues.password}
            resetKey="login"
            autoComplete="current-password"
            placeholder={props.authPlaceholder}
            onInput={(v) => props.onChangeLogin({ ...props.loginValues, password: v })}
          />
          <label className="field">
            <span>{t('txt_totp_code_optional')}</span>
            <input
              className="input"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={props.loginValues.totpCode || ''}
              onInput={(e) => props.onChangeLogin({ ...props.loginValues, totpCode: (e.currentTarget as HTMLInputElement).value })}
            />
          </label>
          <div className="auth-support-row">
            <span />
            <button
              type="button"
              className="auth-link-btn"
              onClick={props.onTogglePasswordHint}
              disabled={loginBusy || props.loginHintLoading || !props.loginValues.email.trim()}
            >
              {props.loginHintLoading
                ? t('txt_loading_password_hint')
                : t('txt_show_password_hint')}
            </button>
          </div>
          <button type="submit" className="btn btn-primary full" disabled={loginBusy || passkeyBusy} aria-busy={loginBusy || passkeyBusy}>
            <LogIn size={16} className="btn-icon" />
            {loginBusy ? t('txt_logging_in') : t('txt_log_in')}
          </button>
          <button type="button" className="btn btn-secondary full" aria-describedby="passkey-login-help" onClick={props.onSubmitPasskey} disabled={loginBusy || passkeyBusy}>
            <KeyRound size={16} className="btn-icon" />
            {passkeyBusy ? t('txt_logging_in') : t('txt_login_with_passkey')}
          </button>
          <p id="passkey-login-help" className="field-help">{t('txt_two_step_passkeys_help')}</p>
          <div className="or">{t('txt_or')}</div>
          <button type="button" className="btn btn-secondary full" onClick={props.onGotoRegister} disabled={loginBusy || passkeyBusy}>
            <UserPlus size={16} className="btn-icon" />
            {t('txt_create_account')}
          </button>
            </>
          )}
        </form>
      </StandalonePageFrame>
    </div>
  );
}
