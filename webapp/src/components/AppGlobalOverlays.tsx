import { useEffect, useMemo, useState } from 'preact/hooks';
import ConfirmDialog from '@/components/ConfirmDialog';
import ToastHost from '@/components/ToastHost';
import { t } from '@/lib/i18n';
import type { ToastMessage } from '@/lib/types';

export interface AppConfirmState {
  title: string;
  message: string;
  danger?: boolean;
  showIcon?: boolean;
  confirmText?: string;
  cancelText?: string;
  hideCancel?: boolean;
  /** When true, dialog shows a master-password field and passes it to onConfirm. */
  requireMasterPassword?: boolean;
  /** When true, dialog also shows a TOTP/recovery-code step-up field. */
  requireStepUpCode?: boolean;
  /** When set, dialog shows an email field that must match this value. */
  requireConfirmEmail?: string;
  /**
   * Only for benign dialogs that are opened from the login/lock screens
   * themselves (password hint). Every other confirm is an authenticated
   * action: it must never render or execute once the vault is locked or
   * logged out, even if its state somehow survives the transition.
   */
  allowWhenLocked?: boolean;
  onConfirm: (masterPassword?: string, stepUpCode?: string, confirmEmail?: string) => void;
  onCancel?: () => void;
}

interface AppGlobalOverlaysProps {
  toasts: ToastMessage[];
  onCloseToast: (id: string) => void;
  confirm: AppConfirmState | null;
  /** True outside the unlocked app phase (login/register/locked). */
  confirmLocked?: boolean;
  onCancelConfirm: () => void;
  pendingTotpOpen: boolean;
  pendingTotpProviderType?: number;
  pendingTotpAvailableProviders?: number[];
  totpCode: string;
  rememberDevice: boolean;
  onTotpCodeChange: (value: string) => void;
  onRememberDeviceChange: (checked: boolean) => void;
  onConfirmTotp: () => void;
  onSelectTotpProvider: (providerType: number) => void;
  onCancelTotp: () => void;
  onUseRecoveryCode: () => void;
  totpSubmitting: boolean;
  disableTotpOpen: boolean;
  disableTotpPassword: string;
  onDisableTotpPasswordChange: (value: string) => void;
  disableTotpStepUpCode: string;
  onDisableTotpStepUpCodeChange: (value: string) => void;
  onConfirmDisableTotp: () => void;
  onCancelDisableTotp: () => void;
  disableTotpSubmitting: boolean;
}

const TWO_FACTOR_PROVIDER_AUTHENTICATOR = 0;
const TWO_FACTOR_PROVIDER_YUBIKEY = 3;
const TWO_FACTOR_PROVIDER_WEBAUTHN = 7;
const TWO_FACTOR_PROVIDER_ORDER = [
  TWO_FACTOR_PROVIDER_WEBAUTHN,
  TWO_FACTOR_PROVIDER_YUBIKEY,
  TWO_FACTOR_PROVIDER_AUTHENTICATOR,
] as const;

function uniqueSupportedProviders(providerTypes: number[] | undefined): number[] {
  const available = new Set(providerTypes || []);
  return TWO_FACTOR_PROVIDER_ORDER.filter((provider) => available.has(provider));
}

function twoFactorProviderLabel(providerType: number): string {
  if (providerType === TWO_FACTOR_PROVIDER_WEBAUTHN) return t('txt_passkey');
  if (providerType === TWO_FACTOR_PROVIDER_YUBIKEY) return t('txt_otp_from_yubikey');
  return t('txt_authenticator_app');
}

export default function AppGlobalOverlays(props: AppGlobalOverlaysProps) {
  const [methodChooserOpen, setMethodChooserOpen] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState('');
  const [confirmStepUpCode, setConfirmStepUpCode] = useState('');
  const [confirmEmail, setConfirmEmail] = useState('');
  const availableProviders = useMemo(
    () => uniqueSupportedProviders(props.pendingTotpAvailableProviders),
    [props.pendingTotpAvailableProviders]
  );
  const alternateProviders = availableProviders.filter((provider) => provider !== props.pendingTotpProviderType);
  const isYubiKeyOtp = props.pendingTotpProviderType === TWO_FACTOR_PROVIDER_YUBIKEY;
  const isWebAuthn = props.pendingTotpProviderType === TWO_FACTOR_PROVIDER_WEBAUTHN;
  // A confirm created while unlocked (e.g. change master password, whose
  // closure captures the entered passwords) must not stay executable on
  // the lock screen after an auto-lock, cross-tab lock or logout.
  const visibleConfirm = props.confirm && (!props.confirmLocked || props.confirm.allowWhenLocked)
    ? props.confirm
    : null;
  const requireMasterPassword = !!visibleConfirm?.requireMasterPassword;
  const requireStepUpCode = !!visibleConfirm?.requireStepUpCode;
  const requireConfirmEmail = visibleConfirm?.requireConfirmEmail;
  const confirmEmailOk = !requireConfirmEmail || confirmEmail.trim().toLowerCase() === requireConfirmEmail;

  useEffect(() => {
    setMethodChooserOpen(false);
  }, [props.pendingTotpOpen, props.pendingTotpProviderType]);

  useEffect(() => {
    setConfirmPassword('');
    setConfirmStepUpCode('');
    setConfirmEmail('');
  }, [visibleConfirm?.title, visibleConfirm?.message, requireMasterPassword, props.confirmLocked]);

  return (
    <>
      <ConfirmDialog
        open={!!visibleConfirm}
        title={visibleConfirm?.title || ''}
        message={visibleConfirm?.message || ''}
        danger={visibleConfirm?.danger}
        showIcon={visibleConfirm?.showIcon}
        confirmText={visibleConfirm?.confirmText}
        cancelText={visibleConfirm?.cancelText}
        hideCancel={visibleConfirm?.hideCancel}
        confirmDisabled={(requireMasterPassword && !confirmPassword.trim()) || !confirmEmailOk}
        onConfirm={() => {
          if (!visibleConfirm) return;
          if (requireMasterPassword && !confirmPassword.trim()) return;
          if (!confirmEmailOk) return;
          visibleConfirm?.onConfirm(
            requireMasterPassword ? confirmPassword : undefined,
            requireStepUpCode ? confirmStepUpCode : undefined,
            requireConfirmEmail ? confirmEmail.trim().toLowerCase() : undefined
          );
          setConfirmPassword('');
          setConfirmStepUpCode('');
          setConfirmEmail('');
        }}
        onCancel={() => {
          setConfirmPassword('');
          setConfirmStepUpCode('');
          setConfirmEmail('');
          (visibleConfirm?.onCancel || props.onCancelConfirm)();
        }}
      >
        {requireMasterPassword && (
          <label className="field">
            <span>{t('txt_master_password')}</span>
            <input
              className="input"
              type="password"
              autoComplete="current-password"
              value={confirmPassword}
              onInput={(e) => setConfirmPassword((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
        )}
        {requireConfirmEmail && (
          <label className="field">
            <span>{t('txt_type_your_email_to_confirm')}</span>
            <input
              className="input"
              type="email"
              autoComplete="off"
              value={confirmEmail}
              onInput={(e) => setConfirmEmail((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
        )}
        {requireStepUpCode && (
          <label className="field">
            <span>{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
            <input
              className="input"
              type="password"
              autoComplete="one-time-code"
              value={confirmStepUpCode}
              onInput={(e) => setConfirmStepUpCode((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
        )}
      </ConfirmDialog>

      <ConfirmDialog
        open={props.pendingTotpOpen}
        title={isYubiKeyOtp ? `${t('txt_two_step_verification')} YubiKey` : isWebAuthn ? (
          <span className="dialog-title-stack">
            <span>{t('txt_two_step_verification')}</span>
            <span>{t('txt_passkey')}</span>
          </span>
        ) : t('txt_two_step_verification')}
        message={isYubiKeyOtp ? t('txt_press_yubikey_to_authenticate') : isWebAuthn ? t('txt_use_passkey_to_complete_two_step_verification') : t('txt_password_is_already_verified')}
        confirmText={t('txt_verify')}
        hideCancel
        closeButton
        showIcon={false}
        confirmDisabled={props.totpSubmitting}
        cancelDisabled={props.totpSubmitting}
        onConfirm={props.onConfirmTotp}
        onCancel={props.onCancelTotp}
        afterActions={(
          <div className="dialog-extra">
            <div className="dialog-divider" />
            {alternateProviders.length > 0 && (
              <div className="two-factor-method-switcher">
                <button
                  type="button"
                  className="btn btn-secondary dialog-btn"
                  disabled={props.totpSubmitting}
                  aria-expanded={methodChooserOpen}
                  onClick={() => setMethodChooserOpen((open) => !open)}
                >
                  {t('txt_select_another_verification_method')}
                </button>
                {methodChooserOpen && (
                  <div className="two-factor-method-list" role="list" aria-label={t('txt_select_two_step_login_method')}>
                    <div className="two-factor-method-label">{t('txt_select_two_step_login_method')}</div>
                    {alternateProviders.map((providerType) => (
                      <button
                        key={providerType}
                        type="button"
                        className="btn btn-secondary two-factor-method-option"
                        disabled={props.totpSubmitting}
                        onClick={() => {
                          setMethodChooserOpen(false);
                          props.onSelectTotpProvider(providerType);
                        }}
                      >
                        {twoFactorProviderLabel(providerType)}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
            <button type="button" className="btn btn-secondary dialog-btn" disabled={props.totpSubmitting} onClick={props.onUseRecoveryCode}>
              {t('txt_use_recovery_code')}
            </button>
          </div>
        )}
      >
        {isWebAuthn ? (
          <p className="muted-inline settings-field-note">{t('txt_touch_your_passkey_when_prompted')}</p>
        ) : (
          <label className="field">
            <span>{isYubiKeyOtp ? t('txt_otp_from_yubikey') : t('txt_totp_code')}</span>
            <input className="input" type={isYubiKeyOtp ? 'password' : 'text'} value={props.totpCode} autoComplete="one-time-code" onInput={(e) => props.onTotpCodeChange((e.currentTarget as HTMLInputElement).value)} />
          </label>
        )}
        <label className="check-line check-line-compact">
          <input type="checkbox" checked={props.rememberDevice} onChange={(e) => props.onRememberDeviceChange((e.currentTarget as HTMLInputElement).checked)} />
          <span>{t('txt_trust_this_device_for_30_days')}</span>
        </label>
      </ConfirmDialog>

      <ConfirmDialog
        open={props.disableTotpOpen}
        title={t('txt_disable_totp')}
        message={t('txt_enter_master_password_to_disable_two_step_verification')}
        confirmText={t('txt_disable_totp')}
        hideCancel
        closeButton
        danger
        showIcon={false}
        confirmDisabled={props.disableTotpSubmitting}
        cancelDisabled={props.disableTotpSubmitting}
        onConfirm={props.onConfirmDisableTotp}
        onCancel={props.onCancelDisableTotp}
      >
        <label className="field">
          <span>{t('txt_master_password')}</span>
          <input className="input" type="password" autoComplete="current-password" value={props.disableTotpPassword} onInput={(e) => props.onDisableTotpPasswordChange((e.currentTarget as HTMLInputElement).value)} />
        </label>
        <label className="field">
          <span>{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
          <input className="input" type="password" autoComplete="one-time-code" value={props.disableTotpStepUpCode} onInput={(e) => props.onDisableTotpStepUpCodeChange((e.currentTarget as HTMLInputElement).value)} />
        </label>
      </ConfirmDialog>

      <ToastHost toasts={props.toasts} onClose={props.onCloseToast} />
    </>
  );
}
