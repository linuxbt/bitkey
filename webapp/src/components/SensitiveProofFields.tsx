import { t } from '@/lib/i18n';
import type { SensitiveProofInput } from '@/lib/api/shared';

/**
 * Master-password + step-up inputs for destructive / protection-removing
 * operations (permanent delete, attachment delete, attachment
 * fileName/key repair, folder deletion, removing item reprompt, Send
 * deletion, Send password/auth change). The server refuses those without fresh proof; the step-up
 * field takes a current TOTP code or the one-time recovery code and is
 * only required when a second factor is enrolled.
 */
export default function SensitiveProofFields(props: {
  value: SensitiveProofInput;
  onChange: (next: SensitiveProofInput) => void;
  disabled?: boolean;
}) {
  return (
    <>
      <label className="field">
        <span>{t('txt_master_password')}</span>
        <input
          className="input"
          type="password"
          autoComplete="current-password"
          disabled={props.disabled}
          value={props.value.masterPassword}
          onInput={(e) => props.onChange({
            ...props.value,
            masterPassword: (e.currentTarget as HTMLInputElement).value,
          })}
        />
      </label>
      <label className="field">
        <span>{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
        <input
          className="input"
          type="password"
          autoComplete="one-time-code"
          disabled={props.disabled}
          value={props.value.stepUpCode}
          onInput={(e) => props.onChange({
            ...props.value,
            stepUpCode: (e.currentTarget as HTMLInputElement).value,
          })}
        />
      </label>
    </>
  );
}

export const EMPTY_SENSITIVE_PROOF: SensitiveProofInput = { masterPassword: '', stepUpCode: '' };
