import { useRef, useState } from 'preact/hooks';
import ConfirmDialog from '@/components/ConfirmDialog';
import { t } from '@/lib/i18n';
import { isCipherRepromptSatisfied, repromptApprovalKey, type RepromptCipherRef } from '@/lib/reprompt';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';

/**
 * Shared master-password reprompt gate (see lib/reprompt for the rule).
 * Approval lives only in this hook's state, so it is dropped when the
 * page unmounts (route change, lock, logout).
 */

export interface RepromptGateOptions {
  emailForReprompt: string;
  onVerifyMasterPassword: (email: string, password: string) => Promise<void>;
  onNotify: (type: 'success' | 'error', text: string) => void;
}

export function useRepromptGate(options: RepromptGateOptions) {
  // deep3600: approvals are keyed by id:revisionDate, so a synced
  // secret rotation never inherits an approval granted on the old one.
  const [approvedCipherKeys, setApprovedCipherKeys] = useState<ReadonlySet<string>>(() => new Set());
  const [pendingApprovalKey, setPendingApprovalKey] = useState<string | null>(null);
  const [repromptPassword, setRepromptPassword] = useState('');
  const [repromptBusy, setRepromptBusy] = useState(false);
  const pendingActionRef = useRef<(() => void) | null>(null);

  /**
   * Returns true when the cipher may be revealed/copied right now. When a
   * reprompt is still outstanding, opens the verification dialog, queues
   * `action` to run only after successful verification, and returns false.
   */
  function ensureReprompt(cipher: RepromptCipherRef, action?: () => void): boolean {
    if (isCipherRepromptSatisfied(cipher, approvedCipherKeys)) return true;
    pendingActionRef.current = action || null;
    setRepromptPassword('');
    setPendingApprovalKey(repromptApprovalKey(cipher));
    return false;
  }

  function cancelReprompt() {
    if (repromptBusy) return;
    pendingActionRef.current = null;
    setPendingApprovalKey(null);
    setRepromptPassword('');
  }

  async function verifyReprompt(): Promise<void> {
    const approvalKey = pendingApprovalKey;
    if (!approvalKey) return;
    if (!repromptPassword) {
      options.onNotify('error', t('txt_master_password_is_required_2'));
      return;
    }
    setRepromptBusy(true);
    // Lock-generation gate: if the vault locked while verification was
    // in flight, the queued reveal/copy action must not run behind the
    // lock screen and no approval may be recorded.
    const generation = getLockGeneration();
    try {
      await options.onVerifyMasterPassword(options.emailForReprompt, repromptPassword);
      if (!isLockGenerationCurrent(generation)) {
        pendingActionRef.current = null;
        setPendingApprovalKey(null);
        setRepromptPassword('');
        return;
      }
      setApprovedCipherKeys((current) => {
        const next = new Set(current);
        next.add(approvalKey);
        return next;
      });
      const action = pendingActionRef.current;
      pendingActionRef.current = null;
      setPendingApprovalKey(null);
      setRepromptPassword('');
      action?.();
    } catch (error) {
      if (!isLockGenerationCurrent(generation)) {
        pendingActionRef.current = null;
        setPendingApprovalKey(null);
        setRepromptPassword('');
        return;
      }
      options.onNotify('error', error instanceof Error ? error.message : t('txt_unlock_failed'));
    } finally {
      setRepromptBusy(false);
    }
  }

  return {
    approvedCipherKeys,
    ensureReprompt,
    isSatisfied: (cipher: RepromptCipherRef | null | undefined) =>
      isCipherRepromptSatisfied(cipher, approvedCipherKeys),
    repromptDialogProps: {
      open: pendingApprovalKey !== null,
      password: repromptPassword,
      busy: repromptBusy,
      onPasswordChange: setRepromptPassword,
      onConfirm: () => void verifyReprompt(),
      onCancel: cancelReprompt,
    },
  };
}

export interface RepromptDialogProps {
  open: boolean;
  password: string;
  busy: boolean;
  onPasswordChange: (value: string) => void;
  onConfirm: () => void;
  onCancel: () => void;
}

export function RepromptDialog(props: RepromptDialogProps) {
  return (
    <ConfirmDialog
      open={props.open}
      title={t('txt_unlock_item')}
      message={t('txt_enter_master_password_to_view_this_item')}
      confirmText={t('txt_unlock')}
      cancelText={t('txt_cancel')}
      showIcon={false}
      confirmDisabled={props.busy}
      cancelDisabled={props.busy}
      onConfirm={props.onConfirm}
      onCancel={props.onCancel}
    >
      <label className="field">
        <span>{t('txt_master_password')}</span>
        <input
          className="input"
          type="password"
          autoComplete="off"
          value={props.password}
          onInput={(e) => props.onPasswordChange((e.currentTarget as HTMLInputElement).value)}
        />
      </label>
    </ConfirmDialog>
  );
}
