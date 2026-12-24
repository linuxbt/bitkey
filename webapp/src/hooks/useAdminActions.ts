import { useMemo } from 'preact/hooks';
import { createInvite, deleteAllInvites, deleteInvalidInvites, deleteInvite, deleteUser, setUserStatus } from '@/lib/api/admin';
import { deriveLoginHash, stepUpProofFromInput } from '@/lib/api/auth';
import { getLocale, t } from '@/lib/i18n';
import { copyTextToClipboard } from '@/lib/clipboard';
import { getLockGeneration } from '@/lib/lock-generation';
import type { AppConfirmState } from '@/components/AppGlobalOverlays';
import type { AuthedFetch } from '@/lib/api/shared';

type Notify = (type: 'success' | 'error' | 'warning', text: string) => void;

// deep2880: the invite link is revealed only at creation (the list
// shows a masked code), so a failed copy must say plainly that the
// invite exists but its link was not copied and must be deleted and
// recreated. en/zh copy is kept here; other locales get English.
function inviteLinkCopyFailedMessage(): string {
  const locale = getLocale();
  if (locale === 'zh-TW') return '邀請已建立，但連結未能複製（列表中只顯示遮罩碼）。請刪除該邀請後重新建立。';
  if (locale.startsWith('zh')) return '邀请已创建，但链接未能复制（列表中只显示遮罩码）。请删除该邀请后重新创建。';
  return 'Invite created, but the link could not be copied (the list only shows a masked code). Delete this invite and create a new one.';
}

interface UseAdminActionsOptions {
  authedFetch: AuthedFetch;
  email: string;
  defaultKdfIterations: number;
  onNotify: Notify;
  onSetConfirm: (next: AppConfirmState | null) => void;
  refetchUsers: () => Promise<unknown>;
  refetchInvites: () => Promise<unknown>;
  stepUpRequired?: boolean;
}

export default function useAdminActions(options: UseAdminActionsOptions) {
  const {
    authedFetch,
    email,
    defaultKdfIterations,
    onNotify,
    onSetConfirm,
    refetchUsers,
    refetchInvites,
    stepUpRequired,
  } = options;

  async function withMasterPasswordHash(masterPassword: string | undefined): Promise<string> {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const normalizedPassword = String(masterPassword || '');
    if (!normalizedEmail) throw new Error(t('txt_profile_unavailable'));
    if (!normalizedPassword.trim()) throw new Error(t('txt_master_password_is_required'));
    const derived = await deriveLoginHash(normalizedEmail, normalizedPassword, defaultKdfIterations);
    return derived.hash;
  }

  return useMemo(
    () => ({
      refreshAdmin() {
        void Promise.all([refetchUsers(), refetchInvites()]).catch((error) => {
          onNotify('error', error instanceof Error ? error.message : t('txt_load_admin_data_failed'));
        });
      },

      async createInvite(hours: number) {
        // deep3120: validate before the password/step-up prompt.
        if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
          onNotify('error', `${t('txt_invite_validity_hours')}: 1-720`);
          return;
        }
        onSetConfirm({
          title: t('txt_create_timed_invite'),
          message: t('txt_enter_master_password_to_continue'),
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          onConfirm: (masterPassword, stepUpCode) => {
            onSetConfirm(null);
            const lockGeneration = getLockGeneration();
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                const invite = await createInvite(authedFetch, hours, hash, stepUpProofFromInput(stepUpCode));
                // The link is revealed only here; the list shows a
                // masked code. Copy it before refetching, so a slow
                // or failed list refresh cannot lose the only copy
                // or mask that the invite was already created.
                let linkCopied = false;
                if (invite?.inviteLink) {
                  linkCopied = await copyTextToClipboard(invite.inviteLink, { lockGeneration, notify: false });
                }
                await refetchInvites().catch(() => {
                  // The list can be refreshed manually; do not mask
                  // the created/copied state reported below.
                });
                if (!invite?.inviteLink) {
                  onNotify('success', t('txt_invite_created'));
                } else if (linkCopied) {
                  onNotify('success', t('txt_link_copied'));
                } else {
                  onNotify('error', inviteLinkCopyFailedMessage());
                }
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_create_invite_failed'));
              }
            })();
          },
        });
      },

      async toggleUserStatus(userId: string, status: 'active' | 'banned') {
        const nextStatus = status === 'active' ? 'banned' : 'active';
        onSetConfirm({
          title: nextStatus === 'banned' ? t('txt_ban') : t('txt_unban'),
          message: t('txt_enter_master_password_to_continue'),
          danger: nextStatus === 'banned',
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          onConfirm: (masterPassword, stepUpCode) => {
            onSetConfirm(null);
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                await setUserStatus(authedFetch, userId, nextStatus, hash, stepUpProofFromInput(stepUpCode));
                await refetchUsers();
                onNotify('success', t('txt_user_status_updated'));
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_update_user_status_failed'));
              }
            })();
          },
        });
      },

      async deleteInvite(code: string) {
        onSetConfirm({
          title: t('txt_delete_invite'),
          message: `${t('txt_delete_invite_confirm_message')}\n${t('txt_enter_master_password_to_continue')}`,
          danger: true,
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          onConfirm: (masterPassword, stepUpCode) => {
            onSetConfirm(null);
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                await deleteInvite(authedFetch, code, hash, stepUpProofFromInput(stepUpCode));
                await refetchInvites();
                onNotify('success', t('txt_invite_deleted'));
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_delete_invite_failed'));
              }
            })();
          },
        });
      },

      async deleteInvalidInvites() {
        onSetConfirm({
          title: t('txt_delete_invalid_invites'),
          message: `${t('txt_delete_invalid_invites_confirm_message')}\n${t('txt_enter_master_password_to_continue')}`,
          danger: true,
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          onConfirm: (masterPassword, stepUpCode) => {
            onSetConfirm(null);
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                await deleteInvalidInvites(authedFetch, hash, stepUpProofFromInput(stepUpCode));
                await refetchInvites();
                onNotify('success', t('txt_invalid_invites_deleted'));
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_delete_invalid_invites_failed'));
              }
            })();
          },
        });
      },

      async deleteAllInvites() {
        onSetConfirm({
          title: t('txt_delete_all_invites'),
          message: `${t('txt_delete_all_invite_codes_active_inactive')}\n${t('txt_enter_master_password_to_continue')}`,
          danger: true,
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          onConfirm: (masterPassword, stepUpCode) => {
            onSetConfirm(null);
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                await deleteAllInvites(authedFetch, hash, stepUpProofFromInput(stepUpCode));
                await refetchInvites();
                onNotify('success', t('txt_all_invites_deleted'));
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_delete_all_invites_failed'));
              }
            })();
          },
        });
      },

      async deleteUser(userId: string, userEmail?: string) {
        const isSelf = !!userEmail && userEmail.trim().toLowerCase() === String(email || '').trim().toLowerCase();
        onSetConfirm({
          title: t('txt_delete_user'),
          message: isSelf
            ? `${t('txt_delete_own_admin_account_warning')}\n${t('txt_enter_master_password_to_continue')}`
            : `${t('txt_delete_this_user_and_all_user_data')}\n${t('txt_enter_master_password_to_continue')}`,
          danger: true,
          requireMasterPassword: true,
          requireStepUpCode: !!stepUpRequired,
          requireConfirmEmail: isSelf ? String(email || '').trim().toLowerCase() : undefined,
          onConfirm: (masterPassword, stepUpCode, confirmEmail) => {
            onSetConfirm(null);
            void (async () => {
              try {
                const hash = await withMasterPasswordHash(masterPassword);
                await deleteUser(authedFetch, userId, hash, stepUpProofFromInput(stepUpCode), isSelf ? { confirmSelfDelete: true, confirmEmail: String(confirmEmail || '') } : undefined);
                await refetchUsers();
                onNotify('success', t('txt_user_deleted'));
              } catch (error) {
                onNotify('error', error instanceof Error ? error.message : t('txt_delete_user_failed'));
              }
            })();
          },
        });
      },
    }),
    [authedFetch, defaultKdfIterations, email, onNotify, onSetConfirm, refetchInvites, refetchUsers, stepUpRequired]
  );
}
