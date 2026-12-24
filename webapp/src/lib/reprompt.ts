/**
 * Master-password reprompt predicate, shared by the vault detail view's
 * water level and every other surface that can reveal or copy a secret
 * (TOTP codes page, password-health page): a cipher with `reprompt === 1`
 * must not reveal/copy until the master password is re-verified for that
 * cipher. Approval is per cipher revision (`id:revisionDate`); approving
 * one cipher never approves another, and a sync that rotates the secret
 * (bumping revisionDate) does not inherit the old approval.
 */

export interface RepromptCipherRef {
  id: string;
  reprompt?: number | null;
  revisionDate?: string | null;
}

export function repromptApprovalKey(cipher: RepromptCipherRef): string {
  return `${cipher.id}:${cipher.revisionDate || ''}`;
}

export function cipherRequiresReprompt(
  cipher: { reprompt?: number | null } | null | undefined
): boolean {
  return Number(cipher?.reprompt || 0) === 1;
}

export function isCipherRepromptSatisfied(
  cipher: RepromptCipherRef | null | undefined,
  approvedCipherKeys: ReadonlySet<string>
): boolean {
  if (!cipher) return false;
  return !cipherRequiresReprompt(cipher) || approvedCipherKeys.has(repromptApprovalKey(cipher));
}
