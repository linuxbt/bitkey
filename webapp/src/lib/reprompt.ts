/**
 * Master-password reprompt predicate, shared by the vault detail view's
 * water level and every other surface that can reveal or copy a secret
 * (TOTP codes page, password-health page): a cipher with `reprompt === 1`
 * must not reveal/copy until the master password is re-verified for that
 * cipher. Approval is per cipher; approving one never approves another.
 */

export interface RepromptCipherRef {
  id: string;
  reprompt?: number | null;
}

export function cipherRequiresReprompt(
  cipher: { reprompt?: number | null } | null | undefined
): boolean {
  return Number(cipher?.reprompt || 0) === 1;
}

export function isCipherRepromptSatisfied(
  cipher: RepromptCipherRef | null | undefined,
  approvedCipherIds: ReadonlySet<string>
): boolean {
  if (!cipher) return false;
  return !cipherRequiresReprompt(cipher) || approvedCipherIds.has(cipher.id);
}
