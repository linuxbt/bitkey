/**
 * Shared recovery-passphrase policy. Enforced identically by the browser key
 * generator, the recovery CLI, and the on-disk recovery file, so there is a
 * single source of truth for what counts as an acceptable passphrase.
 *
 * Minimum 16 characters with at least one of each: uppercase, lowercase,
 * digit, and special character. (A common-password ban list is intentionally
 * not enforced here.)
 */
export const RECOVERY_PASSPHRASE_MIN_LENGTH = 16;

/** Returns an error message, or null when the passphrase satisfies the policy. */
export function validateRecoveryPassphrase(passphrase: string): string | null {
  if (typeof passphrase !== 'string') {
    return `Recovery passphrase must be at least ${RECOVERY_PASSPHRASE_MIN_LENGTH} characters`;
  }
  // Leading/trailing whitespace does not count toward the length, and
  // whitespace alone does not satisfy the special-character class.
  const trimmed = passphrase.trim();
  if (trimmed.length < RECOVERY_PASSPHRASE_MIN_LENGTH) {
    return `Recovery passphrase must be at least ${RECOVERY_PASSPHRASE_MIN_LENGTH} characters`;
  }
  if (!/[A-Z]/.test(trimmed)) return 'Recovery passphrase must contain an uppercase letter';
  if (!/[a-z]/.test(trimmed)) return 'Recovery passphrase must contain a lowercase letter';
  if (!/[0-9]/.test(trimmed)) return 'Recovery passphrase must contain a digit';
  if (!/[^A-Za-z0-9\s]/.test(trimmed)) return 'Recovery passphrase must contain a special character';
  return null;
}
