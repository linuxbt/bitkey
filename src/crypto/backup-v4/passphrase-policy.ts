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
// deep1320: creation cap; verification accepts up to the higher
// bound below so a legacy overlong passphrase keeps working.
export const RECOVERY_PASSPHRASE_MAX_LENGTH = 1024;
export const RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH = 4096;

/** Returns an error message, or null when the passphrase satisfies the policy. */
export function validateRecoveryPassphrase(passphrase: string): string | null {
  if (typeof passphrase !== 'string') {
    return `Recovery passphrase must be at least ${RECOVERY_PASSPHRASE_MIN_LENGTH} characters`;
  }
  // deep1200: reject leading/trailing whitespace at creation time —
  // it is almost always a paste/typing accident, and the exact
  // bytes (spaces included) are what later verification derives
  // from, so a stray space silently becomes part of the secret.
  // This policy runs only when a recovery file is created;
  // verification never calls it, so existing passphrases that do
  // carry edge whitespace keep working byte-for-byte.
  if (passphrase !== passphrase.trim()) {
    return 'Recovery passphrase must not start or end with whitespace';
  }
  const trimmed = passphrase.trim();
  if (trimmed.length > RECOVERY_PASSPHRASE_MAX_LENGTH) {
    return `Recovery passphrase must be at most ${RECOVERY_PASSPHRASE_MAX_LENGTH} characters`;
  }
  if (trimmed.length < RECOVERY_PASSPHRASE_MIN_LENGTH) {
    return `Recovery passphrase must be at least ${RECOVERY_PASSPHRASE_MIN_LENGTH} characters`;
  }
  if (!/[A-Z]/.test(trimmed)) return 'Recovery passphrase must contain an uppercase letter';
  if (!/[a-z]/.test(trimmed)) return 'Recovery passphrase must contain a lowercase letter';
  if (!/[0-9]/.test(trimmed)) return 'Recovery passphrase must contain a digit';
  if (!/[^A-Za-z0-9\s]/.test(trimmed)) return 'Recovery passphrase must contain a special character';
  return null;
}
