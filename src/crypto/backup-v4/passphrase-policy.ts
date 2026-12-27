/**
 * Shared recovery-passphrase policy. Enforced identically by the browser key
 * generator, the recovery CLI, and the on-disk recovery file, so there is a
 * single source of truth for what counts as an acceptable passphrase.
 *
 * Minimum 16 characters with at least one of each: uppercase, lowercase,
 * digit, and special character, at least 8 distinct characters, and no
 * exact or near-periodic repeated pattern. (A common-password ban list is
 * intentionally not enforced here.)
 */
export const RECOVERY_PASSPHRASE_MIN_LENGTH = 16;
// deep1320: creation cap; verification accepts up to the higher
// bound below so a legacy overlong passphrase keeps working.
export const RECOVERY_PASSPHRASE_MAX_LENGTH = 1024;
export const RECOVERY_PASSPHRASE_VERIFY_MAX_LENGTH = 4096;

// deep125040: an exactly periodic passphrase ("Abcd123!Abcd123!",
// truncated final repeat included) has only the period's guessing
// cost however long it looks, yet it cleared the length / class
// floors below. Creation only: this policy never runs on the
// verification path, so an existing periodic passphrase keeps
// working. Prefix-function scan keeps it linear: the smallest
// period is length - pi[last], and some period <= length/2 exists
// iff that smallest one qualifies. (Same local check as the Web
// master/export password gates in password-security.ts.)
function hasPeriodicPattern(value: string): boolean {
  if (value.length < 2) return false;
  const pi = new Array<number>(value.length).fill(0);
  for (let i = 1; i < value.length; i += 1) {
    let j = pi[i - 1];
    while (j > 0 && value[i] !== value[j]) j = pi[j - 1];
    if (value[i] === value[j]) j += 1;
    pi[i] = j;
  }
  return value.length - pi[value.length - 1] <= value.length / 2;
}

// deep127440 A4: one changed character ("Abcd123!Abcd124!") broke
// the exact-period check while adding almost no guessing cost.
// Creation only, like the exact check: a value within one
// position of a period-<=length/2 repeat is still a repeated
// pattern. Bounded to 128 chars (the scan is O(n^2) in period);
// longer passphrases keep the exact check above and their length
// carries the entropy. Verification never calls this policy.
function hasNearPeriodicPattern(value: string): boolean {
  if (value.length < 4 || value.length > 128) return false;
  for (let period = 1; period <= value.length / 2; period += 1) {
    let mismatches = 0;
    for (let i = period; i < value.length; i += 1) {
      if (value[i] !== value[i - period]) {
        mismatches += 1;
        if (mismatches > 1) break;
      }
    }
    if (mismatches <= 1) return true;
  }
  return false;
}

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
  if (hasPeriodicPattern(trimmed) || hasNearPeriodicPattern(trimmed)) {
    return 'Recovery passphrase must not be a repeated pattern';
  }
  // deep127440 A4: length + classes alone cleared a passphrase
  // built from a handful of distinct characters ("Aaa1!aaa..."
  // shapes); the master-password gate already floors distinct
  // characters at 8. Creation only, as above.
  if (new Set(Array.from(trimmed)).size < 8) {
    return 'Recovery passphrase must contain at least 8 distinct characters';
  }
  if (!/[A-Z]/.test(trimmed)) return 'Recovery passphrase must contain an uppercase letter';
  if (!/[a-z]/.test(trimmed)) return 'Recovery passphrase must contain a lowercase letter';
  if (!/[0-9]/.test(trimmed)) return 'Recovery passphrase must contain a digit';
  if (!/[^A-Za-z0-9\s]/.test(trimmed)) return 'Recovery passphrase must contain a special character';
  return null;
}
