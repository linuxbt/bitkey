// deep43440 H2: canonical base64 on write paths. A non-canonical
// spelling (nonzero trailing/padding bits, wrong pad count, mixed
// standard/url alphabets) decodes to the same bytes under lenient
// decoders, so one key/hash/EncString could be stored under several
// spellings and slip past verbatim equality/dedupe checks. Real
// producers always emit the canonical form. Reads are never
// re-judged with these helpers: stored values stay readable.

const STANDARD_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * One base64 segment in canonical form. Accepts the padded standard
 * form and the unpadded form (standard or url alphabet, never mixed)
 * that legacy Bitwarden EncString segments use; rejects nonzero
 * trailing bits and pad counts that do not match the payload.
 */
export function isCanonicalBase64Segment(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0) return false;
  // Manual tail scan (CodeQL js/polynomial-redos): counting the
  // trailing '=' run by hand is linear even on a long run of '='.
  let pad = 0;
  while (pad < value.length && value[value.length - 1 - pad] === '=') pad += 1;
  if (pad > 2) return false;
  const data = pad ? value.slice(0, -pad) : value;
  if (!data || data.includes('=')) return false;
  const hasStandard = /[+/]/.test(data);
  const hasUrl = /[-_]/.test(data);
  if (hasStandard && hasUrl) return false;
  const alphabet = hasUrl ? URL_ALPHABET : STANDARD_ALPHABET;
  for (const char of data) {
    if (!alphabet.includes(char)) return false;
  }
  const remainder = data.length % 4;
  if (remainder === 1) return false;
  if (pad > 0) {
    // Padded form: total length is a multiple of 4 and the pad count
    // is exactly what the final partial group needs.
    if (value.length % 4 !== 0) return false;
    if (remainder === 2 && pad !== 2) return false;
    if (remainder === 3 && pad !== 1) return false;
    if (remainder === 0) return false;
  }
  // Trailing bits of the last data character must be zero.
  const last = alphabet.indexOf(data[data.length - 1]);
  if (remainder === 2 && last % 16 !== 0) return false;
  if (remainder === 3 && last % 4 !== 0) return false;
  return true;
}

/**
 * Canonical standard base64 with exact padding (the form every
 * Bitkey/Bitwarden producer writes for keys and hashes).
 */
export function isCanonicalBase64(value: unknown): value is string {
  return typeof value === 'string'
    && value.length % 4 === 0
    && !/[-_]/.test(value)
    && isCanonicalBase64Segment(value);
}

/**
 * A serialized EncString (`<type>.<segment>[|<segment>...]`) whose
 * every segment is canonical base64. Shape/type rules stay with the
 * existing EncString validators; this only adds canonicality.
 *
 * deep115440 H-L2: type 7 (COSE Encrypt0) is produced only by the
 * current XAES producer, which always writes padded standard
 * base64 — so its segment must be exactly that form. The unpadded
 * and url-alphabet spellings the segment helper tolerates for
 * legacy type 2 segments (official clients historically emitted
 * those) are alternate spellings of a type 7 value and are refused
 * on write; type 2 keeps the legacy tolerance, and stored values
 * echoed back verbatim keep their existing exemptions.
 */
export function isCanonicalEncString(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const dot = value.indexOf('.');
  if (dot <= 0) return false;
  const parts = value.slice(dot + 1).split('|');
  if (value.slice(0, dot) === '7') {
    return parts.length > 0 && parts.every((part) => isCanonicalBase64(part));
  }
  return parts.length > 0 && parts.every((part) => isCanonicalBase64Segment(part));
}

/**
 * deep49440 F7: one unpadded base64url segment in canonical form —
 * url alphabet only (no standard +/, no padding, no whitespace) and
 * zero trailing bits. Token producers (JWT / UVT / passkey UVT)
 * always emit this spelling; accepting padded/standard/non-canonical
 * variants makes one signed token present under several spellings.
 */
export function isCanonicalBase64UrlSegment(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && !value.includes('=')
    && /^[A-Za-z0-9_-]+$/.test(value)
    && isCanonicalBase64Segment(value);
}
