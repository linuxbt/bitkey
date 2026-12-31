// deep43440 H2: canonical base64 on write paths. A non-canonical
// spelling (nonzero trailing/padding bits, wrong pad count, mixed
// standard/url alphabets) decodes to the same bytes under lenient
// decoders, so one key/hash/EncString could be stored under several
// spellings and slip past verbatim equality/dedupe checks. Real
// producers always emit the canonical form. Reads are never
// re-judged with these helpers: stored values stay readable.

// Lookup tables (char code -> sextet, -1 = not in alphabet) so the
// per-character scan is O(1) table reads instead of alphabet.includes
// (O(64) per char) plus slice/includes rescans — canonical checks run
// over every encrypted field of an import chunk on the free-plan CPU
// budget.
function sextetTable(alphabet: string): Int8Array {
  const table = new Int8Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i += 1) table[alphabet.charCodeAt(i)] = i;
  return table;
}
const STANDARD_SEXTETS = sextetTable(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
const URL_SEXTETS = sextetTable(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');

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
  const dataLength = value.length - pad;
  if (dataLength <= 0) return false;
  // One pass: '=' inside the data region, mixed alphabets and
  // non-alphabet characters all reject. '+'/'/' exist only in the
  // standard table, '-'/'_' only in the url table, so a character
  // valid in exactly one table also records which alphabet is in use.
  let hasStandard = false;
  let hasUrl = false;
  let lastSextet = -1;
  for (let i = 0; i < dataLength; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 128) return false;
    const standard = STANDARD_SEXTETS[code];
    const url = URL_SEXTETS[code];
    if (standard < 0 && url < 0) return false;
    if (url < 0) hasStandard = true;
    if (standard < 0) hasUrl = true;
    if (hasStandard && hasUrl) return false;
    lastSextet = hasUrl ? url : standard;
  }
  const remainder = dataLength % 4;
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
  if (remainder === 2 && lastSextet % 16 !== 0) return false;
  if (remainder === 3 && lastSextet % 4 !== 0) return false;
  return true;
}

/**
 * Canonical standard base64 with exact padding (the form every
 * Bitkey/Bitwarden producer writes for keys and hashes).
 */
export function isCanonicalBase64(value: unknown): value is string {
  // '-'/'_' are rejected by the segment scan's alphabet choice only
  // when mixed with standard chars; a pure url-alphabet value would
  // pass it, so exclude the url-only characters explicitly.
  return typeof value === 'string'
    && value.length % 4 === 0
    && !value.includes('-') && !value.includes('_')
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
  if (typeof value !== 'string' || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 128 || URL_SEXTETS[code] < 0) return false;
  }
  return isCanonicalBase64Segment(value);
}
