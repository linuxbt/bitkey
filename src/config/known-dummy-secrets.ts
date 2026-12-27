import type { Env } from '../types';

// Fail-closed guard against deploying the public example/dummy values
// from .dev.vars.example (or any obvious placeholder) as production
// secrets. Those values are in the public repository, so a deployment
// using one has a publicly known JWT signing secret / encryption key /
// setup key. Length and format checks alone accept them (the dummies
// were shaped to pass), so match the placeholder shapes explicitly:
// "replace-with-...", "change-me", "local-dev-only" (including base64
// values that decode to it, as the example encryption keys did).
const DUMMY_MARKERS = ['replace-with', 'replace_with', 'change-me', 'change_me', 'changeme', 'local-dev-only', 'example-secret', 'dummy-secret', 'your-secret', 'test-secret', 'placeholder'];

function containsDummyMarker(value: string): boolean {
  const lower = value.toLowerCase();
  if (DUMMY_MARKERS.some((marker) => lower.includes(marker))) return true;
  // Base64-encoded placeholder (e.g. a 32-byte key whose plaintext is a
  // labelled dummy). Only try canonical-looking base64 to avoid noise.
  // deep1080: base64url alphabet too (dummy keys may be url-encoded).
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value) && value.length % 4 !== 1) {
    try {
      const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
        .padEnd(Math.ceil(value.length / 4) * 4, '=');
      const decoded = atob(normalized).toLowerCase();
      if (DUMMY_MARKERS.some((marker) => decoded.includes(marker))) return true;
    } catch {
      // Not decodable base64; the raw-value check above already ran.
    }
  }
  return false;
}

export function isKnownDummySecret(value: string | undefined | null): boolean {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  return trimmed.length > 0 && containsDummyMarker(trimmed);
}

const SERVER_SECRET_NAMES = [
  'JWT_SECRET',
  'ACCOUNT_ENCRYPTION_KEY',
  'BACKUP_SETTINGS_ENCRYPTION_KEY',
  'BACKUP_ENCRYPTION_KEY',
  'ADMIN_SETUP_KEY',
] as const;

// deep25440: canonical shape is not entropy — a constant-byte key
// (Buffer.alloc(32, 9) base64) is a well-formed 32-byte key with
// almost no guessing cost. Same distinct-character floor the
// first-admin setup gate applies (accounts.ts): a random base64 key
// falls below it with negligible probability, so only hand-typed /
// patterned values are caught. Write/encrypt paths refuse such keys;
// decrypt paths still accept them (existing data must stay readable)
// and warn instead.
export const MIN_SERVER_KEY_DISTINCT_CHARS = 8;

// deep49440 F8: distinct-character count is not entropy either — a
// short block repeated to length ("abcd1234" x4, a base32 TOTP
// secret built from one 8-char block) clears the distinct floor
// with only the block's guessing cost. A value whose whole length
// is one period repeated at least three times (truncated final
// repeat allowed) is patterned, however diverse the block looks.
// A random key has such a period with negligible probability.
// deep120240 L2: two repeats are already only the block's guessing
// cost ("ABCDEFGH" x2 as a TOTP secret, a 16-byte block doubled
// into a 32-byte key), so the period may run to half the length.
function hasPeriodicSequence(length: number, equal: (a: number, b: number) => boolean): boolean {
  if (length < 12) return false;
  const maxPeriod = Math.floor(length / 2);
  for (let period = 1; period <= maxPeriod; period += 1) {
    let periodic = true;
    for (let index = period; index < length; index += 1) {
      if (!equal(index, index - period)) { periodic = false; break; }
    }
    if (periodic) return true;
  }
  return false;
}

export function hasPeriodicPattern(value: string | undefined | null): boolean {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  if (hasPeriodicSequence(trimmed.length, (a, b) => trimmed[a] === trimmed[b])) {
    return true;
  }
  // The encoded spelling can hide a byte-level period (a repeating
  // 8-byte block does not repeat in base64 text), so judge the
  // decoded bytes of a canonical base64/base64url/hex value too.
  for (const bytes of decodedSecretRepresentations(trimmed)) {
    const periodic = hasPeriodicSequence(
      bytes.length, (a, b) => bytes[a] === bytes[b]);
    bytes.fill(0);
    if (periodic) return true;
  }
  return false;
}

// deep55440 H2: an arithmetic progression is patterned however
// diverse it looks — "abcdefgh..." (string char codes), bytes
// 0,8,16,... (decoded key material), or base32 indices stepping by
// a constant all clear the distinct/periodic floors with only the
// start+step guessing cost. The whole sequence must step by one
// constant non-zero difference; a single deviation breaks it, so a
// random value matches with negligible probability. Byte/index
// sequences wrap at their modulus (a generator masking to a byte
// wraps); string char codes do not wrap. Write/enroll paths only:
// callers gate sealing/encrypting/setup, never opening/verifying,
// so an already-deployed patterned value stays readable.
export function isArithmeticProgression(
  values: ArrayLike<number>,
  modulus?: number
): boolean {
  if (values.length < 8) return false;
  const normalize = (diff: number): number => modulus
    ? ((diff % modulus) + modulus) % modulus
    : diff;
  const step = normalize(values[1] - values[0]);
  if (step === 0) return false;
  for (let index = 2; index < values.length; index += 1) {
    if (normalize(values[index] - values[index - 1]) !== step) return false;
  }
  return true;
}

// deep127440 A4: one deviating point ("abcdefghijklmnox", a
// base64/hex/byte progression with one index nudged) broke the
// exact check above while adding almost no guessing cost. Server
// keys only (hasArithmeticProgressionPattern below; the TOTP
// enrollment check keeps the exact form): at most one index may
// differ from some non-constant progression. Bounded to 128
// values; longer values keep the exact check. Candidate
// (start, step) pairs come from index pairs among the first
// four values — with at most one deviant, at least one such pair
// is clean — solving the step congruence by brute force over the
// modulus when wrapping applies. Write/enroll paths only, via
// isLowEntropyServerKey; verification/opening never calls it.
export function isNearArithmeticProgression(
  values: ArrayLike<number>,
  modulus?: number
): boolean {
  if (values.length < 8) return false;
  if (values.length > 128) return isArithmeticProgression(values, modulus);
  const normalize = (value: number): number => modulus
    ? ((value % modulus) + modulus) % modulus
    : value;
  const candidates = new Map<string, { start: number; step: number }>();
  const head = Math.min(4, values.length);
  for (let i = 0; i < head; i += 1) {
    for (let j = i + 1; j < head; j += 1) {
      const span = j - i;
      const diff = normalize(values[j] - values[i]);
      const steps: number[] = [];
      if (modulus) {
        for (let step = 0; step < modulus; step += 1) {
          if ((span * step) % modulus === diff) steps.push(step);
        }
      } else if (diff % span === 0) {
        steps.push(diff / span);
      }
      for (const step of steps) {
        if (step === 0) continue;
        const start = normalize(values[i] - i * step);
        candidates.set(`${start}:${step}`, { start, step });
      }
    }
  }
  for (const { start, step } of candidates.values()) {
    let mismatches = 0;
    for (let index = 0; index < values.length; index += 1) {
      if (normalize(values[index]) !== normalize(start + index * step)) {
        mismatches += 1;
        if (mismatches > 1) break;
      }
    }
    if (mismatches <= 1) return true;
  }
  return false;
}

// deep115440 H-L3: the alphabet-index spelling of a progression.
// Stepping through the base64 alphabet crosses Z->a, z->0 and
// 9->+/ (or 9->-_ url), where char codes jump; stepping through
// hex crosses 9->a. Neither the char-code check above nor the
// decoded-bytes check below sees those, yet the value is still
// just start+step. Judge the indices directly: padding stripped,
// every character inside one alphabet (a spelling mixing the
// standard and url alphabets is no encoding at all), indices
// stepping by one constant difference modulo the alphabet size.
// Hex is case-insensitive, as hex spellings are.
const BASE64_STANDARD_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const HEX_ALPHABET = '0123456789abcdef';

// Manual tail scan (CodeQL js/polynomial-redos): stripping the
// trailing '=' run by hand is linear even on a long run of '='.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

function hasAlphabetIndexProgression(value: string): boolean {
  const unpadded = stripTrailingEquals(value);
  if (unpadded.length < 8) return false;
  for (const alphabet of [BASE64_STANDARD_ALPHABET, BASE64_URL_ALPHABET]) {
    const indices = Array.from(unpadded, (char) => alphabet.indexOf(char));
    if (indices.every((index) => index >= 0)
      && isNearArithmeticProgression(indices, alphabet.length)) return true;
  }
  const hexIndices = Array.from(
    unpadded, (char) => HEX_ALPHABET.indexOf(char.toLowerCase()));
  return hexIndices.every((index) => index >= 0)
    && isNearArithmeticProgression(hexIndices, HEX_ALPHABET.length);
}

export function hasArithmeticProgressionPattern(
  value: string | undefined | null
): boolean {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  if (!trimmed) return false;
  const charCodes = Array.from(trimmed, (char) => char.codePointAt(0) ?? 0);
  if (isNearArithmeticProgression(charCodes)) return true;
  if (hasAlphabetIndexProgression(trimmed)) return true;
  // The encoded spelling can hide a byte-level progression (stepped
  // bytes do not step in base64 text), so judge the decoded bytes
  // of a canonical base64/base64url/hex value too.
  for (const bytes of decodedSecretRepresentations(trimmed)) {
    const progression = isNearArithmeticProgression(bytes, 256);
    bytes.fill(0);
    if (progression) return true;
  }
  return false;
}

export function isLowEntropyServerKey(value: string | undefined | null): boolean {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  return trimmed.length > 0
    && (new Set(trimmed).size < MIN_SERVER_KEY_DISTINCT_CHARS
      || hasPeriodicPattern(trimmed)
      || hasArithmeticProgressionPattern(trimmed));
}

// deep49440 F4: the five server secrets must be distinct as bytes,
// not just as spellings — the same 32 bytes written as standard
// base64 in one slot and base64url/hex/raw text in another are one
// key wearing two encodings, and role separation collapses exactly
// as if the strings matched. Representations considered per value:
// its UTF-8 bytes, its hex decoding, and its canonical
// base64/base64url decoding. Only representations of at least 16
// bytes participate, so short values cannot collide by accident.
const MIN_SECRET_REPRESENTATION_BYTES = 16;

function decodedSecretRepresentations(value: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  if (/^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0
    && value.length / 2 >= MIN_SECRET_REPRESENTATION_BYTES) {
    const bytes = new Uint8Array(value.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
    }
    out.push(bytes);
  }
  const unpadded = stripTrailingEquals(value);
  const standard = /^[A-Za-z0-9+/]+$/.test(unpadded);
  const url = /^[A-Za-z0-9_-]+$/.test(unpadded);
  if ((standard || url) && unpadded.length % 4 !== 1) {
    try {
      const binary = atob(unpadded.replace(/-/g, '+').replace(/_/g, '/')
        .padEnd(Math.ceil(unpadded.length / 4) * 4, '='));
      const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
      // Canonical spelling only (zero trailing bits): a lenient
      // decoding of a non-canonical string is not an encoding an
      // operator could have copied the key in.
      const reencoded = stripTrailingEquals(btoa(binary));
      const canonical = standard
        ? reencoded === unpadded
        : reencoded.replace(/\+/g, '-').replace(/\//g, '_') === unpadded;
      if (canonical && bytes.length >= MIN_SECRET_REPRESENTATION_BYTES) {
        out.push(bytes);
      } else {
        bytes.fill(0);
      }
    } catch {
      // Not decodable; the raw/hex representations still apply.
    }
  }
  return out;
}

function secretByteRepresentations(value: string): Uint8Array[] {
  const trimmed = value.trim();
  const representations = decodedSecretRepresentations(trimmed);
  const raw = new TextEncoder().encode(trimmed);
  if (raw.length >= MIN_SECRET_REPRESENTATION_BYTES) representations.push(raw);
  else raw.fill(0);
  return representations;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let index = 0; index < a.length; index += 1) diff |= a[index] ^ b[index];
  return diff === 0;
}

/** True when two configured secrets are the same bytes in any encoding. */
export function serverSecretsShareBytes(
  a: string | undefined | null,
  b: string | undefined | null
): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!a.trim() || !b.trim()) return false;
  const left = secretByteRepresentations(a);
  const right = secretByteRepresentations(b);
  try {
    return left.some((x) => right.some((y) => bytesEqual(x, y)));
  } finally {
    for (const bytes of [...left, ...right]) bytes.fill(0);
  }
}

/** True when any two of the configured secrets share bytes (F4). */
export function anyServerSecretsShareBytes(
  values: Array<string | undefined | null>
): boolean {
  const configured = values.filter(
    (value): value is string => typeof value === 'string' && value.trim().length > 0);
  for (let i = 0; i < configured.length; i += 1) {
    for (let j = i + 1; j < configured.length; j += 1) {
      if (serverSecretsShareBytes(configured[i], configured[j])) return true;
    }
  }
  return false;
}

/** Name of the first configured server secret that is a known dummy, or null. */
export function knownDummyServerSecretName(env: Env): string | null {
  for (const name of SERVER_SECRET_NAMES) {
    if (isKnownDummySecret(env[name])) return name;
  }
  return null;
}
