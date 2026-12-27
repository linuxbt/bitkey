import { hasPeriodicPattern, isArithmeticProgression } from '../config/known-dummy-secrets';

const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_WINDOW = 1; // current step ±1 (owner decision 2026-12-25, reverted from current-step-only): tolerates small clock drift between authenticator and server

type TotpHash = 'SHA-1' | 'SHA-256' | 'SHA-512';

function normalizeBase32(input: string): string {
  const raw = String(input || '').toUpperCase();
  let out = '';
  for (const char of raw) {
    if (char === ' ' || char === '\t' || char === '\n' || char === '\r' || char === '-') continue;
    out += char;
  }
  while (out.endsWith('=')) {
    out = out.slice(0, -1);
  }
  return out;
}

// deep840: cap secret size (128 bytes decoded) so a hostile stored
// secret cannot make every login decode megabytes.
export const TOTP_MAX_SECRET_BYTES = 128;

function base32Decode(input: string): Uint8Array | null {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  if (String(input || '').length > 1024) return null;
  const normalized = normalizeBase32(input);
  if (!normalized || normalized.length > Math.ceil(TOTP_MAX_SECRET_BYTES * 8 / 5)) return null;

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (const char of normalized) {
    const idx = alphabet.indexOf(char);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((value >> bits) & 0xff);
    }
  }

  return output.length > 0 ? new Uint8Array(output) : null;
}

function parseTotpHash(input: string): TotpHash {
  const normalized = String(input || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (normalized === 'SHA256') return 'SHA-256';
  if (normalized === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

function otpauthParam(query: string, name: string): string | null {
  // Callers may normalize the URI to upper case, so match keys
  // case-insensitively instead of relying on URLSearchParams.
  for (const pair of query.split('&')) {
    const [key, ...rest] = pair.split('=');
    if (key.toUpperCase() === name.toUpperCase()) {
      try {
        return decodeURIComponent(rest.join('='));
      } catch {
        return null;
      }
    }
  }
  return null;
}

// Exported for deep3840: disclosure / same-secret comparison of a
// stored otpauth:// URI-form secret must extract the pure secret
// first instead of normalizing the whole URI into garbage.
export function parseTotpInput(input: string): { secret: string; hash: TotpHash } {
  // Full otpauth:// URIs carry the secret and algorithm parameters; plain
  // base32 secrets and steam:// secrets use the RFC 4226 SHA-1 default.
  // Anchor the match: an unanchored prefix search rescans the rest of the
  // string from every position, which is quadratic on hostile input.
  const match = String(input || '').trim().match(/^otpauth:\/\/[^?]*\?([^#]*)/i);
  if (!match) return { secret: input, hash: 'SHA-1' };
  return {
    secret: otpauthParam(match[1], "secret") || "",
    hash: parseTotpHash(otpauthParam(match[1], 'algorithm') || ''),
  };
}

async function hotp(secret: Uint8Array, counter: number, hash: TotpHash): Promise<string> {
  const counterBytes = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = c & 0xff;
    c = Math.floor(c / 256);
  }

  const key = await crypto.subtle.importKey(
    'raw',
    secret,
    { name: 'HMAC', hash },
    false,
    ['sign']
  );

  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);

  const otp = binary % (10 ** TOTP_DIGITS);
  return otp.toString().padStart(TOTP_DIGITS, '0');
}

function normalizeToken(token: string): string {
  return token.replace(/\s+/g, '');
}

export async function findMatchingTotpCounter(
  secretRaw: string,
  tokenRaw: string,
  nowMs: number = Date.now()
): Promise<number | null> {
  const token = normalizeToken(tokenRaw);
  if (!/^\d{6}$/.test(token)) return null;

  const { secret: uriSecret, hash } = parseTotpInput(secretRaw);
  const secret = base32Decode(uriSecret);
  if (!secret) return null;

  const currentCounter = Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
  let matchedCounter: number | null = null;
  for (let delta = -TOTP_WINDOW; delta <= TOTP_WINDOW; delta++) {
    const candidateCounter = currentCounter + delta;
    const expected = await hotp(secret, candidateCounter, hash);
    // Constant-time comparison: always check all windows, never short-circuit.
    const a = new TextEncoder().encode(expected);
    const b = new TextEncoder().encode(token);
    let diff = a.length ^ b.length;
    for (let i = 0; i < a.length && i < b.length; i++) {
      diff |= a[i] ^ b[i];
    }
    if (diff === 0 && matchedCounter == null) matchedCounter = candidateCounter;
  }
  return matchedCounter;
}

export async function verifyTotpToken(secretRaw: string, tokenRaw: string, nowMs: number = Date.now()): Promise<boolean> {
  return (await findMatchingTotpCounter(secretRaw, tokenRaw, nowMs)) != null;
}

// Enrollment floor: at least 80 bits (10 bytes) of secret material, i.e.
// a 16-character base32 secret. Shorter secrets are brute-forceable
// offline once a single code is observed. This gates *enrollment* only;
// isTotpEnabled/verification stay permissive so an already-enrolled
// legacy secret keeps working for login and disable.
export const TOTP_MIN_SECRET_BYTES = 10;

export function totpSecretByteLength(secretRaw: string | undefined | null): number {
  if (!secretRaw) return 0;
  return base32Decode(parseTotpInput(secretRaw).secret)?.length ?? 0;
}

export function isTotpSecretStrongEnough(secretRaw: string | undefined | null): boolean {
  const length = totpSecretByteLength(secretRaw);
  if (length < TOTP_MIN_SECRET_BYTES || length > TOTP_MAX_SECRET_BYTES) return false;
  // deep43440 H8: byte length is not entropy — a patterned secret
  // (e.g. one base32 character repeated) clears 80 bits of length
  // with almost no guessing cost. Enrollment requires at least 8
  // distinct characters; verification is untouched, so an already
  // enrolled patterned secret keeps working for login/disable.
  const normalized = normalizeBase32(parseTotpInput(secretRaw || '').secret);
  if (new Set(normalized).size < 8) return false;
  // deep49440 F8: a repeated block ("ABCDEFGH" x4) clears the
  // distinct floor with only the block's guessing cost.
  if (hasPeriodicPattern(normalized)) return false;
  // deep55440 H2: a base32 arithmetic progression ("ABCDEFGHIJKLMNOP",
  // indices stepping by a constant, wrapping Z->2 at modulus 32)
  // likewise. Enrollment only; verification above is untouched, so
  // an already-enrolled progression secret keeps working.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const indices = Array.from(normalized, (char) => alphabet.indexOf(char));
  if (indices.every((index) => index >= 0)
    && isArithmeticProgression(indices, alphabet.length)) return false;
  // deep1800: verification only ever computes 6-digit/30s codes, so
  // an otpauth URI declaring other digits/period would enroll a
  // factor the authenticator app and this server disagree on.
  const match = String(secretRaw || '').trim().match(/^otpauth:\/\/[^?]*\?([^#]*)/i);
  if (match) {
    const digits = otpauthParam(match[1], 'digits');
    if (digits !== null && digits.trim() !== String(TOTP_DIGITS)) return false;
    const period = otpauthParam(match[1], 'period');
    if (period !== null && period.trim() !== String(TOTP_STEP_SECONDS)) return false;
  }
  return true;
}

export function isTotpEnabled(secretRaw: string | undefined | null): boolean {
  if (!secretRaw) return false;
  return Boolean(base32Decode(parseTotpInput(secretRaw).secret));
}
