import type { Env, User } from '../types';
import { isBlockedIpLiteral } from './ip-address';

const YUBIKEY_PUBLIC_ID_LENGTH = 12;
const YUBIKEY_MIN_OTP_LENGTH = 32;
const YUBIKEY_MAX_OTP_LENGTH = 48;
const YUBICO_DEFAULT_VALIDATION_URL = 'https://api.yubico.com/wsapi/2.0/verify';
const YUBICO_GET_API_KEY_URL = 'https://upgrade.yubico.com/getapikey/';
const MODHEX_RE = /^[cbdefghijklnrtuv]+$/;
// Outbound-call bounds (deep600 #16): a hung or hostile validation
// endpoint must not stall login or stream an unbounded body into the
// Worker. The verify response is a few key=value lines; the getapikey
// page is small HTML.
export const YUBICO_FETCH_TIMEOUT_MS = 5_000;
// Post-success burn of the OTP on the other mirrors (deep1200) gets a
// shorter budget: it only runs with multiple validation URLs
// configured, and a down mirror must not stall login for the full
// verify timeout.
export const YUBICO_BURN_TIMEOUT_MS = 2_000;
export const YUBICO_VERIFY_MAX_RESPONSE_BYTES = 16 * 1024;
export const YUBICO_GET_API_KEY_MAX_RESPONSE_BYTES = 64 * 1024;

export interface YubicoApiCredentials {
  clientId: string;
  secretKey: string;
}

export function normalizeYubiKeyOtp(input: string): string {
  return String(input || '').replace(/\s+/g, '').toLowerCase();
}

export function yubiKeyPublicIdFromOtp(input: string): string | null {
  const otp = normalizeYubiKeyOtp(input);
  if (otp.length === YUBIKEY_PUBLIC_ID_LENGTH && MODHEX_RE.test(otp)) return otp;
  if (otp.length < YUBIKEY_MIN_OTP_LENGTH || otp.length > YUBIKEY_MAX_OTP_LENGTH) return null;
  if (!MODHEX_RE.test(otp)) return null;
  return otp.slice(0, YUBIKEY_PUBLIC_ID_LENGTH);
}

export function isYubiKeyPublicId(input: string): boolean {
  const value = normalizeYubiKeyOtp(input);
  return value.length === YUBIKEY_PUBLIC_ID_LENGTH && MODHEX_RE.test(value);
}

function isYubiKeyOtp(input: string): boolean {
  const otp = normalizeYubiKeyOtp(input);
  return otp.length >= YUBIKEY_MIN_OTP_LENGTH && otp.length <= YUBIKEY_MAX_OTP_LENGTH && MODHEX_RE.test(otp);
}

export function userYubiKeyPublicIds(user: User): string[] {
  // deep31440: a legacy/corrupt slot that is not a real public id
  // (garbage text, a full OTP, whitespace) must not count as an
  // enrolled factor — it can never match a presented OTP, so
  // counting it both blocks removing the real last factor and
  // reports 2FA enabled where no usable key exists.
  return [
    user.yubikeyKey1,
    user.yubikeyKey2,
    user.yubikeyKey3,
    user.yubikeyKey4,
    user.yubikeyKey5,
  ].map((value) => String(value || '').trim().toLowerCase())
    .filter((value) => isYubiKeyPublicId(value));
}

export function isYubiKeyEnabled(user: User): boolean {
  return userYubiKeyPublicIds(user).length > 0;
}

function randomNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function parseYubicoResponse(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    out[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return out;
}

function base64ToBytes(input: string): Uint8Array {
  const binary = atob(input);
  const out = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) out[index] = binary.charCodeAt(index);
  return out;
}

function bytesToBase64(input: Uint8Array): string {
  let binary = '';
  for (const byte of input) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function hmacSha1Base64(base64Key: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    base64ToBytes(base64Key),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  return bytesToBase64(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message))));
}

function constantTimeStringEquals(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  let diff = aBytes.length ^ bBytes.length;
  for (let index = 0; index < aBytes.length && index < bBytes.length; index += 1) {
    diff |= aBytes[index] ^ bBytes[index];
  }
  return diff === 0;
}

function canonicalQuery(params: URLSearchParams): string {
  return Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('&');
}

// The OTP travels in the request, so a configured validation URL is
// only ever used over HTTPS (deep600 #16): an http:// (or other
// scheme) entry is dropped, never fetched — a plaintext endpoint
// would leak a live OTP and its HMAC to any on-path observer.
// Credential-bearing and fragment-bearing URLs are likewise refused.

export function isNonPublicHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  // deep1680: IP literals go through the shared classifier (same one
  // backup destinations / icon proxy use) instead of a local copy that
  // drifted (it missed e.g. documentation/benchmark/6to4 ranges and
  // accepted malformed dotted quads the shared parser rejects).
  // null = hostname, not an IP literal: allowed here, DNS rebinding
  // remains a known limitation (see audit notes).
  return isBlockedIpLiteral(host) === true;
}
export function parseYubicoValidationUrl(value: string): URL | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || !url.hostname) return null;
  if (url.username || url.password || url.hash) return null;
  // deep1440: a configured validation URL must not point at loopback,
  // private, link-local or otherwise non-public addresses (SSRF via
  // operator config / config injection). Hostnames that merely
  // resolve privately cannot be checked here; IP literals and local
  // names can, and are refused.
  if (isNonPublicHost(url.hostname)) return null;
  return url;
}

// Bound the mirror list: every configured URL is fetched on each
// YubiKey verification, so an unbounded list is an amplification /
// latency knob. Five mirrors is already generous (Yubico ships five).
export const YUBICO_MAX_VALIDATION_URLS = 5;
const YUBICO_MAX_VALIDATION_URL_LENGTH = 2048;

export function validationUrls(env: Env): URL[] {
  const configured = String(env['globalSettings__yubico__validationUrls'] || env.YUBICO_VALIDATION_URLS || '')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  if (configured.length === 0) {
    const fallback = parseYubicoValidationUrl(YUBICO_DEFAULT_VALIDATION_URL);
    return fallback ? [fallback] : [];
  }
  // deep31440: filter (length + parse) and de-duplicate BEFORE the
  // five-mirror cap — slicing first let invalid or duplicate
  // entries eat the budget and drop a usable mirror listed after
  // them. A configured list with nothing usable left fails closed
  // (no mirrors, verification refuses) instead of silently falling
  // back to the default endpoint the operator replaced.
  // De-duplicate: the same endpoint listed twice is one mirror, and
  // the post-success burn below would otherwise see its own mark as
  // a replay and refuse a legitimate login (deep1200).
  const seen = new Set<string>();
  const urls: URL[] = [];
  for (const value of configured) {
    if (value.length > YUBICO_MAX_VALIDATION_URL_LENGTH) continue;
    const url = parseYubicoValidationUrl(value);
    if (!url || seen.has(url.href)) continue;
    seen.add(url.href);
    urls.push(url);
    if (urls.length >= YUBICO_MAX_VALIDATION_URLS) break;
  }
  return urls;
}

// Read a response body with a hard byte cap; null when the cap is
// exceeded (the stream is cancelled, not drained).
async function readCappedText(response: Response, maxBytes: number): Promise<string | null> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!response.body) {
    const text = await response.text();
    return new TextEncoder().encode(text).byteLength <= maxBytes ? text : null;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function yubicoFetchInit(init: RequestInit, timeoutMs: number = YUBICO_FETCH_TIMEOUT_MS): RequestInit {
  return {
    ...init,
    // Never follow a redirect: an https endpoint answering 3xx to a
    // plaintext or foreign host would re-send the OTP there.
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  };
}

export async function requestYubicoApiCredentials(email: string, otpInput: string): Promise<YubicoApiCredentials | null> {
  const otp = normalizeYubiKeyOtp(otpInput);
  if (!isYubiKeyOtp(otp)) return null;

  const body = new URLSearchParams();
  body.set('email', String(email || '').trim().toLowerCase());
  body.set('otp', otp);
  body.set('terms_conditions', 'consented');

  let response: Response;
  try {
    response = await fetch(YUBICO_GET_API_KEY_URL, yubicoFetchInit({
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    }));
  } catch {
    return null;
  }
  if (!response.ok) return null;

  const html = await readCappedText(response, YUBICO_GET_API_KEY_MAX_RESPONSE_BYTES).catch(() => null);
  if (html === null) return null;
  const clientId = /Client ID:<\/th>\s*<td><b>(\d+)<\/b>/i.exec(html)?.[1] || '';
  const secretKey = /Secret key:<\/th>\s*<td><code>([^<]+)<\/code>/i.exec(html)?.[1] || '';
  return clientId ? { clientId, secretKey } : null;
}

type YubicoAttemptResult = 'ok' | 'replayed' | 'bad-otp' | 'fail';

// One signed verify request against one mirror, with a fresh nonce
// per attempt (a nonce reused across mirrors reads as
// REPLAYED_REQUEST on a shared backend). Only a response whose
// signature verifies under the presented secret may report 'ok',
// 'replayed' or 'bad-otp'; anything else (network error, bad
// signature, other status) is 'fail' and the caller may try the
// next mirror. 'bad-otp' therefore proves the mirror recognizes
// the client id and secret — the credential-usability probe below
// relies on exactly that.
async function attemptYubicoVerify(
  baseUrl: URL,
  otp: string,
  clientId: string,
  secretKey: string,
  timeoutMs: number
): Promise<YubicoAttemptResult> {
  try {
    const nonce = randomNonce();
    const params = new URLSearchParams({ id: clientId, nonce, otp });
    params.set('h', await hmacSha1Base64(secretKey, canonicalQuery(params)));
    const url = new URL(baseUrl.toString());
    for (const [key, value] of params.entries()) url.searchParams.set(key, value);
    const response = await fetch(url.toString(), yubicoFetchInit({ method: 'GET' }, timeoutMs));
    if (!response.ok) return 'fail';
    const text = await readCappedText(response, YUBICO_VERIFY_MAX_RESPONSE_BYTES);
    if (text === null) return 'fail';
    const parsed = parseYubicoResponse(text);
    if (parsed.otp !== otp || parsed.nonce !== nonce || !parsed.h) return 'fail';
    if (parsed.status !== 'OK' && parsed.status !== 'REPLAYED_OTP' && parsed.status !== 'BAD_OTP') return 'fail';
    const signedParams = new URLSearchParams();
    for (const [key, value] of Object.entries(parsed)) {
      if (key !== 'h') signedParams.set(key, value);
    }
    if (!constantTimeStringEquals(await hmacSha1Base64(secretKey, canonicalQuery(signedParams)), parsed.h)) {
      return 'fail';
    }
    if (parsed.status === 'OK') return 'ok';
    return parsed.status === 'REPLAYED_OTP' ? 'replayed' : 'bad-otp';
  } catch {
    return 'fail';
  }
}

export async function verifyYubicoOtp(
  env: Env,
  otpInput: string,
  credentials: YubicoApiCredentials | null
): Promise<boolean> {
  const otp = normalizeYubiKeyOtp(otpInput);
  if (!isYubiKeyOtp(otp)) return false;

  const clientId = String(credentials?.clientId || '').trim();
  const secretKey = String(credentials?.secretKey || '').trim();
  if (!clientId || !secretKey) return false;

  // Cross-mirror replay (deep1200): with several validation URLs
  // that do not sync OTP usage instantly, stopping at the first OK
  // left the OTP live on every other mirror, and a replay that hit
  // a mirror which had seen it (REPLAYED_OTP) fell through to one
  // that had not. Now REPLAYED_OTP from any mirror is final, and a
  // success is burned on all other mirrors before returning; a
  // burn that reports REPLAYED_OTP means this presentation was
  // itself a replay via a mirror that missed the original burn,
  // so it is refused too. The default single-URL setup is
  // unchanged: one request, no burn.
  const urls = validationUrls(env);
  for (let index = 0; index < urls.length; index += 1) {
    const result = await attemptYubicoVerify(urls[index], otp, clientId, secretKey, YUBICO_FETCH_TIMEOUT_MS);
    if (result === 'replayed') return false;
    if (result !== 'ok') continue;
    const others = urls.filter((_, otherIndex) => otherIndex !== index);
    if (others.length === 0) return true;
    const burns = await Promise.all(
      others.map((url) => attemptYubicoVerify(url, otp, clientId, secretKey, YUBICO_BURN_TIMEOUT_MS))
    );
    return !burns.includes('replayed');
  }

  return false;
}

// Credential-usability probe for manually entered Yubico client
// credentials, over the exact same validation endpoints/signing as
// verifyYubicoOtp (no new outbound surface, no OTP field added to
// the config flow): present a fabricated, syntactically valid OTP.
// A mirror that recognizes the client id + secret answers BAD_OTP
// with a response signature that verifies under the presented
// secret; a wrong secret yields BAD_SIGNATURE (signed under the
// real secret, so it cannot verify here), an unknown client id
// yields NO_SUCH_CLIENT, and either way the probe fails. Network
// failure also fails — the caller keeps the previous credentials
// rather than storing unproven ones that would break YubiKey login.
export async function verifyYubicoCredentialsUsable(
  env: Env,
  credentials: YubicoApiCredentials | null
): Promise<boolean> {
  const clientId = String(credentials?.clientId || '').trim();
  const secretKey = String(credentials?.secretKey || '').trim();
  if (!clientId || !secretKey) return false;
  const alphabet = 'cbdefghijklnrtuv';
  const probeOtp = Array.from(
    crypto.getRandomValues(new Uint8Array(44)),
    (byte) => alphabet[byte % alphabet.length]
  ).join('');
  for (const url of validationUrls(env)) {
    const result = await attemptYubicoVerify(url, probeOtp, clientId, secretKey, YUBICO_FETCH_TIMEOUT_MS);
    if (result === 'bad-otp' || result === 'ok' || result === 'replayed') return true;
  }
  return false;
}
