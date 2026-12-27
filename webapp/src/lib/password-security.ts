import type { Cipher } from '@/lib/types';
import { readResponseBytesWithProgress } from './download';

const PWNED_PASSWORDS_RANGE_URL = 'https://api.pwnedpasswords.com/range/';
// deep12240: a padded range response is tens of KiB; cap the streamed
// body at 2 MiB so a hostile or broken endpoint cannot make the tab
// buffer an unbounded response via text().
const MAX_PWNED_RANGE_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_CONCURRENT_BREACH_CHECKS = 5;
const COMMON_PASSWORDS = new Set([
  'password', 'password1', '123456', '12345678', '123456789', 'qwerty', 'abc123', 'letmein', 'welcome', 'iloveyou', 'admin', 'changeme',
]);

export interface PasswordBreachResult {
  count: number | null;
  available: boolean;
}

export interface PasswordSecurityItem {
  cipherId: string;
  exposedCount: number | null;
  reusedCount: number;
  weak: boolean;
}

export interface PasswordSecurityReport {
  eligibleCount: number;
  checkedCount: number;
  exposedCount: number;
  reusedCount: number;
  weakCount: number;
  unavailableCount: number;
  items: PasswordSecurityItem[];
}

type Candidate = {
  cipherId: string;
  name: string;
  hash: string;
  weak: boolean;
};

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function isAbortError(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'name' in error && (error as { name?: string }).name === 'AbortError';
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const error = new Error('The operation was aborted.');
    error.name = 'AbortError';
    throw error;
  }
}

export async function sha1Password(password: string): Promise<string> {
  const input = new TextEncoder().encode(password);
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-1', input)));
}

function parseRangeResponse(text: string, suffix: string): number {
  for (const line of text.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator !== 35) continue;
    if (line.slice(0, separator).toUpperCase() !== suffix) continue;
    const count = Number.parseInt(line.slice(separator + 1), 10);
    return Number.isSafeInteger(count) && count > 0 ? count : 0;
  }
  return 0;
}

export async function checkPasswordHashLeaked(
  hash: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<number> {
  if (!/^[A-F0-9]{40}$/.test(hash)) throw new Error('Password hash is invalid.');
  throwIfAborted(signal);
  const controller = new AbortController();
  const timeout = globalThis.setTimeout(() => controller.abort(), 12_000);
  const onExternalAbort = () => controller.abort();
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) controller.abort();
  try {
    const response = await fetchImpl(`${PWNED_PASSWORDS_RANGE_URL}${hash.slice(0, 5)}`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`Pwned Passwords returned ${response.status}.`);
    const bytes = await readResponseBytesWithProgress(
      response, undefined, MAX_PWNED_RANGE_RESPONSE_BYTES);
    return parseRangeResponse(new TextDecoder().decode(bytes), hash.slice(5));
  } catch (error) {
    // External cancel (leave page / re-scan) must stay distinguishable from timeout/network failures.
    if (signal?.aborted) {
      const abortError = new Error('The operation was aborted.');
      abortError.name = 'AbortError';
      throw abortError;
    }
    if (isAbortError(error)) throw new Error('Pwned Passwords request timed out.');
    throw error;
  } finally {
    globalThis.clearTimeout(timeout);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function checkPasswordLeaked(
  password: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordBreachResult> {
  if (!password) return { count: 0, available: true };
  try {
    return { count: await checkPasswordHashLeaked(await sha1Password(password), fetchImpl, signal), available: true };
  } catch (error) {
    if (isAbortError(error) || signal?.aborted) throw error;
    return { count: null, available: false };
  }
}

function hasSimpleSequence(value: string): boolean {
  const normalized = value.toLowerCase();
  return ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'zyxwvutsrqponmlkjihgfedcba', 'qwertyuiop', 'poiuytrewq']
    .some((sequence) => sequence.includes(normalized) || normalized.includes(sequence.slice(0, 5)));
}

export function isWeakPassword(password: string, username: string = ''): boolean {
  const normalized = password.toLowerCase();
  const compactUsername = username.split('@')[0]?.trim().toLowerCase() || '';
  if (COMMON_PASSWORDS.has(normalized) || password.length < 10) return true;
  if (/^(.)\1+$/.test(password) || hasSimpleSequence(password)) return true;
  if (compactUsername.length >= 3 && normalized.includes(compactUsername)) return true;
  const classes = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length;
  return password.length < 14 && classes < 3;
}

// deep125040: an exactly periodic password ("Abcd123!Abcd123!",
// truncated final repeat included) has only the period's guessing
// cost however long it looks, yet it cleared the length / class /
// variety floors below. Local check, creation gates only: login and
// other verification paths never call these validators, so an
// existing periodic password keeps working. Prefix-function scan
// keeps it linear on a pasted overlong value: the smallest period
// is length - pi[last], and some period <= length/2 exists iff
// that smallest one qualifies.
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

// Master password gate for registration and password changes. Runs entirely in
// the browser so the plaintext password never reaches the server.
export const MASTER_PASSWORD_MIN_LENGTH = 16;
const MASTER_PASSWORD_COMMON_FRAGMENTS = [
  'password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'changeme', 'monkey', 'dragon',
  '123456', '12345678', '111111', '000000', '654321', 'abc123', 'qwerty123', 'a1b2c3', 'zxcvbn', 'asdfgh',
  'football', 'baseball', 'sunshine', 'princess', 'trustno1', 'hunter2', 'master', 'secret',
];

// Export file / ZIP password floor. These passwords protect the whole
// vault against offline guessing, so a short or predictable one defeats
// the export encryption. Length can compensate for character classes
// (a long passphrase is fine); common fragments, sequences and
// low-variety passwords are rejected at any length.
export const EXPORT_PASSWORD_MIN_LENGTH = 12;

export function validateExportPasswordStrength(password: string): string | null {
  const value = String(password || '');
  if (value.length < EXPORT_PASSWORD_MIN_LENGTH) return 'txt_export_password_too_weak';
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(value)).length;
  if (value.length < 16 && classes < 3) return 'txt_export_password_too_weak';
  if (value.length < 20 && classes < 2) return 'txt_export_password_too_weak';
  if (new Set(value).size < 6) return 'txt_export_password_too_weak';
  if (/^(.)\1+$/.test(value) || hasSimpleSequence(value) || hasPeriodicPattern(value)) return 'txt_export_password_too_weak';
  const normalized = value.toLowerCase();
  if (MASTER_PASSWORD_COMMON_FRAGMENTS.some((fragment) => normalized.includes(fragment))) {
    return 'txt_export_password_too_weak';
  }
  return null;
}

export function validateMasterPasswordStrength(password: string, username: string = ''): string | null {
  const value = String(password || '');
  if (value.length < MASTER_PASSWORD_MIN_LENGTH) {
    return 'txt_master_password_too_short';
  }
  if (isWeakPassword(value, username) || hasPeriodicPattern(value)) {
    return 'txt_master_password_too_predictable';
  }
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(value)).length;
  if (classes < 4) {
    return 'txt_master_password_missing_classes';
  }
  const normalized = value.toLowerCase();
  if (MASTER_PASSWORD_COMMON_FRAGMENTS.some(fragment => normalized.includes(fragment))) {
    return 'txt_master_password_common_fragment';
  }
  const uniqueChars = new Set(value).size;
  if (uniqueChars < 8) {
    return 'txt_master_password_low_variety';
  }
  const compactUsername = username.split('@')[0]?.trim().toLowerCase() || '';
  if (compactUsername.length >= 3 && normalized.includes(compactUsername)) {
    return 'txt_master_password_contains_identity';
  }
  return null;
}

// Optional breach check via Pwned Passwords k-anonymity: only the first 5 hex
// characters of the SHA-1 leave the browser. Rejects a known-leaked password.
export async function validateMasterPasswordBreached(
  password: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<string | null> {
  const result = await checkPasswordLeaked(password, fetchImpl, signal);
  if (result.available && (result.count ?? 0) > 0) return 'txt_master_password_breached';
  return null;
}

function isEligibleCipher(cipher: Cipher): boolean {
  // Reprompt items are excluded from password-health reporting
  // (deep360 #21): weak/reused/exposed verdicts and counts would leak
  // properties of a gated password to anyone with the unlocked list,
  // and the breach check would send its hash prefix out, all without
  // the master-password re-entry the item demands.
  return Number(cipher.type) === 1 && Number(cipher.reprompt || 0) !== 1 && !cipher.deletedDate && !(cipher as { deletedAt?: string | null }).deletedAt && !!cipher.login?.decPassword;
}

async function mapWithConcurrency<T, R>(
  values: T[],
  limit: number,
  worker: (value: T) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;
  const run = async () => {
    while (true) {
      throwIfAborted(signal);
      const index = nextIndex;
      nextIndex += 1;
      if (index >= values.length) return;
      results[index] = await worker(values[index]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, values.length) }, run));
  return results;
}

export async function inspectVaultPasswordSecurity(
  ciphers: Cipher[],
  onProgress?: (checked: number, total: number) => void,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordSecurityReport> {
  throwIfAborted(signal);
  const eligible = ciphers.filter(isEligibleCipher);
  const candidates: Candidate[] = await Promise.all(eligible.map(async (cipher) => {
    throwIfAborted(signal);
    const password = String(cipher.login?.decPassword || '');
    const username = String(cipher.login?.decUsername || '');
    return {
      cipherId: cipher.id,
      name: String(cipher.decName || cipher.name || ''),
      hash: await sha1Password(password),
      weak: isWeakPassword(password, username),
    };
  }));
  const candidatesByHash = new Map<string, Candidate[]>();
  for (const candidate of candidates) {
    const group = candidatesByHash.get(candidate.hash) || [];
    group.push(candidate);
    candidatesByHash.set(candidate.hash, group);
  }

  const exposureByHash = new Map<string, PasswordBreachResult>();
  let checked = 0;
  await mapWithConcurrency([...candidatesByHash.keys()], MAX_CONCURRENT_BREACH_CHECKS, async (hash) => {
    throwIfAborted(signal);
    let result: PasswordBreachResult;
    try {
      result = { count: await checkPasswordHashLeaked(hash, fetchImpl, signal), available: true };
    } catch (error) {
      if (isAbortError(error) || signal?.aborted) throw error;
      result = { count: null, available: false };
    }
    exposureByHash.set(hash, result);
    checked += candidatesByHash.get(hash)?.length || 0;
    onProgress?.(Math.min(checked, candidates.length), candidates.length);
    return result;
  }, signal);

  throwIfAborted(signal);

  const items = candidates.map((candidate) => {
    const exposure = exposureByHash.get(candidate.hash) || { count: null, available: false };
    return {
      cipherId: candidate.cipherId,
      exposedCount: exposure.count,
      reusedCount: candidatesByHash.get(candidate.hash)?.length || 1,
      weak: candidate.weak,
    };
  }).filter((item) => item.exposedCount === null || (item.exposedCount || 0) > 0 || item.reusedCount > 1 || item.weak)
    .sort((a, b) => (Number(b.exposedCount || 0) - Number(a.exposedCount || 0)) || (b.reusedCount - a.reusedCount) || Number(b.weak) - Number(a.weak) || a.cipherId.localeCompare(b.cipherId));

  return {
    eligibleCount: candidates.length,
    checkedCount: checked,
    exposedCount: candidates.filter((candidate) => (exposureByHash.get(candidate.hash)?.count || 0) > 0).length,
    reusedCount: candidates.filter((candidate) => (candidatesByHash.get(candidate.hash)?.length || 0) > 1).length,
    weakCount: candidates.filter((candidate) => candidate.weak).length,
    unavailableCount: candidates.filter((candidate) => exposureByHash.get(candidate.hash)?.count === null).length,
    items,
  };
}
