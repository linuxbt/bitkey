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

export function isLowEntropyServerKey(value: string | undefined | null): boolean {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  return trimmed.length > 0 && new Set(trimmed).size < MIN_SERVER_KEY_DISTINCT_CHARS;
}

/** Name of the first configured server secret that is a known dummy, or null. */
export function knownDummyServerSecretName(env: Env): string | null {
  for (const name of SERVER_SECRET_NAMES) {
    if (isKnownDummySecret(env[name])) return name;
  }
  return null;
}
