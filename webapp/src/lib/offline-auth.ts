import { sha256 } from '@noble/hashes/sha2.js';
import { deriveLoginHashLocally, unlockVaultKey, type PreloginKdfConfig } from '@/lib/api/auth';
import { base64ToBytes, bytesToBase64, decryptStr, encryptStr, hkdf, parseLegacyBw, requireWebCrypto } from '@/lib/crypto';
import type { Profile, SessionState, TokenSuccess } from '@/lib/types';
import { validateKdfConfig } from '../../../shared/kdf';

// Keep the storage slot so a successful upgrade replaces the old record in one write.
const OFFLINE_UNLOCK_KEY = 'nodewarden.web.offline-unlock.v1';
export const OFFLINE_UNLOCK_OPT_IN_KEY = 'bitkey.offline-unlock.enabled';
const OFFLINE_UNLOCK_EXPIRED_KEY = 'bitkey.offline-unlock.expired';
// Offline unlock material must not live forever: a stolen browser profile
// (or a master-password change on another device) would otherwise keep
// working offline indefinitely. Records expire 30 days after the last
// online sign-in that saved them; after that an online sign-in is required
// before offline unlock works again.
export const OFFLINE_UNLOCK_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
let writeGeneration = 0;

type VaultKeys = { symEncKey: string; symMacKey: string };
type OfflineProfile = Pick<Profile, 'id' | 'name' | 'role'>;
type UnlockConfig = PreloginKdfConfig & { profileKey: string };
// expiryBinding marks records whose expiresAt is also inside the
// encrypted profile and bound into the profile-cipher context
// (deep360 #18). Records without it (legacy v1 plaintext profiles and
// pre-binding v2 records) carry only a locally editable outer
// expiresAt/savedAt, so editing that one number would renew offline
// unlock forever; they are discarded and an online sign-in is required.
type OfflineRecord = UnlockConfig & {
  version: 2;
  account: string;
  encryptedProfile: string;
  expiresAt: number;
  expiryBinding: 1;
};

function offlineUnlockExpiresAt(now = Date.now()): number {
  // Bucket to a UTC day boundary so the stored value does not reveal the
  // exact sign-in time.
  const dayMs = 24 * 60 * 60 * 1000;
  return Math.ceil((now + OFFLINE_UNLOCK_MAX_AGE_MS) / dayMs) * dayMs;
}

function isOfflineRecordExpired(expiresAt: unknown, now = Date.now()): boolean {
  // Missing/invalid expiry (records saved before expiry existed) and
  // implausibly far-future values (tampered) both count as expired.
  return typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) ||
    expiresAt <= now || expiresAt > now + OFFLINE_UNLOCK_MAX_AGE_MS + 24 * 60 * 60 * 1000;
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

// A per-device matching tag, not a credential or a guarantee of anonymity.
function accountTag(email: string, salt = bytesToBase64(requireWebCrypto().getRandomValues(new Uint8Array(16)))): string {
  const digest = sha256(new TextEncoder().encode(`bitkey.offline.v2:${salt}:${normalizeEmail(email)}`));
  return `v2.${salt}.${bytesToBase64(digest)}`;
}

function matchesAccount(value: string | null, email: string): boolean {
  if (!value || !normalizeEmail(email)) return false;
  if (value.includes('@')) return value === normalizeEmail(email);
  const salt = value.split('.')[1];
  return !!salt && value === accountTag(email, salt);
}

export function isOfflineUnlockEnabled(email: string): boolean {
  try { return matchesAccount(localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY), email); } catch { return false; }
}

// deep55440 F1: returns the effective opt-in state after the
// attempt. Blocked storage must neither throw out of the Settings
// toggle nor leave the checkbox claiming a state that was never
// persisted; the caller renders the returned value.
export function setOfflineUnlockEnabled(email: string, enabled: boolean): boolean {
  if (enabled && normalizeEmail(email)) {
    if (isOfflineUnlockEnabled(email)) return true;
    clearOfflineUnlockRecord();
    try {
      localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, accountTag(email));
    } catch {
      return false;
    }
    return isOfflineUnlockEnabled(email);
  }
  try { localStorage.removeItem(OFFLINE_UNLOCK_OPT_IN_KEY); } catch { /* record clear below still runs */ }
  try { localStorage.removeItem(OFFLINE_UNLOCK_EXPIRED_KEY); } catch { /* ignore */ }
  clearOfflineUnlockRecord();
  return isOfflineUnlockEnabled(email);
}

function offlineProfile(profile: OfflineProfile): OfflineProfile {
  return { id: String(profile.id || ''), name: String(profile.name || ''), role: profile.role === 'admin' ? 'admin' : 'user' };
}

function unlockConfig(input: UnlockConfig): UnlockConfig {
  const { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism } = input;
  if (typeof profileKey !== 'string' || validateKdfConfig(input)) throw new Error('Invalid offline unlock configuration');
  parseLegacyBw(profileKey);
  return { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism };
}

function markOfflineUnlockExpired(consent: string | null, email?: string | null): void {
  try {
    const tag = consent?.startsWith('v2.') ? consent : email ? accountTag(email) : null;
    if (tag) localStorage.setItem(OFFLINE_UNLOCK_EXPIRED_KEY, tag);
  } catch {
    // The marker only drives the "sign in online" hint; expiry itself is
    // enforced by deleting the record.
  }
}

export function hasOfflineUnlockExpired(email: string): boolean {
  try {
    return matchesAccount(localStorage.getItem(OFFLINE_UNLOCK_EXPIRED_KEY), email);
  } catch {
    return false;
  }
}

function readRecord(email?: string | null): OfflineRecord | null {
  if (typeof localStorage === 'undefined') return null;
  let consent: string | null = null;
  try {
    const raw = localStorage.getItem(OFFLINE_UNLOCK_KEY);
    if (!raw) return null;
    consent = localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY);
    const record = JSON.parse(raw) as Partial<Omit<OfflineRecord, 'version'>> & { version?: number; savedAt?: unknown };
    const config = unlockConfig(record as UnlockConfig);
    if (record.version === 2 && record.expiryBinding === 1 && record.account === consent && consent?.startsWith('v2.') &&
        typeof record.encryptedProfile === 'string' && record.encryptedProfile.startsWith('7.')) {
      if (email && !matchesAccount(consent, email)) return null;
      if (isOfflineRecordExpired(record.expiresAt)) {
        clearOfflineUnlockRecord();
        markOfflineUnlockExpired(consent, email);
        return null;
      }
      return { ...config, version: 2, account: consent, encryptedProfile: record.encryptedProfile, expiresAt: record.expiresAt as number, expiryBinding: 1 };
    }
    // Unbound legacy record (v1, or v2 saved before the expiry binding):
    // its expiry is only a locally editable number, so it cannot be
    // trusted for another offline window. Discard it and surface the
    // "sign in online" hint; the next online sign-in re-saves a bound
    // record if offline unlock is still opted in.
    if (consent && (record.version === 1 || record.version === 2)) {
      clearOfflineUnlockRecord();
      markOfflineUnlockExpired(consent, email);
      return null;
    }
  } catch {
    // Unreadable or invalid data must never enable offline unlock.
  }
  clearOfflineUnlockRecord();
  return null;
}

export function hasOfflineUnlockRecord(email?: string | null): boolean {
  return !!readRecord(email);
}

export function getOfflineUnlockKdfIterations(email?: string | null): number | null {
  return readRecord(email)?.kdfIterations ?? null;
}

export function getOfflineUnlockKdfConfig(email: string): PreloginKdfConfig | null {
  const record = readRecord(email);
  if (!record || !normalizeEmail(email)) return null;
  const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = record;
  return { kdfType, kdfIterations, kdfMemory, kdfParallelism };
}

// deep43440 H10: callback form so the derived material (and the
// decoded vault keys) are wiped in finally; returning subarray
// views of `material` left the whole buffer alive with no owner
// responsible for wiping it. keys.symEncKey/symMacKey strings are
// caller-owned session state and are not touched.
async function withProfileCipher<T>(
  keys: VaultKeys, account: string, config: UnlockConfig, expiresAt: number,
  use: (cipher: { enc: Uint8Array; kid: Uint8Array }) => Promise<T>
): Promise<T> {
  const { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism } = config;
  const context = JSON.stringify(['bitkey.offline.profile.v2', account, profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism, expiresAt]);
  const encKey = base64ToBytes(keys.symEncKey);
  const macKey = base64ToBytes(keys.symMacKey);
  let material: Uint8Array | null = null;
  try {
    // deep840: exact key material lengths (32-byte enc key, 16-byte kid).
    if (encKey.length !== 32 || macKey.length !== 16) throw new Error('Invalid offline unlock key material');
    material = await hkdf(encKey, macKey, context, 48);
    return await use({ enc: material.subarray(0, 32), kid: material.subarray(32) });
  } finally {
    encKey.fill(0);
    macKey.fill(0);
    material?.fill(0);
  }
}

export async function saveOfflineUnlockRecord(args: UnlockConfig & { email: string; profile: Profile; expiresAt?: number }, keys: VaultKeys): Promise<void> {
  if (typeof localStorage === 'undefined') return;
  const generation = ++writeGeneration;
  try {
    const consent = localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY);
    if (!consent || !matchesAccount(consent, args.email) || normalizeEmail(args.profile.email) !== normalizeEmail(args.email)) {
      clearOfflineUnlockRecord();
      return;
    }
    const previous = localStorage.getItem(OFFLINE_UNLOCK_KEY);
    const config = unlockConfig(args);
    const account = consent.includes('@') ? accountTag(args.email) : consent;
    const profile = offlineProfile(args.profile);
    const expiresAt = args.expiresAt ?? offlineUnlockExpiresAt();
    // The expiry lives inside the encrypted profile as well as in the
    // cipher context: editing the outer expiresAt alone then fails
    // decryption / the equality check at unlock instead of renewing.
    const encryptedProfile = await withProfileCipher(keys, account, config, expiresAt,
      ({ enc, kid }) => encryptStr(JSON.stringify({ ...profile, expiresAt }), enc, kid));
    if (generation !== writeGeneration || consent !== localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) ||
        previous !== localStorage.getItem(OFFLINE_UNLOCK_KEY)) return;
    const record: OfflineRecord = { version: 2, account, ...config, encryptedProfile, expiresAt, expiryBinding: 1 };
    localStorage.setItem(OFFLINE_UNLOCK_KEY, JSON.stringify(record));
    try { localStorage.removeItem(OFFLINE_UNLOCK_EXPIRED_KEY); } catch { /* ignore */ }
    // deep127440 batchB: upgrade a legacy plaintext-email consent
    // to the account tag only if it is still the consent we read —
    // another tab opting out (or opting in as a different account)
    // in between must not be overwritten back to enabled.
    if (account !== consent && localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) === consent) {
      localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, account);
    }
    // Write-then-reread: if consent no longer matches the account
    // this record was saved for (opt-out / account switch raced
    // the write), the record must not survive on its own — drop
    // it and leave the newer consent value untouched.
    if (localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) !== account) {
      try { localStorage.removeItem(OFFLINE_UNLOCK_KEY); } catch { /* ignore */ }
    }
  } catch {
    // Offline caching is optional. Never fall back to a plaintext profile.
    if (generation === writeGeneration) clearOfflineUnlockRecord();
  }
}

export function clearOfflineUnlockRecord(): void {
  writeGeneration++;
  try {
    localStorage.removeItem(OFFLINE_UNLOCK_KEY);
  } catch {
    // Ignore storage failures during logout cleanup.
  }
}

export async function unlockOfflineVault(
  session: SessionState,
  profile: Profile | null,
  password: string
): Promise<{ session: SessionState; profile: Profile }> {
  const kdf = getOfflineUnlockKdfConfig(session.email);
  if (!kdf) throw new Error('Offline unlock is not available on this device.');
  const derived = await deriveLoginHashLocally(session.email, password, kdf);
  try {
    return await unlockOfflineVaultWithMasterKey(session, profile, derived.masterKey);
  } finally {
    // deep43440 H10: derived here, never handed out.
    derived.masterKey.fill(0);
  }
}

export async function unlockOfflineVaultWithMasterKey(
  session: SessionState,
  profile: Profile | null,
  masterKey: Uint8Array
): Promise<{ session: SessionState; profile: Profile }> {
  const email = normalizeEmail(session.email);
  const record = readRecord(email);
  if (!email || !record || (profile && normalizeEmail(profile.email) !== email)) {
    throw new Error('Offline unlock is not available on this device.');
  }
  const generation = writeGeneration;
  const keys = await unlockVaultKey(record.profileKey, masterKey);
  let details: OfflineProfile;
  try {
    const parsed = JSON.parse(await withProfileCipher(keys, record.account, record, record.expiresAt,
      ({ enc, kid }) => decryptStr(record.encryptedProfile, enc, kid))) as OfflineProfile & { expiresAt?: unknown };
    // The bound expiry must match the outer one exactly and still be
    // inside the window: a tampered outer expiresAt (the renewal
    // attack) fails here even if it stays under the plausibility cap.
    if (parsed.expiresAt !== record.expiresAt || isOfflineRecordExpired(parsed.expiresAt)) {
      throw new Error('Offline unlock record expired');
    }
    details = offlineProfile(parsed);
  } catch (error) {
    // A record that decrypts under the vault key but fails the expiry
    // binding was tampered with or predates the binding: drop it so it
    // cannot be retried with different outer values, and require an
    // online sign-in. A wrong master password fails earlier, inside
    // unlockVaultKey, and leaves the record intact.
    clearOfflineUnlockRecord();
    try { markOfflineUnlockExpired(localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY), email); } catch { /* hint only */ }
    throw error;
  }
  if (generation !== writeGeneration || !isOfflineUnlockEnabled(email)) throw new Error('Offline unlock cancelled');
  const unlocked = { ...details, email, key: record.profileKey, privateKey: null };
  return { session: { email, authMode: session.authMode, ...keys }, profile: unlocked };
}

export function kdfIterationsFromLogin(token: TokenSuccess, fallbackIterations: number): number {
  const value = Number(token.KdfIterations || fallbackIterations || 6);
  return Number.isFinite(value) && value > 0 ? value : 6;
}
