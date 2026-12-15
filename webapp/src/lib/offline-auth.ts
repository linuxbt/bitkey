import { sha256 } from '@noble/hashes/sha2.js';
import { deriveLoginHashLocally, unlockVaultKey, type PreloginKdfConfig } from '@/lib/api/auth';
import { base64ToBytes, bytesToBase64, decryptStr, encryptStr, hkdf, parseLegacyBw, requireWebCrypto } from '@/lib/crypto';
import type { Profile, SessionState, TokenSuccess } from '@/lib/types';
import { validateStoredKdfConfig } from '../../../shared/kdf';

// Keep the storage slot so a successful upgrade replaces the old record in one write.
const OFFLINE_UNLOCK_KEY = 'nodewarden.web.offline-unlock.v1';
const OFFLINE_UNLOCK_OPT_IN_KEY = 'bitkey.offline-unlock.enabled';
let writeGeneration = 0;

type VaultKeys = { symEncKey: string; symMacKey: string };
type OfflineProfile = Pick<Profile, 'id' | 'name' | 'role'>;
type UnlockConfig = PreloginKdfConfig & { profileKey: string };
type OfflineRecord = UnlockConfig & (
  | { version: 1; email: string; profile: OfflineProfile }
  | { version: 2; account: string; encryptedProfile: string }
);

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

export function setOfflineUnlockEnabled(email: string, enabled: boolean): void {
  if (enabled && normalizeEmail(email)) {
    if (isOfflineUnlockEnabled(email)) return;
    clearOfflineUnlockRecord();
    localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, accountTag(email));
  } else {
    localStorage.removeItem(OFFLINE_UNLOCK_OPT_IN_KEY);
    clearOfflineUnlockRecord();
  }
}

function offlineProfile(profile: OfflineProfile): OfflineProfile {
  return { id: String(profile.id || ''), name: String(profile.name || ''), role: profile.role === 'admin' ? 'admin' : 'user' };
}

function unlockConfig(input: UnlockConfig): UnlockConfig {
  const { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism } = input;
  if (typeof profileKey !== 'string' || validateStoredKdfConfig(input)) throw new Error('Invalid offline unlock configuration');
  parseLegacyBw(profileKey);
  return { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism };
}

function readRecord(email?: string | null): OfflineRecord | null {
  if (typeof localStorage === 'undefined') return null;
  try {
    const raw = localStorage.getItem(OFFLINE_UNLOCK_KEY);
    if (!raw) return null;
    const consent = localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY);
    const record = JSON.parse(raw) as OfflineRecord;
    const config = unlockConfig(record);
    if (record.version === 2 && record.account === consent && consent?.startsWith('v2.') &&
        typeof record.encryptedProfile === 'string' && record.encryptedProfile.startsWith('7.')) {
      if (email && !matchesAccount(consent, email)) return null;
      return { ...config, version: 2, account: consent, encryptedProfile: record.encryptedProfile };
    }
    if (record.version === 1 && consent && record.email === consent && consent.includes('@') && record.profile) {
      if (email && normalizeEmail(email) !== consent) return null;
      return { ...config, version: 1, email: consent, profile: offlineProfile(record.profile) };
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

async function profileCipher(keys: VaultKeys, account: string, config: UnlockConfig) {
  const { profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism } = config;
  const context = JSON.stringify(['bitkey.offline.profile.v2', account, profileKey, kdfType, kdfIterations, kdfMemory, kdfParallelism]);
  const material = await hkdf(base64ToBytes(keys.symEncKey), base64ToBytes(keys.symMacKey), context, 48);
  return { enc: material.subarray(0, 32), kid: material.subarray(32) };
}

export async function saveOfflineUnlockRecord(args: UnlockConfig & { email: string; profile: Profile }, keys: VaultKeys): Promise<void> {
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
    const { enc, kid } = await profileCipher(keys, account, config);
    const encryptedProfile = await encryptStr(JSON.stringify(profile), enc, kid);
    if (generation !== writeGeneration || consent !== localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) ||
        previous !== localStorage.getItem(OFFLINE_UNLOCK_KEY)) return;
    const record: OfflineRecord = { version: 2, account, ...config, encryptedProfile };
    localStorage.setItem(OFFLINE_UNLOCK_KEY, JSON.stringify(record));
    if (account !== consent) localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, account);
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
  return unlockOfflineVaultWithMasterKey(session, profile, derived.masterKey);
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
  if (record.version === 2) {
    const { enc, kid } = await profileCipher(keys, record.account, record);
    details = offlineProfile(JSON.parse(await decryptStr(record.encryptedProfile, enc, kid)));
  } else {
    details = record.profile;
  }
  if (generation !== writeGeneration || !isOfflineUnlockEnabled(email)) throw new Error('Offline unlock cancelled');
  const unlocked = { ...details, email, key: record.profileKey, privateKey: null };
  if (record.version === 1) await saveOfflineUnlockRecord({ ...record, profile: unlocked }, keys);
  return { session: { email, authMode: session.authMode, ...keys }, profile: unlocked };
}

export function kdfIterationsFromLogin(token: TokenSuccess, fallbackIterations: number): number {
  const value = Number(token.KdfIterations || fallbackIterations || 6);
  return Number.isFinite(value) && value > 0 ? value : 6;
}
