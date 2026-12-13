import { deriveLoginHashLocally, unlockVaultKey, type PreloginKdfConfig } from '@/lib/api/auth';
import type { Profile, SessionState, TokenSuccess } from '@/lib/types';
import { validateKdfConfig } from '../../../shared/kdf';

const OFFLINE_UNLOCK_KEY = 'nodewarden.web.offline-unlock.v1';
const OFFLINE_UNLOCK_OPT_IN_KEY = 'bitkey.offline-unlock.enabled';

export function isOfflineUnlockEnabled(email: string): boolean {
  try { return localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) === normalizeEmail(email); } catch { return false; }
}

export function setOfflineUnlockEnabled(email: string, enabled: boolean): void {
  if (enabled && normalizeEmail(email)) localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, normalizeEmail(email));
  else { localStorage.removeItem(OFFLINE_UNLOCK_OPT_IN_KEY); clearOfflineUnlockRecord(); }
}

interface OfflineUnlockRecord extends PreloginKdfConfig {
  version: 1;
  email: string;
  profile: Profile;
  // This is the server-issued encrypted profile Key, not the master key or password.
  profileKey: string;
  savedAt: number;
}

function normalizeEmail(email: string | null | undefined): string {
  return String(email || '').trim().toLowerCase();
}

function stripOfflineProfile(profile: Profile): Profile {
  return {
    id: String(profile.id || ''),
    email: normalizeEmail(profile.email),
    name: String(profile.name || ''),
    role: profile.role === 'admin' ? 'admin' : 'user',
    key: '',
    privateKey: null,
  };
}

function parseRecord(raw: string | null): OfflineUnlockRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<OfflineUnlockRecord>;
    const email = normalizeEmail(parsed.email);
    const profileKey = String(parsed.profileKey || '').trim();
    const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = parsed;
    if (parsed.version !== 1 || !email || !profileKey || kdfType === undefined || kdfIterations === undefined ||
        kdfMemory === undefined || kdfParallelism === undefined ||
        validateKdfConfig({ kdfType, kdfIterations, kdfMemory, kdfParallelism })) return null;
    const profile = parsed.profile && typeof parsed.profile === 'object'
      ? stripOfflineProfile(parsed.profile as Profile)
      : {
          id: '',
          email,
          name: email,
          key: '',
          privateKey: null,
          role: 'user' as const,
        };
    return {
      version: 1,
      email,
      profile,
      profileKey,
      kdfIterations,
      kdfType,
      kdfMemory,
      kdfParallelism,
      savedAt: Number(parsed.savedAt || 0) || 0,
    };
  } catch {
    return null;
  }
}

function readRecord(): OfflineUnlockRecord | null {
  if (typeof localStorage === 'undefined') return null;
  const record = parseRecord(localStorage.getItem(OFFLINE_UNLOCK_KEY));
  if (record && !isOfflineUnlockEnabled(record.email)) { clearOfflineUnlockRecord(); return null; }
  return record;
}

export function hasOfflineUnlockRecord(email?: string | null): boolean {
  const record = readRecord();
  if (!record) return false;
  const normalized = normalizeEmail(email);
  return !normalized || record.email === normalized;
}

export function getOfflineUnlockKdfIterations(email?: string | null): number | null {
  const record = readRecord();
  if (!record) return null;
  const normalized = normalizeEmail(email);
  if (normalized && record.email !== normalized) return null;
  return record.kdfIterations;
}

export function getOfflineUnlockKdfConfig(email: string): PreloginKdfConfig | null {
  const record = readRecord();
  if (!record || record.email !== normalizeEmail(email)) return null;
  const { kdfType, kdfIterations, kdfMemory, kdfParallelism } = record;
  return { kdfType, kdfIterations, kdfMemory, kdfParallelism };
}

export function loadOfflineProfileSnapshot(email?: string | null): Profile | null {
  const record = readRecord();
  if (!record) return null;
  const normalized = normalizeEmail(email);
  if (normalized && record.email !== normalized) return null;
  return stripOfflineProfile(record.profile);
}

export function saveOfflineUnlockRecord(args: PreloginKdfConfig & {
  email: string;
  profile: Profile;
  profileKey: string;
}): void {
  if (typeof localStorage === 'undefined') return;
  const email = normalizeEmail(args.email || args.profile.email);
  if (!isOfflineUnlockEnabled(email)) { clearOfflineUnlockRecord(); return; }
  const profileKey = String(args.profileKey || '').trim();
  if (!email || !profileKey || validateKdfConfig(args)) { clearOfflineUnlockRecord(); return; }
  const record: OfflineUnlockRecord = {
    version: 1,
    email,
    profile: stripOfflineProfile({ ...args.profile, email }),
    profileKey,
    kdfIterations: args.kdfIterations,
    kdfType: args.kdfType,
    kdfMemory: args.kdfMemory,
    kdfParallelism: args.kdfParallelism,
    savedAt: Date.now(),
  };
  localStorage.setItem(OFFLINE_UNLOCK_KEY, JSON.stringify(record));
}

export function clearOfflineUnlockRecord(): void {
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
  const record = readRecord();
  const email = normalizeEmail(profile?.email || session.email);
  if (!record || record.email !== email) {
    throw new Error('Offline unlock is not available on this device.');
  }
  const derived = await deriveLoginHashLocally(record.email, password, record);
  return unlockOfflineVaultWithMasterKey(session, profile, derived.masterKey);
}

export async function unlockOfflineVaultWithMasterKey(
  session: SessionState,
  profile: Profile | null,
  masterKey: Uint8Array
): Promise<{ session: SessionState; profile: Profile }> {
  const record = readRecord();
  const email = normalizeEmail(profile?.email || session.email);
  if (!record || record.email !== email) {
    throw new Error('Offline unlock is not available on this device.');
  }
  const keys = await unlockVaultKey(record.profileKey, masterKey);
  const { accessToken: _accessToken, refreshToken: _refreshToken, ...offlineSession } = session;
  return {
    session: {
      ...offlineSession,
      email: record.email,
      ...keys,
    },
    profile: {
      ...stripOfflineProfile(record.profile),
      key: record.profileKey,
    },
  };
}

export function kdfIterationsFromLogin(token: TokenSuccess, fallbackIterations: number): number {
  const value = Number(token.KdfIterations || fallbackIterations || 6);
  return Number.isFinite(value) && value > 0 ? value : 6;
}
