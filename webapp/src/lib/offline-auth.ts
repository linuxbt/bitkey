import { deriveLoginHashLocally, unlockVaultKey, type PreloginKdfConfig } from '@/lib/api/auth';
import type { Profile, SessionState, TokenSuccess } from '@/lib/types';

const OFFLINE_UNLOCK_KEY = 'nodewarden.web.offline-unlock.v1';
const OFFLINE_UNLOCK_OPT_IN_KEY = 'bitkey.offline-unlock.enabled';

export function isOfflineUnlockEnabled(email: string): boolean {
  try { return localStorage.getItem(OFFLINE_UNLOCK_OPT_IN_KEY) === normalizeEmail(email); } catch { return false; }
}

export function setOfflineUnlockEnabled(email: string, enabled: boolean): void {
  if (enabled && normalizeEmail(email)) localStorage.setItem(OFFLINE_UNLOCK_OPT_IN_KEY, normalizeEmail(email));
  else { localStorage.removeItem(OFFLINE_UNLOCK_OPT_IN_KEY); clearOfflineUnlockRecord(); }
}

interface OfflineUnlockRecord {
  kdfType?: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
  version: 1;
  email: string;
  profile: Profile;
  // This is the server-issued encrypted profile Key, not the master key or password.
  profileKey: string;
  kdfIterations: number;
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
    const iterations = Number(parsed.kdfIterations || 0);
    if (parsed.version !== 1 || !email || !profileKey || !Number.isFinite(iterations) || iterations <= 0) {
      return null;
    }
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
      kdfIterations: iterations,
      kdfType: parsed.kdfType ?? 0,
      kdfMemory: parsed.kdfMemory ?? null,
      kdfParallelism: parsed.kdfParallelism ?? null,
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
  return { kdfType: record.kdfType ?? 0, kdfIterations: record.kdfIterations,
    kdfMemory: record.kdfMemory ?? null, kdfParallelism: record.kdfParallelism ?? null };
}

export function loadOfflineProfileSnapshot(email?: string | null): Profile | null {
  const record = readRecord();
  if (!record) return null;
  const normalized = normalizeEmail(email);
  if (normalized && record.email !== normalized) return null;
  return stripOfflineProfile(record.profile);
}

export function saveOfflineUnlockRecord(args: {
  email: string;
  profile: Profile;
  profileKey: string;
  kdfIterations: number;
  kdfType?: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}): void {
  if (typeof localStorage === 'undefined') return;
  const email = normalizeEmail(args.email || args.profile.email);
  if (!isOfflineUnlockEnabled(email)) { clearOfflineUnlockRecord(); return; }
  const profileKey = String(args.profileKey || '').trim();
  const kdfIterations = Number(args.kdfIterations || 0);
  if (!email || !profileKey || !Number.isFinite(kdfIterations) || kdfIterations <= 0) return;
  const record: OfflineUnlockRecord = {
    version: 1,
    email,
    profile: stripOfflineProfile({ ...args.profile, email }),
    profileKey,
    kdfIterations,
    kdfType: args.kdfType ?? 0,
    kdfMemory: args.kdfMemory ?? null,
    kdfParallelism: args.kdfParallelism ?? null,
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
  const derived = await deriveLoginHashLocally(record.email, password, {
    kdfType: record.kdfType ?? 0, kdfIterations: record.kdfIterations,
    kdfMemory: record.kdfMemory ?? null, kdfParallelism: record.kdfParallelism ?? null,
  });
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
  const value = Number(token.KdfIterations || fallbackIterations || 600000);
  return Number.isFinite(value) && value > 0 ? value : 600000;
}
