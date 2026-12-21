import type { Cipher, Folder, Send } from './types';
import { isSendEnabled } from '../../../shared/features';

export interface VaultCoreSnapshot {
  ciphers: Cipher[];
  folders: Folder[];
  sends: Send[];
}

interface VaultCoreCacheRecord {
  cacheKey: string;
  revisionStamp: number;
  // Only a full /api/sync may set this. Records written before this flag
  // existed may carry a stamp that an incremental patch legitimized, so a
  // missing flag means the stamp is untrusted and must revalidate.
  stampVerified?: boolean;
  sendsEnabled?: boolean;
  savedAt: number;
  snapshot: VaultCoreSnapshot;
}

// The encrypted offline snapshot expires 30 days after it was saved, in
// step with offline unlock: after that the vault must be fetched online
// again instead of trusting an indefinitely old local copy.
export const VAULT_SNAPSHOT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

export function isVaultSnapshotExpired(savedAt: unknown, now = Date.now()): boolean {
  return typeof savedAt !== 'number' || !Number.isFinite(savedAt) ||
    savedAt > now + 5 * 60 * 1000 || now - savedAt > VAULT_SNAPSHOT_MAX_AGE_MS;
}

const DB_NAME = 'nodewarden-web-cache';
const DB_VERSION = 1;
const VAULT_CORE_STORE = 'vault-core';

let dbPromise: Promise<IDBDatabase | null> | null = null;

function stripDecryptedCacheFields<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripDecryptedCacheFields(item)) as T;
  }
  if (!value || typeof value !== 'object') return value;
  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(source)) {
    if (/^dec[A-Z]/.test(key) || key === 'shareUrl') continue;
    out[key] = stripDecryptedCacheFields(item);
  }
  return out as T;
}

function sanitizeSnapshotForCache(snapshot: VaultCoreSnapshot): VaultCoreSnapshot {
  return {
    ciphers: stripDecryptedCacheFields(Array.isArray(snapshot.ciphers) ? snapshot.ciphers : []),
    folders: stripDecryptedCacheFields(Array.isArray(snapshot.folders) ? snapshot.folders : []),
    sends: isSendEnabled() && Array.isArray(snapshot.sends) ? stripDecryptedCacheFields(snapshot.sends) : [],
  };
}

function supportsIndexedDb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openDatabase(): Promise<IDBDatabase | null> {
  if (!supportsIndexedDb()) return Promise.resolve(null);
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve) => {
    try {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(VAULT_CORE_STORE)) {
          db.createObjectStore(VAULT_CORE_STORE, { keyPath: 'cacheKey' });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => resolve(null);
      request.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  return dbPromise;
}

function withStore<T>(
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => Promise<T>
): Promise<T | null> {
  return openDatabase().then((db) => {
    if (!db) return null;
    return new Promise<T | null>((resolve) => {
      try {
        const tx = db.transaction(VAULT_CORE_STORE, mode);
        const store = tx.objectStore(VAULT_CORE_STORE);
        void run(store).then(resolve).catch(() => resolve(null));
        tx.onerror = () => resolve(null);
        tx.onabort = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  });
}

export async function loadCachedVaultCoreSnapshot(cacheKey: string): Promise<VaultCoreCacheRecord | null> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return null;
  const record = await withStore('readonly', (store) => new Promise<VaultCoreCacheRecord | null>((resolve) => {
    const request = store.get(normalized);
    request.onsuccess = () => {
      const record = request.result as VaultCoreCacheRecord | undefined;
      if (!record) return resolve(null);
      // A rebuild changes Send availability without advancing the server's vault revision.
      // An unverified stamp (incremental patch or pre-flag legacy record)
      // is reported dirty so the next load revalidates with a full sync;
      // the snapshot itself is still returned for offline display.
      resolve({
        ...record,
        revisionStamp: record.stampVerified === true && record.sendsEnabled === isSendEnabled() ? record.revisionStamp : 0,
        snapshot: sanitizeSnapshotForCache(record.snapshot),
      });
    };
    request.onerror = () => resolve(null);
  }));
  if (record && isVaultSnapshotExpired(record.savedAt)) {
    await clearCachedVaultCoreSnapshot(normalized);
    return null;
  }
  return record;
}

export async function saveCachedVaultCoreSnapshot(
  cacheKey: string,
  revisionStamp: number,
  snapshot: VaultCoreSnapshot,
  stampVerified: boolean,
  // The 30-day clock (savedAt) is only (re)started by a full sync or a full
  // revision validation — the same online proof that renews offline
  // unlock. Incremental patches pass the base snapshot's savedAt through
  // unchanged so patching one item cannot extend the whole snapshot's
  // offline life; 0 means "no proven base" and stays expired.
  savedAt: number = Date.now()
): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  await withStore('readwrite', (store) => new Promise<void>((resolve) => {
    const record: VaultCoreCacheRecord = {
      cacheKey: normalized,
      // Defense in depth: an unverified snapshot can never persist a
      // positive stamp, whatever the caller passed.
      revisionStamp: stampVerified ? revisionStamp : 0,
      stampVerified,
      sendsEnabled: isSendEnabled(),
      savedAt: typeof savedAt === 'number' && Number.isFinite(savedAt) && savedAt >= 0 ? savedAt : 0,
      snapshot: sanitizeSnapshotForCache(snapshot),
    };
    const request = store.put(record);
    request.onsuccess = () => resolve();
    request.onerror = () => resolve();
  }));
}

export async function clearCachedVaultCoreSnapshot(cacheKey: string): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  await withStore('readwrite', (store) => new Promise<void>((resolve) => {
    const request = store.delete(normalized);
    request.onsuccess = () => resolve();
    request.onerror = () => resolve();
  }));
}
