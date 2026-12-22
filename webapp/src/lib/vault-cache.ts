import type { Cipher, Folder, Send } from './types';
import { isSendEnabled } from '../../../shared/features';

export interface VaultCoreSnapshot {
  ciphers: Cipher[];
  folders: Folder[];
  sends: Send[];
}

export interface VaultSnapshotIntegrity {
  v: 1;
  // Monotonic per-cacheKey generation plus the previous record's MAC:
  // a hash chain over successive snapshots. A separate localStorage
  // marker remembers the highest generation/MAC seen, so rolling the
  // IndexedDB record back to an older (still validly MAC'd) snapshot
  // is detected even though its own MAC verifies.
  generation: number;
  prevHash: string;
  mac: string;
  // True when the MAC is keyed with session key material (the App
  // passes the vault MAC key). Unkeyed records (callers without key
  // material) are a plain SHA-256 chain: they detect corruption and
  // casual edits, but a local attacker who can rewrite IndexedDB can
  // recompute them, and a full browser-profile rollback (record and
  // marker together) is undetectable locally either way. Keyed
  // records cannot be forged or re-dated without the vault key.
  keyed: boolean;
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
  integrity?: VaultSnapshotIntegrity;
}

// The encrypted offline snapshot expires 30 days after it was saved, in
// step with offline unlock: after that the vault must be fetched online
// again instead of trusting an indefinitely old local copy.
export const VAULT_SNAPSHOT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

export function isVaultSnapshotExpired(savedAt: unknown, now = Date.now()): boolean {
  return typeof savedAt !== 'number' || !Number.isFinite(savedAt) ||
    savedAt > now + 5 * 60 * 1000 || now - savedAt > VAULT_SNAPSHOT_MAX_AGE_MS;
}


const INTEGRITY_MARKER_PREFIX = 'bitkey.vault-snapshot-integrity.v1.';

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function base64ToBytesLocal(value: string): Uint8Array | null {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.length ? bytes : null;
  } catch {
    return null;
  }
}

// Canonical bytes the MAC covers: every field that decides trust in
// the snapshot (revision stamp + verified flag, Send availability,
// the 30-day savedAt clock, reprompt flags inside the ciphers) plus
// the chain position. Editing any of them without the key breaks it.
function integrityPayload(record: Omit<VaultCoreCacheRecord, 'integrity'>, generation: number, prevHash: string): string {
  return JSON.stringify([
    'bitkey.vault-snapshot.v1',
    record.cacheKey,
    record.revisionStamp,
    record.stampVerified === true,
    record.sendsEnabled === true,
    record.savedAt,
    generation,
    prevHash,
    record.snapshot,
  ]);
}

async function computeIntegrityMac(
  record: Omit<VaultCoreCacheRecord, 'integrity'>,
  generation: number,
  prevHash: string,
  integritySecret?: string | null
): Promise<{ mac: string; keyed: boolean }> {
  const payload = new TextEncoder().encode(integrityPayload(record, generation, prevHash));
  const secretBytes = integritySecret ? base64ToBytesLocal(integritySecret) : null;
  if (secretBytes && typeof crypto !== 'undefined' && crypto.subtle) {
    const key = await crypto.subtle.importKey('raw', secretBytes as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const signature = await crypto.subtle.sign('HMAC', key, payload as BufferSource);
    return { mac: bytesToHex(new Uint8Array(signature)), keyed: true };
  }
  const digest = await crypto.subtle.digest('SHA-256', payload as BufferSource);
  return { mac: bytesToHex(new Uint8Array(digest)), keyed: false };
}

interface IntegrityMarker { generation: number; mac: string }

async function integrityMarkerKey(cacheKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(cacheKey));
  return INTEGRITY_MARKER_PREFIX + bytesToHex(new Uint8Array(digest)).slice(0, 32);
}

async function readIntegrityMarker(cacheKey: string): Promise<IntegrityMarker | null> {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(await integrityMarkerKey(cacheKey));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<IntegrityMarker>;
    if (typeof parsed.generation !== 'number' || !Number.isFinite(parsed.generation) || typeof parsed.mac !== 'string') return null;
    return { generation: parsed.generation, mac: parsed.mac };
  } catch {
    return null;
  }
}

async function writeIntegrityMarker(cacheKey: string, marker: IntegrityMarker): Promise<void> {
  try {
    if (typeof localStorage === 'undefined') return;
    const key = await integrityMarkerKey(cacheKey);
    const existing = await readIntegrityMarker(cacheKey);
    // The marker only moves forward; a stale tab must not rewind it.
    if (existing && existing.generation > marker.generation) return;
    localStorage.setItem(key, JSON.stringify(marker));
  } catch {
    // Marker is rollback evidence, not the primary MAC check.
  }
}

async function verifyRecordIntegrity(
  record: VaultCoreCacheRecord,
  integritySecret?: string | null
): Promise<boolean> {
  const integrity = record.integrity;
  // Legacy records without a binding are unverifiable: stripping the
  // field must not downgrade a record to trusted, so they fail here
  // and the caller clears them (online sync re-creates the snapshot).
  if (!integrity || integrity.v !== 1
    || typeof integrity.generation !== 'number' || !Number.isSafeInteger(integrity.generation) || integrity.generation < 1
    || typeof integrity.prevHash !== 'string' || typeof integrity.mac !== 'string' || !integrity.mac) {
    return false;
  }
  // A keyed record presented without key material cannot be verified;
  // fail closed instead of accepting it on the chain shape alone.
  if (integrity.keyed && !integritySecret) return false;
  const { integrity: _ignored, ...unsigned } = record;
  // MAC over the snapshot exactly as stored (it was sanitized before
  // MAC'ing at save time); re-sanitizing here would depend on the
  // current Send build flag and false-positive on a flag change.
  const expected = await computeIntegrityMac(
    unsigned,
    integrity.generation,
    integrity.prevHash,
    integrity.keyed ? integritySecret : null
  );
  if (expected.mac !== integrity.mac || expected.keyed !== integrity.keyed) return false;
  const marker = await readIntegrityMarker(record.cacheKey);
  if (marker) {
    // Rollback: an older generation than the highest seen, or the
    // same generation with different contents, is never legitimate.
    if (integrity.generation < marker.generation) return false;
    if (integrity.generation === marker.generation && integrity.mac !== marker.mac) return false;
  }
  await writeIntegrityMarker(record.cacheKey, { generation: integrity.generation, mac: integrity.mac });
  return true;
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

export async function loadCachedVaultCoreSnapshot(cacheKey: string, integritySecret?: string | null): Promise<VaultCoreCacheRecord | null> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return null;
  const record = await withStore('readonly', (store) => new Promise<VaultCoreCacheRecord | null>((resolve) => {
    const request = store.get(normalized);
    request.onsuccess = () => {
      const record = request.result as VaultCoreCacheRecord | undefined;
      if (!record) return resolve(null);
      // Resolve the raw record: integrity verification below must run
      // over exactly the fields that were MAC'd at save time, before
      // the stamp is reported dirty.
      resolve(record);
    };
    request.onerror = () => resolve(null);
  }));
  if (record && isVaultSnapshotExpired(record.savedAt)) {
    await clearCachedVaultCoreSnapshot(normalized);
    return null;
  }
  if (record && !(await verifyRecordIntegrity(record, integritySecret))) {
    // (verified over the raw record, see above)
    // Tampered, rolled back, or pre-binding legacy snapshot: clear it
    // rather than display/decrypt from unverified local state. The
    // integrity marker stays as a tombstone so re-inserting the same
    // or an older record is still detected.
    await clearCachedVaultCoreSnapshot(normalized);
    return null;
  }
  if (!record) return null;
  // A rebuild changes Send availability without advancing the
  // server's vault revision. An unverified stamp (incremental patch)
  // is reported dirty so the next load revalidates with a full sync;
  // the snapshot itself is still returned for offline display.
  return {
    ...record,
    revisionStamp: record.stampVerified === true && record.sendsEnabled === isSendEnabled() ? record.revisionStamp : 0,
    snapshot: sanitizeSnapshotForCache(record.snapshot),
  };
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
  savedAt: number = Date.now(),
  // Session key material (vault MAC key, base64) when the caller has
  // it; keyed MACs cannot be forged by a local profile editor.
  integritySecret?: string | null
): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  const unsigned: Omit<VaultCoreCacheRecord, 'integrity'> = {
    cacheKey: normalized,
    // Defense in depth: an unverified snapshot can never persist a
    // positive stamp, whatever the caller passed.
    revisionStamp: stampVerified ? revisionStamp : 0,
    stampVerified,
    sendsEnabled: isSendEnabled(),
    savedAt: typeof savedAt === 'number' && Number.isFinite(savedAt) && savedAt >= 0 ? savedAt : 0,
    snapshot: sanitizeSnapshotForCache(snapshot),
  };
  // Chain onto the record being replaced (or the tombstone marker
  // after a clear) so generations only ever move forward.
  const previous = await withStore('readonly', (store) => new Promise<VaultCoreCacheRecord | null>((resolve) => {
    const request = store.get(normalized);
    request.onsuccess = () => resolve((request.result as VaultCoreCacheRecord | undefined) || null);
    request.onerror = () => resolve(null);
  }));
  const marker = await readIntegrityMarker(normalized);
  const generation = Math.max(previous?.integrity?.generation || 0, marker?.generation || 0) + 1;
  const prevHash = previous?.integrity?.mac || marker?.mac || '';
  const { mac, keyed } = await computeIntegrityMac(unsigned, generation, prevHash, integritySecret);
  const record: VaultCoreCacheRecord = {
    ...unsigned,
    integrity: { v: 1, generation, prevHash, mac, keyed },
  };
  await withStore('readwrite', (store) => new Promise<void>((resolve) => {
    const request = store.put(record);
    request.onsuccess = () => resolve();
    request.onerror = () => resolve();
  }));
  await writeIntegrityMarker(normalized, { generation, mac });
}

// Deletes the snapshot record but deliberately keeps the integrity
// marker: it is the tombstone that makes resurrecting this or an
// older record detectable after logout/invalidation.
export async function clearCachedVaultCoreSnapshot(cacheKey: string): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  await withStore('readwrite', (store) => new Promise<void>((resolve) => {
    const request = store.delete(normalized);
    request.onsuccess = () => resolve();
    request.onerror = () => resolve();
  }));
}
