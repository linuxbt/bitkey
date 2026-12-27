import type { Cipher, Folder, Send } from './types';
import { isSendEnabled } from '../../../shared/features';

export interface VaultCoreSnapshot {
  ciphers: Cipher[];
  folders: Folder[];
  sends: Send[];
}

export interface VaultSnapshotIntegrity {
  v: 2;
  // Monotonic per-cacheKey generation plus the previous record's MAC:
  // a hash chain over successive snapshots. A separate localStorage
  // marker remembers the highest generation/MAC seen, so rolling the
  // IndexedDB record back to an older (still validly MAC'd) snapshot
  // is detected even though its own MAC verifies.
  generation: number;
  prevHash: string;
  mac: string;
  // Always true since deep480: the MAC is HMAC-SHA-256 keyed with a
  // key derived (domain-separated, deep600) from the vault encryption
  // key, which never appears in the snapshot. The public key id (kid,
  // session.symMacKey) must never be the MAC key: it rides inside
  // every cipher EncString, so anyone able to rewrite IndexedDB could
  // forge a snapshot MAC with it. Every App path passes symEncKey.
  // Records MAC'd before deep600 (directly with the encryption key on
  // the sync paths, or with the kid on the cached/incremental paths)
  // fail verification, are cleared, and are rebuilt by the next sync.
  // The v1
  // scheme allowed an unkeyed plain-SHA-256 record whenever a caller
  // had no key material, which let anyone able to rewrite IndexedDB
  // downgrade a keyed record to a forged unkeyed one (reprompt flags
  // cleared, savedAt re-dated, revision stamp legitimized) and have
  // it accepted. There is no unkeyed form anymore: saving without
  // key material persists nothing, and every pre-v2 record (keyed or
  // not) is invalidated on load and re-created by the next online
  // sync. A full browser-profile rollback (record and marker
  // together) remains undetectable locally.
  keyed: true;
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

// Session key material is base64 (32-byte vault encryption key or longer).
// Anything missing, malformed, or too short is "no key material":
// the caller must neither write nor trust a snapshot with it.
function integritySecretBytes(value: string | null | undefined): Uint8Array | null {
  if (!value || typeof value !== 'string' || value.length % 4 !== 0
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    return null;
  }
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.length >= 32 ? bytes : null;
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
    'bitkey.vault-snapshot.v3',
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
  secretBytes: Uint8Array
): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('WebCrypto unavailable for snapshot integrity');
  }
  if (secretBytes.length < 32) {
    throw new Error('Snapshot MAC key must be at least 32 bytes');
  }
  // Domain-separated subkey: the snapshot MAC key is derived from the
  // vault encryption key, never the encryption key itself and never
  // the public kid. One derivation for every save/load path, so a
  // snapshot written by a full sync verifies on the cached-load and
  // incremental-patch paths (and vice versa) instead of deleting
  // itself on the next read.
  const derivationKey = await crypto.subtle.importKey('raw', secretBytes as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const macKeyBytes = await crypto.subtle.sign(
    'HMAC', derivationKey, new TextEncoder().encode('bitkey.vault-snapshot.mac-key.v3') as BufferSource
  );
  const payload = new TextEncoder().encode(integrityPayload(record, generation, prevHash));
  const key = await crypto.subtle.importKey('raw', macKeyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, payload as BufferSource);
  return bytesToHex(new Uint8Array(signature));
}

function macEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

interface IntegrityMarker { generation: number; mac: string }

async function integrityMarkerKey(cacheKey: string): Promise<string> {
  try {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(cacheKey));
    return INTEGRITY_MARKER_PREFIX + bytesToHex(new Uint8Array(digest)).slice(0, 32);
  } catch {
    // No WebCrypto (non-secure context): snapshots cannot be MAC'd or
    // verified there anyway, but load/clear must still run instead of
    // rejecting. The marker key is only a local storage name.
    return INTEGRITY_MARKER_PREFIX + encodeURIComponent(cacheKey).slice(0, 64);
  }
}

// Marker reads/writes are synchronous once the key is derived, so a
// read-check-write cannot interleave with another tab's marker update
// between the check and the set.
function readIntegrityMarker(markerKey: string): IntegrityMarker | null {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(markerKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<IntegrityMarker>;
    if (typeof parsed.generation !== 'number' || !Number.isSafeInteger(parsed.generation)
      || parsed.generation < 1 || typeof parsed.mac !== 'string' || !parsed.mac) return null;
    return { generation: parsed.generation, mac: parsed.mac };
  } catch {
    return null;
  }
}

function writeIntegrityMarker(markerKey: string, marker: IntegrityMarker): void {
  try {
    if (typeof localStorage === 'undefined') return;
    const existing = readIntegrityMarker(markerKey);
    // The marker only moves forward; a stale tab must not rewind it.
    if (existing && existing.generation > marker.generation) return;
    if (existing && existing.generation === marker.generation && existing.mac !== marker.mac) return;
    localStorage.setItem(markerKey, JSON.stringify(marker));
  } catch {
    // Marker is rollback evidence, not the primary MAC check.
  }
}

// --- Stale-save guard (deep600) ----------------------------------------
// The CAS in save only proves the record did not change during the
// save itself; it cannot tell that the snapshot being saved is stale.
// A slow full sync in tab A (started before tab B patched the vault)
// reads the patched record at save time, chains generation+1 onto it,
// and overwrites the newer patch with pre-patch state. So each tab
// remembers the highest snapshot generation it has actually seen
// (verified on load, or written by its own save/clear). A save whose
// basis generation has moved past what this tab saw is based on state
// this tab never read and is dropped; the tab's in-memory snapshot
// stays dirty and its next load revalidates. A tab that has never
// loaded (no seen generation) is not blocked here — the CAS still
// applies — because the real sync and patch flows always load
// before they save.
const seenSnapshotGenerations = new Map<string, number>();

function noteSeenSnapshotGeneration(markerKey: string, generation: number): void {
  if (!Number.isSafeInteger(generation) || generation < 0) return;
  const seen = seenSnapshotGenerations.get(markerKey);
  if (seen === undefined || generation > seen) seenSnapshotGenerations.set(markerKey, generation);
}

// --- Cross-tab serialization -------------------------------------------
// Two tabs saving concurrently used to both read generation N, both
// write generation N+1 with different MACs, and let the last IndexedDB
// put win — forking the chain, overwriting the newer snapshot with
// the older one, and leaving the marker pointing at the loser so the
// next load cleared the record. Saves, loads (which may clear an
// invalid record) and clears for one cacheKey now run under a Web
// Lock shared by every tab of the origin, with an in-process queue
// for same-tab callers and as the fallback where Web Locks are
// unavailable. The save additionally compare-and-swaps on the record
// it based its generation on, inside a single readwrite transaction,
// so even without Web Locks a concurrent winner is never overwritten
// by the loser (the loser's save is dropped; its tab still holds the
// snapshot in memory and the dirty stamp forces a re-sync).
const localSnapshotQueues = new Map<string, Promise<void>>();

function withLocalSnapshotQueue<T>(queueKey: string, run: () => Promise<T>): Promise<T> {
  const previous = localSnapshotQueues.get(queueKey) || Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const queued = previous.then(() => gate);
  localSnapshotQueues.set(queueKey, queued);
  return previous.then(run).finally(() => {
    release();
    if (localSnapshotQueues.get(queueKey) === queued) localSnapshotQueues.delete(queueKey);
  });
}

async function withSnapshotLock<T>(
  cacheKey: string,
  run: (markerKey: string) => Promise<T>
): Promise<T> {
  const markerKey = await integrityMarkerKey(cacheKey);
  return withLocalSnapshotQueue(markerKey, async () => {
    const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
    if (!locks?.request) return run(markerKey);
    let started = false;
    try {
      return await locks.request(`bitkey.vault-snapshot.${markerKey.slice(INTEGRITY_MARKER_PREFIX.length)}`, () => {
        started = true;
        return run(markerKey);
      });
    } catch (error) {
      // A lock-API failure before the callback ran must not lose the
      // operation; the CAS in save still prevents a generation fork.
      if (started) throw error;
      return run(markerKey);
    }
  });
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
    // deep117840 B1: variant spellings (DecName, dec_name,
    // dec-name) are decrypted-field markers too, not just decName.
    if (/^[Dd]ec(?:[A-Z]|[_-])/.test(key) || key === 'shareUrl') continue;
    out[key] = stripDecryptedCacheFields(item);
  }
  return out as T;
}

// deep125040 E2: exported so vault-sync's in-memory snapshot holds
// the same sanitized copy as IndexedDB, not decrypted fields.
export function sanitizeSnapshotForCache(snapshot: VaultCoreSnapshot): VaultCoreSnapshot {
  return {
    ciphers: stripDecryptedCacheFields(Array.isArray(snapshot.ciphers) ? snapshot.ciphers : []),
    folders: stripDecryptedCacheFields(Array.isArray(snapshot.folders) ? snapshot.folders : []),
    // deep1920: never persist the Send password verifier or email
    // list in the IndexedDB snapshot; the UI only needs truthiness.
    sends: isSendEnabled() && Array.isArray(snapshot.sends)
      ? stripDecryptedCacheFields(snapshot.sends).map((send: any) => {
          if (!send || typeof send !== 'object') return send;
          const { emails: _emails, ...rest } = send;
          return { ...rest, password: send.password ? '1' : null };
        })
      : [],
  };
}

function supportsIndexedDb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openDatabase(): Promise<IDBDatabase | null> {
  if (!supportsIndexedDb()) return Promise.resolve(null);
  if (dbPromise) return dbPromise;
  const promise = new Promise<IDBDatabase | null>((resolve) => {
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
  dbPromise = promise;
  // A failed/blocked open must not poison the cache for the page's
  // lifetime: drop the settled-null promise so the next call retries.
  void promise.then((db) => {
    if (!db && dbPromise === promise) dbPromise = null;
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

function readRecord(cacheKey: string): Promise<VaultCoreCacheRecord | null> {
  return withStore('readonly', (store) => new Promise<VaultCoreCacheRecord | null>((resolve) => {
    const request = store.get(cacheKey);
    request.onsuccess = () => resolve((request.result as VaultCoreCacheRecord | undefined) || null);
    request.onerror = () => resolve(null);
  })).then((record) => record || null);
}

function deleteRecord(cacheKey: string): Promise<void> {
  return withStore('readwrite', (store) => new Promise<void>((resolve) => {
    try {
      const request = store.delete(cacheKey);
      request.onsuccess = () => resolve();
      request.onerror = () => resolve();
    } catch {
      resolve();
    }
  })).then(() => undefined);
}

interface RecordBasis {
  present: boolean;
  generation: number;
  mac: string;
}

function basisOf(record: VaultCoreCacheRecord | null): RecordBasis {
  if (!record) return { present: false, generation: 0, mac: '' };
  const integrity = record.integrity as { generation?: unknown; mac?: unknown } | undefined;
  return {
    present: true,
    generation: typeof integrity?.generation === 'number' ? integrity.generation : -1,
    mac: typeof integrity?.mac === 'string' ? integrity.mac : '',
  };
}

// Compare-and-swap put: the basis check and the put happen in one
// readwrite transaction (IndexedDB serializes overlapping readwrite
// transactions across tabs), so a record written by a concurrent tab
// after our basis read is detected and left untouched.
function casPutRecord(record: VaultCoreCacheRecord, basis: RecordBasis): Promise<boolean> {
  return withStore('readwrite', (store) => new Promise<boolean>((resolve) => {
    try {
      const request = store.get(record.cacheKey);
      request.onsuccess = () => {
        const current = basisOf((request.result as VaultCoreCacheRecord | undefined) || null);
        if (current.present !== basis.present
          || current.generation !== basis.generation
          || current.mac !== basis.mac) {
          resolve(false);
          return;
        }
        try {
          const put = store.put(record);
          put.onsuccess = () => resolve(true);
          put.onerror = () => resolve(false);
        } catch {
          resolve(false);
        }
      };
      request.onerror = () => resolve(false);
    } catch {
      resolve(false);
    }
  })).then((ok) => ok === true);
}

export async function loadCachedVaultCoreSnapshot(cacheKey: string, integritySecret?: string | null): Promise<VaultCoreCacheRecord | null> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return null;
  return withSnapshotLock(normalized, async (markerKey) => {
    const record = await readRecord(normalized);
    if (!record) {
      // No record: this tab has now seen the tombstone generation, so
      // a snapshot another tab creates while this tab's sync is in
      // flight makes this tab's eventual save stale (see save guard).
      noteSeenSnapshotGeneration(markerKey, readIntegrityMarker(markerKey)?.generation || 0);
      return null;
    }
    if (isVaultSnapshotExpired(record.savedAt)) {
      await deleteRecord(normalized);
      noteSeenSnapshotGeneration(markerKey, readIntegrityMarker(markerKey)?.generation || 0);
      return null;
    }
    const integrity = record.integrity;
    // Anything that is not a v2 keyed binding — a legacy record, a v1
    // keyed record, or a forged/downgraded unkeyed one — is
    // unverifiable: clear it rather than display/decrypt from
    // unverified local state. The integrity marker stays as a
    // tombstone so re-inserting the same or an older record is still
    // detected, and the next online sync re-creates the snapshot.
    if (!integrity || integrity.v !== 2 || integrity.keyed !== true
      || typeof integrity.generation !== 'number' || !Number.isSafeInteger(integrity.generation) || integrity.generation < 1
      || typeof integrity.prevHash !== 'string'
      || typeof integrity.mac !== 'string' || !/^[0-9a-f]{64}$/.test(integrity.mac)) {
      await deleteRecord(normalized);
      noteSeenSnapshotGeneration(markerKey, readIntegrityMarker(markerKey)?.generation || 0);
      return null;
    }
    const secretBytes = integritySecretBytes(integritySecret);
    // A caller without key material cannot verify the record; fail
    // closed for this load but do not clear a record that a keyed
    // caller may still verify (and must not be able to wipe it).
    if (!secretBytes) return null;
    const { integrity: _ignored, ...unsigned } = record;
    // MAC over the snapshot exactly as stored (it was sanitized before
    // MAC'ing at save time); re-sanitizing here would depend on the
    // current Send build flag and false-positive on a flag change.
    let expectedMac: string;
    try {
      expectedMac = await computeIntegrityMac(unsigned, integrity.generation, integrity.prevHash, secretBytes);
    } catch {
      return null;
    }
    if (!macEquals(expectedMac, integrity.mac)) {
      await deleteRecord(normalized);
      noteSeenSnapshotGeneration(markerKey, readIntegrityMarker(markerKey)?.generation || 0);
      return null;
    }
    const marker = readIntegrityMarker(markerKey);
    if (marker) {
      // Rollback: an older generation than the highest seen, or the
      // same generation with different contents, is never legitimate.
      if (integrity.generation < marker.generation
        || (integrity.generation === marker.generation && integrity.mac !== marker.mac)) {
        await deleteRecord(normalized);
        noteSeenSnapshotGeneration(markerKey, marker.generation);
        return null;
      }
    }
    writeIntegrityMarker(markerKey, { generation: integrity.generation, mac: integrity.mac });
    noteSeenSnapshotGeneration(markerKey, integrity.generation);
    // A rebuild changes Send availability without advancing the
    // server's vault revision. An unverified stamp (incremental patch)
    // is reported dirty so the next load revalidates with a full sync;
    // the snapshot itself is still returned for offline display.
    return {
      ...record,
      revisionStamp: record.stampVerified === true && record.sendsEnabled === isSendEnabled() ? record.revisionStamp : 0,
      snapshot: sanitizeSnapshotForCache(record.snapshot),
    };
  });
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
  // Session key material (vault encryption key, base64; the snapshot
  // MAC key is derived from it). Required: without
  // it nothing is persisted, because an unkeyed record could be
  // forged by anyone able to rewrite IndexedDB.
  integritySecret?: string | null
): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  const secretBytes = integritySecretBytes(integritySecret);
  if (!secretBytes) return;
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
  await withSnapshotLock(normalized, async (markerKey) => {
    // Chain onto the record being replaced (or the tombstone marker
    // after a clear) so generations only ever move forward. The basis
    // read, MAC and CAS put all run inside the cross-tab lock.
    const previous = await readRecord(normalized);
    const marker = readIntegrityMarker(markerKey);
    const previousGeneration = previous?.integrity?.generation;
    const basisGeneration = Math.max(
      typeof previousGeneration === 'number' && Number.isSafeInteger(previousGeneration) ? previousGeneration : 0,
      marker?.generation || 0
    );
    // Stale-save guard: the basis moved past the generation this tab
    // last saw, so another tab (or a clear) landed a newer snapshot
    // after this tab's basis was read. This save — typically a slow
    // full sync finishing after a cross-tab patch — must not
    // overwrite it. Dropping the save leaves the newer record and
    // marker authoritative; this tab revalidates on its next load.
    const seenGeneration = seenSnapshotGenerations.get(markerKey);
    if (seenGeneration !== undefined && basisGeneration > seenGeneration) return;
    const generation = basisGeneration + 1;
    if (!Number.isSafeInteger(generation)) return;
    const prevHash = (typeof previous?.integrity?.mac === 'string' && previous.integrity.mac)
      || marker?.mac || '';
    let mac: string;
    try {
      mac = await computeIntegrityMac(unsigned, generation, prevHash, secretBytes);
    } catch {
      return;
    }
    const record: VaultCoreCacheRecord = {
      ...unsigned,
      integrity: { v: 2, generation, prevHash, mac, keyed: true },
    };
    // Lost a cross-tab race (no Web Locks): the concurrent tab's
    // newer record and marker stay authoritative; never overwrite
    // them with this save or advance the marker past them.
    if (!(await casPutRecord(record, basisOf(previous)))) return;
    writeIntegrityMarker(markerKey, { generation, mac });
    noteSeenSnapshotGeneration(markerKey, generation);
  });
}

// Deletes the snapshot record but deliberately keeps the integrity
// marker: it is the tombstone that makes resurrecting this or an
// older record detectable after logout/invalidation.
export async function clearCachedVaultCoreSnapshot(cacheKey: string): Promise<void> {
  const normalized = String(cacheKey || '').trim();
  if (!normalized) return;
  await withSnapshotLock(normalized, async () => {
    await deleteRecord(normalized);
  });
}
