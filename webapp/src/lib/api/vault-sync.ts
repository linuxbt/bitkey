import type { Cipher, Folder, Send } from '../types';
import { getVaultRevisionDate } from './auth';
import { clearCachedVaultCoreSnapshot, isVaultSnapshotExpired, loadCachedVaultCoreSnapshot, sanitizeSnapshotForCache, saveCachedVaultCoreSnapshot, type VaultCoreSnapshot } from '../vault-cache';
import { parseJson, type AuthedFetch } from './shared';

interface VaultSyncResponse {
  revisionStamp?: number;
  ciphers?: Cipher[];
  folders?: Folder[];
  sends?: Send[];
}

// Revision-stamp continuity rule: a snapshot may only carry the server's
// revision stamp when a full /api/sync proved it complete at that revision.
// Incremental patches (a local mutation or a single-resource notification
// applied on top of a possibly stale base) prove nothing about changes that
// may have been missed while disconnected or in another tab, so they are
// always stored dirty (stamp 0). A dirty stamp never equals the server
// revision, which forces the next load to revalidate with a full sync
// instead of legitimizing a stale snapshot forever.
const DIRTY_REVISION_STAMP = 0;

const pendingVaultCoreRequests = new Map<string, Promise<VaultCoreSnapshot>>();
// Generation tokens let the finally block clear only its own in-flight request
// without comparing promise identities (which static analyzers flag as a
// missing await).
const pendingVaultCoreGenerations = new Map<string, number>();
const memoryVaultCoreCache = new Map<string, { revisionStamp: number; snapshot: VaultCoreSnapshot; savedAt: number }>();

// In-memory snapshots expire on the same 30-day clock as the IndexedDB
// record they came from; reading one must not extend its life.
function freshMemorySnapshot(cacheKey: string) {
  const entry = memoryVaultCoreCache.get(cacheKey);
  if (!entry) return undefined;
  if (isVaultSnapshotExpired(entry.savedAt)) {
    memoryVaultCoreCache.delete(cacheKey);
    return undefined;
  }
  return entry;
}
// Bumped on every incremental patch / invalidation so a full sync that was
// already in flight cannot overwrite (or stamp) a newer patched snapshot
// with the older state it fetched.
const snapshotGenerations = new Map<string, number>();

function bumpSnapshotGeneration(cacheKey: string): void {
  snapshotGenerations.set(cacheKey, (snapshotGenerations.get(cacheKey) || 0) + 1);
}

function normalizeSnapshot(body: VaultSyncResponse | null | undefined): VaultCoreSnapshot {
  // deep1560: a malformed sync body (non-object, or a non-array
  // ciphers/folders/sends) must throw, never normalize to an empty
  // snapshot that then overwrites the cached vault on disk. The
  // caller's catch falls back to the cached snapshot instead.
  if (!body || typeof body !== 'object' || Array.isArray(body)
    || !Array.isArray(body.ciphers) || !Array.isArray(body.folders)
    || !Array.isArray(body.sends)) {
    throw new Error('Malformed vault sync response');
  }
  return { ciphers: body.ciphers, folders: body.folders, sends: body.sends };
}

function normalizeCachedSnapshot(snapshot: Partial<VaultCoreSnapshot> | null | undefined): VaultCoreSnapshot {
  return {
    ciphers: Array.isArray(snapshot?.ciphers) ? snapshot.ciphers : [],
    folders: Array.isArray(snapshot?.folders) ? snapshot.folders : [],
    sends: Array.isArray(snapshot?.sends) ? snapshot.sends : [],
  };
}

export async function getCachedVaultCoreSnapshot(cacheKey: string, integritySecret?: string | null): Promise<VaultCoreSnapshot | null> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return null;
  const memory = freshMemorySnapshot(normalizedKey);
  if (memory) return memory.snapshot;
  const cached = await loadCachedVaultCoreSnapshot(normalizedKey, integritySecret);
  // A patch may have landed while IndexedDB was being read; it is newer
  // than anything the cache record can offer.
  const patchedMemory = freshMemorySnapshot(normalizedKey);
  if (patchedMemory) return patchedMemory.snapshot;
  if (!cached?.snapshot) return null;
  const snapshot = normalizeCachedSnapshot(cached.snapshot);
  memoryVaultCoreCache.set(normalizedKey, {
    revisionStamp: cached.revisionStamp,
    snapshot,
    savedAt: cached.savedAt,
  });
  return snapshot;
}

export async function invalidateVaultCoreSyncSnapshot(cacheKey: string): Promise<void> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return;
  bumpSnapshotGeneration(normalizedKey);
  pendingVaultCoreRequests.delete(normalizedKey);
  pendingVaultCoreGenerations.delete(normalizedKey);
  memoryVaultCoreCache.delete(normalizedKey);
  await clearCachedVaultCoreSnapshot(normalizedKey);
}

// Store a snapshot produced by an incremental patch. Deliberately takes no
// revision stamp: the patched resource's revision (or the server's latest
// revision) must never be stamped onto a snapshot whose completeness has
// not been proven, or missed changes would be hidden behind an equal stamp
// and no later load would ever sync again.
//
// The 30-day offline clock is likewise not renewed here: a patch proves
// nothing about the rest of the snapshot, so it inherits the base
// snapshot's savedAt unchanged (the same rule as offline unlock, which
// only an online sign-in renews). With no proven base at all the patch is
// stored already-expired (savedAt 0) instead of starting a fresh 30 days
// for an unproven snapshot; the next full sync/validation re-stamps it.
export async function saveIncrementalVaultCoreSnapshot(
  cacheKey: string,
  snapshot: VaultCoreSnapshot,
  integritySecret?: string | null
): Promise<void> {
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) return;

  bumpSnapshotGeneration(normalizedKey);
  let baseSavedAt = memoryVaultCoreCache.get(normalizedKey)?.savedAt;
  if (baseSavedAt === undefined) {
    const cached = await loadCachedVaultCoreSnapshot(normalizedKey, integritySecret);
    baseSavedAt = cached?.savedAt;
    // A patch or full sync may have landed while IndexedDB was read; never
    // extend the clock beyond the earliest base either state rests on.
    const landed = memoryVaultCoreCache.get(normalizedKey);
    if (landed) {
      baseSavedAt = baseSavedAt === undefined ? landed.savedAt : Math.min(baseSavedAt, landed.savedAt);
    }
  }
  const savedAt = typeof baseSavedAt === 'number' && Number.isFinite(baseSavedAt) && baseSavedAt >= 0
    ? baseSavedAt
    : 0;
  const normalizedSnapshot = normalizeCachedSnapshot(snapshot);
  // deep125040 E2: the in-memory copy is sanitized like the
  // IndexedDB one (no dec* fields, Send verifier/emails); the
  // caller's snapshot object itself is untouched.
  memoryVaultCoreCache.set(normalizedKey, {
    revisionStamp: DIRTY_REVISION_STAMP,
    snapshot: sanitizeSnapshotForCache(normalizedSnapshot),
    savedAt,
  });
  await saveCachedVaultCoreSnapshot(normalizedKey, DIRTY_REVISION_STAMP, normalizedSnapshot, false, savedAt, integritySecret);
}

// A snapshot proven complete at the server's current revision — by a full
// /api/sync or by a full revision validation against it — restarts the
// 30-day offline clock, in memory and in IndexedDB alike. This is the only
// renewal path, matching offline unlock's "online proof within 30 days".
function storeValidatedSnapshot(cacheKey: string, revisionStamp: number, snapshot: VaultCoreSnapshot, integritySecret?: string | null): void {
  const savedAt = Date.now();
  // deep125040 E2: memory holds the sanitized copy; the caller
  // still returns the original snapshot unchanged.
  memoryVaultCoreCache.set(cacheKey, { revisionStamp, snapshot: sanitizeSnapshotForCache(snapshot), savedAt });
  void saveCachedVaultCoreSnapshot(cacheKey, revisionStamp, snapshot, true, savedAt, integritySecret);
}

// Renewal on validation is throttled to once a day: rewriting the whole
// snapshot to IndexedDB on every load would cost far more than the <1 day
// of clock precision it buys (offline unlock likewise buckets its expiry
// to a day boundary).
const SNAPSHOT_RENEWAL_MIN_AGE_MS = 24 * 60 * 60 * 1000;

function renewValidatedSnapshot(
  cacheKey: string,
  revisionStamp: number,
  snapshot: VaultCoreSnapshot,
  previousSavedAt: number,
  integritySecret?: string | null
): void {
  if (Date.now() - previousSavedAt < SNAPSHOT_RENEWAL_MIN_AGE_MS) {
    // deep125040 E2: sanitized memory copy, return value unchanged.
    memoryVaultCoreCache.set(cacheKey, { revisionStamp, snapshot: sanitizeSnapshotForCache(snapshot), savedAt: previousSavedAt });
    return;
  }
  storeValidatedSnapshot(cacheKey, revisionStamp, snapshot, integritySecret);
}

// Strict mode (export): the caller needs proof the snapshot is complete at
// the server's current revision. The normal load path falls back to the
// cached snapshot when revalidation fails — fine for display, but an export
// built on it could silently be stale or empty. Strict mode never falls
// back to cache, never returns a locally patched snapshot whose completeness
// is unproven, and does not join a non-strict in-flight request (which may
// resolve to the cache fallback). It throws instead, and the caller blocks.
export async function loadVaultCoreSyncSnapshot(
  authedFetch: AuthedFetch,
  cacheKey: string,
  options?: { strict?: boolean; force?: boolean; integritySecret?: string | null }
): Promise<VaultCoreSnapshot> {
  const strict = options?.strict === true;
  // conflictfix: after an edit conflict the caller knows the snapshot
  // is stale even if its stamp still equals the server revision (a row
  // can move without the user revision moving). Force skips stamp
  // validation and always re-syncs, so reopening the item gets the
  // current revision instead of failing forever on the cached one.
  const force = options?.force === true;
  const normalizedKey = String(cacheKey || '').trim();
  if (!normalizedKey) {
    if (strict) throw new Error('Vault snapshot unavailable');
    return { ciphers: [], folders: [], sends: [] };
  }

  const existing = strict || force ? undefined : pendingVaultCoreRequests.get(normalizedKey);
  if (existing) return existing;

  const request = (async () => {
    const generationAtStart = snapshotGenerations.get(normalizedKey) || 0;
    const generationUnchanged = () => (snapshotGenerations.get(normalizedKey) || 0) === generationAtStart;
    let cached = await loadCachedVaultCoreSnapshot(normalizedKey, options?.integritySecret);
    if (!freshMemorySnapshot(normalizedKey) && cached?.snapshot) {
      const snapshot = normalizeCachedSnapshot(cached.snapshot);
      memoryVaultCoreCache.set(normalizedKey, {
        revisionStamp: cached.revisionStamp,
        snapshot,
        savedAt: cached.savedAt,
      });
    }

    try {
      // Cold load (no cached/memory snapshot to validate): skip the
      // revision-date round trip and stamp from the sync response
      // itself (server reads the revision before fetching ciphers, so
      // the stamp stays conservative). With a snapshot to validate,
      // the revision is read before /api/sync on purpose as before.
      const hasSnapshotToValidate = !force && !!(freshMemorySnapshot(normalizedKey)?.snapshot || cached?.snapshot);
      const revisionStamp = hasSnapshotToValidate ? await getVaultRevisionDate(authedFetch) : 0;
      if (!generationUnchanged()) {
        // Patched while validating: keep the newer local snapshot dirty so
        // the next load revalidates instead of trusting either state.
        if (strict) throw new Error('Vault snapshot changed during refresh');
        const patchedMemory = freshMemorySnapshot(normalizedKey);
        if (patchedMemory?.snapshot) return patchedMemory.snapshot;
      }
      const currentMemory = freshMemorySnapshot(normalizedKey);
      if (currentMemory && currentMemory.revisionStamp > DIRTY_REVISION_STAMP && currentMemory.revisionStamp === revisionStamp) {
        // Full validation: the snapshot is proven complete at the current
        // revision as of now, so the 30-day clock renews (previously the
        // original savedAt was kept and a daily-validated snapshot still
        // expired 30 days after its first save).
        if (generationUnchanged()) {
          renewValidatedSnapshot(normalizedKey, revisionStamp, currentMemory.snapshot, currentMemory.savedAt, options?.integritySecret);
        }
        return currentMemory.snapshot;
      }

      if (!cached) {
        cached = await loadCachedVaultCoreSnapshot(normalizedKey, options?.integritySecret);
      }
      if (generationUnchanged() && cached && cached.revisionStamp > DIRTY_REVISION_STAMP && cached.revisionStamp === revisionStamp && cached.snapshot) {
        const snapshot = normalizeCachedSnapshot(cached.snapshot);
        renewValidatedSnapshot(normalizedKey, revisionStamp, snapshot, cached.savedAt, options?.integritySecret);
        return snapshot;
      }

      const resp = await authedFetch('/api/sync', {
        cache: 'no-store',
        headers: {
          'Cache-Control': 'no-cache',
          Pragma: 'no-cache',
        },
      });
      if (!resp.ok) throw new Error('Failed to load vault');
      const body = await parseJson<VaultSyncResponse>(resp);
      const snapshot = normalizeSnapshot(body);
      if (!generationUnchanged()) {
        // A patch landed while the sync was in flight. The fetched state
        // may predate it, so neither overwrite nor stamp the patched
        // snapshot; it stays dirty and the next load revalidates.
        if (strict) throw new Error('Vault snapshot changed during refresh');
        const patchedMemory = freshMemorySnapshot(normalizedKey);
        if (patchedMemory?.snapshot) return patchedMemory.snapshot;
        return snapshot;
      }
      const syncStamp = Number(body?.revisionStamp);
      storeValidatedSnapshot(
        normalizedKey,
        revisionStamp > DIRTY_REVISION_STAMP ? revisionStamp : (Number.isFinite(syncStamp) && syncStamp > 0 ? syncStamp : DIRTY_REVISION_STAMP),
        snapshot,
        options?.integritySecret
      );
      return snapshot;
    } catch (error) {
      if (strict) throw error;
      const fallbackMemory = freshMemorySnapshot(normalizedKey);
      if (fallbackMemory?.snapshot) return fallbackMemory.snapshot;
      if (cached?.snapshot) return normalizeCachedSnapshot(cached.snapshot);
      throw error;
    }
  })();

  if (strict || force) return request;
  pendingVaultCoreRequests.set(normalizedKey, request);
  const generation = (pendingVaultCoreGenerations.get(normalizedKey) || 0) + 1;
  pendingVaultCoreGenerations.set(normalizedKey, generation);
  try {
    return await request;
  } finally {
    if (pendingVaultCoreGenerations.get(normalizedKey) === generation) {
      pendingVaultCoreRequests.delete(normalizedKey);
      pendingVaultCoreGenerations.delete(normalizedKey);
    }
  }
}
