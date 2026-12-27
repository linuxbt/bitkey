import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Regression tests for the vault snapshot continuity fix: an incremental
// patch must never stamp a possibly stale snapshot with the latest server
// revision (that made the stamp compare equal forever and no later load
// ever synced again), notifications from another tab must not be discarded
// as our own via the shared device identifier, and a notification
// (re)connect must force a vault revalidation.

// Minimal in-memory IndexedDB, installed before the cache modules load so
// their cached database promise binds to this fake.
const idbRecords = new Map<string, any>();
function completeRequest(result: unknown) {
  const request: any = { result, onsuccess: () => {}, onerror: () => {}, onupgradeneeded: () => {}, onblocked: () => {} };
  queueMicrotask(() => request.onsuccess());
  return request;
}
const idbStore = {
  get: (key: string) => completeRequest(idbRecords.get(key)),
  put: (value: any) => completeRequest(idbRecords.set(value.cacheKey, value)),
  delete: (key: string) => completeRequest(idbRecords.delete(key)),
};
const idbDatabase = { transaction: () => ({ objectStore: () => idbStore, onerror: null, onabort: null }) };
Object.defineProperty(globalThis, 'indexedDB', {
  configurable: true,
  value: { open: () => completeRequest(idbDatabase) },
});

const { loadVaultCoreSyncSnapshot, saveIncrementalVaultCoreSnapshot } = await import('../webapp/src/lib/api/vault-sync');
const { loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } = await import('../webapp/src/lib/vault-cache');
const { getNotificationContextId, isOwnNotificationContext } = await import('../webapp/src/lib/notification-context');

// deep480: snapshots are only persisted/trusted with key material.
const SECRET = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');

function snapshotOf(...cipherIds: string[]): any {
  return { ciphers: cipherIds.map((id) => ({ id })), folders: [], sends: [] };
}

function cipherIds(snapshot: any): string[] {
  return snapshot.ciphers.map((cipher: any) => cipher.id);
}

function makeServer(revision: number, snapshot: any) {
  const state = {
    revision,
    snapshot,
    syncCalls: 0,
    syncStarted: false,
    syncGate: null as Promise<void> | null,
  };
  const authedFetch = async (input: string) => {
    if (input.includes('/api/accounts/revision-date')) {
      return Response.json(state.revision);
    }
    if (input.includes('/api/sync')) {
      state.syncCalls += 1;
      state.syncStarted = true;
      if (state.syncGate) await state.syncGate;
      // Current /api/sync carries the revision stamp it was read at;
      // a cold load stamps the snapshot from it.
      return Response.json({ ...state.snapshot, revisionStamp: state.revision });
    }
    throw new Error(`unexpected fetch ${input}`);
  };
  return { state, authedFetch: authedFetch as any };
}

test('a verified full sync stamps the snapshot and skips re-sync while the revision is unchanged', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  assert.deepEqual(cipherIds(await loadVaultCoreSyncSnapshot(authedFetch, 'verified-stamp', { integritySecret: SECRET })), ['a']);
  assert.equal(state.syncCalls, 1);
  assert.deepEqual(cipherIds(await loadVaultCoreSyncSnapshot(authedFetch, 'verified-stamp', { integritySecret: SECRET })), ['a']);
  assert.equal(state.syncCalls, 1, 'equal verified stamp must not re-sync');
});

test('an incremental patch is stored dirty and cannot legitimize a snapshot that missed a change', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  await loadVaultCoreSyncSnapshot(authedFetch, 'incremental-dirty', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 1);

  // While disconnected, another device added 'b' (missed) and this tab then
  // applied its own change 'c' incrementally on the stale base. The server
  // revision is now the patched resource's revision; stamping the patched
  // snapshot with it (the old behavior) would hide 'b' forever.
  state.revision = 2000;
  state.snapshot = snapshotOf('a', 'b', 'c');
  await saveIncrementalVaultCoreSnapshot('incremental-dirty', snapshotOf('a', 'c'), SECRET);
  assert.equal(idbRecords.get('incremental-dirty').revisionStamp, 0, 'incremental snapshot must persist dirty');
  assert.equal(idbRecords.get('incremental-dirty').stampVerified, false);

  const loaded = await loadVaultCoreSyncSnapshot(authedFetch, 'incremental-dirty', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 2, 'dirty snapshot must force a full sync on next load');
  assert.deepEqual(cipherIds(loaded), ['a', 'b', 'c'], 'missed change must be recovered by the forced sync');
});

test('a dirty snapshot revalidates even when the server revision did not move', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  await loadVaultCoreSyncSnapshot(authedFetch, 'dirty-same-revision', { integritySecret: SECRET });
  await saveIncrementalVaultCoreSnapshot('dirty-same-revision', snapshotOf('a', 'x'), SECRET);
  const loaded = await loadVaultCoreSyncSnapshot(authedFetch, 'dirty-same-revision', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 2, 'dirty stamp must never compare equal to the server revision');
  assert.deepEqual(cipherIds(loaded), ['a']);
});

test('a patch landing during an in-flight sync is neither overwritten nor stamped by that sync', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  await loadVaultCoreSyncSnapshot(authedFetch, 'patch-during-sync', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 1);

  state.revision = 2000;
  state.snapshot = snapshotOf('a', 'b');
  state.syncStarted = false;
  let releaseSync!: () => void;
  state.syncGate = new Promise<void>((resolve) => { releaseSync = resolve; });
  const pending = loadVaultCoreSyncSnapshot(authedFetch, 'patch-during-sync', { integritySecret: SECRET });
  // deep480: the snapshot load ahead of the sync now goes through
  // the cross-tab lock + keyed MAC verification (WebCrypto), so wait
  // in real time instead of counting event-loop turns.
  for (let i = 0; i < 500 && !state.syncStarted; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.equal(state.syncStarted, true);
  await saveIncrementalVaultCoreSnapshot('patch-during-sync', snapshotOf('a', 'c'), SECRET);
  releaseSync();
  state.syncGate = null;

  assert.deepEqual(cipherIds(await pending), ['a', 'c'], 'in-flight sync must not overwrite the newer patch');
  assert.equal(idbRecords.get('patch-during-sync').revisionStamp, 0, 'patched snapshot must stay dirty');

  state.snapshot = snapshotOf('a', 'b', 'c');
  const loaded = await loadVaultCoreSyncSnapshot(authedFetch, 'patch-during-sync', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 3, 'next load must revalidate the dirty snapshot');
  assert.deepEqual(cipherIds(loaded), ['a', 'b', 'c']);
});

test('legacy IndexedDB snapshots without an integrity binding are cleared; unverified stamps stay dirty', async () => {
  idbRecords.set('legacy-stamp', {
    cacheKey: 'legacy-stamp',
    revisionStamp: 123,
    sendsEnabled: false,
    // Recent enough to be inside the 30-day offline snapshot window; an
    // ancient savedAt now expires instead (see deep30b-import-lock tests).
    savedAt: Date.now(),
    snapshot: snapshotOf('a'),
  });
  // No integrity binding (deep360 #19): unverifiable local state is
  // cleared rather than trusted; the next online sync re-creates it.
  const legacy = await loadCachedVaultCoreSnapshot('legacy-stamp', SECRET);
  assert.equal(legacy, null, 'pre-binding snapshot must not be trusted');
  assert.equal(idbRecords.has('legacy-stamp'), false, 'pre-binding snapshot is cleared');

  await saveCachedVaultCoreSnapshot('verified-record', 123, snapshotOf('a'), true, Date.now(), SECRET);
  assert.equal((await loadCachedVaultCoreSnapshot('verified-record', SECRET))?.revisionStamp, 123);

  await saveCachedVaultCoreSnapshot('unverified-record', 456, snapshotOf('a'), false, Date.now(), SECRET);
  assert.equal(idbRecords.get('unverified-record').revisionStamp, 0, 'unverified save must not persist a positive stamp');
  assert.equal((await loadCachedVaultCoreSnapshot('unverified-record', SECRET))?.revisionStamp, 0);
});

test('notification context id is per-tab and never the shared device identifier', () => {
  const own = getNotificationContextId();
  assert.equal(getNotificationContextId(), own, 'stable within the tab');
  assert.ok(own.startsWith('tab:'), 'disjoint namespace from device identifiers');
  assert.equal(isOwnNotificationContext(own), true);
  // The server echoes the localStorage device identifier (shared by every
  // tab) as ContextId; it must not mark another tab's change as our own.
  assert.equal(isOwnNotificationContext('123e4567-e89b-12d3-a456-426614174000'), false);
  assert.equal(isOwnNotificationContext(''), false);
  assert.equal(isOwnNotificationContext(null), false);
  assert.equal(isOwnNotificationContext(undefined), false);

  const contextSource = readFileSync(new URL('../webapp/src/lib/notification-context.ts', import.meta.url), 'utf8');
  assert.equal(contextSource.includes('localStorage.'), false, 'must not persist/share across tabs');
  assert.equal(contextSource.includes('sessionStorage.'), false, 'memory-random: a duplicated tab gets a fresh id');
});

test('App wiring: no stamp-refresh path, per-tab context check, resync on reconnect and online', () => {
  const app = readFileSync(new URL('../webapp/src/App.tsx', import.meta.url), 'utf8');
  const hook = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  const vaultSync = readFileSync(new URL('../webapp/src/lib/api/vault-sync.ts', import.meta.url), 'utf8');

  assert.equal(app.includes('refreshVaultRevisionStamp'), false, 'local mutations must not re-stamp the snapshot');
  assert.equal(hook.includes('refreshVaultRevisionStamp'), false);
  assert.equal(app.includes('saveVaultCoreSyncSnapshot'), false);
  assert.ok(app.includes('saveIncrementalVaultCoreSnapshot(vaultCacheKey, nextSnapshot, sessionRef.current.symEncKey)'), 'incremental patches carry session key material for the snapshot MAC (deep360 #19)');
  assert.ok(vaultSync.includes('DIRTY_REVISION_STAMP = 0'));

  assert.ok(app.includes('isOwnNotificationContext(contextId)'));
  assert.equal(app.includes('contextId === getCurrentDeviceIdentifier()'), false,
    'shared device identifier must not discard another tab\'s notification');

  const openHandler = app.slice(app.indexOf("socket.addEventListener('open'"));
  assert.ok(openHandler.slice(0, 800).includes('silentRefreshVaultRef.current()'),
    'notification (re)connect must force a vault revalidation');
  assert.ok(app.includes("window.addEventListener('online', handleOnline)"),
    'browser reconnect must force a vault revalidation');
  assert.ok(app.includes("window.removeEventListener('online', handleOnline)"));
});
