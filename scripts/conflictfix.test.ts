import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

// conflictfix: web editing stuck on "changed in another client" for every
// item. Two sticky mechanisms:
// 1. Server stale check clamped the client's lastKnownRevisionDate to
//    now+5min, so a row whose updated_at is further in the future
//    (clock step back / monotonic +1ms bumps) rejected even the exact
//    current revision forever.
// 2. After a conflict the web refetch went through revision-stamp
//    validation, which can return the same stale snapshot without ever
//    calling /api/sync, so reopening the item kept the old revision.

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

const { loadVaultCoreSyncSnapshot } = await import('../webapp/src/lib/api/vault-sync');
const SECRET = Buffer.alloc(32, 7).toString('base64');

test('force load bypasses stamp validation and fetches fresh ciphers', async () => {
  let revision = 1000;
  let syncCalls = 0;
  let ciphers: any[] = [{ id: 'a', revisionDate: '2026-12-23T00:00:00.000Z' }];
  const authedFetch = async (input: string) => {
    if (input.includes('/api/accounts/revision-date')) return Response.json(revision);
    if (input.includes('/api/sync')) {
      syncCalls += 1;
      return Response.json({ revisionStamp: revision, ciphers, folders: [], sends: [] });
    }
    throw new Error(`unexpected fetch ${input}`);
  };
  const first = await loadVaultCoreSyncSnapshot(authedFetch as any, 'conflictfix-force', { integritySecret: SECRET });
  assert.equal(first.ciphers[0].revisionDate, '2026-12-23T00:00:00.000Z');
  assert.equal(syncCalls, 1);
  // Server row moved but the user revision stamp did not: normal load
  // trusts the snapshot, forced load must re-sync.
  ciphers = [{ id: 'a', revisionDate: '2026-12-23T01:00:00.000Z' }];
  const cached = await loadVaultCoreSyncSnapshot(authedFetch as any, 'conflictfix-force', { integritySecret: SECRET });
  assert.equal(cached.ciphers[0].revisionDate, '2026-12-23T00:00:00.000Z');
  const forced = await loadVaultCoreSyncSnapshot(authedFetch as any, 'conflictfix-force', { integritySecret: SECRET, force: true } as any);
  assert.equal(forced.ciphers[0].revisionDate, '2026-12-23T01:00:00.000Z');
  assert.equal(syncCalls, 2);
});

test('stale check does not clamp the client revision date', () => {
  const source = readFileSync(new URL('../src/handlers/ciphers.ts', import.meta.url), 'utf8');
  const fn = source.slice(source.indexOf('function isStaleCipherUpdate'));
  const body = fn.slice(0, fn.indexOf('\n}\n'));
  assert.doesNotMatch(body, /normalizeCipherTimestamp/);
});

test('conflict recovery forces a fresh sync and save is single-flight', () => {
  const actions = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(actions, /refetchCiphers\(\{ force: true \}\)/);
  const page = readFileSync(new URL('../webapp/src/components/VaultPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /saveInFlightRef/);
});
