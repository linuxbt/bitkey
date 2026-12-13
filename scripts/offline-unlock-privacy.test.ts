import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { hasOfflineUnlockRecord, isOfflineUnlockEnabled, saveOfflineUnlockRecord, setOfflineUnlockEnabled } from '../webapp/src/lib/offline-auth';
import { loadProfileSnapshot, saveProfileSnapshot } from '../webapp/src/lib/api/auth';

const key = 'nodewarden.web.offline-unlock.v1';
const email = 'owner@example.test';
const args = { email, profile: { id: 'owner', email, name: 'Owner', key: '2.wrapped', privateKey: '2.private',
  publicKey: 'public', masterPasswordHint: 'hint text', role: 'user' as const },
  profileKey: '2.wrapped', kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 };

function storage(ctx: TestContext) {
  const entries = new Map<string, string>();
  const old = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  ctx.after(() => { if (old) Object.defineProperty(globalThis, 'localStorage', old); else delete (globalThis as any).localStorage; });
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: {
    getItem: (name: string) => entries.get(name) ?? null,
    setItem: (name: string, value: string) => entries.set(name, value),
    removeItem: (name: string) => entries.delete(name),
  } });
  return entries;
}

test('fresh devices never persist offline password-verification material by default', ctx => {
  const entries = storage(ctx);
  assert.equal(isOfflineUnlockEnabled(email), false);
  saveOfflineUnlockRecord(args);
  assert.equal(entries.has(key), false);
});

test('old automatically saved records are discarded unless the owner explicitly opts in', ctx => {
  const entries = storage(ctx);
  entries.set(key, JSON.stringify({ ...args, version: 1, savedAt: Date.now() }));
  assert.equal(hasOfflineUnlockRecord(email), false);
  assert.equal(entries.has(key), false);
});

test('opt-in allows the selected account and disabling removes its stored wrapped key immediately', ctx => {
  const entries = storage(ctx);
  setOfflineUnlockEnabled(email, true);
  saveOfflineUnlockRecord(args);
  assert.equal(hasOfflineUnlockRecord(email), true);
  assert.equal(isOfflineUnlockEnabled('another@example.test'), false);
  const record = JSON.parse(entries.get(key)!);
  assert.equal(record.profileKey, args.profileKey);
  assert.equal(record.profile.key, '');
  assert.equal(record.profile.privateKey, null);
  assert.equal(record.profile.publicKey, undefined);
  assert.equal(record.profile.masterPasswordHint, undefined);
  setOfflineUnlockEnabled(email, false);
  assert.equal(entries.has(key), false);
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('offline records require complete and valid Argon2id settings', ctx => {
  const entries = storage(ctx);
  setOfflineUnlockEnabled(email, true);
  for (const invalid of [{ kdfType: 0 }, { kdfIterations: 1 }, { kdfMemory: 1024 }, { kdfParallelism: null }]) {
    saveOfflineUnlockRecord({ ...args, ...invalid });
    assert.equal(entries.has(key), false);
    entries.set(key, JSON.stringify({ ...args, ...invalid, version: 1 }));
    assert.equal(hasOfflineUnlockRecord(email), false);
    entries.delete(key);
  }
  entries.set(key, JSON.stringify({ ...args, kdfType: undefined, version: 1 }));
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('cached profile snapshots do not persist password hints or key material', ctx => {
  const entries = storage(ctx);
  saveProfileSnapshot({ id: 'owner', email, name: 'Owner', role: 'admin', key: '2.wrapped', privateKey: '2.private',
    publicKey: 'public', masterPasswordHint: 'hint text' });
  const key = 'nodewarden.web.profile-snapshot.v1';
  assert.deepEqual(JSON.parse(entries.get(key)!), { id: 'owner', email, name: 'Owner', role: 'admin' });
  const profile = loadProfileSnapshot(email)!;
  assert.equal(profile.masterPasswordHint, undefined);
  assert.equal(profile.publicKey, undefined);
  assert.equal(profile.key, '');
  assert.equal(profile.privateKey, null);
});
