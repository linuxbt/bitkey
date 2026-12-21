import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { clearOfflineUnlockRecord, hasOfflineUnlockRecord, isOfflineUnlockEnabled, saveOfflineUnlockRecord, setOfflineUnlockEnabled, unlockOfflineVaultWithMasterKey } from '../webapp/src/lib/offline-auth';
import { loadSession, loadProfileSnapshot, saveProfileSnapshot, clearProfileSnapshot } from '../webapp/src/lib/api/auth';
import { bytesToBase64, createXaesKey, encryptLegacyBw, hkdfExpand } from '../webapp/src/lib/crypto';

const key = 'nodewarden.web.offline-unlock.v1';
const consent = 'bitkey.offline-unlock.enabled';
const email = 'owner@example.test';
const args = { email, profile: { id: 'owner-id', email, name: 'Owner Name', key: '2.wrapped', privateKey: '2.private',
  publicKey: 'public', masterPasswordHint: 'hint text', role: 'user' as const },
  profileKey: '2.wrapped', kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 };

async function fixture() {
  const masterKey = crypto.getRandomValues(new Uint8Array(32));
  const vault = createXaesKey();
  const profileKey = await encryptLegacyBw(vault.encoded, await hkdfExpand(masterKey, 'enc', 32), await hkdfExpand(masterKey, 'mac', 32));
  const keys = { symEncKey: bytesToBase64(vault.enc), symMacKey: bytesToBase64(vault.kid) };
  return { masterKey, keys, input: { ...args, profileKey, profile: { ...args.profile, key: profileKey } } };
}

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

test('fresh devices never persist offline password-verification material by default', async ctx => {
  const entries = storage(ctx);
  const { input, keys } = await fixture();
  assert.equal(isOfflineUnlockEnabled(email), false);
  await saveOfflineUnlockRecord(input, keys);
  assert.equal(entries.has(key), false);
});

test('old automatically saved records are discarded unless the owner explicitly opts in', ctx => {
  const entries = storage(ctx);
  entries.set(key, JSON.stringify({ ...args, version: 1, savedAt: Date.now() }));
  assert.equal(hasOfflineUnlockRecord(email), false);
  assert.equal(entries.has(key), false);
});

test('opt-in stores only encrypted offline data and an account-specific preference', async ctx => {
  const entries = storage(ctx);
  const { input, keys, masterKey } = await fixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  assert.equal(hasOfflineUnlockRecord(email), true);
  assert.equal(isOfflineUnlockEnabled(' OWNER@example.test '), true);
  assert.equal(isOfflineUnlockEnabled('another@example.test'), false);
  assert.equal(hasOfflineUnlockRecord('another@example.test'), false);
  const record = JSON.parse(entries.get(key)!);
  assert.equal(record.version, 2);
  assert.equal(record.profileKey, input.profileKey);
  assert.equal(record.profile, undefined);
  assert.equal(record.email, undefined);
  assert.equal(record.savedAt, undefined);
  // Expiry is day-bucketed so it does not reveal the exact sign-in time,
  // and it must fall inside the 30-day offline window.
  assert.equal(record.expiresAt % (24 * 60 * 60 * 1000), 0);
  assert.ok(record.expiresAt > Date.now() + 29 * 24 * 60 * 60 * 1000);
  assert.ok(record.expiresAt <= Date.now() + 31 * 24 * 60 * 60 * 1000);
  for (const value of [email, args.profile.id, args.profile.name, '2.private', 'hint text', keys.symEncKey, bytesToBase64(masterKey)]) {
    assert.equal([...entries.values()].some(raw => raw.includes(value)), false);
  }
  const offline = await unlockOfflineVaultWithMasterKey({ email }, null, masterKey);
  assert.deepEqual(offline.profile, { id: input.profile.id, email, name: input.profile.name, role: 'user', key: input.profileKey, privateKey: null });
  setOfflineUnlockEnabled(email, false);
  assert.equal(entries.has(key), false);
  assert.equal(entries.has(consent), false);
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('an opted-in legacy record upgrades after a successful offline unlock, even without a profile snapshot', async ctx => {
  const entries = storage(ctx);
  const { input, masterKey } = await fixture();
  entries.set(consent, email);
  entries.set(key, JSON.stringify({ ...input, version: 1, savedAt: Date.now() }));
  assert.equal(hasOfflineUnlockRecord(email), true);
  await assert.rejects(unlockOfflineVaultWithMasterKey({ email }, null, new Uint8Array(32)));
  assert.equal(hasOfflineUnlockRecord(email), true);
  const result = await unlockOfflineVaultWithMasterKey({ email }, null, masterKey);
  assert.equal(result.profile.id, input.profile.id);
  assert.equal(JSON.parse(entries.get(key)!).version, 2);
  assert.equal(entries.get(key)!.includes(input.profile.name), false);
  assert.equal(entries.get(consent)!.includes(email), false);
  assert.equal((await unlockOfflineVaultWithMasterKey({ email }, null, masterKey)).profile.id, input.profile.id);
});

test('offline unlock rejects altered profiles, KDF context and mismatched accounts', async ctx => {
  const entries = storage(ctx);
  const { input, keys, masterKey } = await fixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  const record = JSON.parse(entries.get(key)!);
  await assert.rejects(unlockOfflineVaultWithMasterKey({ email: 'another@example.test' }, input.profile, masterKey));
  for (const change of [{ encryptedProfile: 'invalid' }, { kdfIterations: 5 }]) {
    entries.set(key, JSON.stringify({ ...record, ...change }));
    await assert.rejects(unlockOfflineVaultWithMasterKey({ email }, null, masterKey));
  }
});

test('switching accounts, sign-out or disabling consent during encryption prevents stale writes', async ctx => {
  const entries = storage(ctx);
  const { input, keys } = await fixture();
  for (const cancel of [clearOfflineUnlockRecord, () => setOfflineUnlockEnabled(email, false), () => setOfflineUnlockEnabled('another@example.test', true)]) {
    setOfflineUnlockEnabled(email, true);
    const pending = saveOfflineUnlockRecord(input, keys);
    cancel();
    await pending;
    assert.equal(entries.has(key), false);
  }
});

test('offline records require a wrapped key and complete, valid Argon2id settings', async ctx => {
  const entries = storage(ctx);
  const { input, keys } = await fixture();
  setOfflineUnlockEnabled(email, true);
  for (const invalid of [{ profileKey: 'unwrapped' }, { kdfType: 0 }, { kdfIterations: 1 }, { kdfMemory: 1024 }, { kdfParallelism: null },
    { kdfIterations: 2 }, { kdfMemory: 31 }, { kdfParallelism: 2 }, { kdfMemory: 64 }]) {
    await saveOfflineUnlockRecord({ ...input, ...invalid }, keys);
    assert.equal(entries.has(key), false);
    entries.set(key, JSON.stringify({ ...input, ...invalid, version: 1 }));
    assert.equal(hasOfflineUnlockRecord(email), false);
    entries.delete(key);
  }
  entries.set(key, JSON.stringify({ ...input, kdfType: undefined, version: 1 }));
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('startup removes the legacy profile copy and new snapshots stay in memory', ctx => {
  const entries = storage(ctx);
  ctx.after(clearProfileSnapshot);
  const key = 'nodewarden.web.profile-snapshot.v1';
  entries.set(key, JSON.stringify(args.profile));
  loadSession();
  assert.equal(entries.has(key), false);
  saveProfileSnapshot({ id: 'owner', email, name: 'Owner', role: 'admin', key: '2.wrapped', privateKey: '2.private',
    publicKey: 'public', masterPasswordHint: 'hint text' });
  assert.equal(entries.has(key), false);
  const profile = loadProfileSnapshot(email)!;
  assert.equal(profile.masterPasswordHint, undefined);
  assert.equal(profile.publicKey, undefined);
  assert.equal(profile.key, '');
  assert.equal(profile.privateKey, null);
});
