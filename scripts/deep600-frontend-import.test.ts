import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cipherToResponse, validateCipherEncryptedFieldsForCompatibility } from '../src/handlers/ciphers';
import { LIMITS } from '../src/config/limits';
import { createAccountSignatures } from '../webapp/src/lib/account-signatures';
import { getProfile, isAccountAnchorPinError } from '../webapp/src/lib/api/auth';
import { bytesToBase64, createXaesKey } from '../webapp/src/lib/crypto';

// deep600 frontend/import regressions:
//  MH2: offline snapshot MAC key inconsistency — sync paths keyed the
//       MAC with the vault encryption key while cached-load/incremental
//       paths used the public kid (symMacKey), so snapshots deleted
//       themselves and the kid could forge a MAC. All paths now pass
//       the encryption key and vault-cache derives the MAC key.
//  8:   a slow cross-tab full sync overwrote a newer patch; the CAS
//       could not tell the save was stale. A seen-generation guard
//       drops the stale save.
//  6:   custom-field value cap 100000 on import vs 10000 on sync
//       read-back nulled long fields.
//  7:   one oversized folder name poisoned its import chunk and every
//       later chunk; it is now skipped by name, the rest continues.
//  13:  account-signature anchor pin slot was keyed by the
//       server-presented email; changing the email re-opened TOFU.
//       The slot is bound to the stable account id, and finalizeLogin
//       awaits the pin check before entering the app.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- shared fakes: IndexedDB + localStorage ---------------------------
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
const localEntries = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: {
    getItem: (name: string) => localEntries.get(name) ?? null,
    setItem: (name: string, value: string) => localEntries.set(name, value),
    removeItem: (name: string) => localEntries.delete(name),
    key: (index: number) => [...localEntries.keys()][index] ?? null,
    get length() { return localEntries.size; },
  },
});

const tab1 = await import('../webapp/src/lib/vault-cache');
const tab2 = await import('../webapp/src/lib/vault-cache.ts?deep600tab2' as any);
const { loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } = tab1;

const ENC_KEY = Buffer.alloc(32, 21).toString('base64');
// The public kid: 16 bytes, present in every cipher EncString.
const KID = Buffer.alloc(16, 22).toString('base64');
const snapshotOf = (...ciphers: any[]): any => ({ ciphers, folders: [], sends: [] });

// --- MH2: one MAC key derivation, kid is never the key -----------------

test('MH2: snapshot saved with the encryption key verifies on load; the kid cannot verify or forge it', async () => {
  await saveCachedVaultCoreSnapshot('d600-mh2', 100, snapshotOf({ id: 'a', reprompt: 1 }), true, Date.now(), ENC_KEY);
  const genuine = structuredClone(idbRecords.get('d600-mh2'));
  assert.equal((await loadCachedVaultCoreSnapshot('d600-mh2', ENC_KEY))?.revisionStamp, 100,
    'same secret on save and load paths: snapshot does not delete itself');

  // Loading with the public kid must fail (it is not the MAC key).
  assert.equal(await loadCachedVaultCoreSnapshot('d600-mh2', KID), null);
  assert.equal(idbRecords.has('d600-mh2'), true,
    'kid is no key material: load fails closed without wiping the record');
  assert.equal((await loadCachedVaultCoreSnapshot('d600-mh2', ENC_KEY))?.revisionStamp, 100,
    'genuine key still verifies after the kid-keyed attempt');

  // A record forged with the kid under the old direct-HMAC scheme
  // (reprompt cleared, stamp legitimized) is rejected.
  const forged = structuredClone(genuine);
  forged.snapshot.ciphers[0].reprompt = 0;
  forged.revisionStamp = 999999;
  const generation = genuine.integrity.generation + 1;
  const payload = JSON.stringify([
    'bitkey.vault-snapshot.v3', forged.cacheKey, forged.revisionStamp,
    true, forged.sendsEnabled === true, forged.savedAt, generation,
    genuine.integrity.mac, forged.snapshot,
  ]);
  forged.integrity = {
    v: 2, generation, prevHash: genuine.integrity.mac, keyed: true,
    mac: createHmac('sha256', Buffer.from(KID, 'base64')).update(payload).digest('hex'),
  };
  idbRecords.set('d600-mh2', forged);
  assert.equal(await loadCachedVaultCoreSnapshot('d600-mh2', ENC_KEY), null,
    'kid-forged MAC must not verify under the derived key');
  assert.equal(idbRecords.has('d600-mh2'), false);

  // Even direct HMAC with the encryption key (pre-deep600 sync path)
  // no longer verifies: the MAC key is domain-separated derived, and
  // old snapshots are rebuilt by the next sync.
  const legacy = structuredClone(genuine);
  legacy.integrity = {
    ...genuine.integrity,
    mac: createHmac('sha256', Buffer.from(ENC_KEY, 'base64'))
      .update(JSON.stringify([
        'bitkey.vault-snapshot.v3', legacy.cacheKey, legacy.revisionStamp,
        true, legacy.sendsEnabled === true, legacy.savedAt,
        legacy.integrity.generation, legacy.integrity.prevHash, legacy.snapshot,
      ])).digest('hex'),
  };
  idbRecords.set('d600-mh2', legacy);
  assert.equal(await loadCachedVaultCoreSnapshot('d600-mh2', ENC_KEY), null,
    'pre-deep600 snapshot is invalidated, not trusted');
});

test('MH2: every App snapshot path passes symEncKey, never symMacKey', () => {
  const app = read('webapp/src/App.tsx');
  assert.match(app, /getCachedVaultCoreSnapshot\(vaultCacheKey, session\.symEncKey\)/);
  assert.match(app, /saveIncrementalVaultCoreSnapshot\(vaultCacheKey, nextSnapshot, sessionRef\.current\.symEncKey\)/);
  assert.equal(app.match(/integritySecret: session\?\.symEncKey/g)?.length, 3,
    'all full-sync paths pass the encryption key');
  assert.doesNotMatch(app, /integritySecret: session\?\.symMacKey/);
  assert.doesNotMatch(app, /getCachedVaultCoreSnapshot\([^)]*symMacKey/);
  assert.doesNotMatch(app, /saveIncrementalVaultCoreSnapshot\([^)]*symMacKey/);
});

// --- 8: stale full sync must not overwrite a newer patch ---------------

test('8: slow full sync in one tab does not overwrite a newer cross-tab patch', async () => {
  // Tab 1 starts a full sync: it loads the basis snapshot first
  // (loadVaultCoreSyncSnapshot always does).
  await saveCachedVaultCoreSnapshot('d600-stale', 100, snapshotOf({ id: 'base' }), true, Date.now(), ENC_KEY);
  assert.equal((await tab1.loadCachedVaultCoreSnapshot('d600-stale', ENC_KEY))?.revisionStamp, 100);

  // Tab 2 patches the vault meanwhile (incremental, dirty stamp).
  assert.ok(await tab2.loadCachedVaultCoreSnapshot('d600-stale', ENC_KEY));
  await tab2.saveCachedVaultCoreSnapshot('d600-stale', 0, snapshotOf({ id: 'base' }, { id: 'patched' }), false, Date.now(), ENC_KEY);
  const patched = structuredClone(idbRecords.get('d600-stale'));
  assert.equal(patched.snapshot.ciphers.length, 2);

  // Tab 1's slow full sync finishes with pre-patch state and tries to
  // save it verified at the old revision: dropped, patch survives.
  await tab1.saveCachedVaultCoreSnapshot('d600-stale', 100, snapshotOf({ id: 'base' }), true, Date.now(), ENC_KEY);
  assert.deepEqual(idbRecords.get('d600-stale'), patched,
    'stale full sync must not overwrite the newer patch');
  const loaded = await tab2.loadCachedVaultCoreSnapshot('d600-stale', ENC_KEY);
  assert.equal(loaded?.snapshot.ciphers.length, 2, 'patched snapshot still loads');

  // Tab 1 revalidates: it loads the patched basis, then its fresh
  // full sync (newer revision, both ciphers) lands normally.
  assert.ok(await tab1.loadCachedVaultCoreSnapshot('d600-stale', ENC_KEY));
  await tab1.saveCachedVaultCoreSnapshot('d600-stale', 200, snapshotOf({ id: 'base' }, { id: 'patched' }), true, Date.now(), ENC_KEY);
  assert.equal(idbRecords.get('d600-stale').revisionStamp, 200);
  assert.equal((await tab1.loadCachedVaultCoreSnapshot('d600-stale', ENC_KEY))?.revisionStamp, 200);
});

// --- 6: custom-field caps aligned ---------------------------------------

test('6: long custom field within the import cap reads back intact; over-cap is rejected by name', () => {
  const enc = (length: number) => `2.${Buffer.alloc(16, 3).toString('base64')}|${'A'.repeat(length)}|${Buffer.alloc(32, 4).toString('base64')}`;
  const longValue = enc(50000);
  assert.ok(longValue.length > 10000 && longValue.length <= LIMITS.request.cipherFieldValueMaxEncLength);
  const cipher: any = {
    id: 'c1', userId: 'u1', type: 1, folderId: null, name: enc(32), notes: null,
    favorite: false, reprompt: 0, key: null,
    fields: [{ name: enc(32), value: longValue, type: 0, linkedId: null }],
    createdAt: 'now', updatedAt: 'now', deletedAt: null, archivedAt: null,
  };
  assert.equal(validateCipherEncryptedFieldsForCompatibility(cipher), null,
    'within-cap long field is accepted at write/import time');
  const response = cipherToResponse(cipher) as any;
  assert.equal(response.fields[0].value, longValue,
    'sync read-back must not null a field the import cap accepted');

  const overCap = { ...cipher, fields: [{ name: enc(32), value: enc(LIMITS.request.cipherFieldValueMaxEncLength), type: 0, linkedId: null }] };
  assert.ok(overCap.fields[0].value.length > LIMITS.request.cipherFieldValueMaxEncLength);
  assert.match(validateCipherEncryptedFieldsForCompatibility(overCap) || '',
    new RegExp(`Cipher field value must be an encrypted string up to ${LIMITS.request.cipherFieldValueMaxEncLength}`),
    'over-cap import is rejected explicitly with the cap named');
});

// --- 7: oversized folder name skipped, rest continues -------------------

test('7: server skips an oversized folder instead of rejecting the whole import', () => {
  const source = read('src/handlers/import.ts');
  assert.doesNotMatch(source, /folders\.some\(\(folder\) => folder && typeof folder === 'object'/,
    'no whole-batch folder-name rejection');
  assert.match(source, /skippedFolders\.push\(/);
  assert.match(source, /X-Import-Skipped-Folders/);
  assert.match(source, /skippedFolders,/);
});

test('7: client precheck drops the oversized folder before chunking', () => {
  const source = read('webapp/src/components/ImportPage.tsx');
  assert.match(source, /oversizedFolderIndexes/);
  assert.match(source, /keptFolderIndex\.get\(rel\.value\)/,
    'relationships to kept folders are remapped, dropped-folder items import unfiled');
});

// --- 13: anchor pin bound to account id, checked before entering app ---

test('13: changing the presented email does not re-open anchor TOFU', async (ctx) => {
  const oldConfirm = Object.getOwnPropertyDescriptor(globalThis, 'confirm');
  ctx.after(() => {
    if (oldConfirm) Object.defineProperty(globalThis, 'confirm', oldConfirm);
    else delete (globalThis as any).confirm;
  });
  let confirmCalls = 0;
  Object.defineProperty(globalThis, 'confirm', {
    configurable: true,
    value: () => { confirmCalls += 1; return false; },
  });

  const anchorProfile = async (seed: number, email: string, id = 'd600-user-1') => {
    const publicKeyBytes = new Uint8Array(64).fill(seed);
    const signatures = await createAccountSignatures(publicKeyBytes, createXaesKey());
    return {
      id, email, name: 'Pin', key: 'key', role: 'admin',
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          publicKey: bytesToBase64(publicKeyBytes),
          signedPublicKey: signatures.signedPublicKey,
        },
        signatureKeyPair: { verifyingKey: signatures.verifyingKey },
        securityState: { securityState: signatures.securityState },
      },
    };
  };
  const fetchProfile = (profile: unknown) => getProfile(async () => Response.json(profile));

  const original = await anchorProfile(1, 'pin600@example.test');
  await fetchProfile(original);
  assert.ok([...localEntries.keys()].some((key) => key.includes('account-anchor-pin.v1:id:d600-user-1')),
    'pin slot is bound to the stable account id');
  assert.ok(![...localEntries.keys()].some((key) => key.includes('pin600%40example.test')),
    'pin slot is not keyed by email');

  // Server changes the presented email AND replaces the whole anchor:
  // same account id, so the pin still applies and refusal blocks.
  const replaced = await anchorProfile(2, 'attacker@example.test');
  await assert.rejects(fetchProfile(replaced), (error: unknown) => {
    assert.ok(isAccountAnchorPinError(error), 'pin failure is distinguishable for finalizeLogin');
    assert.match((error as Error).message, /not confirmed/i);
    return true;
  });
  assert.equal(confirmCalls, 1, 'replaced anchor prompts instead of silently re-pinning');
  await fetchProfile(original);

});

test('13: pin check runs in completeLogin; profile pin failure tears down and clears offline record', () => {
  const app = read('webapp/src/App.tsx');
  const finalize = app.slice(app.indexOf('async function finalizeLogin'), app.indexOf('async function handleLogin'));
  // Token-material pin check settles inside completeLogin, before the
  // offline record is written and before finalizeLogin enters the app.
  const auth = read('webapp/src/lib/app-auth.ts');
  const complete = auth.slice(auth.indexOf('export async function completeLogin'));
  assert.ok(complete.indexOf('await verifyProfileAccountKeys(profile);') >= 0
    && complete.indexOf('await verifyProfileAccountKeys(profile);')
      < complete.indexOf('saveOfflineThenRefreshWithHydratedProfile'),
    'pin check settles before any offline record is written');
  // A different anchor from the profile endpoint tears the session
  // down and clears the offline record instead of being swallowed.
  assert.match(finalize, /void login\.profilePromise\.then\(/);
  assert.match(finalize,
    /isAccountAnchorPinError\(error\)\) \{\s+clearOfflineUnlockRecord\(\);\s+logoutNow\(\{ broadcast: false \}\);/);
});
