import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import { decryptPasswordProtectedExport, readBitwardenZipPayload } from '../webapp/src/components/ImportPage';
import { buildPasswordProtectedBitwardenJsonString, encryptZipBytesWithPassword } from '../webapp/src/lib/export-formats';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { buildCipherImportPayload } from '../webapp/src/lib/api/vault';
import { bytesToBase64, createXaesKey, decryptStr, encryptLegacyBw, hkdfExpand } from '../webapp/src/lib/crypto';
import { broadcastLockSync, createLockSyncReceiver, parseLockSyncMessage } from '../webapp/src/lib/lock-sync';
import {
  hasOfflineUnlockExpired,
  hasOfflineUnlockRecord,
  saveOfflineUnlockRecord,
  setOfflineUnlockEnabled,
  unlockOfflineVaultWithMasterKey,
} from '../webapp/src/lib/offline-auth';
import { isVaultSnapshotExpired, loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } from '../webapp/src/lib/vault-cache';

// Regression tests for the deep30b import/lock fixes:
// 1. Imported passwords (and file/ZIP passwords) keep exact whitespace in
//    every format; usernames may still be trimmed.
// 2. Wrong-format / partially dropped imports report skipped counts and a
//    zero-item import fails instead of reporting success.
// 3. Lock/logout in one tab locks other tabs (BroadcastChannel + storage).
// 4. Offline unlock records and vault snapshots expire after 30 days.

const SPACED = '  pass word  ';

function loginOf(payload: ReturnType<typeof parseImportPayloadBySource>, index = 0) {
  return payload.ciphers[index].login as Record<string, unknown>;
}

test('CSV formats keep exact password whitespace and trim usernames', () => {
  const chrome = parseImportPayloadBySource('chrome',
    `name,url,username,password,note\nSite,https://x.test," alice ","${SPACED}",hi\n`);
  assert.equal(loginOf(chrome).password, SPACED);
  assert.equal(loginOf(chrome).username, 'alice');

  const lastpass = parseImportPayloadBySource('lastpass',
    `url,username,password,extra,name,grouping,fav\nhttps://x.test,alice,"${SPACED}",,Site,,0\n`);
  assert.equal(loginOf(lastpass).password, SPACED);

  const safari = parseImportPayloadBySource('safari_csv',
    `Title,URL,Username,Password,Notes,OTPAuth\nSite,https://x.test,alice,"${SPACED}",,\n`);
  assert.equal(loginOf(safari).password, SPACED);

  const keeper = parseImportPayloadBySource('keeper_csv',
    `Folder,Site,alice,"${SPACED}",https://x.test,note,extra\n`);
  assert.equal(loginOf(keeper).password, SPACED);

  const msecure = parseImportPayloadBySource('msecure_csv',
    `Site,Login,Folder,note,URL|1|https://x.test,Username|1| alice ,Password|1|${SPACED}\n`);
  assert.equal(loginOf(msecure).password, SPACED);
  assert.equal(loginOf(msecure).username, 'alice');

  const zoho = parseImportPayloadBySource('zohovault_csv',
    `Password Name,Password URL,SecretData\nSite,https://x.test,"Username: alice\nPassword: ${SPACED}"\n`);
  assert.equal(loginOf(zoho).password, SPACED);
  assert.equal(loginOf(zoho).username, 'alice');
});

test('Bitwarden CSV keeps login and secret custom-field whitespace', () => {
  const payload = parseImportPayloadBySource('bitwarden_csv',
    'folder,favorite,type,name,notes,fields,login_uri,login_username,login_password,login_totp\n' +
    `,,login,Site,,"API Password: ${SPACED}",https://x.test,alice,"${SPACED}",\n`);
  assert.equal(loginOf(payload).password, SPACED);
  const fields = payload.ciphers[0].fields as Array<Record<string, unknown>>;
  const apiField = fields.find((f) => f.name === 'API Password');
  assert.equal(apiField?.value, SPACED);
  assert.equal(apiField?.type, 1, 'password-named custom field is hidden');
});

test('JSON formats keep exact password whitespace', () => {
  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [{ title: 'Site', template_type: 'login.default', fields: [
      { type: 'username', value: ' alice ' },
      { type: 'password', value: SPACED },
    ] }],
  }));
  assert.equal(loginOf(enpass).password, SPACED);
  assert.equal(loginOf(enpass).username, 'alice');

  const proton = parseImportPayloadBySource('protonpass_json', JSON.stringify({
    vaults: { v1: { name: 'Vault', items: [
      { state: 1, data: { type: 'login', metadata: { name: 'Site' }, content: { itemUsername: 'alice', password: SPACED } } },
      { state: 2, data: { type: 'login', metadata: { name: 'Trashed' }, content: { password: 'x' } } },
      { state: 1, data: { type: 'mystery', metadata: { name: 'Unknown' }, content: {} } },
    ] } },
  }));
  assert.equal(proton.ciphers.length, 1);
  assert.equal(loginOf(proton).password, SPACED);
  assert.equal(proton.skippedCount, 2, 'trashed + unknown-type items are counted');

  const passman = parseImportPayloadBySource('passman_json', JSON.stringify([
    { label: 'Site', username: 'alice', password: SPACED, custom_fields: [
      { field_type: 'password', label: 'Second', value: SPACED },
    ] },
  ]));
  assert.equal(loginOf(passman).password, SPACED);
  const fields = passman.ciphers[0].fields as Array<Record<string, unknown>>;
  assert.equal(fields[0]?.value, SPACED);
  assert.equal(fields[0]?.type, 1);

  const bitwarden = normalizeBitwardenImport({
    folders: [{ id: 'f1', name: '' }, { id: 'f2', name: 'Keep' }],
    items: [{ type: 1, name: 'Site', login: { username: 'alice', password: SPACED } }],
  });
  assert.equal((bitwarden.ciphers[0].login as Record<string, unknown>).password, SPACED);
  assert.equal(bitwarden.skippedCount, 1, 'unnamed folder drop is counted');
});

test('1Password formats keep exact password whitespace and count archived items', () => {
  const csv = parseImportPayloadBySource('onepassword_mac_csv',
    `title,type,username,password\nSite,login,alice,"${SPACED}"\n`);
  assert.equal(loginOf(csv).password, SPACED);

  const pux = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Vault' }, items: [
      { state: 'active', categoryUuid: '001', overview: { title: 'Site' },
        details: { loginFields: [
          { designation: 'username', value: 'alice' },
          { designation: 'password', value: SPACED },
        ] } },
      { state: 'archived', categoryUuid: '001', overview: { title: 'Old' }, details: {} },
    ] }] }],
  }));
  assert.equal(pux.ciphers.length, 1);
  assert.equal(loginOf(pux).password, SPACED);
  assert.equal(pux.skippedCount, 1, 'archived item is counted');
});

test('spaces-only passwords survive import encryption', async () => {
  const payload = parseImportPayloadBySource('chrome',
    'name,url,username,password\nSite,https://x.test,alice,"   "\n');
  assert.equal(loginOf(payload).password, '   ');
  const draft = importCipherToDraft(payload.ciphers[0], null);
  assert.equal(draft.loginPassword, '   ');
  const keys = createXaesKey();
  const session = { email: 'a@example.test', symEncKey: bytesToBase64(keys.enc), symMacKey: bytesToBase64(keys.kid) } as any;
  const built = await buildCipherImportPayload(session, draft);
  const encrypted = (built.login as Record<string, unknown>).password as string;
  assert.ok(encrypted, 'spaces-only password must not encrypt to null');
  assert.equal(await decryptStr(encrypted, keys.enc, keys.kid), '   ');
});

test('wrong-format and partially dropped imports report skipped counts', () => {
  // Chrome file parsed as Dashlane: header validation rejects it outright.
  assert.throws(() => parseImportPayloadBySource('dashlane_csv',
    'name,url,username,password\nSite,https://x.test,alice,secret\n'), /does not match the selected format/);

  const keepassx = parseImportPayloadBySource('keepassx_csv',
    'Group,Title,Username,Password,URL,Notes,TOTP\nRoot,Site,alice,secret,https://x.test,,\nRoot,,alice,secret,,,\n');
  assert.equal(keepassx.ciphers.length, 1);
  assert.equal(keepassx.skippedCount, 1, 'title-less row is counted');

  const nordpass = parseImportPayloadBySource('nordpass_csv',
    `type,name,username,password,url\npassword,Site,alice,"${SPACED}",https://x.test\nweird,Thing,,,,\n,Empty,,,,\n`);
  assert.equal(nordpass.ciphers.length, 1);
  assert.equal(loginOf(nordpass).password, SPACED);
  assert.equal(nordpass.skippedCount, 2, 'unknown and empty types are counted');

  // The zero-item guard and the warning summary are wired in the UI layer.
  const importPage = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.ok(importPage.includes('assertImportPayloadNotEmpty(payload)'));
  assert.ok(importPage.includes("t('txt_import_no_items_found'"));
  assert.ok(importPage.includes("t('txt_import_skipped_warning'"));
  assert.ok(importPage.includes("t('txt_import_completed_with_warnings'"));
});

test('file and ZIP passwords keep exact whitespace, including spaces-only', async () => {
  const kdf = { kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 } as const;
  const doc = JSON.parse(await buildPasswordProtectedBitwardenJsonString({
    plaintextJson: '{"items":[]}', password: '   ', kdf,
  }));
  assert.deepEqual(await decryptPasswordProtectedExport(doc, '   '), { items: [] });
  await assert.rejects(decryptPasswordProtectedExport(doc, '  '));
  await assert.rejects(decryptPasswordProtectedExport(doc, ''));

  const zipBytes = zipSync({ 'data.json': strToU8('{"items":[]}') });
  const encrypted = await encryptZipBytesWithPassword(zipBytes, '  zip pass  ');
  assert.equal(encrypted.encrypted, true);
  const file = new File([encrypted.bytes as BlobPart], 'export.zip');
  const bundle = await readBitwardenZipPayload(file, '  zip pass  ');
  assert.equal(bundle.jsonText, '{"items":[]}');
  await assert.rejects(readBitwardenZipPayload(file, 'zip pass'));
});

test('lock sync receiver validates, ignores own tab and dedupes transports', () => {
  const actions: string[] = [];
  const receive = createLockSyncReceiver((a) => actions.push(a), 'tab-self');
  receive({ type: 'lock', senderId: 'tab-other', nonce: 'n1', at: 1 });
  receive(JSON.stringify({ type: 'lock', senderId: 'tab-other', nonce: 'n1', at: 1 })); // storage copy
  receive({ type: 'logout', senderId: 'tab-self', nonce: 'n2', at: 2 }); // own tab
  receive({ type: 'unlock', senderId: 'tab-other', nonce: 'n3', at: 3 }); // never synced
  receive('not json');
  receive(null);
  receive({ type: 'logout', senderId: 'tab-other', nonce: 'n4', at: 4 });
  assert.deepEqual(actions, ['lock', 'logout']);
  assert.equal(parseLockSyncMessage({ type: 'lock', senderId: '', nonce: 'x' }), null);
});

function fakeStorage(ctx: TestContext) {
  const entries = new Map<string, string>();
  const old = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  ctx.after(() => {
    if (old) Object.defineProperty(globalThis, 'localStorage', old);
    else delete (globalThis as any).localStorage;
  });
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: {
    getItem: (name: string) => entries.get(name) ?? null,
    setItem: (name: string, value: string) => entries.set(name, value),
    removeItem: (name: string) => entries.delete(name),
  } });
  return entries;
}

test('broadcastLockSync writes a secret-free storage fallback message', ctx => {
  const entries = fakeStorage(ctx);
  broadcastLockSync('lock');
  const raw = entries.get('bitkey.lock-sync.v1');
  assert.ok(raw);
  const message = parseLockSyncMessage(raw);
  assert.equal(message?.type, 'lock');
  assert.ok(message?.senderId && message?.nonce);
  assert.deepEqual(Object.keys(JSON.parse(raw!)).sort(), ['at', 'nonce', 'senderId', 'type']);
});

test('App wiring: lock/logout broadcast, remote lock clears keys and caches', () => {
  const app = readFileSync(new URL('../webapp/src/App.tsx', import.meta.url), 'utf8');
  assert.ok(app.includes("broadcastLockSync('lock')"));
  assert.ok(app.includes("broadcastLockSync('logout')"));
  assert.ok(app.includes('subscribeLockSync('));
  assert.ok(app.includes('logoutNow({ broadcast: false, revoke: false })'));
  assert.ok(app.includes('lockCurrentSession({ broadcast: false })'));
  const lockBody = app.slice(app.indexOf('function lockCurrentSession'), app.indexOf('function handleLock'));
  assert.ok(lockBody.includes('delete nextSession.symEncKey'));
  assert.ok(lockBody.includes('delete nextSession.symMacKey'));
  assert.ok(lockBody.includes('setDecryptedCiphers([])'));
  assert.ok(lockBody.includes('queryClient.clear()'));
});

const OFFLINE_KEY = 'nodewarden.web.offline-unlock.v1';
const email = 'owner@example.test';

async function offlineFixture() {
  const masterKey = crypto.getRandomValues(new Uint8Array(32));
  const vault = createXaesKey();
  const profileKey = await encryptLegacyBw(
    vault.encoded, await hkdfExpand(masterKey, 'enc', 32), await hkdfExpand(masterKey, 'mac', 32));
  const keys = { symEncKey: bytesToBase64(vault.enc), symMacKey: bytesToBase64(vault.kid) };
  const input = {
    email,
    profile: { id: 'owner-id', email, name: 'Owner', key: profileKey, privateKey: null, role: 'user' as const },
    profileKey, kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
  };
  return { masterKey, keys, input };
}

test('offline unlock record expires after 30 days and requires online sign-in', async ctx => {
  const entries = fakeStorage(ctx);
  const { input, keys, masterKey } = await offlineFixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  assert.equal(hasOfflineUnlockRecord(email), true);
  assert.equal(hasOfflineUnlockExpired(email), false);
  await unlockOfflineVaultWithMasterKey({ email }, null, masterKey);

  // Simulate the record ageing past its expiry.
  const record = JSON.parse(entries.get(OFFLINE_KEY)!);
  record.expiresAt = Date.now() - 1000;
  entries.set(OFFLINE_KEY, JSON.stringify(record));
  assert.equal(hasOfflineUnlockRecord(email), false);
  assert.equal(entries.has(OFFLINE_KEY), false, 'expired record is deleted');
  assert.equal(hasOfflineUnlockExpired(email), true, 'expired marker drives the online sign-in hint');
  await assert.rejects(unlockOfflineVaultWithMasterKey({ email }, null, masterKey));

  // A fresh online sign-in saves a new record and clears the marker.
  await saveOfflineUnlockRecord(input, keys);
  assert.equal(hasOfflineUnlockRecord(email), true);
  assert.equal(hasOfflineUnlockExpired(email), false);
});

test('legacy offline records without expiry are treated as expired', async ctx => {
  const entries = fakeStorage(ctx);
  const { input, keys } = await offlineFixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  const record = JSON.parse(entries.get(OFFLINE_KEY)!);
  delete record.expiresAt;
  entries.set(OFFLINE_KEY, JSON.stringify(record));
  assert.equal(hasOfflineUnlockRecord(email), false);
  assert.equal(hasOfflineUnlockExpired(email), true);

  // Tampered far-future expiry is also rejected.
  await saveOfflineUnlockRecord(input, keys);
  const tampered = JSON.parse(entries.get(OFFLINE_KEY)!);
  tampered.expiresAt = Date.now() + 365 * 24 * 60 * 60 * 1000;
  entries.set(OFFLINE_KEY, JSON.stringify(tampered));
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('offline vault snapshot expires after 30 days', async ctx => {
  const records = new Map<string, any>();
  const complete = (result: unknown) => {
    const request: any = { result, onsuccess: () => {}, onerror: () => {}, onupgradeneeded: () => {}, onblocked: () => {} };
    queueMicrotask(() => request.onsuccess());
    return request;
  };
  const store = {
    get: (key: string) => complete(records.get(key)),
    put: (value: any) => complete(records.set(value.cacheKey, value)),
    delete: (key: string) => complete(records.delete(key)),
  };
  const old = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  ctx.after(() => {
    if (old) Object.defineProperty(globalThis, 'indexedDB', old);
    else delete (globalThis as any).indexedDB;
  });
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: {
    open: () => complete({ transaction: () => ({ objectStore: () => store, onerror: null, onabort: null }) }),
  } });

  const snapshot = { ciphers: [{ id: 'a' }], folders: [], sends: [] } as any;
  await saveCachedVaultCoreSnapshot('fresh', 123, snapshot, true, Date.now(), Buffer.alloc(32, 7).toString('base64'));
  assert.equal((await loadCachedVaultCoreSnapshot('fresh', Buffer.alloc(32, 7).toString('base64')))?.revisionStamp, 123);

  records.set('stale', {
    cacheKey: 'stale', revisionStamp: 123, stampVerified: true, sendsEnabled: false,
    savedAt: Date.now() - 31 * 24 * 60 * 60 * 1000, snapshot,
  });
  assert.equal(await loadCachedVaultCoreSnapshot('stale', Buffer.alloc(32, 7).toString('base64')), null);
  assert.equal(records.has('stale'), false, 'expired snapshot is deleted');

  assert.equal(isVaultSnapshotExpired(Date.now()), false);
  assert.equal(isVaultSnapshotExpired(Date.now() - 31 * 24 * 60 * 60 * 1000), true);
  assert.equal(isVaultSnapshotExpired(undefined), true);
  assert.equal(isVaultSnapshotExpired(Date.now() + 60 * 60 * 1000), true);
});
