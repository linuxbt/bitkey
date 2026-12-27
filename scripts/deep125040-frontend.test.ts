import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isPublicSendLocation } from '../webapp/src/lib/i18n';

// deep125040 batch E (frontend lows):
// E1 root spellcheck=false inherited site-wide.
// E2 in-memory vault snapshot stores the sanitized copy (3 sets),
//    return values unchanged.
// E3 custom-field modal text counts toward the dirty-draft guard.
// E4 connector auto-execute only behind allowlisted ancestors.
// E5 locale storage reload skips public Send routes.
// E6 lock/logout remove the shared last-activity stamp.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('E1: root disables spellcheck for the whole app', () => {
  const main = read('webapp/src/main.tsx');
  assert.match(main, /root\.setAttribute\('spellcheck', 'false'\)/);
});

test('E2: memory snapshot is sanitized, caller snapshot unchanged', async () => {
  (globalThis as Record<string, unknown>).__BITKEY_ENABLE_SEND__ = true;
  const sync = await import('../webapp/src/lib/api/vault-sync');
  const body = {
    revisionStamp: 1000,
    ciphers: [{ id: 'c1', name: 'enc-name', decName: 'plain name' }],
    folders: [{ id: 'f1', name: 'enc-folder', decName: 'plain folder' }],
    sends: [{
      id: 's1', password: 'verifier', emails: ['a@example.test'],
      shareUrl: 'https://example.test/#/send/x/y', decName: 'plain send',
    }],
  };
  const authedFetch = async (input: string) => {
    if (input.includes('/api/accounts/revision-date')) return Response.json(1000);
    if (input.includes('/api/sync')) return Response.json(body);
    throw new Error(`unexpected fetch ${input}`);
  };
  // storeValidatedSnapshot: the returned snapshot is the original.
  const first: any = await sync.loadVaultCoreSyncSnapshot(authedFetch as any, 'deep125040-e2');
  assert.equal(first.ciphers[0].decName, 'plain name');
  // …but the in-memory copy carries no decrypted fields.
  const memory: any = await sync.getCachedVaultCoreSnapshot('deep125040-e2');
  assert.equal(memory.ciphers[0].name, 'enc-name');
  assert.equal('decName' in memory.ciphers[0], false);
  assert.equal('decName' in memory.folders[0], false);
  assert.equal(memory.sends[0].password, '1');
  assert.equal('emails' in memory.sends[0], false);
  assert.equal('shareUrl' in memory.sends[0], false);
  assert.equal('decName' in memory.sends[0], false);
  // renewValidatedSnapshot (stamp validates, <1 day old): still sanitized.
  const second: any = await sync.loadVaultCoreSyncSnapshot(authedFetch as any, 'deep125040-e2');
  assert.equal('decName' in second.ciphers[0], false);
  // saveIncrementalVaultCoreSnapshot: patch object untouched, memory clean.
  const patch: any = {
    ciphers: [{ id: 'c2', name: 'enc2', decName: 'plain2' }],
    folders: [],
    sends: [],
  };
  await sync.saveIncrementalVaultCoreSnapshot('deep125040-e2', patch);
  assert.equal(patch.ciphers[0].decName, 'plain2');
  const patched: any = await sync.getCachedVaultCoreSnapshot('deep125040-e2');
  assert.equal(patched.ciphers[0].id, 'c2');
  assert.equal('decName' in patched.ciphers[0], false);
  // Exactly the three unsanitized-source sets sanitize; the two
  // sets fed by loadCachedVaultCoreSnapshot are already sanitized.
  const source = read('webapp/src/lib/api/vault-sync.ts');
  assert.equal(source.match(/sanitizeSnapshotForCache\(/g)?.length, 3);
  assert.match(read('webapp/src/lib/vault-cache.ts'),
    /export function sanitizeSnapshotForCache/);
});

test('E3: field-modal text makes the draft dirty', () => {
  const page = read('webapp/src/components/VaultPage.tsx');
  assert.match(page,
    /current\.fieldModalOpen && \(current\.fieldLabel \|\| current\.fieldValue\)/);
  assert.match(page, /draftStateRef\.current = \{[^}]*fieldModalOpen, fieldLabel, fieldValue/);
});

test('E4: connector click-only unless every ancestor is allowlisted', async () => {
  const connector: any = await import('../webapp/public/webauthn-connector.js');
  const origin = 'https://vault.example.test';
  const official = connector.OFFICIAL_EXTENSION_ORIGINS[0];
  // Allowlisted: top-level, same origin, official extension, desktop.
  for (const ancestors of [
    [],
    undefined,
    [origin],
    [official],
    ['bw-desktop-file://bundle'],
    [official, origin],
    ['bw-desktop-file://bundle', origin],
  ]) {
    assert.equal(connector.ancestorRequiresClick(ancestors, origin), false,
      JSON.stringify(ancestors));
  }
  // Everything else is click-only, opaque "null" included.
  for (const ancestors of [
    ['https://evil.example.test'],
    ['http://evil.example.test'],
    ['null'],
    ['file://'],
    ['chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
    ['moz-extension://abc'],
    ['safari-web-extension://abc'],
    [''],
    [origin, 'null'],
    [official, 'https://evil.example.test'],
    ['bw-desktop-file://evil'],
  ]) {
    assert.equal(connector.ancestorRequiresClick(ancestors, origin), true,
      JSON.stringify(ancestors));
  }
});

test('E5: locale reload skips public Send routes only', () => {
  assert.equal(isPublicSendLocation('/', '#/send/abc/key'), true);
  assert.equal(isPublicSendLocation('/send/abc/key', ''), true);
  assert.equal(isPublicSendLocation('/send', ''), true);
  assert.equal(isPublicSendLocation('/', '#/sends'), false);
  assert.equal(isPublicSendLocation('/sends', ''), false);
  assert.equal(isPublicSendLocation('/', '#/vault'), false);
  assert.equal(isPublicSendLocation('/login', ''), false);
  // A hash route wins over the pathname, as in App's routeLocation.
  assert.equal(isPublicSendLocation('/send/abc/key', '#/vault'), false);
  const i18n = read('webapp/src/lib/i18n.ts');
  assert.match(i18n,
    /isPublicSendLocation\(window\.location\.pathname, window\.location\.hash\)\) return;/);
});

test('E6: lock and logout remove the last-activity stamp', () => {
  const app = read('webapp/src/App.tsx');
  assert.equal(
    app.match(/safeLocalStorageRemove\(LAST_ACTIVITY_STORAGE_KEY\)/g)?.length, 2);
  assert.match(app, /window\.localStorage\.removeItem\(key\)/);
  // Removal sits in both cleanup paths, before the phase change.
  const lock = app.slice(app.indexOf('function lockCurrentSession'),
    app.indexOf('function handleLock'));
  const logoutStart = app.indexOf('function logoutNow');
  const logout = app.slice(logoutStart,
    app.indexOf('forcedLogoutRef.current =', logoutStart));
  assert.match(lock, /safeLocalStorageRemove\(LAST_ACTIVITY_STORAGE_KEY\)/);
  assert.match(logout, /safeLocalStorageRemove\(LAST_ACTIVITY_STORAGE_KEY\)/);
});
