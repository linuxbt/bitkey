import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import {
  parseStoredLockSyncForResume,
  subscribeLockSync,
} from '../webapp/src/lib/lock-sync';
import {
  buildCipherSearchText,
  driversLicenseListSubtitle,
  maskedDocumentNumber,
  passportListSubtitle,
} from '../webapp/src/components/vault/vault-page-helpers';

// Regression tests for the frontend lock/reprompt fixes:
// 11. A tab restored from bfcache or resumed after freezing must not miss a
//     cross-tab lock/logout: subscribeLockSync re-reads the persisted
//     message on pageshow / visibilitychange-to-visible and applies it,
//     without replaying a lock that predates this tab (which the user has
//     since deliberately unlocked past) or one it already handled.
// 12. Reprompt items must not leak their full license/passport number in
//     the vault list subtitle, and their gated plaintext must not sit in
//     the search index where the search box could probe it.
//
// Run: npx tsx --tsconfig webapp/tsconfig.json \
//        --import ./scripts/offline-workers-loader.mjs \
//        --test scripts/lock-reprompt-regressions.test.ts

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- (11) stored-message resume decision ---

test('resume re-read applies only locks broadcast after this tab subscribed', () => {
  const subscribedAt = 1_000_000;
  const missed = { type: 'lock', senderId: 'tab-other', nonce: 'n1', at: subscribedAt + 5_000 };
  assert.equal(parseStoredLockSyncForResume(JSON.stringify(missed), subscribedAt)?.type, 'lock');
  assert.equal(parseStoredLockSyncForResume(missed, subscribedAt)?.nonce, 'n1');

  // Predates this page: the user opened this tab afterwards and unlocked
  // deliberately; replaying it would lock a vault nobody asked to lock.
  const stale = { ...missed, nonce: 'n0', at: subscribedAt - 5_000 };
  assert.equal(parseStoredLockSyncForResume(JSON.stringify(stale), subscribedAt), null);

  // No usable timestamp / malformed payloads never apply on resume.
  assert.equal(parseStoredLockSyncForResume({ ...missed, at: 0 }, subscribedAt), null);
  assert.equal(parseStoredLockSyncForResume('not json', subscribedAt), null);
  assert.equal(parseStoredLockSyncForResume(null, subscribedAt), null);
  assert.equal(parseStoredLockSyncForResume({ ...missed, type: 'unlock' }, subscribedAt), null);
});

function fakeBrowserGlobals(ctx: TestContext) {
  const storage = new Map<string, string>();
  const windowListeners = new Map<string, Set<() => void>>();
  const documentListeners = new Map<string, Set<() => void>>();
  const add = (map: Map<string, Set<() => void>>) => (type: string, fn: () => void) => {
    if (!map.has(type)) map.set(type, new Set());
    map.get(type)!.add(fn);
  };
  const remove = (map: Map<string, Set<() => void>>) => (type: string, fn: () => void) => {
    map.get(type)?.delete(fn);
  };
  const fire = (map: Map<string, Set<() => void>>, type: string) => {
    for (const fn of [...(map.get(type) || [])]) fn();
  };

  const documentStub: any = {
    visibilityState: 'visible',
    addEventListener: add(documentListeners),
    removeEventListener: remove(documentListeners),
  };
  const windowStub: any = {
    addEventListener: add(windowListeners),
    removeEventListener: remove(windowListeners),
  };
  const storageStub = {
    getItem: (name: string) => storage.get(name) ?? null,
    setItem: (name: string, value: string) => storage.set(name, value),
    removeItem: (name: string) => storage.delete(name),
  };

  const saved = new Map<string, PropertyDescriptor | undefined>();
  for (const [name, value] of [
    ['window', windowStub],
    ['document', documentStub],
    ['localStorage', storageStub],
  ] as const) {
    saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    Object.defineProperty(globalThis, name, { configurable: true, value });
  }
  ctx.after(() => {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete (globalThis as any)[name];
    }
  });

  return {
    storage,
    documentStub,
    fireWindow: (type: string) => fire(windowListeners, type),
    fireDocument: (type: string) => fire(documentListeners, type),
    listenerCount: (type: string) =>
      (windowListeners.get(type)?.size || 0) + (documentListeners.get(type)?.size || 0),
  };
}

test('pageshow/visibility resume locks a tab that missed the cross-tab lock', (ctx) => {
  const browser = fakeBrowserGlobals(ctx);
  const actions: string[] = [];
  const unsubscribe = subscribeLockSync((action) => actions.push(action));

  // Another tab locked while this one was frozen: only the persisted
  // message remains, broadcast after this tab subscribed.
  browser.storage.set('bitkey.lock-sync.v1', JSON.stringify({
    type: 'lock', senderId: 'tab-other', nonce: 'missed-1', at: Date.now() + 1_000,
  }));
  browser.fireWindow('pageshow');
  assert.deepEqual(actions, ['lock']);

  // Re-reading the same message (visibility toggles after the user
  // unlocked again) must not re-lock: the nonce was already handled.
  browser.fireDocument('visibilitychange');
  browser.fireWindow('pageshow');
  assert.deepEqual(actions, ['lock']);

  // A later logout missed while hidden applies on return to visible,
  // but not while still hidden.
  browser.storage.set('bitkey.lock-sync.v1', JSON.stringify({
    type: 'logout', senderId: 'tab-other', nonce: 'missed-2', at: Date.now() + 2_000,
  }));
  browser.documentStub.visibilityState = 'hidden';
  browser.fireDocument('visibilitychange');
  assert.deepEqual(actions, ['lock']);
  browser.documentStub.visibilityState = 'visible';
  browser.fireDocument('visibilitychange');
  assert.deepEqual(actions, ['lock', 'logout']);

  // Unsubscribe removes the resume listeners too.
  unsubscribe();
  assert.equal(browser.listenerCount('pageshow'), 0);
  assert.equal(browser.listenerCount('visibilitychange'), 0);
  browser.storage.set('bitkey.lock-sync.v1', JSON.stringify({
    type: 'lock', senderId: 'tab-other', nonce: 'missed-3', at: Date.now() + 3_000,
  }));
  browser.fireWindow('pageshow');
  assert.deepEqual(actions, ['lock', 'logout']);
});

test('resume does not replay a lock that predates this tab', (ctx) => {
  const browser = fakeBrowserGlobals(ctx);
  // Stored before this tab existed (e.g. another tab locked yesterday);
  // the user then opened this tab and unlocked it deliberately.
  browser.storage.set('bitkey.lock-sync.v1', JSON.stringify({
    type: 'lock', senderId: 'tab-other', nonce: 'stale-1', at: Date.now() - 60_000,
  }));
  const actions: string[] = [];
  const unsubscribe = subscribeLockSync((action) => actions.push(action));
  browser.fireWindow('pageshow');
  browser.fireDocument('visibilitychange');
  assert.deepEqual(actions, []);
  unsubscribe();
});

// --- (12) reprompt subtitle masking ---

test('reprompt license/passport subtitles show only the type label (deep1200)', () => {
  const license: any = {
    id: 'lic-1', type: 7, reprompt: 1,
    driversLicense: { decLicenseNumber: 'D123456789', decFirstName: 'Alice', decLastName: 'Example' },
  };
  const licenseSubtitle = driversLicenseListSubtitle(license);
  assert.ok(licenseSubtitle.length > 0);
  assert.ok(!licenseSubtitle.includes('6789'));
  assert.ok(!licenseSubtitle.includes('D123456789'));
  assert.ok(!licenseSubtitle.includes('Alice'));

  const passport: any = {
    id: 'pass-1', type: 8, reprompt: 1,
    passport: { decPassportNumber: 'X987654321', decGivenName: 'Alice', decSurname: 'Example' },
  };
  const passportSubtitle = passportListSubtitle(passport);
  assert.ok(passportSubtitle.length > 0);
  assert.ok(!passportSubtitle.includes('4321'));
  assert.ok(!passportSubtitle.includes('X987654321'));
  assert.ok(!passportSubtitle.includes('Alice'));

  // Short numbers are masked whole; no number falls back to the type
  // label, never to the holder name inside the gated item.
  assert.equal(maskedDocumentNumber('AB12'), '****');
  assert.equal(maskedDocumentNumber('  '), '');
  const nameless: any = {
    id: 'lic-2', type: 7, reprompt: 1,
    driversLicense: { decLicenseNumber: '', decFirstName: 'Alice', decLastName: 'Example' },
  };
  assert.ok(!driversLicenseListSubtitle(nameless).includes('Alice'));
});

test('non-reprompt license subtitle masks all but last four; passport name fallback unchanged', () => {
  const license: any = {
    id: 'lic-3', type: 7, reprompt: 0,
    driversLicense: { decLicenseNumber: 'D123456789', decFirstName: 'Alice', decLastName: 'Example' },
  };
  // List rows never show the full document number, reprompt or not.
  assert.equal(driversLicenseListSubtitle(license), '*6789');
  const passport: any = {
    id: 'pass-2', type: 8,
    passport: { decPassportNumber: '', decGivenName: 'Alice', decSurname: 'Example' },
  };
  assert.equal(passportListSubtitle(passport), 'Alice Example');
});

// --- (12) reprompt search index ---

test('reprompt search index holds only id and item name', () => {
  const gated: any = {
    id: '11111111-2222-3333-4444-555555555555', type: 8, reprompt: 1,
    decName: 'My Passport',
    login: { decUsername: 'alice@example.test', uris: [{ decUri: 'https://bank.example.test' }] },
    bankAccount: { decBankName: 'Example Bank', decNameOnAccount: 'Alice Example', decAccountNumber: '6222021234567890' },
    driversLicense: { decLicenseNumber: 'D123456789', decFirstName: 'Alice', decLastName: 'Example' },
    passport: { decPassportNumber: 'X987654321', decGivenName: 'Alice', decSurname: 'Example' },
  };
  const index = buildCipherSearchText(gated);
  assert.ok(index.includes('my passport'));
  assert.ok(index.includes('11111111-2222-3333-4444-555555555555'));
  for (const secret of [
    'x987654321', 'd123456789', '6222021234567890',
    'alice', 'example bank', 'bank.example.test',
  ]) {
    assert.ok(!index.includes(secret), `reprompt index must not contain ${secret}`);
  }
});

test('non-reprompt search index keeps the full plaintext fields', () => {
  const open: any = {
    id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', type: 7, reprompt: 0,
    decName: 'Driving License',
    driversLicense: { decLicenseNumber: 'D123456789', decFirstName: 'Alice', decLastName: 'Example' },
    passport: { decPassportNumber: 'X987654321', decGivenName: 'Alice', decSurname: 'Example' },
    bankAccount: { decBankName: 'Example Bank', decNameOnAccount: 'Alice Example', decAccountNumber: '6222021234567890' },
  };
  const index = buildCipherSearchText(open);
  for (const field of ['driving license', 'd123456789', 'x987654321', '6222021234567890', 'alice']) {
    assert.ok(index.includes(field), `non-reprompt index should contain ${field}`);
  }
});

test('VaultPage wiring: gated fields leave the index, in-flight async drops on lock', () => {
  const page = read('webapp/src/components/VaultPage.tsx');
  assert.ok(page.includes('buildCipherSearchText(cipher)'));
  // The full document/account numbers no longer appear in VaultPage at
  // all; the only place they enter an index is the gated-aware helper.
  assert.ok(!page.includes('decLicenseNumber'));
  assert.ok(!page.includes('decPassportNumber'));
  assert.ok(!page.includes('decAccountNumber'));
  // TOTP tick, SSH seed and fingerprint recalculation re-check the lock
  // generation before writing secret-bearing state.
  assert.ok((page.match(/isLockGenerationCurrent\(generation\)/g) || []).length >= 3);
});
