import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';

// deep360 integration group regressions: frontend #18-#22 plus the
// cross-domain wiring (schema/migration sync, authenticated budget
// separation, external-archive UI, i18n keys, additional-groupings
// count). Behavioural where the module is importable, source-level
// where the surface is a Preact component.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- shared fakes ----------------------------------------------------
// In-memory IndexedDB + localStorage, installed before the cache
// modules load so their cached database promise binds to this fake.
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

const { hasOfflineUnlockRecord, saveOfflineUnlockRecord, setOfflineUnlockEnabled, unlockOfflineVaultWithMasterKey } =
  await import('../webapp/src/lib/offline-auth');
const { loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } =
  await import('../webapp/src/lib/vault-cache');
const { bytesToBase64, createXaesKey, encryptLegacyBw, hkdfExpand } =
  await import('../webapp/src/lib/crypto');
const { buildCipherDuplicateSignatures } =
  await import('../webapp/src/components/vault/vault-page-helpers');
const { inspectVaultPasswordSecurity } =
  await import('../webapp/src/lib/password-security');
const {
  HIDDEN_WEB_VAULT_SERVICE_WORKER_SOURCE,
  hiddenWebVaultServiceWorkerResponse,
  isServiceWorkerRequestPath,
} = await import('../src/web-vault-visibility');

const OFFLINE_KEY = 'nodewarden.web.offline-unlock.v1';
const email = 'owner@example.test';

async function offlineFixture() {
  const masterKey = crypto.getRandomValues(new Uint8Array(32));
  const vault = createXaesKey();
  const profileKey = await encryptLegacyBw(vault.encoded, await hkdfExpand(masterKey, 'enc', 32), await hkdfExpand(masterKey, 'mac', 32));
  const keys = { symEncKey: bytesToBase64(vault.enc), symMacKey: bytesToBase64(vault.kid) };
  const input = {
    email,
    profile: { id: 'owner-id', email, name: 'Owner', key: profileKey, privateKey: null, role: 'user' as const },
    profileKey, kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
  };
  return { masterKey, keys, input };
}

test('18: tampering the outer offline expiresAt cannot renew unlock', async (ctx) => {
  const entries = storage(ctx);
  const { input, keys, masterKey } = await offlineFixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  const record = JSON.parse(entries.get(OFFLINE_KEY)!);
  assert.equal(record.expiryBinding, 1);
  // Bound record unlocks normally.
  assert.equal((await unlockOfflineVaultWithMasterKey({ email }, null, masterKey)).profile.id, 'owner-id');
  // Renewal attack: move the outer expiry a day later (still inside
  // the plausibility cap, so only the binding can catch it).
  entries.set(OFFLINE_KEY, JSON.stringify({ ...record, expiresAt: record.expiresAt + 24 * 60 * 60 * 1000 }));
  await assert.rejects(unlockOfflineVaultWithMasterKey({ email }, null, masterKey));
  assert.equal(entries.has(OFFLINE_KEY), false, 'tampered record is dropped, not retryable');
  assert.equal(hasOfflineUnlockRecord(email), false);
});

test('18: pre-binding v2 and v1 records are discarded, online sign-in required', async (ctx) => {
  const entries = storage(ctx);
  const { input, keys } = await offlineFixture();
  setOfflineUnlockEnabled(email, true);
  await saveOfflineUnlockRecord(input, keys);
  const bound = JSON.parse(entries.get(OFFLINE_KEY)!);
  const { expiryBinding: _dropped, ...unbound } = bound;
  entries.set(OFFLINE_KEY, JSON.stringify(unbound));
  assert.equal(hasOfflineUnlockRecord(email), false, 'unbound v2 must not enable offline unlock');
  assert.equal(entries.has(OFFLINE_KEY), false);
  entries.set(OFFLINE_KEY, JSON.stringify({ ...input, version: 1, savedAt: Date.now() }));
  assert.equal(hasOfflineUnlockRecord(email), false, 'v1 savedAt is equally editable');
  assert.equal(entries.has(OFFLINE_KEY), false);
});

function snapshotOf(...ciphers: any[]): any {
  return { ciphers, folders: [], sends: [] };
}

test('19: keyed snapshot integrity detects tamper, rollback and legacy records', async (ctx) => {
  storage(ctx);
  const secret = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
  const cipher = { id: 'c1', reprompt: 1, name: '2.encrypted' };
  await saveCachedVaultCoreSnapshot('owner-19', 100, snapshotOf(cipher), true, Date.now(), secret);
  const first = structuredClone(idbRecords.get('owner-19'));
  assert.equal(first.integrity.keyed, true);
  assert.equal((await loadCachedVaultCoreSnapshot('owner-19', secret))?.revisionStamp, 100);
  // Keyed record without key material fails closed.
  assert.equal(await loadCachedVaultCoreSnapshot('owner-19'), null);
  // Re-save (generation advances), then roll IndexedDB back to the
  // older, still-validly-MAC'd record: the marker detects it.
  await saveCachedVaultCoreSnapshot('owner-19', 200, snapshotOf(cipher, { id: 'c2' }), true, Date.now(), secret);
  assert.equal(idbRecords.get('owner-19').integrity.generation, first.integrity.generation + 1);
  idbRecords.set('owner-19', structuredClone(first));
  assert.equal(await loadCachedVaultCoreSnapshot('owner-19', secret), null, 'rollback must be detected');
  assert.equal(idbRecords.has('owner-19'), false, 'rolled-back record is cleared');

  // Tampering with trust fields (reprompt flag, savedAt clock, stamp)
  // breaks the MAC.
  await saveCachedVaultCoreSnapshot('owner-19b', 100, snapshotOf(cipher), true, Date.now(), secret);
  const tampered = structuredClone(idbRecords.get('owner-19b'));
  tampered.snapshot.ciphers[0].reprompt = 0;
  tampered.savedAt = Date.now();
  idbRecords.set('owner-19b', tampered);
  assert.equal(await loadCachedVaultCoreSnapshot('owner-19b', secret), null, 'reprompt tamper must be detected');
  assert.equal(idbRecords.has('owner-19b'), false);

  // Legacy record without a binding is cleared, never trusted.
  idbRecords.set('owner-19c', {
    cacheKey: 'owner-19c', revisionStamp: 5, stampVerified: true,
    sendsEnabled: false, savedAt: Date.now(), snapshot: snapshotOf(cipher),
  });
  assert.equal(await loadCachedVaultCoreSnapshot('owner-19c', secret), null);
  assert.equal(idbRecords.has('owner-19c'), false);
});

test('20: HIDE_WEB_VAULT serves a self-destroying service worker', async () => {
  assert.equal(isServiceWorkerRequestPath('/sw.js'), true);
  assert.equal(isServiceWorkerRequestPath('/SW.JS'), true);
  assert.equal(isServiceWorkerRequestPath('/api/sw.js'), false);
  const response = hiddenWebVaultServiceWorkerResponse(new Request('https://vault.example.test/sw.js'));
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type') || '', /javascript/);
  assert.equal(response.headers.get('service-worker-allowed'), '/');
  const source = await response.text();
  assert.equal(source, HIDDEN_WEB_VAULT_SERVICE_WORKER_SOURCE);
  assert.match(source, /registration\.unregister\(\)/);
  assert.match(source, /caches\.delete/);
  assert.match(source, /nodewarden-pwa-/);
  assert.match(source, /client\.navigate/);
  assert.doesNotMatch(source, /addEventListener\('fetch'/, 'retiring worker must not intercept fetches');
  // Wiring: index checks /sw.js inside the hidden branch; the webapp
  // forces an update check so an installed worker retires promptly.
  const index = read('src/index.ts');
  assert.match(index, /isWebVaultHidden\(env\)[\s\S]*?isServiceWorkerRequestPath\(requestPath\)[\s\S]*?hiddenWebVaultServiceWorkerResponse/);
  assert.match(read('webapp/src/lib/pwa.ts'), /registration\.update\(\)/);
});

test('21: reprompt items are excluded from duplicate and password-health oracles', async () => {
  const gated: any = {
    id: 'gated', type: 1, reprompt: 1, decName: 'Bank',
    login: { decUsername: 'alice', decPassword: 'shared-secret-123', uris: [{ uri: 'https://bank.example.test' }] },
  };
  const open: any = { ...gated, id: 'open', reprompt: 0 };
  for (const mode of ['exact', 'password', 'login-credentials', 'login-site'] as const) {
    assert.deepEqual(buildCipherDuplicateSignatures(gated, mode), [], `${mode}: gated item must not group`);
    assert.ok(buildCipherDuplicateSignatures(open, mode).length > 0, `${mode}: open item still groups`);
  }
  // Password health: the gated item is not eligible, not counted as
  // reused with its open twin, and its hash prefix never leaves.
  const prefixes: string[] = [];
  const fetchImpl = (async (url: string) => {
    prefixes.push(String(url));
    return new Response('', { status: 200 });
  }) as typeof fetch;
  const report = await inspectVaultPasswordSecurity([gated, open], undefined, fetchImpl);
  assert.equal(report.eligibleCount, 1);
  assert.equal(report.reusedCount, 0, 'gated twin must not make the open item "reused"');
  assert.equal(prefixes.length, 1, 'only the eligible password is breach-checked');
  assert.ok(report.items.every((item) => item.cipherId !== 'gated'));
});

test('22: relaxing auto-lock needs master-password proof; settings do not reset idle', () => {
  const settings = read('webapp/src/components/SettingsPage.tsx');
  assert.match(settings, /relaxLockTimeout/);
  assert.match(settings, /handleLockTimeoutChange[\s\S]*?rank\(next\) > rank\(props\.lockTimeoutMinutes\)[\s\S]*?openMasterPasswordPrompt\('relaxLockTimeout'\)/);
  assert.match(settings, /relaxSessionTimeoutAction[\s\S]*?onVerifyMasterPassword/);
  assert.doesNotMatch(settings, /onInput=\{\(e\) => props\.onLockTimeoutChange/);
  const app = read('webapp/src/App.tsx');
  // Activity recording is independent of the timeout value, and the
  // timer effect schedules from recorded activity instead of
  // stamping "now" when the setting changes.
  assert.match(app, /lastActivityAtRef/);
  assert.match(app, /const scheduleTimeout = \(\) => \{\s*clearTimer\(\);[\s\S]*?const elapsedMs = Math\.max\(wallElapsedMs, monoElapsedMs\);/);
  assert.doesNotMatch(app, /let lastActivityAt = Date\.now\(\);\s*let lastSharedWriteAt/);
  // Storage-event relaxations (no proof attached) are not applied to
  // an unlocked tab.
  assert.match(app, /rank\(next\) <= rank\(prev\) \? next : prev/);
});

test('A: schema version bumped and migration carries the vault-usage counter', () => {
  const storageTs = read('src/services/storage.ts');
  assert.match(storageTs, /STORAGE_SCHEMA_VERSION = '2026-12-27-deep115440'/);
  const migration = read('migrations/0001_init.sql');
  for (const needle of [
    'CREATE TABLE IF NOT EXISTS user_vault_usage',
    'idx_ciphers_user_folder_json',
    'idx_ciphers_user_folder_json_snake',
    'CREATE TRIGGER quota_vault_ciphers_insert',
    'CREATE TRIGGER quota_vault_usage_ciphers_insert',
    'CREATE TRIGGER quota_vault_usage_domain_settings_update',
    'DELETE FROM user_vault_usage WHERE user_id NOT IN',
    'INSERT OR REPLACE INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows)',
  ]) {
    assert.ok(migration.includes(needle), `migration missing: ${needle}`);
  }
});

test('B: authenticated proof attempts use the separated budget row', () => {
  assert.match(read('src/services/auth.ts'), /reserveAccountLoginAttempt\(budgetKey, \{ authenticated: true \}\)/);
  assert.match(read('src/services/auth.ts'), /refundAccountLoginAttempt\(budgetKey, \{ authenticated: true, windowAnchor: budgetWindowAnchor \}\)/);
  assert.match(read('src/services/two-factor-step-up.ts'), /reserveAccountLoginAttempt\(budgetKey, \{ authenticated: true, maxAttempts: LIMITS\.rateLimit\.totpMaxAttemptsPerHour \}\)/);
  assert.match(read('src/services/two-factor-step-up.ts'), /refundAccountLoginAttempt\(budgetKey, \{ authenticated: true, windowAnchor: reservedWindowAnchor \}\)/);
  // Public recovery stays on the unauthenticated row.
  assert.match(read('src/handlers/accounts.ts'), /reserveAccountLoginAttempt\(accountBudgetKey\)/);
});

test('C: external-archive import selects a destination and shows guidance', () => {
  const api = read('webapp/src/lib/api/backup.ts');
  assert.match(api, /formData\.set\('externalDestinationId', externalDestinationId\)/);
  assert.match(api, /externalAttachmentGuidance\?: string/);
  assert.match(api, /attachmentStorage === 'external'/);
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(page, /externalDestinationField/);
  assert.match(page, /txt_backup_external_attachments_destination/);
  assert.match(page, /pendingExportedAtConfirm\.guidance/);
  assert.match(page, /localArchiveIsExternal && !externalDestinationId/);
});

test('D: new i18n keys exist in all 11 locales; additional groupings counted separately', () => {
  const keys = [
    'txt_log_action_auth_login_failed_bad_two_factor',
    'txt_log_action_auth_two_factor_recovery_code_used',
    'txt_import_additional_groupings_preserved',
    'txt_timeout_relax_requires_password',
    'txt_backup_external_attachments_destination',
    'txt_backup_external_attachments_help',
  ];
  for (const locale of ['de', 'en', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv', 'zh-CN', 'zh-TW']) {
    const table = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    for (const key of keys) assert.ok(table.includes(`"${key}"`), `${locale} missing ${key}`);
  }
  assert.match(read('webapp/src/lib/import-format-shared.ts'), /additionalGroupingCount = \(result\.additionalGroupingCount \|\| 0\) \+ unique\.length/);
  assert.match(read('webapp/src/components/ImportPage.tsx'), /txt_import_additional_groupings_preserved/);
  assert.match(read('webapp/src/lib/import-formats.ts'), /chunkPayload\.additionalGroupingCount = payload\.additionalGroupingCount/);
});
