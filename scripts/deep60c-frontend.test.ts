import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Deep60c group D: cross-tab lock/logout during unlock must not be
// discarded (unlock resurrection), 401 forced logout must run the full
// logout cleanup, the vault snapshot 30-day clock renews only on full
// validation (never on incremental patches), backup signer public-key
// export UI, and Sends/trash non-migration warnings.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// Minimal in-memory IndexedDB, installed before the cache modules load.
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

const { loadVaultCoreSyncSnapshot, saveIncrementalVaultCoreSnapshot, getCachedVaultCoreSnapshot } =
  await import('../webapp/src/lib/api/vault-sync');
const { isVaultSnapshotExpired, saveCachedVaultCoreSnapshot, VAULT_SNAPSHOT_MAX_AGE_MS } = await import('../webapp/src/lib/vault-cache');

const DAY_MS = 24 * 60 * 60 * 1000;
// deep480: snapshots are only persisted/trusted with key material.
const SECRET = Buffer.alloc(32, 7).toString('base64');

function snapshotOf(...cipherIds: string[]): any {
  return { ciphers: cipherIds.map((id) => ({ id })), folders: [], sends: [] };
}

async function seedRecord(cacheKey: string, savedAt: number, revisionStamp = 1000) {
  // Seed through the real save path so the record carries the
  // integrity binding (deep360 #19); a hand-written legacy record
  // would now be cleared on load instead of trusted as a base.
  await saveCachedVaultCoreSnapshot(cacheKey, revisionStamp, snapshotOf('a'), true, savedAt, SECRET);
}

function makeServer(revision: number, snapshot: any) {
  const state = { revision, snapshot, syncCalls: 0 };
  const authedFetch = async (input: string) => {
    if (input.includes('/api/accounts/revision-date')) return Response.json(state.revision);
    if (input.includes('/api/sync')) {
      state.syncCalls += 1;
      return Response.json(state.snapshot);
    }
    throw new Error(`unexpected fetch ${input}`);
  };
  return { state, authedFetch: authedFetch as any };
}

async function flushWrites() {
  // deep480: snapshot saves serialize through the cross-tab lock +
  // CAS, so the fire-and-forget validated save needs more turns.
  await new Promise((resolve) => setTimeout(resolve, 250));
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

// --- (3) snapshot 30-day clock: incremental patches never renew ---

test('incremental patch inherits the base savedAt instead of renewing the 30-day clock', async () => {
  const baseSavedAt = Date.now() - 10 * DAY_MS;
  await seedRecord('patch-keeps-clock', baseSavedAt);
  await saveIncrementalVaultCoreSnapshot('patch-keeps-clock', snapshotOf('a', 'b'), SECRET);
  const record = idbRecords.get('patch-keeps-clock');
  assert.equal(record.savedAt, baseSavedAt, 'patch must not restart the 30-day clock');
  assert.equal(record.revisionStamp, 0, 'patch stays dirty');
  assert.equal(record.stampVerified, false);

  // A second patch a moment later still rests on the same base clock.
  await saveIncrementalVaultCoreSnapshot('patch-keeps-clock', snapshotOf('a', 'b', 'c'), SECRET);
  assert.equal(idbRecords.get('patch-keeps-clock').savedAt, baseSavedAt);
});

test('incremental patch with no proven base is stored already-expired, not freshly stamped', async () => {
  await saveIncrementalVaultCoreSnapshot('patch-no-base', snapshotOf('x'), SECRET);
  const record = idbRecords.get('patch-no-base');
  assert.equal(record.savedAt, 0);
  assert.equal(isVaultSnapshotExpired(record.savedAt), true);
  assert.equal(await getCachedVaultCoreSnapshot('patch-no-base', SECRET), null,
    'unproven snapshot must not be served as a fresh offline copy');
});

test('incremental patch on an expired base does not resurrect it', async () => {
  await seedRecord('patch-expired-base', Date.now() - VAULT_SNAPSHOT_MAX_AGE_MS - DAY_MS);
  await saveIncrementalVaultCoreSnapshot('patch-expired-base', snapshotOf('a', 'b'), SECRET);
  assert.equal(isVaultSnapshotExpired(idbRecords.get('patch-expired-base').savedAt), true);
});

test('full revision validation renews the 30-day clock without a re-sync', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  await seedRecord('validate-renews', Date.now() - 29 * DAY_MS);
  const loaded = await loadVaultCoreSyncSnapshot(authedFetch, 'validate-renews', { integritySecret: SECRET });
  assert.deepEqual(loaded.ciphers.map((c: any) => c.id), ['a']);
  assert.equal(state.syncCalls, 0, 'equal verified stamp validates without /api/sync');
  await flushWrites();
  const record = idbRecords.get('validate-renews');
  assert.ok(Date.now() - record.savedAt < DAY_MS, 'validation must renew savedAt');
  assert.equal(record.revisionStamp, 1000);
  assert.equal(record.stampVerified, true);
});

test('validation renewal is throttled: a snapshot saved within a day is not rewritten', async () => {
  const { state, authedFetch } = makeServer(1000, snapshotOf('a'));
  const savedAt = Date.now() - 60 * 60 * 1000;
  await seedRecord('validate-throttled', savedAt);
  await loadVaultCoreSyncSnapshot(authedFetch, 'validate-throttled', { integritySecret: SECRET });
  await flushWrites();
  assert.equal(state.syncCalls, 0);
  assert.equal(idbRecords.get('validate-throttled').savedAt, savedAt);
});

test('full sync stamps the snapshot with a fresh 30-day clock', async () => {
  const { state, authedFetch } = makeServer(2000, snapshotOf('a', 'b'));
  await seedRecord('full-sync-stamps', Date.now() - 29 * DAY_MS, 1000);
  await loadVaultCoreSyncSnapshot(authedFetch, 'full-sync-stamps', { integritySecret: SECRET });
  assert.equal(state.syncCalls, 1, 'stale revision forces a full sync');
  await flushWrites();
  const record = idbRecords.get('full-sync-stamps');
  assert.ok(Date.now() - record.savedAt < DAY_MS);
  assert.equal(record.revisionStamp, 2000);
});

// --- (1) cross-tab lock/logout during unlock is never discarded ---

test('lock-sync handler applies lock/logout unconditionally and records it as pending', () => {
  const app = read('webapp/src/App.tsx');
  const handler = app.slice(app.indexOf('lockSyncHandlerRef.current ='), app.indexOf('useEffect(() => {\n    if (IS_DEMO_MODE) return;\n    return subscribeLockSync'));
  assert.match(handler, /pendingRemoteLockRef\.current = action;/);
  // The old discard condition (locked phase + no keys => drop the lock)
  // must not come back.
  assert.doesNotMatch(handler, /phase === 'app'/);
  assert.doesNotMatch(handler, /symEncKey/);
  assert.match(handler, /lockCurrentSession\(\{ broadcast: false \}\);/);
  assert.match(handler, /logoutNow\(\{ broadcast: false, revoke: false \}\);/);
  // No session (login in flight): still bump the generation so the
  // attempt's completion is dropped as stale.
  assert.match(handler, /if \(!sessionRef\.current\) \{\s+bumpLockGeneration\(\);/);
});

test('unlock/login attempts capture the lock generation and drop stale completions', () => {
  const app = read('webapp/src/App.tsx');
  // finalizeLogin is the choke point: a stale generation never lands.
  assert.match(app, /async function finalizeLogin\(login: CompletedLogin, generation\?: number\) \{\s+if \(generation !== undefined && dropStaleAuthAttempt\(generation\)\) return;/);
  // Dropping re-applies the pending remote action over any offline
  // material the attempt re-saved after the remote logout cleared it.
  const drop = app.slice(app.indexOf('function dropStaleAuthAttempt'), app.indexOf('async function finalizeLogin'));
  assert.match(drop, /if \(pending === 'logout'\) \{\s+logoutNow\(\{ broadcast: false, revoke: false \}\);/);
  assert.match(drop, /else if \(pending === 'lock' && sessionRef\.current\) \{\s+lockCurrentSession\(\{ broadcast: false \}\);/);
  // Every auth path that can land an unlocked session is generation-gated:
  // password login, passkey login, passkey unlock, passkey+password,
  // TOTP verify, 2FA recovery, password unlock.
  assert.equal(app.match(/const generation = beginAuthAttempt\(\);/g)?.length, 7);
  assert.equal(app.match(/await finalizeLogin\((?:result\.login|login|recovered\.login), generation\);/g)?.length, 7);
  // Non-finalize results (TOTP prompt, error toasts) are suppressed when stale.
  assert.ok((app.match(/dropStaleAuthAttempt\(generation\)/g)?.length || 0) >= 10);
  // Bootstrap and locked-session hydration cannot resurrect either.
  assert.equal(app.match(/if \(!isLockGenerationCurrent\(generationAtStart\)\) return;/g)?.length, 2);
});

// --- (2) 401 forced logout runs the full logout cleanup ---

test('401 forced logout clears confirm, disable-TOTP and caches via logoutNow', () => {
  const app = read('webapp/src/App.tsx');
  const authedFetchBlock = app.slice(app.indexOf('const authedFetch = useMemo'), app.indexOf('const importAuthedFetch'));
  assert.match(authedFetchBlock, /if \(!next\) \{[\s\S]*?forcedLogoutRef\.current\(\);/);
  // The old partial cleanup (session/profile/phase only) must not return.
  assert.doesNotMatch(authedFetchBlock, /setPhase\('login'\)/);
  assert.match(app, /forcedLogoutRef\.current = \(\) => \{\s+logoutNow\(\{ broadcast: false, revoke: false \}\);\s+\};/);
  const logoutBody = app.slice(app.indexOf('function logoutNow'), app.indexOf('// 401 forced logout runs'));
  for (const needle of [
    'setConfirm(null);',
    'setDisableTotpOpen(false);',
    "setDisableTotpPassword('');",
    "setDisableTotpStepUpCode('');",
    'setDecryptedFolders([]);',
    'setDecryptedCiphers([]);',
    'setDecryptedSends([]);',
    'setCachedVaultCore(null);',
    'queryClient.clear();',
    '() => clearPasswordSecurityCache(),',
    '() => clearOfflineUnlockRecord(),',
    'bumpLockGeneration();',
  ]) {
    assert.ok(logoutBody.includes(needle), `logoutNow must contain ${needle}`);
  }
});

// --- (4) backup signer public-key export UI ---

test('signer public-key export is wired from backup center to the existing API', () => {
  const hook = read('webapp/src/hooks/useBackupActions.ts');
  assert.match(hook, /const signer = await exportBackupSignerPublicKey\(authedFetch\);/);
  assert.match(hook, /downloadTextAsFile\(/);
  assert.match(hook, /bitkey-backup-signer-public-key-/);
  // Download is generation-gated like the other backup downloads.
  const signerAction = hook.slice(hook.indexOf('async exportBackupSignerPublicKey()'));
  assert.match(signerAction, /if \(!isLockGenerationCurrent\(generation\)\) throw new Error\(t\('txt_download_cancelled_locked'\)\);/);

  const panel = read('webapp/src/components/backup-center/BackupSignerKeyPanel.tsx');
  assert.match(panel, /t\('txt_backup_signer_key_export'\)/);
  assert.match(panel, /props\.onExportSignerPublicKey\(\)/);
  // No signer yet (server 404 "run a backup first") gets the localized hint.
  assert.match(panel, /run a backup first/);
  assert.match(panel, /t\('txt_backup_signer_key_not_created'\)/);

  const center = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(center, /<BackupSignerKeyPanel/);
  assert.match(center, /onExportSignerPublicKey=\{props\.onExportBackupSignerPublicKey\}/);
  const routes = read('webapp/src/components/AppMainRoutes.tsx');
  assert.match(routes, /onExportBackupSignerPublicKey=\{props\.onExportBackupSignerPublicKey\}/);
  const app = read('webapp/src/App.tsx');
  assert.match(app, /onExportBackupSignerPublicKey: backupActions\.exportBackupSignerPublicKey,/);
  // Demo mode must not call the real endpoint.
  const demo = read('webapp/src/lib/demo.ts');
  assert.match(demo, /onExportBackupSignerPublicKey: async \(\) => \{\s+throw new Error\(t\('txt_demo_readonly_message'\)\);/);
});

// --- (5) Sends / trash non-migration warnings ---

test('export and backup surfaces warn that Sends (and trash, for export) do not migrate', () => {
  // Grounding: vault export really does drop trashed ciphers.
  const exportFormats = read('webapp/src/lib/export-formats.ts');
  assert.match(exportFormats, /!cipher\.deletedDate/);
  const importPage = read('webapp/src/components/ImportPage.tsx');
  // Visible in the export panel and again in the export confirm dialog.
  assert.equal(importPage.match(/t\('txt_export_sends_trash_warning'\)/g)?.length, 2);
  const sidebar = read('webapp/src/components/backup-center/BackupOperationsSidebar.tsx');
  assert.match(sidebar, /t\('txt_backup_sends_not_included_warning'\)/);
});

test('new UI strings exist in every locale (t() has no English fallback)', () => {
  const keys = [
    'txt_backup_signer_key_title',
    'txt_backup_signer_key_intro',
    'txt_backup_signer_key_export',
    'txt_backup_signer_key_exporting',
    'txt_backup_signer_key_exported',
    'txt_backup_signer_key_not_created',
    'txt_backup_signer_key_export_failed',
    'txt_export_sends_trash_warning',
    'txt_backup_sends_not_included_warning',
  ];
  const locales = ['en', 'zh-CN', 'zh-TW', 'ru', 'es', 'fi', 'de', 'fr', 'it', 'sv', 'ja'];
  for (const locale of locales) {
    const table = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    for (const key of keys) {
      assert.ok(table.includes(`"${key}"`), `${locale} missing ${key}`);
    }
    // Placeholder parity for the one parameterized string.
    assert.match(table, /"txt_backup_signer_key_exported": "[^"]*\{keyId\}[^"]*"/, `${locale} exported placeholder`);
  }
});
