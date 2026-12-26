import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { localizeBackupWarning } from '../webapp/src/lib/backup-warning-i18n';
import { setLocale } from '../webapp/src/lib/i18n';

// deep37440 batch 3c (frontend):
// - BackupCenterPage: running a remote backup or browsing remote
//   files with unsaved draft edits warns that the saved destination
//   settings will be used; the run no longer discards the draft.
// - BackupCenterPage: remote-run sizeWarnings go through
//   localizeBackupWarning like the restore warnings do.
// - BackupCenterPage: loadRemoteBrowser has a generation guard, so
//   a superseded listing cannot apply cache/page/error/loading
//   state, and save/delete/unmount invalidate in-flight listings.
// - backup-warning-i18n: export-side warning shapes (pending and
//   invalid skips, external oversized attachments, 80%-of-limit
//   capacity, no inner encryption layer) map to localized keys in
//   all 11 locales.
// - AuthViews/SecretInput: password reveal state resets when the
//   auth context or field identity switches, and on external value
//   changes; typing while revealed stays revealed.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

const LOCALES = ['en', 'zh-CN', 'zh-TW', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv'];
const NEW_KEYS = [
  'txt_backup_remote_run_saved_basis',
  'txt_backup_warn_skipped_invalid',
  'txt_backup_warn_external_oversized',
  'txt_backup_warn_database_near_limit',
  'txt_backup_warn_archive_near_limit',
  'txt_backup_warn_manifest_near_limit',
  'txt_backup_warn_no_inner_layer_export',
];

test('export-side backup warnings localize with counts and limits kept', async () => {
  await setLocale('zh-CN');
  try {
    const cases: Array<[string, string[]]> = [
      // Pending skip, export-side wording (no "at export").
      [
        '2 pending attachment(s) had no uploaded blob and were skipped; this backup does not contain them',
        ['2', '待处理附件', '不包含'],
      ],
      // Pending skip, inspect-side wording with unverified prefix.
      [
        'Unverified manifest: 2 pending attachment(s) had no uploaded blob and were skipped at export; this backup does not contain them',
        ['未验证的清单', '2', '待处理附件'],
      ],
      // Invalid skip, both wordings.
      [
        '3 attachment(s) with an invalid id/blob segment were skipped; this backup does not contain them',
        ['3', '无效', '不包含'],
      ],
      [
        '3 attachment(s) with an invalid id/blob segment were skipped at export; this backup does not contain them',
        ['3', '无效', '不包含'],
      ],
      // External oversized attachments.
      [
        'Attachments total 120 MiB, beyond the 64 MiB inline archive limit: attachment bytes are stored as external blobs on the destination and this archive alone is not self-contained',
        ['120 MiB', '64 MiB', '外部 blob'],
      ],
      // Capacity at/over 80% of the restore limit, all three kinds.
      ['Backup database is at 87% of the 32 MiB restore limit', ['87%', '32 MiB', '数据库']],
      ['Backup archive is at 91% of the 64 MiB restore limit', ['91%', '64 MiB', '归档']],
      ['Backup manifest is at 83% of the 16 MiB restore limit', ['83%', '16 MiB', '清单']],
      // No inner encryption layer, export-side wording with advice.
      [
        'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner encryption layer, so restoring it uploads the plaintext restore archive. Set the Secret to keep plaintext off the network on restore',
        ['BACKUP_ENCRYPTION_KEY', '内层加密', 'Secret'],
      ],
    ];
    for (const [warning, fragments] of cases) {
      const localized = localizeBackupWarning(warning);
      assert.notEqual(localized, warning, `localized, not passed through: ${warning}`);
      assert.equal(localized.indexOf('{'), -1, `no raw placeholder left: ${localized}`);
      for (const fragment of fragments) {
        assert.ok(localized.indexOf(fragment) >= 0, `${fragment} kept in: ${localized}`);
      }
    }
    // Unknown warnings still pass through verbatim.
    assert.equal(localizeBackupWarning('some future warning'), 'some future warning');
  } finally {
    await setLocale('en');
  }
});

test('server export warning shapes still match the localized patterns', () => {
  const archive = read('src/services/backup-archive.ts');
  for (const fragment of [
    'pending attachment(s) had no uploaded blob and were skipped; ',
    'attachment(s) with an invalid id/blob segment were skipped; ',
    'inline archive limit: attachment bytes are ',
    'stored as external blobs on the destination and this archive alone is not self-contained',
    'Backup database is at ',
    'Backup archive is at ',
    'Backup manifest is at ',
    'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner encryption layer, ',
  ]) {
    assert.ok(archive.indexOf(fragment) >= 0, `server shape present: ${fragment}`);
  }
  const handlers = read('src/handlers/backup.ts');
  assert.ok(
    handlers.indexOf('attachment(s) with an invalid id/blob segment were skipped ') >= 0,
    'inspect-side invalid shape present',
  );

  const mapper = read('webapp/src/lib/backup-warning-i18n.ts');
  for (const key of NEW_KEYS.slice(1)) {
    assert.ok(mapper.indexOf(`'${key}'`) >= 0, `mapper references ${key}`);
  }
});

test('new keys exist in all 11 locales', () => {
  for (const locale of LOCALES) {
    const table = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    for (const key of NEW_KEYS) {
      assert.ok(table.indexOf(`"${key}":`) >= 0, `${locale} has ${key}`);
    }
  }
});

test('BackupCenterPage: dirty draft warns on run/browse, sizeWarnings localize, draft survives run', () => {
  const page = read('webapp/src/components/BackupCenterPage.tsx');

  // Dirty = draft config differs from saved config, runtime excluded.
  const configKey = page.indexOf('function destinationConfigKey(');
  assert.ok(configKey >= 0, 'destinationConfigKey present');
  const configKeyBody = page.slice(configKey, page.indexOf('function getBackupProgressTitleKey', configKey));
  assert.equal(configKeyBody.indexOf('runtime'), -1, 'runtime excluded from dirty check');
  assert.ok(
    page.indexOf('destinationConfigKey(selectedDestination) !== destinationConfigKey(savedSelectedDestination)') >= 0,
    'dirty compares draft against saved',
  );

  // Browse warns with the saved-basis text before the password prompt.
  const browse = page.indexOf('function requestRemoteBrowserLoad(');
  const browseBody = page.slice(browse, page.indexOf('function showRemoteBrowserPath(', browse));
  const browseWarn = browseBody.indexOf("t('txt_backup_remote_saved_basis')");
  assert.ok(browseWarn >= 0, 'browse dirty warning present');
  assert.ok(browseBody.indexOf('selectedDestinationDirty') >= 0, 'browse warning gated on dirty');
  assert.ok(
    browseWarn < browseBody.indexOf('openBackupPasswordPrompt'),
    'browse warning before password prompt',
  );

  // Run warns likewise.
  const run = page.indexOf('async function handleRunRemoteBackup()');
  const runBody = page.slice(run, page.indexOf('async function executeRunRemoteBackup(', run));
  const runWarn = runBody.indexOf("t('txt_backup_remote_run_saved_basis')");
  assert.ok(runWarn >= 0, 'run dirty warning present');
  assert.ok(runBody.indexOf('selectedDestinationDirty') >= 0, 'run warning gated on dirty');
  assert.ok(runWarn < runBody.indexOf('openBackupPasswordPrompt'), 'run warning before password prompt');

  // sizeWarnings localize; pruneError stays verbatim.
  assert.ok(
    page.indexOf('(result.result.sizeWarnings || []).map((warning) => localizeBackupWarning(warning))') >= 0,
    'sizeWarnings pass through localizeBackupWarning',
  );

  // The run merges only runtime into the draft instead of replacing
  // the whole draft settings with the saved ones.
  const execute = page.indexOf('async function executeRunRemoteBackup(');
  const executeBody = page.slice(execute, page.indexOf('async function handleDownloadRemote(', execute));
  assert.equal(executeBody.indexOf('setSettings(result.settings)'), -1, 'draft not replaced by saved settings');
  assert.ok(
    executeBody.indexOf('runtime: ranDestination.runtime') >= 0,
    'only runtime merges into the draft',
  );
});

test('BackupCenterPage: loadRemoteBrowser generation guard', () => {
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.ok(page.indexOf('const remoteBrowserLoadGenerationRef = useRef(0);') >= 0, 'generation ref present');

  const load = page.indexOf('async function loadRemoteBrowser(');
  const loadBody = page.slice(load, page.indexOf('function requestRemoteBrowserLoad(', load));

  const bump = loadBody.indexOf('remoteBrowserLoadGenerationRef.current = generation;');
  const fetchAt = loadBody.indexOf('await props.onListRemoteBackups(');
  assert.ok(bump >= 0 && fetchAt > bump, 'generation claimed before the fetch');

  // Success and error paths both bail out when superseded, before
  // applying cache state or notifying.
  const staleChecks = loadBody.match(/generation !== remoteBrowserLoadGenerationRef\.current/g) ?? [];
  assert.equal(staleChecks.length, 2, 'stale check on success and error paths');
  assert.ok(
    loadBody.indexOf('if (generation !== remoteBrowserLoadGenerationRef.current) return true;')
      < loadBody.indexOf('setRemoteBrowserCache('),
    'stale success applies no cache state',
  );
  assert.ok(
    loadBody.lastIndexOf('if (generation !== remoteBrowserLoadGenerationRef.current) return true;')
      < loadBody.indexOf("props.onNotify('error', message);"),
    'stale error does not notify',
  );

  // Only the latest load clears the loading flag.
  assert.ok(
    loadBody.indexOf('if (generation === remoteBrowserLoadGenerationRef.current)') >= 0,
    'loading flag cleared only by the latest load',
  );

  // Save, delete and unmount invalidate in-flight listings.
  const invalidations = page.match(/remoteBrowserLoadGenerationRef\.current \+= 1;/g) ?? [];
  assert.equal(invalidations.length, 3, 'save/delete/unmount each invalidate in-flight loads');
});

test('AuthViews: reveal resets on context switch and external value change', () => {
  const page = read('webapp/src/components/AuthViews.tsx');

  // Every PasswordField usage names its auth context, all distinct.
  const resetKeys = [...page.matchAll(/resetKey="([a-z-]+)"/g)].map((match) => match[1]);
  assert.deepEqual(
    resetKeys.slice().sort(),
    ['locked', 'login', 'passkey-password', 'register', 'register-confirm'],
    'one resetKey per auth context',
  );

  const field = page.indexOf('function PasswordField(');
  const fieldBody = page.slice(field, page.indexOf('function OfflineModeNotice(', field));
  assert.ok(fieldBody.indexOf('}, [props.resetKey]);') >= 0, 'context switch effect present');
  assert.ok(fieldBody.indexOf('setShow(false);') >= 0, 'context switch re-masks');
  assert.ok(
    fieldBody.indexOf('props.value !== lastTypedRef.current') >= 0,
    'external value change re-masks',
  );
  assert.ok(
    fieldBody.indexOf('lastTypedRef.current = next;') >= 0,
    'typing records the typed value so it stays revealed',
  );
});

test('SecretInput: reveal resets on identity and external value switches', () => {
  const page = read('webapp/src/components/SecretInput.tsx');

  // External change re-masks, including a value appearing where
  // there was none (no null exemption left).
  assert.ok(page.indexOf('if (value !== lastTypedRef.current)') >= 0, 'external change re-masks');
  assert.equal(page.indexOf('lastTypedRef.current !== null'), -1, 'no null exemption for value switches');

  // Identity switch (same position, different field) re-masks even
  // when the value coincidentally matches.
  for (const fragment of [
    "props.id || ''",
    "props.name || ''",
    "props['aria-label'] || ''",
    "props.autoComplete || ''",
    "props.inputMode || ''",
    "props.readOnly ? 'readOnly' : ''",
    'identityRef.current !== identity',
  ]) {
    assert.ok(page.indexOf(fragment) >= 0, `identity reset covers ${fragment}`);
  }
});
