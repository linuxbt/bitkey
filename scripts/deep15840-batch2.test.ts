import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function localeValue(source: string, key: string): string {
  // Manual scan for `"key": "value"` (no dynamic RegExp): find the
  // quoted key, skip whitespace after the colon, then read the raw
  // quoted value honoring backslash escapes.
  const needle = `"${key}":`;
  for (let at = source.indexOf(needle); at !== -1;
    at = source.indexOf(needle, at + 1)) {
    let pos = at + needle.length;
    while (pos < source.length && /\s/.test(source[pos])) pos += 1;
    if (source[pos] !== '"') continue;
    let raw = '';
    for (pos += 1; pos < source.length; pos += 1) {
      const ch = source[pos];
      if (ch === '\\') {
        raw += ch + (source[pos + 1] ?? '');
        pos += 1;
      } else if (ch === '"') {
        return raw;
      } else {
        raw += ch;
      }
    }
  }
  assert.fail(`missing ${key}`);
}

test('deep15840: SW cross-cache fallback only serves hashed /assets/ chunks', () => {
  const vite = read('webapp/vite.config.ts');
  const cacheFirst = vite.slice(vite.indexOf('async function cacheFirst'));
  const crossCacheAt = cacheFirst.indexOf('caches.match(pathname)');
  assert.ok(crossCacheAt > 0, 'cross-cache fallback exists');
  // The caches.match fallback is gated on the hashed-chunk shape;
  // unhashed paths fall through to fetch(request) below it.
  const gate = cacheFirst.slice(0, crossCacheAt);
  assert.match(gate, /deep15840/);
  const pattern = gate.match(/if \(\/\^(.+?)\$\/\.test\(pathname\)\) \{/s);
  assert.ok(pattern, 'hashed-chunk gate wraps caches.match');
  // The SW source is a template literal, so the pattern is escaped
  // twice in vite.config.ts; unescape one level to test it as the
  // service worker will see it.
  const re = new RegExp(`^${pattern[1].replace(/\\\\/g, '\\')}$`);
  assert.ok(re.test('/assets/VaultPage-BSeEo4sO.js'));
  assert.ok(re.test('/assets/index-JH_sLSJC.css'));
  assert.ok(re.test('/assets/i18n-zh-CN-BCUELly_.js'));
  assert.ok(!re.test('/nodewarden-logo.svg'), 'unhashed logo goes to network');
  assert.ok(!re.test('/manifest.webmanifest'));
  assert.ok(!re.test('/webauthn-connector.js'));
  assert.ok(!re.test('/assets/unhashed.js'), 'unhashed /assets/ path goes to network');
  assert.ok(!re.test('/assets/nested/chunk-AbCdEfGh.js'));
  assert.ok(cacheFirst.indexOf('await fetch(request)') > crossCacheAt,
    'network fetch remains the fallthrough');
});

test('deep15840: offline record is rewritten with the hydrated profile, guarded against logout', () => {
  const appAuth = read('webapp/src/lib/app-auth.ts');
  const helper = appAuth.slice(
    appAuth.indexOf('function saveOfflineThenRefreshWithHydratedProfile'),
    appAuth.indexOf('export async function completeLogin')
  );
  assert.ok(helper.length > 0, 'hydration refresh helper exists');
  // Email must match the account the record was saved for.
  assert.match(helper, /hydratedProfile\.email\.trim\(\)\.toLowerCase\(\) !== args\.email/);
  // No resurrection: lock/logout generation unchanged and a record
  // for this account still present before rewriting.
  assert.match(helper, /isLockGenerationCurrent\(generation\)/);
  assert.match(helper, /hasOfflineUnlockRecord\(args\.email\)/);
  assert.match(helper, /profile: hydratedProfile/);
  // Both login paths (password and vault-keys) use the helper.
  assert.equal(
    appAuth.match(/saveOfflineThenRefreshWithHydratedProfile\(\{/g)?.length, 2);
  assert.equal(
    appAuth.match(/\}, keys, profilePromise\);/g)?.length, 2);
});

test('deep15840: copy buttons carry accessible labels', () => {
  const detail = read('webapp/src/components/vault/VaultDetailView.tsx');
  assert.match(detail,
    /password-history-copy-btn\" aria-label=\{`\$\{t\('txt_copy'\)\} \$\{t\('txt_password'\)\}`\}/);
  const totp = read('webapp/src/components/TotpCodesPage.tsx');
  assert.match(totp, /aria-label=\{`\$\{t\('txt_copy'\)\}: \$\{name\}`\}/);
});

test('deep15840: backup progress overlay live region is only the phase title', () => {
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  const overlay = page.slice(page.indexOf('restore-progress-overlay'));
  assert.ok(!overlay.slice(0, 80).includes('aria-live'),
    'overlay container is not a live region');
  assert.match(overlay, /<strong aria-live="polite">\{t\(restoreProgress\.currentTitleKey\)\}<\/strong>/);
  assert.match(overlay, /restore-progress-elapsed" aria-hidden="true"/);
  assert.match(overlay, /role="progressbar"/);
  assert.match(overlay, /aria-valuemin=\{0\}/);
  assert.match(overlay, /aria-valuemax=\{restoreProgress\.phases\.length\}/);
  assert.match(overlay, /aria-valuenow=\{restoreProgress\.phaseIndex \+ 1\}/);
});

test('deep15840: previously untranslated strings are translated, placeholders intact', () => {
  const en = read('webapp/src/lib/i18n/locales/en.ts');
  const cases: Record<string, string[]> = {
    'zh-CN': ['txt_delete_selected_items_permanently'],
    'zh-TW': ['txt_delete_selected_items_permanently'],
    es: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
    fi: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
    fr: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
    it: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
    ru: [
      'txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed',
      'txt_password_security_show_all', 'txt_password_security_hide_all', 'txt_password_security_jump',
      'txt_password_security_exposed_short', 'txt_password_security_weak_short', 'txt_password_security_reused_short',
    ],
    sv: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
    ja: ['txt_backup_remote_run_prune_warning', 'txt_import_zip_duplicate_data_json', 'txt_export_attachment_name_decrypt_failed'],
  };
  for (const [locale, keys] of Object.entries(cases)) {
    const source = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    for (const key of keys) {
      const value = localeValue(source, key);
      assert.notEqual(value, localeValue(en, key), `${locale} ${key} still English`);
      const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
      assert.deepEqual(placeholders(value), placeholders(localeValue(en, key)),
        `${locale} ${key} placeholders changed`);
    }
  }
});

test('deep15840: date/sort calls pass getLocale()', () => {
  const files = [
    'webapp/src/components/AdminPage.tsx',
    'webapp/src/components/LogCenterPage.tsx',
    'webapp/src/components/PasswordSecurityPage.tsx',
    'webapp/src/components/PublicSendPage.tsx',
    'webapp/src/components/SecurityDevicesPage.tsx',
    'webapp/src/components/SendsPage.tsx',
    'webapp/src/components/SettingsPage.tsx',
    'webapp/src/components/vault/vault-page-helpers.tsx',
    'webapp/src/lib/backup-center.ts',
    'webapp/src/components/TotpCodesPage.tsx',
    'webapp/src/components/VaultPage.tsx',
    'webapp/src/components/vault/VaultSidebar.tsx',
    'webapp/src/components/ImportPage.tsx',
  ];
  for (const file of files) {
    const source = read(file);
    assert.ok(!/\.toLocaleString\(\)/.test(source), `${file}: bare toLocaleString()`);
    assert.ok(!/Intl\.(?:Collator|DateTimeFormat)\(undefined/.test(source),
      `${file}: Intl formatter without locale`);
    for (const line of source.split('\n')) {
      if (line.includes('.localeCompare(')) {
        assert.ok(line.includes('getLocale()'),
          `${file}: localeCompare without locale: ${line.trim()}`);
      }
    }
    assert.match(source, /getLocale\(\)/, `${file}: getLocale() used`);
  }
  // The remote-backup name sort no longer hardcodes English.
  assert.ok(!read('webapp/src/lib/backup-center.ts').includes("localeCompare(a.name, 'en')"));
});
