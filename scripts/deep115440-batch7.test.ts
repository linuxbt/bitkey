import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { formatBytes } from '../webapp/src/lib/backup-center';
import { localizeBackupWarning } from '../webapp/src/lib/backup-warning-i18n';
import { setLocale, translateServerError } from '../webapp/src/lib/i18n';
import { formatAttachmentSize } from '../webapp/src/components/vault/vault-page-helpers';

// deep115440 batch 7 (docs + i18n):
// 1) PowerShell code blocks no longer chain with && (Windows
//    PowerShell 5.1 has no such operator); the Cloudflare build
//    command keeps its && chain verbatim.
// 2) Guides state the full HIDE_WEB_VAULT boolean family
//    (0/false/no/off shows), CHANGELOG names BACKUP_ENCRYPTION_KEY,
//    and .dev.vars.example lists SKIP_DEPENDENCY_INSTALL.
// 3) Locale drift: backup interval 720 in every locale, CSV
//    formula warning and recovery-key help retranslated to match
//    English, https-only endpoint errors, Bitkey rename in the
//    server-error map, and the previously unmapped backup
//    warnings localized in all 11 locales.
// 4) formatBytes/formatAttachmentSize use Intl.NumberFormat with
//    the active locale; AdminPage expiry dates guard invalid
//    values with the dash.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const LOCALES = ['en', 'zh-CN', 'zh-TW', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv'];
const localeText = (locale: string) => read(`webapp/src/lib/i18n/locales/${locale}.ts`);
const localeValue = (locale: string, key: string): string => {
  // Manual scan for `"key": "value"` (no dynamic RegExp): find the
  // quoted key, skip whitespace after the colon, then read the
  // quoted value honoring backslash escapes.
  const text = localeText(locale);
  const needle = `"${key}":`;
  for (let at = text.indexOf(needle); at !== -1;
    at = text.indexOf(needle, at + 1)) {
    let pos = at + needle.length;
    while (pos < text.length && /\s/.test(text[pos])) pos += 1;
    if (text[pos] !== '"') continue;
    let raw = '';
    for (pos += 1; pos < text.length; pos += 1) {
      const ch = text[pos];
      if (ch === '\\') {
        raw += ch + (text[pos + 1] ?? '');
        pos += 1;
      } else if (ch === '"') {
        return JSON.parse(`"${raw}"`) as string;
      } else {
        raw += ch;
      }
    }
  }
  assert.fail(`${locale} has ${key}`);
};

test('batch7-1: powershell blocks have no &&; CF build command untouched', () => {
  const docs = [
    'README.md', 'README_ZH.md', 'Bitkey-Beginners-Guide.md',
    'Bitkey-新手部署教程.md', 'CONTRIBUTING.md',
  ];
  for (const doc of docs) {
    let inBlock = false;
    let lang = '';
    let fence = '';
    for (const line of read(doc).split('\n')) {
      const fenceMatch = line.match(/^\s*(```|~~~)(\w*)\s*$/);
      if (fenceMatch) {
        if (!inBlock) {
          inBlock = true;
          fence = fenceMatch[1];
          lang = fenceMatch[2];
        } else if (fenceMatch[1] === fence) {
          inBlock = false;
          lang = '';
        }
        continue;
      }
      if (inBlock && lang === 'powershell') {
        assert.equal(line.indexOf('&&'), -1, `${doc}: ${line}`);
      }
    }
    // The two validator commands now run as separate lines.
    assert.ok(
      read(doc).indexOf(
        'node scripts/validate-supply-chain.mjs --lockfile\n') >= 0
      || read(doc).indexOf(
        '   node scripts/validate-supply-chain.mjs --lockfile\n') >= 0,
      `${doc} split validator lines`);
  }
  const buildCommand =
    'node scripts/validate-supply-chain.mjs --lockfile && ' +
    'node scripts/validate-supply-chain.mjs --lockfile-registry && ' +
    'npm ci --legacy-peer-deps && npm run build:ci';
  for (const doc of ['README.md', 'README_ZH.md',
    'Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    assert.ok(read(doc).indexOf(buildCommand) >= 0,
      `${doc} keeps the CF build command verbatim`);
  }
});

test('batch7-2: HIDE_WEB_VAULT family, CHANGELOG key, dev vars example', () => {
  const en = read('Bitkey-Beginners-Guide.md');
  assert.ok(en.indexOf('unset/`0`/`false`/`no`/`off` shows it') >= 0);
  assert.ok(en.indexOf('`1`/`true`/`yes`/`on` hides') >= 0);
  const zh = read('Bitkey-新手部署教程.md');
  assert.ok(zh.indexOf('`0`/`false`/`no`/`off` 显示') >= 0);
  assert.ok(zh.indexOf('`1`/`true`/`yes`/`on` 隐藏') >= 0);

  const changelog = read('CHANGELOG.md');
  assert.ok(changelog.indexOf('`BACKUP_ENCRYPTION_KEY`') >= 0);
  assert.ok(changelog.indexOf('inner encryption layer') >= 0);
  assert.ok(changelog.indexOf('BACKUP_SETTINGS_ENCRYPTION_KEY') >= 0);

  const example = read('.dev.vars.example');
  assert.ok(example.indexOf('# SKIP_DEPENDENCY_INSTALL=1') >= 0);
  assert.ok(example.indexOf('Settings > Builds') >= 0);
});

test('batch7-3: locale drift fixed in every locale', () => {
  for (const locale of LOCALES) {
    const interval = localeValue(locale, 'txt_backup_error_interval_hours_range');
    assert.ok(interval.indexOf('720') >= 0, `${locale} interval 720`);
    assert.equal(interval.indexOf('99'), -1, `${locale} interval not 99`);

    const recovery = localeValue(locale, 'txt_backup_recovery_key_private_file_help');
    assert.ok(recovery.indexOf('ML-KEM-1024 + P-384') >= 0,
      `${locale} recovery key names the hybrid pair`);

    for (const key of [
      'txt_backup_error_s3_endpoint_protocol',
      'txt_backup_error_webdav_url_protocol',
    ]) {
      const value = localeValue(locale, key);
      assert.ok(value.indexOf('https://') >= 0, `${locale} ${key} https`);
      assert.equal(value.indexOf('http://'), -1, `${locale} ${key} https-only`);
    }

    for (const key of [
      'txt_backup_warn_without_attachments',
      'txt_backup_warn_external_entry_limit',
      'txt_backup_warn_trust_anchors_cleared',
    ]) {
      assert.ok(localeValue(locale, key).length > 10, `${locale} ${key}`);
    }
    const entryLimit = localeValue(locale, 'txt_backup_warn_external_entry_limit');
    assert.ok(entryLimit.indexOf('{count}') >= 0, `${locale} entry {count}`);
    assert.ok(entryLimit.indexOf('{limit}') >= 0, `${locale} entry {limit}`);
  }

  // CSV warning: the eight retranslated locales now carry the
  // password/TOTP-exact and passkey/history/attachment clauses.
  for (const locale of ['de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv']) {
    const csv = localeValue(locale, 'txt_csv_formula_warning');
    assert.ok(csv.indexOf('TOTP') >= 0, `${locale} csv TOTP`);
    assert.ok(csv.indexOf('@') >= 0, `${locale} csv formula chars`);
    assert.ok(csv.length > 200, `${locale} csv full warning`);
  }
});

test('batch7-4: server-error and backup-warning mapping behavior', () => {
  assert.equal(
    translateServerError('S3 endpoint must start with https://', 'fallback'),
    localeValue('en', 'txt_backup_error_s3_endpoint_protocol'));
  assert.equal(
    translateServerError('WebDAV server URL must start with https://', 'fallback'),
    localeValue('en', 'txt_backup_error_webdav_url_protocol'));
  const cryptoMessage =
    'Secure browser cryptography is unavailable. Open Bitkey over HTTPS in a supported browser.';
  assert.equal(translateServerError(cryptoMessage, 'fallback'),
    localeValue('en', 'txt_web_crypto_unavailable'));
  // The pre-rename spelling is no longer a mapping key.
  const stale = cryptoMessage.replace('Bitkey', 'Node' + 'Warden');
  assert.equal(translateServerError(stale, 'fallback'), stale);

  assert.equal(
    localizeBackupWarning(
      'This backup was exported without attachments; restoring it does not restore any attachment files'),
    localeValue('en', 'txt_backup_warn_without_attachments'));
  assert.equal(
    localizeBackupWarning(
      'Unverified manifest: This backup was exported without attachments; restoring it does not restore any attachment files'),
    localeValue('en', 'txt_backup_warn_unverified_prefix') +
      localeValue('en', 'txt_backup_warn_without_attachments'));
  assert.equal(
    localizeBackupWarning(
      'Backup trust anchors were cleared and backup destination settings were not restored: before the next backup, re-register the recovery key, re-pin/regenerate the backup signer, and re-enter backup destinations.'),
    localeValue('en', 'txt_backup_warn_trust_anchors_cleared'));
  assert.equal(
    localizeBackupWarning(
      '12000 attachments exceed the 10000-entry inline archive limit: attachment bytes are stored as external blobs on the destination and this archive alone is not self-contained'),
    localeValue('en', 'txt_backup_warn_external_entry_limit')
      .replace('{count}', '12000').replace('{limit}', '10000'));
});

test('batch7-5: AdminPage invalid expiry renders the dash', () => {
  const page = read('webapp/src/components/AdminPage.tsx');
  const start = page.indexOf('const formatExpiresAt');
  assert.ok(start >= 0);
  const block = page.slice(start, page.indexOf('};', start));
  assert.ok(block.indexOf('Number.isNaN(parsed.getTime())') >= 0);
  assert.ok(block.indexOf("t('txt_dash')") >= 0);
});

test('batch7-6: byte sizes follow the active locale number format', async () => {
  const backupCenter = read('webapp/src/lib/backup-center.ts');
  const bytesFn = backupCenter.slice(backupCenter.indexOf('export function formatBytes'));
  assert.ok(bytesFn.indexOf('new Intl.NumberFormat(getLocale()') >= 0);
  assert.equal(bytesFn.slice(0, bytesFn.indexOf('\n}')).indexOf('toFixed'), -1);
  const helpers = read('webapp/src/components/vault/vault-page-helpers.tsx');
  const sizeFn = helpers.slice(helpers.indexOf('export function formatAttachmentSize'));
  assert.ok(sizeFn.indexOf('new Intl.NumberFormat(getLocale()') >= 0);
  assert.equal(sizeFn.slice(0, sizeFn.indexOf('\n}')).indexOf('toFixed'), -1);

  await setLocale('de');
  try {
    assert.equal(formatBytes(1536), '1,5 KB');
    assert.equal(formatBytes(5 * 1024 * 1024), '5,0 MB');
    assert.equal(
      formatAttachmentSize({ size: 1536 } as never), '1,50 KB');
  } finally {
    await setLocale('en');
  }
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatAttachmentSize({ size: 1536 } as never), '1.50 KB');
});
