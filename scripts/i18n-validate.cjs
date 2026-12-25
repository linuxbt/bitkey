const { localeFiles, readLocale } = require('./i18n-utils.cjs');

// CONTRACT:
// This is the authoritative locale consistency gate. It checks key parity,
// placeholder parity, and accidental mostly-English locale files. Run after any
// user-facing text or locale-file change.
const locales = Object.fromEntries(
  localeFiles.map(([locale, fileName, variableName]) => [locale, readLocale(fileName, variableName)])
);
const base = locales.en;
const baseKeys = Object.keys(base).sort();
const placeholderRe = /\{\w+\}/g;
const errors = [];
const intentionallyEnglishKeys = new Set([
  'txt_backup_destination_detail_note',
  'txt_backup_protocol_webdav',
  'txt_backup_protocol_s3',
  'txt_backup_recommend_group_webdav',
  'txt_backup_recommend_group_s3',
  'txt_backup_destination_name_default_webdav',
  'txt_backup_destination_name_default_s3',
  'txt_dash',
  'txt_text_3',
  // deep3360: proper nouns / protocol field names, identical in
  // every locale by design (de sat at 41 same-as-English, gate 40).
  'txt_android',
  'txt_ios',
  'txt_iban',
  'txt_totp',
  'txt_yubikey_x',
  'txt_backup_recommend_koofr_dav_self',
  'txt_client_id',
  'txt_client_secret',
  'txt_grant_type',
]);
const intentionallyEnglishPrefixes = [
  'txt_log_action_',
  'txt_log_meta_',
  'txt_log_reason_',
  'txt_log_target_type_',
  'txt_log_trigger_',
];

function isIntentionallyEnglishKey(key) {
  return intentionallyEnglishKeys.has(key) || intentionallyEnglishPrefixes.some((prefix) => key.startsWith(prefix));
}

for (const [locale, table] of Object.entries(locales)) {
  const keys = Object.keys(table).sort();
  const missing = baseKeys.filter((key) => !(key in table));
  const extra = keys.filter((key) => !baseKeys.includes(key));
  if (missing.length || extra.length) {
    errors.push({ locale, missing, extra });
  }

  // deep3480: empty translations render as blank UI.
  for (const key of baseKeys) {
    if (typeof table[key] === 'string' && table[key].trim() === ''
      && typeof base[key] === 'string' && base[key].trim() !== ''
      && !/_(prefix|suffix)$/.test(key)) {
      errors.push({ locale, key, emptyTranslation: true });
    }
    const basePlaceholders = Array.from(String(base[key]).matchAll(placeholderRe), (match) => match[0]).sort().join('|');
    const localePlaceholders = Array.from(String(table[key]).matchAll(placeholderRe), (match) => match[0]).sort().join('|');
    if (basePlaceholders !== localePlaceholders) {
      errors.push({ locale, key, basePlaceholders, localePlaceholders });
    }
  }

  if (locale !== 'en') {
    const sameAsEnglish = baseKeys.filter((key) => table[key] === base[key] && !isIntentionallyEnglishKey(key));
    if (sameAsEnglish.length > 40) {
      errors.push({
        locale,
        sameAsEnglishCount: sameAsEnglish.length,
        sameAsEnglishSample: sameAsEnglish.slice(0, 25),
      });
    }
  }
}

// deep6000: referenced keys must exist. Parity alone let a typo'd
// t('txt_...') ship green and render the raw key name in the UI.
// Scan webapp sources (locales excluded) for static txt_* literals;
// a literal ending in '_' is a prefix constant and must prefix at
// least one en key, as must a template-literal prefix.
{
  const fs = require('fs');
  const path = require('path');
  const srcRoot = path.join(__dirname, '..', 'webapp', 'src');
  const baseKeySet = new Set(baseKeys);
  const referenced = new Map();
  const prefixes = new Map();
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'locales') walk(full);
      } else if (/\.(ts|tsx)$/.test(entry.name)) {
        const text = fs.readFileSync(full, 'utf8');
        const rel = path.relative(srcRoot, full);
        for (const match of text.matchAll(/['"`](txt_[a-z0-9_]+)['"`]/g)) {
          if (match[1].endsWith('_')) prefixes.set(match[1], rel);
          else if (!referenced.has(match[1])) referenced.set(match[1], rel);
        }
        for (const match of text.matchAll(/`(txt_[a-z0-9_]*)\$\{/g)) {
          prefixes.set(match[1], rel);
        }
      }
    }
  };
  walk(srcRoot);
  for (const [key, file] of referenced) {
    if (!baseKeySet.has(key)) errors.push({ referencedKeyMissing: key, file });
  }
  for (const [prefix, file] of prefixes) {
    if (!baseKeys.some((key) => key.startsWith(prefix))) {
      errors.push({ referencedPrefixMissing: prefix, file });
    }
  }
}

console.log(JSON.stringify({
  counts: Object.fromEntries(Object.entries(locales).map(([locale, table]) => [locale, Object.keys(table).length])),
  errors,
}, null, 2));

if (errors.length) {
  process.exit(1);
}
