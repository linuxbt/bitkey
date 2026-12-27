const { localeDir, localeFiles, readLocale } = require('./i18n-utils.cjs');

// CONTRACT:
// This is the authoritative locale consistency gate. It checks key parity,
// placeholder parity, and accidental mostly-English locale files. Run after any
// user-facing text or locale-file change.
const locales = Object.fromEntries(
  localeFiles.map(([locale, fileName, variableName]) => [locale, readLocale(fileName, variableName)])
);
// deep43440 G9: the locale set lives in three places — this script's
// localeFiles, AVAILABLE_LOCALES in webapp/src/lib/i18n.ts, and the
// files on disk in the locales directory. They must be exactly
// equal: a locale file nobody loads, a loader entry with no file, or
// a script-side entry the UI never offers all drift silently.
const localeSetErrors = [];
{
  const fs = require('fs');
  const path = require('path');
  const scriptLocales = localeFiles.map(([locale]) => locale).sort();
  const diskLocales = fs.readdirSync(localeDir)
    .filter((name) => name.endsWith('.ts'))
    .map((name) => name.slice(0, -3))
    .sort();
  const i18nSource = fs.readFileSync(
    path.join(__dirname, '..', 'webapp', 'src', 'lib', 'i18n.ts'), 'utf8');
  const availableBlock = i18nSource.match(
    /AVAILABLE_LOCALES[^=]*=\s*\[([\s\S]*?)\];/);
  const uiLocales = availableBlock
    ? [...availableBlock[1].matchAll(/value:\s*'([^']+)'/g)].map((m) => m[1]).sort()
    : [];
  const sameSet = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  if (!sameSet(scriptLocales, diskLocales) || !sameSet(scriptLocales, uiLocales)) {
    localeSetErrors.push({
      localeSetMismatch: { scriptLocales, diskLocales, uiLocales },
    });
  }
}
const base = locales.en;
const baseKeys = Object.keys(base).sort();
const placeholderRe = /\{\w+\}/g;
const errors = [...localeSetErrors];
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

// deep21840: duplicate keys in a locale file are silently collapsed
// by the object literal readLocale evaluates (last wins), so parity
// checks never see the shadowed entry. Scan the raw source of every
// locale for repeated key definitions.
{
  const fs = require('fs');
  const path = require('path');
  for (const [locale, fileName] of localeFiles) {
    const text = fs.readFileSync(path.join(localeDir, fileName), 'utf8');
    const seen = new Map();
    // deep23040: keys may be double-quoted, single-quoted or
    // backtick-quoted; all three shadow the same way.
    for (const match of text.matchAll(/^\s*(?:"([a-z][a-z0-9_]*)"|'([a-z][a-z0-9_]*)'|`([a-z][a-z0-9_]*)`)\s*:/gm)) {
      const key = match[1] || match[2] || match[3];
      seen.set(key, (seen.get(key) || 0) + 1);
    }
    for (const [key, count] of seen) {
      if (count > 1) errors.push({ locale, duplicateKey: key, count });
    }
  }
}

// deep6000: referenced keys must exist. Parity alone let a typo'd
// t('txt_...') ship green and render the raw key name in the UI.
// Scan webapp sources (locales excluded) for static key literals;
// a literal ending in '_' is a prefix constant and must prefix at
// least one en key, as must a template-literal prefix.
// deep21840: scan every key prefix present in en (txt_/nav_/backup_/
// import_/...), not only txt_ — a typo'd nav_* reference rendered the
// raw key just the same. Prefixes are derived from the en keys so a
// future prefix is covered without editing this gate.
{
  const fs = require('fs');
  const path = require('path');
  const srcRoot = path.join(__dirname, '..', 'webapp', 'src');
  const baseKeySet = new Set(baseKeys);
  const keyPrefixes = [...new Set(baseKeys.map((key) => key.slice(0, key.indexOf('_') + 1)))]
    .filter((prefix) => /^[a-z]+_$/.test(prefix))
    .sort();
  const prefixAlternation = keyPrefixes.map((prefix) => prefix.slice(0, -1)).join('|');
  const literalRe = new RegExp(`['"\`]((?:${prefixAlternation})_[a-z0-9_]+)['"\`]`, 'g');
  const templatePrefixRe = new RegExp(`\`((?:${prefixAlternation})_[a-z0-9_]*)\\$\\{`, 'g');
  const referenced = new Map();
  const prefixes = new Map();
  // Entry names come from readdirSync, but treat them as untrusted
  // path segments anyway: a name must be a single component (no
  // separators, no '.'/'..'), the joined path is built only from
  // validated segments under the resolved root, and the real path
  // must stay inside the root (symlink escape) before recursing or
  // reading.
  const resolvedRoot = path.resolve(srcRoot);
  const realRoot = fs.realpathSync(resolvedRoot);
  const isContained = (full) => {
    const real = fs.realpathSync(full);
    return real === realRoot || real.startsWith(realRoot + path.sep);
  };
  const walk = (dir, relDir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const name = entry.name;
      if (!name || name === '.' || name === '..'
        || name.includes('/') || name.includes('\\') || name.includes('\0')) {
        continue;
      }
      const rel = relDir ? relDir + path.sep + name : name;
      const full = resolvedRoot + path.sep + rel;
      if (!full.startsWith(resolvedRoot + path.sep)) continue;
      if (entry.isDirectory()) {
        if (name !== 'locales' && isContained(full)) walk(full, rel);
      } else if (/\.(ts|tsx)$/.test(name) && isContained(full)) {
        const text = fs.readFileSync(full, 'utf8');
        for (const match of text.matchAll(literalRe)) {
          if (match[1].endsWith('_')) prefixes.set(match[1], rel);
          else if (!referenced.has(match[1])) referenced.set(match[1], rel);
        }
        for (const match of text.matchAll(templatePrefixRe)) {
          prefixes.set(match[1], rel);
        }
      }
    }
  };
  walk(resolvedRoot, '');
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
