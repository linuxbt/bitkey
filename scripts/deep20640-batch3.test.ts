import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// deep20640 batch 3 (frontend / build):
// 1. vite dev-server fs.deny mirrors the remaining .gitignore
//    secret/restore shapes (renamed wrangler configs, plaintext
//    restore archives and drill output, recovery/backup/export
//    dumps, key containers, wireguard/terraform/wallet files,
//    editor backups, wrangler JSON configs).
// 2. LoadingState announces itself (role=status + localized label)
//    while the skeleton rows stay aria-hidden; the index.html
//    boot-card is a status region too.

const DENY_PATTERNS = [
  '**/wrangler.*.toml',
  '**/bitkey-restore*.zip',
  '**/*.restore.zip',
  '**/restored/**',
  '**/recovered/**',
  '**/decrypted/**',
  '**/restore-drill/**',
  '**/recovery*.json',
  '**/*_backup*.zip',
  '**/export.csv',
  '**/*.sql',
  '**/*.dump',
  '**/*.keystore',
  '**/*.der',
  '**/*.asc',
  '**/*.p8',
  '**/*.pkcs12',
  '**/*wireguard*.conf',
  '**/*.tfvars',
  '**/wallet.dat',
  '**/*.bak',
  '**/wrangler*.json',
  '**/wrangler*.jsonc',
];

test('fs.deny mirrors the remaining .gitignore secret/restore shapes', () => {
  const gitignoreLines = read('.gitignore').split('\n');
  // The .gitignore shapes these deny patterns mirror (recovery*.json
  // and *_backup*.zip deliberately widen recovery.json /
  // *_backup_*.zip so renamed copies are denied too).
  for (const line of [
    'wrangler.*.toml',
    'bitkey-restore*.zip',
    '*.restore.zip',
    '/restored/',
    '/recovered/',
    '/decrypted/',
    '/restore-drill/',
    'recovery.json',
    '*_backup_*.zip',
    'export.csv',
    '*.sql',
    '*.dump',
    '*.keystore',
    '*.der',
    '*.asc',
    '*.p8',
    '*.pkcs12',
    '*wireguard*.conf',
    '*.tfvars',
    'wallet.dat',
    '*.bak',
    'wrangler*.json',
    'wrangler*.jsonc',
  ]) {
    assert.ok(gitignoreLines.includes(line), `.gitignore missing ${line}`);
  }
  const vite = read('webapp/vite.config.ts');
  for (const pattern of DENY_PATTERNS) {
    assert.ok(vite.includes(`'${pattern}'`), `vite fs.deny missing '${pattern}'`);
  }
});

test('new fs.deny shapes match no frontend asset', () => {
  const deniedSuffix =
    /\.(sql|dump|keystore|der|asc|p8|pkcs12|tfvars|bak)$|wireguard[^/]*\.conf$|wallet\.dat$|wrangler[^/]*\.jsonc?$|wrangler\.[^/]*\.toml$|recovery[^/]*\.json$|export\.csv$|restore[^/]*\.zip$|_backup[^/]*\.zip$/i;
  const deniedDir = /(^|\/)(restored|recovered|decrypted|restore-drill)(\/|$)/;
  const walk = (dir: string, prefix: string): string[] =>
    readdirSync(new URL(`../${dir}`, import.meta.url), { withFileTypes: true }).flatMap((entry) => {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      return entry.isDirectory() ? walk(`${dir}/${entry.name}`, relative) : [relative];
    });
  for (const file of [...walk('webapp', 'webapp'), ...walk('shared', 'shared')]) {
    assert.ok(!deniedSuffix.test(file), `frontend asset would be denied: ${file}`);
    assert.ok(!deniedDir.test(file), `frontend asset under a denied dir: ${file}`);
  }
});

test('LoadingState is a localized status region with a hidden skeleton', () => {
  const source = read('webapp/src/components/LoadingState.tsx');
  assert.match(source, /import \{ t \} from '@\/lib\/i18n';/);
  const outer = source.split('\n').find((line) => line.includes('loading-state'));
  assert.ok(outer, 'outer loading-state div missing');
  assert.match(outer, /role="status"/);
  assert.match(outer, /aria-label=\{t\('txt_loading'\)\}/);
  assert.doesNotMatch(outer, /aria-hidden/);
  const row = source.split('\n').find((line) => line.includes('loading-state-row'));
  assert.ok(row, 'skeleton row missing');
  assert.match(row, /aria-hidden="true"/);
});

test('index.html boot-card is a status region', () => {
  assert.match(read('webapp/index.html'), /<div class="boot-card" role="status" aria-label="Loading Bitkey">/);
});
