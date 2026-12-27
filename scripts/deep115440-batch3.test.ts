import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { matchesGlob } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
// @ts-expect-error plain .mjs validator, no type declarations
import { validateLockfileRegistry } from './validate-supply-chain.mjs';

// deep115440 batch3 (supply chain): vite fs.deny mirrors the
// deep55440 G2 .gitignore shapes, ensure-kv basename allowlist,
// and --lockfile-registry fails closed on empty entries.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// Quoted string literals of a list block, comment lines dropped
// first so apostrophes in comments cannot fake a literal.
function quotedLiterals(block: string): string[] {
  const code = block
    .split('\n')
    .filter((line) => !line.trim().startsWith('//'))
    .join('\n');
  return [...code.matchAll(/'([^']+)'/g)].map((m) => m[1]);
}

function denyPatterns(): string[] {
  const vite = read('webapp/vite.config.ts');
  const start = vite.indexOf('deny: [');
  const end = vite.indexOf('],\n      },\n      proxy:', start);
  assert.ok(start >= 0 && end > start, 'fs.deny block not found');
  return quotedLiterals(vite.slice(start, end));
}

// Vite compiles fs.deny with picomatch (nocase, dot); lowercasing
// both sides reproduces nocase under path.matchesGlob, which
// supports the same **, character-class and brace shapes.
const patterns = denyPatterns();
function isDenied(rel: string): boolean {
  const target = `/repo/${rel}`.toLowerCase();
  return patterns.some((pattern) => matchesGlob(target, pattern.toLowerCase()));
}

test('batch3: fs.deny covers every MUST_IGNORE anchor', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  const start = validator.indexOf('const MUST_IGNORE = [');
  const end = validator.indexOf('];', start);
  assert.ok(start >= 0 && end > start, 'MUST_IGNORE block not found');
  const anchors = quotedLiterals(validator.slice(start, end));
  assert.ok(anchors.length > 250, `anchor extraction looks broken: ${anchors.length}`);
  const missing = anchors.filter((anchor) => !isDenied(anchor));
  assert.deepEqual(missing, []);
});

test('batch3: fs.deny covers the G2 shapes beyond the anchors', () => {
  for (const rel of [
    // conf/cfg/ini sensitive names
    'credential.conf', 'nested/token.cfg', 'secret.ini', 'auth.conf',
    'nested/session.cfg', 'password.conf', 'vault.ini', 'backup.conf',
    'nested/export.cfg', 'api-key.conf', 'secretKey.conf', 'kubeconfig.ini',
    // plain csv/tsv dumps
    'secret.csv', 'nested/token.tsv', 'passwords.tsv', 'vault.tsv',
    'nested/backup.tsv', 'auth.csv', 'nested/session.csv', 'cookies.tsv',
    'vaultData.csv', 'backupData.tsv',
    // pdf/docx/jsonl/ndjson dumps
    'backup.pdf', 'nested/export.docx', 'vault.pdf', 'passwords.docx',
    'nested/credentials.pdf', 'backup.jsonl', 'nested/export.ndjson',
    'vault.jsonl', 'dump.jsonl', 'nested/dump.ndjson', 'dump.docx',
    'backupData.ndjson',
    // bare zst/xz/bz2 archives (no .tar)
    'backup.zst', 'nested/export.xz', 'vault.bz2', 'foo-backup.zst',
    'nested/my-export.xz', 'logins.xz', 'passwords.bz2', 'credentials.zst',
    // tfplan, cloud CLI credential dirs, keychain/mobileprovision
    'plan.tfplan', 'nested/tfplan', 'nested/plan.tfplan.bak',
    '.cloudflared/config.yml', 'nested/.cloudflared/anything.txt',
    '.azure/accessTokens.json', 'nested/.azure/anything.txt',
    'login.keychain', 'nested/login.keychain-db',
    'app.mobileprovision', 'nested/app.mobileprovision',
    // camelCase sensitive names in data extensions
    'backupCredentials.json', 'nested/vaultExport.json', 'myPasswords.csv',
    'apiKey.txt', 'nested/authToken.json', 'privateKey.json',
    'recoveryKey.txt', 'nested/seedPhrase.json', 'masterPassword.txt',
    'backupSettings.json', 'nested/backupCredentials.yaml',
    'src/backupCredentials.json', 'webapp/src/vaultExport.txt',
    'BACKUPCREDENTIALS.JSON',
    // plainly-named vault export
    'my-vault.json', 'nested/my-vault.json',
  ]) {
    assert.equal(isDenied(rel), true, rel);
  }
});

test('batch3: fs.deny does not swallow source or frontend assets', () => {
  for (const rel of [
    'src/backupCredentials.ts',
    'webapp/src/lib/vaultExport.ts',
    'scripts/secretKey-check.ts',
    'src/services/authToken-refresh.tsx',
    'docs/guide.pdf',
    'docs/guide.docx',
    'webapp/src/styles/tokens.css',
    'webapp/index.html',
    'src/static/global_domains.custom.json',
    'package.json',
    'package-lock.json',
  ]) {
    assert.equal(isDenied(rel), false, rel);
  }
});

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const ensureKv = fileURLToPath(new URL('./ensure-kv.cjs', import.meta.url));
function runEnsureKv(arg: string) {
  return spawnSync(process.execPath, [ensureKv, arg], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
}

test('batch3: ensure-kv refuses every basename outside the allowlist', () => {
  for (const arg of [
    'wrangler.toml',
    'wrangler.kv.toml',
    'WRANGLER.TOML',
    'Wrangler.Kv.Toml',
    'wrangler.prod.toml',
    'wrangler.local.toml',
    'my-wrangler.toml',
    'foo.toml',
    'wrangler.my.toml.bak',
    'wrangler.deploy.toml.local',
  ]) {
    const result = runEnsureKv(arg);
    assert.notEqual(result.status, 0, arg);
    assert.match(result.stderr, /refusing to pin the KV id into/, arg);
    assert.match(
      result.stderr,
      /basename must be wrangler\.deploy\.toml .* or the gitignored wrangler\.my\.toml/,
      arg,
    );
  }
  // An allowlisted basename outside the repo root is still refused.
  for (const arg of ['sub/wrangler.my.toml', '../wrangler.my.toml']) {
    const result = runEnsureKv(arg);
    assert.notEqual(result.status, 0, arg);
    assert.match(result.stderr, /config path must be a \.toml file in the repository root/, arg);
  }
});

test('batch3: ensure-kv allowlist is case-insensitive', () => {
  // Neither case variant exists in this tree, so an allowed name
  // gets past the allowlist and fails reading the file (ENOENT)
  // instead of being refused; a refused name never reaches the read.
  for (const arg of ['WRANGLER.MY.TOML', 'Wrangler.Deploy.Toml']) {
    const result = runEnsureKv(arg);
    assert.notEqual(result.status, 0, arg);
    assert.doesNotMatch(result.stderr, /refusing to pin the KV id/, arg);
    assert.match(result.stderr, /ENOENT/, arg);
  }
  const src = read('scripts/ensure-kv.cjs');
  assert.match(
    src,
    /ALLOWED_CONFIG_NAMES = new Set\(\['wrangler\.deploy\.toml', 'wrangler\.my\.toml'\]\)/,
  );
  assert.match(src, /ALLOWED_CONFIG_NAMES\.has\(CONFIG_NAME\.toLowerCase\(\)\)/);
});

test('batch3: lockfile-registry with empty entries fails closed', async () => {
  let fetches = 0;
  const fetchVersion = async () => {
    fetches += 1;
    throw new Error('must not fetch when entries is empty');
  };
  const expected = [
    'package-lock.json: no packages checked (lockfile-registry entries is empty; failing closed)',
  ];
  for (const packages of [
    {},
    { '': { name: 'root', version: '1.0.0' } },
    { '': { name: 'root', version: '1.0.0' }, 'node_modules/a': { link: true } },
    { '': { name: 'root', version: '1.0.0' }, 'node_modules/a': { inBundle: true, version: '1.0.0' } },
    null,
    undefined,
  ]) {
    assert.deepEqual(await validateLockfileRegistry(packages, fetchVersion), expected);
  }
  assert.equal(fetches, 0);
});

test('batch3: lockfile-registry still accepts a matching non-empty entry', async () => {
  const integrity = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { a: '^1.0.0' } },
    'node_modules/a': { version: '1.0.0', resolved: 'tarball-a', integrity },
  };
  const problems = await validateLockfileRegistry(packages, async () => ({
    name: 'a',
    version: '1.0.0',
    dist: { integrity, tarball: 'tarball-a' },
  }));
  assert.deepEqual(problems, []);
});
