import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync,
  rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { matchesGlob } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
// @ts-expect-error plain .mjs validator, no type declarations
import { nestedManifestProblems } from './validate-supply-chain.mjs';

// deep117840 batch4 (supply chain / docs): root-only SKIP_DIRS in
// the nested-manifest walk, substring stems in the public/ secret
// shape, keystore/seed/wallet/keypair/firebase-adminsdk/ssh-key
// shapes mirrored across .gitignore + MUST_IGNORE + vite fs.deny,
// and README icon enablement split from the build variables.

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

/* ---------------- F1: SKIP_DIRS is root-only ---------------- */

function runValidatorInTree(files: string[]): { status: number | null; out: string } {
  const root = mkdtempSync(path.join(tmpdir(), 'bitkey-deep117840-'));
  try {
    mkdirSync(path.join(root, 'scripts'), { recursive: true });
    copyFileSync(
      path.join(repoRoot, 'scripts/validate-supply-chain.mjs'),
      path.join(root, 'scripts/validate-supply-chain.mjs'));
    for (const rel of files) {
      const full = path.join(root, rel);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, '{}\n');
    }
    const run = spawnSync(
      process.execPath,
      [path.join(root, 'scripts/validate-supply-chain.mjs'), '--lockfile'],
      { cwd: root, encoding: 'utf8' });
    return { status: run.status, out: `${run.stdout}\n${run.stderr}` };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('batch4 F1: manifests under nested skip-named dirs are rejected', () => {
  const nested = [
    'webapp/node_modules/evil/package.json',
    'webapp/dist/package.json',
    'tools/.wrangler/yarn.lock',
    'sub/.git/package.json',
    'a/node_modules/package-lock.json',
  ];
  const { status, out } = runValidatorInTree(nested);
  assert.notEqual(status, 0, out);
  for (const rel of nested) {
    assert.ok(out.includes(`${rel}: nested package manifest`), `${rel}\n${out}`);
  }
});

test('batch4 F1: root node_modules/dist/.wrangler/.git stay skipped', () => {
  const { out } = runValidatorInTree([
    'node_modules/evil/package.json',
    'dist/package.json',
    '.wrangler/package.json',
    '.git/package.json',
  ]);
  // The lockfile check may still fail on the bare fixture tree,
  // but never with a nested-manifest problem for the root skips.
  assert.doesNotMatch(out, /nested package manifest/);
});

test('batch4 F1: walk guard is anchored to the root level', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  assert.match(validator, /rel !== '' \|\| !SKIP_DIRS\.has\(dirent\.name\)/);
  assert.deepEqual(
    nestedManifestProblems(['package.json', 'package-lock.json']),
    []);
  assert.equal(
    nestedManifestProblems(['webapp/node_modules/evil/package.json']).length, 1);
});

/* ---------------- F2: public secret-shape substrings ---------------- */

function publicSecretShapeRe(): RegExp {
  const vite = read('webapp/vite.config.ts');
  const match = vite.match(/const PUBLIC_SECRET_SHAPE_RE =\s*\/(.+)\/i;/);
  assert.ok(match, 'PUBLIC_SECRET_SHAPE_RE not found');
  return new RegExp(match[1], 'i');
}

test('batch4 F2: concatenated secret-shaped names are refused', () => {
  const re = publicSecretShapeRe();
  for (const name of [
    'mysecret.png', 'secretkey.svg', 'apikey.png', 'myapikey.svg',
    'authtoken.png', 'authToken.svg', 'sessionid.png', 'mysession.svg',
    'cookiefile.png', 'cookies.svg', 'masterkey.png', 'masterpassword.svg',
    'myvault.png', 'seedphrase.svg', 'wallet.png', 'keypair.svg',
    'backup2026.png', 'vault-export.svg', 'privatekey.png',
  ]) {
    assert.equal(re.test(name), true, name);
  }
});

test('batch4 F2: no current public/ segment is refused', () => {
  const re = publicSecretShapeRe();
  const publicDir = path.join(repoRoot, 'webapp/public');
  const segments: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      segments.push(entry.name);
      if (entry.isDirectory()) walk(path.join(dir, entry.name));
    }
  };
  walk(publicDir);
  assert.ok(segments.length > 20, `public walk looks broken: ${segments.length}`);
  // mastercard.svg is the one shipped name a bare `master` stem
  // would kill; it must stay publishable.
  assert.ok(segments.includes('mastercard.svg'));
  for (const name of segments) {
    assert.equal(name.startsWith('.'), false, name);
    assert.equal(re.test(name), false, name);
  }
  for (const name of [
    'mastercard.svg', 'maestro.svg', 'visa.svg', 'manifest.webmanifest',
    'webauthn-connector.html', 'icon-192.png', 'apple-touch-icon.png',
  ]) {
    assert.equal(re.test(name), false, name);
  }
});

/* ---------------- F3: three-way mirrored shapes ---------------- */

const NEW_SHAPES = [
  'keystore.json', 'nested/my-keystore.json', 'src/keystore.json',
  'keystore.txt',
  'seed.txt', 'nested/seed.txt', 'my-seed.txt',
  'seed.json', 'nested/seed.json',
  'wallet.json', 'nested/wallet.json', 'my-wallet.txt',
  'keypair.json', 'nested/keypair.json', 'keypair.txt',
  'firebase-adminsdk.json', 'nested/firebase-adminsdk-abc123.json',
  'ssh-key.txt', 'nested/ssh-key.txt', 'my-ssh_key.txt', 'sshkey.txt',
];
const NOT_SHAPES = [
  'webapp/src/lib/ssh-key-generator.ts',
  'src/services/wallet.ts',
  'scripts/keystore-check.ts',
];

function quotedLiterals(block: string): string[] {
  const code = block
    .split('\n')
    .filter((line) => !line.trim().startsWith('//'))
    .join('\n');
  return [...code.matchAll(/'([^']+)'/g)].map((m) => m[1]);
}

test('batch4 F3: MUST_IGNORE anchors the new shapes', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  const start = validator.indexOf('const MUST_IGNORE = [');
  const end = validator.indexOf('];', start);
  assert.ok(start >= 0 && end > start, 'MUST_IGNORE block not found');
  const anchors = new Set(quotedLiterals(validator.slice(start, end)));
  for (const rel of NEW_SHAPES) assert.ok(anchors.has(rel), rel);
});

test('batch4 F3: .gitignore ignores the shapes, not the source', () => {
  const isIgnored = (rel: string): boolean => spawnSync(
    'git', ['check-ignore', '-q', '--no-index', '--', rel],
    { cwd: repoRoot, encoding: 'utf8' }).status === 0;
  for (const rel of NEW_SHAPES) assert.equal(isIgnored(rel), true, rel);
  for (const rel of NOT_SHAPES) assert.equal(isIgnored(rel), false, rel);
});

test('batch4 F3: vite fs.deny mirrors the shapes, not the source', () => {
  const vite = read('webapp/vite.config.ts');
  const start = vite.indexOf('deny: [');
  const end = vite.indexOf('],\n      },\n      proxy:', start);
  assert.ok(start >= 0 && end > start, 'fs.deny block not found');
  const patterns = quotedLiterals(vite.slice(start, end));
  // Vite compiles fs.deny with picomatch (nocase, dot); lowercasing
  // both sides reproduces nocase under path.matchesGlob.
  const isDenied = (rel: string): boolean => {
    const target = `/repo/${rel}`.toLowerCase();
    return patterns.some((pattern) => matchesGlob(target, pattern.toLowerCase()));
  };
  for (const rel of NEW_SHAPES) assert.equal(isDenied(rel), true, rel);
  for (const rel of NOT_SHAPES) assert.equal(isDenied(rel), false, rel);
});

/* ---------------- H2: README icon enablement split ---------------- */

test('batch4 H2: README separates build variables from the icon Secret', () => {
  const en = read('README.md');
  assert.doesNotMatch(
    en, /Personal API keys, Send and third-party website icon lookups/);
  assert.match(en, /Personal API keys and Send now default to off\./);
  assert.match(
    en,
    /icon lookups also default to off\*\*, but they are not a build feature: enable them at runtime by setting the Worker Secret `DISABLE_ICON_DOWNLOAD=0`/);
  assert.match(
    en,
    /runtime Worker Secret `DISABLE_ICON_DOWNLOAD=0` \(not a build variable\)/);
  assert.match(
    en,
    /Website icon lookups are not one of these build features: they stay off unless the runtime Worker Secret `DISABLE_ICON_DOWNLOAD=0` is set\./);

  const zh = read('README_ZH.md');
  assert.doesNotMatch(zh, /个人 API key、Send 和第三方网站图标查询默认关闭/);
  assert.match(zh, /个人 API key 和 Send 默认关闭。/);
  assert.match(
    zh,
    /第三方网站图标查询也默认关闭\*\*，但它不是构建功能：如需启用，在 Worker 运行时把 Secret `DISABLE_ICON_DOWNLOAD` 设为 `0`/);
  assert.match(zh, /运行时设置 Secret `DISABLE_ICON_DOWNLOAD=0`（不是构建变量）/);
  assert.match(
    zh,
    /网站图标查询不在这些构建功能之列：只有在 Worker 运行时设置 Secret `DISABLE_ICON_DOWNLOAD=0` 时才会开启。/);
});
