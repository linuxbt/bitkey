// deep55440 batch 5 (G2/G3/G4/G6/G7): gitignore residual shapes,
// foreign package-manager surface, ensure-kv argument hardening,
// reserved TLDs, and documentation caliber. Pure checks plus
// `git check-ignore` probes; no network, no installs.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import {
  FOREIGN_PACKAGE_MANAGER_FILES,
  foreignPackageManagerProblems,
  nestedManifestProblems,
  validateDomainRules,
  validateLockfileRoot,
  validateNodeVersionFiles,
  validatePackageManagerKeys,
} from './validate-supply-chain.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const read = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');

function isIgnored(rel) {
  try {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', rel], {
      cwd: ROOT,
      stdio: 'ignore',
    });
    return true;
  } catch (err) {
    if (err.status === 1) return false;
    throw err;
  }
}

/* ---------------- G2: .gitignore residual shapes ---------------- */

test('G2: conf/cfg/ini, csv/tsv, pdf/docx/jsonl/ndjson, bare archives ignored', () => {
  const mustIgnore = [
    'credential.conf', 'nested/token.cfg', 'secret.ini', 'auth.conf',
    'session.cfg', 'password.conf', 'vault.ini', 'backup.conf', 'export.cfg',
    'secret.csv', 'nested/token.tsv', 'passwords.tsv', 'vault.tsv',
    'backup.tsv', 'auth.csv', 'session.csv', 'cookies.tsv',
    'backup.pdf', 'nested/export.docx', 'vault.pdf', 'passwords.docx',
    'backup.jsonl', 'nested/export.ndjson', 'vault.jsonl', 'dump.jsonl',
    'backup.zst', 'nested/export.xz', 'vault.bz2', 'foo-backup.zst',
    'plan.tfplan', 'nested/tfplan',
    '.cloudflared/config.yml', 'nested/.cloudflared/cert.pem',
    '.azure/accessTokens.json', 'nested/.azure/msal_token_cache.json',
    'login.keychain', 'nested/login.keychain-db', 'app.mobileprovision',
    'nested/app.mobileprovision',
  ];
  for (const rel of mustIgnore) assert.equal(isIgnored(rel), true, rel);
});

test('G2: camelCase sensitive names in data extensions ignored', () => {
  const mustIgnore = [
    'backupCredentials.json', 'nested/vaultExport.json', 'myPasswords.csv',
    'apiKey.txt', 'nested/authToken.json', 'privateKey.json',
    'recoveryKey.txt', 'nested/seedPhrase.json', 'masterPassword.txt',
    'backupSettings.json', 'nested/backupCredentials.yaml',
    'src/backupCredentials.json', 'webapp/src/vaultExport.txt',
    'nested/backupCredentials.conf', 'vaultExport.tsv', 'authToken.pdf',
  ];
  for (const rel of mustIgnore) assert.equal(isIgnored(rel), true, rel);
});

test('G2: source, plain docs and gate-visible files stay committable', () => {
  const mustNotIgnore = [
    'src/backupCredentials.ts', 'webapp/src/lib/vaultExport.ts',
    'scripts/secretKey-check.ts', 'src/services/authToken-refresh.tsx',
    'src/services/backup-config.ts', 'webapp/src/styles/tokens.css',
    'docs/guide.pdf', 'docs/guide.docx', 'docs/guide.md',
    'webapp/package.json', 'package.json', 'package-lock.json',
    '.nvmrc', '.tool-versions', '.pnpmfile.cjs', 'yarn.config.cjs',
    'wrangler.toml', 'wrangler.kv.toml', 'migrations/0001_init.sql',
  ];
  for (const rel of mustNotIgnore) assert.equal(isIgnored(rel), false, rel);
});

/* ---------------- G3: foreign package-manager surface ---------------- */

test('G3: .pnpmfile.cjs and yarn.config.cjs are foreign-manager files', () => {
  assert.ok(new Set(FOREIGN_PACKAGE_MANAGER_FILES).has('.pnpmfile.cjs'));
  assert.ok(new Set(FOREIGN_PACKAGE_MANAGER_FILES).has('yarn.config.cjs'));
  assert.equal(foreignPackageManagerProblems(['.pnpmfile.cjs']).length, 1);
  assert.equal(foreignPackageManagerProblems(['yarn.config.cjs']).length, 1);
  assert.deepEqual(foreignPackageManagerProblems([]), []);
});

test('G3: pnpm/resolutions/volta/devEngines keys in package.json rejected', () => {
  for (const key of ['pnpm', 'resolutions', 'volta', 'devEngines']) {
    const problems = validatePackageManagerKeys({ name: 'x', [key]: {} });
    assert.equal(problems.length, 1, key);
    assert.match(problems[0], new RegExp(`"${key}"`));
  }
  assert.deepEqual(validatePackageManagerKeys({ name: 'x', scripts: {} }), []);
  assert.deepEqual(validatePackageManagerKeys(null), []);
  // The lockfile-root binding surfaces the same rejection.
  const pkg = { name: 'x', version: '1.0.0', pnpm: { overrides: {} } };
  const root = { name: 'x', version: '1.0.0' };
  assert.ok(validateLockfileRoot(root, pkg).some((p) => /"pnpm"/.test(p)));
  assert.deepEqual(
    validateLockfileRoot(root, { name: 'x', version: '1.0.0' }), []);
});

test('G3: nested package.json/lockfiles rejected, root pair allowed', () => {
  assert.deepEqual(
    nestedManifestProblems(['package.json', 'package-lock.json', 'src/index.ts']),
    []);
  const problems = nestedManifestProblems([
    'package.json',
    'webapp/package.json',
    'tools/yarn.lock',
    'nested/deep/package-lock.json',
    'nested/pnpm-lock.yaml',
    'nested/.pnpmfile.cjs',
    'src/index.ts',
  ]);
  assert.equal(problems.length, 5);
  for (const rel of [
    'webapp/package.json', 'tools/yarn.lock',
    'nested/deep/package-lock.json', 'nested/pnpm-lock.yaml',
    'nested/.pnpmfile.cjs',
  ]) {
    assert.ok(problems.some((p) => p.startsWith(`${rel}:`)), rel);
  }
});

test('G3: .nvmrc/.tool-versions must match .node-version exactly', () => {
  assert.deepEqual(validateNodeVersionFiles('22.23.4\n', null, null), []);
  assert.deepEqual(validateNodeVersionFiles('22.23.4\n', 'v22.23.4\n', null), []);
  assert.deepEqual(
    validateNodeVersionFiles('22.23.4\n', null, 'nodejs 22.23.4\npython 3.12.0\n'),
    []);
  assert.equal(validateNodeVersionFiles('22.23.4\n', '20.0.0\n', null).length, 1);
  assert.equal(validateNodeVersionFiles('22.23.4\n', 'lts/*\n', null).length, 1);
  assert.equal(validateNodeVersionFiles('22.23.4\n', '22\n', null).length, 1);
  assert.equal(
    validateNodeVersionFiles('22.23.4\n', null, 'nodejs 20.0.0\n').length, 1);
  assert.equal(
    validateNodeVersionFiles('22.23.4\n', null, 'python 3.12.0\n').length, 1);
  assert.equal(validateNodeVersionFiles(null, '22.23.4\n', null).length, 1);
});

/* ---------------- G6: reserved TLDs ---------------- */

test('G6: arpa/corp/home/lan/mail/intranet/private/localdomain rejected', () => {
  for (const tld of [
    'arpa', 'corp', 'home', 'lan', 'mail', 'intranet', 'private', 'localdomain',
  ]) {
    const rules = [{ type: 1, excluded: false, domains: [`example.${tld}`, 'example.com'] }];
    const problems = validateDomainRules(rules, 'x');
    assert.ok(
      problems.some((p) => /reserved\/local domain/.test(p)), tld);
  }
  const clean = [{ type: 1, excluded: false, domains: ['example.com', 'example.org'] }];
  assert.deepEqual(validateDomainRules(clean, 'x'), []);
});

/* ---------------- G4: ensure-kv argument hardening ---------------- */

function runEnsureKv({ argv, env = {}, config }) {
  const calls = [];
  const modules = {
    'node:buffer': { Buffer },
    'node:path': path,
    'node:fs': (() => {
      let tmpContent = '';
      const contentOf = (fd) => (fd === 2 ? tmpContent : config);
      return {
        readFileSync: () => config,
        writeFileSync: (fd, data) => { if (fd === 2) tmpContent = String(data); },
        statSync: () => ({ mode: 0o600, size: Buffer.byteLength(config), nlink: 1 }),
        chmodSync: () => {},
        renameSync: () => {},
        openSync: (_path, flags) => (String(flags).includes('w') ? 2 : 1),
        closeSync: () => {},
        fstatSync: (fd) => ({ mode: 0o600, size: Buffer.byteLength(contentOf(fd)), nlink: 1 }),
        readSync: (fd, buffer, offset, length, position) => {
          const bytes = Buffer.from(contentOf(fd));
          const count = Math.max(0, Math.min(length, bytes.length - position));
          bytes.copy(buffer, offset, position, position + count);
          return count;
        },
        fchmodSync: () => {},
        fsyncSync: () => {},
        unlinkSync: () => {},
      };
    })(),
    'node:child_process': {
      execFileSync(file, args) {
        calls.push(args);
        throw new Error('wrangler must not be called in this harness');
      },
    },
  };
  const run = () => vm.runInNewContext(read('scripts/ensure-kv.cjs'), {
    require: (name) => {
      assert.ok(Object.prototype.hasOwnProperty.call(modules, name), name);
      return modules[name];
    },
    __dirname: path.join(ROOT, 'scripts'),
    process: { execPath: process.execPath, argv, env },
    console: { log() {}, warn() {} },
  });
  return { run, calls };
}

const R2_ONLY = 'name = "bitkey"\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "bitkey-attachments"\n';
const PINNED = `name = "bitkey"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\nid = "${'a'.repeat(32)}"\n`;
const CLI = ['/usr/bin/node', path.join(ROOT, 'scripts/ensure-kv.cjs')];

test('G4: ensure-kv with no argument is refused (no tracked-template default)', () => {
  const harness = runEnsureKv({ argv: [...CLI], config: R2_ONLY });
  assert.throws(() => harness.run(), /exactly one argument/);
  assert.equal(harness.calls.length, 0);
  // An ambient env var no longer redirects the pin-write either.
  const envHarness = runEnsureKv({
    argv: [...CLI],
    env: { BITKEY_WRANGLER_CONFIG: 'wrangler.my.toml' },
    config: R2_ONLY,
  });
  assert.throws(() => envHarness.run(), /exactly one argument/);
});

test('G4: ensure-kv refuses the tracked templates by basename', () => {
  for (const arg of [
    'wrangler.toml',
    'wrangler.kv.toml',
    './wrangler.kv.toml',
    path.join(ROOT, 'wrangler.toml'),
  ]) {
    const harness = runEnsureKv({ argv: [...CLI, arg], config: PINNED });
    assert.throws(() => harness.run(), /refusing to pin the KV id into/, arg);
    assert.equal(harness.calls.length, 0, arg);
  }
});

test('G4: ensure-kv still accepts the gitignored deploy/local copies', () => {
  const deploy = runEnsureKv({
    argv: [...CLI, 'wrangler.deploy.toml'], config: R2_ONLY,
  });
  deploy.run();
  assert.equal(deploy.calls.length, 0);
  const local = runEnsureKv({
    argv: [...CLI, 'wrangler.my.toml'], config: PINNED,
  });
  local.run();
  assert.equal(local.calls.length, 0);
});

/* ---------------- G7: documentation caliber ---------------- */

test('G7: CI.md states the domain content caps and network mode', () => {
  const ci = read('.github/CI.md');
  assert.match(ci, /DOMAIN_CHANGE_LIMITS/);
  assert.match(ci, /added domains <= max\(5, 3% of committed\)/);
  assert.match(ci, /removed <= max\(2, 2%\)/);
  assert.match(ci, /added\+removed churn <= max\(6, 3%\)/);
  assert.match(ci, /rule-type churn <= 2/);
  assert.match(ci, /net rule\/domain size change <= 25%/);
  assert.match(ci, /only network mode/);
  assert.match(ci, /\.pnpmfile\.cjs/);
  assert.match(ci, /yarn\.config\.cjs/);
});

test('G7: PR template covers READMEs and validator-before-npm-ci', () => {
  const pr = read('.github/PULL_REQUEST_TEMPLATE.md');
  assert.match(pr, /README\.md/);
  assert.match(pr, /README_ZH\.md/);
  assert.match(pr, /npm ci --legacy-peer-deps/);
  const validatorAt = pr.indexOf('--lockfile-registry');
  const installAt = pr.indexOf('npm ci --legacy-peer-deps');
  assert.ok(validatorAt >= 0 && installAt > validatorAt,
    'validator runs before npm ci in the checklist');
});

test('G7: validator header and CONTRIBUTING name the network mode', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  const header = validator.slice(0, validator.indexOf('*/'));
  assert.match(header, /--lockfile-registry/);
  assert.match(header, /only network/);
  assert.match(header, /offline/);
  assert.doesNotMatch(header, /\(no network, no dependencies\)/);
  const contributing = read('CONTRIBUTING.md');
  assert.match(contributing, /only network mode/);
  assert.match(contributing, /DOMAIN_CHANGE_LIMITS/);
  assert.match(contributing, /npm ci --legacy-peer-deps/);
});
