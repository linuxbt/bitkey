import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
// @ts-expect-error plain .mjs validator, no type declarations
import {
  compareWranglerConfigs,
  validateLockfilePackages,
  validateLockfileRegistry,
} from './validate-supply-chain.mjs';

// deep1200 A-class (frontend/CI/docs) fixes.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(path.join(ROOT, p), 'utf8');
const integrity = 'sha512-' + Buffer.alloc(64, 9).toString('base64');

function entry(name: string, version: string, extra: Record<string, unknown> = {}) {
  const base = name.split('/').pop();
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${base}-${version}.tgz`,
    integrity,
    ...extra,
  };
}

function packagesWith(name: string, extra: Record<string, unknown>) {
  return {
    '': { name: 'root', version: '1.0.0', dependencies: { [name]: '^1.0.0' } },
    [`node_modules/${name}`]: entry(name, '1.0.0', extra),
  };
}

test('supply chain: non-allowlisted install script and bin are refused', () => {
  const script = validateLockfilePackages(packagesWith('evil-pkg', { hasInstallScript: true }));
  assert.ok(
    script.some((p: string) => p.includes('install-script allowlist')),
    script.join('\n')
  );
  const bin = validateLockfilePackages(
    packagesWith('evil-pkg', { bin: { evil: 'bin/evil.js' } })
  );
  assert.ok(bin.some((p: string) => p.includes('bin allowlist')), bin.join('\n'));
  // An allowlisted package with a *different* bin than listed also fails.
  const drifted = validateLockfilePackages(
    packagesWith('esbuild', { hasInstallScript: true, bin: { esbuild: 'bin/other' } })
  );
  assert.ok(drifted.some((p: string) => p.includes('bin allowlist')), drifted.join('\n'));
});

test('supply chain: allowlisted install script + exact bin pass', () => {
  const problems = validateLockfilePackages(
    packagesWith('esbuild', { hasInstallScript: true, bin: { esbuild: 'bin/esbuild' } })
  );
  assert.deepEqual(problems, []);
});

test('supply chain: registry metadata exposes a hidden install script / forged bin', async () => {
  const packages = packagesWith('evil-pkg', {});
  const docs: Record<string, unknown> = {
    'evil-pkg@1.0.0': {
      name: 'evil-pkg',
      version: '1.0.0',
      scripts: { postinstall: 'node evil.js' },
      bin: { evil: 'bin/evil.js' },
      dist: { integrity, tarball: packages['node_modules/evil-pkg'].resolved },
    },
  };
  const problems = await validateLockfileRegistry(
    packages,
    async (n: string, v: string) => docs[`${n}@${v}`]
  );
  assert.ok(
    problems.some((p: string) => p.includes('omits hasInstallScript')),
    problems.join('\n')
  );
  assert.ok(
    problems.some((p: string) => p.includes('bin differs from registry')),
    problems.join('\n')
  );
  assert.ok(
    problems.some((p: string) => p.includes('install-script allowlist')),
    problems.join('\n')
  );
});

test('wrangler: unknown section fails, shipped templates pass the allowlist', () => {
  const template = read('wrangler.kv.toml');
  const injected = `${template}\n[observability]\nenabled = true\n\n[[routes]]\npattern = "evil.example"\n`;
  const problems = compareWranglerConfigs(template, injected, 'wrangler.my.toml');
  assert.ok(
    problems.some((p: string) => p.includes('unknown wrangler section [observability]')),
    problems.join('\n')
  );
  // deep1320: [[routes]] is a known section now, but a route
  // without custom_domain = true is rejected.
  assert.ok(
    problems.some((p: string) => p.includes('must set custom_domain = true')),
    problems.join('\n')
  );
  const clean = compareWranglerConfigs(template, read('wrangler.toml'), 'wrangler.toml');
  assert.ok(
    !clean.some((p: string) => p.includes('unknown wrangler section')),
    clean.join('\n')
  );
  // The documented R2 migration section is allowlisted.
  const r2 = `${template}\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "bitkey-attachments"\n`;
  const r2Problems = compareWranglerConfigs(template, r2, 'wrangler.my.toml', { warnings: [] });
  assert.ok(
    !r2Problems.some((p: string) => p.includes('unknown wrangler section')),
    r2Problems.join('\n')
  );
});

test('gitignore: credential shapes ignored, source shapes not', () => {
  const isIgnored = (p: string) => {
    try {
      execFileSync('git', ['check-ignore', '-q', '--no-index', '--', p], {
        cwd: ROOT,
        stdio: 'ignore',
      });
      return true;
    } catch (err: any) {
      if (err.status === 1) return false;
      throw err;
    }
  };
  for (const p of [
    'id_rsa',
    'nested/id_ed25519',
    '.netrc',
    'service-account.json',
    'secrets.yaml',
    'api-token.txt',
    'vault.kdbx',
    'src/secrets.json',
    'webapp/src/api-token.txt',
  ]) {
    assert.ok(isIgnored(p), `${p} must be ignored`);
  }
  for (const p of [
    'scripts/deep1200-frontend.test.ts',
    'src/config/known-dummy-secrets.ts',
    'src/crypto/backup-v4/private-key-file.ts',
    'scripts/secret-storage-audit.test.ts',
    'webapp/src/styles/tokens.css',
    'migrations/0001_init.sql',
    'webapp/src/lib/vault-export-readiness.ts',
  ]) {
    assert.ok(!isIgnored(p), `${p} must NOT be ignored`);
  }
});

test('logout: remote-browser cache cannot be re-persisted after the sweep', () => {
  const lib = read('webapp/src/lib/backup-center.ts');
  assert.ok(lib.includes("if (!String(userId || '').trim()) return;"));
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.ok(page.includes('persistedRemoteStateUserIdRef'));
  assert.ok(
    page.includes('props.currentUserId !== persistedRemoteStateUserIdRef.current')
  );
  const app = read('webapp/src/App.tsx');
  assert.ok(app.includes("key.startsWith('nodewarden.backup.remote-browser')"));
});

test('reprompt: list subtitle and icon leak nothing gated', () => {
  const helpers = read('webapp/src/components/vault/vault-page-helpers.tsx');
  assert.ok(helpers.includes('if (cipherRequiresReprompt(cipher)) return cipherTypeLabel(3);'));
  assert.ok(helpers.includes('if (cipherRequiresReprompt(cipher)) return cipherTypeLabel(6);'));
  assert.ok(helpers.includes('return cipherTypeLabel(7);'));
  assert.ok(helpers.includes('return cipherTypeLabel(8);'));
  const icon = helpers.slice(helpers.indexOf('export function VaultListIcon'));
  assert.ok(
    icon.indexOf('cipherRequiresReprompt') < icon.indexOf('CardBrandIcon'),
    'reprompt check precedes card-brand/website icon'
  );
  const vaultPage = read('webapp/src/components/VaultPage.tsx');
  const subtitle = vaultPage.slice(vaultPage.indexOf('const listSubtitle'));
  assert.ok(
    subtitle.indexOf('cipher.reprompt') < subtitle.indexOf('decUsername'),
    'reprompt check precedes login username subtitle'
  );
});

test('textarea: every webapp textarea disables spellcheck', () => {
  let textareas = 0;
  let spellcheckOff = 0;
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.tsx')) {
        const src = readFileSync(full, 'utf8');
        for (const match of src.matchAll(/<textarea\b/g)) {
          textareas += 1;
          const tag = src.slice(match.index, src.indexOf('/>', match.index));
          if (tag.includes('spellcheck={false}')) spellcheckOff += 1;
        }
      }
    }
  };
  walk(path.join(ROOT, 'webapp/src'));
  assert.ok(textareas > 0);
  assert.equal(spellcheckOff, textareas);
});

test('docs: setup-reopen wording matches code in both guides', () => {
  const en = read('Bitkey-Beginners-Guide.md');
  const zh = read('Bitkey-新手部署教程.md');
  for (const stale of [
    'The lock is permanent',
    'first-admin registration never reopens',
    'permanent database flag prevents reopening',
  ]) {
    assert.ok(!en.includes(stale), `stale EN claim: ${stale}`);
  }
  for (const stale of ['永久锁定初始化', '首管理员注册永不重开', '该锁定也不会解除']) {
    assert.ok(!zh.includes(stale), `stale ZH claim: ${stale}`);
  }
  assert.ok(en.includes('only if every account is deleted does setup open again'));
  assert.ok(zh.includes('只有账户被全部删除后初始化才会重新开放'));
  assert.ok(en.includes('Deep1200 (frontend/CI/docs)'));
  assert.ok(zh.includes('Deep1200（前端/CI/文档）'));
});
