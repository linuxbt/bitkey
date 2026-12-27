import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
// @ts-expect-error plain .mjs validator, no type declarations
import {
  compareWranglerConfigs,
  validateCustomDomainRules,
  validateDomainRules,
  validateLockfileRegistry,
  validateLockfileRoot,
} from './validate-supply-chain.mjs';

// deep37440 batch 4 (supply chain / docs / i18n brand):
// F1 public/ secret/export-shaped assets refuse to publish;
// F2 every pre*/post* root script key is refused;
// F4 lockfile libc is bound to registry metadata;
// F5 duplicate storage binding blocks are an error;
// F6 custom/upstream domain intersection + reserved TLDs refused;
// F7 CI.md/deep60c sync (deploy-copy dry-run leg, registry step);
// F8 ensure-kv empty-id regex anchored, create re-resolved by title;
// F9 Pages _headers exempts all three connector pages equally;
// H1/H3/H5/H6 doc + locale brand fixes. F3 (CodeQL pack pin) is
// list-only this round, deliberately not implemented.

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(path.join(ROOT, p), 'utf8');
const anyMatch = (problems: string[], re: RegExp) =>
  problems.some((p) => re.test(p));

test('F1: vite public/ gate allowlists extensions and refuses secret/export shapes', () => {
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /PUBLIC_ASSET_EXTENSIONS = new Set\(\[\s*'\.png', '\.ico', '\.svg', '\.webmanifest', '\.html', '\.js', '\.md',\s*\]\)/);
  assert.match(vite, /PUBLIC_SECRET_SHAPE_RE/);
  assert.match(vite, /not a publishable static asset/);
  // The check lives in the same walk as the symlink refusal.
  const walk = vite.slice(vite.indexOf('function assertNoSymlinkedBuildPaths'));
  assert.match(walk, /symlinked public asset[\s\S]*?PUBLIC_SECRET_SHAPE_RE\.test\(entry\.name\)/);
  // Every file shipping in public/ today passes the allowlist shape.
  const allowed = new Set(['.png', '.ico', '.svg', '.webmanifest', '.html', '.js', '.md']);
  const secretShape =
    /(^|[._-])(secret|secrets|credential|credentials|export|backup|recovery|restore|token|password|passwd|private|keystore|seed|mnemonic|vault)([._-]|$)|^\.env|\.(env|pem|key|p12|pfx|kdbx|zip|json|csv|sql|toml|ya?ml|txt)$/i;
  const walkDir = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? walkDir(path.join(dir, e.name)) : [e.name]);
  for (const name of walkDir(path.join(ROOT, 'webapp/public'))) {
    assert.ok(name === 'LICENSE' || allowed.has(path.extname(name).toLowerCase()), name);
    assert.doesNotMatch(name, secretShape, name);
    assert.ok(!name.startsWith('.'), name);
  }
});

test('F2: any pre*/post* root script key is refused, normal scripts pass', () => {
  const root = { name: 'nodewarden', version: '2.2.0' };
  for (const hook of ['prebuild', 'postdeploy', 'pretest', 'postinstall', 'prepublishOnly', 'prepare', 'install']) {
    const problems = validateLockfileRoot(root, {
      ...root,
      scripts: { build: 'vite build', [hook]: 'node evil.js' },
    });
    assert.ok(anyMatch(problems, new RegExp(`lifecycle script "${hook}"`)), hook);
  }
  const clean = validateLockfileRoot(root, {
    ...root,
    scripts: { build: 'vite build', deploy: 'x', 'test:all': 'y' },
  });
  assert.deepEqual(clean, []);
});

test('F4: lockfile libc differing from registry metadata fails', async () => {
  const integrity = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
  const resolved = 'https://registry.npmjs.org/native-pkg/-/native-pkg-1.0.0.tgz';
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { 'native-pkg': '^1.0.0' } },
    'node_modules/native-pkg': {
      version: '1.0.0', resolved, integrity, os: ['linux'], cpu: ['x64'], libc: ['musl'],
    },
  };
  const doc = {
    name: 'native-pkg', version: '1.0.0',
    os: ['linux'], cpu: ['x64'], libc: ['glibc'],
    dist: { integrity, tarball: resolved },
  };
  const problems = await validateLockfileRegistry(packages, async () => doc);
  assert.ok(anyMatch(problems, /libc differ from registry metadata/), problems.join('\n'));
  const matching = await validateLockfileRegistry(packages, async () => ({ ...doc, libc: ['musl'] }));
  assert.deepEqual(matching, []);
  // npm never records libc in package-lock.json, so an absent
  // lockfile libc must not fail against registry ['glibc'] (that
  // kept CI red on every native package, 2026-12-27); a present
  // but forged libc above still fails.
  const absent = structuredClone(packages);
  delete absent['node_modules/native-pkg'].libc;
  assert.deepEqual(await validateLockfileRegistry(absent, async () => doc), []);
});

test('F5: duplicate storage binding blocks are an error', () => {
  const template = read('wrangler.kv.toml');
  const dupKv = `${template}\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\nid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n`;
  assert.ok(
    anyMatch(compareWranglerConfigs(template, dupKv, 'wrangler.my.toml'),
      /duplicate storage binding block for ATTACHMENTS_KV/));
  const dupR2 = `${template}\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "a"\n\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "b"\n`;
  assert.ok(
    anyMatch(compareWranglerConfigs(template, dupR2, 'wrangler.my.toml', { warnings: [] }),
      /duplicate storage binding block for ATTACHMENTS/));
  assert.deepEqual(compareWranglerConfigs(template, read('wrangler.toml'), 'wrangler.toml'), []);
});

test('F6: custom/upstream domain intersection and reserved TLDs are refused', () => {
  const upstream = [{ type: 1, excluded: false, domains: ['example-bank.com', 'example-bank.net'] }];
  const intersecting = [{ type: 900, excluded: false, domains: ['example-bank.com', 'other-bank.com'] }];
  assert.ok(anyMatch(
    validateCustomDomainRules(intersecting, upstream),
    /already appears in bitwarden rule type 1/));
  const clean = [{ type: 900, excluded: false, domains: ['other-bank.com', 'other-bank.net'] }];
  assert.deepEqual(validateCustomDomainRules(clean, upstream), []);
  for (const tld of ['example', 'invalid', 'test', 'onion', 'alt', 'local', 'internal']) {
    const rules = [{ type: 1, excluded: false, domains: [`bank.${tld}`, 'bank.com'] }];
    assert.ok(anyMatch(validateDomainRules(rules, 'x'), /reserved\/local domain/), tld);
  }
});

test('F8: ensure-kv anchors the empty-id line and re-resolves create by title', () => {
  const src = read('scripts/ensure-kv.cjs');
  assert.match(src, /emptyIdLine = block\.text\.match\(\/\^\\s\*id\\s\*=/);
  assert.match(src, /titled = after\.filter\(\(namespace\) => namespace\.title === title\)/);
  assert.match(src, /create output id does not match the namespace titled/);
});

test('F9: Pages _headers exempts all three connector pages equally', () => {
  const src = read('scripts/pages-spa-redirects.cjs');
  assert.match(src, /\['\/webauthn-connector\.html', '\/webauthn-fallback-connector\.html', '\/webauthn-mobile-connector\.html'\]/);
  assert.match(src, /flatMap\(\(connectorPath\) => \[/);
  assert.equal((src.match(/! X-Frame-Options/g) || []).length, 1);
});

test('H1/H3/H5: doc claims match the code', () => {
  assert.doesNotMatch(read('Bitkey-Beginners-Guide.md'), /minimum supported version are refused/);
  assert.doesNotMatch(read('Bitkey-新手部署教程.md'), /低于最低支持版本的旧客户端会被拒绝/);
  const zh = read('README_ZH.md');
  assert.doesNotMatch(zh, /二选一，不要都设/);
  assert.match(zh, /二选一或都设/);
  assert.match(read('SECURITY.md'), /reclaim after 24h \(superseded: 2h since deep19440/);
});

test('H6: locale values say Bitkey in all 11 locales, keys unchanged', () => {
  const locales = ['en', 'zh-CN', 'zh-TW', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv'];
  for (const locale of locales) {
    const text = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    // The legacy NodeWarden export-format name is the one allowed
    // value; every other value says Bitkey.
    const withoutFormatName = text.split('\n')
      .filter((line) => !line.includes('"txt_export_json_attachments_warning"')).join('\n');
    assert.doesNotMatch(withoutFormatName, /NodeWarden/, locale);
    assert.match(text, /Bitkey/, locale);
    // Key names keep the nodewarden spelling.
    assert.match(text, /"txt_loading_nodewarden":/, locale);
    assert.match(text, /"txt_nodewarden_send":/, locale);
  }
});
