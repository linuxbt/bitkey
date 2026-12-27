import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url);

// deep21840 batch D (frontend / supply chain):
// M1 regression job + CONTRIBUTING run --lockfile-registry before npm ci.
// L1 SW precache bypasses the HTTP cache for unhashed paths.
// L3 i18n gate scans every en key prefix and rejects duplicate keys.
// L4 ToastHost keeps an empty live region mounted.
// L6 wrangler.deploy.toml is a MUST_IGNORE anchor.

test('M1: regression job runs --lockfile-registry before npm ci', () => {
  const wf = read('.github/workflows/security-extra.yml');
  const regression = wf.slice(wf.indexOf('\n  regression:'), wf.indexOf('\n  feature-flags:'));
  const gateAt = regression.indexOf('--lockfile-registry');
  const installAt = regression.indexOf('npm ci --legacy-peer-deps');
  assert.ok(gateAt !== -1 && installAt > gateAt, regression);
});

test('M1: CONTRIBUTING runs --lockfile-registry before npm ci in all three blocks', () => {
  const contributing = read('CONTRIBUTING.md');
  const lines = contributing.split('\n');
  const gateLines = lines.filter((line) => line.startsWith('node scripts/validate-supply-chain.mjs') && line.includes('--lockfile-registry')); // command lines, not prose
  assert.equal(gateLines.length, 3, gateLines.join('\n'));
  lines.forEach((line, index) => {
    if (!line.startsWith('npm ci --legacy-peer-deps')) return;
    assert.ok(
      (lines[index - 1] || '').includes('--lockfile-registry'),
      `CONTRIBUTING.md:${index + 1} npm ci without a preceding registry gate`
    );
  });
});

test('M1: CF build/deploy scripts stay free of the registry gate (no self-pollution)', () => {
  const pkg = JSON.parse(read('package.json'));
  for (const name of ['build', 'build:ci', 'build:demo', 'deploy', 'deploy:kv', 'deploy:demo', 'deploy:local']) {
    assert.doesNotMatch(pkg.scripts[name] || '', /lockfile-registry/, name);
  }
});

test('L1: SW precache reloads unhashed paths, hashed assets may use HTTP cache', () => {
  const vite = read('webapp/vite.config.ts');
  const precache = vite.slice(vite.indexOf('async function precacheUrl'), vite.indexOf("self.addEventListener('install'"));
  assert.match(precache, /hashedAsset/);
  assert.match(precache, /fetch\(url, hashedAsset \? undefined : \{ cache: 'reload' \}\)/);
});

test('L3: i18n gate derives all key prefixes and checks duplicate keys', () => {
  const gate = read('scripts/i18n-validate.cjs');
  assert.match(gate, /duplicateKey/);
  assert.match(gate, /keyPrefixes/);
  assert.doesNotMatch(gate, /matchAll\(\/\['"`\]\(txt_/);
  const out = execFileSync(process.execPath, ['scripts/i18n-validate.cjs'], { cwd: root, encoding: 'utf8' });
  assert.deepEqual(JSON.parse(out).errors, []);
});

test('L4: ToastHost keeps an empty live region mounted', () => {
  const toastHost = read('webapp/src/components/ToastHost.tsx');
  assert.doesNotMatch(toastHost, /return null/);
  assert.match(toastHost, /<ul className="toast-stack">/); // deep43440: item role=status/alert is the live region
  assert.match(toastHost, /role=\{toast\.type === 'error' \? 'alert' : 'status'\}/);
});

test('L6: wrangler.deploy.toml is a MUST_IGNORE anchor and really ignored', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  const mustIgnore = validator.slice(validator.indexOf('const MUST_IGNORE'), validator.indexOf('const MUST_NOT_IGNORE'));
  assert.ok(mustIgnore.includes("'wrangler.deploy.toml'"));
  const ignored = spawnSync('git', ['check-ignore', '-q', 'wrangler.deploy.toml'], { cwd: root });
  assert.equal(ignored.status, 0, 'wrangler.deploy.toml must be gitignored');
  for (const template of ['wrangler.toml', 'wrangler.kv.toml']) {
    const kept = spawnSync('git', ['check-ignore', '-q', template], { cwd: root });
    assert.equal(kept.status, 1, `${template} must stay committable`);
  }
});
