import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
// @ts-expect-error plain .mjs validator without types
import {
  BUILD_ONLY_VARS_DENYLIST,
  PLAINTEXT_VARS_DENYLIST,
  SECRET_VARS_DENYLIST,
  compareWranglerConfigs,
} from './validate-supply-chain.mjs';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url).pathname;

// Insert a key into the (empty) [vars] section of a template copy.
const withVars = (template: string, line: string) =>
  template.replace('[vars]\n', `[vars]\n${line}\n`);

test('deep3840: [vars] denylist covers yubico alias and build flags', () => {
  assert.ok(SECRET_VARS_DENYLIST.has('globalSettings__yubico__validationUrls'));
  for (const key of ['ENABLE_API_KEY', 'ENABLE_SEND', 'ENABLE_INVITES']) {
    assert.ok(BUILD_ONLY_VARS_DENYLIST.has(key), key);
    assert.ok(PLAINTEXT_VARS_DENYLIST.has(key), key);
    assert.ok(!SECRET_VARS_DENYLIST.has(key), key);
  }
  const template = read('wrangler.kv.toml');
  // Secret wording for the runtime alias.
  const alias = compareWranglerConfigs(
    template,
    withVars(template, 'globalSettings__yubico__validationUrls = "https://api.yubico.com/wsapi/2.0/verify"'),
    'wrangler.toml',
    { compareRoutes: true },
  );
  assert.ok(
    alias.some((p: string) =>
      p.includes('globalSettings__yubico__validationUrls') && p.includes('must be a Cloudflare Secret')),
    alias.join('\n'),
  );
  // Build-variable wording (not Secret) for the build flags.
  for (const key of ['ENABLE_API_KEY', 'ENABLE_SEND', 'ENABLE_INVITES']) {
    const problems = compareWranglerConfigs(
      template,
      withVars(template, `${key} = "1"`),
      'wrangler.toml',
      { compareRoutes: true },
    );
    assert.ok(
      problems.some((p: string) =>
        p.includes(key) && p.includes('is a build variable') && p.includes('never in plaintext [vars]')),
      `${key}: ${problems.join('\n')}`,
    );
    assert.ok(
      !problems.some((p: string) => p.includes(key) && p.includes('must be a Cloudflare Secret')),
      `${key} must not get Secret wording`,
    );
  }
});

test('deep3840: build/deploy:kv run templates-only gate, ensure-kv pinned', () => {
  const pkg = JSON.parse(read('package.json'));
  const gate = 'node scripts/validate-supply-chain.mjs --templates-only';
  assert.ok(pkg.scripts.build.includes(gate), pkg.scripts.build);
  assert.ok(
    pkg.scripts.build.indexOf(gate) < pkg.scripts.build.indexOf('vite build'),
    'templates gate must run before vite build',
  );
  // build:ci inherits the gate through build.
  assert.equal(pkg.scripts['build:ci'], 'npm run build');
  assert.ok(pkg.scripts['deploy:kv'].includes(gate), pkg.scripts['deploy:kv']);
  assert.ok(
    pkg.scripts['deploy:kv'].indexOf(gate) < pkg.scripts['deploy:kv'].indexOf('ensure-kv'),
    'templates gate must run before ensure-kv/deploy',
  );
  // Explicit config: a stray BITKEY_WRANGLER_CONFIG must not redirect
  // the KV pin away from the config deploy:kv actually deploys. The pin
  // lands in the gitignored wrangler.deploy.toml copy, never the tracked
  // template (wrangler's custom build re-runs `npm run build`, whose
  // templates-only gate would reject a pinned template — CF build
  // failure 2026-12-26).
  assert.ok(
    pkg.scripts['deploy:kv'].includes('node scripts/ensure-kv.cjs wrangler.deploy.toml'),
    pkg.scripts['deploy:kv'],
  );
  assert.ok(
    pkg.scripts['deploy:kv'].includes('node scripts/worker.cjs deploy -c wrangler.deploy.toml'),
    pkg.scripts['deploy:kv'],
  );
});

test('deep3840: --templates-only needs no wrangler.my.toml, catches [vars] secret', () => {
  // Run the real CLI in a temp copy holding only the validator and
  // the two tracked templates (the Workers Builds shape).
  const dir = mkdtempSync(path.join(tmpdir(), 'bitkey-deep3840-'));
  try {
    cpSync(path.join(root, 'scripts/validate-supply-chain.mjs'),
      path.join(dir, 'scripts/validate-supply-chain.mjs'));
    for (const name of ['wrangler.toml', 'wrangler.kv.toml']) {
      writeFileSync(path.join(dir, name), read(name));
    }
    const run = () => {
      try {
        const stdout = execFileSync(
          process.execPath,
          [path.join(dir, 'scripts/validate-supply-chain.mjs'), '--templates-only'],
          { encoding: 'utf8' },
        );
        return { status: 0, output: stdout };
      } catch (err: any) {
        return { status: err.status, output: `${err.stdout || ''}${err.stderr || ''}` };
      }
    };
    // Clean templates, no wrangler.my.toml: passes.
    const clean = run();
    assert.equal(clean.status, 0, clean.output);
    // Plaintext JWT_SECRET in one template's [vars]: fails.
    writeFileSync(
      path.join(dir, 'wrangler.toml'),
      withVars(read('wrangler.toml'), 'JWT_SECRET = "plaintext-not-a-secret"'),
    );
    const dirty = run();
    assert.notEqual(dirty.status, 0, dirty.output);
    assert.match(dirty.output, /JWT_SECRET/);
    // Unknown section in a template: fails too.
    writeFileSync(
      path.join(dir, 'wrangler.toml'),
      `${read('wrangler.toml')}\n[observability]\nenabled = true\n`,
    );
    const unknown = run();
    assert.notEqual(unknown.status, 0, unknown.output);
    assert.match(unknown.output, /observability/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
