import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// deep19440 batch 3 (frontend / supply chain / docs):
// 1. vault-worker postJob 180s timeout (kdf.ts pattern) + messageerror.
// 2. dev.vars / *.dev.vars / wrangler*.toml.local ignored + vite deny
//    mirror + supply-chain MUST_IGNORE anchors.
// 3. Light --success darkened for contrast.
// 4. Desktop h1 sr-only, mobile not-sr-only inline; skip link to
//    main#main-content (tabIndex -1), visible on focus, 11 locales.
// 5. Sends search input opts out of spellcheck/autocapitalize/autocorrect.
// 6. CONTRIBUTING check blocks install after the validator; webapp
//    dependencies come from the root install.

test('vault worker times out at 180s, rejects all pending, respawns; messageerror rejects too', async (t) => {
  class FakeWorker {
    static instances: FakeWorker[] = [];
    listeners = new Map<string, Array<(event: any) => void>>();
    posted: any[] = [];
    terminated = false;
    constructor() { FakeWorker.instances.push(this); }
    addEventListener(type: string, fn: (event: any) => void) {
      this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
    }
    postMessage(message: any) { this.posted.push(message); }
    terminate() { this.terminated = true; }
    emit(type: string, event: any = {}) {
      for (const fn of this.listeners.get(type) ?? []) fn(event);
    }
  }
  (globalThis as any).Worker = FakeWorker;
  t.after(() => { delete (globalThis as any).Worker; });
  t.mock.timers.enable({ apis: ['setTimeout'] });

  const { decryptSendsInWorker, decryptVaultCoreInWorker } =
    await import('../webapp/src/lib/vault-worker');

  const first = decryptVaultCoreInWorker({} as any);
  const second = decryptSendsInWorker({} as any);
  const firstRejects = assert.rejects(first, /Decrypt worker timed out/);
  const secondRejects = assert.rejects(second, /Decrypt worker timed out/);
  assert.equal(FakeWorker.instances.length, 1);

  t.mock.timers.tick(179_999);
  assert.equal(FakeWorker.instances[0].terminated, false);
  t.mock.timers.tick(1);
  await firstRejects;
  await secondRejects;
  assert.equal(FakeWorker.instances[0].terminated, true);

  // Worker slot was cleared: the next job spawns a fresh worker, and a
  // messageerror (unserializable reply) rejects it instead of hanging.
  const third = decryptSendsInWorker({} as any);
  const thirdRejects = assert.rejects(third, /Decrypt worker failed/);
  assert.equal(FakeWorker.instances.length, 2);
  FakeWorker.instances[1].emit('messageerror');
  await thirdRejects;

  // And a normal reply still resolves on the respawned worker.
  const fourth = decryptSendsInWorker({} as any);
  assert.equal(FakeWorker.instances.length, 3);
  const posted = FakeWorker.instances[2].posted[0];
  FakeWorker.instances[2].emit('message', { data: { id: posted.id, ok: true, result: [] } });
  assert.deepEqual(await fourth, []);
});

test('dev-vars and local wrangler shapes are ignored, denied, and anchored', () => {
  const gitignore = read('.gitignore');
  for (const line of ['dev.vars', '*.dev.vars', 'wrangler*.toml.local']) {
    assert.ok(gitignore.split('\n').includes(line), `.gitignore missing ${line}`);
  }
  const vite = read('webapp/vite.config.ts');
  for (const deny of ["'**/dev.vars'", "'**/*.dev.vars'", "'**/wrangler*.toml.local'"]) {
    assert.ok(vite.includes(deny), `vite deny missing ${deny}`);
  }
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const anchor of [
    "'staging.dev.vars'",
    "'nested/staging.dev.vars'",
    "'wrangler.kv.toml.local'",
    "'nested/wrangler.kv.toml.local'",
  ]) {
    assert.ok(validator.includes(anchor), `MUST_IGNORE missing ${anchor}`);
  }
});

test('light --success is the darker green, dark theme untouched', () => {
  const tokens = read('webapp/src/styles/tokens.css');
  const light = tokens.slice(0, tokens.indexOf("[data-theme='dark']"));
  assert.match(light, /--success: #047857;/);
  assert.doesNotMatch(tokens, /#059669/);
  assert.match(tokens, /--success: #34d399;/);
});

test('h1 is sr-only on desktop and inline on mobile; skip link targets main', () => {
  const shellCss = read('webapp/src/styles/shell.css');
  assert.match(shellCss, /\.mobile-page-title \{\s*@apply sr-only /);
  assert.match(shellCss, /\.skip-link \{\s*@apply sr-only;/);
  assert.match(shellCss, /\.skip-link:focus \{[^}]*position: fixed;[^}]*clip-path: none;/);
  const responsive = read('webapp/src/styles/responsive.css');
  assert.match(responsive, /\.mobile-page-title \{\s*@apply not-sr-only inline /);

  const shell = read('webapp/src/components/AppAuthenticatedShell.tsx');
  assert.match(shell, /<a href="#main-content" className="skip-link">\{t\('txt_skip_to_main_content'\)\}<\/a>/);
  assert.match(shell, /<main id="main-content" tabIndex=\{-1\} className="content">/);
  // Skip link comes before the topbar/nav it skips.
  assert.ok(shell.indexOf('skip-link') < shell.indexOf('className="topbar"'));
});

test('skip-link text exists in all 11 locales', () => {
  const dir = new URL('../webapp/src/lib/i18n/locales/', import.meta.url);
  const files = readdirSync(dir).filter((name) => name.endsWith('.ts')).sort();
  assert.equal(files.length, 11);
  for (const file of files) {
    const text = readFileSync(new URL(file, dir), 'utf8');
    assert.match(text, /"txt_skip_to_main_content": "[^"]+",/, file);
  }
});

test('Sends search input disables spellcheck/autocapitalize/autocorrect', () => {
  const sends = read('webapp/src/components/SendsPage.tsx');
  const search = sends.slice(sends.indexOf('type="search"') - 200, sends.indexOf('type="search"'));
  assert.match(search, /spellcheck=\{false\}/);
  assert.match(search, /autoCapitalize="none"/);
  assert.match(search, /autoCorrect="off"/);
});

test('CONTRIBUTING check blocks install after the validator, webapp deps noted', () => {
  const contributing = read('CONTRIBUTING.md');
  const checks = contributing.slice(contributing.indexOf('## Recommended Checks'));
  const blocks = checks.split('```sh').slice(1);
  assert.ok(blocks.length >= 2);
  for (const block of blocks.slice(0, 2)) {
    const validatorAt = block.indexOf('node scripts/validate-supply-chain.mjs');
    const installAt = block.indexOf('npm ci --legacy-peer-deps');
    assert.ok(validatorAt >= 0 && installAt > validatorAt, block);
  }
  assert.match(checks, /no separate\s+`package\.json`[^]*root `npm ci`[^]*webapp/);
});
