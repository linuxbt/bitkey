import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url).pathname;

// CF build failure 2026-12-26: deploy:kv pinned the resolved KV id into
// the tracked wrangler.kv.toml, then wrangler's custom build re-ran
// `npm run build` and the templates-only gate rejected the pinned
// template. The pin must land in the gitignored wrangler.deploy.toml
// copy that deploy:kv actually deploys.
test('cfbuild: deploy:kv pins KV id into gitignored copy, template untouched', () => {
  const pkg = JSON.parse(read('package.json'));
  const script: string = pkg.scripts['deploy:kv'];
  assert.ok(script.includes("copyFileSync('wrangler.kv.toml','wrangler.deploy.toml')"), script);
  assert.ok(script.includes('node scripts/ensure-kv.cjs wrangler.deploy.toml'), script);
  assert.ok(script.includes('node scripts/worker.cjs deploy -c wrangler.deploy.toml'), script);
  assert.ok(!script.includes('ensure-kv.cjs wrangler.kv.toml'), script);
  // wrangler.deploy.toml is covered by the wrangler.*.toml ignore rule.
  assert.match(read('.gitignore'), /^wrangler\.\*\.toml$/m);
});

test('cfbuild: custom-build re-run passes after pin into deploy copy', () => {
  // Simulate the CF order in a temp tree: templates-only gate, pin a
  // resolved id into the deploy copy (ensure-kv's write), then the
  // custom build re-runs the gate — it must still pass, while the same
  // pin in the tracked template must still fail (protection kept).
  const dir = mkdtempSync(path.join(tmpdir(), 'bitkey-cfbuild-'));
  try {
    cpSync(path.join(root, 'scripts/validate-supply-chain.mjs'),
      path.join(dir, 'scripts/validate-supply-chain.mjs'));
    for (const name of ['wrangler.toml', 'wrangler.kv.toml']) {
      writeFileSync(path.join(dir, name), read(name));
    }
    const gate = () => {
      try {
        execFileSync(process.execPath,
          [path.join(dir, 'scripts/validate-supply-chain.mjs'), '--templates-only'],
          { encoding: 'utf8' });
        return 0;
      } catch (err: any) {
        return err.status;
      }
    };
    assert.equal(gate(), 0);
    const pinned = read('wrangler.kv.toml').replace(
      'binding = "ATTACHMENTS_KV"',
      'binding = "ATTACHMENTS_KV"\nid = "0123456789abcdef0123456789abcdef"',
    );
    writeFileSync(path.join(dir, 'wrangler.deploy.toml'), pinned);
    assert.equal(gate(), 0, 'pinned deploy copy must not trip templates-only');
    writeFileSync(path.join(dir, 'wrangler.kv.toml'), pinned);
    assert.notEqual(gate(), 0, 'pinned tracked template must still fail');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('cfbuild: no stray wrangler.deploy.toml shipped in repo root listing', () => {
  // The copy is a build artifact; if present locally it stays gitignored.
  if (existsSync(path.join(root, 'wrangler.deploy.toml'))) {
    const out = execFileSync('git', ['check-ignore', 'wrangler.deploy.toml'],
      { cwd: root, encoding: 'utf8' });
    assert.match(out, /wrangler\.deploy\.toml/);
  }
});
