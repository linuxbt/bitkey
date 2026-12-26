import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  lstatSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// deep25440 F1: copyFileSync follows a pre-existing wrangler.deploy.toml
// symlink and would write the template (then ensure-kv's pinned KV id)
// through it into the link target. deploy:kv must rmSync first.
test('deep25440 F1: deploy:kv removes wrangler.deploy.toml before copy', () => {
  const pkg = JSON.parse(read('package.json'));
  const script: string = pkg.scripts['deploy:kv'];
  const rmAt = script.indexOf("fs.rmSync('wrangler.deploy.toml',{force:true})");
  const copyAt = script.indexOf("fs.copyFileSync('wrangler.kv.toml','wrangler.deploy.toml')");
  assert.ok(rmAt >= 0 && copyAt > rmAt, script);
});

test('deep25440 F1: copy snippet does not write through a symlink', () => {
  const pkg = JSON.parse(read('package.json'));
  const script: string = pkg.scripts['deploy:kv'];
  const snippet = script.match(/node -e "([^"]+)"/)?.[1];
  assert.ok(snippet, script);
  const dir = mkdtempSync(path.join(tmpdir(), 'bitkey-deep25440-'));
  try {
    writeFileSync(path.join(dir, 'wrangler.kv.toml'), 'template\n');
    writeFileSync(path.join(dir, 'victim.txt'), 'victim\n');
    symlinkSync(path.join(dir, 'victim.txt'), path.join(dir, 'wrangler.deploy.toml'));
    execFileSync(process.execPath, ['-e', snippet], { cwd: dir });
    assert.equal(readFileSync(path.join(dir, 'victim.txt'), 'utf8'), 'victim\n');
    assert.ok(!lstatSync(path.join(dir, 'wrangler.deploy.toml')).isSymbolicLink());
    assert.equal(readFileSync(path.join(dir, 'wrangler.deploy.toml'), 'utf8'), 'template\n');
    // Second run over the regular copy still works (force rm + copy).
    execFileSync(process.execPath, ['-e', snippet], { cwd: dir });
    assert.equal(readFileSync(path.join(dir, 'wrangler.deploy.toml'), 'utf8'), 'template\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// deep25440 F2/F9: build refuses symlinked public/ entries and a
// symlinked dist/; dev server denies the tracked Wrangler templates.
test('deep25440 F2/F9: vite symlink assertions and wrangler deny', () => {
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /function assertNoSymlinkedBuildPaths\(\)/);
  assert.match(vite, /entry\.isSymbolicLink\(\)/);
  assert.match(vite, /lstatSync\(publicDir\)\.isSymbolicLink\(\)/);
  assert.match(vite, /lstatSync\(distDir\)\.isSymbolicLink\(\)/);
  // Asserted at config load, before emptyOutDir can touch dist.
  const configAt = vite.indexOf('export default defineConfig');
  const assertAt = vite.indexOf('assertNoSymlinkedBuildPaths();', configAt);
  assert.ok(assertAt > configAt, 'assertion must run in defineConfig');
  assert.ok(vite.includes("'**/wrangler.toml'"), 'deny wrangler.toml');
  assert.ok(vite.includes("'**/wrangler.kv.toml'"), 'deny wrangler.kv.toml');
});

// deep25440 F9: SECURITY/README/README_ZH state the same build/deploy
// wording and the same symlink guards.
test('deep25440 F9: docs wording in sync', () => {
  const buildCmd = 'node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci';
  for (const doc of ['SECURITY.md', 'README.md', 'README_ZH.md']) {
    assert.ok(read(doc).includes(buildCmd), `${doc} build command`);
    assert.ok(read(doc).includes('SKIP_DEPENDENCY_INSTALL=1'), `${doc} skip-install`);
  }
  assert.match(read('README.md'), /pre-existing `wrangler\.deploy\.toml`, including a symlink, is removed first/);
  assert.match(read('README_ZH.md'), /复制前先删除已存在的 `wrangler\.deploy\.toml`，包括符号链接/);
  assert.match(read('SECURITY.md'), /removes any pre-existing `wrangler\.deploy\.toml` \(including a symlink\)/);
  assert.doesNotMatch(read('SECURITY.md'), /Workers Builds build command is `npm run build:ci`/);
});
