import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
// @ts-expect-error plain .mjs validator, no type declarations
import { validateLockfileRegistry } from './validate-supply-chain.mjs';

const integrity = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function entry(name: string, version: string, extra: Record<string, unknown> = {}) {
  const base = name.split('/').pop();
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${base}-${version}.tgz`,
    integrity,
    ...extra,
  };
}

test('registry binding rejects a forged transitive edge', async () => {
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { a: '^1.0.0' } },
    'node_modules/a': entry('a', '1.0.0', { dependencies: { evil: '^1.0.0' } }),
    'node_modules/evil': entry('evil', '1.0.0'),
  };
  const docs: Record<string, unknown> = {
    'a@1.0.0': { name: 'a', version: '1.0.0', dependencies: {}, dist: { integrity, tarball: packages['node_modules/a'].resolved } },
    'evil@1.0.0': { name: 'evil', version: '1.0.0', dist: { integrity, tarball: packages['node_modules/evil'].resolved } },
  };
  const problems = await validateLockfileRegistry(packages, async (n: string, v: string) => docs[`${n}@${v}`]);
  assert.ok(problems.some((p: string) => p.includes('a@1.0.0 dependencies differ')), problems.join('\n'));
});

test('registry binding accepts matching metadata incl. empty-object normalization', async () => {
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { a: '^1.0.0' } },
    'node_modules/a': entry('a', '1.0.0', { dependencies: { b: '^2.0.0' } }),
    'node_modules/b': entry('b', '2.0.0'),
  };
  const docs: Record<string, unknown> = {
    'a@1.0.0': { name: 'a', version: '1.0.0', dependencies: { b: '^2.0.0' }, peerDependencies: {}, dist: { integrity, tarball: packages['node_modules/a'].resolved } },
    'b@2.0.0': { name: 'b', version: '2.0.0', dependencies: {}, dist: { integrity, tarball: packages['node_modules/b'].resolved } },
  };
  const problems = await validateLockfileRegistry(packages, async (n: string, v: string) => docs[`${n}@${v}`]);
  assert.deepEqual(problems, []);
});

test('ensure-kv parses single-quoted top-level name and fails closed', () => {
  const src = readFileSync(new URL('./ensure-kv.cjs', import.meta.url), 'utf8');
  assert.match(src, /name\\s\*=/);
  assert.ok(!src.includes("|| 'worker'"), 'no silent worker fallback');
  assert.match(src, /refusing to resolve KV by name/);
});

test('external-blob docs no longer claim CLI cannot merge', () => {
  for (const f of ['../Bitkey-Beginners-Guide.md', '../Bitkey-新手部署教程.md', '../CHANGELOG.md']) {
    const text = readFileSync(new URL(f, import.meta.url), 'utf8');
    assert.ok(!text.includes('does not merge external blobs'), f);
    assert.ok(!text.includes('不会合并外部 blob'), f);
    assert.ok(text.includes('--external-blobs-dir'), f);
  }
});
