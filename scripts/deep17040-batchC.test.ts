import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
// @ts-expect-error plain .mjs validator without types
import { compareWranglerConfigs } from './validate-supply-chain.mjs';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep17040 template pair: no pinned/preview IDs, name/database_name agree', () => {
  const kv = read('wrangler.kv.toml');
  const plain = read('wrangler.toml');
  const pair = { warnings: [], compareRoutes: true, templatePair: true };
  assert.deepEqual(compareWranglerConfigs(kv, plain, 'wrangler.toml', pair), []);

  // A real ID pinned into either tracked template fails.
  const pinnedDb = plain.replace('database_name = "bitkey-db"',
    'database_name = "bitkey-db"\ndatabase_id = "12345678-1234-1234-1234-123456789abc"');
  assert.ok(compareWranglerConfigs(kv, pinnedDb, 'wrangler.toml', pair)
    .some((p: string) => p.includes('must not pin database_id')));
  const pinnedKv = kv.replace('binding = "ATTACHMENTS_KV"',
    'binding = "ATTACHMENTS_KV"\nid = "0123456789abcdef0123456789abcdef"');
  assert.ok(compareWranglerConfigs(pinnedKv, plain, 'wrangler.toml', pair)
    .some((p: string) => p.includes('wrangler.kv.toml') && p.includes('kv_namespaces id')));
  const preview = plain.replace('database_name = "bitkey-db"',
    'database_name = "bitkey-db"\npreview_database_id = "12345678-1234-1234-1234-123456789abc"');
  assert.ok(compareWranglerConfigs(kv, preview, 'wrangler.toml', pair)
    .some((p: string) => p.includes('must not pin preview_database_id')));

  // Name / database_name drift between templates fails.
  const renamed = plain.replace('name = "bitkey"', 'name = "other"');
  assert.ok(compareWranglerConfigs(kv, renamed, 'wrangler.toml', pair)
    .some((p: string) => p.includes('drift: name')));
  const renamedDb = plain.replace('database_name = "bitkey-db"', 'database_name = "other-db"');
  assert.ok(compareWranglerConfigs(kv, renamedDb, 'wrangler.toml', pair)
    .some((p: string) => p.includes('database_name')));

  // The local-copy path is unchanged: identity may differ and pinned
  // IDs are required there, not forbidden.
  const local = pinnedDb
    .replace('name = "bitkey"', 'name = "my-vault"')
    .replace('database_name = "bitkey-db"', 'database_name = "my-db"')
    .replace('binding = "ATTACHMENTS_KV"',
      'binding = "ATTACHMENTS_KV"\nid = "0123456789abcdef0123456789abcdef"');
  assert.deepEqual(compareWranglerConfigs(kv, local, 'wrangler.my.toml',
    { warnings: [], requirePinnedIds: true, compareRoutes: false }), []);
});

test('deep17040 Sends copy link requires a shareUrl (no keyless dead link)', () => {
  const page = read('webapp/src/components/SendsPage.tsx');
  assert.ok(!page.includes('`/send/${send.accessId}`'));
  assert.match(page, /if \(!send\.shareUrl\) return;/);
  assert.match(page, /disabled=\{!selectedSend\.shareUrl\}/);
});

test('deep17040 generator copy is disabled while an SSH key generates', () => {
  const page = read('webapp/src/components/PasswordGeneratorPage.tsx');
  assert.match(page, /disabled=\{sshKeyLoading \|\| \(settings\.mode === 'sshKey'/);
});

test('deep17040 pending clipboard clear is serialized on the copy queue', () => {
  const clip = read('webapp/src/lib/clipboard.ts');
  // One queue declaration, used by both copy and clear.
  assert.equal(clip.match(/let copyWriteQueue/g)?.length, 1);
  assert.match(clip, /copyWriteQueue\.then\(\(\) => attemptPendingClearSerialized\(text\)\)/);
  assert.match(clip, /copyWriteQueue\.then\(\(\) => copyTextToClipboardSerialized/);
  // Target captured at enqueue; a superseding copy makes it no-op.
  assert.match(clip, /async function attemptPendingClearSerialized\(text: string\)[^{]*\{\s*if \(pendingSecret !== text\) return true;/);
});

test('deep17040 log center only accepts the latest load response', () => {
  const page = read('webapp/src/components/LogCenterPage.tsx');
  assert.match(page, /const loadSeqRef = useRef\(0\);/);
  assert.match(page, /const seq = \+\+loadSeqRef\.current;/);
  assert.match(page, /if \(seq !== loadSeqRef\.current\) return;\s*setLogs/);
  assert.match(page, /if \(seq === loadSeqRef\.current\) setLoading\(false\);/);
});

test('deep17040 locale switch reloads only when the locale took effect', () => {
  const page = read('webapp/src/components/SettingsPage.tsx');
  assert.match(page, /await setLocale\(next\);\n(?:.*\n)*?\s*if \(getLocale\(\) === next\) window\.location\.reload\(\);/);
});

test('deep17040 docs: Node engines 2.2.0 wording and CI npm-audit --lockfile', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.version, '2.2.0');
  for (const guide of ['Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    const text = read(guide);
    assert.ok(text.includes('2.2.0') && text.includes(pkg.engines.node), guide);
    assert.ok(!/For 2\.1, the Node|2\.1 可选择 Node/.test(text), guide);
  }
  const ci = read('.github/CI.md');
  assert.match(ci, /`npm-audit` job runs `--lockfile` before `npm audit`/);
  // The documented gate is the one the workflow actually runs.
  assert.match(read('.github/workflows/security-extra.yml'),
    /npm-audit:[\s\S]*?run: node scripts\/validate-supply-chain\.mjs --lockfile\n[\s\S]*?run: npm audit/);
});
