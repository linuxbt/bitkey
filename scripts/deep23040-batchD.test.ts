import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url);

// deep23040 batch D (docs / dev-server deny / i18n gate / contrast):
// D1 guides + READMEs: ensure-kv writes the resolved KV ID only into
//    the gitignored wrangler.deploy.toml copy, never the templates.
// D2 vite fs.deny aligned with the .gitignore sidecar/editor shapes.
// D3 i18n duplicate-key scan covers all three quote styles.
// D4 offline-notice title contrast reaches WCAG AA (65% mix).
// D5 PR template variable wording + CI.md i18n gate description.
// Document assertions compare exact backtick/host tokens, never
// substring matches, so a look-alike name cannot pass.

function backtickTokens(text: string): Set<string> {
  return new Set(Array.from(text.matchAll(/`([^`\n]+)`/g), (match) => match[1]));
}

test('D1: guides and READMEs name wrangler.deploy.toml as the ensure-kv target', () => {
  for (const doc of [
    'Bitkey-Beginners-Guide.md',
    'Bitkey-新手部署教程.md',
    'README.md',
    'README_ZH.md',
  ]) {
    const tokens = backtickTokens(read(doc));
    assert.ok(tokens.has('wrangler.deploy.toml'), `${doc} must name the gitignored deploy copy`);
    assert.ok(tokens.has('ensure-kv') || tokens.has('scripts/ensure-kv.cjs'), doc);
  }
  // Stale wording that had ensure-kv writing into the tracked template.
  assert.doesNotMatch(read('Bitkey-Beginners-Guide.md'), /ever writes a resolved ID into the tracked/);
  assert.doesNotMatch(read('Bitkey-Beginners-Guide.md'), /final Wrangler deployment reads your modified/);
  assert.doesNotMatch(read('Bitkey-新手部署教程.md'), /把解析出的 ID 写进了受跟踪的/);
  assert.doesNotMatch(read('Bitkey-新手部署教程.md'), /最终读取的是你修改后的 wrangler\.kv\.toml/);
  assert.doesNotMatch(read('README.md'), /`npm run deploy` deploys with \[wrangler\.kv\.toml\]/);
  assert.doesNotMatch(read('README_ZH.md'), /`npm run deploy` 使用 \[wrangler\.kv\.toml\]/);
});

test('D1: deploy:kv copies the template and pins only into the copy', () => {
  const pkg = JSON.parse(read('package.json'));
  const deployKv: string = pkg.scripts['deploy:kv'];
  const copyAt = deployKv.indexOf("copyFileSync('wrangler.kv.toml','wrangler.deploy.toml')");
  const ensureAt = deployKv.indexOf('ensure-kv.cjs wrangler.deploy.toml');
  const deployAt = deployKv.indexOf('deploy -c wrangler.deploy.toml');
  assert.ok(copyAt !== -1 && ensureAt > copyAt && deployAt > ensureAt, deployKv);
  assert.doesNotMatch(deployKv, /ensure-kv\.cjs wrangler\.kv\.toml/);
  const ignored = spawnSync('git', ['check-ignore', '-q', 'wrangler.deploy.toml'], { cwd: root });
  assert.equal(ignored.status, 0, 'wrangler.deploy.toml must stay gitignored');
});

test('D2: vite fs.deny covers the .gitignore sidecar/editor/export shapes', () => {
  const vite = read('webapp/vite.config.ts');
  const denyBlock = vite.slice(vite.indexOf('deny: ['), vite.indexOf('],\n      },\n      proxy:'));
  const deny = new Set(Array.from(denyBlock.matchAll(/'(\*\*\/[^']+)'/g), (match) => match[1]));
  const gitignoreLines = new Set(
    read('.gitignore').split('\n').map((line) => line.trim()).filter(Boolean),
  );
  const shapes = [
    '*.sqlite3-wal', '*.sqlite3-shm', '*.sqlite3-journal',
    '*.db-wal', '*.db-shm', '*.db-journal',
    '*.sqlite-wal', '*.sqlite-shm', '*.sqlite-journal',
    '*.toml.tmp-*', '*~', '*.orig', '*.rej', '*.1pux',
  ];
  for (const shape of shapes) {
    assert.ok(gitignoreLines.has(shape), `.gitignore must keep ${shape}`);
    assert.ok(deny.has(`**/${shape}`), `vite fs.deny must cover **/${shape}`);
  }
});

test('D3: i18n duplicate-key scan catches double, single and backtick quotes', () => {
  const gate = read('scripts/i18n-validate.cjs');
  const block = gate.slice(gate.indexOf('duplicate keys in a locale file'));
  const literal = block.match(/matchAll\(\/(\^.*)\/gm\)/);
  assert.ok(literal, 'duplicate-key regex literal not found');
  const re = new RegExp(literal[1], 'gm');
  const sample = [
    '  "txt_a": "1",',
    "  'txt_a': '2',",
    '  `txt_b`: "1",',
    '  "txt_b": "2",',
    "  'txt_c': '1',",
    '  `txt_c`: "2",',
    '  "txt_once": "1",',
  ].join('\n');
  const seen = new Map<string, number>();
  for (const match of sample.matchAll(re)) {
    const key = match[1] || match[2] || match[3];
    seen.set(key, (seen.get(key) || 0) + 1);
  }
  assert.equal(seen.get('txt_a'), 2);
  assert.equal(seen.get('txt_b'), 2);
  assert.equal(seen.get('txt_c'), 2);
  assert.equal(seen.get('txt_once'), 1);
});

function hexRgb(hex: string): [number, number, number] {
  return [0, 2, 4].map((at) => parseInt(hex.slice(at + 1, at + 3), 16)) as [number, number, number];
}
function mix(a: number[], b: number[], pct: number): number[] {
  return a.map((value, index) => Math.round(value * pct + b[index] * (1 - pct)));
}
function luminance(rgb: number[]): number {
  const [r, g, b] = rgb.map((value) => {
    const channel = value / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(fg: number[], bg: number[]): number {
  const [hi, lo] = [luminance(fg), luminance(bg)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test('D4: offline-notice title mix reaches AA in both themes', () => {
  const auth = read('webapp/src/styles/auth.css');
  const strong = auth.slice(auth.indexOf('.offline-mode-notice strong'));
  const mixMatch = strong.match(/color-mix\(in srgb, var\(--warning\) (\d+)%, var\(--text\)\)/);
  assert.ok(mixMatch, 'offline title color-mix not found');
  assert.equal(Number(mixMatch[1]), 65);

  const tokens = read('webapp/src/styles/tokens.css');
  const pick = (block: string, name: string) => {
    // Manual scan for `name: #rrggbb` (no dynamic RegExp).
    const needle = `${name}:`;
    for (let at = block.indexOf(needle); at !== -1;
      at = block.indexOf(needle, at + 1)) {
      let pos = at + needle.length;
      while (pos < block.length && /\s/.test(block[pos])) pos += 1;
      if (block[pos] !== '#') continue;
      const hex = block.slice(pos + 1, pos + 7);
      if (/^[0-9a-fA-F]{6}$/.test(hex)) return hexRgb(`#${hex}`);
    }
    assert.fail(`${name} token missing`);
  };
  const darkAt = tokens.indexOf('--panel: #151b24');
  assert.ok(darkAt !== -1, 'dark token block not found');
  for (const [theme, block] of [['light', tokens.slice(0, darkAt)], ['dark', tokens.slice(darkAt)]] as const) {
    const warning = pick(block, '--warning');
    const text = pick(block, '--text');
    const panel = pick(block, '--panel');
    const fg = mix(warning, text, 0.65);
    const bg = mix(warning, panel, 0.1);
    assert.ok(contrast(fg, bg) >= 4.5, `${theme} offline title contrast ${contrast(fg, bg).toFixed(2)} < 4.5`);
  }
});

test('D5: PR template variable wording matches the guides', () => {
  const template = read('.github/PULL_REQUEST_TEMPLATE.md');
  const tokens = backtickTokens(template);
  assert.ok(tokens.has('SKIP_DEPENDENCY_INSTALL=1'));
  assert.ok(tokens.has('wrangler.deploy.toml'));
  assert.ok(tokens.has('ENABLE_API_KEY'));
  assert.match(template, /every runtime variable is a Cloudflare Secret, never dashboard Text/);
  assert.doesNotMatch(template, /only the `ENABLE_API_KEY`\/`ENABLE_SEND`\/`ENABLE_INVITES` build variables are plain/);
});

test('D5: CI.md i18n gate row describes every validator check', () => {
  const ci = read('.github/CI.md');
  const row = ci.split('\n').find((line) => line.startsWith('| i18n validation'));
  assert.ok(row, 'i18n gate row not found');
  assert.match(row, /missing\/extra locale keys/);
  assert.match(row, /duplicate key definitions/);
  assert.match(row, /empty translations/);
  assert.match(row, /placeholder mismatches/);
  assert.match(row, /referenced/);
  assert.match(row, /more than 40 strings/);
});
