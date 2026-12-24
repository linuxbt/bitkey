import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { sanitizeDownloadFileName } from '../shared/download-filename';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep2280: filename truncation never splits a surrogate pair', () => {
  const name = `${'a'.repeat(253)}😀.txt`;
  const out = sanitizeDownloadFileName(name);
  assert.doesNotThrow(() => encodeURIComponent(out));
  assert.ok(!/[\uD800-\uDBFF]$/.test(out.replace(/\.txt$/, '')));
});

test('deep2280: future backup runtime stamp is dropped, not clamped', () => {
  const src = read('src/services/backup-config.ts');
  assert.match(src, /date\.getTime\(\) > nowMs \+ 5 \* 60 \* 1000 \? null/);
});

test('deep2280: lease touch cannot borrow another run renewal', () => {
  const src = read('src/durable/backup-transfer-runner.ts');
  assert.match(src, /touchInFlight\.token === token/);
});

test('deep2280: ws ticket storage key is hashed', () => {
  const src = read('src/durable/notifications-hub.ts');
  assert.match(src, /wsTokenKey\(token\)/);
  assert.doesNotMatch(src, /WEBSOCKET_CONNECTION_TOKEN_PREFIX\}\$\{token\}/);
});

test('deep2280: gitignore covers plaintext export names', () => {
  const src = read('.gitignore');
  for (const p of ['export.csv', 'passwords*.json', 'recovery.json', '*.tmp-*']) {
    assert.ok(src.includes(p), p);
  }
});

test('deep2280: web never uses ciphertext as URI', () => {
  assert.match(read('webapp/src/lib/website-utils.ts'), /uri\.decUri \|\| ''/);
});
