import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { assertZipCentralDirectoryBounds } from './bitkey-recovery';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep2400: orphan sweep fails closed when counts query fails', () => {
  assert.match(read('src/handlers/attachments.ts'), /if \(!counts\) return \{ scanned:/);
});

test('deep2400: sync response is never edge-cached (supersedes TTL cap)', () => {
  const src = read('src/handlers/sync.ts');
  assert.doesNotMatch(src, /caches\.default/);
  assert.doesNotMatch(src, /syncCacheTtlSeconds/);
  assert.match(src, /'Cache-Control': 'private, no-store'/);
});

test('deep2400: passkey challenge caps evict oldest instead of refusing', () => {
  const src = read('src/services/storage-account-passkey-repo.ts');
  assert.match(src, /ORDER BY created_at ASC LIMIT MAX\(0,/);
});

test('deep2400: verify-devices audit is sampled', () => {
  const src = read('src/handlers/accounts.ts');
  assert.equal((src.match(/verify-devices:\$\{user\.id\}/g) || []).length, 2);
});

test('deep2400: ZIP64 locator rejected by recovery CLI bounds check', () => {
  const zip = new Uint8Array(22 + 20);
  const view = new DataView(zip.buffer);
  view.setUint32(0, 0x07064b50, true);
  view.setUint32(20, 0x06054b50, true);
  assert.throws(() => assertZipCentralDirectoryBounds(zip), /ZIP64/);
});

test('deep2400: preserveRevisionDate only for URI repair', () => {
  assert.match(read('src/handlers/ciphers.ts'), /isUriChecksumOnlyChange\(existingCipher, cipher\)/); // deep3120 normalized comparator
});

test('deep2400: reprompt fields do not invite browser autofill', () => {
  assert.doesNotMatch(read('webapp/src/components/RepromptGate.tsx'), /current-password/);
  assert.doesNotMatch(read('webapp/src/components/SensitiveProofFields.tsx'), /current-password/);
});

test('deep2400: gitignore covers renamed plaintext exports', () => {
  const src = read('.gitignore');
  for (const p of ['bitkey-recovery*.json', 'my-backup*.zip', 'passwords.txt', 'mnemonic*.json']) {
    assert.ok(src.includes(p), p);
  }
});

test('deep2400: icon host must be a dotted hostname', () => {
  assert.match(read('src/router-public.ts'), /\[a-z\]\{2,\}\$/);
});

test('deep2400: push requires active user and unbanned device', () => {
  assert.match(read('src/services/push-relay.ts'), /users\.status = 'active' AND COALESCE\(devices\.banned, 0\) = 0/);
});
