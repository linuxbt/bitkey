import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validateCipherEncryptedFieldsForCompatibility } from '../src/handlers/ciphers';
import { compareBackupItemsByRecency } from '../src/services/backup-uploader';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep2760: cleared optional fields (empty string) validate, empty name still rejected', () => {
  const cipher: any = {
    name: '2.aaaa|bbbb|cccc',
    notes: '',
    login: { username: '', password: '', totp: '', uri: '', uris: [{ uri: '', uriChecksum: '' }] },
    fields: [{ name: '', value: '' }],
    passwordHistory: [{ password: '' }],
  };
  assert.equal(validateCipherEncryptedFieldsForCompatibility(cipher), null);
  assert.ok(validateCipherEncryptedFieldsForCompatibility({ ...cipher, name: '' } as any));
});

test('deep2760: retention comparator is transitive with mixed registered/filename times', () => {
  const a: any = { name: 'bitkey_backup_20200101_000000_a.zip' };
  const b: any = { name: 'bitkey_backup_20240101_000000_b.zip' };
  const c: any = { name: 'bitkey_backup_20250101_000000_c.zip' };
  const registered = new Map([
    [a.name, Date.UTC(2026, 0, 3)],
    [c.name, Date.UTC(2026, 0, 2)],
  ]);
  const sorted = [b, c, a].sort((x, y) => compareBackupItemsByRecency(x, y, undefined, registered));
  assert.deepEqual(sorted.map((i) => i.name), [a.name, c.name, b.name]);
});

test('deep2760: source guards', () => {
  assert.match(read('src/handlers/ciphers.ts'), /FolderId/);
  assert.match(read('src/services/storage.ts'), /2026-12-27-deep115440/);
  assert.match(read('src/services/backup-uploader.ts'), /item\.path !== item\.name/);
  assert.match(read('src/router-public.ts'), /X-Content-Type-Options/);
  assert.match(read('webapp/src/lib/export-formats.ts'), /legacyUri/);
  assert.match(read('webapp/public/webauthn-connector.js'), /userVerification: 'required'/);
  assert.match(read('.gitignore'), /wrangler\*\.jsonc/);
});
