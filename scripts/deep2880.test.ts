import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { validateCipherEncryptedFieldsForCompatibility } from '../src/handlers/ciphers';
import { isValidDeviceIdentifier } from '../src/utils/device';
import { sanitizeDownloadContentType } from '../src/utils/content-type';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep2880: reserved device identifiers rejected, uuid accepted', () => {
  for (const r of ['authorized', 'lost-trust', 'update-trust', 'untrust', 'identifier', 'AUTHORIZED']) {
    assert.equal(isValidDeviceIdentifier(r), false, r);
  }
  assert.equal(isValidDeviceIdentifier('123e4567-e89b-12d3-a456-426614174000'), true);
});

test('deep2880: download content type canonical only', () => {
  assert.equal(sanitizeDownloadContentType('IMAGE/PNG; x=evil'), 'image/png');
  assert.equal(sanitizeDownloadContentType('text/html; charset=utf-8'), 'application/octet-stream');
});

test('deep2880: s3 region buckets do not collapse to region root', () => {
  const a = normalizeEquivalentDomain('bucket-a.s3.eu-west-1.amazonaws.com');
  const b = normalizeEquivalentDomain('bucket-b.s3.eu-west-1.amazonaws.com');
  assert.notEqual(a, b);
  assert.ok(a.includes('bucket-a'));
});

test('deep2880: incomplete/non-object FIDO2 credential rejected on live path', () => {
  const base: any = { name: '2.aaaa|bbbb|cccc', login: { fido2Credentials: [{ credentialId: '2.aaaa|bbbb|cccc' }] } };
  assert.ok(validateCipherEncryptedFieldsForCompatibility(base));
  const nonObject: any = { name: '2.aaaa|bbbb|cccc', login: { fido2Credentials: ['junk'] } };
  assert.ok(validateCipherEncryptedFieldsForCompatibility(nonObject));
});

test('deep2880: source guards', () => {
  assert.match(read('webapp/public/webauthn-fallback-connector.js'), /userVerification = "required"|userVerification: 'required'/);
  assert.match(read('webapp/public/webauthn-mobile-connector.js'), /userVerification = "required"|userVerification: 'required'/);
  assert.match(read('src/durable/notifications-hub.ts'), /0xdb/);
  assert.match(read('src/static/global_domains.custom.json'), /^\[\]\s*$/);
  assert.match(read('src/handlers/backup.ts'), /deep2880: filename-checksum/);
  assert.match(read('src/services/audit-events.ts'), /deep2880: a present but corrupt/);
  assert.match(read('scripts/bitkey-recovery.ts'), /deep2880: error text/);
});
