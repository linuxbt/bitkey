import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cipherPayloadShapeError } from '../src/handlers/ciphers';
import { validatePublicSendAccess } from '../src/handlers/sends-shared';
import { redactAuditMetadataValue } from '../src/services/audit-events';
import { assertManifestShape } from '../src/services/backup-archive';
import { awsUriEncode } from '../src/services/backup-uploader';
import { base64UrlToBytes, bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import { generateXaesKey, parseXaesKey } from '../src/crypto/backup-v4/xaes.js';
import { parseEnvBoolean, envBooleanOr } from '../src/utils/env-bool';
import { isNonPublicHost } from '../src/utils/yubico-otp';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('deep1440 Yubico URL private hosts are refused', () => {
  for (const host of ['localhost', 'x.local', 'x.internal', '127.0.0.1', '10.0.0.5',
    '172.16.1.1', '192.168.1.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1',
    '::ffff:127.0.0.1', '0.0.0.0', '224.0.0.1']) {
    assert.equal(isNonPublicHost(host), true, host);
  }
  for (const host of ['api.yubico.com', '8.8.8.8', '172.32.0.1', '2606:4700:4700::1111']) {
    assert.equal(isNonPublicHost(host), false, host);
  }
});

test('deep1440 cipher payload shape is depth/key bounded', () => {
  assert.equal(cipherPayloadShapeError({ name: 'x', login: { uris: [{ uri: 'y' }] } }), null);
  let deep: any = {};
  let cursor = deep;
  for (let i = 0; i < 40; i += 1) { cursor.next = {}; cursor = cursor.next; }
  assert.ok(cipherPayloadShapeError(deep));
  const wide: Record<string, number> = {};
  for (let i = 0; i < 9000; i += 1) wide[`k${i}`] = i;
  assert.ok(cipherPayloadShapeError(wide));
});

test('deep1440 env booleans fail closed on garbage', () => {
  assert.equal(parseEnvBoolean('1'), true);
  assert.equal(parseEnvBoolean(' TRUE '), true);
  assert.equal(parseEnvBoolean('0'), false);
  assert.equal(parseEnvBoolean('off'), false);
  assert.equal(parseEnvBoolean(''), null);
  assert.equal(parseEnvBoolean(undefined), null);
  assert.equal(parseEnvBoolean('maybe'), null);
  assert.equal(envBooleanOr('maybe', true), true);
  assert.equal(envBooleanOr('maybe', false), false);
  assert.equal(envBooleanOr('0', true), false);
});

test('deep1440 audit metadata values are redacted', () => {
  assert.equal(
    redactAuditMetadataValue('https://user:pass@example.com/path?token=abc#frag'),
    'https://[redacted]@example.com/path'
  );
  assert.ok(!redactAuditMetadataValue('id=123e4567-e89b-12d3-a456-426614174000').includes('123e4567'));
  assert.ok(!redactAuditMetadataValue('a'.repeat(64)).includes('aaaa'));
  assert.equal(redactAuditMetadataValue('plain value'), 'plain value');
});

test('deep1440 S3 SigV4 URI encoding covers sub-delims', () => {
  assert.equal(awsUriEncode("a!b'c(d)e*f"), 'a%21b%27c%28d%29e%2Af');
  assert.equal(awsUriEncode('a/b'), 'a%2Fb');
  assert.equal(awsUriEncode('Az09-_.~'), 'Az09-_.~');
});

test('deep1440 base64url requires canonical form', () => {
  const bytes = new Uint8Array([1, 2, 3, 4, 5]);
  assert.deepEqual([...base64UrlToBytes(bytesToBase64Url(bytes))], [...bytes]);
  assert.throws(() => base64UrlToBytes('A')); // length % 4 === 1
  assert.throws(() => base64UrlToBytes('AQ==')); // padding refused
  assert.throws(() => base64UrlToBytes('AR')); // non-zero trailing bits
});

test('deep1440 parseXaesKey is strict about length/size/ops', () => {
  const key = generateXaesKey();
  const parsed = parseXaesKey(key.encoded);
  assert.equal(parsed.enc.length, 32);
  assert.throws(() => parseXaesKey(key.encoded.slice(0, 68)));
  const badSize = new Uint8Array(key.encoded);
  badSize[0] = 4;
  assert.throws(() => parseXaesKey(badSize));
  const badOps = new Uint8Array(key.encoded);
  badOps[1] = 9;
  assert.throws(() => parseXaesKey(badOps));
});

test('deep1440 Send access fails closed', async () => {
  const base: any = { id: 's1', passwordHash: null, passwordSalt: null, passwordIterations: null };
  const unknown = await validatePublicSendAccess({ ...base, authType: 99 }, {});
  assert.equal(unknown.ok, false);
  const noHash = await validatePublicSendAccess({ ...base, authType: 1 }, { password: 'x' });
  assert.equal(noHash.ok, false);
  if (!noHash.ok) assert.equal(noHash.reason, 'password_missing');
  const empty = await validatePublicSendAccess(
    { ...base, authType: 1, passwordHash: 'h', passwordSalt: 's', passwordIterations: 1000 },
    { password: '' }
  );
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.equal(empty.reason, 'password_missing');
  const overlong = await validatePublicSendAccess(
    { ...base, authType: 1, passwordHash: 'h', passwordSalt: 's', passwordIterations: 1000 },
    { password: 'x'.repeat(2000) }
  );
  assert.equal(overlong.ok, false);
  if (!overlong.ok) assert.equal(overlong.reason, 'password_missing'); // deep31440: overlong refunds budget
});

test('deep1440 manifest duplicate keys and exportedAt cap', () => {
  const enc = new TextEncoder();
  assertManifestShape(enc.encode('{"a":1,"exportedAt":"2026-01-01"}'), { exportedAt: '2026-01-01' });
  assert.throws(() => assertManifestShape(enc.encode('{"a":1,"a":2}'), {}));
  assert.throws(() => assertManifestShape(
    enc.encode('{"exportedAt":"x"}'), { exportedAt: 'x'.repeat(65) }
  ));
  // Nested duplicates are not top-level keys.
  assertManifestShape(enc.encode('{"a":{"b":1,"b":2}}'), {});
});

test('deep1440 source guards stay in place', () => {
  assert.ok(read('src/handlers/account-passkeys.ts').includes('supportedAlgorithmIDs: [-8, -7]'));
  assert.ok(read('src/utils/response.ts').includes('clipboard-read=(self)'));
  assert.ok(read('src/utils/response.ts').includes("'Referrer-Policy', 'no-referrer'"));
  assert.ok(read('webapp/src/lib/pwa.ts').includes('visibilitychange'));
  assert.ok(read('src/handlers/import.ts').includes('delete (cipher as any).attachments'));
  assert.ok(read('scripts/bitkey-recovery.ts').includes("files['db.json']"));
});
