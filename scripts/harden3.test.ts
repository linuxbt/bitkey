import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isBlockedIpLiteral } from '../src/utils/ip-address';
import { normalizeBackupEndpointUrl } from '../src/services/backup-config';
import { isAllowedWebAuthnOrigin } from '../src/utils/origins';

test('IP classifier blocks special-purpose and embedded forms', () => {
  const blocked = [
    // IPv4 special-purpose
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '169.254.169.254',
    '172.16.0.1', '192.0.0.1', '192.0.2.1', '192.31.196.1', '192.52.193.1',
    '192.88.99.1', '192.168.1.1', '192.175.48.1', '198.18.0.1',
    '198.51.100.1', '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '0177.0.0.1', '999.1.1.1',
    // IPv6 non-global / special-purpose
    '::', '::1', '100::1', '2001::1', '2001:2::1', '2001:db8::1',
    '2001:10::1', '2001:20::1', '2002:7f00:1::1', '3fff::1',
    '5f00::1', 'fc00::1', 'fd00::1', 'fe80::1', 'fe80::1%eth0',
    'fec0::1', 'ff02::1', '400::1', '4000::1',
    // Embedded IPv4
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe',
    '::127.0.0.1', '::7f00:1', '64:ff9b::7f00:1', '64:ff9b::a9fe:a9fe',
    '64:ff9b:1::1',
    // Unparseable IPv6-looking values fail closed
    '::ffff:999.1.1.1', '12345::1', '1::2::3',
  ];
  for (const address of blocked) {
    assert.equal(isBlockedIpLiteral(address), true, address);
  }
});

test('IP classifier allows ordinary public addresses and hostnames', () => {
  for (const address of [
    '8.8.8.8', '1.1.1.1', '203.0.114.1',
    '2606:4700:4700::1111', '2001:4860:4860::8888', '2400:3200::1',
    '::ffff:8.8.8.8', '64:ff9b::808:808',
  ]) {
    assert.equal(isBlockedIpLiteral(address), false, address);
  }
  assert.equal(isBlockedIpLiteral('backup.example.com'), null);
});

test('backup endpoints and WebAuthn origins reject special IPv6 literals', () => {
  for (const host of ['[2001:db8::1]', '[2002:7f00:1::1]', '[64:ff9b::7f00:1]', '[100::1]', '[3fff::1]', '[::ffff:7f00:1]']) {
    assert.throws(() => normalizeBackupEndpointUrl(`https://${host}/`, 'Backup'), host);
    assert.equal(isAllowedWebAuthnOrigin(`https://${host}`), false, host);
  }
  assert.equal(normalizeBackupEndpointUrl('https://backup.example.com/', 'Backup'), 'https://backup.example.com');
  assert.equal(isAllowedWebAuthnOrigin('https://vault.example.com'), true);
});

test('passkey two-factor requires user verification end to end', () => {
  const source = readFileSync(new URL('../src/handlers/account-passkeys.ts', import.meta.url), 'utf8');
  assert.ok(!source.includes("userVerification: 'discouraged'"));
  assert.ok(!source.includes('requireUserVerification: false'));
  const assertion = source.slice(source.indexOf('buildTwoFactorPasskeyAssertionOptions'));
  assert.ok(assertion.includes("userVerification: 'required'"));
  assert.ok(assertion.includes('verification.authenticationInfo.userVerified'));
});
