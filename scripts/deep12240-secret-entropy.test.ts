import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { handleRegister } from '../src/handlers/accounts';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import type { Env } from '../src/types';

// deep25440 G4: registration probes the RSA SPKI for real; fixture
// must be a genuine RSA-2048 public key, not shape-only filler.
const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';

// deep12240: ADMIN_SETUP_KEY / JWT_SECRET low-entropy floor at
// first-admin setup. Length >= 32 alone accepted 'a' * 32; now a
// distinct-character floor (>= 8) refuses repeated-character and
// short-pattern values, while random hex/base64 secrets and the
// exact 8-distinct boundary pass.

const wrappedKey = `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(80, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`; // canonical segments (deep43440)

function register(env: Partial<Env>, adminSetupKey: string) {
  return handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@example.test',
      masterPasswordHash: `${'A'.repeat(43)}=`,
      key: wrappedKey,
      keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
      adminSetupKey,
    }),
  }), { DB: {}, ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'), ...env } as unknown as Env);
}

test('first-admin setup refuses low-diversity ADMIN_SETUP_KEY and JWT_SECRET', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'getUserCount', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createFirstUser', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => 'server-verifier');

  const randomHex = () => randomBytes(32).toString('hex');
  const randomBase64 = () => randomBytes(32).toString('base64');

  // 32 copies of one character, and a 4-char pattern repeated.
  for (const setupKey of ['a'.repeat(32), 'abcd'.repeat(8), 'password'.repeat(4)]) {
    const response = await register(
      { JWT_SECRET: randomHex(), ADMIN_SETUP_KEY: setupKey }, setupKey);
    assert.equal(response.status, 403, setupKey.slice(0, 8));
    assert.match(await response.text(),
      /ADMIN_SETUP_KEY must be a strong random value with at least 8 different characters/);
  }

  // Same floor on JWT_SECRET (setup key itself is fine).
  const setupKey = randomHex();
  for (const jwtSecret of ['b'.repeat(32), 'abcd'.repeat(8)]) {
    const response = await register(
      { JWT_SECRET: jwtSecret, ADMIN_SETUP_KEY: setupKey }, setupKey);
    assert.equal(response.status, 403, jwtSecret.slice(0, 8));
    assert.match(await response.text(),
      /JWT_SECRET must be a strong random value with at least 8 different characters/);
  }

  // Random hex and base64 secrets pass; exactly 8 distinct
  // characters is the accepted boundary.
  for (const [jwtSecret, key] of [
    [randomHex(), randomHex()],
    [randomBase64(), randomBase64()],
    [randomHex(), 'acegbdfhhfdgbecabehadgcffcgdaheb'], // exactly 8 distinct, non-periodic
  ]) {
    const response = await register(
      { JWT_SECRET: jwtSecret, ADMIN_SETUP_KEY: key }, key);
    assert.equal(response.status, 200, await response.text());
  }
});
