import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { ACCOUNT_KDF } from '../shared/kdf';
import { handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Device, Env, User } from '../src/types';

const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

for (const entry of ['account recovery', 'recovery-code login'] as const) {
  test(`${entry} revokes remembered devices for the recovering account only`, async (ctx) => {
    const sqlite = new DatabaseSync(':memory:');
    ctx.after(() => sqlite.close());
    sqlite.exec(`
      CREATE TABLE users(id TEXT PRIMARY KEY, security_stamp TEXT, status TEXT, totp_secret TEXT,
        totp_recovery_code TEXT, yubikey_key1 TEXT, yubikey_key2 TEXT, yubikey_key3 TEXT,
        yubikey_key4 TEXT, yubikey_key5 TEXT, yubikey_nfc INTEGER, api_key TEXT, updated_at TEXT);
      INSERT INTO users VALUES('owner', 'before-recovery', 'active', 'sealed', 'sealed',
        'k1', NULL, NULL, NULL, NULL, 1, 'api-key', 'before');
      CREATE TABLE webauthn_credentials(id TEXT PRIMARY KEY, user_id TEXT, purpose TEXT, credential_id TEXT, created_at TEXT);
      INSERT INTO webauthn_credentials VALUES
        ('login-passkey', 'owner', 'login', 'cred-login', '2026-01-01'),
        ('twoFactor-passkey', 'owner', 'twoFactor', 'cred-two-factor', '2026-01-01'),
        ('other-passkey', 'other', 'login', 'cred-other', '2026-01-01');
      CREATE TABLE refresh_tokens(token TEXT, user_id TEXT);
      INSERT INTO refresh_tokens VALUES('refresh-owner', 'owner'), ('refresh-other', 'other');
      CREATE TABLE devices(user_id TEXT, device_identifier TEXT, push_token TEXT, push_uuid TEXT);
      CREATE TABLE trusted_two_factor_device_tokens(token TEXT, user_id TEXT, device_identifier TEXT, expires_at INTEGER);
      INSERT INTO trusted_two_factor_device_tokens VALUES
        ('token-a', 'owner', 'device-a', 9999999999999),
        ('token-b', 'owner', 'device-b', 9999999999999),
        ('token-c', 'other', 'device-a', 9999999999999);
    `);
    const statement = (sql: string, args: unknown[] = []): any => ({
      bind: (...values: unknown[]) => statement(sql, values),
      run: async () => ({ meta: { changes: sqlite.prepare(sql).run(...args as any[]).changes } }),
      first: async () => sqlite.prepare(sql).get(...args as any[]) ?? null,
      all: async () => ({ results: sqlite.prepare(sql).all(...args as any[]) }),
    });
    const logoutNotifications: string[] = [];
    const env = {
      DB: {
        prepare: (sql: string) => statement(sql),
        batch: async (statements: any[]) => {
          sqlite.exec('BEGIN');
          try {
            const results = [];
            for (const stmt of statements) results.push(await stmt.run());
            sqlite.exec('COMMIT');
            return results;
          } catch (error) {
            sqlite.exec('ROLLBACK');
            throw error;
          }
        },
      },
      ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
      NOTIFICATIONS_HUB: {
        idFromName: (name: string) => name,
        get: () => ({ fetch: async (_url: string, init: any) => {
          logoutNotifications.push(JSON.parse(init.body).updateType);
          return new Response(null, { status: 204 });
        } }),
      },
    } as unknown as Env;
    const user = {
      ...ACCOUNT_KDF,
      id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'before-recovery',
      masterPasswordHash: 'stored-test-verifier', totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode,
    } as User;
    ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
    ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
      user, twoFactorCredentials: [], device: null, deviceCount: 0,
    }));
    const dummyStatement = { run: async () => ({ meta: { changes: 1 } }) };
    ctx.mock.method(StorageService.prototype, 'deviceUpsertStatement', () => dummyStatement);
    ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
    ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
    ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
    ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
    ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
    ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
    ctx.mock.method(RateLimitService.prototype, 'reserveLoginBudgets', async () => ({
      login: { allowed: true, remainingAttempts: 9, reservationKey: 'login-attempt:test' },
      account: { allowed: true, delayMs: 0 },
    }));
    ctx.mock.method(RateLimitService.prototype, 'loginSuccessClearStatements', () => []);
    ctx.mock.method(RateLimitService.prototype, 'loginRefundStatements', () => []);
    ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
    ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
    ctx.mock.method(AuthService.prototype, 'upgradePasswordVerifier', async () => {});
    ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
    ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh-token');
    ctx.mock.method(AuthService.prototype, 'prepareRefreshToken', async () => ({
      token: 'refresh-token',
      statement: { run: async () => ({ meta: { changes: 1 } }) },
    }));

    const login = entry === 'recovery-code login';
    const device = { deviceIdentifier: 'device-a', sessionStamp: 'device-session' } as Device;
    ctx.mock.method(StorageService.prototype, 'getDevice', async () => device);
    ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => {});
    const rememberDevice = ctx.mock.method(StorageService.prototype, 'saveTrustedTwoFactorDeviceToken', async () => {});
    const handler = login ? handleToken : handleRecoverTwoFactor;
    const path = login ? '/identity/connect/token' : '/api/two-factor/recover';
    const submit = (code: string) => handler(new Request(`https://localhost${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(login ? {
        grant_type: 'password', username: user.email, password: 'test-verifier',
        twoFactorProvider: '8', twoFactorToken: code, twoFactorRemember: '1', deviceIdentifier: device.deviceIdentifier,
      } : { email: user.email, masterPasswordHash: 'test-verifier', recoveryCode: code }),
    }), env);
    const tokens = () => sqlite.prepare('SELECT token FROM trusted_two_factor_device_tokens ORDER BY token').all().map((row) => row.token);

    assert.equal((await submit('WRONG')).status, 400);
    assert.deepEqual(tokens(), ['token-a', 'token-b', 'token-c']);
    const response = await submit(recoveryCode);
    assert.equal(response.status, 200);
    assert.deepEqual(tokens(), ['token-c']);
    assert.notEqual(user.securityStamp, 'before-recovery');
    assert.equal(user.totpSecret, null);
    assert.equal(rememberDevice.mock.callCount(), 0);
    // Recovery evicts login-purpose passkeys too, not just two-factor ones,
    // in the same batch that rotates the stamp; other users are untouched.
    assert.deepEqual(
      sqlite.prepare('SELECT id FROM webauthn_credentials ORDER BY id').all().map((row: any) => row.id),
      ['other-passkey']);
    assert.deepEqual(
      sqlite.prepare('SELECT token FROM refresh_tokens ORDER BY token').all().map((row: any) => row.token),
      ['refresh-other']);
    const row = sqlite.prepare('SELECT * FROM users WHERE id = ?').get('owner') as any;
    assert.equal(row.security_stamp, user.securityStamp);
    assert.equal(row.totp_secret, null);
    assert.equal(row.yubikey_key1, null);
    assert.equal(row.api_key, null);
    assert.equal(row.totp_recovery_code, null, 'no residual recovery code after recovery strips all factors');
    // Revocation closes live notification sockets, not just tokens.
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.deepEqual(logoutNotifications, [11]);
    if (login) assert.equal(Object.hasOwn(await response.json() as object, 'TwoFactorToken'), false);
  });
}
