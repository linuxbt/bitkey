import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { ACCOUNT_KDF } from '../shared/kdf';
import { handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handlePutTwoFactorWebAuthn } from '../src/handlers/account-passkeys';
import { handleToken } from '../src/handlers/identity';
import { twoFactorStateFingerprint } from '../src/services/two-factor-step-up';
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
      CREATE TABLE refresh_tokens(token TEXT, user_id TEXT, security_stamp TEXT);
      INSERT INTO refresh_tokens(token, user_id) VALUES('refresh-owner', 'owner'), ('refresh-other', 'other');
      CREATE TABLE devices(user_id TEXT, device_identifier TEXT, push_token TEXT, push_uuid TEXT);
      CREATE TABLE trusted_two_factor_device_tokens(token TEXT, user_id TEXT, device_identifier TEXT, expires_at INTEGER);
      INSERT INTO trusted_two_factor_device_tokens VALUES
        ('token-a', 'owner', 'device-a', 9999999999999),
        ('token-b', 'owner', 'device-b', 9999999999999),
        ('token-c', 'other', 'device-a', 9999999999999);
    `);
    // D1-faithful: run()/batch() surface RETURNING/SELECT rows.
    const statement = (sql: string, args: unknown[] = []): any => ({
      bind: (...values: unknown[]) => statement(sql, values),
      run: async () => {
        if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...args as any[]);
          return { success: true, meta: { changes: 0 }, results };
        }
        const info = sqlite.prepare(sql).run(...args as any[]);
        return { success: true, meta: { changes: Number(info.changes) }, results: [] };
      },
      first: async (column?: string) => {
        const row = sqlite.prepare(sql).get(...args as any[]) as any;
        if (!row) return null;
        return column ? row[column] ?? null : row;
      },
      all: async () => ({ success: true, results: sqlite.prepare(sql).all(...args as any[]) }),
    });
    const logoutNotifications: string[] = [];
    const env = {
      DB: {
        prepare: (sql: string) => statement(sql),
        batch: async (statements: any[]) => {
          const nested = Boolean((sqlite as any).isTransaction);
          if (!nested) sqlite.exec('BEGIN');
          try {
            const results = [];
            for (const stmt of statements) results.push(await stmt.run());
            if (!nested) sqlite.exec('COMMIT');
            return results;
          } catch (error) {
            if (!nested) sqlite.exec('ROLLBACK');
            throw error;
          }
        },
        withSession() {
          return { prepare: (sql: string) => statement(sql), batch: env.DB.batch, getBookmark: () => null };
        },
      },
      ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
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
    const device = { deviceIdentifier: 'device-a', sessionStamp: 'device-session' } as Device;
    ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
    ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
      user, twoFactorCredentials: [], device, deviceCount: 1,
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

// --- 2FA passkey completion anchored to issuance state -------------
// A challenge issued while no factor existed must not complete after
// the owner changed the master password (stamp rotation): the
// no-factor step-up pass would otherwise plant an attacker 2FA
// passkey and mint its recovery code under the new stamp. Normal
// first-factor registration with unchanged state still completes.

function cborHead(major: number, value: number): number[] {
  if (value < 24) return [(major << 5) | value];
  if (value < 256) return [(major << 5) | 24, value];
  return [(major << 5) | 25, value >> 8, value & 0xff];
}
function cborInt(value: number): number[] {
  return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
}
function cborBytes(bytes: Uint8Array): number[] {
  return [...cborHead(2, bytes.length), ...bytes];
}
function cborText(text: string): number[] {
  const bytes = new TextEncoder().encode(text);
  return [...cborHead(3, bytes.length), ...bytes];
}
function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

async function registrationDeviceResponse(challenge: string): Promise<Record<string, unknown>> {
  const rpId = 'vault.example.test';
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const coseKey = new Uint8Array([
    ...cborHead(5, 5),
    ...cborInt(1), ...cborInt(2),
    ...cborInt(3), ...cborInt(-7),
    ...cborInt(-1), ...cborInt(1),
    ...cborInt(-2), ...cborBytes(new Uint8Array(Buffer.from(jwk.x!, 'base64url'))),
    ...cborInt(-3), ...cborBytes(new Uint8Array(Buffer.from(jwk.y!, 'base64url'))),
  ]);
  const credentialId = crypto.getRandomValues(new Uint8Array(32));
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
  const authData = new Uint8Array([
    ...rpIdHash,
    0x45, // UP | UV | AT
    0, 0, 0, 0, // counter
    ...new Uint8Array(16), // AAGUID
    credentialId.length >> 8, credentialId.length & 0xff,
    ...credentialId,
    ...coseKey,
  ]);
  const attestationObject = new Uint8Array([
    ...cborHead(5, 3),
    ...cborText('fmt'), ...cborText('none'),
    ...cborText('attStmt'), ...cborHead(5, 0),
    ...cborText('authData'), ...cborBytes(authData),
  ]);
  const clientDataJSON = new TextEncoder().encode(JSON.stringify({
    type: 'webauthn.create',
    challenge,
    origin: `https://${rpId}`,
    crossOrigin: false,
  }));
  return {
    id: b64url(credentialId),
    rawId: b64url(credentialId),
    type: 'public-key',
    response: {
      attestationObject: b64url(attestationObject),
      clientDataJSON: b64url(clientDataJSON),
      transports: ['internal'],
    },
    clientExtensionResults: {},
  };
}

for (const changed of [true, false] as const) {
  test(changed
    ? '2FA passkey completion after a password change is refused, nothing planted'
    : '2FA passkey first-factor registration with unchanged state still completes',
  async (ctx) => {
    const jwtSecret = 'test-jwt-secret-for-fingerprint-0123456789';
    const issuanceUser = {
      id: 'owner', email: 'owner@example.test', status: 'active', role: 'admin',
      securityStamp: 'stamp-at-issuance', masterPasswordHash: 'old-verifier',
      totpSecret: null, totpRecoveryCode: null,
      yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null,
      yubikeyKey4: null, yubikeyKey5: null, yubikeyNfc: false, apiKey: 'api-key',
    } as unknown as User;
    const factorState = await twoFactorStateFingerprint(
      { getAccountPasskeyCredentialsByUserId: async () => [] } as any,
      issuanceUser, jwtSecret);
    // The in-flight completion carries the pre-change snapshot (its
    // master-password proof verified against it); the stored row is
    // what moved when the owner changed the password.
    const freshUser = {
      ...issuanceUser,
      ...(changed
        ? { securityStamp: 'stamp-after-password-change', masterPasswordHash: 'new-verifier' }
        : {}),
    } as User;
    const challenge = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const deviceResponse = await registrationDeviceResponse(challenge);

    ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
    ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
    ctx.mock.method(StorageService.prototype, 'peekAccountPasskeyChallenge',
      async () => ({ factorState }) as any);
    ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialByCredentialId', async () => null);
    ctx.mock.method(StorageService.prototype, 'getUserById', async () => freshUser);
    ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
    const consume = ctx.mock.method(StorageService.prototype, 'consumeAccountPasskeyChallenge', async () => true);
    const saveUser = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
    const saveCredential = ctx.mock.method(
      StorageService.prototype, 'saveAccountPasskeyCredential', async () => true);
    ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
    ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
    ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
    ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);

    const env = {
      DB: {},
      JWT_SECRET: jwtSecret,
      WEBAUTHN_RP_ID: 'vault.example.test',
      ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
      NOTIFICATIONS_HUB: {
        idFromName: (name: string) => name,
        get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
      },
    } as unknown as Env;
    const response = await handlePutTwoFactorWebAuthn(
      new Request('https://vault.example.test/api/two-factor/webauthn', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ masterPasswordHash: 'old-proof', deviceResponse }),
      }),
      env, issuanceUser.id, issuanceUser);

    if (changed) {
      assert.equal(response.status, 400);
      assert.match(await response.text(), /security settings changed during passkey setup/);
      assert.equal(saveCredential.mock.callCount(), 0, 'no attacker factor planted');
      assert.equal(saveUser.mock.callCount(), 0, 'stamp/recovery code untouched');
      assert.equal(consume.mock.callCount(), 0, 'challenge not consumed by the refusal');
      assert.equal(freshUser.totpRecoveryCode, null, 'no recovery code minted');
      assert.equal(response.headers.get('X-NodeWarden-New-Recovery-Code'), null);
    } else {
      assert.equal(response.status, 200);
      assert.equal(saveCredential.mock.callCount(), 1);
      const saved = saveCredential.mock.calls[0].arguments[0] as any;
      assert.equal(saved.purpose, 'twoFactor');
      assert.ok(freshUser.totpRecoveryCode, 'first-factor recovery code minted');
      assert.equal(
        response.headers.get('X-NodeWarden-New-Recovery-Code'), freshUser.totpRecoveryCode);
      assert.notEqual(freshUser.securityStamp, 'stamp-at-issuance', 'stamp rotated on enrollment');
    }
  });
}
