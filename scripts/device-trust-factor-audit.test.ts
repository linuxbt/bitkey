import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { unzipSync, zipSync } from 'fflate';
import { ACCOUNT_KDF } from '../shared/kdf';
import { handleDeleteAccountPasskeyCredential } from '../src/handlers/account-passkeys';
import {
  handleDisableTwoFactorProvider,
  handleRecoverTwoFactor,
  handleRegister,
} from '../src/handlers/accounts';
import { handleTrustDevicePermanently } from '../src/handlers/devices';
import { handleToken } from '../src/handlers/identity';
import { buildBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { decryptBackup, exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env, User } from '../src/types';

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:device-trust:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update('batch4:device-trust:jwt').digest('hex');
// Genuine RSA-2048 SPKI: registration probes the public key for real.
const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';
const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const totpSecret = 'JBSWY3DPEHPK3PXP';

function baseUser(overrides: Partial<User> = {}): User {
  return {
    ...ACCOUNT_KDF,
    id: 'owner',
    email: 'owner@example.test',
    name: 'Owner',
    masterPasswordHint: null,
    masterPasswordHash: 'stored-test-verifier',
    key: '7.AA==',
    privateKey: '7.AA==',
    publicKey: 'public',
    securityStamp: 'stamp-before',
    role: 'admin',
    status: 'active',
    totpSecret,
    totpRecoveryCode: recoveryCode,
    yubikeyKey1: null,
    yubikeyKey2: null,
    yubikeyKey3: null,
    yubikeyKey4: null,
    yubikeyKey5: null,
    yubikeyNfc: false,
    apiKey: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  } as User;
}

function mockRateLimits(ctx: test.TestContext) {
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'reserveLoginBudgets', async () => ({
    login: { allowed: true, remainingAttempts: 9, reservationKey: 'reservation' },
    account: { allowed: true },
  }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'refundLoginReservation', async () => {});
}

async function totpCode(secret: string): Promise<string> {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const counter = Math.floor(Date.now() / 1000 / 30);
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey('raw', new Uint8Array(bytes), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24)
    | ((signature[offset + 1] & 0xff) << 16)
    | ((signature[offset + 2] & 0xff) << 8)
    | (signature[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

test('remember tokens are bound to the security stamp at issuance', async (ctx) => {
  const user = baseUser();
  const fakeStatement = { bind: () => fakeStatement, run: async () => ({ success: true, meta: { changes: 1 } }) };
  const env = { DB: { prepare: () => fakeStatement } } as unknown as Env;
  mockRateLimits(ctx);
  // Login success rides one final batch (device upsert + budget
  // clears + refresh insert + stamp guard); stub its builders and
  // report the upsert landed and the guard deleted nothing.
  ctx.mock.method(StorageService.prototype, 'deviceUpsertStatement', () => fakeStatement);
  ctx.mock.method(RateLimitService.prototype, 'loginSuccessClearStatements', () => []);
  ctx.mock.method(AuthService.prototype, 'prepareRefreshToken', async () => ({ token: 'refresh-token', statement: fakeStatement }));
  ctx.mock.method(StorageService.prototype, 'batchStatements', async (statements: unknown[]) =>
    statements.map((_, index) => ({ success: true, meta: { changes: index === statements.length - 1 ? 0 : 1 } })));
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
    user, twoFactorCredentials: [],
    device: { deviceIdentifier: 'device-a', sessionStamp: 'device-session' },
    deviceCount: 1,
  }));
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(StorageService.prototype, 'getDevice', async () => ({ deviceIdentifier: 'device-a', sessionStamp: 'device-session' }));
  ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => {});
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  const saved: string[] = [];
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveTrustedTwoFactorDeviceToken', async (token: string) => { saved.push(token); return true; });
  const lookup = ctx.mock.method(StorageService.prototype, 'getTrustedTwoFactorDeviceTokenUserId', async () => user.id);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(AuthService.prototype, 'upgradePasswordVerifier', async () => {});
  ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
  ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh-token');

  const login = (values: Record<string, string>) => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'password', username: user.email, password: 'test-verifier',
      deviceIdentifier: 'device-a', ...values,
    }),
  }), env);

  const issued = await login({
    twoFactorProvider: '0', twoFactorToken: await totpCode(totpSecret), twoFactorRemember: '1',
  });
  assert.equal(issued.status, 200);
  const { TwoFactorToken: token } = await issued.json() as { TwoFactorToken: string };
  assert.equal(saved[0], token);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`bitkey-remember-stamp:${user.securityStamp}`));
  const expectedTag = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32);
  assert.ok(token.endsWith(`.${expectedTag}`), 'token carries the stamp tag');

  // Same stamp: the remember provider passes.
  assert.equal((await login({ twoFactorProvider: '5', twoFactorToken: token })).status, 200);
  const lookupsAfterPass = lookup.mock.callCount();

  // Legacy untagged tokens are rejected before any stored-token lookup.
  const legacy = await login({ twoFactorProvider: '5', twoFactorToken: 'legacy-untagged-token' });
  assert.equal(legacy.status, 400);
  assert.equal(lookup.mock.callCount(), lookupsAfterPass);

  // A stamp rotation invalidates the token even though the stored row
  // still exists and would resolve to this user.
  user.securityStamp = 'stamp-after-rotation';
  const rotated = await login({ twoFactorProvider: '5', twoFactorToken: token });
  assert.equal(rotated.status, 400);
  assert.equal(lookup.mock.callCount(), lookupsAfterPass);
});

test('permanent device trust requires master password plus step-up', async (ctx) => {
  const user = baseUser();
  const env = { DB: {} } as unknown as Env;
  mockRateLimits(ctx);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'hasExtendableTrustedTwoFactorTokenByDevice', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  // Recovery-code step-up is one-time: the presented code is rotated and
  // persisted before the protected operation runs.
  const save = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  const update = ctx.mock.method(StorageService.prototype, 'updateTrustedTwoFactorTokensExpiryByDevice', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const trust = (body: Record<string, string>) => handleTrustDevicePermanently(
    new Request('https://localhost/api/devices/authorized/device-a/permanent', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }),
    env, user.id, 'device-a'
  );

  const passwordOnly = await trust({ masterPasswordHash: 'test-verifier' });
  assert.equal(passwordOnly.status, 400);
  assert.match(await passwordOnly.text(), /step-up/);
  assert.equal(update.mock.callCount(), 0);

  const withStepUp = await trust({ masterPasswordHash: 'test-verifier', recoveryCode });
  assert.equal(withStepUp.status, 200);
  assert.equal(update.mock.callCount(), 1);
  // The consumed recovery code was rotated, persisted and surfaced.
  assert.equal(save.mock.callCount(), 1);
  const rotated = withStepUp.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== recoveryCode);
  assert.equal(user.totpRecoveryCode, rotated);

  // The presented code is dead: replaying it no longer passes step-up.
  const replay = await trust({ masterPasswordHash: 'test-verifier', recoveryCode });
  assert.equal(replay.status, 400);
  assert.equal(update.mock.callCount(), 1);
});

test('factor deletion rotates the stamp before touching credentials and is idempotent', async (ctx) => {
  const user = baseUser({ totpSecret: null, totpRecoveryCode: null });
  const env = { DB: {} } as unknown as Env;
  mockRateLimits(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);

  let existing: { purpose: string } | null = { purpose: 'login' };
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialById', async () => existing);
  const order: string[] = [];
  let saveFails = true;
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {
    order.push('saveUser');
    if (saveFails) throw new Error('UserWriteConflictError');
  });
  const remove = ctx.mock.method(StorageService.prototype, 'deleteAccountPasskeyCredential', async () => {
    order.push('deleteCredential');
    return false; // already removed concurrently: still success
  });

  const removeRequest = () => handleDeleteAccountPasskeyCredential(
    new Request('https://localhost/api/webauthn/pk1/delete', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'test-verifier' }),
    }),
    env, user.id, 'pk1', user
  );

  // CAS conflict on the stamp rotation: credential table untouched.
  await assert.rejects(removeRequest(), /UserWriteConflictError/);
  assert.deepEqual(order, ['saveUser']);
  assert.equal(remove.mock.callCount(), 0);

  saveFails = false;
  const deleted = await removeRequest();
  assert.equal(deleted.status, 200);
  assert.deepEqual(order, ['saveUser', 'saveUser', 'deleteCredential']);

  // Repeat delete of a gone credential succeeds without another rotation.
  existing = null;
  const repeat = await removeRequest();
  assert.equal(repeat.status, 200);
  assert.deepEqual(order, ['saveUser', 'saveUser', 'deleteCredential']);
});

test('disabling the WebAuthn provider saves the rotated stamp before deleting credentials', async (ctx) => {
  const user = baseUser({ totpSecret: null });
  const env = { DB: {} } as unknown as Env;
  mockRateLimits(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 1);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => [{ id: 'pk1' }, { id: 'pk2' }]);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
  const order: string[] = [];
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => { order.push('saveUser'); });
  ctx.mock.method(StorageService.prototype, 'deleteAccountPasskeyCredential', async () => {
    order.push('deleteCredential');
    return true;
  });

  const response = await handleDisableTwoFactorProvider(new Request('https://localhost/api/two-factor/disable', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 7, masterPasswordHash: 'test-verifier', recoveryCode }),
  }), env, user.id);
  assert.equal(response.status, 200);
  // First save persists the one-time recovery-code rotation from step-up;
  // second save rotates the security stamp. Both precede credential
  // deletion, so a conflict at either leaves the factor intact. The
  // final save clears the recovery code only after every deletion
  // succeeded, so a failed delete keeps the retry path.
  assert.deepEqual(order, ['saveUser', 'saveUser', 'deleteCredential', 'deleteCredential', 'saveUser']);
  assert.notEqual(user.securityStamp, 'stamp-before');
  // WebAuthn was the last factor, so the recovery code dies with it and
  // no rotated replacement is surfaced.
  assert.equal(user.totpRecoveryCode, null);
  assert.equal(response.headers.get('X-NodeWarden-New-Recovery-Code'), null);
});

test('recover-2fa pays dummy KDF work for missing and inactive accounts', async (ctx) => {
  const env = { DB: {} } as unknown as Env;
  mockRateLimits(ctx);
  let current: User | null = null;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => current);
  const verify = ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => false);

  const recover = () => handleRecoverTwoFactor(new Request('https://localhost/identity/accounts/recover-2fa', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'ghost@example.test', masterPasswordHash: 'test-verifier', recoveryCode }),
  }), env);

  assert.equal((await recover()).status, 400);
  assert.equal(verify.mock.callCount(), 1);
  assert.equal(verify.mock.calls[0].arguments[1], null, 'missing account verifies against a null verifier (dummy KDF)');

  current = baseUser({ status: 'banned' });
  assert.equal((await recover()).status, 400);
  assert.equal(verify.mock.callCount(), 2);
  assert.equal(verify.mock.calls[1].arguments[1], null, 'inactive account also pays dummy KDF');
});

test('initial registration enforces setup-key length and distinct server secrets', async (ctx) => {
  mockRateLimits(ctx);
  ctx.mock.method(StorageService.prototype, 'getUserCount', async () => 0);
  ctx.mock.method(StorageService.prototype, 'isRegistered', async () => false);
  ctx.mock.method(StorageService.prototype, 'createFirstUser', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => 'server-verifier');

  const wrappedKey = `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(80, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`;
  const register = (env: Env, adminSetupKey: string) => handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@example.test', masterPasswordHash: `${'A'.repeat(43)}=`, key: wrappedKey,
      keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
      adminSetupKey,
    }),
  }), env);
  const jwt = fixtureJwt();
  const setup = createHash('sha256').update('batch4:device-trust:setup').digest('hex');

  const short = await register({ DB: {}, JWT_SECRET: jwt, ADMIN_SETUP_KEY: 'too-short' } as unknown as Env, 'too-short');
  assert.equal(short.status, 403);
  assert.match(await short.text(), /ADMIN_SETUP_KEY must be at least 32 characters/);

  const setupEqualsJwt = await register({ DB: {}, JWT_SECRET: setup, ADMIN_SETUP_KEY: setup } as unknown as Env, setup);
  assert.equal(setupEqualsJwt.status, 403);
  assert.match(await setupEqualsJwt.text(), /must all be distinct/);

  const accountEqualsBackup = await register({
    DB: {}, JWT_SECRET: jwt, ADMIN_SETUP_KEY: setup,
    ACCOUNT_ENCRYPTION_KEY: 'shared-key-value', BACKUP_SETTINGS_ENCRYPTION_KEY: 'shared-key-value',
  } as unknown as Env, setup);
  assert.equal(accountEqualsBackup.status, 403);
  assert.match(await accountEqualsBackup.text(), /must all be distinct/);

  const distinct = await register({
    DB: {}, JWT_SECRET: jwt, ADMIN_SETUP_KEY: setup,
    ACCOUNT_ENCRYPTION_KEY: fixtureKey('account'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: fixtureKey('backup-settings'),
  } as unknown as Env, setup);
  assert.equal(distinct.status, 200);
});

test('whole-instance restore clears live sends, send blobs and remembered-device trust', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          // D1 run() returns rows for SELECT / RETURNING statements.
          if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            const results = sqlite.prepare(sql).all(...values);
            const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            return { success: true, results, meta: { changes: after - before } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: fixtureKey('account'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const blobs = new Map<string, Uint8Array>();
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: Uint8Array) => { blobs.set(key, new Uint8Array(value)); },
    delete: async (key: string) => { blobs.delete(key); },
  } as unknown as KVNamespace;

  const now = new Date().toISOString();
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','${now}','${now}')`);

  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'u1'
  );
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  const files = unzipSync(archive.bytes);
  const decrypted = await decryptBackup({ privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const plain = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { plain.set(chunk, offset); offset += chunk.length; }
  const plainFiles: Record<string, Uint8Array> = { ...files, 'db.json': plain };
  delete plainFiles['db.enc'];

  // Live pre-restore state that must not survive the swap.
  sqlite.prepare(
    `INSERT INTO sends (id,user_id,type,name,notes,data,key,auth_type,access_count,disabled,created_at,updated_at,deletion_date)
     VALUES ('s1','u1',1,'file-send','',?,'7.AA==',2,0,0,?,?,?)`
  ).run(JSON.stringify({ id: 'file1', size: 3 }), now, now, now);
  sqlite.prepare(
    'INSERT INTO trusted_two_factor_device_tokens (token,user_id,device_identifier,expires_at) VALUES (?,?,?,?)'
  ).run('client:sha256:deadbeef', 'u1', 'device-a', Date.now() + 86_400_000);
  blobs.set('sends/s1/file1', new Uint8Array([1, 2, 3]));

  await importBackupArchiveBytes(zipSync(plainFiles), env, 'u1', true);

  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any).n, 0);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens').get() as any).n, 0);
  assert.equal(blobs.has('sends/s1/file1'), false);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM users').get() as any).n, 1);
});
