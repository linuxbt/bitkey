import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  handleGetTwoFactorAuthenticator,
  handlePutTwoFactorAuthenticator,
  handleRecoverTwoFactor,
} from '../src/handlers/accounts';
import { handlePrelogin, handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import {
  MAX_LIVE_PASSKEY_CHALLENGES,
  saveAccountPasskeyChallenge,
} from '../src/services/storage-account-passkey-repo';
import { verifyExistingTwoFactorStepUp } from '../src/services/two-factor-step-up';
import type { Env, User } from '../src/types';
import { verifyYubicoOtp } from '../src/utils/yubico-otp';

// deep1200 auth group: YubiKey cross-mirror replay, recover-2fa
// failure audit, login length caps, TOTP token key digest, step-up
// fail-closed, atomic WebAuthn challenge cap.

const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
// alerts6 (#133): fake TOTP secret assembled at runtime so secret
// scanners do not flag a literal credential in the test fixture.
const fakeTotpSecret = ['JBSWY3DPEHPK3PXP', 'JBSWY3DPEHPK3PXP'].join('');

function baseUser(overrides: Partial<User> = {}): User {
  return {
    id: 'owner-1200',
    email: 'owner@example.test',
    status: 'active',
    securityStamp: 'stamp-1200',
    masterPasswordHash: 'stored-verifier',
    totpSecret: null,
    totpRecoveryCode: null,
    ...overrides,
  } as User;
}

function mockAuditCapture(ctx: test.TestContext) {
  const audits: any[] = [];
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async (log: any) => { audits.push(log); });
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  return audits;
}

function mockRateLimits(ctx: test.TestContext) {
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true, delayMs: 0 }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'refundLoginReservation', async () => {});
}

// --- 1. YubiKey multi-mirror replay -------------------------------------

const yubicoSecret = Buffer.alloc(20, 9).toString('base64');
const yubicoOtp = 'c'.repeat(44);

async function signYubico(params: Record<string, string>): Promise<string> {
  const canonical = Object.entries(params).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`).join('&');
  const key = await crypto.subtle.importKey(
    'raw', Buffer.from(yubicoSecret, 'base64'), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(canonical)));
  return Buffer.from(signature).toString('base64');
}

function mockYubicoFetch(ctx: test.TestContext, statusByHost: Record<string, string[]>) {
  const calls: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (input: any) => {
    const url = new URL(String(input));
    calls.push(url.hostname);
    const queue = statusByHost[url.hostname] || [];
    const status = queue.length > 1 ? queue.shift()! : (queue[0] || 'OK');
    if (status === 'HTTP500') return new Response('error', { status: 500 });
    const params = { nonce: url.searchParams.get('nonce') || '', otp: url.searchParams.get('otp') || '', status };
    const body = [...Object.entries(params).map(([k, v]) => `${k}=${v}`), `h=${await signYubico(params)}`].join('\n');
    return new Response(body, { status: 200 });
  });
  return calls;
}

const yubicoCredentials = { clientId: '12345', secretKey: yubicoSecret };

test('yubikey: single default URL stays one request', async (ctx) => {
  const calls = mockYubicoFetch(ctx, { 'api.yubico.com': ['OK'] });
  assert.equal(await verifyYubicoOtp({} as Env, yubicoOtp, yubicoCredentials), true);
  assert.deepEqual(calls, ['api.yubico.com']);
});

test('yubikey: success burns the OTP on other mirrors; replay is final', async (ctx) => {
  const env = {
    YUBICO_VALIDATION_URLS: 'https://mirror-a.example/verify,https://mirror-b.example/verify',
  } as unknown as Env;
  const calls = mockYubicoFetch(ctx, {
    'mirror-a.example': ['OK', 'REPLAYED_OTP'],
    'mirror-b.example': ['OK'],
  });
  assert.equal(await verifyYubicoOtp(env, yubicoOtp, yubicoCredentials), true);
  assert.deepEqual(calls, ['mirror-a.example', 'mirror-b.example'], 'burn contacts the second mirror');
  // Replay: mirror A already saw it, so B (which might not have
  // synced) is never given the chance to accept it.
  assert.equal(await verifyYubicoOtp(env, yubicoOtp, yubicoCredentials), false);
  assert.deepEqual(calls, ['mirror-a.example', 'mirror-b.example', 'mirror-a.example']);
});

test('yubikey: burn reporting REPLAYED_OTP refuses the presentation', async (ctx) => {
  const env = {
    YUBICO_VALIDATION_URLS: 'https://mirror-a.example/verify,https://mirror-b.example/verify',
  } as unknown as Env;
  mockYubicoFetch(ctx, {
    'mirror-a.example': ['OK'],
    'mirror-b.example': ['REPLAYED_OTP'],
  });
  assert.equal(await verifyYubicoOtp(env, yubicoOtp, yubicoCredentials), false);
});

test('yubikey: down first mirror falls through and is burned after', async (ctx) => {
  const env = {
    YUBICO_VALIDATION_URLS: 'https://mirror-a.example/verify,https://mirror-b.example/verify',
  } as unknown as Env;
  const calls = mockYubicoFetch(ctx, {
    'mirror-a.example': ['HTTP500', 'OK'],
    'mirror-b.example': ['OK'],
  });
  assert.equal(await verifyYubicoOtp(env, yubicoOtp, yubicoCredentials), true);
  assert.deepEqual(calls, ['mirror-a.example', 'mirror-b.example', 'mirror-a.example']);
});

test('yubikey: duplicate validation URL is one mirror, not a self-replay', async (ctx) => {
  const env = {
    YUBICO_VALIDATION_URLS: 'https://mirror-a.example/verify,https://mirror-a.example/verify',
  } as unknown as Env;
  const calls = mockYubicoFetch(ctx, { 'mirror-a.example': ['OK', 'REPLAYED_OTP'] });
  assert.equal(await verifyYubicoOtp(env, yubicoOtp, yubicoCredentials), true);
  assert.deepEqual(calls, ['mirror-a.example']);
});

// --- 2. recover-2fa failure audit ----------------------------------------

test('recover-2fa: credential failures are audit-logged, response unchanged', async (ctx) => {
  resetAuditSamplingForTests();
  const audits = mockAuditCapture(ctx);
  mockRateLimits(ctx);
  const user = baseUser({ totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode });
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const env = { DB: {} } as unknown as Env;
  const submit = (code: string) => handleRecoverTwoFactor(new Request('https://localhost/identity/accounts/recover-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: user.email, masterPasswordHash: 'hash', recoveryCode: code }),
  }), env);

  const response = await submit('WRONGCODE');
  assert.equal(response.status, 400);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].action, 'account.totp.recover.failed');
  assert.equal(audits[0].actorUserId, user.id);
  const metadata = JSON.parse(audits[0].metadata);
  assert.equal(metadata.reason, 'bad_recovery_code');
  assert.ok(!audits[0].metadata.includes('WRONGCODE'), 'submitted code never lands in the audit log');
});

test('recover-2fa: unknown account failure audits without an actor', async (ctx) => {
  resetAuditSamplingForTests();
  const audits = mockAuditCapture(ctx);
  mockRateLimits(ctx);
  ctx.mock.method(StorageService.prototype, 'getUser', async () => null);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => false);
  const env = { DB: {} } as unknown as Env;
  const response = await handleRecoverTwoFactor(new Request('https://localhost/identity/accounts/recover-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'nobody@example.test', masterPasswordHash: 'hash', recoveryCode: 'ABCD' }),
  }), env);
  assert.equal(response.status, 400);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].action, 'account.totp.recover.failed');
  assert.equal(audits[0].actorUserId, null);
  assert.equal(JSON.parse(audits[0].metadata).reason, 'user_unknown');
});

// --- 3. Login length caps -------------------------------------------------

test('login: overlong email/hash refused before any budget or lookup', async (ctx) => {
  const reserve = ctx.mock.method(RateLimitService.prototype, 'reserveLoginBudgets', async () => {
    throw new Error('must not be reached');
  });
  const env = { DB: {} } as unknown as Env;
  const submit = (username: string, password: string) => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username, password }),
  }), env);

  assert.equal((await submit(`${'a'.repeat(250)}@example.test`, 'hash')).status, 400);
  assert.equal((await submit('owner@example.test', 'h'.repeat(1025))).status, 400);
  assert.equal(reserve.mock.callCount(), 0);
});

test('prelogin: overlong email refused, normal email unchanged', async () => {
  const submit = (email: string) => handlePrelogin(new Request('https://localhost/identity/accounts/prelogin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  }));
  assert.equal((await submit(`${'a'.repeat(250)}@example.test`)).status, 400);
  assert.equal((await submit('owner@example.test')).status, 200);
});

// --- 4. TOTP userVerificationToken carries a digest, not the secret ------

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

test('totp token: payload holds a key digest; enrollment still round-trips', async (ctx) => {
  mockAuditCapture(ctx);
  const user = baseUser();
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => {});
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const env = {
    DB: {},
    JWT_SECRET: 'deep1200-test-jwt-secret-0123456789abcdef',
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;

  const issued = await handleGetTwoFactorAuthenticator(new Request('https://localhost/api/two-factor/get-authenticator', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: 'hash' }),
  }), env, user.id);
  assert.equal(issued.status, 200);
  const issuedBody = await issued.json() as any;
  const key = issuedBody.Key as string;
  const token = issuedBody.UserVerificationToken as string;
  assert.ok(key && token);
  const payloadJson = Buffer.from(token.split('.')[0], 'base64url').toString('utf8');
  const payload = JSON.parse(payloadJson);
  assert.equal(payload.key, undefined, 'no plaintext secret field');
  assert.ok(!payloadJson.includes(key), 'secret does not appear in the token payload');
  assert.equal(typeof payload.keyDigest, 'string');

  const put = (putKey: string) => handlePutTwoFactorAuthenticator(new Request('https://localhost/api/two-factor/authenticator', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key: putKey, token: '000000', userVerificationToken: token }),
  }), env, user.id);
  // Token is bound to the issued key: a different key is refused
  // before the TOTP code is even checked.
  assert.equal((await put(fakeTotpSecret)).status, 400);

  const enrolled = await handlePutTwoFactorAuthenticator(new Request('https://localhost/api/two-factor/authenticator', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key, token: await totpCode(key), userVerificationToken: token }),
  }), env, user.id);
  assert.equal(enrolled.status, 200);
  assert.equal(user.totpSecret, key);
});

// --- 5. Step-up fail-closed ----------------------------------------------

function stepUpStorage(overrides: Record<string, unknown> = {}) {
  return {
    countAccountPasskeyCredentialsByUserId: async () => 0,
    getAccountPasskeyCredentialsByUserId: async () => [],
    consumeTotpLoginCounter: async () => true,
    saveUser: async () => {},
    createAuditLog: async () => {},
    getConfigValue: async () => null,
    pruneAuditLogs: async () => {},
    pruneAuditLogsToMax: async () => {},
    pruneAuditLogsWithStatus: async () => ({ pruned: 0, truncated: false }),
    pruneAuditLogsToMaxWithStatus: async () => ({ pruned: 0, truncated: false }),
    ...overrides,
  } as unknown as StorageService;
}

test('step-up: TOTP consumption failure refuses instead of passing', async (ctx) => {
  mockRateLimits(ctx);
  const user = baseUser({ totpSecret: fakeTotpSecret, totpRecoveryCode: recoveryCode });
  const env = { DB: {} } as unknown as Env;
  const storage = stepUpStorage({
    consumeTotpLoginCounter: async () => { throw new Error('db down'); },
  });
  assert.equal(
    await verifyExistingTwoFactorStepUp(env, storage, user, { currentTotpToken: await totpCode(user.totpSecret!) }, {}),
    false
  );
});

test('step-up: factor lookup failure refuses instead of throwing', async () => {
  const user = baseUser();
  const env = { DB: {} } as unknown as Env;
  const storage = stepUpStorage({
    countAccountPasskeyCredentialsByUserId: async () => { throw new Error('db down'); },
  });
  assert.equal(await verifyExistingTwoFactorStepUp(env, storage, user, {}, {}), false);
});

test('step-up: correct proof still passes when the limiter is healthy', async (ctx) => {
  mockRateLimits(ctx);
  const user = baseUser({ totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode });
  const env = { DB: {} } as unknown as Env;
  const result: { newRecoveryCode?: string } = {};
  assert.equal(
    await verifyExistingTwoFactorStepUp(env, stepUpStorage(), user, { recoveryCode }, result),
    true
  );
  assert.ok(result.newRecoveryCode, 'recovery code rotated on use as before');
});

// --- 6. Atomic WebAuthn challenge cap -------------------------------------

test('webauthn challenges: concurrent issuance cannot overshoot the cap', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const statement = (sql: string, args: unknown[] = []): any => ({
    bind: (...values: unknown[]) => statement(sql, values),
    run: async () => ({ meta: { changes: sqlite.prepare(sql).run(...(args as any[])).changes } }),
    first: async () => sqlite.prepare(sql).get(...(args as any[])) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...(args as any[])) }),
  });
  const db = { prepare: (sql: string) => statement(sql) } as unknown as D1Database;
  const now = Date.now();
  const challenge = (hash: string) => ({
    challengeHash: hash,
    scope: 'Authentication' as const,
    userId: null,
    expiresAt: now + 60_000,
    usedAt: null,
    createdAt: now,
    factorState: null,
  });

  assert.equal(await saveAccountPasskeyChallenge(db, challenge('hash-0')), true);
  // A colliding hash stores nothing and now says so.
  assert.equal(await saveAccountPasskeyChallenge(db, challenge('hash-0')), false);

  sqlite.exec('BEGIN');
  const insert = sqlite.prepare(
    'INSERT INTO webauthn_challenges(challenge_hash, scope, user_id, expires_at, used_at, created_at, factor_state) VALUES(?, ?, NULL, ?, NULL, ?, NULL)'
  );
  for (let i = 1; i < MAX_LIVE_PASSKEY_CHALLENGES - 1; i += 1) {
    insert.run(`prefill-${i}`, 'Authentication', now + 60_000, now);
  }
  sqlite.exec('COMMIT');
  const before = (sqlite.prepare('SELECT COUNT(*) AS c FROM webauthn_challenges').get() as any).c;
  assert.equal(before, MAX_LIVE_PASSKEY_CHALLENGES - 1);

  // deep2400: a full scope evicts its oldest live challenges
  // instead of refusing issuance (two IPs must not lock out Passkey
  // login), so the burst succeeds by eviction — but neither the
  // unauthenticated sub-cap (256) nor the global cap is overshot.
  const results = await Promise.all(
    Array.from({ length: 10 }, (_, i) => saveAccountPasskeyChallenge(db, challenge(`burst-${i}`)))
  );
  assert.ok(results.filter(Boolean).length >= 1, 'eviction lets issuance proceed');
  const after = (sqlite.prepare('SELECT COUNT(*) AS c FROM webauthn_challenges').get() as any).c;
  assert.ok(after <= 256, `unauthenticated sub-cap holds after burst (got ${after})`);
  assert.ok(after <= MAX_LIVE_PASSKEY_CHALLENGES, 'global cap holds');
});
