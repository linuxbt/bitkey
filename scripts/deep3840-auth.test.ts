import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handleGetTwoFactorAuthenticator, handlePutTwoFactorAuthenticator, handleSetTotpStatus } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { rotateRefreshToken } from '../src/services/storage-refresh-token-repo';
import type { Env, User } from '../src/types';
import { hashApiKey } from '../src/utils/api-key';
import { parseTotpInput } from '../src/utils/totp';

// deep3840 auth group: guarded WebAuthn/client_credentials issuance,
// rotateRefreshToken revocation predicate, legacy otpauth:// TOTP
// secret extraction, send_access Origin-if-present.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
// Assembled at runtime so secret scanners do not flag fixtures.
const fakeTotpSecret = ['6F63ZF5LHD4NMXU5', 'T6UC2W2ED3B2AK7Y'].join('');
const fakeJwtSecret = ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join('');

function mockAudit(ctx: test.TestContext) {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
}

async function currentTotpCode(secret: string): Promise<string> {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 0xff); }
  }
  const counter = Math.floor(Date.now() / 1000 / 30);
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey('raw', new Uint8Array(bytes), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24) | ((signature[offset + 1] & 0xff) << 16)
    | ((signature[offset + 2] & 0xff) << 8) | (signature[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

// --- 1. rotateRefreshToken revocation predicate (real SQL) ---------------

test('deep3840: rotateRefreshToken refuses revoked user/device state', async () => {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(
    'CREATE TABLE users (id TEXT PRIMARY KEY, status TEXT, security_stamp TEXT);' +
    'CREATE TABLE devices (user_id TEXT, device_identifier TEXT, banned INTEGER, session_stamp TEXT);' +
    'CREATE TABLE refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, ' +
    'absolute_expires_at INTEGER, last_used_at INTEGER, family_id TEXT, device_identifier TEXT, ' +
    'device_session_stamp TEXT, security_stamp TEXT);'
  );
  const db = {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async run() {
              const result = sqlite.prepare(sql).run(...(args as never[]));
              return { meta: { changes: Number(result.changes) } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;
  const key = async (token: string) => `k:${token}`;
  const now = Date.now();
  const seed = (device: string | null) => {
    sqlite.exec('DELETE FROM users; DELETE FROM devices; DELETE FROM refresh_tokens;');
    sqlite.prepare('INSERT INTO users VALUES (?, ?, ?)').run('u1', 'active', 'stamp-1');
    sqlite.prepare('INSERT INTO devices VALUES (?, ?, ?, ?)').run('u1', 'dev-1', 0, 'dev-stamp-1');
    sqlite.prepare('INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run('k:old', 'u1', now + 60_000, now + 3_600_000, now, null, device, device ? 'dev-stamp-1' : null, 'stamp-1');
  };
  const rotate = () => rotateRefreshToken(db, key, 'old', 'next', now + 120_000, now);
  const storedToken = () => (sqlite.prepare('SELECT token FROM refresh_tokens').get() as { token: string }).token;

  seed(null);
  assert.equal(await rotate(), true, 'unbound token rotates for active user');
  assert.equal(storedToken(), 'k:next');

  seed('dev-1');
  assert.equal(await rotate(), true, 'device-bound token rotates while device stands');

  seed('dev-1');
  sqlite.exec("UPDATE users SET status = 'disabled'");
  assert.equal(await rotate(), false, 'banned user cannot rotate');
  assert.equal(storedToken(), 'k:old');

  seed('dev-1');
  sqlite.exec("UPDATE users SET security_stamp = 'stamp-2'");
  assert.equal(await rotate(), false, 'stamp rotation cannot rotate');

  seed('dev-1');
  sqlite.exec('UPDATE devices SET banned = 1');
  assert.equal(await rotate(), false, 'banned device cannot rotate');

  seed('dev-1');
  sqlite.exec("UPDATE devices SET session_stamp = 'dev-stamp-2'");
  assert.equal(await rotate(), false, 'device stamp rotation cannot rotate');

  seed('dev-1');
  sqlite.exec('DELETE FROM devices');
  assert.equal(await rotate(), false, 'deleted device cannot rotate');
});

// --- 2. client_credentials guarded issuance ------------------------------

function baseUser(overrides: Partial<User> = {}): User {
  return {
    id: 'owner-3840',
    email: 'owner@example.test',
    name: 'Owner',
    status: 'active',
    securityStamp: 'stamp-3840',
    masterPasswordHash: 'stored-verifier',
    key: 'wrapped-key',
    privateKey: 'wrapped-private-key',
    publicKey: null,
    accountSignatures: null,
    kdfType: 1,
    kdfIterations: 6,
    kdfMemory: 256,
    kdfParallelism: 4,
    totpSecret: null,
    totpRecoveryCode: null,
    apiKey: null,
    ...overrides,
  } as User;
}

test('deep3840: client_credentials guard delete refuses revoked issuance, no Key', async (ctx) => {
  mockAudit(ctx);
  const clientSecret = ['deep3840', 'api', 'secret'].join('-');
  const user = baseUser({ apiKey: await hashApiKey(clientSecret) });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getDevice', async () => ({
    deviceIdentifier: 'dev-3840', banned: false, sessionStamp: 'dev-stamp-3840',
    createdAt: '2026-01-01T00:00:00.000Z',
  }) as never);
  ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => true);
  ctx.mock.method(RateLimitService.prototype, 'reserveLoginBudgets', async () => ({
    login: { allowed: true, reservationKey: 'r1' },
    account: { allowed: true, delayMs: 0, windowAnchor: 1 },
  }) as never);
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }) as never);
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(AuthService.prototype, 'prepareRefreshToken', async () => ({
    token: 'refresh-3840', statement: { fakeInsert: true },
  }) as never);
  ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-3840');

  let guardChanges = 1;
  const captured: Array<{ sql: string; binds: unknown[] }> = [];
  const env = {
    DB: {
      prepare(sql: string) {
        return {
          bind(...binds: unknown[]) {
            captured.push({ sql, binds });
            return { sql, binds };
          },
        };
      },
    },
    JWT_SECRET: fakeJwtSecret,
  } as unknown as Env;
  ctx.mock.method(StorageService.prototype, 'batchStatements', async (statements: unknown[]) => {
    assert.equal(statements.length, 2, 'insert + guard ride one batch');
    return [{ meta: { changes: 1 } }, { meta: { changes: guardChanges } }];
  });

  const flags = globalThis as Record<string, unknown>;
  flags.__BITKEY_ENABLE_API_KEY__ = true;
  ctx.after(() => { delete flags.__BITKEY_ENABLE_API_KEY__; });

  const login = (extra: Record<string, string> = {}) => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: `user.${user.id}`,
      client_secret: clientSecret,
      scope: 'api',
      ...extra,
    }),
  }), env);

  // Guard deleted the just-inserted token (revocation mid-login).
  const refused = await login();
  assert.equal(refused.status, 400);
  const refusedBody = await refused.json() as Record<string, unknown>;
  assert.equal(refusedBody.Key, undefined);
  assert.equal(refusedBody.PrivateKey, undefined);
  assert.equal(refusedBody.refresh_token, undefined);
  // Filter to the guard statement: opportunistic audit prune SQL
  // must never be mistaken for it (CI flaky, 2027-01-02).
  const guard = captured.filter((c) => c.sql.includes('DELETE FROM refresh_tokens')).at(-1)!;
  assert.match(guard.sql, /DELETE FROM refresh_tokens WHERE token = \? AND NOT \(EXISTS \(SELECT 1 FROM users/);
  assert.match(guard.sql, /status = 'active' AND security_stamp = \? AND api_key = \?/);
  const expectedKey = `sha256:${createHash('sha256').update('refresh-3840').digest('hex')}`;
  assert.deepEqual(guard.binds, [expectedKey, user.id, user.securityStamp, user.apiKey]);

  // Device-bound login: guard also pins device banned/stamp state.
  guardChanges = 0;
  const ok = await login({ deviceIdentifier: 'dev-3840', deviceName: 'CLI', deviceType: '8' });
  assert.equal(ok.status, 200);
  const okBody = await ok.json() as Record<string, unknown>;
  assert.equal(okBody.Key, 'wrapped-key');
  assert.equal(okBody.refresh_token, 'refresh-3840');
  const deviceGuard = captured.filter((c) => c.sql.includes('DELETE FROM refresh_tokens')).at(-1)!;
  assert.match(deviceGuard.sql, /EXISTS \(SELECT 1 FROM devices WHERE user_id = \? AND device_identifier = \? AND banned = 0 AND session_stamp = \?\)/);
  assert.deepEqual(deviceGuard.binds.slice(-3), [user.id, 'dev-3840', 'dev-stamp-3840']);
});

test('deep3840: webauthn grant uses the same guarded issuance', () => {
  const identity = read('src/handlers/identity.ts');
  assert.doesNotMatch(identity, /generateRefreshToken\(/, 'no unguarded refresh issuance left');
  const webauthn = identity.slice(identity.indexOf("grantType === 'webauthn'"), identity.indexOf("grantType === 'client_credentials'"));
  assert.match(webauthn, /issueGuardedRefreshToken\(/);
  assert.match(webauthn, /webauthn_credentials WHERE id = \? AND user_id = \?/);
  assert.match(webauthn, /purpose = 'login' AND credential_id = \? AND public_key = \?/);
  assert.ok(webauthn.indexOf('issueGuardedRefreshToken') < webauthn.indexOf('Key: user.key'),
    'guard runs before Key issuance');
});

// --- 3. Legacy otpauth:// TOTP secret ------------------------------------

test('deep3840: stored otpauth URI secret discloses pure secret, UVT binds to it', async (ctx) => {
  mockAudit(ctx);
  const storedUri = `otpauth://totp/Bitkey:owner?secret=${fakeTotpSecret}&issuer=Bitkey&digits=6&period=30`;
  assert.equal(parseTotpInput(storedUri).secret, fakeTotpSecret);
  const user = baseUser({ totpSecret: storedUri, totpRecoveryCode: 'recovery-present' });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => [] as never);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  const saveUser = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({
    allowed: true, delayMs: 0, windowAnchor: 1,
  }) as never);
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  const env = { DB: {}, JWT_SECRET: fakeJwtSecret } as unknown as Env;
  const code = await currentTotpCode(fakeTotpSecret);

  const issued = await handleGetTwoFactorAuthenticator(new Request('https://localhost/api/two-factor/get-authenticator', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: 'hash', currentTotpToken: code }),
  }), env, user.id);
  if (issued.status !== 200) assert.fail(await issued.text());
  const issuedBody = await issued.json() as Record<string, unknown>;
  assert.equal(issuedBody.Key, fakeTotpSecret, 'pure secret disclosed, not normalized URI');
  assert.ok(issuedBody.UserVerificationToken);

  // UVT was bound to the extracted value: re-submitting it is the
  // same-secret no-op (no save, no stamp rotation).
  const put = await handlePutTwoFactorAuthenticator(new Request('https://localhost/api/two-factor/authenticator', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      key: fakeTotpSecret, token: code, userVerificationToken: issuedBody.UserVerificationToken,
    }),
  }), env, user.id);
  assert.equal(put.status, 200);
  assert.equal(saveUser.mock.callCount(), 0);

  // Same-secret exemption in handleSetTotpStatus compares extracted.
  const setStatus = await handleSetTotpStatus(new Request('https://localhost/api/accounts/totp', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      enabled: true, secret: fakeTotpSecret, token: code, masterPasswordHash: 'hash',
    }),
  }), env, user.id);
  assert.equal(setStatus.status, 200);
  assert.equal(saveUser.mock.callCount(), 0, 'exemption no-op must not rotate/save');
});

// --- 4. send_access Origin-if-present ------------------------------------

test('deep3840: send_access cross-origin Origin refused before budget', async (ctx) => {
  mockAudit(ctx);
  let budgetCalls = 0;
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => {
    budgetCalls += 1;
    return { allowed: true, remaining: 1, retryAfterSeconds: 0 } as never;
  });
  const flags = globalThis as Record<string, unknown>;
  flags.__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete flags.__BITKEY_ENABLE_SEND__; });
  const env = {
    DB: {}, JWT_SECRET: fakeJwtSecret,
    WEBAUTHN_ALLOWED_ORIGINS: 'https://vault.example.test',
  } as unknown as Env;

  const grant = (origin?: string) => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST',
    headers: origin ? { Origin: origin } : {},
    body: new URLSearchParams({ grant_type: 'send_access' }),
  }), env);

  // No send_id: allowed origins reach the 400 send_id check (budget
  // consumed); refused origins stop at 403 with no budget consumed.
  for (const origin of ['https://evil.example.test', 'null', 'not a url']) {
    const before = budgetCalls;
    const response = await grant(origin);
    assert.equal(response.status, 403, origin);
    assert.equal(budgetCalls, before, `budget untouched for ${origin}`);
  }
  for (const origin of [
    undefined,
    'https://localhost',
    'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
    'bw-desktop-file://bundle',
    'https://vault.example.test',
  ]) {
    const before = budgetCalls;
    const response = await grant(origin);
    assert.equal(response.status, 400, String(origin));
    assert.equal(budgetCalls, before + 1, `budget consumed for ${origin}`);
  }
});
