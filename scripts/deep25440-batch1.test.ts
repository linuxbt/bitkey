import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import worker from '../src/index';
import { handleGetPasswordHint } from '../src/handlers/accounts';
import { handleUpdateDeviceWebPushAuth } from '../src/handlers/devices';
import { handleRevocation, handleToken } from '../src/handlers/identity';
import { issueSendAccessToken } from '../src/handlers/sends-public';
import { SEND_INACCESSIBLE_MSG, sendPasswordLockedOAuthResponse } from '../src/handlers/sends-shared';
import { handleRequest } from '../src/router';
import { buildWebBootstrapResponse, handlePublicRoute } from '../src/router-public';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { readAuthRequestDeviceInfo } from '../src/utils/device';
import type { Env, User } from '../src/types';

// deep25440 batch 1 (auth + compatibility):
// A-L1 token_reused deletes the device's trusted 2FA tokens and
//      clears the web trust cookie.
// A-L2 a remember token that fails validation deletes its server
//      row by digest.
// H1   web-bootstrap no longer discloses webAuthnAllowedOrigins.
// H2   web-push-auth answers 501 unsupported, not a false 200.
// H3   revocation with a malformed body still revokes/clears via
//      the cookies before the RFC 7009 200.
// H4   handwritten error JSON carries a top-level message.
// H6   readAuthRequestDeviceInfo reads PascalCase aliases.

const OWNER = 'owner';
const CLIENT_HASH = 'client-hash';

async function fixture(ctx: test.TestContext, seedUser = true) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 batch results carry rows for SELECT/RETURNING alike.
      if (/^\s*SELECT/i.test(sql) || /RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return {
          success: true,
          meta: { changes: /^\s*SELECT/i.test(sql) ? 0 : results.length },
          results,
        };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      // Login runs batches in parallel; node:sqlite is one
      // connection, so a nested batch joins the open transaction.
      if ((sqlite as any).isTransaction) {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        return results;
      }
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: 'deep25440-test-jwt-secret-longer-than-32-chars',
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    WEBAUTHN_ALLOWED_ORIGINS: 'https://vault.test',
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const auth = new AuthService(env);
  const user: User = {
    id: OWNER, email: 'owner@example.test', name: 'Owner', masterPasswordHint: null,
    masterPasswordHash: await auth.hashPasswordServer(CLIENT_HASH),
    key: '2.a|b|c', privateKey: null, publicKey: null,
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
    securityStamp: 'stamp-1', role: 'admin', status: 'active',
    totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null,
    yubikeyKey4: null, yubikeyKey5: null, yubikeyNfc: false,
    apiKey: null, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  } as User;
  if (seedUser) await storage.createUser(user);
  const req = (body: unknown, path: string, headers: Record<string, string> = {}) =>
    new Request(`https://vault.test${path}`, {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });
  const trustedCount = (deviceIdentifier: string) => Number(
    (sqlite.prepare(
      'SELECT COUNT(*) AS n FROM trusted_two_factor_device_tokens WHERE user_id=? AND device_identifier=?'
    ).get(OWNER, deviceIdentifier) as any).n);
  return { sqlite, env, storage, auth, user, req, trustedCount };
}

const clearedCookie = (response: Response, name: string) =>
  response.headers.getSetCookie().some(
    (cookie) => cookie.startsWith(`${name}=;`) && /Max-Age=0/.test(cookie));

test('deep25440 A-L1: token_reused deletes device trust and clears trust cookie', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.upsertDevice(OWNER, 'dev-a', 'Browser', 14, 'device-stamp-a');
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken('client-trust-a', OWNER, 'dev-a'), true);
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken('web-trust-a', OWNER, 'dev-a', undefined, true), true);
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken('client-trust-b', OWNER, 'dev-b'), true);
  const initial = await f.auth.generateRefreshToken(
    f.user, { identifier: 'dev-a', sessionStamp: 'device-stamp-a' }, 'web');
  const webHeaders = {
    'X-NodeWarden-Web-Session': '1',
    Cookie: `nodewarden_web_refresh=${encodeURIComponent(initial)}; __Secure-bitkey_2fa=web-trust-a`,
  };
  const rotated = await handleToken(
    f.req({ grant_type: 'refresh_token' }, '/identity/connect/token', webHeaders), f.env);
  assert.equal(rotated.status, 200, await rotated.clone().text());
  assert.equal(f.trustedCount('dev-a'), 2, 'normal rotation keeps trust');

  // Replay the spent token after the in-progress grace window.
  const replayAt = Date.now() + 15_000;
  ctx.mock.method(Date, 'now', () => replayAt);
  const replay = await handleToken(
    f.req({ grant_type: 'refresh_token' }, '/identity/connect/token', webHeaders), f.env);
  assert.equal(replay.status, 400);
  assert.equal(f.trustedCount('dev-a'), 0, 'compromised device trust deleted');
  assert.equal(f.trustedCount('dev-b'), 1, 'other device trust untouched');
  assert.ok(clearedCookie(replay, 'nodewarden_web_refresh'), 'refresh cookie cleared');
  assert.ok(clearedCookie(replay, '__Secure-bitkey_2fa'), 'trust cookie cleared');
});

test('deep25440 A-L2: failed remember token deletes its server row by digest', async (ctx) => {
  const f = await fixture(ctx);
  const login = (deviceIdentifier: string, twoFactorToken: string) => handleToken(f.req({
    grant_type: 'password', username: f.user.email, password: CLIENT_HASH,
    deviceIdentifier, twoFactorProvider: '5', twoFactorToken,
  }, '/identity/connect/token'), f.env);

  // Stale stamp tag: validation short-circuits before the stored-row
  // lookup, but the row must still be deleted.
  const stale = 'stale-remember-token.00000000000000000000000000000000';
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken(stale, OWNER, 'dev-a'), true);
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken('other-device-token', OWNER, 'dev-b'), true);
  const staleRes = await login('dev-a', stale);
  assert.equal(staleRes.status, 400, await staleRes.clone().text());
  assert.equal(f.trustedCount('dev-a'), 0, 'stale row deleted by digest');
  assert.equal(f.trustedCount('dev-b'), 1, 'unpresented row untouched');

  // Correct stamp tag but presented for the wrong device.
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(`bitkey-remember-stamp:${f.user.securityStamp}`));
  const tag = [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32);
  const misbound = `misbound-remember-token.${tag}`;
  assert.equal(await f.storage.saveTrustedTwoFactorDeviceToken(misbound, OWNER, 'dev-a'), true);
  const misboundRes = await login('dev-b', misbound);
  assert.equal(misboundRes.status, 400);
  assert.equal(f.trustedCount('dev-a'), 0, 'misbound row deleted by digest');
});

test('deep25440 H1: web-bootstrap omits webAuthnAllowedOrigins', async (ctx) => {
  const f = await fixture(ctx);
  const bootstrap = await buildWebBootstrapResponse(f.env);
  assert.equal(Object.hasOwn(bootstrap, 'webAuthnAllowedOrigins'), false);
  assert.equal(typeof bootstrap.registrationEnabled, 'boolean');
  assert.equal(typeof bootstrap.websiteIconsEnabled, 'boolean');
});

test('deep25440 H2: web-push-auth is 501 unsupported', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleUpdateDeviceWebPushAuth(
    f.req({}, '/api/devices/identifier/dev-a/web-push-auth'), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 501);
  const body = await res.json() as any;
  assert.match(body.message, /not supported/);
});

test('deep25440 H3: malformed revocation body still revokes and clears cookies', async (ctx) => {
  const f = await fixture(ctx);
  const refresh = await f.auth.generateRefreshToken(f.user, null, 'web');
  assert.equal(
    await f.storage.saveTrustedTwoFactorDeviceToken('web-trust-a', OWNER, 'dev-a', undefined, true),
    true);
  const res = await handleRevocation(f.req('{malformed-json', '/identity/connect/revocation', {
    'X-NodeWarden-Web-Session': '1',
    Cookie: `nodewarden_web_refresh=${encodeURIComponent(refresh)}; __Secure-bitkey_2fa=web-trust-a`,
  }), f.env);
  assert.equal(res.status, 200, 'RFC 7009 answer unchanged');
  assert.equal(await f.storage.getRefreshTokenRecord(refresh), null, 'cookie refresh token revoked');
  assert.equal(f.trustedCount('dev-a'), 0, 'cookie trust token revoked');
  assert.ok(clearedCookie(res, 'nodewarden_web_refresh'), 'refresh cookie cleared');
  assert.ok(clearedCookie(res, '__Secure-bitkey_2fa'), 'trust cookie cleared');
});

test('deep25440 H4: handwritten error JSON carries message', async (ctx) => {
  const f = await fixture(ctx);

  // router: public rate-limit gate without a client IP.
  const routerRes = await handleRequest(
    new Request('https://vault.test/api/web-bootstrap'), f.env);
  assert.equal(routerRes.status, 403);
  assert.equal((await routerRes.json() as any).message, 'Client IP is required');

  // router-public: cross-origin password-hint write.
  const publicRes = await handlePublicRoute(
    f.req({ email: f.user.email }, '/api/accounts/password-hint', { Origin: 'https://evil.test' }),
    f.env, '/api/accounts/password-hint', 'POST', async () => null);
  assert.ok(publicRes);
  assert.equal(publicRes.status, 403);
  assert.equal((await publicRes.json() as any).message, 'Forbidden origin');

  // accounts password-hint: second call inside a minute is the 429.
  const hint = () => handleGetPasswordHint(
    f.req({ email: f.user.email }, '/api/accounts/password-hint'), f.env);
  assert.equal((await hint()).status, 200);
  const limited = await hint();
  assert.equal(limited.status, 429);
  assert.ok(limited.headers.get('Retry-After'), 'Retry-After retained');
  const limitedBody = await limited.json() as any;
  assert.equal(limitedBody.message, limitedBody.error_description);

  // sends-public: unknown Send access grant.
  const sendGrant = await issueSendAccessToken(f.env, 'missing-send');
  assert.ok('error' in sendGrant);
  if ('error' in sendGrant) {
    assert.equal(sendGrant.error.status, 400);
    const sendBody = await sendGrant.error.json() as any;
    assert.equal(sendBody.message, SEND_INACCESSIBLE_MSG);
    assert.equal(sendBody.message, sendBody.error_description);
  }

  // sends-shared locked response used by the public grant path.
  const locked = sendPasswordLockedOAuthResponse(120);
  assert.equal(locked.status, 429);
  const lockedBody = await locked.json() as any;
  assert.equal(lockedBody.message, lockedBody.error_description);
});

test('deep25440 H4: index administrator-setup error carries message', async (ctx) => {
  const f = await fixture(ctx, false);
  // deep49440 H5: /api/config is a pre-setup probe now (200);
  // a non-probe path still gets the unified 403 setup shape.
  const res = await worker.fetch(
    new Request('https://vault.test/api/sync', {
      headers: { 'CF-Connecting-IP': '203.0.113.10' },
    }),
    f.env, { waitUntil() {} } as unknown as ExecutionContext);
  assert.equal(res.status, 403);
  assert.equal((await res.json() as any).message, 'Administrator setup required');
});

test('deep25440 H6: PascalCase device aliases are read', () => {
  const request = new Request('https://vault.test/identity/connect/token', { method: 'POST' });
  const pascal = readAuthRequestDeviceInfo({
    DeviceIdentifier: 'dev-pascal', DeviceName: 'Pascal Phone', DeviceType: '1',
  }, request);
  assert.deepEqual(pascal, {
    deviceIdentifier: 'dev-pascal', deviceName: 'Pascal Phone', deviceType: 1,
  });

  // Existing precedence is unchanged; a blank camel alias does not
  // shadow the Pascal spelling, and numeric type 0 is a real value.
  const mixed = readAuthRequestDeviceInfo({
    deviceIdentifier: '', DeviceIdentifier: 'dev-fallback',
    deviceName: 'Camel Name', DeviceName: 'Pascal Name',
    DeviceType: 0,
  } as never, request);
  assert.deepEqual(mixed, {
    deviceIdentifier: 'dev-fallback', deviceName: 'Camel Name', deviceType: 0,
  });
});
