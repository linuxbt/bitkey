// Regression tests for the security fixes from the December 2026 audit.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import {
  handleChangePassword,
  handleDisableTwoFactorProvider,
  handleGetPasswordHint,
  handleRegister,
} from '../src/handlers/accounts';
import { handleAdminSetUserStatus } from '../src/handlers/admin';
import { handleGetAuthRequestResponse } from '../src/handlers/auth-requests';
import { checkClientCredentialsParam, handleToken } from '../src/handlers/identity';
import { handleNotificationsHub } from '../src/handlers/notifications';
import { handleRequest } from '../src/router';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { AuthRequestRecord, Env, User } from '../src/types';
import { sanitizeDownloadContentType } from '../src/utils/content-type';
import { applyCors } from '../src/utils/response';
import { getCreatorIdentifier } from '../src/handlers/sends-shared';
import { getConfiguredWebAuthnAllowedOrigins, isAllowedWebAuthnOrigin } from '../src/utils/origins';
import type { Send } from '../src/types';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';

const localeUtils = createRequire(import.meta.url)('./i18n-utils.cjs') as {
  localeFiles: Array<[string, string, string, string]>;
  readLocale: (fileName: string, variableName: string) => unknown;
  writeLocale: (fileName: string, variableName: string, table: unknown, header: string) => void;
};

const JWT_SECRET = 'security-fixes-test-secret-with-32-plus-chars';

function baseUser(overrides: Partial<User> = {}): User {
  return {
    id: 'owner',
    email: 'owner@example.test',
    name: 'Owner',
    masterPasswordHint: 'my dog name + birth year',
    masterPasswordHash: 'stored-verifier',
    key: '2.aaa|bbb|ccc',
    privateKey: '2.aaa|bbb|ccc',
    publicKey: 'pub',
    kdfType: 0,
    kdfIterations: 600000,
    securityStamp: 'stamp-before',
    role: 'user',
    status: 'active',
    verifyDevices: false,
    totpSecret: 'JBSWY3DPEHPK3PXP',
    totpRecoveryCode: null,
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

function mockAudit(ctx: test.TestContext): void {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
}

test('password hint responses do not disclose account existence or hints', async (ctx) => {
  mockAudit(ctx);
  ctx.mock.method(RateLimitService.prototype, 'consumeStrictBudgetWithWindow', async () => ({ allowed: true, remaining: 1 }));
  let existing = true;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => existing ? baseUser() : null);
  const makeRequest = () => new Request('https://vault.example.test/api/accounts/password-hint', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.7' },
    body: JSON.stringify({ email: 'owner@example.test' }),
  });

  const disabled = await handleGetPasswordHint(makeRequest(), { JWT_SECRET } as unknown as Env);
  assert.equal(disabled.status, 200);
  const expected = { object: 'passwordHint', hasHint: false, masterPasswordHint: null };
  assert.deepEqual(await disabled.json(), expected);
  existing = false;
  const missing = await handleGetPasswordHint(makeRequest(), { JWT_SECRET } as unknown as Env);
  assert.equal(missing.status, 200);
  assert.deepEqual(await missing.json(), expected);
});

test('changing the master password revokes remembered 2FA devices', async (ctx) => {
  mockAudit(ctx);
  const user = baseUser({ kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 2);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => '$s2$new');

  const response = await handleChangePassword(new Request('https://vault.example.test/api/accounts/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'old', newMasterPasswordHash: 'new',
        key: `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}` }),
  }), { JWT_SECRET } as unknown as Env, user.id);
  assert.equal(response.status, 200);
  assert.equal(revoke.mock.callCount(), 1);
  assert.deepEqual(revoke.mock.calls[0].arguments, [user.id]);
});

test('disabling a 2FA provider revokes remembered 2FA devices', async (ctx) => {
  mockAudit(ctx);
  const user = baseUser();
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const response = await handleDisableTwoFactorProvider(new Request('https://vault.example.test/api/two-factor/disable', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 0, masterPasswordHash: 'current' }),
  }), { JWT_SECRET } as unknown as Env, user.id);
  assert.equal(response.status, 200);
  assert.equal(user.totpSecret, null);
  assert.equal(revoke.mock.callCount(), 1);
});

test('banning a user rotates the security stamp and revokes remembered devices', async (ctx) => {
  mockAudit(ctx);
  const admin = baseUser({ id: 'admin', role: 'admin', email: 'admin@example.test' });
  const target = baseUser({ id: 'target', email: 'target@example.test' });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => target);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const response = await handleAdminSetUserStatus(new Request('https://vault.example.test/api/admin/users/target/status', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: 'banned', masterPasswordHash: 'admin-verifier' }),
  }), { JWT_SECRET, DB: { prepare: () => ({ bind: () => ({ first: async () => null }) }) },
    NOTIFICATIONS_HUB: { idFromName: () => 'target', get: () => ({ fetch: async () => new Response() }) } } as unknown as Env, admin, target.id);
  assert.equal(response.status, 200);
  assert.equal(target.status, 'banned');
  assert.notEqual(target.securityStamp, 'stamp-before');
  assert.equal(revoke.mock.callCount(), 1);
});

test('malformed token requests are rejected with 400 instead of crashing', async () => {
  assert.equal(checkClientCredentialsParam(undefined, 'secret', 'api'), false);
  assert.equal(checkClientCredentialsParam('user.', 'secret', 'api'), false);
  assert.equal(checkClientCredentialsParam('user.abc', undefined, 'api'), false);
  assert.equal(checkClientCredentialsParam('user.abc', 'secret', 'api'), true);

  for (const body of ['null', '[]', '42', '"text"']) {
    const response = await handleToken(new Request('https://vault.example.test/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.7' },
      body,
    }), { JWT_SECRET, DB: {} } as unknown as Env);
    assert.equal(response.status, 400);
  }
});

test('token issuance still rejects plaintext HTTP', async () => {
  const response = await handleToken(new Request('http://vault.example.test/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: 'owner@example.test', password: 'test' }),
  }), { JWT_SECRET } as Env);
  assert.equal(response.status, 403);
  assert.equal((await response.json() as { error: string }).error, 'https_required');
});

test('Send access never reveals the creator email even when hideEmail is false', async (ctx) => {
  const lookup = ctx.mock.method(StorageService.prototype, 'getUserById', async () => baseUser());
  for (const hideEmail of [true, false]) {
    assert.equal(await getCreatorIdentifier(new StorageService({} as D1Database), { userId: 'owner', hideEmail } as Send), null);
  }
  assert.equal(lookup.mock.callCount(), 0);
});

test('configured WebAuthn origins reject local addresses while preserving official clients', () => {
  for (const origin of ['http://vault.example.test', 'https://127.0.0.1', 'https://[::1]', 'https://10.0.0.1', 'https://vault.local', 'https://127.0.0.1.nip.io']) {
    assert.equal(isAllowedWebAuthnOrigin(origin), false, origin);
  }
  const origins = getConfiguredWebAuthnAllowedOrigins({ WEBAUTHN_ALLOWED_ORIGINS: 'https://127.0.0.1,https://vault.example.test' });
  assert.equal(origins.some((origin) => origin === 'https://127.0.0.1'), false);
  assert.equal(origins.some((origin) => origin === 'https://vault.example.test'), true);
  assert.equal(origins.includes('bw-desktop-file://bundle'), true);
  assert.equal(origins.includes('chrome-extension://nngceckbapebfimnlniiiahkandclblb'), true);
});

test('registration rejects malformed email addresses before creating an account', async () => {
  for (const email of ['@example.com', 'owner@example', 'owner name@example.com', 'owner@@example.com']) {
    const response = await handleRegister(new Request('https://vault.example.test/api/accounts/register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, masterPasswordHash: 'test', key: 'test' }),
    }), { JWT_SECRET } as Env);
    assert.equal(response.status, 400, email);
    assert.match(await response.text(), /Invalid email address/);
  }
  const response = await handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: `${'a'.repeat(100_000)}!`, masterPasswordHash: 'test', key: 'test' }),
  }), { JWT_SECRET } as Env);
  assert.equal(response.status, 400);
});

test('domain normalization preserves wildcard and boundary-dot behavior', () => {
  assert.equal(normalizeEquivalentDomain('***.example.com'), 'example.com');
  assert.equal(normalizeEquivalentDomain('...example.com...'), 'example.com');
  assert.equal(normalizeEquivalentDomain('...example..com...'), '');
});

test('auth request responses require the exact access code', async (ctx) => {
  const record = {
    id: '11111111-1111-4111-8111-111111111111',
    userId: 'owner',
    accessCode: await (await import('../src/utils/api-key')).hashApiKey('correct-access-code'),
    creationDate: new Date().toISOString(),
    requestDeviceType: 9,
  } as AuthRequestRecord;
  ctx.mock.method(StorageService.prototype, 'getAuthRequestById', async () => record);
  const env = { JWT_SECRET } as unknown as Env;
  const get = (code: string | null) => handleGetAuthRequestResponse(
    new Request(`https://vault.example.test/api/auth-requests/${record.id}/response${code === null ? '' : `?code=${encodeURIComponent(code)}`}`),
    env,
    record.id
  );
  assert.equal((await get(null)).status, 404);
  assert.equal((await get('')).status, 404);
  assert.equal((await get('correct-access-codX')).status, 404);
  assert.equal((await get('correct-access-code')).status, 200);
});

test('download content types never become active documents', () => {
  assert.equal(sanitizeDownloadContentType('text/html; charset=utf-8'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('application/vnd.evil+xml'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('text/xsl'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('not a media type'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('image/png'), 'image/png');
  assert.equal(sanitizeDownloadContentType(null), 'application/octet-stream');
});

test('HSTS is sent on HTTPS responses only', () => {
  const env = {} as Env;
  const https = applyCors(new Request('https://vault.example.test/api/version'), new Response('{}'), env);
  assert.equal(https.headers.get('Strict-Transport-Security'), 'max-age=31536000');
  const http = applyCors(new Request('http://localhost:8787/api/version'), new Response('{}'), env);
  assert.equal(http.headers.get('Strict-Transport-Security'), null);
});

test('notification hub ignores client-supplied internal routing parameters', async (ctx) => {
  ctx.mock.method(AuthService.prototype, 'verifyAccessToken', async () => ({ sub: 'owner' }));
  let forwarded: URL | null = null;
  const env = {
    JWT_SECRET,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (request: Request) => {
          forwarded = new URL(request.url);
          return new Response(null, { status: 204 });
        },
      }),
    },
  } as unknown as Env;
  await handleNotificationsHub(new Request(
    'https://vault.example.test/notifications/hub?nw_uid=victim&nw_did=victim-device&nw_auth_request_id=x',
    { headers: { Upgrade: 'websocket', Authorization: 'Bearer token' } }
  ), env);
  assert.ok(forwarded);
  const url = forwarded as URL;
  assert.equal(url.searchParams.get('nw_uid'), 'owner');
  assert.equal(url.searchParams.has('nw_did'), false);
  assert.equal(url.searchParams.has('nw_auth_request_id'), false);
});

test('router drops a client-supplied acting-device header', async (ctx) => {
  const user = baseUser();
  ctx.mock.method(AuthService.prototype, 'verifyAccessTokenWithUser', async () => ({ payload: { sub: user.id, sstamp: user.securityStamp }, user }));
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => ({ allowed: true, remaining: 100 }));
  const authRequest = {
    id: '22222222-2222-4222-8222-222222222222',
    userId: user.id,
    type: 0,
    requestDeviceIdentifier: 'requesting-device',
    approved: null,
    responseDate: null,
    authenticationDate: null,
    creationDate: new Date().toISOString(),
  } as unknown as AuthRequestRecord;
  ctx.mock.method(StorageService.prototype, 'getAuthRequestByIdForUser', async () => authRequest);
  ctx.mock.method(StorageService.prototype, 'listPendingAuthRequestsByUserId', async () => [authRequest]);
  const update = ctx.mock.method(StorageService.prototype, 'updateAuthRequestResponse', async () => true);

  const response = await handleRequest(new Request(`https://vault.example.test/api/auth-requests/${authRequest.id}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token',
      'X-NodeWarden-Acting-Device-Id': 'spoofed-device',
    },
    body: JSON.stringify({ requestApproved: false }),
  }), { JWT_SECRET } as unknown as Env);
  assert.equal(response.status, 200);
  assert.equal(update.mock.callCount(), 1);
  const responseDevice = (update.mock.calls[0].arguments[2] as { responseDeviceIdentifier: string }).responseDeviceIdentifier;
  assert.notEqual(responseDevice, 'spoofed-device');
});

test('locale file helpers accept configured paths and reject traversal names', () => {
  for (const [, fileName, variableName] of localeUtils.localeFiles) {
    assert.ok(localeUtils.readLocale(fileName, variableName));
  }
  assert.throws(() => localeUtils.readLocale('../package.json', 'x'), /Unsupported locale file/);
  assert.throws(() => localeUtils.writeLocale('../package.json', 'x', {}, 'header'), /Unsupported locale file/);
});
