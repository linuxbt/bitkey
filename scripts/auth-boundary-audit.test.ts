import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { RateLimitService, getClientIdentifier } from '../src/services/ratelimit';
import { LIMITS } from '../src/config/limits';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { handleToken } from '../src/handlers/identity';
import { handleRequest } from '../src/router';
import { markAuthRequestAuthenticated } from '../src/services/storage-auth-request-repo';
import { hashApiKey } from '../src/utils/api-key';
import { createAuthRequest, getAuthRequestById } from '../src/services/storage-auth-request-repo';
import { handleCreateAuthRequest, handleGetAuthRequestResponse } from '../src/handlers/auth-requests';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

function database() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT)');
  const db: any = { prepare(sql: string) {
    let values: any[] = [];
    const stmt = {
      bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() { return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
    };
    return stmt;
  } };
  return { sqlite, db };
}

test('both prelogin routes return the same public KDF without reading account data', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  const env = { DB: db, JWT_SECRET: 's'.repeat(40) } as Env;
  const query = ctx.mock.method(db, 'prepare');
  const email = 'owner@example.test';
  const probe = async (path: string) => {
    const response = await handleRequest(new Request('https://vault.test' + path, {
      method: 'POST', headers: { 'CF-Connecting-IP': '203.0.113.7' }, body: JSON.stringify({ email }),
    }), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
    return response.json();
  };
  const missing = await probe('/identity/accounts/prelogin');
  sqlite.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at)
    VALUES('owner',?,'hash','key',1,7,64,4,'stamp','now','now')`).run(email);
  for (const path of ['/identity/accounts/prelogin', '/identity/accounts/prelogin/password']) {
    assert.deepEqual(await probe(path), missing);
  }
  assert.deepEqual(missing, { kdf: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4,
    kdfSettings: { kdfType: 1, iterations: 6, memory: 32, parallelism: 4 }, salt: null,
    KdfSettings: { KdfType: 1, Iterations: 6, Memory: 32, Parallelism: 4 }, Salt: email });
  assert.ok(query.mock.calls.every(call => !/\busers\b/i.test(String(call.arguments[0]))));
});

test('anonymous device checks never disclose an email association and owners can still list devices', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  const env = { DB: db, JWT_SECRET: 's'.repeat(40) } as Env;
  const email = 'owner@example.test';
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at)
    VALUES('owner','owner@example.test','hash','key',1,6,32,4,'stamp','now','now')`);
  const storage = new StorageService(db);
  await storage.upsertDevice('owner', 'known', 'Client', 14);
  const query = ctx.mock.method(db, 'prepare');
  const headers = { 'CF-Connecting-IP': '203.0.113.1' };
  const anonymous = await handleRequest(new Request('https://vault.test/api/devices', { headers }), env);
  assert.equal(anonymous.status, 401);
  const unauthorized = await anonymous.text();
  for (const [address, device] of [[email, 'known'], [Buffer.from(email).toString('base64url'), 'known'],
    [email, 'unknown'], ['other@example.test', 'known'], ['', '']]) {
    const response = await handleRequest(new Request('https://vault.test/api/devices/knowndevice', {
      headers: { ...headers, 'X-Request-Email': address, 'X-Device-Identifier': device },
    }), env);
    assert.equal(response.status, 401);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
    assert.equal(await response.text(), unauthorized);
  }
  assert.equal(query.mock.callCount(), 0);
  const token = await new AuthService(env).generateAccessToken((await storage.getUser(email))!);
  const devices = await handleRequest(new Request('https://vault.test/api/devices', {
    headers: { ...headers, Authorization: `Bearer ${token}` },
  }), env);
  assert.equal(devices.status, 200);
  const { data } = await devices.json() as { data: { identifier: string }[] };
  assert.deepEqual(data.map(device => device.identifier), ['known']);
});

test('auth-request access codes are hashed at rest and only the exact code opens a response', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('owner','owner@example.test','hash','key',0,600000,'stamp','now','now')").run();
  await createAuthRequest(db, { id: 'request', userId: 'owner', type: 0, organizationId: null,
    requestDeviceIdentifier: 'device', requestDeviceType: 14, requestIpAddress: null, requestCountryName: null,
    responseDeviceIdentifier: null, accessCode: 'exact-secret', publicKey: 'public', key: null,
    masterPasswordHash: null, approved: null, creationDate: new Date().toISOString(), responseDate: null, authenticationDate: null });
  const raw = sqlite.prepare('SELECT access_code FROM auth_requests').get()!.access_code;
  assert.match(String(raw), /^sha256:/);
  ctx.mock.method(StorageService.prototype, 'getAuthRequestById', (id: string) => getAuthRequestById(db, id));
  for (const code of ['', 'wrong', 'exact-secret', String(raw)]) {
    const response = await handleGetAuthRequestResponse(new Request('https://vault.test/api/auth-requests/request/response?code=' + encodeURIComponent(code)), { DB: db } as Env, 'request');
    assert.equal(response.status, code === 'exact-secret' ? 200 : 404);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
  }
});

test('auth-request harassment budget follows the email across IP, device and minute changes', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  let now = 1800000000000;
  ctx.mock.method(Date, 'now', () => now);
  ctx.mock.method(StorageService.prototype, 'getUser', async () => ({ id: 'owner', status: 'active' }) as User);
  ctx.mock.method(StorageService.prototype, 'getDevice', async () => ({ userId: 'owner' }) as never);
  ctx.mock.method(StorageService.prototype, 'pruneExpiredAuthRequests', async () => 0);
  const save = ctx.mock.method(StorageService.prototype, 'createAuthRequest', async () => {});
  const env = { DB: db, NOTIFICATIONS_HUB: { idFromName: () => 'notification', get: () => ({ fetch: async () => new Response() }) } } as unknown as Env;
  const submit = (index: number) => handleCreateAuthRequest(new Request('https://vault.test/api/auth-requests', {
    method: 'POST', headers: { 'CF-Connecting-IP': `203.0.113.${index + 1}` },
    body: JSON.stringify({ email: 'owner@example.test', publicKey: 'public', accessCode: 'code', deviceIdentifier: 'device-' + index }),
  }), env);
  for (let index = 0; index < 5; index++) assert.equal((await submit(index)).status, 200);
  now += 60000;
  assert.equal((await submit(5)).status, 429);
  assert.equal(save.mock.callCount(), 5);
  now += 600000;
  assert.equal((await submit(6)).status, 200);
});

test('anonymous approval requests suppress duplicate notifications and share a global budget', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  let now = 1800000000000;
  ctx.mock.method(Date, 'now', () => now);
  ctx.mock.method(StorageService.prototype, 'getUser', async () => ({ id: 'owner', status: 'active' }) as User);
  ctx.mock.method(StorageService.prototype, 'getDevice', async (_userId: string, deviceIdentifier: string) => (deviceIdentifier === 'same' ? ({ userId: 'owner', deviceIdentifier }) as never : null));
  ctx.mock.method(StorageService.prototype, 'pruneExpiredAuthRequests', async () => 0);
  const save = ctx.mock.method(StorageService.prototype, 'createAuthRequest', async () => {});
  const warn = ctx.mock.method(console, 'warn', () => {});
  const notify = ctx.mock.fn(async () => new Response());
  const env = { DB: db, NOTIFICATIONS_HUB: { idFromName: () => 'notification', get: () => ({ fetch: notify }) } } as unknown as Env;
  const submit = (index: number, device = 'same') => handleCreateAuthRequest(new Request('https://vault.test/api/auth-requests', {
    method: 'POST', headers: { 'CF-Connecting-IP': `203.0.113.${index}` },
    body: JSON.stringify({ email: 'owner@example.test', publicKey: 'public', accessCode: 'code', deviceIdentifier: device }),
  }), env);
  const responses = await Promise.all([submit(1), submit(2)]);
  assert.deepEqual(responses.map(r => r.status).sort(), [200, 429]);
  assert.equal(save.mock.callCount(), 1);
  assert.equal(notify.mock.callCount(), 1);
  now += 60000;
  const max = LIMITS.rateLimit.authRequestGlobalPerMinute;
  await new RateLimitService(db).consumeStrictBudgetWithWindow('auth-request:global', max, 60, max - 1);
  assert.equal((await submit(3)).status, 200);
  // Unknown devices are silently ignored (200) and never consume the global budget.
  assert.equal((await submit(4, 'other')).status, 200);
  assert.equal(save.mock.callCount(), 2);
  assert.equal(warn.mock.callCount(), 1);
  assert.doesNotMatch(JSON.stringify(warn.mock.calls[0].arguments), /owner|example.test/);
});

test('concurrent login checks reserve the verification budget before failures are recorded', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const limiter = new RateLimitService(db);
  const results = await Promise.all(Array.from({ length: 40 }, () => limiter.checkLoginAttempt('account-ip')));
  assert.equal(results.filter(result => result.allowed).length, 10);
  assert.equal(results.filter(result => !result.allowed).length, 30);
  assert.equal((await limiter.checkLoginAttempt('other-account-ip')).allowed, true);
});

test('proxy headers and a forged Host cannot select the production rate limit identity', () => {
  const request = (headers: HeadersInit, url = 'https://vault.example.test') => new Request(url, { headers });
  assert.equal(getClientIdentifier(request({ 'X-Real-IP': '1.2.3.4', 'X-Forwarded-For': '5.6.7.8', Host: 'localhost' })), null);
  assert.equal(getClientIdentifier(request({ 'CF-Connecting-IP': '203.0.113.4', 'X-Real-IP': '1.2.3.4' })), 'ip4:203.0.113.4');
  assert.equal(getClientIdentifier(request({}, 'http://[::1]:8787')), 'ip4:127.0.0.1');
  assert.equal(getClientIdentifier(request({}, 'http://localhost:8787')), 'ip4:127.0.0.1');
});

test('successful verifications refund reservations without clearing concurrent attempts', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const limiter = new RateLimitService(db);
  for (let i = 0; i < 30; i++) {
    const attempt = await limiter.checkLoginAttempt('successful-login');
    assert.equal(attempt.allowed, true);
    await limiter.clearLoginAttempts('successful-login', attempt.reservationKey);
  }
  const outstanding = await Promise.all(Array.from({ length: 10 }, () => limiter.checkLoginAttempt('successful-login')));
  assert.ok(outstanding.every(result => result.allowed));
  await limiter.clearLoginAttempts('successful-login', outstanding[0].reservationKey);
  assert.equal((await limiter.checkLoginAttempt('successful-login')).allowed, true);
  assert.equal((await limiter.checkLoginAttempt('successful-login')).allowed, false);
});

test('only one concurrent approved login request redemption issues tokens', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  sqlite.exec("CREATE TABLE auth_requests(id TEXT PRIMARY KEY, authentication_date TEXT); INSERT INTO auth_requests VALUES('request-1', NULL)");
  const user = { id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'stamp',
    kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 } as User;
  const accessCode = await hashApiKey('access-code');
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'getAuthRequestByIdForUser', async () => ({
    id: 'request-1', userId: user.id, type: 0, approved: true, responseDate: new Date().toISOString(),
    creationDate: new Date().toISOString(), authenticationDate: null, key: '2.a|b|c', accessCode,
  }));
  ctx.mock.method(StorageService.prototype, 'markAuthRequestAuthenticated', async (id: string) => markAuthRequestAuthenticated(db, id));
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => 0);
  ctx.mock.method(AuthService.prototype, 'performDummyPasswordWork', async () => {});
  const access = ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
  const refresh = ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh-token');
  const submit = () => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: user.email, password: 'access-code', authRequest: 'request-1' }),
  }), { DB: db } as Env);
  const responses = await Promise.all([submit(), submit()]);
  assert.deepEqual(responses.map(response => response.status).sort(), [200, 400]);
  assert.equal(access.mock.callCount(), 1);
  assert.equal(refresh.mock.callCount(), 1);
});

test('ordinary YubiKey login cannot bootstrap global validation credentials', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const publicId = 'cccccccccccc';
  const user = { id: 'yubikey-owner', email: 'yubikey@example.test', role: 'user', status: 'active', yubikeyKey1: publicId,
    kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 } as User;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const fetch = ctx.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected credential initialization'); });
  const response = await handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: user.email, password: 'client-hash',
      twoFactorProvider: '3', twoFactorToken: publicId + 'c'.repeat(32) }),
  }), { DB: db } as Env);
  assert.equal(response.status, 400);
  assert.equal(fetch.mock.callCount(), 0);
});
