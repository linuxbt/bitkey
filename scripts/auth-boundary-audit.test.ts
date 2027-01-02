import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { RateLimitService, getClientIdentifier } from '../src/services/ratelimit';
import { LIMITS } from '../src/config/limits';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { handleToken } from '../src/handlers/identity';
import { handleRequest } from '../src/router';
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
    const stmt: any = { sql,
      bind(...args: any[]) { values = args; return stmt; },
      async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      async run() {
        if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, results, meta: { changes: results.length } };
        }
        return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
      },
    };
    return stmt;
  },
  _batchQueue: Promise.resolve(),
  async batch(statements: any[]) {
    const runBatch = async () => {
    sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) {
        // D1 batch returns rows for SELECTs; mirror that.
        results.push(/^\s*SELECT\b/i.test(statement.sql ?? '')
          ? await statement.all() : await statement.run());
      }
      sqlite.exec('COMMIT');
      return results;
    } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    };
    const queued = this._batchQueue.then(runBatch, runBatch);
    this._batchQueue = queued.catch(() => undefined);
    return queued;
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
  assert.deepEqual(missing, { kdf: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
    kdfSettings: { kdfType: 1, iterations: 6, memory: 256, parallelism: 4 }, salt: null,
    KdfSettings: { KdfType: 1, Iterations: 6, Memory: 256, Parallelism: 4 }, Salt: email });
  assert.ok(query.mock.calls.every(call => !/\busers\b/i.test(String(call.arguments[0]))));
});

test('anonymous device checks never disclose an email association and owners can still list devices', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  const env = { DB: db, JWT_SECRET: 's'.repeat(40) } as Env;
  const email = 'owner@example.test';
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at)
    VALUES('owner','owner@example.test','hash','key',1,6,256,4,'stamp','now','now')`);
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

test('login approval auth requests are deleted and always refused', async () => {
  const create = await handleCreateAuthRequest(new Request('https://vault.test/api/auth-requests', {
    method: 'POST', body: JSON.stringify({ email: 'owner@example.test', publicKey: 'public', accessCode: 'code', deviceIdentifier: 'device' }),
  }), {} as Env);
  assert.equal(create.status, 403);
  const response = await handleGetAuthRequestResponse(
    new Request('https://vault.test/api/auth-requests/request/response?code=exact-secret'), {} as Env, 'request');
  assert.equal(response.status, 403);
});

test('concurrent account-budget reservations cannot burst past the hourly cap', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const limiter = new RateLimitService(db);
  const max = LIMITS.rateLimit.accountLoginMaxAttemptsPerHour;
  const results = await Promise.all(Array.from({ length: max + 20 }, () => limiter.reserveAccountLoginAttempt('account:burst')));
  assert.equal(results.filter(r => r.allowed).length, max);
  assert.equal(results.filter(r => !r.allowed).length, 20);
  // Success refunds exactly one slot, reopening exactly one reservation.
  await limiter.refundAccountLoginAttempt('account:burst');
  assert.equal((await limiter.reserveAccountLoginAttempt('account:burst')).allowed, true);
  assert.equal((await limiter.reserveAccountLoginAttempt('account:burst')).allowed, false);
  // A different account keeps its own budget.
  assert.equal((await limiter.reserveAccountLoginAttempt('account:other')).allowed, true);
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

test('approved login request redemption no longer issues tokens', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const user = { id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'stamp',
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 } as User;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
    user, twoFactorCredentials: [], device: null, deviceCount: 0,
  }));
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(AuthService.prototype, 'performDummyPasswordWork', async () => {});
  const access = ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
  const submit = () => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: user.email, password: 'access-code', authRequest: 'request-1' }),
  }), { DB: db } as Env);
  const responses = await Promise.all([submit(), submit()]);
  assert.deepEqual(responses.map(response => response.status).sort(), [400, 400]);
  assert.equal(access.mock.callCount(), 0);
});

test('ordinary YubiKey login cannot bootstrap global validation credentials', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  const publicId = 'cccccccccccc';
  const user = { id: 'yubikey-owner', email: 'yubikey@example.test', role: 'user', status: 'active', yubikeyKey1: publicId,
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 } as User;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
  ctx.mock.method(StorageService.prototype, 'getLoginLookup', async () => ({
    user, twoFactorCredentials: [], device: null, deviceCount: 0,
  }));
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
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

test('equivalent domain write requires master password proof', async ctx => {
  const { sqlite, db } = database(); ctx.after(() => sqlite.close());
  await ensureStorageSchema(db);
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at)
    VALUES('domain-owner','d@example.test','stored','key',1,6,256,4,'stamp','now','now')`);
  const { handleUpdateDomains } = await import('../src/handlers/domains');
  const user = { id: 'domain-owner', email: 'd@example.test', status: 'active', masterPasswordHash: 'stored' } as User;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getUserDomainSettings', async () => ({
    equivalentDomains: [], customEquivalentDomains: [], excludedGlobalEquivalentDomains: [],
  }));
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => new Date().toISOString());
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'good-hash');
  const env = { DB: db } as Env;
  const put = (body: unknown) => handleUpdateDomains(new Request('https://vault.test/api/settings/domains', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  }), env, user.id);
  assert.equal((await put({ equivalentDomains: [['youtube.com', 'attacker.com']] })).status, 400);
  assert.equal((await put({ equivalentDomains: [['a.com', 'b.com']], masterPasswordHash: 'bad' })).status, 400);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM domain_settings').get() as any).n, 0);
  assert.equal((await put({ equivalentDomains: [['a.com', 'b.com']], masterPasswordHash: 'good-hash' })).status, 200);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM domain_settings').get() as any).n, 1);
});

test('chunked multipart body is cut off at the limit without full buffering', async () => {
  const { enforceMultipartBodyLimit } = await import('../src/utils/direct-upload');
  let pulled = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulled += 1;
      if (pulled > 100) { controller.close(); return; }
      controller.enqueue(new Uint8Array(1024));
    },
  });
  const request = new Request('https://vault.test/upload', {
    method: 'POST', headers: { 'Content-Type': 'multipart/form-data; boundary=x' }, body: stream,
    // @ts-expect-error Node fetch streaming body requires duplex
    duplex: 'half',
  });
  const result = await enforceMultipartBodyLimit(request, 4096);
  assert.equal(result, 'too-large');
  assert.ok(pulled < 50, `pulled ${pulled} chunks before cutoff`);
});
