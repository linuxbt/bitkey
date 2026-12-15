import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { issueSetupKey } from './admin-setup.cjs';
import worker from '../src/index';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { UserWriteConflictError } from '../src/services/storage-user-repo';
import { AuthService } from '../src/services/auth';
import { handleRequest } from '../src/router';
import { handleAdminSetUserStatus } from '../src/handlers/admin';
import { handleRegister } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { LIMITS } from '../src/config/limits';
import { enforceInstanceDailyLimit } from '../src/services/ratelimit';
import type { Env, User } from '../src/types';

async function fixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  let onRead: ((userId: string) => void) | undefined;
  const writes: string[] = [];
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          const result = sqlite.prepare(sql).run(...values);
          if (sql.startsWith('UPDATE users')) writes.push(sql);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
        async first() {
          const row = sqlite.prepare(sql).get(...values) ?? null;
          if (sql.startsWith('SELECT id, email') && sql.includes('FROM users WHERE id')) onRead?.(String(values[0]));
          return row;
        },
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
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const env = { DB: db, JWT_SECRET: 'user-write-race-regression-secret-longer-than-32-chars', ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 31).toString('base64') } as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  env.NOTIFICATIONS_HUB = { idFromName: (id: string) => id, get: () => ({ fetch: async () => new Response() }) } as unknown as DurableObjectNamespace;
  const auth = new AuthService(env);
  const user: User = {
    id: crypto.randomUUID(), email: 'race@example.test', name: 'Race test', masterPasswordHint: null,
    masterPasswordHash: await auth.hashPasswordServer('test-client-hash'), key: '2.a|b|c',
    privateKey: null, publicKey: null, kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4, securityStamp: crypto.randomUUID(),
    role: 'user', status: 'active', verifyDevices: false, totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null, yubikeyKey5: null,
    yubikeyNfc: false, apiKey: null, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  };
  await storage.createUser(user);
  const token = await auth.generateAccessToken(user);

  async function pauseProfile() {
    // The router reads the user for authorization; the second read is the handler's snapshot.
    let reads = 0;
    let releaseRead!: () => void;
    const read = new Promise<void>(resolve => { releaseRead = resolve; });
    onRead = id => { if (id === user.id && ++reads === 2) releaseRead(); };
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start(value) { controller = value; } });
    const payload = new TextEncoder().encode(JSON.stringify({ masterPasswordHint: 'new hint' }));
    const request = new Request('https://vault.example.test/api/accounts/profile', {
      method: 'PUT', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', 'Content-Length': String(payload.byteLength) },
      body, duplex: 'half',
    } as RequestInit);
    const response = handleRequest(request, env);
    await read;
    // Let the handler enter request.json() before the competing write.
    await new Promise(resolve => setImmediate(resolve));
    onRead = undefined;
    return { response, finish() {
      controller.enqueue(payload);
      controller.close();
    } };
  }
  return { sqlite, env, storage, auth, user, token, writes, pauseProfile };
}

test('the deploy script can issue a key before the first Worker request creates the schema', ctx => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.function('unixepoch', () => 1800000000);
  const setup = issueSetupKey((sql: string) => sqlite.prepare(sql).all());
  assert.match(setup, /^[0-9a-f]{64}$/);
  const row = sqlite.prepare("SELECT value FROM config WHERE key='admin_setup_v1'").get()!;
  assert.ok(!String(row.value).includes(setup));
  assert.match(JSON.parse(String(row.value)).hash, /^sha256:[0-9a-f]{64}$/);
  assert.equal(JSON.parse(String(row.value)).expires, 1800000600);
});

test('only the deployment key can initialize an empty instance and later registrations require invitations', async ctx => {
  const { env, storage, user, sqlite } = await fixture(ctx);
  const issue = () => issueSetupKey((sql: string) => sqlite.prepare(sql).all());
  assert.equal(issue(), null);
  await storage.deleteUserById(user.id);
  const requestConfig = () => worker.fetch(new Request('https://vault.example.test/api/config', {
    headers: { 'CF-Connecting-IP': '203.0.113.9' },
  }), env, { waitUntil() {} } as unknown as ExecutionContext);
  assert.equal((await requestConfig()).status, 403);
  const key = `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}`;
  const register = (email: string, adminSetupKey?: string, inviteCode?: string, kdf = {}) => handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST', body: JSON.stringify({ email, adminSetupKey, inviteCode, ...kdf, masterPasswordHash: 'client-hash',
      key, keys: { publicKey: 'public', encryptedPrivateKey: '7.ZA==' } }),
  }), env);
  assert.equal((await register(user.email)).status, 403);
  let now = Math.floor(Date.now() / 1000);
  sqlite.function('unixepoch', () => now);
  const expired = issue();
  now += 600;
  assert.equal((await register(user.email, expired)).status, 403);
  const previous = issue();
  const setup = issue();
  assert.notEqual(previous, setup);
  assert.equal((await register(user.email, previous)).status, 403);
  assert.equal((await register(user.email, crypto.randomUUID(), setup)).status, 403);
  for (const kdf of [{ kdf: 0 }, { kdfIterations: 3 }, { kdfMemory: 64 }, { kdfParallelism: 3 }]) {
    assert.equal((await register(user.email, setup, undefined, kdf)).status, 400);
  }
  assert.equal(await storage.getUserCount(), 0);
  now += 599;
  const attempts = await Promise.all([register(user.email, setup), register('other@example.test', setup)]);
  assert.equal(attempts.filter(response => response.ok).length, 1);
  assert.equal(await storage.getUserCount(), 1);
  assert.equal(await storage.getConfigValue('admin_setup_v1'), null);
  assert.equal(issue(), null);
  assert.equal((await requestConfig()).status, 200);
  const admin = (await storage.getAllUsers())[0];
  assert.equal(admin.role, 'admin');
  assert.deepEqual([admin.kdfType, admin.kdfIterations, admin.kdfMemory, admin.kdfParallelism], [1, 6, 32, 4]);
  assert.equal(await storage.isRegistered(), true);
  assert.ok(!JSON.stringify(sqlite.prepare('SELECT metadata FROM audit_logs').all()).includes(setup));
  const second = 'invited@example.test';
  assert.equal((await register(second, setup)).status, 403);
  const code = crypto.randomUUID();
  await storage.createInvite({ code, createdBy: admin.id, usedBy: null, status: 'active', expiresAt: new Date(Date.now() + 60000).toISOString(),
    createdAt: admin.createdAt, updatedAt: admin.updatedAt });
  ctx.mock.method(console, 'warn', () => {});
  assert.equal(await enforceInstanceDailyLimit(env.DB, 'registrations', LIMITS.instanceDaily.registrations), null);
  (globalThis as any).__BITKEY_ENABLE_INVITES__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_INVITES__; });
  assert.equal((await register(second, undefined, code)).status, 429);
  assert.equal((await storage.getInvite(code))?.status, 'active');
  assert.equal(await storage.getUserCount(), 1);
  sqlite.exec("DELETE FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:registrations:%'");
  assert.equal((await register(second, undefined, code)).status, 200);
  assert.equal((await storage.getUser(second))?.role, 'user');
  await storage.deleteUserById((await storage.getUser(second))!.id);
  await storage.deleteUserById(admin.id);
  assert.equal(await storage.isRegistered(), true);
  assert.equal(issue(), null);
  assert.notEqual((await register(user.email, setup)).status, 200);
});

test('authorization observes a user or device revocation written outside this Worker', async ctx => {
  const { storage, auth, user, token } = await fixture(ctx);
  const device = { identifier: 'browser', sessionStamp: crypto.randomUUID() };
  await storage.upsertDevice(user.id, device.identifier, 'Browser', 14, device.sessionStamp);
  const header = 'Bearer ' + await auth.generateAccessToken(user, device);
  assert.ok(await auth.verifyAccessToken(header));
  await storage.rotateDeviceSessionStamp(user.id, device.identifier, crypto.randomUUID());
  assert.equal(await auth.verifyAccessToken(header), null);
  assert.ok(await auth.verifyAccessToken('Bearer ' + token));
  const current = (await storage.getUserById(user.id))!;
  current.status = 'banned';
  await storage.saveUser(current);
  assert.equal(await auth.verifyAccessToken('Bearer ' + token), null);
});

test('refresh rotates once under concurrency, rejects old tokens and confines revocation to one login', async ctx => {
  const { auth, user, storage, sqlite, env } = await fixture(ctx);
  let now = Date.now();
  ctx.mock.method(Date, 'now', () => now);
  const initial = await auth.generateRefreshToken(user);
  const other = await auth.generateRefreshToken(user);
  const original = await storage.getRefreshTokenRecord(initial);
  await ensureStorageSchema(env.DB);
  const results = await Promise.all([auth.refreshAccessTokenDetailed(initial), auth.refreshAccessTokenDetailed(initial)]);
  assert.equal(results.filter(r => r.ok).length, 1);
  const winner = results.find(r => r.ok)!;
  assert.ok(winner.ok && winner.refreshToken && winner.refreshToken !== initial);
  assert.equal(await storage.refreshTokenBudgetKey(initial), await storage.refreshTokenBudgetKey(winner.refreshToken));
  assert.equal(await storage.getRefreshTokenRecord(initial), null);
  const next = await auth.refreshAccessTokenDetailed(winner.refreshToken);
  assert.ok(next.ok);
  assert.equal((await storage.getRefreshTokenRecord(next.refreshToken))?.absoluteExpiresAt, original?.absoluteExpiresAt);
  now += 15000;
  const replay = await auth.refreshAccessTokenDetailed(initial);
  assert.ok(!replay.ok && replay.reason === 'token_reused');
  assert.equal(await storage.getRefreshTokenRecord(next.refreshToken), null);
  assert.ok(await storage.getRefreshTokenRecord(other));
  assert.equal(sqlite.prepare('SELECT count(*) AS n FROM used_refresh_tokens').get()?.n, 0);
});

test('live refresh tokens survive upgrade from the previous database schema', async ctx => {
  const { auth, user, storage, env, sqlite } = await fixture(ctx);
  const legacy = await auth.generateRefreshToken(user);
  sqlite.exec('DROP TRIGGER record_refresh_rotation; DROP INDEX idx_used_refresh_tokens_family; DROP TABLE used_refresh_tokens; DROP INDEX idx_refresh_tokens_family; ALTER TABLE refresh_tokens DROP COLUMN family_id');
  await ensureStorageSchema(env.DB);
  assert.ok(await storage.getRefreshTokenRecord(legacy));
  assert.ok((await auth.refreshAccessTokenDetailed(legacy)).ok);
  assert.ok(sqlite.prepare('SELECT family_id FROM refresh_tokens').get()?.family_id);
});

test('refresh responses replace the cookie or the native client token without clearing a concurrent success', async ctx => {
  const { auth, user, env, storage } = await fixture(ctx);
  for (const web of [false, true]) {
    const initial = await auth.generateRefreshToken(user);
    const refresh = () => handleToken(new Request('https://vault.example.test/identity/connect/token', {
      method: 'POST', headers: { 'CF-Connecting-IP': '192.0.2.2', ...(web ? {
        'X-NodeWarden-Web-Session': '1', Cookie: `nodewarden_web_refresh=${encodeURIComponent(initial)}`,
      } : {}) }, body: new URLSearchParams({ grant_type: 'refresh_token', ...(web ? {} : { refresh_token: initial }) }),
    }), env);
    const response = await refresh();
    assert.equal(response.status, 200);
    const data = await response.json() as { refresh_token?: string };
    const cookie = response.headers.get('set-cookie');
    if (web) {
      assert.equal(data.refresh_token, undefined);
      assert.match(cookie!, /HttpOnly/i);
    } else assert.equal(cookie, null);
    const updated = web ? decodeURIComponent(cookie!.split(';')[0].slice('nodewarden_web_refresh='.length)) : data.refresh_token;
    assert.ok(updated && updated !== initial);
    const duplicate = await refresh();
    assert.equal(duplicate.status, 503);
    assert.equal(duplicate.headers.get('set-cookie'), null);
    assert.ok(await storage.getRefreshTokenRecord(updated));
    await storage.deleteRefreshToken(initial);
    assert.equal(await storage.getRefreshTokenRecord(updated), null);
  }
});

test('delayed profile update cannot undo an administrator ban or revive an old token', async ctx => {
  const f = await fixture(ctx);
  const admin = { ...f.user, id: crypto.randomUUID(), email: 'admin@example.test', role: 'admin' as const };
  await f.storage.createUser(admin);
  const pending = await f.pauseProfile();
  const ban = await handleAdminSetUserStatus(new Request('https://vault.example.test/api/admin/users/' + f.user.id + '/status', {
    method: 'PUT', body: JSON.stringify({ status: 'banned', masterPasswordHash: 'test-client-hash' }),
  }), f.env, admin, f.user.id);
  assert.equal(ban.status, 200);
  const banned = (await f.storage.getUserById(f.user.id))!;
  pending.finish();
  assert.equal((await pending.response).status, 409);
  assert.deepEqual(await f.storage.getUserById(f.user.id), banned);
  assert.equal(await f.auth.verifyAccessToken('Bearer ' + f.token), null);
});

for (const change of ['password', 'two-factor', 'delete'] as const) {
  test('delayed profile update preserves a concurrent ' + change + ' change', async ctx => {
    const f = await fixture(ctx);
    const pending = await f.pauseProfile();
    if (change === 'delete') await f.storage.deleteUserById(f.user.id);
    else {
      const latest = (await f.storage.getUserById(f.user.id))!;
      if (change === 'password') {
        latest.masterPasswordHash = 'new-verifier'; latest.key = '2.new|key|mac'; latest.securityStamp = crypto.randomUUID();
      } else latest.totpSecret = 'NEW-TOTP-SECRET'; // A security change without a stamp/timestamp rotation.
      await f.storage.saveUser(latest);
    }
    const expected = await f.storage.getUserById(f.user.id);
    pending.finish();
    assert.equal((await pending.response).status, 409);
    assert.deepEqual(await f.storage.getUserById(f.user.id), expected);
  });
}

test('ordinary profile updates succeed and only write profile fields', async ctx => {
  const f = await fixture(ctx);
  const before = (await f.storage.getUserById(f.user.id))!;
  const pending = await f.pauseProfile();
  pending.finish();
  const response = await pending.response;
  assert.equal(response.status, 200);
  assert.equal((await response.json() as any).masterPasswordHint, 'new hint');
  const after = (await f.storage.getUserById(f.user.id))!;
  assert.deepEqual({ ...after, masterPasswordHint: before.masterPasswordHint, updatedAt: before.updatedAt }, before);
  const assignment = f.writes.at(-1)!.split(' WHERE ')[0];
  assert.match(assignment, /master_password_hint = \?/);
  assert.doesNotMatch(assignment, /status|security_stamp|master_password_hash|totp_secret/);
});

test('sibling saves and detached user copies cannot overwrite concurrent security state', async ctx => {
  const f = await fixture(ctx);
  const stale = (await f.storage.getUserById(f.user.id))!;
  const latest = (await f.storage.getUserById(f.user.id))!;
  latest.status = 'banned'; latest.securityStamp = crypto.randomUUID();
  await f.storage.saveUser(latest);
  stale.apiKey = 'stale-key';
  await assert.rejects(() => f.storage.saveUser(stale), UserWriteConflictError);
  await assert.rejects(() => f.storage.saveUser({ ...stale }), UserWriteConflictError);
  assert.equal((await f.storage.getUserById(f.user.id))!.status, 'banned');
});

test('sequential saves, nullable fields and administrator unban remain supported', async ctx => {
  const f = await fixture(ctx);
  const user = (await f.storage.getUserById(f.user.id))!;
  user.status = 'banned'; user.securityStamp = crypto.randomUUID();
  await f.storage.saveUser(user);
  const stamp = user.securityStamp;
  user.status = 'active';
  await f.storage.saveUser(user);
  user.masterPasswordHint = 'temporary';
  await f.storage.saveUser(user);
  user.masterPasswordHint = null;
  await f.storage.saveUser(user);
  assert.equal((await f.storage.getUserById(f.user.id))!.masterPasswordHint, null);
  assert.equal(user.securityStamp, stamp);
});
