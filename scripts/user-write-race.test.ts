import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { UserWriteConflictError } from '../src/services/storage-user-repo';
import { AuthService } from '../src/services/auth';
import { handleRequest } from '../src/router';
import { handleAdminSetUserStatus } from '../src/handlers/admin';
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
    privateKey: null, publicKey: null, kdfType: 0, kdfIterations: 600000, securityStamp: crypto.randomUUID(),
    role: 'user', status: 'active', verifyDevices: false, totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null, yubikeyKey5: null,
    yubikeyNfc: false, apiKey: null, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  };
  await storage.createUser(user);
  const token = await auth.generateAccessToken(user);
  ctx.after(() => AuthService.invalidateUserCache(user.id));

  async function pauseProfile() {
    // The router reads the user for authorization; the second read is the handler's snapshot.
    AuthService.invalidateUserCache(user.id);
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
  AuthService.invalidateUserCache(f.user.id);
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
