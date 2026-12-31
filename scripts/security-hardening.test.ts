import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { setSendPassword, verifySendPassword, verifySendPasswordHashB64, validatePublicSendAccess, sendToResponse } from '../src/handlers/sends-shared';
import { createPasskeyUserVerificationToken, verifyPasskeyUserVerificationToken } from '../src/utils/user-verification-token';
import { AuthService } from '../src/services/auth';
import { RateLimitService, enforceInstanceDailyLimit } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { getSend, saveSend, migrateLegacySendPasswords } from '../src/services/storage-send-repo';
import { migrateLegacyMasterPasswords } from '../src/services/storage-user-repo';
import { handleRequest } from '../src/router';
import { handleCreateSend, handleUpdateSend } from '../src/handlers/sends-private';
import { handleAccessSend, handleAccessSendV2, handleAccessSendFileV2, handleDownloadSendFile, issueSendAccessToken } from '../src/handlers/sends-public';
import { LIMITS } from '../src/config/limits';
import { handleToken } from '../src/handlers/identity';
import type { Env, Send, User } from '../src/types';

function database(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL, locked_until INTEGER, updated_at INTEGER NOT NULL)');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      const info = sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) }, results: [] };
    },
    first: async (column?: string) => {
      const row = sqlite.prepare(sql).get(...values) as any;
      if (!row) return null;
      return column ? row[column] ?? null : row;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return db; },
  };
  return { sqlite, db: db as D1Database };
}


function mockSendBudget(ctx: test.TestContext) {
  ctx.mock.method(RateLimitService.prototype, 'reserveAccountLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'refundAccountLoginAttempt', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'refundLoginReservation', async () => {});
}

const clientHash = Buffer.alloc(32, 7).toString('base64');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
// deep23040: public Send entries refuse sync-incompatible rows, so
// the fixture carries real EncStrings like an official client row.
const send = (): Send => ({
  id: 'send', userId: 'owner', type: 0, name: enc(1),
  data: JSON.stringify({ text: enc(2), hidden: false }), key: enc(3),
  fileUploadPending: 0,
  passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 0,
  disabled: false, accessCount: 0, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  deletionDate: new Date(Date.now() + 86400000).toISOString(),
} as Send);

test('unversioned master and Send records fail closed before migration', async ctx => {
  mockSendBudget(ctx);
  const env = { DB: database(ctx).db, ['JWT_SECRET']: crypto.randomUUID() + crypto.randomUUID() } as Env;
  const auth = new AuthService(env);
  for (const value of [clientHash, 'unknown', '$unknown$format', '$s2$invalid']) {
    assert.equal(await auth.verifyPassword(value, value, 'owner@example.test'), false);
  }
  const legacy = { ...send(), id: crypto.randomUUID(), passwordHash: clientHash, authType: 1 };
  ctx.mock.method(StorageService.prototype, 'getSend', async () => legacy);
  assert.equal(await verifySendPasswordHashB64(legacy, clientHash), false);
  assert.equal((await validatePublicSendAccess(legacy, { password: clientHash })).ok, false);
  const result = await issueSendAccessToken(env, legacy.id, clientHash);
  assert.ok('error' in result && result.error.status === 400);
});

test('master password migration is idempotent, skips unknown formats and preserves concurrent changes', async ctx => {
  const { db, sqlite } = database(ctx);
  sqlite.exec('CREATE TABLE users(id TEXT PRIMARY KEY, master_password_hash TEXT, security_stamp TEXT)');
  const insert = sqlite.prepare("INSERT INTO users VALUES(?, ?, 'stamp')");
  for (let i = 0; i < 20; i++) insert.run('bad' + i, 'unknown');
  insert.run('legacy', clientHash);
  insert.run('a-race', clientHash);
  const warn = ctx.mock.method(console, 'warn', () => {});
  const read = (id: string) => String(sqlite.prepare('SELECT master_password_hash FROM users WHERE id = ?').get(id)!.master_password_hash);
  const work = migrateLegacyMasterPasswords(db);
  sqlite.prepare("UPDATE users SET master_password_hash = '$new$' WHERE id = 'a-race'").run();
  await work;
  const stored = read('legacy');
  assert.match(stored, /^\$s2\$/);
  const auth = new AuthService({ DB: db } as Env);
  assert.ok(await auth.verifyPassword(clientHash, stored, 'owner@example.test'));
  assert.equal(await auth.verifyPassword(stored, stored, 'owner@example.test'), false);
  await migrateLegacyMasterPasswords(db);
  assert.equal(read('legacy'), stored);
  assert.equal(read('bad0'), 'unknown');
  assert.equal(read('a-race'), '$new$');
  assert.equal(warn.mock.calls[0].arguments[1], 20);
});

test('Send client hashes are salted at rest and stored verifiers cannot open Sends', async () => {
  const a = send(), b = send();
  await setSendPassword(a, clientHash);
  await setSendPassword(b, clientHash);
  assert.notEqual(a.passwordHash, clientHash);
  assert.notEqual(a.passwordHash, b.passwordHash);
  assert.equal(await verifySendPasswordHashB64(a, clientHash), true);
  assert.equal(await verifySendPasswordHashB64(a, Buffer.alloc(32, 7).toString('base64url')), true);
  assert.equal(await verifySendPassword(a, clientHash), true);
  assert.equal(await verifySendPasswordHashB64(a, a.passwordHash!), false);
  assert.equal(await verifySendPassword(a, a.passwordHash!), false);
  assert.equal(await verifySendPasswordHashB64(a, Buffer.alloc(32, 8).toString('base64')), false);
  assert.equal((await validatePublicSendAccess(a, { password_hash_b64: clientHash })).ok, true);
  assert.equal((await validatePublicSendAccess(a, { password: a.passwordHash })).ok, false);
  assert.equal((await validatePublicSendAccess(a, {})).ok, false);
  assert.ok(sendToResponse(a).password);
});

test('plaintext Send passwords, password removal and existing salted records still work', async () => {
  const a = send();
  await setSendPassword(a, 'ordinary password');
  assert.equal(await verifySendPassword(a, 'ordinary password'), true);
  assert.equal(await verifySendPassword(a, 'wrong'), false);
  // A stored plaintext-password digest must not be accepted as a client hash.
  assert.equal(await verifySendPasswordHashB64(a, a.passwordHash!), false);
  await setSendPassword(a, null);
  assert.equal(a.passwordHash, null);
  assert.equal((await validatePublicSendAccess(a, {})).ok, true);
});

test('disabled Send blocks private, public and file routes before accessing storage', async () => {
  const env = { JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(), ENABLE_SEND: '1' } as unknown as Env;
  for (const [method, path] of [
    ['GET', '/api/sends'], ['POST', '/api/sends'], ['PUT', '/api/sends/one'], ['DELETE', '/api/sends/one'],
    ['POST', '/api/sends/file/v2'], ['POST', '/api/sends/one/file/two?token=test'], ['GET', '/api/sends/one/two?t=test'],
    ['POST', '/api/sends/access'], ['POST', '/api/SENDS/access/one'], ['POST', '/api/sends/access/file/one'],
    ['POST', '/api/sends/one/access/file/two'],
  ]) {
    const response = await handleRequest(new Request('https://vault.example.test' + path, { method }), env);
    assert.equal(response.status, 404, path);
  }
});

test('personal API keys and Send grants require independent build flags', async ctx => {
  const env = { ENABLE_API_KEY: '1', ENABLE_SEND: '1' } as unknown as Env;
  const grant = async (type: string) => {
    const response = await handleToken(new Request('https://localhost/identity/connect/token', {
      method: 'POST', body: new URLSearchParams({ grant_type: type }),
    }), env);
    assert.equal(response.status, 400);
    return (await response.json() as any).error;
  };
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => ({ allowed: true, remaining: 1 }));
  assert.equal(await grant('client_credentials'), 'unsupported_grant_type');
  assert.equal(await grant('send_access'), 'unsupported_grant_type');
  const flags = globalThis as any;
  ctx.after(() => { delete flags.__BITKEY_ENABLE_API_KEY__; delete flags.__BITKEY_ENABLE_SEND__; });
  flags.__BITKEY_ENABLE_API_KEY__ = true;
  assert.equal(await grant('client_credentials'), 'invalid_grant');
  assert.equal(await grant('send_access'), 'unsupported_grant_type');
  flags.__BITKEY_ENABLE_API_KEY__ = false;
  flags.__BITKEY_ENABLE_SEND__ = true;
  assert.equal(await grant('client_credentials'), 'unsupported_grant_type');
  assert.equal(await grant('send_access'), 'invalid_request');
});

test('OAuth Send access preserves leading and trailing password spaces', async ctx => {
  mockSendBudget(ctx);
  (globalThis as any).__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_SEND__; });
  const current = { ...send(), id: '00112233-4455-6677-8899-aabbccddeeff' };
  await setSendPassword(current, ' spaced password ');
  ctx.mock.method(StorageService.prototype, 'getSend', async () => structuredClone(current));
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => ({ allowed: true, remaining: 1 }));
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true, remainingAttempts: 1 }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
  const { db: sendDb, sqlite: sendSqlite } = database(ctx);
  sendSqlite.exec("CREATE TABLE users(id TEXT PRIMARY KEY, status TEXT); INSERT INTO users VALUES('owner', 'active')");
  const env = { DB: sendDb, JWT_SECRET: crypto.randomUUID() + crypto.randomUUID() } as Env;
  const submit = (password: string) => handleToken(new Request('https://localhost/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'send_access', send_id: current.id, password }),
  }), env);
  assert.equal((await submit(' spaced password ')).status, 200);
  assert.equal((await submit('spaced password')).status, 400);
});

test('API budgets remain atomic across independent service instances and simultaneous requests', async (ctx) => {
  const { db } = database(ctx);
  const previousCache = (globalThis as any).caches;
  const cached = new Map<string, Response>();
  (globalThis as any).caches = { open: async () => ({
    match: async (key: Request) => cached.get(key.url)?.clone(),
    put: async (key: Request, response: Response) => { cached.set(key.url, response); },
  }) };
  ctx.after(() => { (globalThis as any).caches = previousCache; });
  const results = await Promise.all(Array.from({ length: 40 }, () => new RateLimitService(db).consumeBudget('shared', 5)));
  assert.equal(results.filter(r => r.allowed).length, 5);
  assert.equal((await new RateLimitService(db).consumeBudget('shared', 5)).allowed, false);
  assert.equal((await new RateLimitService(db).consumeBudget('other', 5)).allowed, true);
  const windowed = await Promise.all(Array.from({ length: 10 }, () => new RateLimitService(db).consumeBudgetWithWindow('window', 3, 120)));
  assert.equal(windowed.filter(r => r.allowed).length, 3);
});

test('legacy Send rows migrate without changing their passwords or unrelated rows', async (ctx) => {
  const { db, sqlite } = database(ctx);
  sqlite.exec(`CREATE TABLE sends(
    id TEXT PRIMARY KEY, user_id TEXT, type INTEGER, name TEXT, notes TEXT, data TEXT, key TEXT,
    password_hash TEXT, password_salt TEXT, password_iterations INTEGER, auth_type INTEGER, emails TEXT,
    max_access_count INTEGER, access_count INTEGER, disabled INTEGER, hide_email INTEGER,
    created_at TEXT, updated_at TEXT, expiration_date TEXT, deletion_date TEXT,
    file_upload_pending INTEGER NOT NULL DEFAULT 0, file_upload_pending_since INTEGER
  )`);
  const a = send();
  // Simulate a database created by the previous release, bypassing saveSend.
  sqlite.prepare('INSERT INTO sends(id, user_id, password_hash, auth_type, data) VALUES(?, ?, ?, 1, ?)').run(a.id, a.userId, clientHash, '{}');
  const protectedSend = await getSend(db, a.id);
  assert.ok(protectedSend);
  assert.notEqual(protectedSend.passwordHash, clientHash);
  assert.equal(await verifySendPasswordHashB64(protectedSend, clientHash), true);
  assert.equal(sqlite.prepare('SELECT password_hash FROM sends WHERE id = ?').get(a.id)!.password_hash, protectedSend.passwordHash);
  const b = { ...send(), id: 'second', passwordHash: clientHash };
  await saveSend(db, (stmt, ...values) => stmt.bind(...values.map(v => v === undefined ? null : v)), b);
  assert.notEqual(b.passwordHash, clientHash);
  sqlite.prepare('INSERT INTO sends(id, user_id, password_hash) VALUES(?, ?, ?)').run('unread', 'other', clientHash);
  await migrateLegacySendPasswords(db);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM sends WHERE password_hash NOT LIKE '$s2$%'").get()!.n, 0);
  // Running again is harmless and does not regenerate existing verifiers.
  await migrateLegacySendPasswords(db);
  assert.equal((await getSend(db, a.id))!.passwordHash, protectedSend.passwordHash);
  const warning = ctx.mock.method(console, 'warn', () => {});
  sqlite.prepare('INSERT INTO sends(id, user_id, password_hash) VALUES(?, ?, ?)').run('invalid', 'other', 'unknown-format');
  await migrateLegacySendPasswords(db);
  const invalid = await getSend(db, 'invalid');
  assert.equal(invalid?.disabled, true);
  assert.ok(invalid?.passwordHash && invalid.passwordHash !== 'unknown-format');
  assert.equal(await verifySendPasswordHashB64(invalid, clientHash), false);
  assert.equal(warning.mock.callCount(), 1);
  assert.doesNotMatch(JSON.stringify(warning.mock.calls[0].arguments), /unknown-format/);
  const originalPrepare = db.prepare.bind(db);
  let deleting = false;
  ctx.mock.method(db, 'prepare', (sql: string) => {
    const statement = originalPrepare(sql);
    if (!sql.startsWith('UPDATE sends SET password_hash')) return statement;
    return { bind: (...values: any[]) => ({ run: async () => {
      if (deleting) sqlite.prepare('DELETE FROM sends WHERE id = ?').run(a.id);
      else sqlite.prepare('UPDATE sends SET password_hash = ? WHERE id = ?').run(b.passwordHash!, a.id);
      return statement.bind(...values).run();
    } }) } as unknown as D1PreparedStatement;
  });
  sqlite.prepare('UPDATE sends SET password_hash = ? WHERE id = ?').run(clientHash, a.id);
  assert.equal((await getSend(db, a.id))!.passwordHash, b.passwordHash);
  sqlite.prepare('UPDATE sends SET password_hash = ? WHERE id = ?').run(clientHash, a.id);
  deleting = true;
  assert.equal(await getSend(db, a.id), null);
});

test('secondary master-password verification limits guesses per account across callers', async (ctx) => {
  ctx.mock.method(Date, 'now', () => 1_800_000_000_000);
  const { db, sqlite } = database(ctx);
  const auth = new AuthService({ DB: db } as Env);
  const stored = await auth.hashPasswordServer('correct');
  // Authenticated checks draw on the cross-IP account budget
  // (5 retained failures/hour), keyed like identity's password login
  // but on the separated authenticated row (deep360 #33), so
  // unauthenticated guessing cannot lock out step-up proof.
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('password:owner@example.test'));
  const key = 'account:login:password:' +
    [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('') + ':auth';
  sqlite.prepare('INSERT INTO login_attempts_ip(ip, attempts, locked_until, updated_at) VALUES(?, ?, NULL, ?)')
    .run(key, LIMITS.rateLimit.accountLoginMaxAttemptsPerHour - 1, Date.now());
  assert.equal(await auth.verifyPassword('wrong', stored, 'owner@example.test', 'owner'), false);
  assert.equal(await new AuthService({ DB: db } as Env).verifyPassword('correct', stored, 'owner@example.test', 'owner'), false);
  assert.equal(await auth.verifyPassword('correct', stored, 'other@example.test', 'other'), true);
  // Successful legitimate operations do not exhaust the failure budget.
  for (let i = 0; i < LIMITS.rateLimit.accountLoginMaxAttemptsPerHour + 1; i++) {
    assert.equal(await auth.verifyPassword('correct', stored, 'other@example.test', 'other'), true);
  }
  // Password login itself reserves the budget in identity, not here.
  assert.equal(await auth.verifyPassword('correct', stored, 'owner@example.test'), true);
});

test('simultaneous secondary guesses are bounded and the account recovers after the window', async (ctx) => {
  const { db, sqlite } = database(ctx);
  let now = 1_800_000_000_000;
  ctx.mock.method(Date, 'now', () => now);
  const auth = new AuthService({ DB: db } as Env);
  const stored = await auth.hashPasswordServer('correct');
  const checks = await Promise.all(Array.from({ length: 40 }, () => auth.verifyPassword('wrong', stored, 'owner@example.test', 'owner')));
  assert.equal(checks.some(Boolean), false);
  assert.equal(sqlite.prepare('SELECT attempts FROM login_attempts_ip').get()!.attempts,
    LIMITS.rateLimit.accountLoginMaxAttemptsPerHour);
  assert.equal(await auth.verifyPassword('correct', stored, 'owner@example.test', 'owner'), false);
  now += 61 * 60_000;
  assert.equal(await auth.verifyPassword('correct', stored, 'owner@example.test', 'owner'), true);
});

test('daily budgets share atomic weighted reservations across requests and reset at UTC midnight', async ctx => {
  const { db } = database(ctx);
  let now = Date.UTC(2026, 11, 14, 23, 59, 58);
  ctx.mock.method(Date, 'now', () => now);
  const warnings = ctx.mock.method(console, 'warn', () => {});
  const reserve = (items: number) => enforceInstanceDailyLimit(db, 'importItems', items);
  assert.equal((await reserve(LIMITS.instanceDaily.importItems + 1))?.status, 429);
  assert.equal(await reserve(LIMITS.instanceDaily.importItems - 3), null);
  const results = await Promise.all([reserve(2), reserve(2)]);
  assert.equal(results.filter(r => !r).length, 1);
  assert.equal(await reserve(1), null);
  const denied = await reserve(1);
  assert.equal(denied?.status, 429);
  assert.equal(denied?.headers.get('Retry-After'), '2');
  assert.equal(warnings.mock.callCount(), 2);
  assert.equal(await enforceInstanceDailyLimit(db, 'restores'), null);
  now += 2000;
  assert.equal(await reserve(1), null);
});

test('the instance write budget spans users, preserves cleanup and keeps imports separate', async ctx => {
  (globalThis as any).__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_SEND__; });
  const { db, sqlite } = database(ctx);
  // Import idempotency and the vault-data quota precheck look up existing
  // rows before charging the daily budget (a pure replay is not charged
  // again), so the import leg needs those tables even though the budget
  // denial is the assertion.
  sqlite.exec('CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, created_at TEXT, updated_at TEXT)');
  sqlite.exec('CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT)');
  sqlite.exec('CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT)');
  sqlite.exec('CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT, custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT)');
  ctx.mock.method(console, 'warn', () => {});
  let user = { id: 'one', status: 'active' } as User;
  ctx.mock.method(AuthService.prototype, 'verifyAccessTokenWithUser', async () => ({ payload: { sub: user.id }, user }));
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  const env = { DB: db, ['JWT_SECRET']: crypto.randomUUID() + crypto.randomUUID() } as Env;
  const call = (path: string, method = 'POST', body = '{}') => handleRequest(new Request('https://vault.example.test' + path, {
    method, headers: { 'X-NodeWarden-Import': '1' }, body,
  }), env);
  assert.equal(await enforceInstanceDailyLimit(db, 'vaultWrites', LIMITS.instanceDaily.vaultWrites - 1), null);
  assert.equal((await call('/api/ciphers', 'POST', '{')).status, 400);
  user = { ...user, id: 'two' };
  for (const path of ['/api/ciphers/create', '/api/ciphers/abc/attachment/v2', '/api/folders', '/api/sends/file/v2']) {
    assert.equal((await call(path)).status, 429, path);
  }
  assert.equal((await call('/api/ciphers/abc/', 'PUT')).status, 429);
  assert.equal((await call('/api/ciphers/delete-permanent', 'POST', '{')).status, 400);
  assert.equal(await enforceInstanceDailyLimit(db, 'importItems', LIMITS.instanceDaily.importItems), null);
  assert.equal((await call('/api/ciphers/import', 'POST', JSON.stringify({ folders: [{ name: enc(1) }] }))).status, 429);
  // The imports unit is refunded when the importItems budget denies,
  // so nothing is charged for the rejected import.
  assert.equal(sqlite.prepare("SELECT count FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:imports:%'").get()?.count ?? 0, 0);
  assert.equal(sqlite.prepare("SELECT count FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:importItems:%'").get()?.count, LIMITS.instanceDaily.importItems);
});

test('an import header grants a bounded import budget and cannot skip rate limiting', async (ctx) => {
  const user = { id: 'owner', status: 'active' } as User;
  ctx.mock.method(AuthService.prototype, 'verifyAccessTokenWithUser', async () => ({ payload: { sub: user.id }, user }));
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  const consume = ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => ({ allowed: false, remaining: 0, retryAfterSeconds: 30 }));
  const env = { DB: database(ctx).db, JWT_SECRET: crypto.randomUUID() + crypto.randomUUID() } as Env;
  for (const path of ['/api/ciphers/import', '/api/ciphers/abc/attachment/v2', '/api/ciphers/abc/attachment/def', '/api/ciphers']) {
    const response = await handleRequest(new Request(`https://vault.example.test${path}`, {
      method: 'POST', headers: { Authorization: 'Bearer test', 'X-NodeWarden-Import': '1' },
    }), env);
    assert.equal(response.status, 429);
  }
  assert.equal(consume.mock.callCount(), 4);
  assert.equal(consume.mock.calls[0].arguments[0], 'owner:import');
  assert.equal(consume.mock.calls[3].arguments[0], 'owner:api');
});

test('Send create, owner edit, public access and OAuth access preserve normal passwords', async (ctx) => {
  mockSendBudget(ctx);
  let current: Send;
  ctx.mock.method(StorageService.prototype, 'saveSend', async (value: Send) => { current = structuredClone(value); return true; });
  ctx.mock.method(StorageService.prototype, 'getSend', async () => structuredClone(current));
  ctx.mock.method(StorageService.prototype, 'getSendForUser', async () => structuredClone(current));
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => new Date().toISOString());
  ctx.mock.method(StorageService.prototype, 'incrementSendAccessCount', async () => true);
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  const env = {
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    DB: {
      prepare: (sql: string) => {
        const statement: any = {
          bind: () => statement,
          first: async () => (/FROM users\b/i.test(sql) ? { status: 'active' } : null),
          all: async () => ({ success: true, results: [] }),
          run: async () => ({ success: true, meta: { changes: 0 }, results: [] }),
        };
        return statement;
      },
      batch: async (statements: any[]) => {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        return results;
      },
      withSession() { return this; },
    },
    NOTIFICATIONS_HUB: { idFromName: (id: string) => id, get: () => ({ fetch: async () => new Response() }) },
  } as unknown as Env;
  const request = (body: object) => new Request('https://vault.example.test/api/sends', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.7' }, body: JSON.stringify(body),
  });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({ id: 'owner', email: 'owner@example.test', status: 'active', masterPasswordHash: 'verifier' }));
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  const created = await handleCreateSend(request({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    password: clientHash, deletionDate: new Date(Date.now() + 86400000).toISOString(),
  }), env, 'owner');
  assert.equal(created.status, 200, await created.clone().text());
  const response = await created.json() as any;
  assert.notEqual(response.password, clientHash);
  // Owner responses carry a sentinel, never the stored verifier;
  // echoing it back on edit means "password unchanged".
  const verifierAfterCreate = current!.passwordHash;
  assert.ok(response.password);
  assert.notEqual(response.password, verifierAfterCreate);
  assert.equal((await handleUpdateSend(request({ name: enc(9), password: response.password, masterPasswordHash: 'proof-hash' }), env, 'owner', current!.id)).status, 200);
  assert.equal(current!.passwordHash, verifierAfterCreate);
  assert.equal((await handleAccessSend(request({ password_hash_b64: clientHash }), env, response.accessId)).status, 200);
  assert.equal((await handleAccessSend(request({ password: current!.passwordHash }), env, response.accessId)).status, 400);
  assert.ok('token' in await issueSendAccessToken(env, current!.id, clientHash));
  const replay = await issueSendAccessToken(env, current!.id, current!.passwordHash);
  assert.ok('error' in replay);
  assert.equal(replay.error.status, 400);
  const newHash = Buffer.alloc(32, 9).toString('base64');
  assert.equal((await handleUpdateSend(request({ password: newHash, masterPasswordHash: 'proof-hash' }), env, 'owner', current!.id)).status, 200);
  assert.ok('error' in await issueSendAccessToken(env, current!.id, clientHash));
  assert.ok('token' in await issueSendAccessToken(env, current!.id, newHash));
});

test('passkey user verification token is single-use and rejects replays', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() { return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
  };
  await db.prepare('CREATE TABLE IF NOT EXISTS used_user_verification_tokens (jti TEXT PRIMARY KEY, user_id TEXT NOT NULL, consumed_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)').run();
  const env = { ['JWT_SECRET']: crypto.randomUUID() + crypto.randomUUID() } as Env;
  const userId = crypto.randomUUID();
  const token = await createPasskeyUserVerificationToken(env, userId, 'backup.settings.repair', 'stamp-1');
  const consumeJti = async (jti: string) => {
    const nowMs = Date.now();
    const result = await db.prepare(
      'INSERT INTO used_user_verification_tokens(jti, user_id, consumed_at, expires_at) VALUES(?, ?, ?, ?) ON CONFLICT(jti) DO NOTHING'
    ).bind(jti, userId, nowMs, nowMs + 10 * 60 * 1000).run();
    return (result.meta.changes ?? 0) > 0;
  };
  assert.equal(await verifyPasskeyUserVerificationToken(env, token, userId, 'backup.settings.repair', 'stamp-1', consumeJti), true);
  assert.equal(await verifyPasskeyUserVerificationToken(env, token, userId, 'backup.settings.repair', 'stamp-1', consumeJti), false);
  assert.equal(await verifyPasskeyUserVerificationToken(env, token, userId, 'other.purpose', 'stamp-1', consumeJti), false);
  assert.equal(await verifyPasskeyUserVerificationToken(env, token, crypto.randomUUID(), 'backup.settings.repair', 'stamp-1', consumeJti), false);
});

test('changing Send passwords revokes existing access and file download tokens', async (ctx) => {
  mockSendBudget(ctx);
  const current = { ...send(), id: '00112233-4455-6677-8899-aabbccddeeff', type: 1, data: JSON.stringify({ id: 'file', fileName: enc(4), size: 3 }) };
  await setSendPassword(current, clientHash);
  ctx.mock.method(StorageService.prototype, 'getSend', async () => structuredClone(current));
  ctx.mock.method(StorageService.prototype, 'incrementSendAccessCount', async () => true);
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => new Date().toISOString());
  ctx.mock.method(StorageService.prototype, 'consumeAttachmentDownloadToken', async () => true);
  const env = {
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    DB: {
      prepare: (sql: string) => {
        const statement: any = {
          bind: () => statement,
          first: async () => (/FROM users\b/i.test(sql) ? { status: 'active' } : null),
          all: async () => ({ success: true, results: [] }),
          run: async () => ({ success: true, meta: { changes: 0 }, results: [] }),
        };
        return statement;
      },
      batch: async (statements: any[]) => {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        return results;
      },
      withSession() { return this; },
    },
    // deep23040: the file blob exists, so access counting proceeds.
    ATTACHMENTS_KV: {
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [{ name: prefix }], list_complete: true, cursor: '',
      }),
      getWithMetadata: async () => ({ value: null, metadata: null }),
      get: async () => new ReadableStream({ start(c) { c.enqueue(new Uint8Array([1])); c.close(); } }),
      delete: async () => {},
    },
    NOTIFICATIONS_HUB: { idFromName: (id: string) => id, get: () => ({ fetch: async () => new Response() }) },
  } as unknown as Env;
  const access = await issueSendAccessToken(env, current.id, clientHash);
  assert.ok('token' in access);
  const request = () => new Request('https://vault.example.test/api/sends/access', { headers: { Authorization: `Bearer ${access.token}` } });
  assert.equal((await handleAccessSendV2(request(), env)).status, 200);
  const file = await handleAccessSendFileV2(request(), env, 'file');
  assert.equal(file.status, 200);
  const download = (await file.json() as any).url;
  assert.equal((await handleDownloadSendFile(new Request(download), env, current.id, 'file')).status, 404);
  await setSendPassword(current, Buffer.alloc(32, 9).toString('base64'));
  assert.equal((await handleAccessSendV2(request(), env)).status, 401);
  assert.equal((await handleAccessSendFileV2(request(), env, 'file')).status, 401);
  assert.equal((await handleDownloadSendFile(new Request(download), env, current.id, 'file')).status, 401);
});
