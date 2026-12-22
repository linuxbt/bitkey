import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRequest } from '../src/router';
import { handleCiphersImport } from '../src/handlers/import';
import { handleSync } from '../src/handlers/sync';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exceedsVaultDataQuota, getUserVaultDataBytes, VAULT_DATA_QUOTA_ERROR, vaultDataRowBytes } from '../src/services/storage-quota';
import { LIMITS } from '../src/config/limits';
import type { Env } from '../src/types';

// Loop-1 regressions:
// M1: vault-data quota trigger errors map to 413 (not 500), and an
//     over-quota import is rejected as a whole batch before any row is
//     written or any daily import budget is spent.
// M2: /api/sync cache match/put failures degrade to an uncached 200,
//     oversized sync bodies are not stored, and the dead in-memory
//     cache limits are gone (the body cap is the wired config).

const OWNER = '00000000-0000-4000-8000-000000000001';
const ENC = '2.aGVsbG8=|aGVsbG8=|aGVsbG8=';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({ success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp','now','now')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: 'loop1-test-secret-that-is-long-enough-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const importBody = (folders: unknown[], ciphers: unknown[]) => handleCiphersImport(new Request('https://vault.test/api/ciphers/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ folders, ciphers, folderRelationships: [] }),
  }), env, OWNER);
  const smallCipher = {
    type: 1, name: ENC, notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: ENC, password: ENC, uris: null, totp: null },
    fields: null, passwordHistory: null,
  };
  const counts = () => ({
    folders: (sqlite.prepare('SELECT COUNT(*) AS n FROM folders').get() as any).n as number,
    ciphers: (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n as number,
  });
  const importBudgetRows = () => sqlite.prepare(
    "SELECT bucket_key, count FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:import%'"
  ).all() as any[];
  return { sqlite, db, env, importBody, smallCipher, counts, importBudgetRows };
}

test('M1: over-cap folder name is rejected through the router, not stored', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  const token = await new AuthService(f.env).generateAccessToken((await storage.getUser('owner@example.test'))!);
  const response = await handleRequest(new Request('https://vault.test/api/folders', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ name: 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 1) }),
  }), f.env);
  // The folder-name length cap fires before the quota trigger.
  assert.equal(response.status, 400);
  assert.match(await response.text(), /characters or fewer/);
  assert.equal(f.counts().folders, 0);
});

test('M1: import with an over-cap folder is rejected whole-batch: no writes, no import budget', async (ctx) => {
  const f = await fixture(ctx);
  const response = await f.importBody(
    [{ name: 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 1) }],
    [f.smallCipher],
  );
  assert.equal(response.status, 400);
  assert.match(await response.text(), /Folder name must be/);
  assert.deepEqual(f.counts(), { folders: 0, ciphers: 0 });
  assert.deepEqual(f.importBudgetRows(), []);
});

test('M1: import over the per-user total is rejected whole-batch; a fitting import still succeeds', async (ctx) => {
  const f = await fixture(ctx);
  // Legacy over-limit vault (predates the triggers): seed past the cap
  // with the trigger dropped, as an upgraded install could contain.
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_vault_ciphers_insert');
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('filler',?,1,'n',?,'now','now')"
  ).run(OWNER, 'x'.repeat(LIMITS.storage.maxUserVaultDataBytes));
  assert.ok(await getUserVaultDataBytes(f.db, OWNER) > LIMITS.storage.maxUserVaultDataBytes);

  const rejected = await f.importBody([{ name: ENC }], [f.smallCipher]);
  assert.equal(rejected.status, 413);
  assert.deepEqual(f.counts(), { folders: 0, ciphers: 1 }); // only the filler
  assert.deepEqual(f.importBudgetRows(), []);

  f.sqlite.prepare("DELETE FROM ciphers WHERE id='filler'").run();
  const accepted = await f.importBody([{ name: ENC }], [f.smallCipher]);
  assert.equal(accepted.status, 200, await accepted.clone().text());
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 1 });
  assert.ok(f.importBudgetRows().length > 0, 'accepted import spends budget');
});

test('M1: idempotent replay is not rejected or re-charged after the vault fills past the cap', async (ctx) => {
  const f = await fixture(ctx);
  const first = await f.importBody([{ name: ENC }], [f.smallCipher]);
  assert.equal(first.status, 200, await first.clone().text());
  const budgetAfterFirst = f.importBudgetRows().map((row) => `${row.bucket_key}:${row.count}`).sort();

  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_vault_ciphers_insert');
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('filler',?,1,'n',?,'now','now')"
  ).run(OWNER, 'x'.repeat(LIMITS.storage.maxUserVaultDataBytes));

  const replay = await f.importBody([{ name: ENC }], [f.smallCipher]);
  assert.equal(replay.status, 200, await replay.clone().text());
  assert.equal(replay.headers.get('X-Import-Inserted-Items'), '0');
  assert.deepEqual(
    f.importBudgetRows().map((row) => `${row.bucket_key}:${row.count}`).sort(),
    budgetAfterFirst,
  );
});

test('M1: quota byte accounting matches the trigger formula (UTF-8, NULL as empty)', () => {
  assert.equal(vaultDataRowBytes(['abc', null, undefined, 'é']), 3 + 2);
  assert.equal(exceedsVaultDataQuota(0, [LIMITS.storage.maxVaultRowBytes]), false);
  assert.equal(exceedsVaultDataQuota(0, [LIMITS.storage.maxVaultRowBytes + 1]), true);
  assert.equal(exceedsVaultDataQuota(LIMITS.storage.maxUserVaultDataBytes, [1]), true);
  assert.equal(exceedsVaultDataQuota(LIMITS.storage.maxUserVaultDataBytes - 1, [1]), false);
});

function mockSyncStorage(ctx: test.TestContext, folderNameBytes: number) {
  const user = {
    id: OWNER, email: 'owner@example.test', name: null, masterPasswordHint: null,
    key: 'key', privateKey: null, securityStamp: 'stamp', role: 0, status: 'active',
    createdAt: 'now', kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4,
    totpSecret: null, userKeyId: null,
  } as any;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getRevisionDate', async () => '2026-01-01T00:00:00.000Z');
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'getAllCiphers', async () => []);
  ctx.mock.method(StorageService.prototype, 'getAllFolders', async () => folderNameBytes
    ? [{ id: 'folder-1', userId: OWNER, name: 'x'.repeat(folderNameBytes), createdAt: 'now', updatedAt: 'now' }]
    : []);
  ctx.mock.method(StorageService.prototype, 'getAllSends', async () => []);
  ctx.mock.method(StorageService.prototype, 'getAttachmentsByUserId', async () => new Map());
  ctx.mock.method(StorageService.prototype, 'getUserDomainSettings', async () => null);
  return (env: Env) => handleSync(
    new Request('https://vault.test/api/sync?excludeDomains=true&excludeSends=true'),
    env, OWNER,
  );
}

function installCaches(ctx: test.TestContext, value: unknown) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  if (value === undefined) Reflect.deleteProperty(globalThis, 'caches');
  else Object.defineProperty(globalThis, 'caches', { configurable: true, value });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
}

test('M2: sync cache match/put failures and a missing Cache API degrade to an uncached 200', async (ctx) => {
  const sync = mockSyncStorage(ctx, 0);
  const env = { DB: {}, ACCOUNT_ENCRYPTION_KEY: '' } as unknown as Env;

  installCaches(ctx, { default: {
    match: async () => { throw new Error('cache match failed'); },
    put: async () => { throw new Error('cache put failed'); },
  } });
  const degraded = await sync(env);
  assert.equal(degraded.status, 200);
  assert.equal((await degraded.json() as any).object, 'sync');

  installCaches(ctx, undefined);
  const noCacheApi = await sync(env);
  assert.equal(noCacheApi.status, 200);
  assert.equal((await noCacheApi.json() as any).object, 'sync');
});

test('M2: sync bodies over the cache cap are served but not stored; small bodies are stored', async (ctx) => {
  const env = { DB: {}, ACCOUNT_ENCRYPTION_KEY: '' } as unknown as Env;
  const puts: string[] = [];
  installCaches(ctx, { default: {
    match: async () => undefined,
    put: async (_request: Request, response: Response) => { puts.push(await response.text()); },
  } });

  const small = await mockSyncStorage(ctx, 0)(env);
  assert.equal(small.status, 200);
  await small.text();
  assert.equal(puts.length, 1);
  assert.ok(new TextEncoder().encode(puts[0]).byteLength <= LIMITS.cache.syncResponseMaxBodyBytes);

  const big = await mockSyncStorage(ctx, LIMITS.cache.syncResponseMaxBodyBytes + 1024)(env);
  assert.equal(big.status, 200);
  assert.ok((await big.text()).length > LIMITS.cache.syncResponseMaxBodyBytes);
  assert.equal(puts.length, 1, 'oversized sync body must not be put into the cache');
});

test('M2: dead in-memory sync cache limits are removed; the wired body cap remains', () => {
  assert.equal('syncResponseMaxTotalBytes' in LIMITS.cache, false);
  assert.equal('syncResponseMaxEntries' in LIMITS.cache, false);
  assert.ok(LIMITS.cache.syncResponseMaxBodyBytes > 0);
});
