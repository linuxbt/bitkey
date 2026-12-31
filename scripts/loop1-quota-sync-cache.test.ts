import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRequest } from '../src/router';
import { handleCiphersImport } from '../src/handlers/import';
import { handleSync } from '../src/handlers/sync';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exceedsVaultDataQuota, getUserVaultDataBytes, vaultDataRowBytes } from '../src/services/storage-quota';
import { LIMITS } from '../src/config/limits';
import type { Env } from '../src/types';

// Loop-1 regressions:
// M1: vault-data quota trigger errors map to 413 (not 500), and an
//     over-quota import is rejected as a whole batch before any row is
//     written or any daily import budget is spent.
// M2: /api/sync never touches the CF edge Cache API (user decision
//     2026-12-25: the full vault ciphertext must not sit in the
//     edge cache), answers private/no-store, and the sync cache
//     limits are gone from config.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:loop1-quota-sync-cache:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update('batch4:loop1-quota-sync-cache:jwt').digest('hex');
const OWNER = '00000000-0000-4000-8000-000000000001';
const ENC = '2.aGVsbG8=|aGVsbG8=|aGVsbG8=';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  // D1 batches are atomic without an explicit transaction, and the
  // router consumes rate + daily budgets in parallel; serialize
  // batches here so parallel BEGINs cannot collide.
  let batchQueue: Promise<unknown> = Promise.resolve();
  const db: any = {
    prepare,
    batch(statements: any[]) {
      const runBatch = async () => {
        sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) results.push(await statement.run());
          sqlite.exec('COMMIT');
          return results;
        } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
      };
      const result = batchQueue.then(runBatch, runBatch);
      batchQueue = result.then(() => {}, () => {});
      return result;
    },
  };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp','now','now')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: fixtureKey('account'),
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
    // Over the folder-name cap but a canonical EncString, so the
    // length cap (not the encrypted-string shape check) is what fires.
    body: JSON.stringify({
      name: `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(900, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}`,
    }),
  }), f.env);
  // The folder-name length cap fires before the quota trigger.
  assert.equal(response.status, 400);
  assert.match(await response.text(), /characters or fewer/);
  assert.equal(f.counts().folders, 0);
});

test('M1: import with an over-cap folder skips that folder, imports ciphers unfoldered (deep600 #7)', async (ctx) => {
  const f = await fixture(ctx);
  const response = await f.importBody(
    [{ name: 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 1) }],
    [f.smallCipher],
  );
  assert.equal(response.status, 200, await response.clone().text());
  assert.deepEqual(f.counts(), { folders: 0, ciphers: 1 });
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
    createdAt: 'now', kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
    totpSecret: null, userKeyId: null,
  } as any;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getSyncSnapshot', async () => ({
    revisionDate: '2026-01-01T00:00:00.000Z',
    user,
    allPasskeys: [],
    ciphers: [],
    folders: folderNameBytes
      ? [{ id: 'folder-1', userId: OWNER, name: `2.${'a'.repeat(folderNameBytes)}|aGVsbG8=|aGVsbG8=`, createdAt: 'now', updatedAt: 'now' }]
      : [],
    sends: [],
    attachmentsByCipher: new Map(),
    domainSettings: null,
  }));
  return (env: Env) => handleSync(
    new Request('https://vault.test/api/sync?excludeDomains=true&excludeSends=true'),
    env, OWNER,
  );
}

function installCaches(ctx: test.TestContext, value: unknown) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
}

test('M2: sync never reads or writes the edge Cache API and answers no-store', async (ctx) => {
  const env = { DB: {}, ACCOUNT_ENCRYPTION_KEY: '' } as unknown as Env;
  const calls: string[] = [];
  installCaches(ctx, { default: {
    match: async () => { calls.push('match'); throw new Error('cache must not be read'); },
    put: async () => { calls.push('put'); throw new Error('cache must not be written'); },
  } });

  const small = await mockSyncStorage(ctx, 0)(env);
  assert.equal(small.status, 200);
  assert.equal(small.headers.get('Cache-Control'), 'private, no-store');
  assert.equal((await small.json() as any).object, 'sync');

  const big = await mockSyncStorage(ctx, 600 * 1024)(env);
  assert.equal(big.status, 200);
  assert.equal(big.headers.get('Cache-Control'), 'private, no-store');
  await big.text();

  assert.deepEqual(calls, [], 'sync must not touch caches.default');
});

test('M2: sync cache limits are removed from config', () => {
  assert.equal('syncResponseMaxTotalBytes' in LIMITS.cache, false);
  assert.equal('syncResponseMaxEntries' in LIMITS.cache, false);
  assert.equal('syncResponseMaxBodyBytes' in LIMITS.cache, false);
  assert.equal('syncResponseTtlMs' in LIMITS.cache, false);
});
