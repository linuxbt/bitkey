import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { RateLimitService } from '../src/services/ratelimit';
import { LIMITS } from '../src/config/limits';
import { getUserVaultDataBytes, exceedsVaultRowQuota } from '../src/services/storage-quota';
import {
  purgeExpiredSend,
  purgeExpiredSendsForUser,
  reclaimExpiredPendingSendUploads,
} from '../src/handlers/sends-shared';
import {
  sweepOrphanedAttachmentBlobs,
  reclaimExpiredPendingAttachments,
} from '../src/handlers/attachments';
import { handleDeleteCipher, handleArchiveCipher } from '../src/handlers/ciphers';
import { clearFolderFromCiphers } from '../src/services/storage-folder-repo';
import type { Env, Send } from '../src/types';

// deep360 group 4 regressions: quota counters/row caps (#23/#25),
// pending-upload reclaim (#24), Send purge race/fan-out (#26),
// cleanup claim (#27), folder fan-out/index (#28), single-item volume
// budget (#32), account-budget renewal/separation (#33), orphan-sweep
// age/setup guards (MH1).

const OWNER = 'owner';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, results, meta: { changes: results.length } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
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
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
  await ensureStorageSchema(db);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    // KV backend: list carries no upload time (the MH1 age-gate hole).
    ATTACHMENTS_KV: {
      getWithMetadata: async (key: string) => {
        const bytes = blobs.get(key);
        return bytes
          ? { value: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), metadata: { size: bytes.byteLength } }
          : { value: null, metadata: null };
      },
      put: async (key: string, value: any) => { blobs.set(key, new Uint8Array(value)); },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ limit }: { limit: number }) => ({
        keys: [...blobs.keys()].sort().slice(0, limit).map((name) => ({ name })),
        list_complete: true,
        cursor: undefined,
      }),
    },
  } as unknown as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,'hash','key',1,6,'stamp',?,?)"
  ).run(OWNER, 'owner@example.test', now, now);
  sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  const seedCipher = (id: string, data = '{}', userId = OWNER) => {
    sqlite.prepare(
      "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES(?,?,1,'n',?,'now','now')"
    ).run(id, userId, data);
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, env, blobs, seedCipher, one };
}

test('#23/#25: vault usage counter tracks insert/update/move/delete and caps rows', async (ctx) => {
  const f = await fixture(ctx);
  const started = Date.now();
  for (let i = 0; i < 1000; i++) f.seedCipher(`c${i}`, JSON.stringify({ i }));
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 5000, `1000 inserts took ${elapsed}ms (counter must be O(1) per row)`);
  let usage = f.one('SELECT * FROM user_vault_usage WHERE user_id=?', OWNER);
  assert.equal(usage.cipher_rows, 1000);
  const expectedBytes = f.one(
    "SELECT SUM(length(CAST(data AS BLOB))+length(CAST(name AS BLOB))) AS n FROM ciphers WHERE user_id=?", OWNER
  ).n;
  assert.equal(usage.bytes, expectedBytes);
  assert.equal(await getUserVaultDataBytes(f.db, OWNER), expectedBytes);

  f.sqlite.prepare("UPDATE ciphers SET data='{}' WHERE id='c0'").run();
  f.sqlite.prepare("DELETE FROM ciphers WHERE id='c1'").run();
  usage = f.one('SELECT * FROM user_vault_usage WHERE user_id=?', OWNER);
  assert.equal(usage.cipher_rows, 999);

  // Row cap: counter at the folder cap refuses growth, delete still works.
  f.sqlite.prepare("INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES('f1',?,'n','now','now')").run(OWNER);
  f.sqlite.prepare('UPDATE user_vault_usage SET folder_rows=? WHERE user_id=?')
    .run(LIMITS.storage.maxUserFolderRows, OWNER);
  assert.throws(
    () => f.sqlite.prepare("INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES('f2',?,'n','now','now')").run(OWNER),
    /Vault data quota/
  );
  f.sqlite.prepare("DELETE FROM folders WHERE id='f1'").run();
  assert.equal(exceedsVaultRowQuota({ folders: LIMITS.storage.maxUserFolderRows }, { folders: 1 }), true);
  assert.equal(exceedsVaultRowQuota({ ciphers: 1 }, { ciphers: 1 }), false);

  // Byte cap via counter: growth refused, shrink allowed.
  f.sqlite.prepare('UPDATE user_vault_usage SET bytes=? WHERE user_id=?')
    .run(LIMITS.storage.maxUserVaultDataBytes, OWNER);
  assert.throws(() => f.seedCipher('overflow'), /Vault data quota/);
  f.sqlite.prepare("UPDATE ciphers SET data='{}', name='' WHERE id='c2'").run();
});

test('#27: cleanup is claimed in D1, not re-run by a fresh isolate', async (ctx) => {
  const f = await fixture(ctx);
  const limiter = new RateLimitService(f.db);
  await limiter.consumeStrictBudget('public:warmup', 100); // creates the table
  f.sqlite.prepare("DELETE FROM rate_limit_buckets WHERE bucket_key LIKE '__cleanup__:%'").run();
  const seedExpired = (key: string) => f.sqlite.prepare(
    'INSERT INTO rate_limit_buckets(bucket_key,count,expires_at,updated_at) VALUES(?,1,?,?)'
  ).run(key, Date.now() - 1000, Date.now() - 1000);
  RateLimitService.resetCleanupStateForTests();
  seedExpired('expired-1');
  await limiter.consumeStrictBudget('public:test', 100);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key='expired-1'").n, 0);

  // Simulate a brand-new isolate: in-memory state reset, but the D1
  // claim from the first cleanup still gates the second run.
  RateLimitService.resetCleanupStateForTests();
  seedExpired('expired-2');
  await limiter.consumeStrictBudget('public:test', 100);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key='expired-2'").n, 1,
    'fresh isolate must not re-run cleanup inside the interval');

  // Once the claim expires, cleanup runs again.
  f.sqlite.prepare("UPDATE rate_limit_buckets SET expires_at=? WHERE bucket_key='__cleanup__:strict'")
    .run(Date.now() - 1);
  RateLimitService.resetCleanupStateForTests();
  await limiter.consumeStrictBudget('public:test', 100);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM rate_limit_buckets WHERE bucket_key='expired-2'").n, 0);
});

test('#33: account window is anchored and authenticated budget is separate', async (ctx) => {
  const f = await fixture(ctx);
  const limiter = new RateLimitService(f.db);
  const key = 'account:login:password:abc';
  for (let i = 0; i < LIMITS.rateLimit.accountLoginMaxAttemptsPerHour; i++) {
    assert.equal((await limiter.reserveAccountLoginAttempt(key)).allowed, true);
  }
  const denied = await limiter.reserveAccountLoginAttempt(key);
  assert.equal(denied.allowed, false);
  assert.ok((denied.retryAfterSeconds ?? 0) <= 3600);

  // Unauthenticated exhaustion does not lock the authenticated budget.
  assert.equal((await limiter.reserveAccountLoginAttempt(key, { authenticated: true })).allowed, true);
  await limiter.refundAccountLoginAttempt(key, { authenticated: true });

  // Anchored window: a late updated_at does not renew the lock; once
  // the anchor is an hour old the next attempt starts a fresh window.
  f.sqlite.prepare('UPDATE login_attempts_ip SET locked_until=?, updated_at=? WHERE ip=?')
    .run(Date.now() - 3600_000 - 1000, Date.now(), key);
  assert.equal((await limiter.reserveAccountLoginAttempt(key)).allowed, true);
  assert.equal(f.one('SELECT attempts FROM login_attempts_ip WHERE ip=?', key).attempts, 1);
});

test('#26: Send purge is conditional and per-user purge is bounded', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db);
  const past = new Date(Date.now() - 60_000).toISOString();
  const future = new Date(Date.now() + 3600_000).toISOString();
  const seedSend = (id: string, deletionDate: string) => f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES(?,?,0,'n','{}','k','now','now',?)"
  ).run(id, OWNER, deletionDate);
  seedSend('rescued', future);
  const stale = { id: 'rescued', userId: OWNER, type: 0, deletionDate: past } as unknown as Send;
  assert.equal(await purgeExpiredSend(f.env, storage, stale), false,
    'owner edit pushing deletion_date out must win over a stale purge read');
  assert.equal(f.one("SELECT COUNT(*) AS n FROM sends WHERE id='rescued'").n, 1);

  for (let i = 0; i < 150; i++) seedSend(`due-${i}`, past);
  assert.equal(await purgeExpiredSendsForUser(f.env, storage, OWNER), 100, 'one bounded batch per call');
  assert.equal(await purgeExpiredSendsForUser(f.env, storage, OWNER), 50);
});

test('#24: expired pending/claimed attachment and Send uploads are reclaimed', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  const old = Date.now() - LIMITS.storage.pendingUploadTtlMs - 1000;
  const seedAttachment = (id: string, state: number, size: number) => f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)'
  ).run(id, 'c1', 'n', size, 's', 'k', state, old);
  seedAttachment('a-pending', 1, 5);
  seedAttachment('a-claimed-blob', 2, 3);
  seedAttachment('a-claimed-noblob', 2, 3);
  f.blobs.set('c1/a-claimed-blob', new Uint8Array(3));
  assert.equal(await reclaimExpiredPendingAttachments(f.env), 3);
  assert.equal(f.one("SELECT upload_pending FROM attachments WHERE id='a-claimed-blob'").upload_pending, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM attachments').n, 1);

  const future = new Date(Date.now() + 3600_000).toISOString();
  const seedSend = (id: string, state: number, size: number) => f.sqlite.prepare(
    `INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date,file_upload_pending,file_upload_pending_since)
     VALUES(?,?,1,'n',?,'k','now','now',?,?,?)`
  ).run(id, OWNER, JSON.stringify({ id: `file-${id}`, size }), future, state, old);
  seedSend('s-pending', 1, 5);
  seedSend('s-claimed-blob', 2, 3);
  seedSend('s-claimed-noblob', 2, 3);
  f.blobs.set('sends/s-claimed-blob/file-s-claimed-blob', new Uint8Array(3));
  assert.equal(await reclaimExpiredPendingSendUploads(f.env), 3);
  assert.equal(f.one("SELECT file_upload_pending FROM sends WHERE id='s-claimed-blob'").file_upload_pending, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 1);
});

test('MH1: orphan sweep needs setup, non-empty vault, and KV age proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key) VALUES('a1','c1','n',3,'s','k')"
  ).run();
  f.blobs.set('c1/a1', new Uint8Array(3));
  f.blobs.set('c1/orphan', new Uint8Array(3));

  // KV has no upload time: first sighting records, deletes nothing.
  let result = await sweepOrphanedAttachmentBlobs(f.env);
  assert.equal(result.deleted, 0);
  assert.ok(f.blobs.has('c1/orphan'));
  // An hour after the first sighting the orphan is age-proven.
  result = await sweepOrphanedAttachmentBlobs(f.env, { nowMs: Date.now() + 61 * 60_000 });
  assert.equal(result.deleted, 1);
  assert.ok(!f.blobs.has('c1/orphan'));
  assert.ok(f.blobs.has('c1/a1'), 'live blob survives');

  // Setup incomplete: nothing is deleted even if age-proven.
  f.blobs.set('c1/orphan2', new Uint8Array(3));
  await sweepOrphanedAttachmentBlobs(f.env);
  f.sqlite.prepare("DELETE FROM config WHERE key='registered'").run();
  result = await sweepOrphanedAttachmentBlobs(f.env, { nowMs: Date.now() + 61 * 60_000 });
  assert.equal(result.skipped, true);
  assert.ok(f.blobs.has('c1/orphan2'));
});

test('MH1: empty vault against old blob backend deletes nothing', async (ctx) => {
  const f = await fixture(ctx);
  f.blobs.set('oldcipher/oldattachment', new Uint8Array(3));
  await sweepOrphanedAttachmentBlobs(f.env); // first sighting
  const result = await sweepOrphanedAttachmentBlobs(f.env, { nowMs: Date.now() + 61 * 60_000 });
  assert.equal(result.deleted, 0);
  assert.equal(result.skipped, true);
  assert.ok(f.blobs.has('oldcipher/oldattachment'));
});

test('#28: folder clear uses expression indexes, clears legacy JSON refs', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', JSON.stringify({ folderId: 'f1' }));
  f.sqlite.prepare("UPDATE ciphers SET folder_id='f1' WHERE id='c1'").run();
  f.seedCipher('c2', JSON.stringify({ folder_id: 'f1' }));
  const plan = f.sqlite.prepare(
    "EXPLAIN QUERY PLAN UPDATE ciphers SET folder_id=NULL WHERE user_id=? AND (CASE WHEN json_valid(data) THEN json_extract(data,'$.folderId') END)=?"
  ).all(OWNER, 'f1') as any[];
  assert.ok(plan.some((row) => String(row.detail).includes('idx_ciphers_user_folder_json')),
    `expected expression index in plan: ${JSON.stringify(plan)}`);
  await clearFolderFromCiphers(f.db, OWNER, 'f1');
  assert.equal(f.one("SELECT folder_id FROM ciphers WHERE id='c1'").folder_id, null);
  assert.equal(JSON.parse(f.one("SELECT data FROM ciphers WHERE id='c2'").data).folder_id, undefined);
});

test('#32: single-item soft-delete/archive share the bulk volume budget', async (ctx) => {
  const f = await fixture(ctx);
  for (let i = 0; i < 22; i++) f.seedCipher(`c${i}`);
  const req = () => new Request('https://vault.test/api/ciphers/x', { method: 'DELETE' });
  for (let i = 0; i < 20; i++) {
    const res = await handleDeleteCipher(req(), f.env, OWNER, `c${i}`);
    assert.equal(res.status, 200, `soft delete ${i} within allowance`);
  }
  const deniedDelete = await handleDeleteCipher(req(), f.env, OWNER, 'c20');
  assert.equal(deniedDelete.status, 400, '21st single-item trash needs step-up proof');
  assert.equal(f.one("SELECT deleted_at FROM ciphers WHERE id='c20'").deleted_at, null);
  const deniedArchive = await handleArchiveCipher(
    new Request('https://vault.test/api/ciphers/c21/archive', { method: 'PUT' }), f.env, OWNER, 'c21'
  );
  assert.equal(deniedArchive.status, 400, 'archive draws on the same exhausted budget');
});
