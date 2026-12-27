import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handlePartialUpdateCipher } from '../src/handlers/ciphers';
import { handleGetDomains, handleUpdateDomains } from '../src/handlers/domains';
import { handleCiphersImport } from '../src/handlers/import';
import { handleAccessSend, issueSendAccessToken } from '../src/handlers/sends-public';
import { handleGetSend, handleGetSends } from '../src/handlers/sends-private';
import { purgeAllExpiredSends } from '../src/handlers/sends-shared';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import {
  buildResetImportTargetStatements,
  isRestoreQuiesceActive,
  RESTORE_QUIESCE_CONFIG_KEY,
} from '../src/services/backup-import';
import { runMaintenanceSweep } from '../src/services/maintenance-sweep';
import { notifyMobilePush } from '../src/services/push-relay';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

// deep49440 batch 1 (server Send / domains / quota):
// B1 sends-private/sends-public/domains entries anchor to the D1
//    primary (incl. issueSendAccessToken and the cron Send purge).
// B3 public Send fresh-row re-checks re-prove owner-active and
//    sync-compatible.
// B2 partial favorite flips count toward the bulk budget (same
//    value free, move+favorite in one request counts once).
// B4 cipher/attachment/folder single-item routes accept [^/]+ ids;
//    reserved words keep bulk precedence and write nothing.
// G1 restore swap resets the instance_file_usage singleton; the
//    daily maintenance slot reconciles both derived counters.
// G2 daily bounded delete of orphaned attachment rows.
// G4 WS hub / push relay revocation reads anchor to the primary.
// G5 restore-quiesce read anchors to the primary.
// G6 cipher import entry anchors to the primary.
// G7 cold schema probe covers the two unique indexes and the
//    singleton value type/sign.
// G8 a successful maintenance-lease heartbeat clears the latch.

const OWNER = 'owner';
const SEND_ID = '11111111-2222-4333-8444-555555555555';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const calls = { sessions: [] as string[] };
  // Test hooks: beforeFirst(sql) runs before a .first() executes,
  // afterRun(sql) after a .run() executes. Used to flip state
  // mid-request for the B3 re-check proof.
  const hooks = {
    beforeFirst: null as null | ((sql: string) => void),
    afterRun: null as null | ((sql: string) => void),
  };
  const makePrepare = (handle: string) => (sql: string, values: any[] = []): any => ({
    __handle: handle,
    __sql: sql,
    bind: (...args: any[]) => makePrepare(handle)(sql, args),
    run: async () => {
      const out = /RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)
        ? (() => {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, meta: { changes: results.length }, results };
          })()
        : {
            success: true,
            meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
          };
      hooks.afterRun?.(sql);
      return out;
    },
    first: async () => {
      hooks.beforeFirst?.(sql);
      return sqlite.prepare(sql).get(...values) ?? null;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const makeBatch = (handle: string) => async (statements: any[]) => {
    sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      sqlite.exec('COMMIT');
      return results;
    } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
  };
  const db: any = {
    prepare: makePrepare('base'),
    batch: makeBatch('base'),
    withSession(constraint: string) {
      calls.sessions.push(constraint);
      return {
        prepare: makePrepare('session'),
        batch: makeBatch('session'),
        getBookmark: () => null,
      };
    },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const accountKey = Buffer.from(
    Array.from({ length: 32 }, (_, i) => (i * 37 + 11) % 256)).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-that-is-long-enough-for-signing-1234567890',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, 1, over.folderId ?? null, enc(1), null, over.favorite ? 1 : 0,
      JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
      0, null, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, null,
    );
  };
  const seedFolder = (id: string) => {
    sqlite.prepare(
      'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)'
    ).run(id, OWNER, enc(9), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedTextSend = (id: string) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
      'VALUES(?,?,0,?,NULL,?,?,NULL,NULL,NULL,2,NULL,NULL,0,0,NULL,?,?,NULL,?)'
    ).run(
      id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      new Date(Date.now() + 30 * 86_400_000).toISOString(),
    );
  };
  const resetCalls = () => { calls.sessions.length = 0; };
  return { sqlite, db, calls, hooks, env, req, one, seedCipher, seedFolder, seedTextSend, resetCalls };
}

test('deep49440 B1/G6: Send, domain, cron-purge and import entries anchor to primary', async (ctx) => {
  const f = await fixture(ctx);

  f.resetCalls();
  assert.equal((await handleGetSends(f.req(undefined, 'GET'), f.env, OWNER)).status, 200);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  assert.equal((await handleGetSend(f.req(undefined, 'GET'), f.env, OWNER, 'missing')).status, 404);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  assert.equal((await handleGetDomains(f.env, OWNER)).status, 200);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  assert.equal((await handleUpdateDomains(f.req({}, 'PUT'), f.env, OWNER)).status, 400);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  assert.equal((await handleAccessSend(f.req({}), f.env, 'not-an-access-id')).status, 404);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  const issued = await issueSendAccessToken(f.env, SEND_ID);
  assert.ok('error' in issued);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  assert.equal(await purgeAllExpiredSends(f.env), 0);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  const imported = await handleCiphersImport(
    new Request('https://vault.test/api/ciphers/import', { method: 'POST', body: 'not json' }),
    f.env, OWNER);
  assert.equal(imported.status, 400);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
});

test('deep49440 B3: public re-check refuses owner banned / row corrupted mid-request', async (ctx) => {
  const f = await fixture(ctx);
  f.seedTextSend(SEND_ID);
  const accessId = Buffer.from(SEND_ID.replaceAll('-', ''), 'hex').toString('base64url');

  // Control: untouched row delivers.
  const ok = await handleAccessSend(f.req({}), f.env, accessId);
  assert.equal(ok.status, 200, await ok.clone().text());

  // Owner banned between the entry check and the fresh-row
  // re-check: the second owner-status read sees the ban.
  let ownerReads = 0;
  f.hooks.beforeFirst = (sql) => {
    if (/^SELECT status FROM users/.test(sql)) {
      ownerReads += 1;
      if (ownerReads === 2) {
        f.sqlite.prepare("UPDATE users SET status = 'banned' WHERE id = ?").run(OWNER);
      }
    }
  };
  const banned = await handleAccessSend(f.req({}), f.env, accessId);
  assert.equal(banned.status, 401, await banned.clone().text());
  f.hooks.beforeFirst = null;
  f.sqlite.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(OWNER);

  // Row corrupted to a non-EncString name while the access count
  // is being incremented: the re-check's sync-compatible proof
  // refuses delivery.
  f.hooks.afterRun = (sql) => {
    if (/^UPDATE sends SET access_count/.test(sql)) {
      f.sqlite.prepare("UPDATE sends SET name = 'plain' WHERE id = ?").run(SEND_ID);
    }
  };
  const corrupted = await handleAccessSend(f.req({}), f.env, accessId);
  assert.equal(corrupted.status, 401, await corrupted.clone().text());
  f.hooks.afterRun = null;
});

test('deep49440 B2: favorite flips count toward the bulk budget, echoes free, move+favorite once', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  f.seedFolder('11111111-2222-4333-8444-555555555555');

  // Same-value echoes never count, however many.
  for (let i = 0; i < 25; i += 1) {
    const echo = await handlePartialUpdateCipher(
      f.req({ favorite: false }, 'PUT'), f.env, OWNER, 'c1');
    assert.equal(echo.status, 200, `echo ${i}`);
  }
  // 19 actual flips fit the free allowance.
  let favorite = false;
  for (let i = 0; i < 19; i += 1) {
    favorite = !favorite;
    const flip = await handlePartialUpdateCipher(
      f.req({ favorite }, 'PUT'), f.env, OWNER, 'c1');
    assert.equal(flip.status, 200, `flip ${i}: ${await flip.clone().text()}`);
  }
  // Move + favorite in one request is the 20th unit, not the
  // 20th and 21st: it still fits.
  favorite = !favorite;
  const both = await handlePartialUpdateCipher(
    f.req({ favorite, folderId: '11111111-2222-4333-8444-555555555555' }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(both.status, 200, await both.clone().text());
  assert.equal(f.one('SELECT folder_id, favorite FROM ciphers WHERE id = ?', 'c1').folder_id, '11111111-2222-4333-8444-555555555555');
  // The next flip is past the allowance and demands proof.
  favorite = !favorite;
  const over = await handlePartialUpdateCipher(
    f.req({ favorite }, 'PUT'), f.env, OWNER, 'c1');
  assert.notEqual(over.status, 200, await over.clone().text());
  assert.equal(
    f.one('SELECT favorite FROM ciphers WHERE id = ?', 'c1').favorite,
    favorite ? 0 : 1, 'refused flip did not land');
});

test('deep49440 B4: non-UUID single-item ids route; reserved words write nothing', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('legacy_cipher.1');
  f.seedFolder('legacy_folder.1');
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,0,NULL)'
  ).run('legacy_att.1', 'legacy_cipher.1', enc(4), 3, '3 B', enc(5));
  const user = { id: OWNER } as User;
  const route = (path: string, method: string, body?: unknown) =>
    handleAuthenticatedRoute(
      new Request(`https://vault.test${path}`, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      f.env, OWNER, user, path, method);

  const cipher = await route('/api/ciphers/legacy_cipher.1', 'GET');
  assert.equal(cipher?.status, 200, await cipher?.clone().text());
  assert.equal((await cipher!.json() as any).id, 'legacy_cipher.1');

  const folder = await route('/api/folders/legacy_folder.1', 'GET');
  assert.equal(folder?.status, 200, await folder?.clone().text());
  assert.equal((await folder!.json() as any).id, 'legacy_folder.1');

  const attachment = await route('/api/ciphers/legacy_cipher.1/attachment/legacy_att.1', 'GET');
  assert.equal(attachment?.status, 200, await attachment?.clone().text());
  assert.equal((await attachment!.json() as any).id, 'legacy_att.1');

  // Reserved words on non-bulk methods land in the single-item
  // handler and 404 on the missing row: no write, no deletion.
  const cipherCount = () => f.one('SELECT COUNT(*) AS n FROM ciphers').n;
  const before = cipherCount();
  assert.equal((await route('/api/ciphers/import', 'PUT', { name: enc(6) }))?.status, 404);
  assert.equal((await route('/api/ciphers/delete', 'GET'))?.status, 404);
  assert.equal((await route('/api/ciphers/move', 'DELETE'))?.status, 404);
  assert.equal((await route('/api/folders/delete', 'DELETE'))?.status, 404);
  assert.equal(cipherCount(), before);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM folders').n, 1);
  assert.equal(
    f.one('SELECT deleted_at FROM ciphers WHERE id = ?', 'legacy_cipher.1').deleted_at, null);
});

test('deep49440 G1/G2: swap resets the singleton; daily sweep deletes orphans and reconciles', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,0,NULL)'
  ).run('att-live', 'c1', enc(4), 100, '100 B', enc(5));
  // Orphaned row: its cipher is gone (legacy FK-cascade miss).
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_attachments_insert');
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,0,NULL)'
  ).run('att-orphan', 'gone-cipher', enc(4), 50, '50 B', enc(5));
  // Drift both derived counters far from the real rows.
  f.sqlite.prepare('UPDATE instance_file_usage SET bytes = 999999, objects = 999 WHERE id = 1').run();
  f.sqlite.prepare('UPDATE user_vault_usage SET bytes = 999999, cipher_rows = 999 WHERE user_id = ?').run(OWNER);

  const result = await runMaintenanceSweep(f.env, Date.now(), { forceHeavyCaps: true });
  assert.equal(result.skipped, false);
  assert.equal(result.deleted.orphanedAttachmentRows, 1);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM attachments WHERE id = 'att-orphan'").n, 0);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM attachments WHERE id = 'att-live'").n, 1);
  const singleton = f.one('SELECT bytes, objects FROM instance_file_usage WHERE id = 1');
  assert.equal(singleton.bytes, 100);
  assert.equal(singleton.objects, 1);
  const vault = f.one('SELECT bytes, cipher_rows FROM user_vault_usage WHERE user_id = ?', OWNER);
  const realBytes = f.one(
    "SELECT COALESCE(SUM(length(CAST(COALESCE(data,'') AS BLOB))+length(CAST(COALESCE(name,'') AS BLOB))+length(CAST(COALESCE(notes,'') AS BLOB))+length(CAST(COALESCE(key,'') AS BLOB))),0) AS n FROM ciphers WHERE user_id = ?",
    OWNER).n;
  assert.equal(vault.bytes, realBytes);
  assert.equal(vault.cipher_rows, 1);

  // Restore swap reset: drifted singleton returns to zero in the
  // reset batch (restored rows then credit it via the triggers).
  f.sqlite.prepare('UPDATE instance_file_usage SET bytes = 424242, objects = 77 WHERE id = 1').run();
  await f.db.batch(buildResetImportTargetStatements(f.db));
  const reset = f.one('SELECT bytes, objects FROM instance_file_usage WHERE id = 1');
  assert.equal(reset.bytes, 0);
  assert.equal(reset.objects, 0);
});

test('deep49440 G4/G5/G8: revocation and quiesce reads anchor; heartbeat success clears latch', async (ctx) => {
  const f = await fixture(ctx);

  // G5: quiesce read rides the primary session.
  f.sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?)')
    .run(RESTORE_QUIESCE_CONFIG_KEY, `tok:${Date.now() + 600_000}`);
  f.resetCalls();
  assert.equal(await isRestoreQuiesceActive(f.db), true);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  f.sqlite.prepare('DELETE FROM config WHERE key = ?').run(RESTORE_QUIESCE_CONFIG_KEY);

  // G4 (push): the active/not-banned gate rides the primary.
  f.resetCalls();
  await notifyMobilePush(
    { ...f.env, ENABLE_PUSH_RELAY: '1' } as Env,
    { userId: OWNER, updateType: 5, revisionDate: 'now', contextId: null, payload: null });
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  // G4 (hub) + G8: source shape — the hub recheck anchors, and
  // both maintenance-lease heartbeats clear the latch on success.
  assert.match(read('src/durable/notifications-hub.ts'),
    /isStampBindingCurrent[\s\S]*?primaryConsistentDb\(this\.env\.DB\)/);
  for (const path of ['src/handlers/backup.ts', 'src/index.ts']) {
    assert.match(read(path), /leaseLost = !touchResponse\.ok/, path);
  }
});

test('deep49440 G7: cold probe heals a dropped unique index and a corrupt singleton', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY);
  (StorageService as any).schemaVerified = false;
  await storage.initializeDatabase();

  // Drop one critical unique index and poison the singleton with
  // a text counter; the version stamp stays current, so only the
  // cold probe can notice.
  f.sqlite.exec('DROP INDEX idx_refresh_tokens_family');
  f.sqlite.prepare(
    "INSERT OR REPLACE INTO instance_file_usage(id, bytes, objects) VALUES(1, 'junk', -5)").run();
  (StorageService as any).schemaVerified = false;
  await new StorageService(f.db, f.env.ACCOUNT_ENCRYPTION_KEY).initializeDatabase();

  const index = f.one(
    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_refresh_tokens_family'");
  assert.match(String(index?.sql || ''), /^CREATE UNIQUE INDEX/i);
  const singleton = f.one(
    'SELECT typeof(bytes) AS bytes_type, bytes, typeof(objects) AS objects_type, objects FROM instance_file_usage WHERE id = 1');
  assert.equal(singleton.bytes_type, 'integer');
  assert.ok(Number(singleton.bytes) >= 0);
  assert.equal(singleton.objects_type, 'integer');
  assert.ok(Number(singleton.objects) >= 0);
});
