import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { sweepOrphanedAttachmentBlobs } from '../src/handlers/attachments';
import { handleRevocation, handleToken } from '../src/handlers/identity';
import { handleCiphersImport } from '../src/handlers/import';
import { handleUpdateSend } from '../src/handlers/sends-private';
import {
  isSendAvailable,
  isSendDeletionDue,
  purgeAllExpiredSends,
  purgeExpiredSendsForUser,
  reclaimExpiredPendingSendUploads,
} from '../src/handlers/sends-shared';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, Send } from '../src/types';

// deep17040 batch A (server):
// 1. pending Send reclaim: non-object JSON data must not stick the sweep.
// 2. orphan sweep: foreign-backend cursor cleared before list, not after.
// 3. epoch deletionDate: availability matches purge-due; future-epoch
//    rows must not starve due ISO/garbage rows out of the purge batch.
// 4. import: non-matching typed payload dropped by normalize is reported.
// 5. Send update: verbatim deletionDate echo exempt, new values strict.
// 6. Send update: throwing saveSend refunds the overwrite budget.
// 7. identity: twoFactorToken aliases capped separately; refresh and
//    revocation cookie-fallback tokens capped at 4096 like the body.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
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
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const listCalls: any[] = [];
  let listImpl: (options: any) => Promise<any> = async () => ({
    objects: [], truncated: false, cursor: undefined,
  });
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS: {
      get: async () => null,
      put: async () => {},
      delete: async () => {},
      list: async (options: any) => { listCalls.push(options); return listImpl(options); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/x', headers: Record<string, string> = {}) =>
    new Request(`https://vault.test${path}`, {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
  const seedSend = (id: string, deletionDate: string | null, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,data,key,auth_type,access_count,disabled,created_at,updated_at,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,0,0,0,?,?,?,?,?)'
    ).run(
      id, OWNER, (over.type as number) ?? 0, enc(1),
      typeof over.data === 'string' ? over.data : JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', deletionDate,
      (over.pending as number) ?? 0, (over.pendingSince as number) ?? null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return {
    sqlite, env, req, seedSend, one, listCalls,
    setList: (fn: typeof listImpl) => { listImpl = fn; },
  };
}

test('deep17040-1: pending reclaim survives null/scalar/array data', async (ctx) => {
  const f = await fixture(ctx);
  const since = Date.now() - 25 * 60 * 60 * 1000;
  // Corrupt rows are legacy/restore damage that bypassed the quota
  // trigger; drop it so the fixture can reproduce that state.
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_update');
  for (const [id, data] of [
    ['null-data', 'null'], ['scalar-data', '123'],
    ['array-data', '[1]'], ['string-data', '"x"'],
  ] as const) {
    // Seed valid (quota trigger), then corrupt data in place.
    f.seedSend(id, inDays(7), {
      type: 1, data: { id: 'f1', size: 5 }, pending: 1, pendingSince: since,
    });
    f.sqlite.prepare('UPDATE sends SET data=? WHERE id=?').run(data, id);
  }
  assert.equal(await reclaimExpiredPendingSendUploads(f.env), 4);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 0);
});

test('deep17040-2: foreign-backend sweep cursor cleared before list', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  f.sqlite.prepare('INSERT INTO config(key,value) VALUES(?,?)')
    .run('maintenance.attachment-orphan-sweep.v1',
      JSON.stringify({ backend: 'kv', cursor: 'foreign-cursor' }));
  // R2 is bound, so the current backend is r2; listing with the KV
  // cursor would throw in production and stick every later sweep.
  f.setList(async () => { throw new Error('invalid cursor'); });
  const result = await sweepOrphanedAttachmentBlobs(f.env);
  assert.equal(result.skipped, true);
  assert.equal(f.listCalls.length, 0, 'list never sees the foreign cursor');
  assert.equal(
    f.one('SELECT value FROM config WHERE key=?', 'maintenance.attachment-orphan-sweep.v1'),
    undefined, 'stale cursor cleared for the next run');
});

test('deep17040-3: epoch deletionDate availability matches purge-due', () => {
  const base = {
    maxAccessCount: null, accessCount: 0, disabled: false, expirationDate: null,
  } as unknown as Send;
  const futureSec = String(Math.floor(Date.now() / 1000) + 86400);
  const futureMs = String(Date.now() + 86400000);
  const pastSec = String(Math.floor(Date.now() / 1000) - 86400);
  for (const deletionDate of [futureSec, futureMs]) {
    const send = { ...base, deletionDate } as Send;
    assert.equal(isSendDeletionDue(send), false, deletionDate);
    assert.equal(isSendAvailable(send), true, deletionDate);
  }
  const past = { ...base, deletionDate: pastSec } as Send;
  assert.equal(isSendDeletionDue(past), true);
  assert.equal(isSendAvailable(past), false);
});

test('deep17040-3: future-epoch rows do not starve due purge rows', async (ctx) => {
  const f = await fixture(ctx);
  // 105 not-due future-epoch rows: more than one purge batch (100),
  // lexically ahead of garbage dates and (for seconds) due ISO rows.
  for (let i = 0; i < 105; i++) f.seedSend(`epoch-${i}`, '2000000000');
  f.seedSend('due-iso', inDays(-1));
  f.seedSend('due-garbage', 'zzz-garbage');
  f.seedSend('bad-calendar', '2999-13-01T00:00:00.000Z');
  assert.equal(await purgeAllExpiredSends(f.env, 100), 2,
    'due ISO and garbage rows purge in the first batch');
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 106,
    'future-epoch and invalid-calendar rows survive');

  f.seedSend('due-iso-2', inDays(-2));
  f.seedSend('due-garbage-2', 'yyy-garbage');
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  assert.equal(await purgeExpiredSendsForUser(f.env, storage, OWNER), 2,
    'per-user sweep is not starved either');
});

test('deep17040-4: import reports non-matching typed payload drop', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleCiphersImport(f.req({
    folders: [],
    ciphers: [{
      type: 1,
      name: enc(10),
      login: { username: enc(11), password: enc(12), uris: [] },
      card: { number: enc(13) },
      identity: { firstName: null },
      secureNote: { type: 0 },
    }],
  }, '/api/ciphers/import?returnCipherMap=1'), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Import-Skipped-Nested-Entries'), '1');
  const body = await res.json() as any;
  assert.equal(body.skippedNested.length, 1);
  assert.match(body.skippedNested[0].reason, /card/);
  assert.doesNotMatch(body.skippedNested[0].reason, /identity|secureNote/,
    'empty shells stay silent');
  const stored = JSON.parse(f.one('SELECT data FROM ciphers').data);
  assert.equal(stored.card, null, 'payload still nulled as before');

  // Matching payload plus an empty non-matching shell: no report.
  const clean = await handleCiphersImport(f.req({
    folders: [],
    ciphers: [{
      type: 2,
      name: enc(20),
      secureNote: { type: 0 },
      card: {},
    }],
  }, '/api/ciphers/import?returnCipherMap=1'), f.env, OWNER);
  assert.equal(clean.status, 200);
  assert.equal(clean.headers.get('X-Import-Skipped-Nested-Entries'), '0');
});

test('deep17040-5: verbatim deletionDate echo exempt, new value strict', async (ctx) => {
  const f = await fixture(ctx);
  const legacy = '2999-13-01T00:00:00.000Z';
  f.seedSend('legacy', legacy);
  const res = await handleUpdateSend(
    f.req({ deletionDate: legacy, disabled: true }), f.env, OWNER, 'legacy');
  assert.equal(res.status, 200, await res.clone().text());
  const row = f.one('SELECT deletion_date AS d, disabled FROM sends WHERE id=?', 'legacy');
  assert.equal(row.d, legacy, 'stored value preserved verbatim');
  assert.equal(row.disabled, 1, 'the rest of the edit applies');

  const bad = await handleUpdateSend(
    f.req({ deletionDate: '2999-14-01T00:00:00.000Z', disabled: false }),
    f.env, OWNER, 'legacy');
  assert.equal(bad.status, 400, 'a different invalid value is still refused');
});

test('deep17040-6: throwing saveSend refunds overwrite budget, rethrows', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('text-send', inDays(7));
  ctx.mock.method(StorageService.prototype, 'saveSend', async () => {
    throw new Error('save boom');
  });
  await assert.rejects(
    handleUpdateSend(
      f.req({ text: { text: enc(9), hidden: false } }), f.env, OWNER, 'text-send'),
    /save boom/);
  const bucket = f.one(
    "SELECT count FROM rate_limit_buckets WHERE bucket_key LIKE ?",
    `${OWNER}:send-overwrite:%`);
  assert.ok(bucket, 'budget was consumed');
  assert.equal(bucket.count, 0, 'and refunded after the throw');
});

test('deep17040-7: twoFactorToken aliases capped separately', async (ctx) => {
  const f = await fixture(ctx);
  for (const body of [
    { twoFactorToken: 'x', TwoFactorToken: 'y'.repeat(16385) },
    { twoFactorToken: 'y'.repeat(16385), TwoFactorToken: 'x' },
  ]) {
    const res = await handleToken(f.req({
      grant_type: 'password', username: 'owner@example.test', password: 'hash', ...body,
    }, '/identity/connect/token'), f.env);
    assert.equal(res.status, 400);
    assert.match(await res.text(), /invalid_request/);
  }
});

test('deep17040-7: refresh cookie fallback token capped at 4096', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleToken(f.req(
    { grant_type: 'refresh_token' }, '/identity/connect/token', {
      'X-NodeWarden-Web-Session': '1',
      Cookie: `nodewarden_web_refresh=${'a'.repeat(4097)}`,
    }), f.env);
  assert.equal(res.status, 400);
  assert.match(await res.text(), /invalid_request/);
});

test('deep17040-7: revocation cookie fallback token capped at 4096', async (ctx) => {
  const f = await fixture(ctx);
  let lookups = 0;
  ctx.mock.method(StorageService.prototype, 'getRefreshTokenRecord', async () => {
    lookups += 1;
    return null;
  });
  ctx.mock.method(StorageService.prototype, 'getSpentRefreshTokenRecord', async () => null);
  const huge = await handleRevocation(f.req({}, '/identity/connect/revocation', {
    'X-NodeWarden-Web-Session': '1',
    Cookie: `nodewarden_web_refresh=${'a'.repeat(4097)}`,
  }), f.env);
  assert.equal(huge.status, 200, 'RFC 7009 answer unchanged');
  assert.equal(lookups, 0, 'overlong cookie token never looked up');

  const normal = await handleRevocation(f.req({}, '/identity/connect/revocation', {
    'X-NodeWarden-Web-Session': '1',
    Cookie: 'nodewarden_web_refresh=short-token',
  }), f.env);
  assert.equal(normal.status, 200);
  assert.equal(lookups, 1, 'normal cookie token still resolved');
});
