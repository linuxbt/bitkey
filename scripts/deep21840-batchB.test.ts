import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleBulkPermanentDeleteCiphers, purgeExpiredTrash } from '../src/handlers/ciphers';
import {
  handleBulkDeleteSends,
  handleCreateSend,
  handleDeleteSend,
  handleGetSend,
  handleGetSends,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import {
  reclaimExpiredPendingSendUploads,
  SEND_PASSWORD_SET_SENTINEL,
  sendToResponse,
} from '../src/handlers/sends-shared';
import { handleSync } from '../src/handlers/sync';
import { AuthService } from '../src/services/auth';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { incrementSendAccessCount } from '../src/services/storage-send-repo';
import type { Env, Send } from '../src/types';

// deep21840 batch B (items / Send / attachments):
// M1. The Send password verifier no longer rides owner responses or
//     sync; a fixed sentinel marks "password set" and an echoed
//     sentinel (official-client round-trip) means unchanged, while
//     the Web payload (password: null) keeps working as before.
// L1. incrementSendAccessCount compares stored ISO dates as
//     instants (unixepoch), so offset stamps cannot read past as
//     future or future as past.
// L2. Quota triggers let non-growth rewrites of legacy non-integer
//     sizes through, but changing a size TO a string/negative (which
//     usage counts as 0) still aborts.
// L3. An illegal legacy blob-key segment skips only that blob on
//     permanent delete / trash purge / Send delete / pending
//     reclaim; the row and the rest of the batch still go.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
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
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const blobDeletes: string[] = [];
  const env = {
    DB: db,
    JWT_SECRET: 'deep21840-test-jwt-secret-with-32-plus-chars',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS_KV: {
      get: async () => null,
      put: async () => {},
      delete: async (key: string) => { blobDeletes.push(key); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown) => new Request('https://vault.test/api/x', {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER,
      (over.type as number) ?? 0,
      (over.name as string) ?? enc(1),
      null,
      typeof over.data === 'string' ? over.data : JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      (over.key as string) ?? enc(3),
      (over.passwordHash as string | null) ?? null,
      (over.passwordSalt as string | null) ?? null,
      (over.passwordIterations as number | null) ?? null,
      (over.authType as number) ?? 2,
      null, null, 0, 0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      (over.expirationDate as string | null) ?? null,
      (over.deletionDate as string) ?? inDays(7),
      (over.fileUploadPending as number) ?? 0,
      (over.fileUploadPendingSince as number | null) ?? null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, env, req, seedSend, one, blobDeletes };
}

test('deep21840 M1: sentinel replaces verifier in owner response and sync', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('11111111-1111-4111-8111-111111111111', {
    authType: 1, passwordHash: 'stored-verifier-value',
    passwordSalt: 'c2FsdA', passwordIterations: 600000,
  });
  f.seedSend('22222222-2222-4222-8222-222222222222', {});

  const got: any = await (await handleGetSend(f.req(), f.env, OWNER, '11111111-1111-4111-8111-111111111111')).json();
  assert.equal(got.password, SEND_PASSWORD_SET_SENTINEL);
  const list: any = await (await handleGetSends(f.req(), f.env, OWNER)).json();
  const byId = new Map(list.data.map((s: any) => [s.id, s.password]));
  assert.equal(byId.get('11111111-1111-4111-8111-111111111111'), SEND_PASSWORD_SET_SENTINEL);
  assert.equal(byId.get('22222222-2222-4222-8222-222222222222'), null);
  (globalThis as any).__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_SEND__; });
  const syncRes = await handleSync(f.req(), f.env, OWNER);
  assert.equal(syncRes.status, 200);
  const syncText = await syncRes.text();
  assert.ok(!syncText.includes('stored-verifier-value'), 'verifier never rides sync');
  const sync: any = JSON.parse(syncText);
  assert.equal(sync.sends.length, 2, JSON.stringify(sync.sends));
  assert.equal(sync.sends.find((s: any) => s.id === '11111111-1111-4111-8111-111111111111').password, SEND_PASSWORD_SET_SENTINEL);
  assert.equal(sync.sends.find((s: any) => s.id === '22222222-2222-4222-8222-222222222222').password, null);

  // Response-layer unit shape: empty/absent verifier stays null.
  const base = { id: 'x', type: 0, name: enc(1), key: enc(3), data: JSON.stringify({ text: enc(2) }) } as unknown as Send;
  assert.equal(sendToResponse({ ...base, passwordHash: '' } as Send).password, null);
  assert.equal(sendToResponse({ ...base, passwordHash: 'v' } as Send).password, SEND_PASSWORD_SET_SENTINEL);
});

test('deep21840 M1: echoed sentinel / Web null / stale verifier are unchanged', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('11111111-1111-4111-8111-111111111111', {
    authType: 1, passwordHash: 'stored-verifier-value',
    passwordSalt: 'c2FsdA', passwordIterations: 600000,
  });
  const stored = () => f.one(
    'SELECT password_hash AS h, password_salt AS s, auth_type AS a, name FROM sends WHERE id=?', '11111111-1111-4111-8111-111111111111');

  // Official-client round-trip: echo the whole password field back
  // with an ordinary rename — session-only, password untouched.
  let res = await handleUpdateSend(f.req({
    name: enc(9), password: SEND_PASSWORD_SET_SENTINEL, authType: 1,
  }), f.env, OWNER, '11111111-1111-4111-8111-111111111111');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(stored().h, 'stored-verifier-value');
  assert.equal(stored().a, 1);
  assert.equal(stored().name, enc(9));

  // Web Vault payload: password null means unchanged.
  res = await handleUpdateSend(f.req({ name: enc(10), password: null }), f.env, OWNER, '11111111-1111-4111-8111-111111111111');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(stored().h, 'stored-verifier-value');

  // Stale client still holding a pre-sentinel response echoes the
  // verifier itself: still unchanged, still session-only.
  res = await handleUpdateSend(f.req({
    name: enc(11), password: 'stored-verifier-value',
  }), f.env, OWNER, '11111111-1111-4111-8111-111111111111');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(stored().h, 'stored-verifier-value');
  assert.equal(stored().s, 'c2FsdA');

  // A real new password without proof is still refused.
  res = await handleUpdateSend(f.req({ password: 'brand-new-password' }), f.env, OWNER, '11111111-1111-4111-8111-111111111111');
  assert.notEqual(res.status, 200);
  assert.equal(stored().h, 'stored-verifier-value');

  // Sentinel echoed onto an unprotected Send mints no password.
  f.seedSend('22222222-2222-4222-8222-222222222222', {});
  res = await handleUpdateSend(f.req({
    name: enc(12), password: SEND_PASSWORD_SET_SENTINEL,
  }), f.env, OWNER, '22222222-2222-4222-8222-222222222222');
  assert.equal(res.status, 200, await res.clone().text());
  const open = f.one('SELECT password_hash AS h, auth_type AS a FROM sends WHERE id=?', '22222222-2222-4222-8222-222222222222');
  assert.equal(open.h, null);
  assert.equal(open.a, 2);

  // Create echoing the sentinel: with password auth it is a 400
  // (not a known password), without auth it creates unprotected.
  const createBody = {
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    deletionDate: inDays(7), password: SEND_PASSWORD_SET_SENTINEL,
  };
  res = await handleCreateSend(f.req({ ...createBody, authType: 1 }), f.env, OWNER);
  assert.equal(res.status, 400, await res.clone().text());
  res = await handleCreateSend(f.req({ ...createBody, authType: 2 }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const created: any = await res.json();
  assert.equal(created.password, null);
  assert.equal(f.one('SELECT password_hash AS h FROM sends WHERE id=?', created.id).h, null);
});

test('deep21840 L1: increment compares offset ISO dates as instants', async (ctx) => {
  const f = await fixture(ctx);
  const offsetIso = (instantMs: number, offsetHours: number) => {
    const sign = offsetHours >= 0 ? '+' : '-';
    const hh = String(Math.abs(offsetHours)).padStart(2, '0');
    return new Date(instantMs + offsetHours * 3600000).toISOString().slice(0, 19) + `${sign}${hh}:00`;
  };
  const now = Date.now();
  const cases: Array<[string, string | null, string, boolean]> = [
    // Past instant whose +05:00 wall clock sorts after Z-now.
    ['exp-offset-past', offsetIso(now - 3600000, 5), inDays(7), false],
    // Future instant whose -05:00 wall clock sorts before Z-now.
    ['exp-offset-future', offsetIso(now + 3600000, -5), inDays(7), true],
    ['del-offset-past', null, offsetIso(now - 3600000, 5), false],
    ['del-offset-future', null, offsetIso(now + 3600000, -5), true],
    ['exp-z-future', inDays(1), inDays(7), true],
    ['exp-z-past', inDays(-1), inDays(7), false],
    ['date-only-tomorrow', inDays(2).slice(0, 10), inDays(7).slice(0, 10), true],
    ['date-only-today', new Date(now).toISOString().slice(0, 10), inDays(7), false],
    ['del-invalid', null, '2999-99-99T00:00:00.000Z', false],
  ];
  for (const [id, expiration, deletion, expected] of cases) {
    f.seedSend(id, { expirationDate: expiration, deletionDate: deletion });
    assert.equal(await incrementSendAccessCount(f.env.DB, id), expected, id);
    assert.equal(f.one('SELECT access_count AS n FROM sends WHERE id=?', id).n,
      expected ? 1 : 0, `${id} count`);
  }
});

test('deep21840 L2: non-growth non-integer sizes pass, string-change aborts', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  // Seed legacy rows with the BEFORE triggers dropped, then
  // reinstall them exactly as an upgraded install would.
  f.sqlite.exec(
    'DROP TRIGGER quota_attachments_insert; DROP TRIGGER quota_attachments_update;'
    + 'DROP TRIGGER quota_sends_insert; DROP TRIGGER quota_sends_update;');
  const att = f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES(?,'c1','a.bin',?,'s','7.AA==',0)");
  att.run('att-real', 100.5);
  att.run('att-text', 'abc');
  att.run('att-neg', -5);
  att.run('att-int', 100);
  const fileSend = (id: string, size: unknown) => f.seedSend(id, {
    type: 1,
    data: JSON.stringify({ id: `file-${id}`, fileName: enc(4), size }),
  });
  fileSend('send-real', 100.5);
  fileSend('send-text', '100');
  fileSend('send-int', 100);
  await ensureStorageSchema(f.db);

  const updAtt = (id: string, sql: string) =>
    f.sqlite.prepare(`UPDATE attachments SET ${sql} WHERE id=?`).run(id);
  // Non-growth rewrites of legacy rows go through.
  updAtt('att-real', "file_name='renamed.bin'");
  updAtt('att-real', 'size=50.5');
  updAtt('att-text', "file_name='renamed.bin'");
  updAtt('att-neg', "file_name='renamed.bin'");
  // Upsert rewrite (insert trigger) with the same legacy size too.
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES('att-real','c1','upsert.bin',50.5,'s','7.AA==',0) "
    + 'ON CONFLICT(id) DO UPDATE SET file_name=excluded.file_name').run();
  // Growth / string-change / negative-change still abort.
  assert.throws(() => updAtt('att-real', 'size=200.5'), /quota/i);
  assert.throws(() => updAtt('att-real', "size='abc'"), /quota/i);
  assert.throws(() => updAtt('att-int', "size='abc'"), /quota/i);
  assert.throws(() => updAtt('att-int', 'size=-1'), /quota/i);
  assert.throws(() => updAtt('att-text', "size='abd'"), /quota/i);
  assert.throws(() => updAtt('att-neg', 'size=-6'), /quota/i);
  // Brand-new non-integer rows still abort.
  assert.throws(() => att.run('att-new-real', 1.5), /quota/i);
  assert.throws(() => att.run('att-new-text', 'abc'), /quota/i);

  const updSend = (id: string, size: unknown) => f.sqlite.prepare(
    'UPDATE sends SET data=? WHERE id=?'
  ).run(JSON.stringify({ id: `file-${id}`, fileName: enc(4), size }), id);
  // Disable/rename-style rewrite keeping the legacy size, and a
  // real shrink, go through.
  f.sqlite.prepare("UPDATE sends SET disabled=1 WHERE id='send-real'").run();
  f.sqlite.prepare("UPDATE sends SET disabled=1 WHERE id='send-text'").run();
  updSend('send-real', 50.5);
  updSend('send-text', '100');
  assert.throws(() => updSend('send-real', 200.5), /quota/i);
  assert.throws(() => updSend('send-real', '50'), /quota/i);
  assert.throws(() => updSend('send-int', '100'), /quota/i);
  assert.throws(() => updSend('send-int', -1), /quota/i);
  assert.throws(() => updSend('send-text', '99'), /quota/i);
  assert.throws(() => fileSend('send-new-real', 1.5), /quota/i);
  assert.throws(() => fileSend('send-new-text', '100'), /quota/i);
});

test('deep21840 L3: illegal blob segment skips blob, not the batch', async (ctx) => {
  const f = await fixture(ctx);
  const old = '2026-01-01T00:00:00.000Z';
  for (const id of ['cipher-bad', 'cipher-ok']) {
    f.sqlite.prepare(
      "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at,deleted_at) VALUES(?,?,1,?,'{}','now','now',?)"
    ).run(id, OWNER, enc(1), old);
  }
  const att = f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES(?,?,'a.bin',3,'3','7.AA==',0)");
  att.run('../evil', 'cipher-bad');
  att.run('att-ok', 'cipher-ok');

  // Trash purge: both rows go, only the addressable blob deletes.
  const purged = await purgeExpiredTrash(f.env, new Date('2026-03-01T00:00:00.000Z'));
  assert.equal(purged, 2);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM ciphers').n, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM attachments').n, 0);
  assert.deepEqual(f.blobDeletes, ['cipher-ok/att-ok']);

  // Bulk permanent delete with an illegal attachment id.
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at,deleted_at) VALUES('cipher-bad2',?,1,?,'{}','now','now',?)"
  ).run(OWNER, enc(1), old);
  att.run('bad/segment', 'cipher-bad2');
  const res = await handleBulkPermanentDeleteCiphers(
    f.req({ ids: ['cipher-bad2'], masterPasswordHash: 'proof-hash' }), f.env, OWNER);
  assert.equal(res.status, 204, await res.clone().text());
  assert.equal(f.one('SELECT COUNT(*) AS n FROM ciphers').n, 0);
});

test('deep21840 L3: Send delete / bulk delete / reclaim skip illegal blob', async (ctx) => {
  const f = await fixture(ctx);
  const fileData = (fileId: string) => ({
    type: 1,
    data: JSON.stringify({ id: fileId, fileName: enc(4), size: 3 }),
  });
  f.seedSend('send-bad', fileData('../evil'));
  let res = await handleDeleteSend(
    f.req({ masterPasswordHash: 'proof-hash' }), f.env, OWNER, 'send-bad');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one("SELECT COUNT(*) AS n FROM sends WHERE id='send-bad'").n, 0);

  f.seedSend('send-bad2', fileData('bad/segment'));
  f.seedSend('send-ok', fileData('file-ok'));
  res = await handleBulkDeleteSends(
    f.req({ ids: ['send-bad2', 'send-ok'], masterPasswordHash: 'proof-hash' }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 0);
  assert.deepEqual(f.blobDeletes, ['sends/send-ok/file-ok']);

  // Pending reclaim: a claimed row with an illegal file id is
  // reclaimed (row deleted), not skipped sweep after sweep.
  const longAgo = Date.now() - 3 * 3600000;
  f.seedSend('send-claimed-bad', {
    ...fileData('../evil'), fileUploadPending: 2, fileUploadPendingSince: longAgo,
  });
  f.seedSend('send-pending-ok', {
    ...fileData('file-pending'), fileUploadPending: 1, fileUploadPendingSince: longAgo,
  });
  const reclaimed = await reclaimExpiredPendingSendUploads(f.env);
  assert.equal(reclaimed, 2);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 0);
});
