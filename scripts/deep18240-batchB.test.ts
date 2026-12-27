import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleGetSend, handleGetSends, handleUpdateSend } from '../src/handlers/sends-private';
import {
  isSendSyncCompatible,
  parseStoredSendDateMs,
  sendDeletionEpochMs,
  sendToAccessResponse,
  sendToResponse,
} from '../src/handlers/sends-shared';
import { handleSync } from '../src/handlers/sync';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { parseDirectUploadPayload } from '../src/utils/direct-upload';
import type { Env, Send } from '../src/types';

// deep18240 batch B (cipher/Send/sync surface):
// 1. getSyncSnapshot with no user_revisions row: the row is ensured
//    inside the same batch, never inserted/re-read after the body.
// 2. Send responses sanitize legacy dates/numbers/type like
//    cipher/folder responses; sync isolates non-EncString Sends
//    while owner list/get keep them for repair.
// 3. Send update compares stored epoch dates through the shared
//    parser; ISO rows behave as before.
// 4. Multipart upload with a string `data` field is the existing
//    missing-body 400, not a 500.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();
const epochSecInDays = (days: number) =>
  String(Math.floor((Date.now() + days * 86400000) / 1000));

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const counters = { batches: 0, sql: [] as string[] };
  const prepare = (sql: string, values: any[] = []): any => {
    counters.sql.push(sql);
    return {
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
    };
  };
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      counters.batches += 1;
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
  const env = {
    DB: db,
    JWT_SECRET: 'deep18240-batch-b-test-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/x') =>
    new Request(`https://vault.test${path}`, {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const seedSend = (id: string, deletionDate: string | null, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER,
      (over.type as number) ?? 0,
      (over.name as string) ?? enc(1),
      (over.notes as string | null) ?? null,
      typeof over.data === 'string' ? over.data : JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      (over.key as string) ?? enc(3),
      (over.authType as number) ?? 2,
      null,
      (over.maxAccessCount as number | null) ?? null,
      (over.accessCount as number) ?? 0,
      over.disabled ? 1 : 0,
      null,
      (over.createdAt as string) ?? '2026-01-01T00:00:00.000Z',
      (over.updatedAt as string) ?? '2026-01-01T00:00:00.000Z',
      (over.expirationDate as string | null) ?? null,
      deletionDate,
      0, null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const resetCounters = () => { counters.batches = 0; counters.sql = []; };
  return { sqlite, env, req, seedSend, one, counters, resetCounters };
}

const makeSend = (over: Record<string, unknown> = {}): Send => ({
  id: '11111111-2222-3333-4444-555555555555',
  userId: OWNER,
  type: 0,
  name: enc(1),
  notes: null,
  data: JSON.stringify({ text: enc(2), hidden: false }),
  key: enc(3),
  passwordHash: null,
  passwordSalt: null,
  passwordIterations: null,
  authType: 2,
  emails: null,
  maxAccessCount: null,
  accessCount: 0,
  disabled: false,
  hideEmail: null,
  createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-02T00:00:00.000Z',
  expirationDate: null,
  deletionDate: inDays(7),
  ...over,
} as unknown as Send);

test('deep18240-1: sync snapshot ensures revision row inside the batch', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('send-1', inDays(7));
  assert.equal(f.one('SELECT COUNT(*) AS n FROM user_revisions').n, 0);
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);

  f.resetCounters();
  const snapshot = await storage.getSyncSnapshot(OWNER, { excludeSends: false, excludeDomains: false });
  assert.equal(f.counters.batches, 1, 'still one batch round trip');
  assert.match(f.counters.sql[0], /INSERT INTO user_revisions/,
    'revision row ensured before the body reads, in the same batch');
  const revisionSelectAt = f.counters.sql.findIndex(
    (sql) => /SELECT revision_date FROM user_revisions/.test(sql));
  assert.ok(revisionSelectAt > 0, 'revision read back after the ensure insert');
  assert.ok(Date.parse(snapshot.revisionDate) > 0);
  assert.equal(snapshot.sends.length, 1);
  assert.equal(
    f.one('SELECT revision_date AS d FROM user_revisions WHERE user_id=?', OWNER).d,
    snapshot.revisionDate, 'returned stamp is the stored row from the snapshot');

  // An existing row is read back unchanged, never restamped.
  f.sqlite.prepare("UPDATE user_revisions SET revision_date='2026-01-02T03:04:05.000Z' WHERE user_id=?").run(OWNER);
  const again = await storage.getSyncSnapshot(OWNER, { excludeSends: false, excludeDomains: false });
  assert.equal(again.revisionDate, '2026-01-02T03:04:05.000Z');

  // A vanished user gets the epoch stamp (forces resync) and no
  // orphan revision row, instead of an FK failure or a post-body insert.
  const ghost = await storage.getSyncSnapshot('ghost', { excludeSends: false, excludeDomains: false });
  assert.equal(ghost.revisionDate, '1970-01-01T00:00:00.000Z');
  assert.equal(f.one("SELECT COUNT(*) AS n FROM user_revisions WHERE user_id='ghost'").n, 0);
});

test('deep18240-2: sendToResponse sanitizes dates, numbers and type', () => {
  // Valid values pass through unchanged.
  const valid = sendToResponse(makeSend({
    type: 1,
    data: JSON.stringify({ fileName: enc(4), id: 'f1', size: 123, sizeName: '123 Bytes' }),
    notes: enc(5),
    maxAccessCount: 5, accessCount: 2, authType: 1,
    expirationDate: '2027-01-01T00:00:00+00:00',
    deletionDate: '2027-01-02T00:00:00.000Z',
  }));
  assert.equal(valid.type, 1);
  assert.equal(valid.file.size, '123');
  assert.equal(valid.notes, enc(5));
  assert.equal(valid.maxAccessCount, 5);
  assert.equal(valid.accessCount, 2);
  assert.equal(valid.authType, 1);
  assert.equal(valid.expirationDate, '2027-01-01T00:00:00.000Z', 'valid date canonicalized to ISO-Z');
  assert.equal(valid.deletionDate, '2027-01-02T00:00:00.000Z');
  assert.equal(valid.revisionDate, '2026-01-02T00:00:00.000Z');

  // Legacy epoch dates convert to the same instant in ISO.
  const epochSec = epochSecInDays(7);
  const epochMs = String(Date.now() + 8 * 86400000);
  const epoch = sendToResponse(makeSend({ expirationDate: epochSec, deletionDate: epochMs }));
  assert.equal(epoch.expirationDate, new Date(Number(epochSec) * 1000).toISOString());
  assert.equal(epoch.deletionDate, new Date(Number(epochMs)).toISOString());
  assert.equal(sendDeletionEpochMs(epochSec), Number(epochSec) * 1000);
  assert.equal(parseStoredSendDateMs(epochMs), Number(epochMs));
  assert.equal(parseStoredSendDateMs('2027-01-02T00:00:00.000Z'), Date.parse('2027-01-02T00:00:00.000Z'));
  assert.ok(Number.isNaN(parseStoredSendDateMs('garbage')));

  // Garbage dates: expiration null, required dates fall back like
  // cipher/folder (updated -> created -> epoch placeholder).
  const garbage = sendToResponse(makeSend({
    updatedAt: 'not-a-date', expirationDate: '2999-13-01T00:00:00.000Z', deletionDate: 'zzz',
  }));
  assert.equal(garbage.revisionDate, '2026-01-01T00:00:00.000Z', 'createdAt fallback');
  assert.equal(garbage.expirationDate, null);
  assert.equal(garbage.deletionDate, '1970-01-01T00:00:00.000Z');
  const bothGarbage = sendToResponse(makeSend({ createdAt: 'x', updatedAt: '', deletionDate: '' }));
  assert.equal(bothGarbage.revisionDate, '1970-01-01T00:00:00.000Z');
  assert.equal(bothGarbage.deletionDate, '1970-01-01T00:00:00.000Z');

  // Type/authType clamp to a valid enum; payload rides the clamped type.
  assert.equal(sendToResponse(makeSend({ type: 9 })).type, 0);
  assert.ok(sendToResponse(makeSend({ type: 9 })).text, 'clamped text payload rides');
  assert.equal(sendToResponse(makeSend({ type: 1.5 })).type, 0);
  assert.equal(sendToResponse(makeSend({ type: -1 })).type, 0);
  const stringType = sendToResponse(makeSend({
    type: '1', data: JSON.stringify({ fileName: enc(4), id: 'f1', size: 5 }),
  }));
  assert.equal(stringType.type, 1);
  assert.ok(stringType.file, 'file payload rides a stored string type');
  assert.equal(sendToResponse(makeSend({ authType: 9 })).authType, 2);
  assert.equal(sendToResponse(makeSend({ authType: 1.5 })).authType, 2);
  assert.equal(sendToResponse(makeSend({ authType: '1' })).authType, 1);
  assert.equal(sendToResponse(makeSend({ authType: 0 })).authType, 0);

  // Counts clamp to wire-safe integers / null.
  assert.equal(sendToResponse(makeSend({ maxAccessCount: -5 })).maxAccessCount, null);
  assert.equal(sendToResponse(makeSend({ maxAccessCount: 'x' })).maxAccessCount, null);
  assert.equal(sendToResponse(makeSend({ maxAccessCount: 2.9 })).maxAccessCount, 2);
  assert.equal(sendToResponse(makeSend({ maxAccessCount: 99_999_999 })).maxAccessCount, 1_000_000);
  assert.equal(sendToResponse(makeSend({ maxAccessCount: 0 })).maxAccessCount, 0, 'legacy 0 kept');
  assert.equal(sendToResponse(makeSend({ accessCount: -3 })).accessCount, 0);
  assert.equal(sendToResponse(makeSend({ accessCount: 4.8 })).accessCount, 4);
  assert.equal(sendToResponse(makeSend({ accessCount: 9_999_999_999 })).accessCount, 2_147_483_647);
  assert.equal(sendToResponse(makeSend({ accessCount: 'x' })).accessCount, 0);

  // Name/key verbatim for the owner repair path; invalid notes
  // nulled (cipher notes rule); data scalars sanitized.
  const legacy = sendToResponse(makeSend({
    name: 'plain name', key: 'plain key', notes: 'plain notes',
    data: JSON.stringify({ text: enc(2), hidden: 'false', size: -5, sizeName: 42 }),
  }));
  assert.equal(legacy.name, 'plain name');
  assert.equal(legacy.key, 'plain key');
  assert.equal(legacy.notes, null);
  assert.equal(legacy.text.hidden, false);
  // deep19440: file-only fields no longer ride a text payload.
  assert.equal('size' in legacy.text, false);
  assert.equal('sizeName' in legacy.text, false);

  // Access response shares the date/type sanitation.
  const access = sendToAccessResponse(
    makeSend({ type: 9, expirationDate: 'garbage', deletionDate: epochSec }), null);
  assert.equal(access.type, 0);
  assert.equal(access.expirationDate, null);
  assert.equal(access.deletionDate, new Date(Number(epochSec) * 1000).toISOString());
});

test('deep18240-2: sync isolates non-EncString Sends, list/get keep them', async (ctx) => {
  const f = await fixture(ctx);
  const deletion = inDays(7);
  f.seedSend('11111111-1111-4111-8111-111111111111', deletion);
  f.seedSend('22222222-2222-4222-8222-222222222222', deletion, { name: 'plain name' });
  f.seedSend('33333333-3333-4333-8333-333333333333', deletion, { key: 'plain key' });
  f.seedSend('44444444-4444-4444-8444-444444444444', deletion, { data: { text: 'plain text', hidden: false } });
  f.seedSend('55555555-5555-4555-8555-555555555555', deletion, {
    type: 1, data: { fileName: 'plain.txt', id: 'f1', size: 5, sizeName: '5 Bytes' },
  });
  f.seedSend('66666666-6666-4666-8666-666666666666', deletion, { notes: 'plain notes' });
  f.seedSend('77777777-7777-4777-8777-777777777777', deletion, { type: 9 });

  assert.equal(isSendSyncCompatible(makeSend()), true);
  assert.equal(isSendSyncCompatible(makeSend({ name: 'plain' })), false);
  assert.equal(isSendSyncCompatible(makeSend({ notes: 'plain' })), true,
    'notes are nulled in the response, not isolating');

  (globalThis as any).__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_SEND__; });
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const user = await storage.getUserById(OWNER);
  const syncRes = await handleSync(
    new Request('https://vault.test/api/sync'), f.env, OWNER, user!);
  assert.equal(syncRes.status, 200);
  const syncBody: any = await syncRes.json();
  const syncIds = new Set(syncBody.sends.map((send: any) => send.id));
  assert.deepEqual(syncIds, new Set(['11111111-1111-4111-8111-111111111111', '66666666-6666-4666-8666-666666666666', '77777777-7777-4777-8777-777777777777']));
  assert.equal(syncBody.sends.find((send: any) => send.id === '66666666-6666-4666-8666-666666666666').notes, null);
  assert.equal(syncBody.sends.find((send: any) => send.id === '77777777-7777-4777-8777-777777777777').type, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 7, 'isolation never deletes rows');

  const listRes = await handleGetSends(
    new Request('https://vault.test/api/sends'), f.env, OWNER);
  assert.equal(listRes.status, 200);
  const listBody: any = await listRes.json();
  assert.equal(listBody.data.length, 7, 'owner list keeps legacy rows for repair');

  const getRes = await handleGetSend(
    new Request('https://vault.test/api/sends/22222222-2222-4222-8222-222222222222'), f.env, OWNER, '22222222-2222-4222-8222-222222222222');
  assert.equal(getRes.status, 200);
  assert.equal((await getRes.json() as any).name, 'plain name');
});

test('deep18240-3: update compares stored epoch dates via the shared parser', async (ctx) => {
  const f = await fixture(ctx);

  // Moving an epoch deletionDate earlier takes proof (was NaN, so
  // the moved-earlier check silently never fired).
  const epochDeletion = epochSecInDays(60);
  f.seedSend('epoch-earlier', epochDeletion);
  let res = await handleUpdateSend(
    f.req({ deletionDate: inDays(30) }), f.env, OWNER, 'epoch-earlier');
  assert.equal(res.status, 400, await res.clone().text());
  assert.match(await res.text(), /master password/);
  assert.equal(
    f.one("SELECT deletion_date AS d FROM sends WHERE id='epoch-earlier'").d,
    epochDeletion, 'refused edit leaves the stored epoch value');

  // Echoing the response-rendered ISO form of the same instant is
  // an unchanged echo, even beyond the new-value window.
  f.seedSend('epoch-echo', epochDeletion);
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const stored = await storage.getSendForUser('epoch-echo', OWNER);
  const rendered = sendToResponse(stored!).deletionDate;
  assert.equal(rendered, new Date(Number(epochDeletion) * 1000).toISOString());
  res = await handleUpdateSend(
    f.req({ deletionDate: rendered, disabled: true }), f.env, OWNER, 'epoch-echo');
  assert.equal(res.status, 200, await res.clone().text());
  const echoRow = f.one("SELECT deletion_date AS d, disabled FROM sends WHERE id='epoch-echo'");
  assert.equal(echoRow.d, epochDeletion, 'stored epoch value kept verbatim');
  assert.equal(echoRow.disabled, 1, 'the rest of the edit applies');

  // Expiration after an epoch deletionDate is refused (was a NaN
  // comparison that always passed).
  f.seedSend('epoch-del-exp', epochSecInDays(10));
  res = await handleUpdateSend(
    f.req({ expirationDate: inDays(20) }), f.env, OWNER, 'epoch-del-exp');
  assert.equal(res.status, 400, await res.clone().text());
  assert.match(await res.text(), /expirationDate must not be after deletionDate/);

  // Tightening an epoch expirationDate is session-only (was NaN,
  // so every replacement read as widening and demanded proof).
  f.seedSend('epoch-exp', inDays(30), { expirationDate: epochSecInDays(20) });
  const tighter = inDays(15);
  res = await handleUpdateSend(
    f.req({ expirationDate: tighter }), f.env, OWNER, 'epoch-exp');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(
    f.one("SELECT expiration_date AS d FROM sends WHERE id='epoch-exp'").d, tighter);

  // ISO rows behave exactly as before.
  f.seedSend('iso-row', inDays(20));
  res = await handleUpdateSend(
    f.req({ deletionDate: inDays(10) }), f.env, OWNER, 'iso-row');
  assert.equal(res.status, 400, 'ISO moved-earlier still takes proof');
  const isoStored = f.one("SELECT deletion_date AS d FROM sends WHERE id='iso-row'").d;
  res = await handleUpdateSend(
    f.req({ deletionDate: isoStored, disabled: true }), f.env, OWNER, 'iso-row');
  assert.equal(res.status, 200, await res.clone().text());
});

test('deep18240-4: multipart string data field is missing-body 400, not 500', async () => {
  const options = {
    maxFileSize: 1024,
    tooLargeMessage: 'too large',
    missingBodyMessage: 'No file uploaded',
  };
  const stringForm = new FormData();
  stringForm.append('data', 'just a string field');
  const stringRes = await parseDirectUploadPayload(
    new Request('https://vault.test/upload', { method: 'POST', body: stringForm }), options);
  assert.ok(stringRes instanceof Response);
  assert.equal(stringRes.status, 400);
  assert.match(await stringRes.text(), /No file uploaded/);

  const emptyForm = new FormData();
  emptyForm.append('other', 'x');
  const emptyRes = await parseDirectUploadPayload(
    new Request('https://vault.test/upload', { method: 'POST', body: emptyForm }), options);
  assert.ok(emptyRes instanceof Response);
  assert.equal(emptyRes.status, 400);

  const fileForm = new FormData();
  fileForm.append('data', new File(['hello'], 'a.bin', { type: 'application/octet-stream' }));
  const fileRes = await parseDirectUploadPayload(
    new Request('https://vault.test/upload', { method: 'POST', body: fileForm }),
    { ...options, expectedSize: 5, expectedFileName: 'a.bin' });
  assert.ok(!(fileRes instanceof Response), 'a real File still uploads');
  assert.equal(fileRes.size, 5);
  assert.equal(await new Response(fileRes.body).text(), 'hello');
});
