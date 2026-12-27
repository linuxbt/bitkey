import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleGetSendFileUpload,
  handleUpdateSend,
  handleUploadSendFile,
} from '../src/handlers/sends-private';
import {
  handleAccessSend,
  handleAccessSendFile,
  handleAccessSendFileV2,
  handleDownloadSendFile,
} from '../src/handlers/sends-public';
import {
  isSendSyncCompatible,
  isValidSendFileId,
  purgeExpiredSendsForUser,
  sendPasswordLockedErrorResponse,
  sendPasswordLockedOAuthResponse,
  sendToAccessResponse,
  sendToResponse,
  trySendFileObjectKey,
} from '../src/handlers/sends-shared';
import { StorageService } from '../src/services/storage';
import { incrementSendAccessCount } from '../src/services/storage-send-repo';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createSendAccessToken, createSendFileDownloadToken } from '../src/utils/jwt';
import { sendPasswordVersion } from '../src/services/send-password';
import type { Env, Send } from '../src/types';
import { validateSendDraftBeforePasswordRemoval } from '../webapp/src/hooks/useVaultSendActions';
import type { Send as WebSend, SendDraft } from '../webapp/src/lib/types';

// deep55440 batch 2 (sends surface):
// C1 Web edit removing the password first validates the draft the
//    way the update would, and a later update failure resyncs and
//    says the password is gone but the rest was not saved.
// C2 legacy deletion-date shapes (lowercase t/z, space separator,
//    date-only, padded epoch) purge/select/order and count the
//    same way the JS stored-date parser reads them.
// C3 an unknown file-upload state is not ready (only 0 is).
// C4 a file data.id that is not a blob segment is sync-isolated,
//    normalized in responses, and mint/download/upload key
//    construction answers 404/400 instead of throwing.
// C5 echoing the stored deletion instant in another spelling is
//    the unchanged echo, exempt from the new-value window.
// C6 a legacy email-auth Send echoing its stored auth/emails
//    stays editable; changed/new email auth is still 501 and
//    clearing still takes proof.
// J3 send password-lock 429s carry Retry-After.

const OWNER = 'owner';
const JWT_SECRET = 'deep55440-batch2-jwt-secret-0123456789abcdef';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const DAY = 86400000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();
let uuidCounter = 0;
const uuid = () => {
  uuidCounter += 1;
  return `00000000-0000-4000-8000-${String(uuidCounter).padStart(12, '0')}`;
};
const accessIdOf = (id: string) =>
  Buffer.from(id.replace(/-/g, ''), 'hex').toString('base64url');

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
  const env = {
    DB: db,
    JWT_SECRET,
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown = {}, path = '/api/x', method = 'POST') =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: method === 'GET' ? undefined : JSON.stringify(body),
    });
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    const type = (over.type as number) ?? 0;
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, type,
      (over.name as string) ?? enc(1),
      (over.notes as string | null) ?? null,
      typeof over.data === 'string' ? over.data
        : JSON.stringify(over.data ?? (type === 1
          ? { fileName: enc(2), id: 'file-1', size: 3, sizeName: '3 Bytes' }
          : { text: enc(2), hidden: false })),
      (over.key as string) ?? enc(3),
      (over.passwordHash as string | null) ?? null,
      null, null,
      (over.authType as number) ?? 2,
      (over.emails as string | null) ?? null,
      (over.maxAccessCount as number | null) ?? null,
      (over.accessCount as number) ?? 0,
      over.disabled ? 1 : 0,
      null,
      '2026-01-01T00:00:00.000Z',
      (over.updatedAt as string) ?? '2026-01-01T00:00:00.000Z',
      (over.expirationDate as string | null) ?? null,
      (over.deletionDate as string | null) ?? inDays(7),
      over.fileUploadPending === undefined ? 0 : over.fileUploadPending,
      null
    );
    return id;
  };
  const row = (id: string) =>
    sqlite.prepare('SELECT * FROM sends WHERE id = ?').get(id) as any;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  return { sqlite, db, env, req, seedSend, row, storage };
}

test('C1: draft validation mirrors the update before password removal', () => {
  const send = {
    id: uuid(), type: 0, key: enc(3), password: 'set',
    deletionDate: inDays(7), expirationDate: null, maxAccessCount: null,
  } as unknown as WebSend;
  const draft = {
    type: 'text', name: 'n', notes: '', text: 'hello', file: null,
    deletionDays: '7', expirationDays: '0', maxAccessCount: '',
    password: '', hasPassword: false, disabled: false,
    originalDeletionDays: '7', originalExpirationDays: '0',
  } as unknown as SendDraft;
  assert.doesNotThrow(() => validateSendDraftBeforePasswordRemoval(send, draft));
  const bad: Array<[string, Partial<SendDraft>]> = [
    ['empty name', { name: '  ' }],
    ['empty text', { text: '' }],
    ['type change', { type: 'file' }],
    ['invalid deletion days', { deletionDays: 'x' }],
    ['deletion too far', { deletionDays: '40' }],
    ['invalid expiration days', { expirationDays: '-1' }],
    ['expiration after deletion', { expirationDays: '30' }],
    ['invalid max access', { maxAccessCount: 'x' }],
    ['zero max access', { maxAccessCount: '0' }],
    ['huge max access', { maxAccessCount: '2000000' }],
  ];
  for (const [label, patch] of bad) {
    assert.throws(
      () => validateSendDraftBeforePasswordRemoval(send, { ...draft, ...patch }),
      Error, label);
  }
  // Untouched far-future stored deletion echoes and stays exempt.
  const legacy = { ...send, deletionDate: inDays(90) } as WebSend;
  assert.doesNotThrow(() => validateSendDraftBeforePasswordRemoval(legacy, draft));

  // Flow order in the hook: validate, then remove, upsert the
  // removal, and on update failure refetch and name the divergence.
  const hook = readFileSync(
    new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  const validateAt = hook.indexOf('validateSendDraftBeforePasswordRemoval(send, draft)');
  const removeAt = hook.indexOf('await removeSendPassword(authedFetch, send.id, proof)');
  assert.ok(validateAt >= 0 && removeAt > validateAt, 'validation precedes removal');
  assert.match(hook, /upsertSend\(removedPasswordSend\)/);
  assert.match(hook, /await refetchSends\(\)/);
  assert.match(hook, /Send password was removed, but the remaining edits were not saved/);
});

test('C2: purge selects/orders legacy deletion shapes like the JS parser', async (ctx) => {
  const { env, seedSend, row, storage } = await fixture(ctx);
  const past = Date.now() - DAY;
  const future = Date.now() + 7 * DAY;
  const iso = (ms: number) => new Date(ms).toISOString();
  const due: Array<[string, string]> = [
    ['lowercase t/z', iso(past).toLowerCase()],
    ['space separator', iso(past).replace('T', ' ')],
    ['date only', '2020-01-01'],
    ['padded iso', `  ${iso(past)}  `],
    ['padded epoch', `  ${Math.floor(past / 1000)}  `],
    ['epoch ms', String(past)],
  ];
  const spared: Array<[string, string]> = [
    ['lowercase future', iso(future).toLowerCase()],
    ['space future', iso(future).replace('T', ' ')],
    ['date-only future', '2999-01-01'],
    ['padded epoch future', `  ${Math.floor(future / 1000)}  `],
    ['invalid lowercase typo', '2999-99-99t00:00:00z'],
    ['invalid space typo', '2999-99-99 00:00:00'],
  ];
  const dueIds = due.map(([, deletionDate]) => seedSend(uuid(), { deletionDate }));
  const sparedIds = spared.map(([, deletionDate]) => seedSend(uuid(), { deletionDate }));
  const purged = await purgeExpiredSendsForUser(env, storage, OWNER);
  assert.equal(purged, dueIds.length);
  for (const id of dueIds) assert.equal(row(id), undefined, `due row purged ${id}`);
  for (const id of sparedIds) assert.ok(row(id), `spared row kept ${id}`);
});

test('C2: future legacy rows do not starve a due row out of the batch', async (ctx) => {
  const { env, seedSend, row, storage } = await fixture(ctx);
  const futureEpoch = Math.floor((Date.now() + 7 * DAY) / 1000);
  for (let i = 0; i < 100; i += 1) {
    seedSend(uuid(), { deletionDate: `  ${futureEpoch}  ` });
  }
  const dueId = seedSend(uuid(), {
    deletionDate: new Date(Date.now() - DAY).toISOString().toLowerCase(),
  });
  const purged = await purgeExpiredSendsForUser(env, storage, OWNER);
  assert.equal(purged, 1);
  assert.equal(row(dueId), undefined);
});

test('C2: access counting reads legacy expiration/deletion shapes as future', async (ctx) => {
  const { db, seedSend, row } = await fixture(ctx);
  const future = Date.now() + 7 * DAY;
  const past = Date.now() - DAY;
  const iso = (ms: number) => new Date(ms).toISOString();
  const cases: Array<[string, Record<string, unknown>, boolean]> = [
    ['space expiration, lowercase deletion',
      { expirationDate: iso(future).replace('T', ' '), deletionDate: iso(future + DAY).toLowerCase() }, true],
    ['lowercase expiration, space deletion',
      { expirationDate: iso(future).toLowerCase(), deletionDate: iso(future + DAY).replace('T', ' ') }, true],
    ['date-only deletion', { deletionDate: '2999-01-01' }, true],
    ['padded epoch deletion',
      { deletionDate: `  ${Math.floor(future / 1000)}  ` }, true],
    ['space expiration past',
      { expirationDate: iso(past).replace('T', ' '), deletionDate: iso(future) }, false],
    ['lowercase deletion past', { deletionDate: iso(past).toLowerCase() }, false],
    ['garbage expiration', { expirationDate: 'not-a-date', deletionDate: iso(future) }, false],
  ];
  for (const [label, over, expected] of cases) {
    const id = seedSend(uuid(), over);
    assert.equal(await incrementSendAccessCount(db, id), expected, label);
    assert.equal(row(id).access_count, expected ? 1 : 0, label);
  }
});

test('C3: unknown file-upload state is not ready, only 0 is', async (ctx) => {
  const { env, req, seedSend, row } = await fixture(ctx);
  for (const pending of [3, 'x', 1, 2]) {
    const id = seedSend(uuid(), { type: 1, fileUploadPending: pending });
    const res = await handleAccessSend(req({}, `/api/sends/access/${accessIdOf(id)}`), env, accessIdOf(id));
    assert.equal(res.status, 404, `pending=${String(pending)}`);
    assert.equal(row(id).access_count, 0);
  }
  const readyId = seedSend(uuid(), { type: 1, fileUploadPending: 0 });
  const ready = await handleAccessSend(
    req({}, `/api/sends/access/${accessIdOf(readyId)}`), env, accessIdOf(readyId));
  assert.equal(ready.status, 200);
});

test('C4: illegal file id is sync-isolated and normalized in responses', () => {
  const base = {
    id: uuid(), userId: OWNER, type: 1, name: enc(1), notes: null,
    key: enc(3), passwordHash: null, passwordSalt: null,
    passwordIterations: null, authType: 2, emails: null,
    maxAccessCount: null, accessCount: 0, disabled: false,
    hideEmail: null, createdAt: inDays(-1), updatedAt: inDays(-1),
    expirationDate: null, deletionDate: inDays(7),
  } as unknown as Send;
  const withId = (id: unknown) => ({
    ...base,
    data: JSON.stringify({ fileName: enc(2), id, size: 3, sizeName: '3 Bytes' }),
  }) as Send;
  assert.equal(isValidSendFileId('file-1'), true);
  for (const bad of [42, null, { x: 1 }, '../evil', 'a/b', '..', '', 'a..b', '-lead']) {
    assert.equal(isValidSendFileId(bad), false, JSON.stringify(bad));
    assert.equal(isSendSyncCompatible(withId(bad)), false, JSON.stringify(bad));
    assert.equal((sendToResponse(withId(bad)).file as any).id, '');
    assert.equal((sendToAccessResponse(withId(bad), null).file as any).id, '');
  }
  assert.equal(isSendSyncCompatible(withId('file-1')), true);
  assert.equal((sendToResponse(withId('file-1')).file as any).id, 'file-1');
  assert.equal(trySendFileObjectKey('bad/id', 'file-1'), null);
  assert.equal(trySendFileObjectKey(base.id, '../evil'), null);
  assert.ok(trySendFileObjectKey(base.id, 'file-1'));
});

test('C4: mint/download/upload key failures answer 404/400, never throw', async (ctx) => {
  const { env, req, seedSend, row, storage } = await fixture(ctx);
  // Legacy mint: illegal stored file id is inaccessible, uncounted.
  const legacyId = seedSend(uuid(), {
    type: 1,
    data: { fileName: enc(2), id: '../evil', size: 3, sizeName: '3 Bytes' },
  });
  const mint = await handleAccessSendFile(
    req({}, '/api/x'), env, accessIdOf(legacyId), '../evil');
  assert.equal(mint.status, 404);
  assert.equal(row(legacyId).access_count, 0);

  // V2 mint + download with an illegal send-id segment (valid file
  // id): key construction is captured as the ordinary 404.
  const badSendId = seedSend('bad..send', { type: 1 });
  const send = await storage.getSend(badSendId);
  assert.ok(send);
  const accessToken = await createSendAccessToken(
    badSendId, JWT_SECRET, await sendPasswordVersion(send));
  const mintV2 = await handleAccessSendFileV2(
    new Request('https://vault.test/api/sends/access/file/file-1', {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      body: '{}',
    }), env, 'file-1');
  assert.equal(mintV2.status, 404);
  assert.equal(row(badSendId).access_count, 0);

  const downloadToken = await createSendFileDownloadToken(
    badSendId, 'file-1', JWT_SECRET, await sendPasswordVersion(send));
  const download = await handleDownloadSendFile(
    new Request(`https://vault.test/api/sends/x/file-1?t=${downloadToken}`),
    env, badSendId, 'file-1');
  assert.equal(download.status, 404);

  // Upload routes: illegal stored segment is the mismatch 400.
  const uploadId = seedSend(uuid(), {
    type: 1, fileUploadPending: 1,
    data: { fileName: enc(2), id: '../evil', size: 3, sizeName: '3 Bytes' },
  });
  const mintUpload = await handleGetSendFileUpload(
    req({}, '/api/x', 'GET'), env, OWNER, uploadId, '../evil');
  assert.equal(mintUpload.status, 400);
  const upload = await handleUploadSendFile(
    req({}, '/api/x'), env, OWNER, uploadId, '../evil');
  assert.equal(upload.status, 400);
});

test('C5: deletion echo of the same instant in another spelling is exempt', async (ctx) => {
  const { env, req, seedSend, row } = await fixture(ctx);
  const storedMs = Math.floor((Date.now() + 90 * DAY) / 1000) * 1000;
  const stored = new Date(storedMs).toISOString();
  const offset = new Date(storedMs + 3600000).toISOString().replace('Z', '+01:00');
  const spellings = [
    stored,
    stored.replace('.000Z', 'Z'),
    offset,
    String(Math.floor(storedMs / 1000)),
    stored.replace('T', ' '),
    stored.toLowerCase(),
  ];
  for (const deletionDate of spellings) {
    const id = seedSend(uuid(), { deletionDate: stored });
    const res = await handleUpdateSend(
      req({ deletionDate, notes: enc(9) }, `/api/sends/${id}`, 'PUT'), env, OWNER, id);
    assert.equal(res.status, 200, deletionDate);
    assert.equal(row(id).deletion_date, stored, 'stored spelling retained');
  }
  // A genuinely different far-future date still hits the window.
  const movedId = seedSend(uuid(), { deletionDate: stored });
  const moved = await handleUpdateSend(
    req({ deletionDate: inDays(120) }, `/api/sends/${movedId}`, 'PUT'), env, OWNER, movedId);
  assert.equal(moved.status, 400);
  assert.equal(row(movedId).deletion_date, stored);
});

test('C6: legacy email-auth echo retained; changed/new 501; clear needs proof', async (ctx) => {
  const { env, req, seedSend, row } = await fixture(ctx);
  const legacy = () => seedSend(uuid(), { authType: 0, emails: 'a@example.test' });

  const echoId = legacy();
  const echo = await handleUpdateSend(
    req({ authType: 0, emails: 'a@example.test', notes: enc(9) },
      `/api/sends/${echoId}`, 'PUT'), env, OWNER, echoId);
  assert.equal(echo.status, 200);
  assert.equal(row(echoId).auth_type, 0);
  assert.equal(row(echoId).emails, 'a@example.test');

  const emailsOnlyId = legacy();
  const emailsOnly = await handleUpdateSend(
    req({ emails: ['a@example.test'], notes: enc(9) },
      `/api/sends/${emailsOnlyId}`, 'PUT'), env, OWNER, emailsOnlyId);
  assert.equal(emailsOnly.status, 200);
  assert.equal(row(emailsOnlyId).auth_type, 0);

  const emptyLegacyId = seedSend(uuid(), { authType: 0, emails: null });
  const emptyEcho = await handleUpdateSend(
    req({ authType: 0, emails: null, notes: enc(9) },
      `/api/sends/${emptyLegacyId}`, 'PUT'), env, OWNER, emptyLegacyId);
  assert.equal(emptyEcho.status, 200);
  assert.equal(row(emptyLegacyId).auth_type, 0);

  const changedId = legacy();
  const changed = await handleUpdateSend(
    req({ authType: 0, emails: 'b@example.test' },
      `/api/sends/${changedId}`, 'PUT'), env, OWNER, changedId);
  assert.equal(changed.status, 501);
  assert.equal(row(changedId).emails, 'a@example.test');

  const plainId = seedSend(uuid(), { authType: 2 });
  const newAuth = await handleUpdateSend(
    req({ authType: 0 }, `/api/sends/${plainId}`, 'PUT'), env, OWNER, plainId);
  assert.equal(newAuth.status, 501);
  const newEmails = await handleUpdateSend(
    req({ emails: 'a@example.test' }, `/api/sends/${plainId}`, 'PUT'), env, OWNER, plainId);
  assert.equal(newEmails.status, 501);
  assert.equal(row(plainId).auth_type, 2);

  for (const body of [{ emails: null }, { authType: 2 }]) {
    const clearId = legacy();
    const clear = await handleUpdateSend(
      req(body, `/api/sends/${clearId}`, 'PUT'), env, OWNER, clearId);
    assert.notEqual(clear.status, 200, JSON.stringify(body));
    assert.notEqual(clear.status, 501, JSON.stringify(body));
    assert.equal(row(clearId).auth_type, 0);
    assert.equal(row(clearId).emails, 'a@example.test');
  }
});

test('J3: password-lock 429s carry Retry-After', () => {
  const locked = sendPasswordLockedErrorResponse(90);
  assert.equal(locked.status, 429);
  assert.equal(locked.headers.get('Retry-After'), '90');
  const oauth = sendPasswordLockedOAuthResponse(61);
  assert.equal(oauth.status, 429);
  assert.equal(oauth.headers.get('Retry-After'), '61');
  assert.equal(sendPasswordLockedErrorResponse(0).headers.get('Retry-After'), '1');
  assert.equal(sendPasswordLockedOAuthResponse(0.2).headers.get('Retry-After'), '1');
});
