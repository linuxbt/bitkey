import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { handleBulkDeleteFolders, handleDeleteFolder } from '../src/handlers/folders';
import {
  handleCreateFileSendV2,
  handleCreateSend,
  handlePublicUploadSendFile,
  handleUpdateSend,
  handleUploadSendFile,
} from '../src/handlers/sends-private';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { BlobCleanupError } from '../src/services/blob-store';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { bytesToBase64, encryptBw } from '../webapp/src/lib/crypto';
import { updateSend } from '../webapp/src/lib/api/send';
import type { Send, SendDraft, SessionState } from '../webapp/src/lib/types';

// Loop-9 regressions (3 Medium):
// M1: Send file uploads consume a D1 claim (pending -> claimed ->
// completed, mirroring attachments) so concurrent authenticated and
// signed-token uploads cannot both pass a stale blob-exists read and
// overwrite each other; legacy/completed Sends stay closed, a
// confirmed-failed write releases the claim for retry, and an
// unconfirmed KV cleanup keeps it spent.
// M2: folder deletion (single and bulk) requires master-password +
// step-up proof in the Web Vault; a missing folder or an empty/no-op
// bulk batch never burns a one-time code, and bulk is one request so
// one proof covers the batch.
// M3: removing cipher reprompt (1 -> 0, either alias), revealing a
// Send's hidden creator email (hideEmail true -> false/null), and
// rewriting a cipher or Send key require the same proof; echoing the
// stored values, turning reprompt/hideEmail on, omitting the fields,
// and creating new items stay session-only. The Web Vault echoes the
// stored hideEmail verbatim instead of always sending false.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const proofWith = (recoveryCode: string) => ({ masterPasswordHash: 'proof-hash', recoveryCode });
const DAY = 86400000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // D1-faithful statement mock: batch()/run() surface RETURNING and
  // SELECT rows in `results`, and meta.changes counts trigger writes
  // too (total_changes delta), matching production D1.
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
      return {
        success: true,
        meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) },
        results: [],
      };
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
      } catch (error) {
        if (!nested) sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  // RateLimitService caches table readiness process-wide; a fresh
  // in-memory DB per test needs the table created explicitly.
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const accountKey = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const writes: string[] = [];
  let putImpl: (key: string, body: ReadableStream) => Promise<void> = async (_key, body) => {
    writes.push(await new Response(body).text());
  };
  const env = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    // Stale blob reads: get always misses, so only the D1 claim can
    // stop a second upload from overwriting the first.
    ATTACHMENTS: {
      get: async () => null,
      put: (key: string, body: ReadableStream) => putImpl(key, body),
      delete: async () => {},
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const uploadReq = (url = 'https://vault.test/api/x') => new Request(url, {
    method: 'PUT',
    headers: { 'Content-Length': '7' },
    body: 'payload',
  });
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,NULL,?,?,NULL,NULL,NULL,0,NULL,NULL,0,0,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, (over.type as number) ?? 0, enc(1),
      JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      (over.key as string) ?? enc(3),
      over.hideEmail === null || over.hideEmail === undefined ? null : over.hideEmail ? 1 : 0,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, inDays(30),
      (over.fileUploadPending as number) ?? 0, null
    );
  };
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,?,?,NULL,0,?,?,?,?,?,NULL,NULL)'
    ).run(
      id, OWNER, (over.folderId as string) ?? null, enc(1),
      JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
      (over.reprompt as number) ?? 0, (over.key as string) ?? null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
    );
  };
  const seedFolder = (id: string) => {
    sqlite.prepare(
      "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
    ).run(id, OWNER, enc(5));
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return {
    sqlite, env, req, uploadReq, seedSend, seedCipher, seedFolder, one, writes,
    setPut: (fn: typeof putImpl) => { putImpl = fn; },
  };
}

test('M1: concurrent Send file uploads share one D1 claim; completed stays closed', async (ctx) => {
  const f = await fixture(ctx);
  const created = await handleCreateFileSendV2(f.req({
    type: 1, name: enc(1), key: enc(3), file: { fileName: enc(2) },
    fileLength: 7, deletionDate: inDays(7), hideEmail: true,
  }), f.env, OWNER);
  assert.equal(created.status, 200);
  const info = await created.json() as any;
  const sendId = info.sendResponse.id as string;
  const fileId = info.sendResponse.file.id as string;
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', sendId).s, 1,
    'new file Send starts pending');

  f.setPut(async (_key, body) => {
    const text = await new Response(body).text();
    await new Promise((resolve) => setTimeout(resolve, 25));
    f.writes.push(text);
  });
  const results = await Promise.all([
    handleUploadSendFile(f.uploadReq(), f.env, OWNER, sendId, fileId),
    handleUploadSendFile(f.uploadReq(), f.env, OWNER, sendId, fileId),
    handlePublicUploadSendFile(f.uploadReq(info.url), f.env, sendId, fileId),
    handlePublicUploadSendFile(f.uploadReq(info.url), f.env, sendId, fileId),
  ]);
  assert.deepEqual(results.map((r) => r.status).sort(), [201, 409, 409, 409]);
  assert.deepEqual(f.writes, ['payload'], 'exactly one blob write lands');
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', sendId).s, 0,
    'claimed row promoted to completed');

  // Re-upload after completion is refused even though the blob read is
  // stale (get always misses in this fixture).
  const again = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, sendId, fileId);
  assert.equal(again.status, 409);
  assert.deepEqual(f.writes, ['payload']);

  // A legacy file Send (state 0 by default) can never be claimed, so
  // its stored blob cannot be overwritten after the upgrade.
  f.seedSend('legacy', { type: 1, data: { id: 'legacy-file', fileName: enc(2), size: 7 } });
  const legacy = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, 'legacy', 'legacy-file');
  assert.equal(legacy.status, 409);
  assert.deepEqual(f.writes, ['payload']);
});

test('M1: failed write releases the claim; unconfirmed cleanup keeps it spent', async (ctx) => {
  const f = await fixture(ctx);
  const makeFileSend = async () => {
    const created = await handleCreateFileSendV2(f.req({
      type: 1, name: enc(1), key: enc(3), file: { fileName: enc(2) },
      fileLength: 7, deletionDate: inDays(7),
    }), f.env, OWNER);
    assert.equal(created.status, 200);
    const info = await created.json() as any;
    return { sendId: info.sendResponse.id as string, fileId: info.sendResponse.file.id as string };
  };

  const a = await makeFileSend();
  f.setPut(async () => { throw new Error('Storage unavailable'); });
  let res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, a.sendId, a.fileId);
  assert.equal(res.status, 500);
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', a.sendId).s, 1,
    'confirmed failure releases back to pending');
  f.setPut(async (_key, body) => { f.writes.push(await new Response(body).text()); });
  res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, a.sendId, a.fileId);
  assert.equal(res.status, 201, 'retry after release succeeds');
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', a.sendId).s, 0);

  const b = await makeFileSend();
  f.setPut(async () => { throw new BlobCleanupError('Could not confirm removal'); });
  res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, b.sendId, b.fileId);
  assert.equal(res.status, 500);
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', b.sendId).s, 2,
    'unconfirmed cleanup keeps the claim spent');
  f.setPut(async (_key, body) => { f.writes.push(await new Response(body).text()); });
  res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, b.sendId, b.fileId);
  assert.equal(res.status, 409, 'no retry can overwrite a possible partial blob');
});

test('M2: folder single/bulk deletion requires proof; no-ops never burn a code', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('f1');
  f.seedFolder('f2');
  f.seedCipher('c1', { folderId: 'f1' });

  // Missing folder and no-op bulk batches refuse nothing and burn
  // nothing, even with a valid proof attached.
  let res = await handleDeleteFolder(f.req(proofWith(RECOVERY), 'DELETE'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);
  res = await handleBulkDeleteFolders(f.req({ ids: [], ...proofWith(RECOVERY) }), f.env, OWNER);
  assert.equal(res.status, 204);
  res = await handleBulkDeleteFolders(f.req({ ids: ['missing'], ...proofWith(RECOVERY) }), f.env, OWNER);
  assert.equal(res.status, 204);
  res = await handleBulkDeleteFolders(f.req({ ids: [17] }), f.env, OWNER);
  assert.equal(res.status, 400);

  // Session-only (official-client shape: no body) and master-only are
  // refused with Web Vault guidance; nothing is deleted or unfiled.
  res = await handleDeleteFolder(f.req(undefined, 'DELETE'), f.env, OWNER, 'f1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Deleting a folder/);
  assert.match((await handleDeleteFolder(f.req(undefined, 'DELETE'), f.env, OWNER, 'f1')
    .then((r) => r.json()) as any).message, /Web Vault/);
  res = await handleDeleteFolder(
    f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'), f.env, OWNER, 'f1');
  assert.equal(res.status, 400, 'master password without step-up is not enough');
  assert.ok(f.one('SELECT id FROM folders WHERE id=?', 'f1'));
  assert.equal(f.one('SELECT folder_id AS fid FROM ciphers WHERE id=?', 'c1').fid, 'f1');

  // Full proof deletes and unfiles; the recovery code rotates.
  res = await handleDeleteFolder(f.req(proofWith(RECOVERY), 'DELETE'), f.env, OWNER, 'f1');
  assert.equal(res.status, 204);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  assert.equal(f.one('SELECT id FROM folders WHERE id=?', 'f1'), undefined);
  assert.equal(f.one('SELECT folder_id AS fid FROM ciphers WHERE id=?', 'c1').fid, null);

  // Bulk: session-only refused, old code dead, rotated code covers the
  // whole batch (including a missing id) in one request.
  res = await handleBulkDeleteFolders(f.req({ ids: ['f2', 'missing'] }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.ok(f.one('SELECT id FROM folders WHERE id=?', 'f2'));
  res = await handleBulkDeleteFolders(f.req({ ids: ['f2'], ...proofWith(RECOVERY) }), f.env, OWNER);
  assert.equal(res.status, 400);
  res = await handleBulkDeleteFolders(f.req({ ids: ['f2', 'missing'], ...proofWith(rotated!) }), f.env, OWNER);
  assert.equal(res.status, 204);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.one('SELECT id FROM folders WHERE id=?', 'f2'), undefined);
});

test('M3: cipher reprompt removal and key rewrite require proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { reprompt: 1, key: enc(3) });
  const base = {
    type: 1, name: enc(1),
    login: { username: enc(2), password: enc(4) },
  };

  // reprompt 1 -> 0 (either alias) is refused session-only with Web
  // Vault guidance; non-integer values are rejected outright by the
  // strict reprompt validation. Either way nothing lands.
  for (const [body, pattern] of [
    [{ ...base, reprompt: 0 }, /Web Vault/],
    [{ ...base, Reprompt: 0 }, /Web Vault/],
    [{ ...base, reprompt: false }, /reprompt must be the integer 0 or 1/],
    [{ ...base, reprompt: 2 }, /reprompt must be the integer 0 or 1/],
  ] as const) {
    const res = await handleUpdateCipher(f.req(body, 'PUT'), f.env, OWNER, 'c1');
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.match((await res.json() as any).message, pattern);
  }
  assert.equal(f.one('SELECT reprompt, key FROM ciphers WHERE id=?', 'c1').reprompt, 1);
  assert.equal(f.one('SELECT reprompt, key FROM ciphers WHERE id=?', 'c1').key, enc(3));

  // Echoing stored reprompt/key, omitting both, an ordinary edit, and
  // a client re-wrap of the item key (fresh-IV ciphertext, keyfix)
  // stay session-only; the stored key is retained on a re-wrap.
  for (const body of [
    { ...base, reprompt: 1, key: enc(9) },
    { ...base, reprompt: 1, Key: enc(9) },
    { ...base, reprompt: 1, key: enc(3) },
    { ...base },
    { ...base, reprompt: null },
  ]) {
    const res = await handleUpdateCipher(f.req(body, 'PUT'), f.env, OWNER, 'c1');
    assert.equal(res.status, 200, JSON.stringify(body));
  }

  // Invalid updates and missing ciphers never burn the one-time code.
  let res = await handleUpdateCipher(
    f.req({ ...base, name: 'plaintext', reprompt: 0, ...proofWith(RECOVERY) }, 'PUT'),
    f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  res = await handleUpdateCipher(
    f.req({ ...base, reprompt: 0, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);

  // One proof covers reprompt removal plus key rewrite together, and
  // the refusal without it names both parts.
  res = await handleUpdateCipher(
    f.req({ ...base, reprompt: 0, key: enc(9) }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  const message = (await res.json() as any).message as string;
  assert.match(message, /removing master password reprompt/i);
  assert.match(message, /rewriting an item's key/);
  res = await handleUpdateCipher(
    f.req({ ...base, reprompt: 0, key: enc(9), ...proofWith(RECOVERY) }, 'PUT'),
    f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.one('SELECT reprompt, key FROM ciphers WHERE id=?', 'c1').reprompt, 0);
  assert.equal(f.one('SELECT reprompt, key FROM ciphers WHERE id=?', 'c1').key, enc(9));

  // Turning reprompt back on and first-setting a key on a keyless item
  // (client upgrade of a legacy item, keyfix) stay session-only.
  res = await handleUpdateCipher(f.req({ ...base, reprompt: 1, key: enc(9) }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  f.seedCipher('c2', { reprompt: 0, key: null });
  res = await handleUpdateCipher(f.req({ ...base, reprompt: 0, key: enc(8) }, 'PUT'), f.env, OWNER, 'c2');
  assert.equal(res.status, 200, 'first-setting a per-item key is a client upgrade');
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c2').key, enc(8));
  res = await handleUpdateCipher(f.req({ ...base, reprompt: 1 }, 'PUT'), f.env, OWNER, 'c2');
  assert.equal(res.status, 200, 'turning reprompt on stays session-only');
});

test('M3: Send hideEmail reveal and key rewrite require proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1', { hideEmail: true, key: enc(3) });

  for (const body of [
    { hideEmail: false },
    { HideEmail: false },
    { hideEmail: null },
    { key: enc(9) },
    { Key: enc(9) },
  ]) {
    const res = await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.match((await res.json() as any).message, /Web Vault/);
  }
  assert.equal(f.one('SELECT hide_email AS h, key FROM sends WHERE id=?', 's1').h, 1);
  assert.equal(f.one('SELECT hide_email AS h, key FROM sends WHERE id=?', 's1').key, enc(3));

  // Echoing stored values and omitting both stay session-only.
  for (const body of [{ hideEmail: true, key: enc(3) }, { name: enc(6) }]) {
    const res = await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 200, JSON.stringify(body));
  }

  // Invalid values / missing Send never burn the code.
  let res = await handleUpdateSend(
    f.req({ hideEmail: 'no', ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  res = await handleUpdateSend(
    f.req({ hideEmail: false, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);

  // One proof covers reveal + key rewrite; refusal names both.
  res = await handleUpdateSend(f.req({ hideEmail: false, key: enc(9) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  const message = (await res.json() as any).message as string;
  assert.match(message, /revealing a Send's hidden creator email/i);
  assert.match(message, /rewriting a Send's key/);
  res = await handleUpdateSend(
    f.req({ hideEmail: false, key: enc(9), ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  assert.equal(f.one('SELECT hide_email AS h, key FROM sends WHERE id=?', 's1').h, 0);
  assert.equal(f.one('SELECT hide_email AS h, key FROM sends WHERE id=?', 's1').key, enc(9));

  // Hiding again, then clearing an already-unhidden email, and
  // creating a new Send with hideEmail off stay session-only.
  res = await handleUpdateSend(f.req({ hideEmail: true }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  f.seedSend('s2', { hideEmail: false });
  res = await handleUpdateSend(f.req({ hideEmail: null }, 'PUT'), f.env, OWNER, 's2');
  assert.equal(res.status, 200);
  res = await handleCreateSend(f.req({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    deletionDate: inDays(7), hideEmail: false,
  }), f.env, OWNER);
  assert.equal(res.status, 200);
});

test('Web Vault: hideEmail echoes stored value; folder/reprompt proof wiring', async () => {
  // updateSend must echo the stored hideEmail/key verbatim so an
  // ordinary edit never reveals or re-keys by accident.
  const userEnc = new Uint8Array(32).fill(11);
  const userMac = new Uint8Array(16).fill(12);
  const session = {
    symEncKey: bytesToBase64(userEnc),
    symMacKey: bytesToBase64(userMac),
  } as SessionState;
  const sendKeyMaterial = new Uint8Array(16).fill(13);
  const wrappedKey = await encryptBw(sendKeyMaterial, userEnc, userMac);
  const send = {
    id: 's1', accessId: 'a1', type: 0, key: wrappedKey, hideEmail: true,
    disabled: false, maxAccessCount: null, expirationDate: null,
    deletionDate: inDays(30),
  } as Send;
  const draft = {
    type: 'text', name: 'n', notes: '', text: 't', file: null,
    deletionDays: '30', expirationDays: '0', originalExpirationDays: '0',
    maxAccessCount: '', password: '', hasPassword: false, disabled: false,
  } as SendDraft;
  let payload: any = null;
  const updated = await updateSend(async (_input, init) => {
    payload = JSON.parse(String(init?.body));
    return Response.json({ id: 's1' });
  }, session, send, draft);
  assert.equal(updated.id, 's1');
  assert.equal(payload.hideEmail, true, 'stored hideEmail echoed, not forced false');
  assert.equal(payload.key, wrappedKey, 'stored key echoed');

  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const dialogs = read('../webapp/src/components/vault/VaultDialogs.tsx');
  assert.ok(dialogs.includes('open={!!props.pendingDeleteFolder}'));
  assert.ok((dialogs.match(/SensitiveProofFields/g) || []).length >= 5,
    'folder single/bulk dialogs collect proof');
  const editor = read('../webapp/src/components/vault/VaultEditor.tsx');
  assert.ok(editor.includes('const repromptRemoved = !props.isCreating'),
    'editor shows proof fields when reprompt is turned off');
  const hook = read('../webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(hook.includes('const repromptRemoved = Number(cipher.reprompt || 0) === 1 && !draft.reprompt;'));
  assert.ok(hook.includes('txt_reprompt_removal_and_attachment_delete_separate'),
    'reprompt removal + attachment deletion cannot share one one-time proof');
  assert.ok(hook.includes('await deleteFolder(authedFetch, id, await sensitiveProof(proof));'));
  assert.ok(hook.includes('await bulkDeleteFolders(authedFetch, ids, await sensitiveProof(proof));'));
  const vaultApi = read('../webapp/src/lib/api/vault.ts');
  assert.ok(vaultApi.includes('body: JSON.stringify({ ids: uniqueIds, ...proof })'),
    'bulk folder delete is a single proof-carrying request');
});
