import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { getRevisionDate, updateRevisionDate } from '../src/services/storage-revision-repo';
import { putBlobObject, getSendFileObjectKey, getAttachmentObjectKey } from '../src/services/blob-store';
import {
  handleBulkPermanentDeleteCiphers,
  handleDeleteCipherCompat,
  handleDeleteCipherCompat,
  handleCreateCipher,
  handleUpdateCipher,
} from '../src/handlers/ciphers';
import { handleCreateAttachment, handleUpdateAttachmentMetadata } from '../src/handlers/attachments';
import { handleGetSends, handleUpdateSend } from '../src/handlers/sends-private';
import { handleAccessSend, handleAccessSendFile, handleDownloadSendFile } from '../src/handlers/sends-public';
import { purgeAllExpiredSends, sendToResponse } from '../src/handlers/sends-shared';
import { handleUpdateDomains } from '../src/handlers/domains';
import { handleSetKeys } from '../src/handlers/accounts';
import type { Env, Send } from '../src/types';

// Deep60 data-sync regressions:
// (15) card/identity + attachment fileName/key plaintext must be rejected
//      at write time, not merely masked in responses;
// (16) a Send past its deletion date is purged (row + blob) and cannot
//      be edited back to life;
// (17) domain-rule and setKeys changes advance the sync revision, and
//      revision bumps are strictly monotonic;
// (18) a file Send allows exactly maxAccessCount downloads (=1 works);
// (+)  permanent cipher delete removes rows before attachment blobs.
// Runs standalone: tsx --import ./scripts/offline-workers-loader.mjs --test

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) " +
    "VALUES('owner','owner@example.test','verifier','key',0,600000,'stamp','now','now')"
  ).run();

  const blobs = new Map<string, { value: ArrayBuffer; metadata: any }>();
  const kv = {
    async put(key: string, value: any, options: any) {
      const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : new Uint8Array(value);
      blobs.set(key, { value: bytes.slice().buffer as ArrayBuffer, metadata: options?.metadata });
    },
    async getWithMetadata(key: string) {
      const hit = blobs.get(key);
      return hit ? { value: hit.value, metadata: hit.metadata } : { value: null, metadata: null };
    },
    async delete(key: string) { blobs.delete(key); },
  };
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
    ATTACHMENTS_KV: kv,
    NOTIFICATIONS_HUB: {
      idFromName: (id: string) => id,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const request = (body: unknown, method = 'POST') => new Request('https://vault.example.test/api/x', {
    method,
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const count = (sql: string, ...args: any[]) =>
    Number((sqlite.prepare(sql).get(...args) as any).n);
  return { sqlite, db, env, storage, blobs, request, count };
}

const sendRow = (over: Partial<Send> = {}): Send => ({
  id: crypto.randomUUID(), userId: 'owner', type: 0, name: enc(1), notes: null,
  data: JSON.stringify({ text: enc(2) }), key: enc(3),
  passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 2,
  emails: null, maxAccessCount: null, accessCount: 0, disabled: false, hideEmail: null,
  createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  expirationDate: null, deletionDate: new Date(Date.now() + 86400000).toISOString(),
  ...over,
} as Send);

test('(15) plaintext card/identity fields are rejected, EncString and empty fields pass', async (ctx) => {
  const f = await fixture(ctx);
  const card = { cardholderName: enc(1), brand: enc(2), number: enc(3), expMonth: enc(4), expYear: enc(5), code: enc(6) };

  const plainCard = await handleCreateCipher(
    f.request({ type: 3, name: enc(7), card: { ...card, number: '4111111111111111' } }), f.env, 'owner');
  assert.equal(plainCard.status, 400);

  const pascalCard = await handleCreateCipher(
    f.request({ type: 3, name: enc(7), card: { ...card, Number: '4111111111111111' } }), f.env, 'owner');
  assert.equal(pascalCard.status, 400);

  const plainIdentity = await handleCreateCipher(
    f.request({ type: 4, name: enc(7), identity: { firstName: enc(1), ssn: '123-45-6789' } }), f.env, 'owner');
  assert.equal(plainIdentity.status, 400);

  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 0, 'nothing plaintext reached storage');

  const okCard = await handleCreateCipher(
    f.request({ type: 3, name: enc(7), card: { ...card, code: null, expMonth: '' } }), f.env, 'owner');
  assert.equal(okCard.status, 200);
  const okIdentity = await handleCreateCipher(
    f.request({ type: 4, name: enc(7), identity: { firstName: enc(1), ssn: null } }), f.env, 'owner');
  assert.equal(okIdentity.status, 200);
});

test('(15) plaintext attachment fileName/key are rejected on create, metadata update and cipher update', async (ctx) => {
  const f = await fixture(ctx);
  const created = await handleCreateCipher(f.request({ type: 1, name: enc(1), login: {} }), f.env, 'owner');
  assert.equal(created.status, 200);
  const cipher = await created.json() as any;

  assert.equal((await handleCreateAttachment(
    f.request({ fileName: 'passport.pdf', key: enc(2), fileSize: 3 }), f.env, 'owner', cipher.id)).status, 400);
  assert.equal((await handleCreateAttachment(
    f.request({ fileName: enc(2), key: 'raw-key-material', fileSize: 3 }), f.env, 'owner', cipher.id)).status, 400);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments'), 0);

  const ok = await handleCreateAttachment(
    f.request({ fileName: enc(2), key: enc(3), fileSize: 3 }), f.env, 'owner', cipher.id);
  assert.equal(ok.status, 200);
  const attachmentId = (await ok.json() as any).attachmentId;

  assert.equal((await handleUpdateAttachmentMetadata(
    f.request({ fileName: 'renamed.pdf' }, 'PUT'), f.env, 'owner', cipher.id, attachmentId)).status, 400);
  assert.equal((await handleUpdateAttachmentMetadata(
    f.request({ key: 'raw' }, 'PUT'), f.env, 'owner', cipher.id, attachmentId)).status, 400);
  // Echoing the stored metadata is session-only; an actual fileName
  // rewrite takes master-password + step-up proof (loop7).
  assert.equal((await handleUpdateAttachmentMetadata(
    f.request({ fileName: enc(2), key: enc(3) }, 'PUT'), f.env, 'owner', cipher.id, attachmentId)).status, 200);
  assert.equal((await handleUpdateAttachmentMetadata(
    f.request({ fileName: enc(9) }, 'PUT'), f.env, 'owner', cipher.id, attachmentId)).status, 400);

  // Embedded metadata in a full cipher update is held to the same rule.
  const embedded = await handleUpdateCipher(f.request({
    type: 1, name: enc(1), login: {},
    attachments2: { [attachmentId]: { fileName: 'passport.pdf', key: enc(3) } },
  }, 'PUT'), f.env, 'owner', cipher.id);
  assert.equal(embedded.status, 400);
  const stored = f.sqlite.prepare('SELECT file_name FROM attachments WHERE id = ?').get(attachmentId) as any;
  assert.equal(stored.file_name, enc(2));
});

test('(16) Send past deletion date is purged (row + blob) and cannot be edited back to life', async (ctx) => {
  const f = await fixture(ctx);
  const past = new Date(Date.now() - 60000).toISOString();
  const fileId = crypto.randomUUID();
  const expiredFile = sendRow({
    type: 1, deletionDate: past,
    data: JSON.stringify({ id: fileId, fileName: enc(4), size: 3 }),
  });
  await f.storage.saveSend(expiredFile);
  await putBlobObject(f.env, getSendFileObjectKey(expiredFile.id, fileId), 'abc', { size: 3 });
  assert.ok(f.blobs.has(getSendFileObjectKey(expiredFile.id, fileId)));

  const revive = await handleUpdateSend(f.request({
    deletionDate: new Date(Date.now() + 7 * 86400000).toISOString(),
  }, 'PUT'), f.env, 'owner', expiredFile.id);
  assert.equal(revive.status, 404);
  assert.equal(await f.storage.getSend(expiredFile.id), null, 'row purged');
  assert.equal(f.blobs.has(getSendFileObjectKey(expiredFile.id, fileId)), false, 'blob purged');

  // Owner list sweeps the user's other expired sends; public access too.
  const expiredText = sendRow({ deletionDate: past });
  const liveText = sendRow();
  await f.storage.saveSend(expiredText);
  await f.storage.saveSend(liveText);
  const list = await handleGetSends(f.request(undefined, 'GET'), f.env, 'owner');
  assert.equal(list.status, 200);
  const listed = (await list.json() as any).data.map((s: any) => s.id);
  assert.deepEqual(listed, [liveText.id]);

  const expiredPublic = sendRow({ deletionDate: past });
  await f.storage.saveSend(expiredPublic);
  const access = await handleAccessSend(
    f.request({}), f.env, sendToResponse(expiredPublic).accessId);
  assert.equal(access.status, 404);
  assert.equal(await f.storage.getSend(expiredPublic.id), null);

  // Instance sweep (scheduled trigger) drains what lazy paths missed.
  const swept = sendRow({ deletionDate: past });
  await f.storage.saveSend(swept);
  assert.equal(await purgeAllExpiredSends(f.env), 1);
  assert.equal(await f.storage.getSend(swept.id), null);
  assert.ok(await f.storage.getSend(liveText.id), 'live send untouched');
});

test('(18) file Send allows exactly maxAccessCount downloads, including 1', async (ctx) => {
  const f = await fixture(ctx);
  for (const max of [1, 2]) {
    const fileId = crypto.randomUUID();
    const send = sendRow({
      type: 1, maxAccessCount: max,
      data: JSON.stringify({ id: fileId, fileName: enc(5), size: 3 }),
    });
    await f.storage.saveSend(send);
    await putBlobObject(f.env, getSendFileObjectKey(send.id, fileId), 'abc', { size: 3 });
    const accessId = sendToResponse(send).accessId;

    for (let i = 0; i < max; i++) {
      const access = await handleAccessSendFile(f.request({}), f.env, accessId, fileId);
      assert.equal(access.status, 200, `max=${max} access ${i + 1}`);
      const { url } = await access.json() as any;
      const token = new URL(url).searchParams.get('t');
      const download = await handleDownloadSendFile(
        new Request(`https://vault.example.test/api/sends/${send.id}/${fileId}?t=${token}`),
        f.env, send.id, fileId);
      assert.equal(download.status, 200, `max=${max} download ${i + 1}`);
      assert.equal(await download.text(), 'abc');
    }
    const extra = await handleAccessSendFile(f.request({}), f.env, accessId, fileId);
    assert.equal(extra.status, 404, `max=${max} exhausted after exactly ${max}`);
  }
});

test('(17) revision bumps are strictly monotonic, even same-ms and after clock regression', async (ctx) => {
  const f = await fixture(ctx);
  let previous = await getRevisionDate(f.db, 'owner');
  for (let i = 0; i < 50; i++) {
    const next = await updateRevisionDate(f.db, 'owner');
    assert.ok(next > previous, `${next} > ${previous}`);
    previous = next;
  }
  // Stored value ahead of wall clock (skew / future stamp): still advances.
  f.sqlite.prepare("UPDATE user_revisions SET revision_date = '2099-01-01T00:00:00.000Z' WHERE user_id = 'owner'").run();
  const bumped = await updateRevisionDate(f.db, 'owner');
  assert.ok(bumped > '2099-01-01T00:00:00.000Z');
  assert.equal(await getRevisionDate(f.db, 'owner'), bumped);
});

test('(17) domain-rule change and setKeys advance the sync revision', async (ctx) => {
  const f = await fixture(ctx);
  const clientHash = Buffer.alloc(32, 7).toString('base64');
  const verifier = await new AuthService(f.env).hashPasswordServer(clientHash);
  f.sqlite.prepare('UPDATE users SET master_password_hash = ? WHERE id = ?').run(verifier, 'owner');

  const before = await updateRevisionDate(f.db, 'owner');
  const domains = await handleUpdateDomains(f.request({
    equivalentDomains: [['example.com', 'example.net']],
    masterPasswordHash: clientHash,
  }, 'PUT'), f.env, 'owner');
  assert.equal(domains.status, 200);
  const afterDomains = await getRevisionDate(f.db, 'owner');
  assert.ok(afterDomains > before, 'domain change bumped revision');

  // Revoking the rule bumps again, so iOS can pull the removal.
  const revoke = await handleUpdateDomains(f.request({
    equivalentDomains: [],
    masterPasswordHash: clientHash,
  }, 'PUT'), f.env, 'owner');
  assert.equal(revoke.status, 200);
  const afterRevoke = await getRevisionDate(f.db, 'owner');
  assert.ok(afterRevoke > afterDomains, 'domain revoke bumped revision');

  const wrapped = `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}`;
  const setKeys = await handleSetKeys(f.request({
    masterPasswordHash: clientHash, key: wrapped,
  }), f.env, 'owner');
  assert.equal(setKeys.status, 200);
  assert.ok(await getRevisionDate(f.db, 'owner') > afterRevoke, 'setKeys bumped revision');
});

test('bulk permanent delete removes cipher rows before attachment blobs', async (ctx) => {
  const f = await fixture(ctx);
  const created = await handleCreateCipher(f.request({ type: 1, name: enc(1), login: {} }), f.env, 'owner');
  const cipher = await created.json() as any;
  const attachment = await handleCreateAttachment(
    f.request({ fileName: enc(2), key: enc(3), fileSize: 3 }), f.env, 'owner', cipher.id);
  const attachmentId = (await attachment.json() as any).attachmentId;
  const blobKey = getAttachmentObjectKey(cipher.id, attachmentId);
  await putBlobObject(f.env, blobKey, 'abc', { size: 3 });

  const clientHash = Buffer.alloc(32, 7).toString('base64');
  const verifier = await new AuthService(f.env).hashPasswordServer(clientHash);
  f.sqlite.prepare('UPDATE users SET master_password_hash = ? WHERE id = ?').run(verifier, 'owner');
  // Permanent delete requires trash first.
  assert.equal((await handleDeleteCipherCompat(f.request(undefined, 'DELETE'), f.env, 'owner', cipher.id)).status, 200);
  // If the row delete fails, blobs must survive (delete is retryable).
  const originalBulkDelete = StorageService.prototype.bulkDeleteCiphers;
  ctx.mock.method(StorageService.prototype, 'bulkDeleteCiphers', async () => {
    throw new Error('simulated row-delete failure');
  });
  await assert.rejects(
    handleBulkPermanentDeleteCiphers(f.request({ ids: [cipher.id], masterPasswordHash: clientHash }), f.env, 'owner'));
  assert.ok(f.blobs.has(blobKey), 'blob intact after failed row delete');
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers WHERE id = ?', cipher.id), 1);
  ctx.mock.method(StorageService.prototype, 'bulkDeleteCiphers', originalBulkDelete);

  const ok = await handleBulkPermanentDeleteCiphers(f.request({ ids: [cipher.id], masterPasswordHash: clientHash }), f.env, 'owner');
  assert.equal(ok.status, 204);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers WHERE id = ?', cipher.id), 0);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM attachments WHERE id = ?', attachmentId), 0);
  assert.equal(f.blobs.has(blobKey), false, 'blob removed after rows');
});
