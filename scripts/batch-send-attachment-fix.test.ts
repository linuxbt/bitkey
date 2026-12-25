import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRenewAttachmentUpload } from '../src/handlers/attachments';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { bytesToBase64, encryptBw } from '../webapp/src/lib/crypto';
import { updateSend } from '../webapp/src/lib/api/send';
import type { Send, SendDraft, SessionState } from '../webapp/src/lib/types';

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

test('Web combined edit: removing Send password sends authType None, hidden echoes', async () => {
  const userEnc = new Uint8Array(32).fill(11);
  const userMac = new Uint8Array(16).fill(12);
  const session = {
    symEncKey: bytesToBase64(userEnc),
    symMacKey: bytesToBase64(userMac),
  } as SessionState;
  const wrappedKey = await encryptBw(new Uint8Array(16).fill(13), userEnc, userMac);
  const send = {
    id: 's1', accessId: 'a1', type: 0, key: wrappedKey, hideEmail: false,
    text: { text: enc(2), hidden: true },
    disabled: false, maxAccessCount: null, expirationDate: null,
    deletionDate: new Date(Date.now() + 30 * 86400000).toISOString(),
  } as Send;
  const draft = {
    type: 'text', name: 'n', notes: '', text: 't', textHidden: true, file: null,
    deletionDays: '30', expirationDays: '0', originalExpirationDays: '0',
    maxAccessCount: '', password: '', hasPassword: false, disabled: false,
  } as SendDraft;
  let payload: any = null;
  await updateSend(async (_input, init) => {
    payload = JSON.parse(String(init?.body));
    return Response.json({ id: 's1' });
  }, session, send, draft, undefined, true);
  // Empty password alone means "unchanged" server-side; authType None
  // is what actually clears it in the combined update.
  assert.equal(payload.authType, 2);
  assert.equal(payload.password, '');
  assert.equal(payload.text.hidden, true, 'stored hidden flag echoed, not forced false');
});

test('Web edit: file Send editor hides the file picker', () => {
  const page = readFileSync(new URL('../webapp/src/components/SendsPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /textHidden: !!send\.text\?\.hidden/);
  assert.match(page, /isCreating \? \([\s\S]{0,400}type="file"/);
});

test('attachment upload token renew: pending only, owner only', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({ success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare, batch: async (stmts: any[]) => Promise.all(stmts.map((s) => s.run())) };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run();
  const cipherId = '11111111-1111-4111-8111-111111111111';
  const attachmentId = '22222222-2222-4222-8222-222222222222';
  const data = JSON.stringify({ id: cipherId, userId: 'u1', type: 1, name: enc(1), login: {} });
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at,deleted_at) VALUES(?,?,1,?,NULL,0,?,0,NULL,?,?,NULL)'
  ).run(cipherId, 'u1', enc(1), data, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,1,?)'
  ).run(attachmentId, cipherId, enc(3), 3, '3 Bytes', enc(4), Date.now());
  const blobs = new Map<string, unknown>();
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-chars-long!!',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS_KV: {
      async put(key: string, value: unknown) { blobs.set(key, value); },
      async getWithMetadata(key: string) {
        return blobs.has(key) ? { value: blobs.get(key), metadata: null } : { value: null, metadata: null };
      },
      async delete(key: string) { blobs.delete(key); },
    },
  } as unknown as Env;
  const req = () => new Request(`https://vault.test/api/ciphers/${cipherId}/attachment/${attachmentId}/renew`);

  let res = await handleRenewAttachmentUpload(req(), env, 'u1', cipherId, attachmentId);
  assert.equal(res.status, 200);
  const body: any = await res.json();
  assert.equal(body.attachmentId, attachmentId);
  assert.match(body.url, new RegExp(`/api/ciphers/${cipherId}/attachment/${attachmentId}\\?`));
  assert.match(body.url, /token=/);

  // Another user gets nothing.
  res = await handleRenewAttachmentUpload(req(), env, 'someone-else', cipherId, attachmentId);
  assert.equal(res.status, 404);

  // Claimed/completed rows never renew.
  sqlite.prepare('UPDATE attachments SET upload_pending = 0 WHERE id = ?').run(attachmentId);
  res = await handleRenewAttachmentUpload(req(), env, 'u1', cipherId, attachmentId);
  assert.equal(res.status, 409);
});
