import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleGetTwoFactorYubiKey, handlePutTwoFactorYubiKey } from '../src/handlers/accounts';
import {
  handleCreateAttachment,
  handleDeleteAttachment,
  handleRenewAttachmentUpload,
} from '../src/handlers/attachments';
import { cipherToResponse, normalizeCipherForStorage } from '../src/handlers/ciphers';
import {
  isSendAvailable,
  sendToAccessResponse,
  sendToResponse,
} from '../src/handlers/sends-shared';
import { LIMITS } from '../src/config/limits';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { freshActorAfterProof } from '../src/services/sensitive-operation';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import {
  cleanupExpiredPendingAttachments,
  PENDING_ATTACHMENT_TTL_MS,
} from '../src/services/storage-attachment-repo';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { incrementSendAccessCount } from '../src/services/storage-send-repo';
import type { Cipher, Env, Send } from '../src/types';

// deep19440 batch 1 (server auth + items):
// 1. getAuthContext/getLoginLookup/freshActorAfterProof anchor to
//    the D1 primary (prepare + batch on the same session handle);
//    ordinary getUserById stays unanchored.
// 2. YubiKey identical resubmit (no step-up) omits YubicoClientId
//    as well as the secret; the step-up-proven read still shows both.
// 3. Pending attachment TTL 24h -> 2h, single-sourced; renew does
//    not reset the pending clock.
// 4. CreatedAt/UpdatedAt/preserveRevisionDate/PreserveRevisionDate
//    never persist or echo, and are never folded into createdAt.
// 5. Send responses whitelist data by type before normalizing.
// 6. isSendAvailable + incrementSendAccessCount read expiration /
//    deletion in ISO and epoch shapes; garbage fails closed.
// 7. Attachment create/delete responses hide other pending/claimed
//    rows (create keeps completed + the new row).

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();
const epochSecInDays = (days: number) =>
  String(Math.floor((Date.now() + days * 86400000) / 1000));
const epochMsInDays = (days: number) => String(Date.now() + days * 86400000);

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const calls = {
    sessions: [] as string[],
    prepares: [] as string[],
    batches: [] as Array<{ handle: string; statements: string[] }>,
  };
  const makePrepare = (handle: string) => (sql: string, values: any[] = []): any => {
    calls.prepares.push(handle);
    return {
      __handle: handle,
      __sql: sql,
      bind: (...args: any[]) => makePrepare(handle)(sql, args),
      run: async () => {
        if (/RETURNING/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, meta: { changes: results.length }, results };
        }
        return {
          success: true,
          meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
        };
      },
      first: async () => sqlite.prepare(sql).get(...values) ?? null,
      all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
    };
  };
  const makeBatch = (handle: string) => async (statements: any[]) => {
    calls.batches.push({
      handle,
      statements: statements.map((statement) => statement.__handle),
    });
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
  const accountKey = createHash('sha256').update('deep19440-account-key').digest().toString('base64'); // constant byte is low-entropy
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_recovery_code,yubikey_key1,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active',?,'cccccccccccc','now','now')"
  ).run(OWNER, await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code'));
  const blobs = new Map<string, { value: ArrayBuffer; metadata: any }>();
  const kv = {
    async put(key: string, value: any, options: any) {
      const bytes = typeof value === 'string'
        ? new TextEncoder().encode(value)
        : new Uint8Array(value);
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
    JWT_SECRET: 'j'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS_KV: kv,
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
  const seedCipher = (id: string) => {
    const data = JSON.stringify({
      id, userId: OWNER, type: 1, name: enc(1), notes: null, favorite: false,
      reprompt: 0, key: null, login: { username: enc(2) },
      createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
      deletedAt: null, deletedDate: null, archivedAt: null, archivedDate: null,
    });
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at,deleted_at) VALUES(?,?,1,?,NULL,0,?,0,NULL,?,?,NULL)'
    ).run(id, OWNER, enc(1), data, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedAttachment = (cipherId: string, id: string, pending: number, since: number | null) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)'
    ).run(id, cipherId, enc(3), 3, '3 Bytes', enc(4), pending, since);
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const resetCalls = () => {
    calls.sessions = [];
    calls.prepares = [];
    calls.batches = [];
  };
  return { sqlite, db, env, req, seedCipher, seedAttachment, one, calls, resetCalls };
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

test('deep19440-1: auth lookups anchor to primary, same handle prepares and batches', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);

  f.resetCalls();
  const auth = await storage.getAuthContext(OWNER, 'device-1');
  assert.equal(auth.user?.id, OWNER);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.deepEqual(f.calls.batches, [{ handle: 'session', statements: ['session', 'session'] }]);

  f.resetCalls();
  const lookup = await storage.getLoginLookup('owner@example.test', 'device-1');
  assert.equal(lookup.user?.id, OWNER);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.equal(f.calls.batches.length, 1);
  assert.equal(f.calls.batches[0].handle, 'session');
  assert.ok(f.calls.batches[0].statements.every((handle) => handle === 'session'));

  // Ordinary reads stay unanchored.
  f.resetCalls();
  const user = await storage.getUserById(OWNER);
  assert.equal(user?.id, OWNER);
  assert.deepEqual(f.calls.sessions, []);
  assert.ok(f.calls.prepares.every((handle) => handle === 'base'));

  // The post-proof freshness re-read is anchored.
  f.resetCalls();
  const fresh = await freshActorAfterProof(storage, user!);
  assert.equal(fresh?.id, OWNER);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.ok(f.calls.prepares.every((handle) => handle === 'session'));
});

test('deep19440-2: YubiKey identical resubmit omits client id and secret', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare('INSERT INTO config(key,value) VALUES(?,?),(?,?)').run(
    'globalSettings__yubico__clientId', 'client-123',
    'globalSettings__yubico__key', 'secret-456'
  );
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const resubmit = await handlePutTwoFactorYubiKey(
    f.req({ masterPasswordHash: 'proof', key1: 'cccccccccccc' }, 'PUT'), f.env, OWNER);
  assert.equal(resubmit.status, 200, await resubmit.clone().text());
  const body: any = await resubmit.json();
  assert.equal(body.YubicoConfigured, true);
  assert.equal(body.YubicoCanManage, true);
  assert.equal('YubicoClientId' in body, false);
  assert.equal('YubicoSecretKey' in body, false);

  // The step-up-proven read still discloses both to the admin.
  const proven = await handleGetTwoFactorYubiKey(
    f.req({ masterPasswordHash: 'proof', recoveryCode: RECOVERY }), f.env, OWNER);
  assert.equal(proven.status, 200, await proven.clone().text());
  const provenBody: any = await proven.json();
  assert.equal(provenBody.YubicoClientId, 'client-123');
  assert.equal(provenBody.YubicoSecretKey, 'secret-456');
});

test('deep19440-3: pending TTL is 2h single-sourced; renew keeps the clock', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(LIMITS.storage.pendingUploadTtlMs, 2 * 60 * 60 * 1000);
  assert.equal(PENDING_ATTACHMENT_TTL_MS, LIMITS.storage.pendingUploadTtlMs);

  f.seedCipher('c1');
  const now = Date.now();
  f.seedAttachment('c1', 'a-old', 1, now - PENDING_ATTACHMENT_TTL_MS - 1000);
  f.seedAttachment('c1', 'a-young', 1, now - PENDING_ATTACHMENT_TTL_MS + 60000);
  f.seedAttachment('c1', '11111111-1111-4111-8111-111111111111', 0, null);
  assert.equal(await cleanupExpiredPendingAttachments(f.env.DB, now), 1);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM attachments WHERE id='a-old'").n, 0);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM attachments WHERE id='a-young'").n, 1);
  assert.equal(f.one("SELECT COUNT(*) AS n FROM attachments WHERE id='11111111-1111-4111-8111-111111111111'").n, 1);

  // Renew reissues the token but never resets upload_pending_since,
  // so it cannot extend a pending row past the TTL.
  const since = f.one("SELECT upload_pending_since AS s FROM attachments WHERE id='a-young'").s;
  const renewed = await handleRenewAttachmentUpload(f.req(undefined, 'GET'), f.env, OWNER, 'c1', 'a-young');
  assert.equal(renewed.status, 200, await renewed.clone().text());
  assert.equal(
    f.one("SELECT upload_pending_since AS s FROM attachments WHERE id='a-young'").s, since);
});

test('deep19440-4: cipher date aliases and preserve flag never persist or echo', () => {
  const cipher = {
    id: 'c1', userId: OWNER, type: 1, name: enc(1), notes: null, favorite: false,
    reprompt: 0, key: null, login: { username: enc(2) },
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-02T00:00:00.000Z',
    CreatedAt: '1999-01-01T00:00:00.000Z', UpdatedAt: '1999-01-02T00:00:00.000Z',
    preserveRevisionDate: true, PreserveRevisionDate: true,
    archivedAt: null, deletedAt: null,
  } as unknown as Cipher;
  normalizeCipherForStorage(cipher);
  const record = cipher as unknown as Record<string, unknown>;
  for (const key of ['CreatedAt', 'UpdatedAt', 'preserveRevisionDate', 'PreserveRevisionDate']) {
    assert.equal(key in record, false, key);
  }
  assert.equal(cipher.createdAt, '2026-01-01T00:00:00.000Z', 'not folded over');
  assert.equal(cipher.updatedAt, '2026-01-02T00:00:00.000Z');

  // No camelCase stamp: the PascalCase value is dropped, not folded in.
  const legacy = { ...cipher, CreatedAt: '1999-01-01T00:00:00.000Z' } as unknown as Cipher;
  delete (legacy as unknown as Record<string, unknown>).createdAt;
  normalizeCipherForStorage(legacy);
  assert.equal((legacy as unknown as Record<string, unknown>).createdAt, undefined);

  // Storage payload and response strip the same set (legacy rows).
  const stored = JSON.parse(buildCipherData({
    ...cipher,
    CreatedAt: '1999-01-01T00:00:00.000Z', UpdatedAt: '1999-01-02T00:00:00.000Z',
    preserveRevisionDate: true, PreserveRevisionDate: true,
  } as unknown as Cipher, null));
  for (const key of ['CreatedAt', 'UpdatedAt', 'preserveRevisionDate', 'PreserveRevisionDate']) {
    assert.equal(key in stored, false, `stored ${key}`);
  }
  const response: any = cipherToResponse({
    ...cipher,
    CreatedAt: '1999-01-01T00:00:00.000Z', UpdatedAt: '1999-01-02T00:00:00.000Z',
    preserveRevisionDate: true, PreserveRevisionDate: true,
  } as unknown as Cipher, []);
  for (const key of ['CreatedAt', 'UpdatedAt', 'preserveRevisionDate', 'PreserveRevisionDate']) {
    assert.equal(key in response, false, `response ${key}`);
  }
  assert.equal(response.creationDate, '2026-01-01T00:00:00.000Z');
  assert.equal(response.revisionDate, '2026-01-02T00:00:00.000Z');
});

test('deep19440-5: Send responses whitelist data by type', () => {
  const text = sendToResponse(makeSend({
    data: JSON.stringify({
      text: enc(2), hidden: 'false',
      fileName: enc(4), id: 'f1', size: 5, sizeName: '5 Bytes', junk: 'x',
    }),
  }));
  assert.deepEqual(Object.keys(text.text).sort(), ['hidden', 'text']);
  assert.equal(text.text.hidden, false);
  assert.equal(text.file, null);

  const file = sendToResponse(makeSend({
    type: 1,
    data: JSON.stringify({
      fileName: enc(4), id: 'f1', size: 123, sizeName: 42,
      text: enc(2), hidden: true, junk: 'x',
    }),
  }));
  assert.deepEqual(Object.keys(file.file).sort(), ['fileName', 'id', 'size', 'sizeName']);
  assert.equal(file.file.size, '123', 'size normalized after filtering');
  assert.equal(typeof file.file.sizeName, 'string');
  assert.equal(file.text, null);

  const access: any = sendToAccessResponse(makeSend({
    type: 1,
    data: JSON.stringify({ fileName: enc(4), id: 'f1', size: 5, text: enc(2), junk: 1 }),
  }), null);
  assert.deepEqual(Object.keys(access.file).sort(), ['fileName', 'id', 'size']);
});

test('deep19440-6: Send availability and increment agree on epoch/ISO/garbage', async (ctx) => {
  assert.equal(isSendAvailable(makeSend({ expirationDate: epochSecInDays(1) })), true);
  assert.equal(isSendAvailable(makeSend({ expirationDate: epochMsInDays(1) })), true);
  assert.equal(isSendAvailable(makeSend({ expirationDate: epochSecInDays(-1) })), false);
  assert.equal(isSendAvailable(makeSend({ expirationDate: 'garbage' })), false);
  assert.equal(isSendAvailable(makeSend({ expirationDate: null })), true);

  const f = await fixture(ctx);
  const seed = (id: string, expiration: string | null, deletion: string) => {
    f.sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,data,key,auth_type,access_count,disabled,created_at,updated_at,expiration_date,deletion_date) VALUES(?,?,0,?,?,?,2,0,0,?,?,?,?)'
    ).run(id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', expiration, deletion);
  };
  const cases: Array<[string, string | null, string, boolean]> = [
    ['iso', null, inDays(7), true],
    ['exp-empty-del-epoch-sec', '', epochSecInDays(7), true],
    ['exp-blank-del-epoch-ms', '   ', epochMsInDays(7), true],
    ['exp-epoch', epochSecInDays(1), inDays(7), true],
    ['exp-epoch-past', epochSecInDays(-1), inDays(7), false],
    ['exp-garbage', 'zzzz', inDays(7), false],
    ['exp-iso-past', inDays(-1), inDays(7), false],
    ['del-garbage', null, 'zzzz', false],
    ['del-empty', null, '', false],
    ['del-epoch-past', null, epochMsInDays(-1), false],
    ['del-invalid-iso', null, '2999-99-99T00:00:00.000Z', false],
    ['date-only', inDays(2).slice(0, 10), inDays(7).slice(0, 10), true],
  ];
  for (const [id, expiration, deletion, expected] of cases) {
    seed(id, expiration, deletion);
    assert.equal(await incrementSendAccessCount(f.env.DB, id), expected, id);
    assert.equal(
      f.one('SELECT access_count AS n FROM sends WHERE id=?', id).n,
      expected ? 1 : 0, `${id} count`);
  }
});

test('deep19440-7: attachment create/delete responses hide pending/claimed', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  f.seedAttachment('c1', '11111111-1111-4111-8111-111111111111', 0, null);
  f.seedAttachment('c1', '22222222-2222-4222-8222-222222222222', 1, Date.now());
  f.seedAttachment('c1', '33333333-3333-4333-8333-333333333333', 2, Date.now());

  const created = await handleCreateAttachment(
    f.req({ fileName: enc(5), key: enc(6), fileSize: 3 }), f.env, OWNER, 'c1');
  assert.equal(created.status, 200, await created.clone().text());
  const createdBody: any = await created.json();
  const createdIds = new Set(createdBody.cipherResponse.attachments.map((a: any) => a.id));
  assert.deepEqual(createdIds, new Set(['11111111-1111-4111-8111-111111111111', createdBody.attachmentId]));

  // Pending rollback delete: response shows completed only — the
  // claimed row and the just-created pending row stay hidden.
  const deleted = await handleDeleteAttachment(
    f.req(undefined, 'DELETE'), f.env, OWNER, 'c1', '22222222-2222-4222-8222-222222222222');
  assert.equal(deleted.status, 200, await deleted.clone().text());
  const deletedBody: any = await deleted.json();
  assert.deepEqual(
    deletedBody.cipher.attachments.map((a: any) => a.id), ['11111111-1111-4111-8111-111111111111']);
});
