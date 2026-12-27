import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRegister } from '../src/handlers/accounts';
import { handleCreateAttachment } from '../src/handlers/attachments';
import { handleCreateCipher } from '../src/handlers/ciphers';
import { handleCiphersImport } from '../src/handlers/import';
import { handleCreateSend, handleUpdateSend } from '../src/handlers/sends-private';
import { parseFileLength } from '../src/handlers/sends-shared';
import { AuthService } from '../src/services/auth';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { inviteId } from '../src/utils/invite-id';
import type { Env, User } from '../src/types';

// deep25440 G4: registration probes the RSA SPKI for real; fixture
// must be a genuine RSA-2048 public key, not shape-only filler.
const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';

// deep13440 batch 1 (server auth + item surface): invite hash
// cannot redeem itself; authenticated password failures/budget
// refusals leave sampled audit; dangling direct folderId counts
// as a skipped relationship (deduped); malformed imported dates
// report via skippedNested; live fields/passwordHistory entries
// and scalars are strict; attachment fileSize and Send
// fileLength must be > 0; Send text.hidden must be boolean/null.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const loginPayload = (seed: number, extra: any = {}) => ({
  type: 1,
  name: enc(seed),
  login: { username: enc(seed + 1), password: enc(seed + 2), uris: [] },
  ...extra,
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
  // D1 does not enforce FKs on this path (markInviteUsed binds a
  // not-yet-created user id); mirror that in the fixture.
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'deep13440-test-secret-value-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/ciphers', method = 'POST') => new Request(
    `https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const rows = (table: string) => sqlite.prepare(`SELECT * FROM ${table}`).all() as any[];
  return { sqlite, env, req, storage, rows };
}

const inviteRow = (code: string) => ({
  code, createdBy: OWNER, usedBy: null, status: 'active' as const,
  expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
});

test('deep13440 A1: stored invite hash cannot redeem itself', async (ctx) => {
  const f = await fixture(ctx);
  const code = 'a'.repeat(40);
  assert.equal(await f.storage.createInvite(inviteRow(code)), true);
  const hash = await inviteId(code);
  assert.match(hash, /^[0-9a-f]{64}$/);

  // Every redemption arm refuses the hash form.
  assert.equal(await f.storage.getInvite(hash), null);
  assert.equal(await f.storage.markInviteUsed(hash, 'new-user'), false);
  assert.equal(await f.storage.assignInviteUsedBy(hash, 'new-user'), false);
  assert.equal(await f.storage.revertInviteUsed(hash, 'new-user'), false);
  const invited = {
    id: 'new-user', email: 'new@example.test', name: 'new',
    masterPasswordHint: null, masterPasswordHash: 'hash', key: 'key',
    privateKey: 'priv', publicKey: 'pub', accountSignatures: null,
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
    securityStamp: 'stamp2', role: 'user', status: 'active',
    verifyDevices: false, totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null,
    yubikeyKey4: null, yubikeyKey5: null, yubikeyNfc: false,
    apiKey: null, createdAt: 'now', updatedAt: 'now',
  } as unknown as User;
  assert.equal(await f.storage.createInvitedUser(invited, hash), false);
  assert.equal(f.rows('users').length, 1, 'no user landed via the hash');
  assert.equal((await f.storage.getInvite(code))?.status, 'active', 'invite untouched');

  // Registration refuses the hash before the pre-check; the real
  // 40-char code still registers.
  (globalThis as any).__BITKEY_ENABLE_INVITES__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_INVITES__; });
  const register = (email: string, inviteCode: string) => handleRegister(f.req({
    email,
    masterPasswordHash: `${'A'.repeat(43)}=`,
    key: `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}`,
    keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
    inviteCode,
  }, '/api/accounts/register'), f.env);
  assert.equal((await register('hash@example.test', hash)).status, 403);
  assert.equal((await f.storage.getInvite(code))?.status, 'active');
  assert.equal((await register('real@example.test', code)).status, 200);
  assert.equal((await f.storage.getInvite(code))?.status, 'used');

  // Legacy 40-char plaintext stock still redeems and migrates.
  const legacy = 'c'.repeat(40);
  const inv = inviteRow(legacy);
  f.sqlite.prepare(
    'INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES (?, ?, NULL, ?, ?, ?, ?)'
  ).run(legacy, inv.createdBy, inv.expiresAt, inv.status, inv.createdAt, inv.updatedAt);
  assert.equal((await f.storage.getInvite(legacy))?.status, 'active');
  assert.equal(await f.storage.markInviteUsed(legacy, OWNER), true);
  const row = f.sqlite.prepare('SELECT code, status FROM invites WHERE code = ?')
    .get(await inviteId(legacy)) as any;
  assert.equal(row.status, 'used');
});

test('deep13440 A2: authenticated password failure/budget refusal audits sampled', async (ctx) => {
  const f = await fixture(ctx);
  resetAuditSamplingForTests();
  ctx.after(() => resetAuditSamplingForTests());
  const auth = new AuthService(f.env);
  const stored = await auth.hashPasswordServer('correct');

  assert.equal(await auth.verifyPassword('wrong-secret-value', stored, 'owner@example.test', OWNER), false);
  let logs = f.rows('audit_logs').filter((r) => r.action === 'auth.password.failed');
  assert.equal(logs.length, 1);
  assert.equal(logs[0].actor_user_id, OWNER);
  assert.match(logs[0].metadata, /invalid_password/);
  assert.ok(!logs[0].metadata.includes('wrong-secret-value'), 'submitted value never logged');

  // Repeats inside the sample window coalesce.
  assert.equal(await auth.verifyPassword('wrong-again', stored, 'owner@example.test', OWNER), false);
  logs = f.rows('audit_logs').filter((r) => r.action === 'auth.password.failed');
  assert.equal(logs.length, 1, 'sampled per userId');

  // Unauthenticated checks (login) do not write this event.
  assert.equal(await auth.verifyPassword('wrong', stored, 'owner@example.test'), false);
  logs = f.rows('audit_logs').filter((r) => r.action === 'auth.password.failed');
  assert.equal(logs.length, 1);

  // Budget refusal: exhaust the 5/hour authenticated budget, then
  // even the correct password is refused and audited as such.
  for (let i = 0; i < 4; i++) {
    assert.equal(await auth.verifyPassword('wrong', stored, 'owner@example.test', OWNER), false);
  }
  resetAuditSamplingForTests();
  assert.equal(await auth.verifyPassword('correct', stored, 'owner@example.test', OWNER), false);
  logs = f.rows('audit_logs').filter((r) => r.action === 'auth.password.failed');
  assert.equal(logs.length, 2);
  assert.match(logs[1].metadata, /budget_exceeded/);
});

test('deep13440 B2/B3: import dangling folderId and malformed dates reported', async (ctx) => {
  const f = await fixture(ctx);
  const importReq = (body: any) => f.req(body, '/api/ciphers/import?returnCipherMap=1');

  // Direct dangling folderId counts once; the same item with an
  // invalid relationship too is not double-counted.
  let res = await handleCiphersImport(importReq({
    folders: [],
    ciphers: [
      loginPayload(10, { folderId: 'missing-folder' }),
      loginPayload(13, { folderId: 'also-missing' }),
      loginPayload(16),
    ],
    folderRelationships: [{ key: 1, value: 9 }],
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Import-Skipped-Relationships'), '2',
    'one direct dangling + one invalid relationship (deduped on item 2)');
  let body: any = await res.json();
  assert.equal(body.cipherMap.length, 3, 'items still import unfiled');

  // Malformed deleted/archived/creation dates report via
  // skippedNested; the items import with the old semantics
  // (not trashed/archived, creation = import time).
  res = await handleCiphersImport(importReq({
    folders: [],
    ciphers: [
      loginPayload(20, { deletedDate: 'not-a-date', archivedDate: { at: 1 }, creationDate: 'garbage!' }),
      loginPayload(23, { deletedDate: null, archivedDate: false, creationDate: '2024-01-02T03:04:05.000Z' }),
      loginPayload(26, { deleted: true }),
    ],
    folderRelationships: [],
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  body = await res.json();
  assert.equal(body.cipherMap.length, 3);
  assert.equal(body.skippedNested.length, 1);
  assert.match(body.skippedNested[0].reason, /deletedDate, archivedDate, creationDate/);
  const byName = new Map(f.rows('ciphers').map((r) => [r.name, r]));
  assert.equal(byName.get(enc(20)).deleted_at, null);
  assert.equal(byName.get(enc(20)).archived_at, null);
  assert.equal(byName.get(enc(23)).created_at, '2024-01-02T03:04:05.000Z');
  assert.ok(byName.get(enc(26)).deleted_at, 'boolean true marker still trashes');
});

test('deep13440 B4: live fields/passwordHistory entries and scalars strict', async (ctx) => {
  const f = await fixture(ctx);
  const cases: Array<[string, any]> = [
    ['fields string entry', loginPayload(10, { fields: ['junk'] })],
    ['fields null entry', loginPayload(13, { fields: [null] })],
    ['Fields array entry', loginPayload(16, { Fields: [[enc(1)]] })],
    ['field type string', loginPayload(19, { fields: [{ name: enc(1), value: enc(2), type: '1' }] })],
    ['field type float', loginPayload(22, { fields: [{ name: enc(1), value: enc(2), type: 1.5 }] })],
    ['field linkedId bool', loginPayload(25, { fields: [{ name: enc(1), value: enc(2), type: 0, linkedId: true }] })],
    ['field LinkedId string', loginPayload(28, { fields: [{ name: enc(1), value: enc(2), type: 0, LinkedId: '3' }] })],
    ['history string entry', loginPayload(31, { passwordHistory: ['junk'] })],
    ['history null entry', loginPayload(34, { passwordHistory: [null] })],
    ['history empty password', loginPayload(37, { passwordHistory: [{ password: '', lastUsedDate: null }] })],
    ['history missing password', loginPayload(40, { passwordHistory: [{ lastUsedDate: null }] })],
    ['history plaintext password', loginPayload(43, { passwordHistory: [{ password: 'hunter2', lastUsedDate: null }] })],
    ['history Password plaintext', loginPayload(46, { passwordHistory: [{ Password: 'hunter2', lastUsedDate: null }] })],
  ];
  for (const [label, payload] of cases) {
    const res = await handleCreateCipher(f.req(payload), f.env, OWNER);
    assert.equal(res.status, 400, label);
  }
  assert.equal(f.rows('ciphers').length, 0, 'nothing stored');

  const ok = await handleCreateCipher(f.req(loginPayload(50, {
    fields: [
      { name: enc(51), value: enc(52), type: 1, linkedId: null },
      { name: enc(53), value: enc(54), type: null, linkedId: 3 },
    ],
    passwordHistory: [{ password: enc(55), lastUsedDate: '2024-01-02T03:04:05.000Z' }],
  })), f.env, OWNER);
  assert.equal(ok.status, 200, 'well-formed entries still write');
});

test('deep13440 B6/B7: file sizes > 0 and Send hidden boolean/null only', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    "VALUES('c1',?,1,NULL,?,NULL,0,'{}',0,NULL,'now','now',NULL,NULL)"
  ).run(OWNER, enc(1));
  for (const [label, fileSize] of [
    ['missing', undefined], ['zero', 0], ['negative', -3],
    ['string', '7'], ['float', 1.5], ['null', null],
  ] as Array<[string, unknown]>) {
    const res = await handleCreateAttachment(
      f.req({ fileName: enc(2), key: enc(3), fileSize }, '/api/ciphers/c1/attachment/v2'),
      f.env, OWNER, 'c1');
    assert.equal(res.status, 400, `attachment fileSize ${label}`);
  }
  assert.equal(parseFileLength(0).ok, false);
  assert.equal(parseFileLength(-1).ok, false);
  assert.equal(parseFileLength('7').ok, false);
  assert.deepEqual(parseFileLength(7), { ok: true, value: 7 });

  const future = new Date(Date.now() + 7 * 86400_000).toISOString();
  const sendPayload = (hidden: unknown) => ({
    type: 0, name: enc(10), key: enc(11), deletionDate: future,
    text: { text: enc(12), hidden },
  });
  for (const hidden of ['false', 1, 0, {}, []]) {
    const res = await handleCreateSend(f.req(sendPayload(hidden), '/api/sends'), f.env, OWNER);
    assert.equal(res.status, 400, `hidden ${JSON.stringify(hidden)}`);
  }
  assert.equal(f.rows('sends').length, 0);
  let res = await handleCreateSend(f.req(sendPayload(null), '/api/sends'), f.env, OWNER);
  assert.equal(res.status, 200, 'hidden null accepted');
  const created: any = await res.json();
  res = await handleCreateSend(f.req(sendPayload(true), '/api/sends'), f.env, OWNER);
  assert.equal(res.status, 200, 'hidden true accepted');

  res = await handleUpdateSend(
    f.req({ type: 0, text: { text: enc(13), hidden: 'yes' } }, `/api/sends/${created.id}`, 'PUT'),
    f.env, OWNER, created.id);
  assert.equal(res.status, 400, 'update hidden string refused');
  res = await handleUpdateSend(
    f.req({ type: 0, text: { text: enc(13), hidden: false } }, `/api/sends/${created.id}`, 'PUT'),
    f.env, OWNER, created.id);
  assert.equal(res.status, 200, 'update hidden boolean accepted');
});
