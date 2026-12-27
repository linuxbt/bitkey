import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  cipherSnakeVariantField,
  handleBulkArchiveCiphers,
  handleCreateCipher,
  handleUpdateCipher,
  hasUnsupportedOrganizationScope,
  normalizeCipherForStorage,
} from '../src/handlers/ciphers';
import { handleUpdateDomains } from '../src/handlers/domains';
import { handleBulkDeleteFolders } from '../src/handlers/folders';
import {
  handleBulkDeleteAttachments,
  handleCreateAttachment,
  handleUpdateAttachmentMetadata,
} from '../src/handlers/attachments';
import {
  handleBulkDeleteSends,
  handleCreateFileSendV2,
  handleCreateSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { liveDomainSettingsError } from '../src/services/domain-rules';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep120240 batchB (silent-failure spellings -> 400):
// 1. Cipher create/full-update: snake/separator-variant known
//    fields as sole source or disagreeing with camel/Pascal are
//    400; identical beside camel/Pascal or echoing the stored
//    value strips and passes; organization_id/collection_ids
//    non-empty keep the 501.
// 2. Equivalent domains live write: snake/variant keys,
//    equivalent-vs-custom active disagreement, non-boolean
//    excluded, unnormalizable/under-two/over-cap groups and
//    unknown global types are 400 before password/step-up; the
//    Web Vault's consistent payload passes. Normalizers stay
//    lenient for stored/import data (untouched).
// 3. Send create/file-v2/update: passwordHash/passwordHashB64
//    and snake spellings present -> 400.
// 4. Bulk Ids beside ids must name the same set; attachment
//    FileName/Key/FileSize must agree with camel (Pascal alone
//    is honored).
// 5. Separator variants (folder-id/FOLDER_ID/...) reject/strip
//    by separator-stripped lowercase match; username/privateKey/
//    fileName are never matched.

const OWNER = 'owner';
const UUID1 = '11111111-2222-4333-8444-555555555555';
const UUID2 = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH)\b/i.test(sql)) {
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
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) {
        results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
          ? await statement.all()
          : await statement.run());
      }
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,name,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,?,'Owner','hash','key',1,6,256,4,'stamp','admin','active','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-test-jwt-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => hash === 'proof-hash');
  const req = (body: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, over.type ?? 1, over.folderId ?? null,
      over.name === undefined ? enc(1) : over.name, null, 0,
      over.data ?? JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
      0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null, over.deletedAt ?? null,
    );
  };
  return { sqlite, db, env, req, seedCipher };
}

test('batchB-1: cipher snake/variant sole-source or disagreeing -> 400, equal/echo passes', () => {
  const bad = (data: any, stored?: any) => cipherSnakeVariantField(data, stored);
  // Sole source, top level.
  for (const data of [
    { folder_id: UUID1 },
    { 'folder-id': UUID1 },
    { FOLDER_ID: UUID1 },
    { archived_at: '2026-01-01T00:00:00.000Z' },
    { deleted_at: '2026-01-01T00:00:00.000Z' },
    { secure_note: { type: 0 } },
    { bank_account: {} },
    { drivers_license: {} },
    { password_history: [] },
    { organization_id: null },
    { collection_ids: [] },
    { login: { fido2_credentials: [] } },
    { login: { user_name: enc(2) } },
    { login: { uris: [{ uri: enc(4), uri_checksum: enc(5) }] } },
    { login: { fido2Credentials: [{ credential_id: enc(6) }] } },
    { card: { exp_month: enc(7) } },
    { identity: { first_name: enc(8) } },
    { sshKey: { private_key: enc(9) } },
    { fields: [{ name: enc(1), linked_id: 1 }] },
    { passwordHistory: [{ password: enc(2), last_used_date: null }] },
    { attachments: [{ id: 'a1', file_name: enc(3) }] },
  ]) {
    assert.ok(bad(data), JSON.stringify(data));
  }
  // Disagreeing with camel/Pascal.
  assert.equal(bad({ folderId: null, folder_id: UUID1 }), 'folder_id');
  assert.equal(bad({ FolderId: UUID2, 'folder-id': UUID1 }), 'folder-id');
  assert.equal(
    bad({ secureNote: { type: 0 }, secure_note: { type: 1 } }), 'secure_note');
  assert.equal(
    bad({ login: { username: enc(2), user_name: enc(3) } }), 'login.user_name');
  // Identical beside camel/Pascal strips and passes.
  assert.equal(bad({ folderId: UUID1, folder_id: UUID1 }), null);
  assert.equal(bad({ FolderId: null, FOLDER_ID: null }), null);
  assert.equal(bad({ archivedDate: 'x', archived_at: 'x' }), null);
  assert.equal(bad({ secureNote: { type: 0 }, secure_note: { type: 0 } }), null);
  assert.equal(bad({ login: { username: enc(2), 'user-name': enc(2) } }), null);
  assert.equal(
    bad({ login: { fido2Credentials: [{ userName: enc(2), user_name: enc(2) }] } }),
    null);
  // Stored echo on update passes even when the sent camel moved.
  assert.equal(
    bad({ folderId: UUID2, folder_id: UUID1 }, { folderId: UUID1 }), null);
  assert.equal(bad({ folder_id: null }, { folderId: null }), null);
  assert.equal(
    bad({ login: { user_name: enc(2) } }, { login: { username: enc(2) } }), null);
  // Canonical multi-word keys and unknown snake fields untouched.
  assert.equal(bad({
    login: { username: enc(2) },
    sshKey: { privateKey: enc(3) },
    attachments: [{ id: 'a1', fileName: enc(4) }],
    some_future_field: 1,
    'x-custom': 2,
  }), null);
  // Org scope: non-empty variant spellings are the 501 class.
  assert.equal(hasUnsupportedOrganizationScope({ organization_id: UUID1 }), true);
  assert.equal(hasUnsupportedOrganizationScope({ 'collection-ids': [UUID1] }), true);
  assert.equal(hasUnsupportedOrganizationScope({ organization_id: null }), false);
  assert.equal(hasUnsupportedOrganizationScope({ collection_ids: [] }), false);
  // Strip side: variant keys never persist or echo.
  const cipher: any = {
    id: UUID1, userId: OWNER, type: 1, name: enc(1),
    'folder-id': UUID2, FOLDER_ID: UUID2,
    login: { username: enc(2), 'user-name': 'plain', password: enc(3) },
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };
  const normalized = normalizeCipherForStorage(structuredClone(cipher));
  assert.ok(!('folder-id' in normalized) && !('FOLDER_ID' in normalized));
  assert.ok(!('user-name' in normalized.login));
  assert.equal(normalized.login.username, enc(2));
  const stored = JSON.parse(buildCipherData(cipher, null));
  assert.ok(!JSON.stringify(stored).includes('plain'));
  assert.ok(!('folder-id' in stored) && !('user-name' in stored.login));
});

test('batchB-1: cipher create/update handlers enforce it (501 org, 400 snake, echo ok)', async (ctx) => {
  const f = await fixture(ctx);
  const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(3) } };
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, folder_id: UUID1 }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, organization_id: UUID1 }), f.env, OWNER)).status,
    501);
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, collection_ids: [UUID1] }), f.env, OWNER)).status,
    501);
  assert.equal(
    (await handleCreateCipher(
      f.req({ ...base, folderId: null, folder_id: null }), f.env, OWNER)).status,
    200);
  f.seedCipher(UUID1);
  const update = (body: unknown) =>
    handleUpdateCipher(f.req(body, 'PUT'), f.env, OWNER, UUID1);
  assert.equal((await update({ ...base, folder_id: UUID2 })).status, 400);
  assert.equal((await update({ ...base, archived_at: '2026-02-01T00:00:00.000Z' })).status, 400);
  // Echo of the stored (null) folder under the snake spelling passes.
  assert.equal((await update({ ...base, folder_id: null })).status, 200);
});

test('batchB-2: live domain settings strictness, Web-consistent payload passes', async (ctx) => {
  const bad = (payload: any) => liveDomainSettingsError(payload);
  const webPayload = {
    equivalentDomains: [['example.com', 'example.org']],
    customEquivalentDomains: [
      { id: 'c1', domains: ['example.org', 'www.example.com'], excluded: false },
      { id: 'c2', domains: ['bank.example.net', 'bank.example.org'], excluded: true },
    ],
    excludedGlobalEquivalentDomains: [],
  };
  assert.equal(bad(webPayload), null);
  assert.equal(bad({}), null);
  // Unknown integer global type: future-client compat, accepted.
  assert.equal(bad({ excludedGlobalEquivalentDomains: [99999] }), null);
  assert.equal(bad({ equivalentDomains: [['a.com', 'b.com']] }), null);
  assert.equal(bad({
    customEquivalentDomains: [{ domains: ['a.com', 'b.com'] }],
  }), null);
  for (const payload of [
    { equivalent_domains: [['a.com', 'b.com']] },
    { 'custom-equivalent-domains': [] },
    { master_password_hash: 'x' },
    // equivalent disagrees with active custom groups.
    { ...webPayload, equivalentDomains: [['example.com', 'other.com']] },
    { ...webPayload, equivalentDomains: [] },
    {
      equivalentDomains: [['a.com', 'b.com']],
      customEquivalentDomains: [
        { domains: ['a.com', 'b.com'], excluded: true }],
    },
    // excluded must be boolean.
    { customEquivalentDomains: [{ domains: ['a.com', 'b.com'], excluded: 'false' }] },
    { customEquivalentDomains: [{ domains: ['a.com', 'b.com'], Excluded: 1 }] },
    { globalEquivalentDomains: [{ type: 1, excluded: 'true' }] },
    // Unnormalizable / under-two-after-dedup / missing domains.
    { equivalentDomains: [['a.com', 'not a domain']] },
    { equivalentDomains: [['a.com', 7]] },
    { equivalentDomains: [['www.a.com', 'a.com']] },
    { equivalentDomains: [['a.com']] },
    { customEquivalentDomains: [{ excluded: false }] },
    { customEquivalentDomains: [{ domains: ['a.com', 'a.com'] }] },
    { customEquivalentDomains: ['a.com'] },
    // Unknown global type.
    { excludedGlobalEquivalentDomains: ['1'] },
    { excludedGlobalEquivalentDomains: [{ type: 1.5, excluded: true }] },
    // Over cap: one group past the per-group cap.
    {
      equivalentDomains: [Array.from(
        { length: 1001 }, (_, i) => `d${i}.example.com`)],
    },
    {
      customEquivalentDomains: Array.from({ length: 1001 }, (_, i) => ({
        domains: [`a${i}.example.com`, `b${i}.example.com`],
      })),
    },
  ]) {
    assert.ok(bad(payload), JSON.stringify(payload).slice(0, 120));
  }
  // Handler: rejection lands before password/step-up (no proof
  // in the body, still the domain error, not a password error).
  const f = await fixture(ctx);
  const rejected = await handleUpdateDomains(
    f.req({ equivalent_domains: [['a.com', 'b.com']] }), f.env, OWNER);
  assert.equal(rejected.status, 400);
  assert.match(await rejected.text(), /equivalent_domains/);
  const mismatch = await handleUpdateDomains(f.req({
    ...webPayload, equivalentDomains: [['example.com', 'other.com']],
  }), f.env, OWNER);
  assert.equal(mismatch.status, 400);
  // Web-consistent payload with proof saves.
  const saved = await handleUpdateDomains(f.req({
    ...webPayload, masterPasswordHash: 'proof-hash',
  }), f.env, OWNER);
  assert.equal(saved.status, 200, await saved.clone().text());
});

test('batchB-3: Send passwordHash spellings present -> 400 on create/file-v2/update', async (ctx) => {
  const f = await fixture(ctx);
  for (const field of [
    'passwordHash', 'passwordHashB64', 'password_hash', 'password_hash_b64',
    'PasswordHash', 'password-hash',
  ]) {
    const body = { [field]: 'abc' };
    assert.equal((await handleCreateSend(f.req(body), f.env, OWNER)).status, 400, field);
    assert.equal(
      (await handleCreateFileSendV2(f.req(body), f.env, OWNER)).status, 400, field);
  }
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
  f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('s1',?,1,?,?,?,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z')"
  ).run(OWNER, enc(1), JSON.stringify({ text: enc(2) }), enc(3));
  for (const field of ['passwordHash', 'password_hash_b64']) {
    assert.equal(
      (await handleUpdateSend(f.req({ [field]: null }, 'PUT'), f.env, OWNER, 's1')).status,
      400, field);
  }
});

test('batchB-4: bulk Ids must match ids; attachment FileName/Key must agree', async (ctx) => {
  const f = await fixture(ctx);
  // Folders bulk delete.
  assert.equal((await handleBulkDeleteFolders(
    f.req({ ids: [], Ids: [UUID1] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkDeleteFolders(
    f.req({ ids: [], Ids: [] }), f.env, OWNER)).status, 204);
  // Ciphers bulk archive.
  assert.equal((await handleBulkArchiveCiphers(
    f.req({ ids: [UUID1], Ids: [UUID2] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkArchiveCiphers(
    f.req({ ids: [], Ids: [] }), f.env, OWNER)).status, 200);
  // Sends bulk delete.
  assert.equal((await handleBulkDeleteSends(
    f.req({ ids: ['s1'], Ids: ['s2'] }), f.env, OWNER)).status, 400);
  assert.equal((await handleBulkDeleteSends(
    f.req({ ids: [], Ids: [] }), f.env, OWNER)).status, 200);
  // Attachments bulk delete: differing Ids 400 before lookup;
  // same set reaches the lookup (404 for the unknown id).
  f.seedCipher(UUID1);
  assert.equal((await handleBulkDeleteAttachments(
    f.req({ ids: ['a1'], Ids: ['a2'] }), f.env, OWNER, UUID1)).status, 400);
  assert.equal((await handleBulkDeleteAttachments(
    f.req({ ids: ['a1'], Ids: ['a1', 'a1'] }), f.env, OWNER, UUID1)).status, 404);
  // Attachment create: differing FileName/Key 400.
  assert.equal((await handleCreateAttachment(f.req({
    fileName: enc(4), FileName: enc(5), key: enc(6), fileSize: 10,
  }), f.env, OWNER, UUID1)).status, 400);
  assert.equal((await handleCreateAttachment(f.req({
    fileName: enc(4), key: enc(6), Key: enc(7), fileSize: 10,
  }), f.env, OWNER, UUID1)).status, 400);
  assert.equal((await handleCreateAttachment(f.req({
    fileName: enc(4), file_name: enc(5), key: enc(6), fileSize: 10,
  }), f.env, OWNER, UUID1)).status, 400);
  // Attachment metadata: differing Pascal 400; Pascal echo of the
  // stored values alone is a session-only no-op.
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES(?,?,?,?,?,?,0)'
  ).run('a1', UUID1, enc(4), 10, '10 Bytes', enc(6));
  const metadata = (body: unknown) => handleUpdateAttachmentMetadata(
    f.req(body, 'PUT'), f.env, OWNER, UUID1, 'a1');
  assert.equal((await metadata({ fileName: enc(4), FileName: enc(5) })).status, 400);
  assert.equal((await metadata({ key: enc(6), Key: enc(7) })).status, 400);
  assert.equal((await metadata({ FileName: enc(4), Key: enc(6) })).status, 200);
  assert.equal((await metadata({ fileName: enc(4), FileName: enc(4) })).status, 200);
});
