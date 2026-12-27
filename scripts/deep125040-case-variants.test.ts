import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  cipherSnakeVariantField,
  cipherToResponse,
  handleBulkArchiveCiphers,
  handleBulkMoveCiphers,
  handleCreateCipher,
  handlePartialUpdateCipher,
  handleUpdateCipher,
  hasUnsupportedOrganizationScope,
  normalizeCipherForStorage,
} from '../src/handlers/ciphers';
import {
  handleBulkDeleteFolders,
  handleCreateFolder,
  handleUpdateFolder,
} from '../src/handlers/folders';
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
import { sanitizeSendData } from '../src/handlers/sends-shared';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep125040 batch A (case-variant known fields): a key whose
// normalized name equals a known field's but which is not the
// canonical camelCase/PascalCase spelling (FOLDERID, PASSWORD,
// NAME, DISABLED, IDS, ORGANIZATIONID, login.USERNAME,
// text.HIDDEN, file.FILENAME, ...) used to slip past the
// separator-variant defense: Send protection fail-open, cipher
// plaintext passthrough, bulk move unfiling the batch, partial /
// folder rename silent no-ops, attachment metadata and bulk IDS
// silently ignored.
// Rules: Send top-level + nested variants are a direct 400 with
// no echo exemption; cipher variants keep the separator
// semantics (sole-source or disagreeing with canonical/stored is
// a 400, an agreeing echo strips; non-empty org variants keep
// the 501); bulk move / partial / folder rename reject before
// budget/proof/write; attachment metadata variants must agree
// with the canonical value; bulk IDS joins the same-set check.
// Canonical camel/Pascal and truly unknown fields are unchanged.

const OWNER = 'owner';
const UUID1 = '11111111-2222-4333-8444-555555555555';
const UUID2 = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) =>
  new Date(Date.now() + days * 86_400_000).toISOString();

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
  const seedFolder = (id: string) => {
    sqlite.prepare(
      'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)'
    ).run(id, OWNER, enc(9),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedSend = (id: string) => {
    sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
    sqlite.prepare(
      "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES(?,?,0,?,?,?,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z',?)"
    ).run(id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }),
      enc(3), inDays(30));
  };
  const one = (sql: string, ...args: any[]) =>
    sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, env, req, seedCipher, seedFolder, seedSend, one };
}

test('case variants: cipher gate sole/disagreeing -> field, echo/canonical/unknown pass', () => {
  const bad = (data: any, stored?: any) => cipherSnakeVariantField(data, stored);
  for (const data of [
    { FOLDERID: UUID1 },
    { folderID: UUID1 },
    { NAME: 'plain' },
    { LOGIN: { username: enc(2) } },
    { login: { USERNAME: 'plain' } },
    { login: { userName: 'plain' } },
    { login: { PASSWORD: 'plain' } },
    { login: { uris: [{ URI: enc(4) }] } },
    { login: { fido2Credentials: [{ username: enc(2) }] } },
    { login: { fido2Credentials: [{ COUNTER: enc(2) }] } },
    { card: { EXPMONTH: enc(7) } },
    { sshKey: { PRIVATEKEY: enc(9) } },
    { fields: [{ NAME: enc(1), VALUE: enc(2) }] },
    { passwordHistory: [{ PASSWORD: enc(2) }] },
    { attachments: [{ id: 'a1', FILENAME: enc(3) }] },
    { ORGANIZATIONID: null },
    { COLLECTIONIDS: [] },
  ]) {
    assert.ok(bad(data), JSON.stringify(data));
  }
  // Disagreeing with canonical.
  assert.equal(bad({ folderId: null, FOLDERID: UUID1 }), 'FOLDERID');
  assert.equal(
    bad({ login: { username: enc(2), USERNAME: enc(3) } }), 'login.USERNAME');
  // Agreeing echo beside canonical / echoing stored passes.
  assert.equal(bad({ folderId: UUID1, FOLDERID: UUID1 }), null);
  assert.equal(bad({ FolderId: null, FOLDERID: null }), null);
  assert.equal(bad({ login: { username: enc(2), USERNAME: enc(2) } }), null);
  assert.equal(bad({ FOLDERID: UUID1 }, { folderId: UUID1 }), null);
  assert.equal(
    bad({ login: { USERNAME: enc(2) } }, { login: { username: enc(2) } }), null);
  // Canonical camel/Pascal (incl. FIDO2 userName) and truly
  // unknown fields are untouched.
  assert.equal(bad({
    name: enc(1), Name: enc(1),
    login: {
      username: enc(2), Username: enc(2),
      fido2Credentials: [{ userName: enc(3), UserName: enc(3), counter: enc(4) }],
    },
    sshKey: { privateKey: enc(5) },
    attachments: [{ id: 'a1', fileName: enc(6), FileName: enc(6) }],
    someFutureField: 1,
    SOME_FUTURE_FIELD: 2,
    'x-custom': 3,
  }), null);
  // Org scope: non-empty case variants are the 501 class.
  assert.equal(hasUnsupportedOrganizationScope({ ORGANIZATIONID: UUID1 }), true);
  assert.equal(hasUnsupportedOrganizationScope({ COLLECTIONIDS: [UUID1] }), true);
  assert.equal(hasUnsupportedOrganizationScope({ ORGANIZATIONID: null }), false);
  assert.equal(hasUnsupportedOrganizationScope({ COLLECTIONIDS: [] }), false);
  assert.equal(hasUnsupportedOrganizationScope({ organizationId: null }), false);
});

test('case variants: normalize/response/buildCipherData strip stored variants, keep unknown', () => {
  const cipher: any = {
    id: UUID1, userId: OWNER, type: 1, name: enc(1), notes: null,
    folderId: null, favorite: false, reprompt: 0, key: null,
    FOLDERID: UUID2, NAME: 'plain-name',
    login: {
      username: enc(2), USERNAME: 'plain-user', userName: 'plain-cross',
      password: enc(3), PASSWORD: 'plain-pass',
      uris: [{ uri: enc(4), URI: 'plain-uri', uriChecksum: null, match: null }],
      fido2Credentials: [{
        credentialId: enc(5), keyValue: enc(6), rpId: enc(7),
        userName: enc(8), username: 'plain-fido-cross',
        creationDate: '2026-01-01T00:00:00.000Z',
      }],
    },
    fields: [{ name: enc(1), NAME: 'plain-field', value: enc(2), type: 0, linkedId: null }],
    someFutureField: 'keep-me',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
  };
  const normalized: any = normalizeCipherForStorage(structuredClone(cipher));
  const normalizedJson = JSON.stringify(normalized);
  assert.ok(!normalizedJson.includes('plain-'), normalizedJson);
  assert.ok(!('FOLDERID' in normalized) && !('NAME' in normalized));
  assert.equal(normalized.login.username, enc(2));
  assert.equal(normalized.login.fido2Credentials[0].userName, enc(8));
  assert.equal(normalized.someFutureField, 'keep-me');

  const response: any = cipherToResponse(structuredClone(cipher), []);
  const responseJson = JSON.stringify(response);
  assert.ok(!responseJson.includes('plain-'), responseJson);
  assert.equal(response.login.username, enc(2));
  assert.equal(response.login.fido2Credentials[0].userName, enc(8));
  assert.equal(response.someFutureField, 'keep-me');

  const stored = JSON.parse(buildCipherData(structuredClone(cipher), null));
  const storedJson = JSON.stringify(stored);
  assert.ok(!storedJson.includes('plain-'), storedJson);
  assert.equal(stored.login.username, enc(2));
  assert.equal(stored.login.fido2Credentials[0].userName, enc(8));
  assert.equal(stored.someFutureField, 'keep-me');
});

test('case variants: cipher create/update/partial/bulk-move reject before write', async (ctx) => {
  const f = await fixture(ctx);
  const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(3) } };
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, FOLDERID: UUID1 }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleCreateCipher(
      f.req({ ...base, login: { username: enc(2), PASSWORD: 'plain' } }),
      f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, ORGANIZATIONID: UUID1 }), f.env, OWNER)).status,
    501);
  assert.equal(
    (await handleCreateCipher(f.req({ ...base, COLLECTIONIDS: [UUID1] }), f.env, OWNER)).status,
    501);
  // Agreeing echo strips and passes; unknown field passes through.
  const echoed = await handleCreateCipher(
    f.req({ ...base, folderId: null, FOLDERID: null, someFutureField: 'keep' }),
    f.env, OWNER);
  assert.equal(echoed.status, 200, await echoed.clone().text());
  assert.equal((await echoed.json() as any).someFutureField, 'keep');

  f.seedFolder(UUID2);
  f.seedCipher(UUID1, { folderId: UUID2 });
  const update = (body: unknown) =>
    handleUpdateCipher(f.req(body, 'PUT'), f.env, OWNER, UUID1);
  assert.equal((await update({ ...base, FOLDERID: null })).status, 400);
  // Echo of the stored folder under the variant spelling passes
  // (stored-echo sole-source is covered at the gate above).
  assert.equal(
    (await update({ ...base, folderId: UUID2, FOLDERID: UUID2 })).status, 200);

  // Partial: variant is a 400, not a silent no-op; state unchanged.
  for (const body of [{ FOLDERID: null }, { FAVORITE: true }]) {
    assert.equal(
      (await handlePartialUpdateCipher(
        f.req(body, 'PUT'), f.env, OWNER, UUID1)).status,
      400, JSON.stringify(body));
  }
  let row = f.one('SELECT folder_id, favorite FROM ciphers WHERE id = ?', UUID1);
  assert.equal(row.folder_id, UUID2);
  assert.equal(row.favorite, 0);
  assert.equal(
    (await handlePartialUpdateCipher(
      f.req({ favorite: true }, 'PUT'), f.env, OWNER, UUID1)).status, 200);

  // Bulk move: FOLDERID must not read as absent and unfile.
  assert.equal(
    (await handleBulkMoveCiphers(
      f.req({ ids: [UUID1], FOLDERID: UUID2 }), f.env, OWNER)).status,
    400);
  row = f.one('SELECT folder_id FROM ciphers WHERE id = ?', UUID1);
  assert.equal(row.folder_id, UUID2);
  // Bulk IDS joins the same-set check.
  assert.equal(
    (await handleBulkArchiveCiphers(
      f.req({ ids: [UUID1], IDS: [UUID2] }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleBulkArchiveCiphers(
      f.req({ ids: [], IDS: [] }), f.env, OWNER)).status,
    200);
});

test('case variants: folder rename/create and bulk IDS', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder(UUID1);
  // NAME alone is a 400, not a silent no-op rename.
  assert.equal(
    (await handleUpdateFolder(
      f.req({ NAME: enc(10) }, 'PUT'), f.env, OWNER, UUID1)).status,
    400);
  assert.equal(
    f.one('SELECT name FROM folders WHERE id = ?', UUID1).name, enc(9));
  // Disagreeing NAME beside name conflicts; identical echo passes.
  assert.equal(
    (await handleUpdateFolder(
      f.req({ name: enc(9), NAME: enc(10) }, 'PUT'), f.env, OWNER, UUID1)).status,
    400);
  assert.equal(
    (await handleUpdateFolder(
      f.req({ name: enc(9), NAME: enc(9) }, 'PUT'), f.env, OWNER, UUID1)).status,
    200);
  // Canonical rename still works.
  assert.equal(
    (await handleUpdateFolder(
      f.req({ name: enc(10) }, 'PUT'), f.env, OWNER, UUID1)).status,
    200);
  assert.equal(
    (await handleCreateFolder(f.req({ NAME: enc(11) }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleCreateFolder(f.req({ name: enc(11) }), f.env, OWNER)).status,
    200);
  // Bulk IDS same-set.
  assert.equal(
    (await handleBulkDeleteFolders(
      f.req({ ids: [], IDS: [UUID1] }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleBulkDeleteFolders(
      f.req({ ids: [], IDS: [] }), f.env, OWNER)).status,
    204);
});

test('case variants: Send protection fields are a direct 400, no echo exemption', async (ctx) => {
  const f = await fixture(ctx);
  for (const body of [
    { DISABLED: true },
    { PASSWORD: 'secret' },
    { NAME: enc(1) },
    { MAXACCESSCOUNT: 1 },
    { DELETIONDATE: inDays(7) },
    { TEXT: { text: enc(2) } },
    { text: { text: enc(2), HIDDEN: true } },
    { text: { TEXT: enc(2), hidden: false } },
    { file: { FILENAME: enc(4) } },
    { file: { fileName: enc(4), SIZE: 10 } },
    // Agreeing echo beside the canonical spelling still rejects.
    { disabled: false, DISABLED: false },
    { text: { text: enc(2), hidden: true, HIDDEN: true } },
  ]) {
    assert.equal(
      (await handleCreateSend(f.req(body), f.env, OWNER)).status,
      400, JSON.stringify(body));
    assert.equal(
      (await handleCreateFileSendV2(f.req(body), f.env, OWNER)).status,
      400, JSON.stringify(body));
  }
  // Update path, top-level and nested.
  f.seedSend('s1');
  for (const body of [
    { DISABLED: true },
    { PASSWORD: 'secret' },
    { text: { text: enc(2), HIDDEN: true } },
  ]) {
    assert.equal(
      (await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1')).status,
      400, JSON.stringify(body));
  }
  assert.equal(
    f.one('SELECT disabled FROM sends WHERE id = ?', 's1').disabled ?? 0, 0);
  // Canonical create still works; bulk IDS same-set.
  const created = await handleCreateSend(f.req({
    type: 0, name: enc(1), key: enc(3), notes: enc(4),
    deletionDate: inDays(7), disabled: false,
    text: { text: enc(2), hidden: false },
  }), f.env, OWNER);
  assert.equal(created.status, 200, await created.clone().text());
  assert.equal(
    (await handleBulkDeleteSends(
      f.req({ ids: [], IDS: ['s1'] }), f.env, OWNER)).status,
    400);
  assert.equal(
    (await handleBulkDeleteSends(
      f.req({ ids: [], IDS: [] }), f.env, OWNER)).status,
    200);
  // sanitizeSendData: variant stored echoes strip, unknown echo keeps.
  assert.deepEqual(
    sanitizeSendData(
      { text: enc(2), hidden: true, HIDDEN: true, legacy: 'old' },
      'text', { text: enc(2), HIDDEN: true, legacy: 'old' }),
    { text: enc(2), hidden: true, legacy: 'old' });
  assert.deepEqual(
    sanitizeSendData(
      { fileName: enc(4), FILENAME: enc(4) },
      'file', { fileName: enc(4), FILENAME: enc(4) }),
    { fileName: enc(4) });
});

test('case variants: attachment metadata agreement and bulk IDS', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher(UUID1);
  // Sole-source or disagreeing variants reject on create.
  for (const body of [
    { FILENAME: enc(4), key: enc(6), fileSize: 10 },
    { fileName: enc(4), FILENAME: enc(5), key: enc(6), fileSize: 10 },
    { fileName: enc(4), key: enc(6), KEY: enc(7), fileSize: 10 },
    { fileName: enc(4), key: enc(6), fileSize: 10, FILESIZE: 11 },
  ]) {
    assert.equal(
      (await handleCreateAttachment(f.req(body), f.env, OWNER, UUID1)).status,
      400, JSON.stringify(body));
  }
  // Agreeing echoes pass the alias check (then hit the missing
  // blob-backend refusal, not a 400).
  assert.notEqual(
    (await handleCreateAttachment(f.req({
      fileName: enc(4), FILENAME: enc(4),
      key: enc(6), KEY: enc(6), fileSize: 10, FILESIZE: 10,
    }), f.env, OWNER, UUID1)).status,
    400);
  // Metadata update: disagreeing variant 400, agreeing echo 200.
  f.sqlite.prepare(
    'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES(?,?,?,?,?,?,0)'
  ).run('a1', UUID1, enc(4), 10, '10 Bytes', enc(6));
  const metadata = (body: unknown) => handleUpdateAttachmentMetadata(
    f.req(body, 'PUT'), f.env, OWNER, UUID1, 'a1');
  assert.equal((await metadata({ fileName: enc(4), FILENAME: enc(5) })).status, 400);
  assert.equal((await metadata({ key: enc(6), KEY: enc(7) })).status, 400);
  assert.equal((await metadata({ FILENAME: enc(4) })).status, 400);
  assert.equal(
    (await metadata({ fileName: enc(4), FILENAME: enc(4), key: enc(6), KEY: enc(6) })).status,
    200);
  // Bulk IDS same-set: differing 400 before lookup, same reaches it.
  assert.equal(
    (await handleBulkDeleteAttachments(
      f.req({ ids: ['a1'], IDS: ['a2'] }), f.env, OWNER, UUID1)).status,
    400);
  assert.equal(
    (await handleBulkDeleteAttachments(
      f.req({ ids: ['a9'], IDS: ['a9', 'a9'] }), f.env, OWNER, UUID1)).status,
    404);
});
