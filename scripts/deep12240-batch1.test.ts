import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleCreateCipher,
  handleUpdateCipher,
  nestedCipherAliasConflict,
  normalizeCipherForStorage,
  normalizeCipherLoginForStorage,
  validateCipherEncryptedFieldsForCompatibility,
} from '../src/handlers/ciphers';
import { handleCiphersImport } from '../src/handlers/import';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep12240 batch 1 (cipher surface): non-array login.uris/
// fido2Credentials and non-object uris entries refused on live
// writes; httpAuthenticationEnabled retained on import with
// alias/conflict coverage and boolean/null-only live writes;
// server-owned org/permission fields and snake_case scalar aliases
// stripped by normalization and buildCipherData; unparseable
// archived stamps refused unless echoing the stored legacy value.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const loginPayload = (seed: number, extra: any = {}) => ({
  type: 1,
  name: enc(seed),
  login: { username: enc(seed + 1), password: enc(seed + 2), uris: [], ...extra },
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
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'deep12240-test-secret-value-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, method = 'POST') => new Request('https://vault.test/api/ciphers', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,?,NULL)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify(over.dataObj ?? { login: { username: enc(2), password: enc(3), uris: [] } }),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null
    );
  };
  const rows = () => sqlite.prepare('SELECT * FROM ciphers ORDER BY created_at, id').all() as any[];
  const row = (id: string) => sqlite.prepare('SELECT * FROM ciphers WHERE id = ?').get(id) as any;
  return { sqlite, env, req, seedCipher, rows, row };
}

test('deep12240: normalize/validate login list shapes', () => {
  assert.equal(normalizeCipherLoginForStorage({ uris: 'https://x' }).uris, null);
  assert.equal(normalizeCipherLoginForStorage({ Uris: { uri: 'x' } }).uris, null);
  assert.equal(normalizeCipherLoginForStorage({ fido2Credentials: 'junk' }).fido2Credentials, null);
  assert.equal('uris' in normalizeCipherLoginForStorage({ username: null }), false,
    'absent uris stays absent');
  const kept = normalizeCipherLoginForStorage({ uris: [{ uri: enc(5), match: 1 }] });
  assert.equal(kept.uris.length, 1);

  const bad = (login: any) => validateCipherEncryptedFieldsForCompatibility(
    { name: enc(1), login } as any);
  assert.match(bad({ uris: 'x' }) ?? '', /uris must be an array/);
  assert.match(bad({ Uris: 'x' }) ?? '', /uris must be an array/);
  assert.match(bad({ fido2Credentials: 'x' }) ?? '', /fido2Credentials must be an array/);
  assert.match(bad({ Fido2Credentials: 7 }) ?? '', /fido2Credentials must be an array/);
  assert.match(bad({ uris: ['x'] }) ?? '', /URI entry must be an object/);
  assert.match(bad({ uris: [null] }) ?? '', /URI entry must be an object/);
  assert.equal(bad({ uris: null, fido2Credentials: null }), null);
  assert.equal(bad({ uris: [{ uri: enc(5) }] }), null);
});

test('deep12240: normalize strips org/permission and snake scalar aliases', () => {
  const cipher: any = {
    type: 1, name: enc(1),
    login: { username: enc(2), HttpAuthenticationEnabled: true },
    // deep49440 H2: non-empty org/collection scope is now 501;
    // null/[] echoes still strip like the other server-owned fields.
    organizationId: null, collectionIds: [], edit: false,
    viewPassword: false, organizationUseTotp: true, encryptedFor: 'u2',
    permissions: { delete: false },
    OrganizationId: 'org-2', CollectionIds: ['c2'], Edit: false,
    ViewPassword: false, OrganizationUseTotp: true, EncryptedFor: 'u3',
    Permissions: { delete: false },
    user_id: 'u9', folder_id: 'f9', organization_id: 'org-3',
    collection_ids: ['c3'], view_password: false,
    organization_use_totp: true, encrypted_for: 'u4',
    creation_date: 'x', revision_date: 'x', last_known_revision_date: 'x',
    created_at: 'x', updated_at: 'x', archived_at: 'x', archived_date: 'x',
    deleted_at: 'x', deleted_date: 'x',
  };
  normalizeCipherForStorage(cipher);
  for (const key of [
    'organizationId', 'collectionIds', 'edit', 'viewPassword',
    'organizationUseTotp', 'encryptedFor', 'permissions',
    'OrganizationId', 'CollectionIds', 'Edit', 'ViewPassword',
    'OrganizationUseTotp', 'EncryptedFor', 'Permissions',
    'user_id', 'folder_id', 'organization_id', 'collection_ids',
    'view_password', 'organization_use_totp', 'encrypted_for',
    'creation_date', 'revision_date', 'last_known_revision_date',
    'created_at', 'updated_at', 'archived_at', 'archived_date',
    'deleted_at', 'deleted_date',
  ]) {
    assert.equal(key in cipher, false, key);
  }
  assert.equal(cipher.login.httpAuthenticationEnabled, true, 'PascalCase folds in');
  assert.equal('HttpAuthenticationEnabled' in cipher.login, false);

  const data = JSON.parse(buildCipherData({
    ...cipher,
    organizationId: 'org', collectionIds: [], edit: true,
    viewPassword: true, organizationUseTotp: false, encryptedFor: null,
    permissions: {}, OrganizationId: 'org', Permissions: {},
    organization_id: 'org', collection_ids: [], view_password: true,
    organization_use_totp: false, encrypted_for: null,
    creation_date: 'x', revision_date: 'x', last_known_revision_date: 'x',
    archived_date: 'x', deleted_date: 'x',
  } as any, null));
  for (const key of Object.keys(data)) {
    assert.equal(/organization|collection|permission|view_?[Pp]assword|encrypted_?[Ff]or|_date$|_at$/.test(key), false, key);
  }
  assert.equal('edit' in data, false);
});

test('deep12240: httpAuthenticationEnabled alias conflict detection', () => {
  assert.equal(nestedCipherAliasConflict({
    login: { httpAuthenticationEnabled: true, HttpAuthenticationEnabled: false },
  }), 'login.httpAuthenticationEnabled');
  assert.equal(nestedCipherAliasConflict({
    login: { httpAuthenticationEnabled: true, HttpAuthenticationEnabled: true },
  }), null);
});

test('deep12240: normalize archived legacy stamp handling', () => {
  const legacy: any = { type: 1, name: enc(1), login: null, archivedAt: 'legacy-stamp' };
  normalizeCipherForStorage(legacy);
  assert.equal(legacy.archivedAt, 'legacy-stamp');
  assert.equal(legacy.archivedDate, 'legacy-stamp');
  const empty: any = { type: 1, name: enc(1), login: null, archivedAt: '' };
  normalizeCipherForStorage(empty);
  assert.equal(empty.archivedAt, null);
  const valid: any = { type: 1, name: enc(1), login: null, archivedAt: '2024-01-02T03:04:05Z' };
  normalizeCipherForStorage(valid);
  assert.equal(valid.archivedAt, '2024-01-02T03:04:05.000Z');
});

test('deep12240: create refuses malformed login lists and scalars', async (ctx) => {
  const f = await fixture(ctx);
  const cases: Array<[string, any]> = [
    ['uris string', loginPayload(10, { uris: 'https://example.com' })],
    ['Uris object', loginPayload(13, { uris: undefined, Uris: { uri: enc(1) } })],
    ['fido string', loginPayload(16, { fido2Credentials: 'junk' })],
    ['Fido number', loginPayload(19, { Fido2Credentials: 7 })],
    ['uris string entry', loginPayload(22, { uris: ['https://example.com'] })],
    ['uris null entry', loginPayload(25, { uris: [null] })],
    ['uris array entry', loginPayload(28, { uris: [[enc(1)]] })],
    ['httpAuth string', loginPayload(31, { httpAuthenticationEnabled: 'false' })],
    ['HttpAuth number', loginPayload(34, { HttpAuthenticationEnabled: 1 })],
    ['httpAuth conflict', loginPayload(37, {
      httpAuthenticationEnabled: true, HttpAuthenticationEnabled: false,
    })],
    ['archivedAt garbage', { ...loginPayload(40), archivedAt: 'not-a-date' }],
    ['archivedDate garbage', { ...loginPayload(43), archivedDate: 'garbage!' }],
    ['ArchivedAt object', { ...loginPayload(46), ArchivedAt: { at: 1 } }],
    ['archivedAt boolean', { ...loginPayload(49), archivedAt: true }], // numeric epoch is accepted now (epochDateMs)
  ];
  for (const [label, body] of cases) {
    const res = await handleCreateCipher(f.req(body), f.env, OWNER);
    assert.equal(res.status, 400, label);
  }
  assert.equal(f.rows().length, 0, 'nothing stored');
});

test('deep12240: create keeps httpAuth, strips org fields, archived semantics', async (ctx) => {
  const f = await fixture(ctx);
  // deep120240 batchB: snake organization_id is org scope (501,
  // checked before the folder_id snake-spelling 400); it no
  // longer strips silently into a successful create.
  let res = await handleCreateCipher(f.req({
    ...loginPayload(52, { httpAuthenticationEnabled: true }),
    organization_id: 'org-2', folder_id: 'f9',
  }), f.env, OWNER);
  assert.equal(res.status, 501);
  res = await handleCreateCipher(f.req({
    ...loginPayload(52, { httpAuthenticationEnabled: true }),
    // deep49440 H2: non-empty org/collection scope is now 501;
    // null/[] echoes still strip like the other server-owned fields.
    organizationId: null, collectionIds: [], edit: false,
    viewPassword: false, organizationUseTotp: true, encryptedFor: 'u2',
    permissions: { delete: false },
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  const body: any = await res.json();
  assert.equal(body.login.httpAuthenticationEnabled, true);
  assert.equal(body.organizationId, null);
  assert.deepEqual(body.collectionIds, []);
  let stored = f.rows()[0];
  let data = JSON.parse(stored.data);
  assert.equal(data.login.httpAuthenticationEnabled, true);
  for (const key of ['organizationId', 'collectionIds', 'edit', 'viewPassword',
    'organizationUseTotp', 'encryptedFor', 'permissions', 'organization_id',
    'folder_id', 'created_at']) {
    assert.equal(key in data, false, key);
  }
  assert.equal(stored.archived_at, null);

  res = await handleCreateCipher(f.req({
    ...loginPayload(55, { HttpAuthenticationEnabled: false }),
    archivedAt: null,
  }), f.env, OWNER);
  assert.equal(res.status, 200, 'explicit null archivedAt');
  stored = f.rows().find((r) => r.id !== f.rows()[0].id) ?? f.rows()[1];
  data = JSON.parse(stored.data);
  assert.equal(data.login.httpAuthenticationEnabled, false);
  assert.equal(stored.archived_at, null);

  res = await handleCreateCipher(f.req({
    ...loginPayload(58), archivedAt: '2024-01-02T03:04:05.000Z',
  }), f.env, OWNER);
  assert.equal(res.status, 200, 'valid archivedAt');
  assert.ok(f.rows().some((r) => r.archived_at === '2024-01-02T03:04:05.000Z'));
});

test('deep12240: update archived legacy echo, explicit null, garbage refusal', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { archivedAt: 'legacy-archive-stamp' });

  // Verbatim echo of the stored legacy stamp: edit lands, stamp kept.
  let res = await handleUpdateCipher(f.req({
    ...loginPayload(60), archivedAt: 'legacy-archive-stamp',
  }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.equal(f.row('c1').archived_at, 'legacy-archive-stamp');
  assert.equal(f.row('c1').name, enc(60));

  // A different garbage stamp is refused and changes nothing.
  res = await handleUpdateCipher(f.req({
    ...loginPayload(63), archivedAt: 'other-garbage',
  }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.equal(f.row('c1').archived_at, 'legacy-archive-stamp');
  assert.equal(f.row('c1').name, enc(60));

  // Malformed login lists / httpAuth on update are refused too.
  res = await handleUpdateCipher(f.req(
    loginPayload(66, { uris: 'https://example.com' }), 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  res = await handleUpdateCipher(f.req(
    loginPayload(69, { httpAuthenticationEnabled: 'yes' }), 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.equal(f.row('c1').name, enc(60));

  // Omitting archived keeps the legacy stamp.
  res = await handleUpdateCipher(f.req(loginPayload(72), 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.equal(f.row('c1').archived_at, 'legacy-archive-stamp');

  // Explicit null still unarchives.
  res = await handleUpdateCipher(f.req({
    ...loginPayload(72), archivedAt: null,
  }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.equal(f.row('c1').archived_at, null);

  // archivedDate verbatim echo of a legacy stamp also keeps it.
  f.seedCipher('c2', { archivedAt: 'legacy-stamp-2' });
  res = await handleUpdateCipher(f.req({
    ...loginPayload(75), archivedDate: 'legacy-stamp-2',
  }, 'PUT'), f.env, OWNER, 'c2');
  assert.equal(res.status, 200);
  assert.equal(f.row('c2').archived_at, 'legacy-stamp-2');
});

test('deep12240: import retains httpAuth and skips malformed lists', async (ctx) => {
  const f = await fixture(ctx);
  const importReq = (ciphers: any[]) => new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folders: [], ciphers, folderRelationships: [] }),
    });

  let res = await handleCiphersImport(importReq([
    loginPayload(80, { httpAuthenticationEnabled: true }),
    loginPayload(83, { HttpAuthenticationEnabled: false }),
    loginPayload(86, { httpAuthenticationEnabled: 'yes' }),
  ]), f.env, OWNER);
  assert.equal(res.status, 200);
  const result: any = await res.json();
  assert.equal(result.cipherMap.length, 3);
  assert.equal(result.skippedNested.length, 1, 'non-boolean httpAuth reported as coerced');
  const byName = new Map(f.rows().map((r) => [r.name, JSON.parse(r.data)]));
  assert.equal(byName.get(enc(80)).login.httpAuthenticationEnabled, true);
  assert.equal(byName.get(enc(83)).login.httpAuthenticationEnabled, false);
  assert.equal(byName.get(enc(86)).login.httpAuthenticationEnabled, null);

  // Conflicting spellings skip the item; malformed uris/fido skip
  // only that item in a mixed batch.
  res = await handleCiphersImport(importReq([
    loginPayload(89, { httpAuthenticationEnabled: true, HttpAuthenticationEnabled: false }),
    loginPayload(92, { uris: 'https://example.com' }),
    loginPayload(95, { fido2Credentials: 'junk' }),
    loginPayload(98, { httpAuthenticationEnabled: true }),
  ]), f.env, OWNER);
  assert.equal(res.status, 200);
  const mixed: any = await res.json();
  assert.equal(mixed.cipherMap.length, 1);
  assert.equal(mixed.skipped.length, 3);
  assert.ok(f.rows().some((r) => r.name === enc(98)));
});
