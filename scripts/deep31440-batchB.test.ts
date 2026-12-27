import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  cipherToResponse,
  handleBulkArchiveCiphers,
  handleCreateCipher,
  handlePartialUpdateCipher,
  normalizeCipherForStorage,
  sanitizeResponseDate,
} from '../src/handlers/ciphers';
import { handleCreateFolder, handleBulkDeleteFolders, handleUpdateFolder } from '../src/handlers/folders';
import { handleSync } from '../src/handlers/sync';
import { handleUpdateDomains } from '../src/handlers/domains';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { normalizeIconHost } from '../src/router-public';
import { buildProfileResponse } from '../src/utils/profile-response';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep31440 batch B (cipher/folder/sync/domain):
// 1 nested snake_case alias deletion (storage/response/buildCipherData)
// 2 lastKnownRevisionDate never echoed/persisted
// 3 attachment metadata malformed/duplicate/fileName-null -> 400
// 4 empty array/empty string canonicalize to null
// 5 cipher wrapper mixed shape refused
// 6 corrupt bulk response keeps id/stub; partial move folder EXISTS guard
// 7 folder create/rename/bulk write+bump one conditional batch
// 8 folders anchored to primary
// 9 sync profile re-read batched with revision + status re-check
// 10 sync drops non-UUID folder/cipher ids
// 11 epoch/non-ISO dates normalize; profile date; revisionStamp garbage -> now
// 12 match enum write/import only null/0-5
// 13 domain-normalize tenant collapse + PSL geography + host validation
// 14 icon DDNS blacklist
// 15 domains upsert+bump one batch, no duplicate bump

const OWNER = 'owner';
const UUID1 = '11111111-2222-4333-8444-555555555555';
const UUID2 = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*SELECT\b/i.test(sql)) {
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const accountKey = Buffer.alloc(32, 7).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,name,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,?,'Owner','hash','key',1,6,256,4,'stamp','admin','active','1735689600','now')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: {
      get: async () => null,
      put: async () => {},
      delete: async () => {},
      list: async () => ({ objects: [], truncated: false, cursor: undefined }),
    },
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
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, over.type ?? 1, over.folderId ?? null,
      over.name === undefined ? enc(1) : over.name, null, 0,
      over.data ?? JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
      0, null,
      over.createdAt ?? '2026-01-01T00:00:00.000Z',
      over.updatedAt ?? '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null, over.deletedAt ?? null,
    );
  };
  const seedFolder = (id: string, name = enc(9)) => {
    sqlite.prepare(
      'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)'
    ).run(id, OWNER, name, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  return { sqlite, db, env, req, one, seedCipher, seedFolder };
}

test('deep31440-1/2/4: nested snake + lastKnown deleted, empty canonicalizes null', () => {
  const cipher: any = {
    id: UUID1, userId: OWNER, type: 1, name: enc(1), notes: '',
    lastKnownRevisionDate: '2026-01-01T00:00:00.000Z',
    master_password_hash: 'plain',
    login: {
      username: enc(2), user_name: 'plain', password: '', totp: null,
      uris: [], fido2Credentials: [],
    },
    fields: [], passwordHistory: [],
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
  };
  normalizeCipherForStorage(structuredClone(cipher));
  const normalized = normalizeCipherForStorage(structuredClone(cipher));
  assert.equal(normalized.notes, null);
  assert.equal(normalized.fields, null);
  assert.equal(normalized.passwordHistory, null);
  assert.equal(normalized.login.uris, null);
  assert.equal(normalized.login.fido2Credentials, null);
  assert.equal(normalized.login.password, null);
  assert.ok(!('user_name' in normalized.login));
  assert.ok(!('master_password_hash' in normalized));
  assert.ok(!('lastKnownRevisionDate' in normalized));

  const legacy: any = {
    ...structuredClone(cipher),
    login: {
      username: enc(2), user_name: 'plain', password: enc(3),
      uris: [{ uri: enc(4), uri_checksum: 'plain', match: 99 }],
      fido2Credentials: null,
    },
    fields: [{ name: enc(5), value: enc(6), type: 0, linked_id: 1 }],
  };
  const response: any = cipherToResponse(legacy, []);
  assert.ok(!('user_name' in response.login));
  assert.ok(!('uri_checksum' in response.login.uris[0]));
  assert.equal(response.login.uris[0].match, null, 'out-of-enum match nulls on the wire');
  assert.ok(!('linked_id' in response.fields[0]));
  assert.ok(!('lastKnownRevisionDate' in response));
  assert.ok(!JSON.stringify(response).includes('plain'));

  const stored = JSON.parse(buildCipherData(legacy, null));
  assert.ok(!JSON.stringify(stored).includes('plain'));
  assert.ok(!('user_name' in stored.login));
});

test('deep31440-3/5/12: attachment metadata, wrapper shape, match enum on write', async (ctx) => {
  const f = await fixture(ctx);
  const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(3) } };
  for (const attachments of [
    'nope',
    [null],
    [{ fileName: enc(4) }],
    [{ id: 7, fileName: enc(4) }],
    [{ id: 'a1', fileName: null }],
    [{ id: 'a1', fileName: '' }],
    [{ id: 'a1', fileName: enc(4) }, { id: 'a1', fileName: enc(5) }],
    { a1: { id: 'a2', fileName: enc(4) } },
    { a1: null },
  ]) {
    const res = await handleCreateCipher(f.req({ ...base, attachments }), f.env, OWNER);
    assert.equal(res.status, 400, JSON.stringify(attachments));
  }
  const dupSame = await handleCreateCipher(f.req({
    ...base,
    attachments: [{ id: 'a1', fileName: enc(4), key: enc(5) }],
    attachments2: { a1: { fileName: enc(4), key: enc(5) } },
  }), f.env, OWNER);
  assert.equal(dupSame.status, 200, await dupSame.clone().text());

  const mixed = await handleCreateCipher(
    f.req({ cipher: { ...base }, name: enc(9) }), f.env, OWNER);
  assert.equal(mixed.status, 400);
  const wrapped = await handleCreateCipher(f.req({ Cipher: { ...base } }), f.env, OWNER);
  assert.equal(wrapped.status, 200, await wrapped.clone().text());
  const nonObject = await handleCreateCipher(f.req({ cipher: 'x', ...base }), f.env, OWNER);
  assert.equal(nonObject.status, 400);

  for (const match of [6, -1, 1.5, '1']) {
    const res = await handleCreateCipher(f.req({
      ...base, login: { ...base.login, uris: [{ uri: enc(4), match }] },
    }), f.env, OWNER);
    assert.equal(res.status, 400, `match=${match}`);
  }
  const ok = await handleCreateCipher(f.req({
    ...base, login: { ...base.login, uris: [{ uri: enc(4), match: 5 }] },
  }), f.env, OWNER);
  assert.equal(ok.status, 200, await ok.clone().text());
  // Import keeps only null/0-5 (single-line domain in import.ts).
  assert.match(read('src/handlers/import.ts'),
    /Number\.isInteger\(u\.match\) && u\.match >= 0 && u\.match <= 5/);
});

test('deep31440-6: corrupt bulk response keeps stub; partial move folder guard', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder(UUID2);
  f.seedCipher(UUID1, { data: 'not-json{' });
  const res = await handleBulkArchiveCiphers(f.req({ ids: [UUID1] }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const body: any = await res.json();
  assert.deepEqual(body.data.map((c: any) => c.id), [UUID1]);

  const move = await handlePartialUpdateCipher(
    f.req({ folderId: UUID2 }, 'PUT'), f.env, OWNER, UUID1);
  assert.equal(move.status, 200, await move.clone().text());
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', UUID1).folder_id, UUID2);
  assert.equal(f.one('SELECT data FROM ciphers WHERE id=?', UUID1).data, 'not-json{');
  assert.match(read('src/handlers/ciphers.ts'),
    /EXISTS \(SELECT 1 FROM folders WHERE id = \? AND user_id = \?\)/);
});

test('deep31440-7/8: folder create/rename/bulk bump once in-batch, primary anchored', async (ctx) => {
  const f = await fixture(ctx);
  const future = new Date(Date.now() + 60000).toISOString();
  f.sqlite.prepare('INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)')
    .run(OWNER, future);
  const created = await handleCreateFolder(f.req({ name: enc(3) }), f.env, OWNER);
  assert.equal(created.status, 200, await created.clone().text());
  const folder: any = await created.json();
  const afterCreate = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.equal(Date.parse(afterCreate), Date.parse(future) + 1, 'exactly one bump');

  const renamed = await handleUpdateFolder(
    f.req({ name: enc(4) }, 'PUT'), f.env, OWNER, folder.id);
  assert.equal(renamed.status, 200, await renamed.clone().text());
  const afterRename = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.equal(Date.parse(afterRename), Date.parse(afterCreate) + 1, 'exactly one bump');

  const bulk = await handleBulkDeleteFolders(
    f.req({ ids: [folder.id], masterPasswordHash: 'proof-hash' }), f.env, OWNER);
  assert.equal(bulk.status, 204, await bulk.clone().text());
  const afterBulk = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.ok(Date.parse(afterBulk) > Date.parse(afterRename));

  // No-op bulk delete (already gone, no references) bumps nothing.
  const noop = await handleBulkDeleteFolders(
    f.req({ ids: ['missing'], masterPasswordHash: 'proof-hash' }), f.env, OWNER);
  assert.equal(noop.status, 204);
  assert.equal(
    f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date,
    afterBulk);
  assert.ok((read('src/handlers/folders.ts').match(/primaryConsistentDb\(env\.DB\)/g) || []).length >= 6);
});

test('deep31440-9/10/11: sync profile re-check, UUID filter, revision garbage -> now', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder(UUID2);
  f.seedFolder('folder-legacy');
  f.seedCipher(UUID1, { folderId: UUID2 });
  f.seedCipher('cipher-legacy');
  f.sqlite.prepare('INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)')
    .run(OWNER, 'garbage');
  const staleUser: any = {
    id: OWNER, email: 'owner@example.test', name: 'Stale Name',
    masterPasswordHint: null, key: 'key', privateKey: null,
    securityStamp: 'stamp', role: 'admin', status: 'active',
    totpSecret: null, userKeyId: null, createdAt: 'now',
    kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
  };
  const before = Date.now();
  const res = await handleSync(new Request('https://vault.test/api/sync'), f.env, OWNER, staleUser);
  assert.equal(res.status, 200, await res.clone().text());
  const body: any = await res.json();
  assert.deepEqual(body.ciphers.map((c: any) => c.id), [UUID1]);
  assert.deepEqual(body.folders.map((x: any) => x.id), [UUID2]);
  assert.equal(body.profile.name, 'Owner', 'profile re-read, not the stale router copy');
  assert.equal(body.profile.creationDate, '2025-01-01T00:00:00.000Z', 'epoch profile date -> ISO');
  assert.ok(body.revisionStamp >= before && body.revisionStamp <= Date.now() + 1000,
    'garbage revision falls back to now');

  f.sqlite.prepare("UPDATE users SET status='banned' WHERE id=?").run(OWNER);
  const disabled = await handleSync(
    new Request('https://vault.test/api/sync'), f.env, OWNER, staleUser);
  assert.equal(disabled.status, 403, 'status re-checked after snapshot');
});

test('deep31440-11: date sanitation epoch/offset/garbage', () => {
  assert.equal(sanitizeResponseDate('1735689600'), '2025-01-01T00:00:00.000Z');
  assert.equal(sanitizeResponseDate('1735689600000'), '2025-01-01T00:00:00.000Z');
  assert.equal(sanitizeResponseDate(1735689600), '2025-01-01T00:00:00.000Z');
  assert.equal(sanitizeResponseDate('2025-01-01T05:00:00+05:00'), '2025-01-01T00:00:00.000Z');
  assert.equal(sanitizeResponseDate('2025-01-01T00:00:00.000Z'), '2025-01-01T00:00:00.000Z');
  assert.equal(sanitizeResponseDate('garbage'), '1970-01-01T00:00:00.000Z');
  const profile = buildProfileResponse(
    { id: OWNER, name: null, email: 'o@example.test', masterPasswordHint: null,
      key: 'k', privateKey: null, securityStamp: 's', role: 'user',
      status: 'active', createdAt: 'garbage', totpSecret: null } as any, false);
  assert.equal(profile.creationDate, '1970-01-01T00:00:00.000Z');
});

test('deep31440-13: tenant collapse, PSL geography, host validation', () => {
  const pairs: Array<[string, string]> = [
    ['alice.us.auth0.com', 'bob.us.auth0.com'],
    ['alice.auth0.com', 'bob.auth0.com'],
    ['ref1.functions.supabase.co', 'ref2.functions.supabase.co'],
    ['abc.eu-central-1.nhost.run', 'def.eu-central-1.nhost.run'],
    ['alice.auth.us-east-1.amazoncognito.com', 'bob.auth.us-east-1.amazoncognito.com'],
    ['aaa.lambda-url.us-east-1.on.aws', 'bbb.lambda-url.us-east-1.on.aws'],
    ['aaa.appsync-api.us-east-1.amazonaws.com', 'bbb.appsync-api.us-east-1.amazonaws.com'],
    ['org1.crm.dynamics.com', 'org2.crm.dynamics.com'],
    ['tenant1.wd5.myworkday.com', 'tenant2.wd5.myworkday.com'],
    ['tenant1.fa.us2.oraclecloud.com', 'tenant2.fa.us2.oraclecloud.com'],
    ['site1.my.site.com', 'site2.my.site.com'],
    ['site1.sandbox.my.site.com', 'site2.sandbox.my.site.com'],
    ['app1.eastus.cloudapp.azure.com', 'app2.eastus.cloudapp.azure.com'],
    ['db1.europe-west1.firebasedatabase.app', 'db2.europe-west1.firebasedatabase.app'],
    ['env1.eu.platform.sh', 'env2.eu.platform.sh'],
    ['acct1.us-east-1.snowflakecomputing.com', 'acct2.us-east-1.snowflakecomputing.com'],
    ['cluster1.abc.mongodb.net', 'cluster2.abc.mongodb.net'],
    ['ep1.us-east-2.aws.neon.tech', 'ep2.us-east-2.aws.neon.tech'],
    ['db1-org.us-east.turso.io', 'db2-org.us-east.turso.io'],
    ['u1.ct.sendgrid.net', 'u2.ct.sendgrid.net'],
    ['adb-1.12.azuredatabricks.net', 'adb-2.12.azuredatabricks.net'],
  ];
  for (const [a, b] of pairs) {
    assert.notEqual(normalizeEquivalentDomain(a), normalizeEquivalentDomain(b), a);
    assert.ok(normalizeEquivalentDomain(a).includes(a.split('.')[0]), a);
  }
  for (const suffix of [
    'service-now.com', 'zoom.us', 'webex.com', 'onelogin.com',
    'kinde.com', 'authkit.app', 'frontegg.com', 'logto.app',
    'supabase.in', 'firebaseio.com', 'hasura.app', 'appwrite.io',
    'b4a.app', 'wpengine.com', 'pantheonsite.io', 'readme.io',
    'intercom.help', 'list-manage.com', 'sendgrid.net', 'codepen.io',
    'snowflakecomputing.com', 'azuredatabricks.net', 'mongodb.net',
    'neon.tech', 'turso.io', 'successfactors.com', 'sapsf.com',
    'ariba.com', 'custhelp.com', 'qualtrics.com', 'typeform.com',
    'powerappsportals.com', 'salesforce-sites.com', 'visualforce.com',
    'googleusercontent.com', 'functions.supabase.co', 'my.site.com',
    'on.aws', 'firebasedatabase.app', 'platform.sh',
  ]) {
    assert.equal(normalizeEquivalentDomain(suffix), '', suffix);
    assert.equal(normalizeEquivalentDomain(`tenant.${suffix}`), `tenant.${suffix}`, suffix);
  }
  // PSL geography
  assert.equal(normalizeEquivalentDomain('ca.us'), '');
  assert.equal(normalizeEquivalentDomain('on.ca'), '');
  assert.equal(normalizeEquivalentDomain('k12.ca.us'), '');
  assert.equal(normalizeEquivalentDomain('school.k12.ca.us'), 'school.k12.ca.us');
  assert.equal(normalizeEquivalentDomain('www.los-angeles.ca.us'), 'www.los-angeles.ca.us');
  assert.equal(normalizeEquivalentDomain('example.com'), 'example.com');
  assert.equal(normalizeEquivalentDomain('www.example.co.uk'), 'example.co.uk');
  // Host validation
  assert.equal(normalizeEquivalentDomain('ftp://example.com'), '');
  assert.equal(normalizeEquivalentDomain('chrome-extension://example.com'), '');
  assert.equal(normalizeEquivalentDomain('https://example.com:99999'), '');
  assert.equal(normalizeEquivalentDomain('example.com:99999'), '');
  assert.equal(normalizeEquivalentDomain('https://example.com:8443/path'), 'example.com');
  assert.equal(normalizeEquivalentDomain('example.123'), '');
  assert.equal(normalizeEquivalentDomain('example.c0m'), '');
  assert.equal(normalizeEquivalentDomain('example.xn--p1ai'), 'example.xn--p1ai');
});

test('deep31440-14: icon DDNS blacklist', () => {
  for (const host of [
    'home.myfritz.net', 'nas.synology.me', 'nas.quickconnect.to',
    'router.asuscomm.com', 'router.tplinkwifi.net',
    'www.routerlogin.net', 'home.duckdns.org', 'home.no-ip.com',
    'home.no-ip.org', 'home.dyndns.org', 'home.dyndns.com',
  ]) {
    assert.equal(normalizeIconHost(host), null, host);
  }
  assert.equal(normalizeIconHost('example.com'), 'example.com');
});

test('deep31440-15: domains upsert+bump one batch, exactly one bump', async (ctx) => {
  const f = await fixture(ctx);
  const future = new Date(Date.now() + 60000).toISOString();
  f.sqlite.prepare('INSERT INTO user_revisions(user_id, revision_date) VALUES(?,?)')
    .run(OWNER, future);
  const res = await handleUpdateDomains(f.req({
    masterPasswordHash: 'proof-hash',
    customEquivalentDomains: [{ domains: ['example.com', 'example.org'], excluded: false }],
    excludedGlobalEquivalentDomains: [],
  }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const after = f.one('SELECT revision_date FROM user_revisions WHERE user_id=?', OWNER).revision_date;
  assert.equal(Date.parse(after), Date.parse(future) + 1, 'exactly one bump');
  const settings = f.one('SELECT custom_equivalent_domains FROM domain_settings WHERE user_id=?', OWNER);
  const storedGroups = JSON.parse(settings.custom_equivalent_domains) as Array<{ domains?: unknown }>;
  const storedDomains = storedGroups.flatMap((group) => (Array.isArray(group.domains) ? group.domains : []));
  assert.ok(new Set(storedDomains).has('example.com'));
});
