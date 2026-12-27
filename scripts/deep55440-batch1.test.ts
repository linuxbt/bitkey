import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import {
  handleGetRevisionDate,
  handleRecoverTwoFactor,
  handleSetKeys,
} from '../src/handlers/accounts';
import {
  formatAttachments,
  handleCreateCipher,
  handlePartialUpdateCipher,
  handleUpdateCipher,
} from '../src/handlers/ciphers';
import { handleSync } from '../src/handlers/sync';
import { normalizeRevisionDate } from '../src/services/storage-revision-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep55440 batch 1:
// B1 sync/formatAttachments drops non-UUID attachment ids.
// B2 verifyFolderOwnership refuses non-UUID folder ids.
// B3/J1 revision-date and sync share normalizeRevisionDate.
// B4 full-update favorite flip draws on the bulk budget.
// B5 type >= 5 changed to another >= 5 type is a 400 (downgrade
//    reports from older clients still preserve the stored type).
// B6 equivalent-domain multi-tenant suffixes + regional patterns.
// J3 recover-2fa 429 carries Retry-After (errorResponse headers
//    parameter lands in batch 7).
// H8 encryptedPrivateKey minimum length 98 at every accounts
//    validation point.

const OWNER = 'owner';
const CIPHER_ID = '11111111-2222-4333-8444-555555555555';
const FOLDER_ID = '22222222-3333-4444-8555-666666666666';
const ATTACHMENT_ID = '33333333-4444-4555-8666-777777777777';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/^\s*(SELECT|WITH)\b/i.test(sql) || /RETURNING/i.test(sql)) {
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
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const now = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active',?,?)"
  ).run(OWNER, now, now);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(48).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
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
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const seedCipher = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, over.type ?? 1, over.folderId ?? null, enc(1), null,
      over.favorite ? 1 : 0,
      over.data ?? JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
      0, null, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, null,
    );
  };
  const seedFolder = (id: string) => {
    sqlite.prepare(
      'INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)'
    ).run(id, OWNER, enc(9), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedAttachment = (id: string, cipherId: string) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,0,NULL)'
    ).run(id, cipherId, enc(5), 3, '3 Bytes', null);
  };
  const budgetCount = (key: string) => Number(one(
    'SELECT COALESCE(SUM(count),0) AS c FROM rate_limit_buckets WHERE bucket_key LIKE ?',
    `${OWNER}:${key}:%`).c);
  const exhaustBudget = (key: string) => {
    const windowStart = Math.floor(Date.now() / 1000 / 3600) * 3600;
    for (const start of [windowStart, windowStart + 3600]) {
      sqlite.prepare(
        'INSERT OR REPLACE INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?,20,?,?)'
      ).run(`${OWNER}:${key}:${start}`, (start + 3600) * 1000, Date.now());
    }
  };
  return {
    sqlite, env, req, one, seedCipher, seedFolder, seedAttachment,
    budgetCount, exhaustBudget,
  };
}

// ---------- B1 ----------

test('B1 formatAttachments drops non-UUID attachment ids', () => {
  const base = {
    cipherId: CIPHER_ID, fileName: enc(5), size: 3, sizeName: '3 Bytes', key: null,
  } as any;
  const formatted = formatAttachments([
    { ...base, id: ATTACHMENT_ID },
    { ...base, id: 'legacy-attachment' },
    { ...base, id: '' },
    { ...base, id: '33333333444445558666777777777777' },
  ]);
  assert.deepEqual(formatted?.map((a: any) => a.id), [ATTACHMENT_ID]);
  assert.equal(formatAttachments([{ ...base, id: 'legacy-attachment' }]), null);
});

test('B1 sync ships only UUID attachment ids', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher(CIPHER_ID);
  f.seedAttachment(ATTACHMENT_ID, CIPHER_ID);
  f.seedAttachment('legacy-attachment', CIPHER_ID);
  const res = await handleSync(f.req(undefined, 'GET'), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const body: any = await res.json();
  assert.equal(body.ciphers.length, 1);
  assert.deepEqual(
    body.ciphers[0].attachments.map((a: any) => a.id), [ATTACHMENT_ID]);
});

// ---------- B2 ----------

test('B2 filing into a non-UUID folder id is refused like a missing folder', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('legacy-folder');
  f.seedFolder(FOLDER_ID);
  const login = {
    type: 1, name: enc(1),
    login: { username: enc(2), password: enc(3), uris: [] },
  };

  let res = await handleCreateCipher(
    f.req({ ...login, folderId: 'legacy-folder' }), f.env, OWNER);
  assert.equal(res.status, 404, 'create into legacy folder');
  assert.equal(f.one('SELECT COUNT(*) AS n FROM ciphers').n, 0, 'nothing stored');

  res = await handleCreateCipher(
    f.req({ ...login, folderId: FOLDER_ID }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const created: any = await res.json();

  res = await handlePartialUpdateCipher(
    f.req({ folderId: 'legacy-folder' }, 'PUT'), f.env, OWNER, created.id);
  assert.equal(res.status, 404, 'partial move into legacy folder');
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', created.id).folder_id,
    FOLDER_ID, 'folder unchanged');

  res = await handleUpdateCipher(
    f.req({ ...login, folderId: 'legacy-folder' }, 'PUT'), f.env, OWNER, created.id);
  assert.equal(res.status, 404, 'full-update move into legacy folder');
  assert.equal(f.one('SELECT folder_id FROM ciphers WHERE id=?', created.id).folder_id,
    FOLDER_ID, 'folder still unchanged');
});

// ---------- B3/J1 ----------

test('B3/J1 normalizeRevisionDate: garbage/epoch/far-future, valid preserved', () => {
  const before = Date.now();
  for (const bad of ['garbage', '', null, undefined, 0, -5, '12345',
    '2999-01-01T00:00:00.000Z', Date.now() + 86_400_000]) {
    const out = Date.parse(normalizeRevisionDate(bad));
    assert.ok(out >= before && out <= Date.now() + 1000,
      `${String(bad)} falls back to now, got ${out}`);
  }
  const iso = '2026-01-02T03:04:05.000Z';
  assert.equal(normalizeRevisionDate(iso), iso);
  const epochMs = Date.parse(iso);
  assert.equal(normalizeRevisionDate(epochMs), iso, 'epoch ms number');
  assert.equal(normalizeRevisionDate(String(epochMs)), iso, 'epoch ms string');
  assert.equal(normalizeRevisionDate(Math.floor(epochMs / 1000)), iso, 'epoch s number');
  assert.equal(normalizeRevisionDate(String(Math.floor(epochMs / 1000))), iso,
    'epoch s string');
});

test('B3/J1 revision-date endpoint uses the shared normalization', async (ctx) => {
  const f = await fixture(ctx);
  const setRevision = (value: string) => f.sqlite.prepare(
    'INSERT OR REPLACE INTO user_revisions(user_id, revision_date) VALUES(?,?)'
  ).run(OWNER, value);

  setRevision('garbage');
  let res = await handleGetRevisionDate(f.req(undefined, 'GET'), f.env, OWNER);
  assert.equal(res.status, 200);
  const stamp = await res.json() as number;
  assert.ok(Number.isFinite(stamp) && Math.abs(stamp - Date.now()) < 60_000,
    `garbage revision stamps ~now, got ${stamp}`);

  const iso = '2026-01-02T03:04:05.000Z';
  setRevision(String(Date.parse(iso)));
  res = await handleGetRevisionDate(f.req(undefined, 'GET'), f.env, OWNER);
  assert.equal(await res.json(), Date.parse(iso), 'epoch revision normalized');

  setRevision('2999-01-01T00:00:00.000Z');
  res = await handleGetRevisionDate(f.req(undefined, 'GET'), f.env, OWNER);
  const future = await res.json() as number;
  assert.ok(Math.abs(future - Date.now()) < 60_000,
    `far-future revision stamps ~now, got ${future}`);

  // One shared implementation: sync and accounts both import it,
  // neither keeps a private copy.
  for (const file of ['src/handlers/sync.ts', 'src/handlers/accounts.ts']) {
    assert.match(read(file),
      /import \{ normalizeRevisionDate \} from '\.\.\/services\/storage-revision-repo';/,
      file);
  }
  assert.doesNotMatch(read('src/handlers/sync.ts'), /function normalizeSyncRevisionDate/);
});

// ---------- B4 ----------

const loginPayload = (over: Record<string, unknown> = {}) => ({
  type: 1, name: enc(1), favorite: false,
  login: { username: enc(2), password: enc(3), uris: null },
  ...over,
});

test('B4 full-update favorite flip burns bulk budget, echo free', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher(CIPHER_ID);

  let res = await handleUpdateCipher(
    f.req(loginPayload(), 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('cipher-bulk'), 0, 'same-value echo burns nothing');

  res = await handleUpdateCipher(
    f.req(loginPayload({ favorite: true }), 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('cipher-bulk'), 1, 'flip charged to bulk budget');
  assert.equal(f.one('SELECT favorite FROM ciphers WHERE id=?', CIPHER_ID).favorite, 1);

  res = await handleUpdateCipher(
    f.req(loginPayload({ favorite: false }), 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('cipher-bulk'), 2, 'flip back charged too');
});

test('B4 over-allowance full-update favorite flip takes proof, does not land', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher(CIPHER_ID);
  f.exhaustBudget('cipher-bulk');

  const res = await handleUpdateCipher(
    f.req(loginPayload({ favorite: true }), 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 400, await res.clone().text());
  assert.match((await res.json() as any).message, /favorites/i);
  assert.equal(f.one('SELECT favorite FROM ciphers WHERE id=?', CIPHER_ID).favorite, 0,
    'refused flip did not land');
});

// ---------- B5 ----------

test('B5 type >=5 to another >=5 type is 400; downgrade report preserves', async (ctx) => {
  const f = await fixture(ctx);
  const sshKey = { privateKey: enc(10), publicKey: enc(11), keyFingerprint: enc(12) };
  f.seedCipher(CIPHER_ID, { type: 5, data: JSON.stringify({ sshKey }) });

  for (const nextType of [6, 7, 8]) {
    const res = await handleUpdateCipher(
      f.req({ type: nextType, name: enc(1) }, 'PUT'), f.env, OWNER, CIPHER_ID);
    assert.equal(res.status, 400, `5 -> ${nextType}`);
    assert.match((await res.json() as any).message, /type cannot be changed/i);
  }
  assert.equal(f.one('SELECT type FROM ciphers WHERE id=?', CIPHER_ID).type, 5,
    'stored type unchanged');

  // Older client reporting a downgraded type: edit lands, stored
  // type and payload preserved (typefix).
  let res = await handleUpdateCipher(
    f.req({ type: 1, name: enc(20) }, 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 200, await res.clone().text());
  const downgraded: any = await res.json();
  assert.equal(downgraded.type, 5, 'stored type preserved on downgrade report');
  assert.equal(downgraded.sshKey.privateKey, enc(10), 'ssh payload preserved');

  // Same newer type still edits normally.
  res = await handleUpdateCipher(
    f.req({ type: 5, name: enc(21), sshKey }, 'PUT'), f.env, OWNER, CIPHER_ID);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal((await res.json() as any).type, 5);
});

// ---------- B6 ----------

test('B6 new multi-tenant suffixes keep tenants distinct', () => {
  const suffixes = [
    'helpscoutdocs.com', 'gorgias.help', 'hs-sites.com',
    'hubspotpagebuilder.com', 'mybigcommerce.com', 'gumroad.com',
    'lemonsqueezy.com', 'teachable.com', 'mykajabi.com', 'ck.page',
    'sanity.studio', 'base44.app', 'upstash.io', 'psdb.cloud',
    'instatus.com',
  ];
  for (const suffix of suffixes) {
    assert.equal(normalizeEquivalentDomain(`tenant.${suffix}`), `tenant.${suffix}`, suffix);
    assert.equal(normalizeEquivalentDomain(`www.tenant.${suffix}`), `tenant.${suffix}`, suffix);
    assert.equal(normalizeEquivalentDomain(suffix), '', `${suffix} itself is not a root`);
    assert.notEqual(
      normalizeEquivalentDomain(`alice.${suffix}`),
      normalizeEquivalentDomain(`bob.${suffix}`), suffix);
  }
});

test('B6 run.app/cloudfunctions.net regional pattern, direct tenant kept', () => {
  assert.equal(normalizeEquivalentDomain('alice.run.app'), 'alice.run.app');
  assert.equal(normalizeEquivalentDomain('svc.us-central1.run.app'),
    'svc.us-central1.run.app');
  assert.equal(normalizeEquivalentDomain('www.svc.us-central1.run.app'),
    'svc.us-central1.run.app');
  assert.notEqual(
    normalizeEquivalentDomain('svc.us-central1.run.app'),
    normalizeEquivalentDomain('other.us-central1.run.app'));
  assert.equal(normalizeEquivalentDomain('run.app'), '');

  assert.equal(normalizeEquivalentDomain('fn.cloudfunctions.net'),
    'fn.cloudfunctions.net');
  assert.equal(normalizeEquivalentDomain('fn.us-central1.cloudfunctions.net'),
    'fn.us-central1.cloudfunctions.net');
  assert.equal(normalizeEquivalentDomain('www.fn.us-central1.cloudfunctions.net'),
    'fn.us-central1.cloudfunctions.net');
  assert.notEqual(
    normalizeEquivalentDomain('fn.us-central1.cloudfunctions.net'),
    normalizeEquivalentDomain('other.us-central1.cloudfunctions.net'));
  assert.equal(normalizeEquivalentDomain('cloudfunctions.net'), '');
});

test('B6 Neon aws.neon.tech graduated depths', () => {
  assert.equal(normalizeEquivalentDomain('ep1.aws.neon.tech'), 'ep1.aws.neon.tech');
  assert.equal(normalizeEquivalentDomain('ep1.us-east-2.aws.neon.tech'),
    'ep1.us-east-2.aws.neon.tech');
  assert.equal(normalizeEquivalentDomain('ep1.c-2.us-east-1.aws.neon.tech'),
    'ep1.c-2.us-east-1.aws.neon.tech');
  assert.equal(normalizeEquivalentDomain('www.ep1.c-2.us-east-1.aws.neon.tech'),
    'ep1.c-2.us-east-1.aws.neon.tech');
  assert.notEqual(
    normalizeEquivalentDomain('ep1.c-2.us-east-1.aws.neon.tech'),
    normalizeEquivalentDomain('ep2.c-2.us-east-1.aws.neon.tech'));
  assert.equal(normalizeEquivalentDomain('aws.neon.tech'), '');
  assert.equal(normalizeEquivalentDomain('neon.tech'), '');
});

// ---------- J3 ----------

test('J3 recover-2fa 429 carries Retry-After', async (ctx) => {
  const f = await fixture(ctx);
  let res: Response | null = null;
  for (let i = 0; i < 8; i += 1) {
    res = await handleRecoverTwoFactor(f.req({
      email: 'owner@example.test',
      masterPasswordHash: 'wrong-hash',
      recoveryCode: 'AAAA BBBB CCCC DDDD',
    }), f.env);
    if (res.status === 429) break;
  }
  assert.equal(res?.status, 429, 'budget exhausted');
  const retryAfter = Number(res?.headers.get('Retry-After'));
  assert.ok(Number.isInteger(retryAfter) && retryAfter > 0 && retryAfter <= 3600,
    `Retry-After seconds, got ${res?.headers.get('Retry-After')}`);
});

// ---------- H8 ----------

test('H8 encryptedPrivateKey shorter than 98 refused, 98 passes the shape gate', async (ctx) => {
  const f = await fixture(ctx);
  const short = `7.${'A'.repeat(92)}`; // 94 chars, canonical shape
  assert.equal(short.length, 94);
  let res = await handleSetKeys(f.req({
    encryptedPrivateKey: short, publicKey: 'AAAA',
  }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /encryptedPrivateKey/);

  const exact = `7.${'A'.repeat(96)}`; // exactly 98 chars
  assert.equal(exact.length, 98);
  res = await handleSetKeys(f.req({
    encryptedPrivateKey: exact, publicKey: 'AAAA',
  }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /publicKey/,
    '98-char private key passes its gate; public key is refused instead');

  // Every accounts validation point goes through the same helper
  // (registration, set-keys, password change): definition + 3 calls.
  const accounts = read('src/handlers/accounts.ts');
  assert.equal(accounts.match(/looksLikeXaesEncString\(/g)?.length, 4);
  assert.match(accounts, /value\.length >= 98/);
});
