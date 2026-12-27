import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { handleAdminListInvites } from '../src/handlers/admin';
import {
  handleBulkDeleteAttachments,
  handleDeleteAttachment,
} from '../src/handlers/attachments';
import { unregisterPrunedArchives } from '../src/handlers/backup';
import { handleRequest } from '../src/router';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { getAttachmentObjectKey, putBlobObject } from '../src/services/blob-store';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

// deep120240 batch A (backup + quota/admin):
// 1. onPruned unregisters only archives actually pruned plus
//    listing-confirmed-missing duplicates; a missing countable
//    archive stays registered so the next orphan-blob scan stays
//    fail-closed instead of deleting its external blobs.
// 2. Attachment metadata creation (.../attachment and
//    .../attachment/v2) consumes the vaultWrites daily budget;
//    byte uploads (.../attachment/:id) stay on fileUploads only.
//    Pending-only attachment deletes merge into one count audit
//    row; completed deletes keep one row each.
// 3. Legacy plaintext invite rows are fully masked in the list
//    response (no live-code last 4); stored-hash rows keep theirs.

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

// ---- 1. backup unregister ----

test('deep120240: only pruned + missing duplicates unregister; missing countable stays', () => {
  const names = {
    pruned: 'bitkey_backup_20261218_030000_prun1.zip',
    retained: 'bitkey_backup_20261221_030000_keep1.zip',
    failed: 'bitkey_backup_20261220_030000_fail1.zip',
    missingCountable: 'bitkey_backup_20261219_030000_miss1.zip',
    listedNotRetained: 'bitkey_backup_20261217_030000_list1.zip',
    missingDuplicate: 'bitkey_backup_20261220_030000_copy1.zip',
    listedDuplicate: 'bitkey_backup_20261221_030000_copy2.zip',
  };
  const index = {
    archives: new Map(Object.values(names).map((name) => [name, ['c1/a1']])),
    archiveRegisteredAt: new Map(
      Object.values(names).map((name) => [name, '2026-12-21T03:00:00.000Z'])),
  };
  unregisterPrunedArchives(
    index,
    { duplicates: new Set([names.missingDuplicate, names.listedDuplicate]) },
    {
      prunedArchiveNames: [names.pruned],
      // The failed delete is retained; the listed-but-not-retained
      // countable (non-canonical listing row) is in neither set.
      retainedArchiveNames: [names.retained, names.failed],
      missingRegisteredNames: [names.missingCountable, names.missingDuplicate],
      listedArchiveNames: [
        names.retained, names.failed, names.listedNotRetained, names.listedDuplicate,
      ],
    } as any,
  );
  assert.deepEqual([...index.archives.keys()].sort(), [
    names.failed,
    names.listedDuplicate,
    names.listedNotRetained,
    names.missingCountable,
    names.retained,
  ].sort(), 'missing countable stays registered for the next fail-closed scan');
  assert.deepEqual(
    [...index.archiveRegisteredAt.keys()].sort(),
    [...index.archives.keys()].sort(),
    'registration timestamps follow the archive registry');
});

// ---- 2a. router vaultWrites classification ----

test('deep120240: attachment metadata creation consumes vaultWrites, byte upload does not', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL, locked_until INTEGER, updated_at INTEGER NOT NULL)');
  sqlite.exec('CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, created_at TEXT, updated_at TEXT)');
  sqlite.exec('CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT)');
  sqlite.exec('CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT)');
  sqlite.exec('CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT, custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT)');
  ctx.mock.method(console, 'warn', () => {});
  ctx.mock.method(console, 'error', () => {});
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values) }),
  });
  const user = { id: 'owner', status: 'active' } as User;
  ctx.mock.method(AuthService.prototype, 'verifyAccessTokenWithUser',
    async () => ({ payload: { sub: user.id }, user }));
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  const env = {
    DB: {
      prepare,
      async batch(statements: any[]) {
        // Router charges the API and daily buckets in parallel;
        // node:sqlite cannot nest the explicit transaction.
        const nested = (sqlite as any).isTransaction;
        if (!nested) sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) {
            results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
              ? await statement.all()
              : await statement.run());
          }
          if (!nested) sqlite.exec('COMMIT');
          return results;
        } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
      },
      withSession() { return { prepare, batch: this.batch, getBookmark: () => null }; },
    },
    JWT_SECRET: randomBytes(48).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const call = (path: string, method = 'POST') => handleRequest(new Request(
    `https://vault.example.test${path}`,
    { method, headers: { 'Content-Type': 'application/json' }, body: '{}' },
  ), env);
  const vaultWrites = () => Number((sqlite.prepare(
    "SELECT COALESCE(SUM(count), 0) AS n FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:vaultWrites:%'",
  ).get() as any).n);

  // Metadata creation, both shapes, charges one unit each even
  // though the cipher does not exist (handler outcome, no refund).
  assert.notEqual((await call('/api/ciphers/abc/attachment/v2')).status, 429);
  assert.equal(vaultWrites(), 1, 'POST .../attachment/v2 counts as a vault write');
  assert.notEqual((await call('/api/ciphers/abc/attachment')).status, 429);
  assert.equal(vaultWrites(), 2, 'POST .../attachment counts as a vault write');
  // Byte uploads keep their own fileUploads budget only — including
  // a PUT to the v2 shape, which routes as upload id "v2".
  assert.notEqual((await call('/api/ciphers/abc/attachment/att1')).status, 429);
  assert.notEqual((await call('/api/ciphers/abc/attachment/att1', 'PUT')).status, 429);
  assert.notEqual((await call('/api/ciphers/abc/attachment/v2', 'PUT')).status, 429);
  assert.equal(vaultWrites(), 2, 'byte uploads do not consume vaultWrites');
});

// ---- 2b. pending delete audit merge ----

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const PROOF = { masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY };

async function attachmentFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'warn', () => {});
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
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
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const accountKey = randomBytes(32).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code'),
  );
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
    JWT_SECRET: 'x'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS_KV: kv,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => hash === 'proof-hash');
  const data = JSON.stringify({
    id: 'c1', userId: OWNER, type: 1, name: enc(1), notes: null, favorite: false,
    reprompt: 0, key: null, login: { username: enc(2) },
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    deletedAt: null, deletedDate: null, archivedAt: null, archivedDate: null,
  });
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at,deleted_at) VALUES(?,?,1,?,NULL,0,?,0,NULL,?,?,NULL)'
  ).run('c1', OWNER, enc(1), data, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  const seedAttachment = async (id: string, uploadPending = 0) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)'
    ).run(id, 'c1', enc(3), 3, '3 Bytes', enc(4), uploadPending, uploadPending ? Date.now() : null);
    await putBlobObject(env, getAttachmentObjectKey('c1', id), 'abc', { size: 3 });
  };
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const deleteAudits = () => (sqlite.prepare(
    "SELECT target_id, metadata FROM audit_logs WHERE action = 'attachment.delete' ORDER BY created_at, rowid",
  ).all() as any[]).map((row) => ({
    targetId: row.target_id,
    metadata: JSON.parse(row.metadata),
  }));
  return { sqlite, env, req, seedAttachment, deleteAudits };
}

test('deep120240: pending-only bulk delete merges into one count audit row', async (ctx) => {
  const f = await attachmentFixture(ctx);
  for (const id of ['p1', 'p2', 'p3']) await f.seedAttachment(id, 1);
  // No proof, as before: pending rollback stays exempt.
  const res = await handleBulkDeleteAttachments(
    f.req({ ids: ['p1', 'p2', 'p3'] }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  const audits = f.deleteAudits();
  assert.equal(audits.length, 1, 'three pending rollbacks, one audit row');
  assert.equal(audits[0].metadata.count, 3);
  assert.equal(audits[0].metadata.status, 'pending');
  assert.equal(audits[0].metadata.cipherId, 'c1');
  assert.equal(audits[0].targetId, null);
});

test('deep120240: mixed delete keeps completed per-item, pending merged', async (ctx) => {
  const f = await attachmentFixture(ctx);
  await f.seedAttachment('a1');
  await f.seedAttachment('a2');
  await f.seedAttachment('p1', 1);
  await f.seedAttachment('p2', 1);
  const res = await handleBulkDeleteAttachments(
    f.req({ ids: ['a1', 'p1', 'a2', 'p2'], ...PROOF }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  const audits = f.deleteAudits();
  assert.equal(audits.length, 3, 'two completed rows + one merged pending row');
  const completed = audits.filter((audit) => audit.metadata.status !== 'pending');
  assert.deepEqual(completed.map((audit) => audit.targetId).sort(), ['a1', 'a2']);
  assert.ok(completed.every((audit) => audit.metadata.size === 3));
  const merged = audits.filter((audit) => audit.metadata.status === 'pending');
  assert.equal(merged.length, 1);
  assert.equal(merged[0].metadata.count, 2);
});

test('deep120240: single pending delete is one count row, completed unchanged', async (ctx) => {
  const f = await attachmentFixture(ctx);
  await f.seedAttachment('p1', 1);
  await f.seedAttachment('a1');
  let res = await handleDeleteAttachment(
    f.req(undefined, 'DELETE'), f.env, OWNER, 'c1', 'p1');
  assert.equal(res.status, 200);
  res = await handleDeleteAttachment(f.req(PROOF, 'DELETE'), f.env, OWNER, 'c1', 'a1');
  assert.equal(res.status, 200);
  const audits = f.deleteAudits();
  assert.equal(audits.length, 2);
  assert.equal(audits[0].metadata.status, 'pending');
  assert.equal(audits[0].metadata.count, 1);
  assert.equal(audits[1].targetId, 'a1');
  assert.equal(audits[1].metadata.size, 3);
  assert.equal(audits[1].metadata.status, undefined);
});

// ---- 3. legacy invite mask ----

test('deep120240: legacy invite list fully masked, stored hash keeps last 4', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  const legacyCode = '0123456789abcdef0123456789abcdef01234567';
  const storedHash = 'a'.repeat(60) + 'b1c2';
  const invite = (code: string) => ({
    code, status: 'active', createdBy: 'owner', usedBy: null,
    createdAt: '2026-12-27T00:00:00.000Z', updatedAt: '2026-12-27T00:00:00.000Z',
    expiresAt: '2027-01-27T00:00:00.000Z',
  });
  ctx.mock.method(StorageService.prototype, 'listInvites',
    async () => [invite(legacyCode), invite(storedHash)]);
  const admin = { id: 'owner', role: 'admin', status: 'active' } as unknown as User;
  const res = await handleAdminListInvites(
    new Request('https://vault.example.test/api/admin/invites'),
    { DB: {} } as unknown as Env, admin);
  assert.equal(res.status, 200);
  const [legacy, hashed] = (await res.json() as any).data;
  assert.equal(legacy.code, '••••••••', 'legacy plaintext fully masked');
  assert.ok(!String(legacy.code).includes(legacyCode.slice(-4)),
    'no live-code last 4 in the list response');
  assert.equal(legacy.inviteLink, null);
  assert.equal(hashed.code, '••••b1c2', 'stored-hash tail is the public id, unchanged');
  assert.equal(hashed.id, storedHash);
});
