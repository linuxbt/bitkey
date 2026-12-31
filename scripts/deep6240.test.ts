import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import {
  handleArchiveCipher,
  handleRestoreCipher,
  handleUnarchiveCipher,
} from '../src/handlers/ciphers';
import { handleCreateFileSendV2 } from '../src/handlers/sends-private';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { getAttachmentsByCipher } from '../src/services/storage-attachment-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

test('deep6240: client_credentials ban/revoke refunds the account budget', () => {
  const identity = read('src/handlers/identity.ts');
  const cc = identity.slice(identity.indexOf("grantType === 'client_credentials'"));
  // Both post-verification refusals (banned/revoked device session and
  // guarded-issuance refusal) refund the cross-IP account slot before
  // recording the per-IP failure: the key verified, so neither is a
  // guess that should burn the owner's budget.
  const bannedAt = cc.indexOf("deviceSession === 'banned'");
  const bannedRefundAt = cc.indexOf('refundAccountLoginAttempt', bannedAt);
  const bannedRecordAt = cc.indexOf('recordFailedLogin', bannedAt);
  assert.ok(bannedAt >= 0 && bannedRefundAt > bannedAt && bannedRefundAt < bannedRecordAt,
    'banned-device refusal refunds before recording the IP failure');
  const revokedAt = cc.indexOf('if (!refreshToken)');
  const revokedRefundAt = cc.indexOf('refundAccountLoginAttempt', revokedAt);
  const revokedRecordAt = cc.indexOf('recordFailedLogin', revokedAt);
  assert.ok(revokedAt > bannedAt && revokedRefundAt > revokedAt && revokedRefundAt < revokedRecordAt,
    'mid-login revoke refusal refunds before recording the IP failure');
});

test('deep6240: tenant domain suffixes keep tenants distinct', () => {
  // Azure Container Apps: same environment shares a root, a different
  // environment (or the bare suffix) does not collapse into it.
  assert.equal(
    normalizeEquivalentDomain('app1.env1.eastus.azurecontainerapps.io'),
    'env1.eastus.azurecontainerapps.io');
  assert.equal(
    normalizeEquivalentDomain('app2.env1.eastus.azurecontainerapps.io'),
    'env1.eastus.azurecontainerapps.io');
  assert.equal(
    normalizeEquivalentDomain('app1.env2.eastus.azurecontainerapps.io'),
    'env2.eastus.azurecontainerapps.io');
  assert.equal(normalizeEquivalentDomain('azurecontainerapps.io'), '');
  // Modal tenants sit directly under the base.
  assert.equal(normalizeEquivalentDomain('tenant1.modal.run'), 'tenant1.modal.run');
  assert.equal(normalizeEquivalentDomain('tenant2.modal.run'), 'tenant2.modal.run');
  assert.equal(normalizeEquivalentDomain('modal.run'), '');
  // Regional App Engine: project stays in the root.
  assert.equal(
    normalizeEquivalentDomain('proj1.us-central1.r.appspot.com'),
    'proj1.us-central1.r.appspot.com');
  assert.equal(
    normalizeEquivalentDomain('proj2.us-central1.r.appspot.com'),
    'proj2.us-central1.r.appspot.com');
  assert.equal(normalizeEquivalentDomain('tenant.r.appspot.com'), 'tenant.r.appspot.com');
  // Azure Static Apps partitions do not collapse apps together.
  assert.equal(
    normalizeEquivalentDomain('app1.1.azurestaticapps.net'),
    'app1.1.azurestaticapps.net');
  assert.equal(
    normalizeEquivalentDomain('app2.1.azurestaticapps.net'),
    'app2.1.azurestaticapps.net');
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => /RETURNING/i.test(sql)
      ? { success: true, meta: { changes: 1 }, results: sqlite.prepare(sql).all(...values) }
      : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } },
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
  };
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active','now','now')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: 'deep6240-test-secret-value-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (method = 'PUT') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: method === 'GET' ? undefined : '{}',
  });
  const seedCorrupt = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,?,?)'
    ).run(
      id, OWNER, enc(1), 'not-json{{{',
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null, over.deletedAt ?? null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { sqlite, db, env, req, seedCorrupt, one };
}

test('deep6240: corrupt row restore/archive/unarchive reach the row, data untouched', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCorrupt('trashed', { deletedAt: '2026-01-02T00:00:00.000Z' });
  f.seedCorrupt('live');
  f.seedCorrupt('archived', { archivedAt: '2026-01-02T00:00:00.000Z' });

  const restored = await handleRestoreCipher(f.req(), f.env, OWNER, 'trashed');
  assert.equal(restored.status, 200, 'restore reaches a corrupt-data row');
  assert.equal(f.one('SELECT deleted_at AS d, data FROM ciphers WHERE id=?', 'trashed').d, null);
  assert.equal(f.one('SELECT data FROM ciphers WHERE id=?', 'trashed').data, 'not-json{{{',
    'restore writes columns only, never overwrites the stored payload');

  const archived = await handleArchiveCipher(f.req(), f.env, OWNER, 'live');
  assert.equal(archived.status, 200, 'archive reaches a corrupt-data row');
  assert.ok(f.one('SELECT archived_at AS a FROM ciphers WHERE id=?', 'live').a);
  assert.equal(f.one('SELECT data FROM ciphers WHERE id=?', 'live').data, 'not-json{{{');

  const unarchived = await handleUnarchiveCipher(f.req(), f.env, OWNER, 'archived');
  assert.equal(unarchived.status, 200, 'unarchive reaches a corrupt-data row');
  assert.equal(f.one('SELECT archived_at AS a FROM ciphers WHERE id=?', 'archived').a, null);
  assert.equal(f.one('SELECT data FROM ciphers WHERE id=?', 'archived').data, 'not-json{{{');
});

test('deep6240: pending/claimed attachments stay out of sync reads', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,NULL,NULL)'
  ).run('c1', OWNER, enc(1), JSON.stringify({ login: { username: enc(2) } }),
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  const seedAttachment = (id: string, pending: number) => {
    f.sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES(?,?,?,?,?,?,?)'
    ).run(id, 'c1', enc(30), 123, '123 Bytes', enc(31), pending);
  };
  seedAttachment('done', 0);
  seedAttachment('pending', 1);
  seedAttachment('claimed', 2);

  const completed = await getAttachmentsByCipher(f.db, 'c1', { completedOnly: true });
  assert.deepEqual(completed.map((a) => a.id), ['done'],
    'completedOnly hides pending and claimed uploads');
  const all = await getAttachmentsByCipher(f.db, 'c1');
  assert.equal(all.length, 3, 'default read still finds pending rows for cleanup');
  // Sync (and the cipher list/get reads) use the completed-only form.
  assert.match(read('src/services/storage.ts'),
    /attachmentsByUserStatement\(this\.db, userId, \{ completedOnly: true \}\)/);
  assert.match(read('src/handlers/ciphers.ts'), /\{ completedOnly: true \}/);
});

test('deep6240: /share is an explicit 501, not a fake success', async () => {
  const id = '00000000-0000-4000-8000-000000000001';
  const res = await handleAuthenticatedRoute(
    new Request(`https://vault.test/api/ciphers/${id}/share`, { method: 'POST' }),
    {} as Env, OWNER, {} as never, `/api/ciphers/${id}/share`, 'POST'
  );
  assert.ok(res);
  assert.equal(res.status, 501);
  assert.match(await res.text(), /Sharing is not supported/);
});

test('deep6240: file Send with no blob backend fails before persisting', async () => {
  // The entry security-stamp read (rotation guard) is a SELECT;
  // any write statement is the persist this gate must precede.
  const touchedSql: string[] = [];
  const env = {
    DB: {
      prepare: (sql: string) => {
        touchedSql.push(sql);
        return {
          bind: () => ({
            first: async () => ({ security_stamp: 'stamp-a' }),
            run: async () => { throw new Error('must not persist'); },
          }),
        };
      },
    },
    JWT_SECRET: 'deep6240-test-secret-value-0123456789',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    // No ATTACHMENTS / ATTACHMENTS_KV binding: no blob backend.
  } as unknown as Env;
  const res = await handleCreateFileSendV2(new Request('https://vault.test/api/sends/file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1, name: enc(1), key: enc(3), file: { fileName: enc(2) },
      fileLength: 7, deletionDate: new Date(Date.now() + 7 * 86400000).toISOString(),
    }),
  }), env, OWNER);
  assert.equal(res.status, 500);
  assert.match(await res.text(), /Attachment storage is not configured/);
  assert.ok(
    touchedSql.every((sql) => /^\s*SELECT\b/i.test(sql)),
    `only the entry stamp SELECT ran, no stranded pending file Send persisted: ${touchedSql}`);
  // The gate sits before saveSend in the handler.
  const sends = read('src/handlers/sends-private.ts');
  const gateAt = sends.indexOf('if (!getBlobStorageKind(env))');
  assert.ok(gateAt >= 0 && gateAt < sends.indexOf('storage.saveSend(send', gateAt));
});
