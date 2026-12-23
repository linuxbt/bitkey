import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// typefix: a client that does not carry the typed payload of a
// type >= 5 item (SSH key and beyond) — omitted or null — got the
// whole edit refused with "This item type requires a newer client",
// even for a name/favorite edit right after sync. The merge below
// already preserves the stored typed payload, so preserve it (and
// the stored type) and let the rest of the edit land instead of
// rejecting. A deliberate type conversion between types 1-4 stays
// refused (deep1440).

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const SSH = { privateKey: enc(11), publicKey: enc(12), keyFingerprint: enc(13) };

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
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active','now','now')"
  ).run(OWNER, 'owner@example.test');
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS: { get: async () => null, put: async () => {}, delete: async () => {} },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request('https://vault.test/api/x', {
    method: 'PUT',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedSsh = (id: string) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,5,NULL,?,NULL,0,?,0,NULL,?,?,NULL,NULL)'
    ).run(id, OWNER, enc(1), JSON.stringify({ sshKey: SSH }),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const row = (id: string) => sqlite.prepare('SELECT type,name,favorite,data FROM ciphers WHERE id=?').get(id) as any;
  return { env, req, seedSsh, row };
}

test('edit omitting sshKey lands and preserves the stored payload', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSsh('c1');
  const res = await handleUpdateCipher(f.req({ type: 5, name: enc(21), favorite: true }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  const row = f.row('c1');
  assert.equal(row.type, 5);
  assert.equal(row.name, enc(21));
  assert.equal(row.favorite, 1);
  assert.equal(JSON.parse(row.data).sshKey.privateKey, SSH.privateKey, 'typed payload preserved, not dropped');
});

test('edit sending sshKey null lands and preserves the stored payload', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSsh('c1');
  const res = await handleUpdateCipher(f.req({ type: 5, name: enc(21), sshKey: null }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(JSON.parse(f.row('c1').data).sshKey.privateKey, SSH.privateKey);
});

test('client reporting a downgraded type keeps stored type and payload', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSsh('c1');
  const res = await handleUpdateCipher(f.req({
    type: 1, name: enc(21), login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  const row = f.row('c1');
  assert.equal(row.type, 5, 'stored type not downgraded');
  assert.equal(JSON.parse(row.data).sshKey.privateKey, SSH.privateKey);
});

test('edit carrying a new sshKey still replaces it', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSsh('c1');
  const next = { privateKey: enc(31), publicKey: enc(32), keyFingerprint: enc(33) };
  const res = await handleUpdateCipher(f.req({ type: 5, name: enc(21), sshKey: next }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(JSON.parse(f.row('c1').data).sshKey.privateKey, next.privateKey);
});
