import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// keyfix/itemfix2: official clients re-wrap the per-item key with a
// fresh IV on every save, so the key ciphertext differs on every
// ordinary edit; the server cannot tell a re-wrap from a re-key.
// Retaining the stored key while accepting the content mismatched
// key and fields whenever the content used a new key (item rendered
// nameless/empty), so the incoming key is accepted with its content.
// Presented proof is verified, a key change riding reprompt removal
// still needs proof, and first-setting a key stays session-only.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:keyfix:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:keyfix:jwt`).digest('hex');
const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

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
  const accountKey = fixtureKey('account');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const env = {
    DB: db,
    JWT_SECRET: fixtureJwt(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: { get: async () => null, put: async () => {}, delete: async () => {} },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body: unknown) => new Request('https://vault.test/api/x', {
    method: 'PUT',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,?,?,?,?,NULL,NULL)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
      (over.reprompt as number) ?? 0, (over.key as string) ?? null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return { env, req, seedCipher, one };
}

const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(4) } };

test('client re-wrap edit lands, incoming key accepted with content', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { key: enc(3) });
  // Same plaintext item key, fresh-IV ciphertext, edited password.
  const res = await handleUpdateCipher(f.req({
    ...base, login: { username: enc(2), password: enc(6) }, key: enc(9),
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(9),
    'incoming key stored with the content encrypted under it');
});

test('genuine re-key with proof lands; bad proof refused', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { key: enc(3) });
  let res = await handleUpdateCipher(f.req({
    ...base, key: enc(9), masterPasswordHash: 'wrong', recoveryCode: RECOVERY,
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(3));
  res = await handleUpdateCipher(f.req({
    ...base, key: enc(9), masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c1').key, enc(9));
});

test('key change plus reprompt removal without proof still refused whole', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { reprompt: 1, key: enc(3) });
  const res = await handleUpdateCipher(f.req({ ...base, reprompt: 0, key: enc(9) }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  const row = f.one('SELECT reprompt, key FROM ciphers WHERE id=?', 'c1');
  assert.equal(row.reprompt, 1);
  assert.equal(row.key, enc(3));
});

test('first-setting a key on a keyless item is allowed (client upgrade)', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c2', { key: null });
  const res = await handleUpdateCipher(f.req({ ...base, key: enc(8) }), f.env, OWNER, 'c2');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT key FROM ciphers WHERE id=?', 'c2').key, enc(8));
});
