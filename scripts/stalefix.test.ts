import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// stalefix: client syncs, then edits the first item and still gets
// "The client copy of this cipher is out of date". Native clients
// round-trip revisionDate through a binary Date (Swift/.NET), so the
// echoed lastKnownRevisionDate can lose sub-second precision
// (.123 -> .122 / .000) even though it is the exact copy sync just
// returned. Comparing at millisecond precision misreads that as a
// stale copy. Compare at whole-second granularity on both sides
// (whole-second clients already got that treatment); a genuinely
// older copy from an earlier second is still refused, and the
// exact-match CAS on the server-read row still guards the write.
//
// Also: sync/update reads must not be served by a lagging D1 read
// replica when read replication is enabled — a lagging sync body
// (or a lagging cipher read in the update handler) manufactures
// the same out-of-date error right after a resync, and a lagging
// sync body cached under the current revision key sticks for the
// cache TTL. Anchor those reads to the primary when sessions are
// available, and bump the sync cache namespace so any already
// poisoned entry is abandoned.

const OWNER = 'owner';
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
  const sessionConstraints: unknown[] = [];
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
    withSession(constraint: unknown) {
      sessionConstraints.push(constraint);
      return { prepare, batch: db.batch, getBookmark: () => null };
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const accountKey = Buffer.alloc(32, 7).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret('ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567', accountKey, OWNER, 'totp_recovery_code')
  );
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: { get: async () => null, put: async () => {}, delete: async () => {} },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const seedCipher = (id: string, updatedAt: string) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,NULL,NULL)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
      '2026-01-01T00:00:00.000Z', updatedAt
    );
  };
  const put = (id: string, lastKnownRevisionDate: string) => handleUpdateCipher(
    new Request(`https://vault.test/api/ciphers/${id}`, {
      method: 'PUT',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 1, name: enc(1),
        login: { username: enc(2), password: enc(4) },
        lastKnownRevisionDate,
      }),
    }),
    env, OWNER, id
  );
  return { env, seedCipher, put, sessionConstraints };
}

test('sync-then-edit with sub-second-truncated revision lands', async (ctx) => {
  const f = await fixture(ctx);
  // Sync returned revisionDate .123; the native client echoes .122
  // after binary-Date round-trip truncation.
  f.seedCipher('a', '2026-01-01T00:00:00.123Z');
  const truncated = await f.put('a', '2026-01-01T00:00:00.122Z');
  assert.equal(truncated.status, 200, await truncated.text());

  // Same second, fractional part zeroed by the client serializer.
  f.seedCipher('b', '2026-01-01T00:00:00.123Z');
  const zeroed = await f.put('b', '2026-01-01T00:00:00.000Z');
  assert.equal(zeroed.status, 200, await zeroed.text());
});

test('genuinely stale copy from an earlier second is still refused', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('a', '2026-01-01T00:00:05.123Z');
  const stale = await f.put('a', '2026-01-01T00:00:00.123Z');
  assert.equal(stale.status, 400);
  assert.match(await stale.text(), /out of date/);
});

test('update reads anchor to the D1 primary when sessions exist', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('a', '2026-01-01T00:00:00.123Z');
  const res = await f.put('a', '2026-01-01T00:00:00.123Z');
  assert.equal(res.status, 200, await res.text());
  assert.deepEqual(f.sessionConstraints, ['first-primary']);
});

test('sync anchors to primary and abandons the v2 cache namespace', () => {
  const sync = readFileSync(new URL('../src/handlers/sync.ts', import.meta.url), 'utf8');
  assert.match(sync, /primaryConsistentDb\(env\.DB\)/);
  assert.match(sync, /\/__nodewarden\/cache\/sync\/v3\//);
});
