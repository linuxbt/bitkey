import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// editfix2: after editfix the nameless item healed, but live edits
// still failed everywhere — Web Vault showed the conflict toast and
// official clients got "The client copy of this cipher is out of
// date" right after sync. The lastKnownRevisionDate optimistic-
// concurrency guard keeps misreading legitimate single-user edits
// as stale (snapshot/repair/re-wrap bumps move updated_at past the
// copy the editor opened). Official Bitwarden/Vaultwarden accept
// the edit; for a single-user vault the guard buys nothing. Drop
// it entirely: lastKnownRevisionDate is accepted and ignored, and
// the exact-match CAS on the server-read row
// (updateCipherIfUnchanged) still prevents lost updates when a
// write lands between read and write.

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:editfix2:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:editfix2:jwt`).digest('hex');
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
    withSession() {
      return { prepare, batch: db.batch, getBookmark: () => null };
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
    await sealAccountSecret('ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567', accountKey, OWNER, 'totp_recovery_code')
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
  const seedCipher = (id: string, type: number, data: unknown, updatedAt: string) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,?,NULL,?,?,0,?,0,NULL,?,?,NULL,NULL)'
    ).run(id, OWNER, type, enc(1), enc(3), JSON.stringify(data),
      '2026-01-01T00:00:00.000Z', updatedAt);
  };
  const put = (id: string, body: Record<string, unknown>) => handleUpdateCipher(
    new Request(`https://vault.test/api/ciphers/${id}`, {
      method: 'PUT',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
    env, OWNER, id
  );
  const storedName = (id: string) =>
    (sqlite.prepare('SELECT name FROM ciphers WHERE id=?').get(id) as any).name;
  const clearBudgets = () => sqlite.exec('DELETE FROM rate_limit_buckets');
  return { env, seedCipher, put, storedName, clearBudgets };
}

const ANCIENT = '2020-01-01T00:00:00.000Z';
const ROW_TIME = '2026-12-23T12:00:00.123Z';

test('edit with an ancient lastKnownRevisionDate lands (web + client shape)', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('a', 1, { login: { username: enc(2), password: enc(4) } }, ROW_TIME);
  // Web Vault shape: name + notes changed together, stale revision.
  const web = await f.put('a', {
    type: 1, name: enc(10), notes: enc(11),
    login: { username: enc(12), password: enc(13) },
    lastKnownRevisionDate: ANCIENT,
  });
  assert.equal(web.status, 200, await web.text());
  assert.equal(f.storedName('a'), enc(10));
  // Official-client shape: PascalCase, revision far behind the row.
  const client = await f.put('a', {
    Type: 1, Name: enc(14), Notes: enc(15),
    Login: { Username: enc(16), Password: enc(17) },
    LastKnownRevisionDate: ANCIENT,
  });
  assert.equal(client.status, 200, await client.text());
  assert.equal(f.storedName('a'), enc(14));
});

test('consecutive edits of many items with stale revisions all land', async (ctx) => {
  const f = await fixture(ctx);
  const shapes: Array<[number, Record<string, unknown>]> = [
    [1, { login: { username: enc(2), password: enc(4) } }],
    [2, { secureNote: { type: 0 } }],
    [3, { card: { cardholderName: enc(2), number: enc(4) } }],
    [4, { identity: { firstName: enc(2), lastName: enc(4) } }],
    [5, { sshKey: { privateKey: enc(2), publicKey: enc(4), keyFingerprint: enc(5) } }],
    [6, { bankAccount: { bankName: enc(2), accountNumber: enc(4) } }],
    [7, { driversLicense: { firstName: enc(2), licenseNumber: enc(4) } }],
    [8, { passport: { firstName: enc(2), passportNumber: enc(4) } }],
  ];
  for (let round = 0; round < 3; round++) {
    f.clearBudgets(); // simulate the hourly overwrite window passing
    for (const [type, payload] of shapes) {
      const id = `t${type}`;
      if (round === 0) f.seedCipher(id, type, payload, ROW_TIME);
      const res = await f.put(id, {
        type, name: enc(20 + round), notes: enc(30 + round),
        ...payload, lastKnownRevisionDate: ANCIENT,
      });
      assert.equal(res.status, 200, `type ${type} round ${round}: ${await res.text()}`);
      assert.equal(f.storedName(id), enc(20 + round));
    }
    // Ten login items in a row, same stale revision every time.
    for (let i = 0; i < 10; i++) {
      const id = `login-${i}`;
      if (round === 0) {
        f.seedCipher(id, 1, { login: { username: enc(2), password: enc(4) } }, ROW_TIME);
      }
      const res = await f.put(id, {
        type: 1, name: enc(40 + round), notes: enc(50 + round),
        login: { username: enc(60 + round), password: enc(70 + round) },
        lastKnownRevisionDate: ANCIENT,
      });
      assert.equal(res.status, 200, `login ${i} round ${round}: ${await res.text()}`);
    }
  }
});

test('stale guard is gone; exact CAS write remains', () => {
  const source = readFileSync(new URL('../src/handlers/ciphers.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /isStaleCipherUpdate/);
  assert.match(source, /updateCipherIfUnchanged\(cipher, existingCipher\.updatedAt\)/);
});
