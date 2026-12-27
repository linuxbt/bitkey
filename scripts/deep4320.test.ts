import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleBulkMoveCiphers, handleUpdateCipher } from '../src/handlers/ciphers';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  buildAccountEncryptedBitwardenJsonString,
  buildPlainBitwardenJsonDocument,
  derivePasswordProtectedKey,
} from '../webapp/src/lib/export-formats';
import { bytesToBase64, encodeXaesKey, encryptBw, encryptStr } from '../webapp/src/lib/crypto';
import type { Env } from '../src/types';

// deep4320 shard B: sealed-export freshness, cipher budget refunds,
// legacy empty-string stamps/folder references, VaultPage proof
// clearing, SW previous-cache retention, password-protected salt bounds.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // Race hooks: run once just before a matching statement executes.
  const hooks: Array<{ match: RegExp; run: () => void }> = [];
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      for (let i = hooks.length - 1; i >= 0; i -= 1) {
        if (hooks[i].match.test(sql)) hooks.splice(i, 1)[0].run();
      }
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0)');
  const accountKey = 'BP+3H39Tx197LLf0UdwgJXZ/uwmUbW5YDMXMQJ9wuw8=';
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const env = {
    DB: db,
    JWT_SECRET: 'deep4320b-test-secret',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body: unknown = {}, method = 'PUT') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,?,?,?,NULL,0,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, over.type ?? 1, over.folderId ?? null,
      over.name === undefined ? enc(1) : over.name,
      JSON.stringify(over.dataObj ?? { login: { username: enc(2), password: enc(4) } }),
      over.reprompt ?? 0, over.key ?? null,
      '2026-01-01T00:00:00.000Z', over.updatedAt ?? '2026-01-01T00:00:00.000Z',
      over.archivedAt ?? null, over.deletedAt ?? null
    );
  };
  const budgetCount = (kind: string) => Number((sqlite.prepare(
    'SELECT COALESCE(SUM(count),0) AS c FROM rate_limit_buckets WHERE bucket_key LIKE ?'
  ).get(`%:cipher-${kind}:%`) as any).c);
  const exhaustBudget = (kind: string) => {
    const windowStart = Math.floor(Date.now() / 1000 / 3600) * 3600;
    for (const start of [windowStart, windowStart + 3600]) {
      sqlite.prepare('INSERT OR REPLACE INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at, version) VALUES(?,20,?,?,0)')
        .run(`${OWNER}:cipher-${kind}:${start}`, (start + 3600) * 1000, Date.now());
    }
  };
  return {
    sqlite, db, env, req, seedCipher, hooks, budgetCount, exhaustBudget,
    storage: new StorageService(db, accountKey),
  };
}

test('deep4320b: sealed export keeps newer outer content, account export keeps both', async () => {
  const userEnc = new Uint8Array(32).fill(1);
  const userMac = new Uint8Array(16).fill(2);
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(16).fill(4);
  const key = await encryptBw(encodeXaesKey(itemEnc, itemMac, false), userEnc, userMac, 'coseKey');
  const sealedData = JSON.stringify({
    format_version: 1,
    wrapped_cek: '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=',
    envelope: 'QUJD'.repeat(16),
  });
  const cipher: any = {
    id: 'c1', type: 1, key, data: sealedData,
    name: await encryptStr('New name', itemEnc, itemMac),
    notes: null, folderId: null, favorite: false, reprompt: 0,
    login: {
      username: await encryptStr('new-user', itemEnc, itemMac),
      password: await encryptStr('new-pass', itemEnc, itemMac),
      totp: null, uris: [],
    },
    fields: [], passwordHistory: [],
  };
  const args = {
    ciphers: [cipher], folders: [],
    userEncB64: bytesToBase64(userEnc), userMacB64: bytesToBase64(userMac),
  };
  // Plaintext: the outer copy is current; the (here undecryptable)
  // sealed snapshot must not be expanded over it.
  const doc = await buildPlainBitwardenJsonDocument(args);
  const item = (doc.items as any[])[0];
  assert.equal(item.name, 'New name');
  assert.equal(item.login.username, 'new-user');
  // Account-encrypted: outer fields and the sealed blob both ride.
  const account = JSON.parse(await buildAccountEncryptedBitwardenJsonString(args));
  assert.equal(account.items[0].data, sealedData);
  assert.equal(account.items[0].name, cipher.name);
  assert.equal(account.items[0].login.username, cipher.login.username);
  // Name present but no outer content: sealed is the content, so a
  // damaged blob aborts the plaintext export instead of blanking.
  await assert.rejects(buildPlainBitwardenJsonDocument({
    ...args,
    ciphers: [{ ...cipher, login: null }],
  }));
});

test('deep4320b: proof-denied cipher update refunds overwrite budget', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  f.sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
    .run('33333333-3333-4333-8333-333333333333', OWNER, enc(40), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  f.exhaustBudget('bulk');
  // Content edit (overwrite consume) + archive + folder move (bulk
  // over budget -> proof). No proof presented: denied, and the
  // overwrite unit consumed before the proof must go back.
  const res = await handleUpdateCipher(f.req({
    type: 1, name: enc(9), folderId: '33333333-3333-4333-8333-333333333333',
    archivedAt: '2026-01-02T00:00:00.000Z',
    login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400, await res.clone().text());
  assert.equal(f.budgetCount('overwrite'), 0, 'overwrite refunded');
  assert.equal(f.budgetCount('bulk'), 40, 'bulk untouched (over-budget consume increments nothing)');
});

test('deep4320b: CAS failure and quota abort refund update budgets', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1');
  // A concurrent write lands between the handler read and its CAS.
  f.hooks.push({
    match: /^UPDATE ciphers SET type=/,
    run: () => f.sqlite.prepare("UPDATE ciphers SET updated_at='2099-01-01T00:00:00.000Z' WHERE id='c1'").run(),
  });
  let res = await handleUpdateCipher(f.req({
    type: 1, name: enc(9), login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.equal(f.budgetCount('overwrite'), 0, 'CAS failure refunded');

  f.sqlite.prepare("UPDATE ciphers SET updated_at='2026-01-01T00:00:00.000Z' WHERE id='c1'").run();
  f.sqlite.exec(
    `CREATE TRIGGER deep4320b_quota BEFORE UPDATE ON ciphers WHEN NEW.name = '${enc(99)}' ` +
    "BEGIN SELECT RAISE(ABORT, 'Vault data quota exceeded'); END"
  );
  await assert.rejects(handleUpdateCipher(f.req({
    type: 1, name: enc(99), login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 'c1'), /quota/i);
  assert.equal(f.budgetCount('overwrite'), 0, 'quota abort refunded');
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(9), login: { username: enc(2), password: enc(4) },
  }), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('overwrite'), 1, 'landed edit charged once');
});

test('deep4320b: bulk move refunds units for rows that did not change', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
    .run('33333333-3333-4333-8333-333333333333', OWNER, enc(40), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  f.seedCipher('c1'); f.seedCipher('c2'); f.seedCipher('c3');
  // c3 is trashed between the handler read and the bulk write.
  f.hooks.push({
    match: /^UPDATE ciphers\s+SET folder_id/,
    run: () => f.sqlite.prepare("UPDATE ciphers SET deleted_at='2026-01-02T00:00:00.000Z' WHERE id='c3'").run(),
  });
  const res = await handleBulkMoveCiphers(
    f.req({ ids: ['c1', 'c2', 'c3'], folderId: '33333333-3333-4333-8333-333333333333' }, 'POST'), f.env, OWNER
  );
  assert.equal(res.status, 204, await res.clone().text());
  assert.equal(f.budgetCount('bulk'), 2, 'only changed rows keep their budget unit');
});

test('deep4320b: legacy empty-string deleted_at and folder reference', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('c1', { deletedAt: '', folderId: '', dataObj: { folderId: 'f-legacy', login: { username: enc(2) } } });
  const cipher = await f.storage.getCipherForUser('c1', OWNER);
  assert.equal(cipher?.deletedAt, null);
  assert.equal(cipher?.folderId, 'f-legacy', 'JSON folder reference survives empty-string column');
  const created = await f.storage.createAttachmentForUpload(
    { id: 'a1', cipherId: 'c1', fileName: enc(30), size: 1, sizeName: '1 B', key: null } as any,
    OWNER, 10
  );
  assert.equal(created, true, 'empty-string deleted_at does not block attachment create');
  const claimed = await f.storage.claimAttachmentUpload(
    { id: 'a1', cipherId: 'c1', size: 1 } as any, OWNER
  );
  assert.equal(claimed, true, 'empty-string deleted_at does not block attachment claim');
});

test('deep4320b: password-protected salt bounds', async () => {
  const kdf = { kdfType: 0, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null } as any;
  await assert.rejects(derivePasswordProtectedKey(kdf, 'pw', 'short'), /salt/i);
  await assert.rejects(derivePasswordProtectedKey(kdf, 'pw', 'a'.repeat(129)), /salt/i);
  await assert.rejects(derivePasswordProtectedKey(kdf, 'pw', 'abcd efgh ijkl mnop'), /salt/i);
  await assert.rejects(derivePasswordProtectedKey(kdf, 'pw', 'abcd\tefgh\0ijklmnop'), /salt/i);
  const key = await derivePasswordProtectedKey(kdf, 'pw', 'CRV9hUnIq2y0QUqOHKyuVA==');
  assert.equal(key.enc.length, 32);
});

test('deep4320b: VaultPage proof clearing and SW cache retention guards', () => {
  const vaultPage = read('webapp/src/components/VaultPage.tsx');
  assert.equal((vaultPage.match(/deep4320: a proof typed/g) || []).length, 3);
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /previousVersion/);
  assert.match(vite, /caches\.match\(pathname\)/);
});
