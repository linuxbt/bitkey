import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { handleCreateCipher } from '../src/handlers/ciphers';
import type { Env } from '../src/types';

// dupfix: a create whose response is lost/slow is retried by the
// client with the byte-identical encrypted payload (same ciphertext,
// same passwordRevisionDate). The server used to mint a fresh UUID
// per POST, so the retry landed as a second identical item seconds
// later. Byte-identical replays inside the dedupe window must return
// the original item; a genuinely new item re-encrypts (random IV),
// so its ciphertext differs and it must still create.

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const stmt = sqlite.prepare(sql);
      if (/RETURNING/i.test(sql)) {
        const rows = stmt.all(...values) as any[];
        return { success: true, meta: { changes: rows.length }, results: rows };
      }
      return { success: true, meta: { changes: Number(stmt.run(...values).changes) } };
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) " +
    "VALUES('owner','owner@example.test','verifier','key',0,600000,'stamp','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 3).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (id: string) => id,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const request = (body: unknown) => new Request('https://vault.example.test/api/ciphers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: JSON.stringify(body),
  });
  const count = () => Number((sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n);
  return { sqlite, env, request, count };
}

const loginPayload = (seed: number) => ({
  type: 1,
  name: enc(seed),
  login: {
    username: enc(seed + 10),
    password: enc(seed + 20),
    passwordRevisionDate: '2026-12-23T08:00:00.000Z',
  },
});

test('dupfix byte-identical create replay returns the original item', async (ctx) => {
  const f = await fixture(ctx);
  const first = await handleCreateCipher(f.request(loginPayload(1)), f.env, 'owner');
  assert.equal(first.status, 200);
  const firstBody = await first.json() as any;

  // Client retry after a lost/slow response: identical bytes.
  const replay = await handleCreateCipher(f.request(loginPayload(1)), f.env, 'owner');
  assert.equal(replay.status, 200);
  const replayBody = await replay.json() as any;
  assert.equal(replayBody.id, firstBody.id, 'replay must not mint a second item');
  assert.equal(replayBody.creationDate, firstBody.creationDate);
  assert.equal(f.count(), 1);
});

test('dupfix re-encrypted identical plaintext still creates a second item', async (ctx) => {
  const f = await fixture(ctx);
  const first = await handleCreateCipher(f.request(loginPayload(1)), f.env, 'owner');
  assert.equal(first.status, 200);
  // A deliberate second create re-encrypts with a fresh IV, so the
  // ciphertext differs even though the plaintext is the same.
  const second = await handleCreateCipher(f.request(loginPayload(2)), f.env, 'owner');
  assert.equal(second.status, 200);
  const firstBody = await first.json() as any;
  const secondBody = await second.json() as any;
  assert.notEqual(secondBody.id, firstBody.id);
  assert.equal(f.count(), 2);
});

test('dupfix replay after soft-delete creates a fresh item', async (ctx) => {
  const f = await fixture(ctx);
  const first = await handleCreateCipher(f.request(loginPayload(1)), f.env, 'owner');
  assert.equal(first.status, 200);
  f.sqlite.prepare("UPDATE ciphers SET deleted_at = '2026-12-23T09:00:00.000Z'").run();
  const replay = await handleCreateCipher(f.request(loginPayload(1)), f.env, 'owner');
  assert.equal(replay.status, 200);
  assert.equal(f.count(), 2, 'trashed original must not swallow a new create');
});

test('dupfix web create is guarded against double submit', () => {
  const hook = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(hook, /createInFlightRef/);
});
