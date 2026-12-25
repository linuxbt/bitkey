import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { cipherToResponse } from '../src/handlers/ciphers';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, env };
}

const login = (i: number, extra: any = {}) => ({
  type: 1, name: enc(i + 1),
  login: { username: enc(i + 2), password: enc(i + 3), uris: [], ...extra },
});

test('client import 29: passkey items with null counter/discoverable import', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const ciphers: any[] = [];
  for (let i = 0; i < 22; i++) ciphers.push(login(i));
  for (let i = 0; i < 7; i++) {
    ciphers.push(login(100 + i, {
      fido2Credentials: [{
        credentialId: enc(10 + i), keyType: enc(20 + i), keyAlgorithm: enc(30 + i),
        keyCurve: enc(40 + i), keyValue: enc(50 + i), rpId: enc(60 + i),
        counter: null, discoverable: null,
      }],
    }));
  }
  const res = await handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folders: [], ciphers, folderRelationships: [] }),
    }), env, 'u1');
  const body: any = await res.json().catch(() => null);
  const count = (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n;
  assert.equal(res.status, 200);
  assert.equal(count, 29, `skipped=${JSON.stringify(body?.skipped)}`);
});

test('client import: SSH fingerprint null and sealed-invalid with outer name import', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  const ciphers: any[] = [
    { type: 5, name: enc(1), sshKey: { privateKey: enc(2), publicKey: enc(3), keyFingerprint: null } },
    { ...login(5), data: JSON.stringify({ format_version: 1, wrapped_cek: 'x', envelope: 'y' }) },
  ];
  const res = await handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folders: [], ciphers, folderRelationships: [] }),
    }), env, 'u1');
  const body: any = await res.json().catch(() => null);
  const count = (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n;
  assert.equal(res.status, 200);
  assert.equal(count, 2, `skipped=${JSON.stringify(body?.skipped)}`);
});

test('sync shape: stored passkey with null creationDate backfills cipher date', () => {
  const response: any = cipherToResponse({
    id: 'c1', userId: 'u1', type: 1, name: enc(1), notes: null,
    favorite: false, reprompt: 0, folderId: null, organizationId: null,
    collectionIds: [], key: null, data: null,
    createdAt: '2026-12-20T00:00:00.000Z', updatedAt: '2026-12-20T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    login: {
      username: enc(2), password: enc(3), uris: null, totp: null,
      fido2Credentials: [{
        credentialId: enc(10), keyType: enc(11), keyAlgorithm: enc(12),
        keyCurve: enc(13), keyValue: enc(14), rpId: enc(15),
        counter: null, discoverable: null, creationDate: null,
      }],
    },
  } as any, []);
  const cred = response.login.fido2Credentials[0];
  assert.equal(cred.creationDate, '2026-12-20T00:00:00.000Z');
  assert.equal(cred.counter, null);
});

test('sync shape: incomplete passkey omitted on sync, preserved for web', () => {
  const cipher: any = {
    id: 'c2', userId: 'u1', type: 1, name: enc(1), notes: null,
    favorite: false, reprompt: 0, folderId: null, organizationId: null,
    collectionIds: [], key: null, data: null,
    createdAt: '2026-12-20T00:00:00.000Z', updatedAt: '2026-12-20T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    login: {
      username: enc(2), password: enc(3), uris: null, totp: null,
      fido2Credentials: [{
        credentialId: enc(10), keyType: enc(11), keyAlgorithm: enc(12),
        keyCurve: enc(13), keyValue: enc(14), rpId: enc(15),
        counter: null, discoverable: null, creationDate: null,
      }],
    },
  };
  const syncResponse: any = cipherToResponse(cipher, [], { dropIncompleteFido2Credentials: true });
  assert.equal(syncResponse.login.fido2Credentials, null);
  assert.ok(syncResponse.name);
  const webResponse: any = cipherToResponse(cipher, []);
  assert.equal(webResponse.login.fido2Credentials.length, 1);
  assert.equal(webResponse.login.fido2Credentials[0].creationDate, '2026-12-20T00:00:00.000Z');
});
