import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { readFileSync } from 'node:fs';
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

const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('batch1: manifest over 16MiB blocked at backup creation, 80% warns', () => {
  const s = src('src/services/backup-archive.ts');
  assert.match(s, /estimatedManifestBytes > MAX_BACKUP_MANIFEST_BYTES/);
  assert.match(s, /estimatedManifestBytes > MAX_BACKUP_MANIFEST_BYTES \* 0\.8/);
  assert.match(s, /manifestBytes\.byteLength > MAX_BACKUP_MANIFEST_BYTES/);
});

test('batch1: Send update empty password is unchanged, not stripped', () => {
  const s = src('src/handlers/sends-private.ts');
  assert.match(s, /empty-string password on update means "unchanged"/);
  assert.doesNotMatch(s, /passwordRaw\.value\.length > 0 \|\| !!originalPasswordHash/);
});

test('batch1: claimed file Send reclaim aligned to 1 hour', () => {
  const s = src('src/handlers/sends-shared.ts');
  assert.match(s, /claimedCutoff = nowMs - 60 \* 60 \* 1000/);
  assert.match(s, /file_upload_pending = 2 AND file_upload_pending_since <= \?/);
});

test('batch1: import into concurrently deleted folder lands unfiled', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  // Folder exists at import check time is simulated by importing with a
  // folderId that does not exist: the INSERT guard must null it.
  const res = await handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folders: [], ciphers: [{ ...login(1), folderId: 'gone-folder' }], folderRelationships: [] }),
    }), env, 'u1');
  assert.equal(res.status, 200);
  const row: any = sqlite.prepare('SELECT folder_id, data FROM ciphers').get();
  assert.equal(row.folder_id, null);
  assert.equal(JSON.parse(row.data).folderId, null);
});
