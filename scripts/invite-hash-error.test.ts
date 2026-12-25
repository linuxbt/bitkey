import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { inviteId } from '../src/utils/invite-id';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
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
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('admin','a@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const storage = new StorageService(db, Buffer.alloc(32, 7).toString('base64'));
  return { sqlite, storage };
}

const invite = (code: string) => ({
  code, createdBy: 'admin', usedBy: null, status: 'active' as const,
  expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
});

test('invite codes are stored as SHA-256, plaintext still redeems', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const code = 'a'.repeat(40);
  assert.equal(await storage.createInvite(invite(code)), true);
  const row = sqlite.prepare('SELECT code FROM invites').get() as any;
  assert.equal(row.code, await inviteId(code));
  assert.notEqual(row.code, code);
  assert.equal((await storage.getInvite(code))?.status, 'active');
  assert.equal(await storage.getInvite('b'.repeat(40)), null);
  assert.equal(await storage.markInviteUsed(code, 'admin'), true);
  assert.equal(await storage.markInviteUsed(code, 'admin'), false);
  assert.equal(await storage.revertInviteUsed(code, 'admin'), true);
  assert.equal((await storage.getInvite(code))?.status, 'active');
  const listed = await storage.listInvites(true);
  assert.equal(listed[0].code, await inviteId(code));
  assert.equal(await storage.deleteInvite(listed[0].code), true);
});

test('legacy plaintext invite redeems and migrates to hash on use', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const code = 'c'.repeat(40);
  const inv = invite(code);
  sqlite.prepare(
    'INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES (?, ?, NULL, ?, ?, ?, ?)'
  ).run(code, inv.createdBy, inv.expiresAt, inv.status, inv.createdAt, inv.updatedAt);
  assert.equal((await storage.getInvite(code))?.status, 'active');
  assert.equal(await storage.markInviteUsed(code, 'admin'), true);
  const row = sqlite.prepare('SELECT code, status FROM invites').get() as any;
  assert.equal(row.code, await inviteId(code));
  assert.equal(row.status, 'used');
});

test('unauthenticated error responses do not echo internal messages', () => {
  const index = readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8');
  assert.ok(!index.includes('Unhandled worker error: ${'));
  assert.ok(!index.includes('Database error: ${'));
  assert.ok(!index.includes('Database initialization failed: ${'));
});
