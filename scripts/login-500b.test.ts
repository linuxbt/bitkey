import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { User } from '../src/types';

function makeDb(sqlite: DatabaseSync): any {
  return {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { const r = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(r.changes) } }; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try { const out = []; for (const s of statements) out.push(await s.run()); sqlite.exec('COMMIT'); return out; }
      catch (e) { sqlite.exec('ROLLBACK'); throw e; }
    },
  };
}

const user = {
  id: 'user-1', email: 'owner@example.test', name: 'Owner', masterPasswordHash: 'hash',
  key: '2.key', privateKey: null, publicKey: null, kdfType: 1, kdfIterations: 6,
  kdfMemory: 32, kdfParallelism: 4, securityStamp: 'stamp', role: 'admin', status: 'active',
  verifyDevices: false, totpSecret: null, totpRecoveryCode: null,
  createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
} as unknown as User;

test('stale D1 missing users columns self-heals on initializeDatabase', async () => {
  const sqlite = new DatabaseSync(':memory:');
  const db = makeDb(sqlite);
  await ensureStorageSchema(db);
  const storage = new StorageService(db);
  await storage.createUser({...user});
  // Simulate a reused D1: current version marker, later column gone.
  sqlite.exec('ALTER TABLE users DROP COLUMN account_signatures');
  sqlite.prepare("INSERT INTO config(key,value) VALUES('schema.version','2026-12-22-login500b-schema-recheck') ON CONFLICT(key) DO UPDATE SET value=excluded.value").run();
  await assert.rejects(storage.getUser(user.email), /no such column/);
  (StorageService as any).schemaVerified = false;
  await storage.initializeDatabase();
  const healed = await storage.getUser(user.email);
  assert.equal(healed?.email, user.email);
  sqlite.close();
});

test('corrupt account_signatures JSON does not lock login', async () => {
  const sqlite = new DatabaseSync(':memory:');
  const db = makeDb(sqlite);
  await ensureStorageSchema(db);
  const storage = new StorageService(db);
  await storage.createUser({...user});
  sqlite.prepare("UPDATE users SET account_signatures='{broken' WHERE id=?").run(user.id);
  const loaded = await storage.getUser(user.email);
  assert.equal(loaded?.accountSignatures, null);
  sqlite.close();
});
