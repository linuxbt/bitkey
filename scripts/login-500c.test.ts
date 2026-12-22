import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';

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
      const out = [];
      for (const s of statements) out.push(await s.run());
      return out;
    },
  };
}

test('legacy reused D1 missing later columns initializes instead of 500ing bootstrap/login', async () => {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(`
    CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    INSERT INTO config VALUES('schema.version','old-marker'),('registered','true');
    CREATE TABLE users(id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, master_password_hash TEXT NOT NULL, key TEXT NOT NULL, kdf_type INTEGER NOT NULL, kdf_iterations INTEGER NOT NULL, security_stamp TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    INSERT INTO users VALUES('u1','a@b.c','A','hash','2.key',1,6,'stamp','2026-01-01','2026-01-01');
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL, name TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE refresh_tokens(token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT NOT NULL DEFAULT '[]', updated_at TEXT NOT NULL);
    CREATE TABLE audit_logs(id TEXT PRIMARY KEY, action TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE devices(user_id TEXT NOT NULL, device_identifier TEXT NOT NULL, name TEXT NOT NULL, type INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(user_id, device_identifier));
    CREATE TABLE webauthn_credentials(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL, credential_id TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
  `);
  const storage = new StorageService(makeDb(sqlite), Buffer.alloc(32, 7).toString('base64'));
  (StorageService as any).schemaVerified = false;
  await storage.initializeDatabase();
  assert.equal((await storage.getUser('a@b.c'))?.email, 'a@b.c');
  assert.equal(await storage.getUserCount(), 1);
  sqlite.close();
});
