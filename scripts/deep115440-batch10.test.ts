import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  ensureBackupPublicKeysTable,
  ensureBackupSignerKey,
} from '../src/services/backup-v4';
import { StorageService } from '../src/services/storage';
import {
  ensureStorageSchema,
  STORAGE_SCHEMA_ALTER_COLUMNS,
  STORAGE_SCHEMA_TABLES,
} from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep115440 batch10 (legacy schema):
// 1. Signer legacy-layout migration DROP + RENAME ride one D1 batch
//    (atomic; no window with the signer table missing).
// 2. Recovery public-key partial unique index creation failure
//    (legacy table with two active rows) logs and continues; no
//    rows are deleted or retired.
// 3. custom_equivalent_domains / favorite ALTERs are nullable with
//    no default (CREATE keeps NOT NULL DEFAULT), so legacy rows
//    keep their equivalent_domains / data-JSON fallback.
// 4. Cold-isolate probe covers every schema table and every
//    ALTER-added column in the same batch; a missing table/column
//    reruns the schema ensure and self-heals.

interface RecordedStatement { sql: string; binds: any[] }

function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const batches: RecordedStatement[][] = [];
  const standaloneRuns: string[] = [];
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    __binds: values,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      standaloneRuns.push(sql);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH)\b/i.test(sql)) {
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
    // D1 batch is atomic: emulate with a transaction.
    async batch(statements: any[]) {
      batches.push(statements.map((s) => ({ sql: s.__sql, binds: s.__binds })));
      const results = [];
      sqlite.exec('BEGIN');
      try {
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? { success: true, results: sqlite.prepare(statement.__sql).all(...statement.__binds) }
            : { success: true, meta: { changes: Number(sqlite.prepare(statement.__sql).run(...statement.__binds).changes) } });
        }
        sqlite.exec('COMMIT');
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
      return results;
    },
  };
  const env = {
    DB: db,
    JWT_SECRET: 'jwt-secret-for-deep115440-batch10-tests',
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as unknown as Env;
  return { sqlite, db, env, batches, standaloneRuns };
}

const tableNames = (sqlite: DatabaseSync) =>
  (sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as any[])
    .map((row) => row.name);
const columnInfo = (sqlite: DatabaseSync, table: string, column: string) =>
  (sqlite.prepare(`PRAGMA table_info(${table})`).all() as any[])
    .find((row) => row.name === column);

test('signer legacy migration: DROP + RENAME in one batch, row preserved', async (ctx) => {
  const { sqlite, env, batches, standaloneRuns } = fixture(ctx);
  // Legacy ML-DSA unsigned layout (no singleton column).
  sqlite.exec(
    'CREATE TABLE backup_signer_key (key_id TEXT, public_key TEXT, private_key TEXT, created_at TEXT)'
  );
  sqlite.prepare('INSERT INTO backup_signer_key VALUES (?, ?, ?, ?)')
    .run('legacy-key-id', 'not-a-real-key', 'not-sealed', '2026-01-01T00:00:00.000Z');

  // The migrated row cannot authenticate (garbage key material), so
  // ensure fails closed AFTER the migration — the swap itself and
  // the copied row are what this test pins.
  await assert.rejects(ensureBackupSignerKey(env));

  const swapBatch = batches.find((batch) =>
    batch.some((s) => /DROP TABLE backup_signer_key\b/.test(s.sql)));
  assert.ok(swapBatch, 'DROP must ride a batch');
  assert.ok(
    swapBatch.some((s) => /ALTER TABLE backup_signer_key_v2 RENAME TO backup_signer_key\b/.test(s.sql)),
    'RENAME must ride the same batch as DROP'
  );
  assert.ok(
    !standaloneRuns.some((sql) => /DROP TABLE backup_signer_key\b|RENAME TO backup_signer_key\b/.test(sql)),
    'DROP/RENAME must not run standalone'
  );
  assert.ok(tableNames(sqlite).includes('backup_signer_key'));
  assert.ok(!tableNames(sqlite).includes('backup_signer_key_v2'));
  const row = sqlite.prepare('SELECT singleton, key_id FROM backup_signer_key').get() as any;
  assert.equal(row.singleton, 1);
  assert.equal(row.key_id, 'legacy-key-id', 'legacy signer row copied, not lost');
});

test('public keys: two legacy active rows -> index failure logs, continues, data untouched', async (ctx) => {
  const { sqlite, env } = fixture(ctx);
  sqlite.exec(
    'CREATE TABLE backup_public_keys (key_id TEXT PRIMARY KEY, kem TEXT NOT NULL, ' +
    'public_key TEXT NOT NULL, format_version INTEGER NOT NULL, ' +
    "status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
  );
  const insert = sqlite.prepare(
    'INSERT INTO backup_public_keys(key_id, kem, public_key, format_version, status, created_at, updated_at) ' +
    "VALUES (?, 'ML-KEM-1024', 'pk', 4, 'active', '2026-01-01', '2026-01-01')"
  );
  insert.run('key-a');
  insert.run('key-b');

  const errors: unknown[][] = [];
  const originalError = console.error;
  console.error = (...args: unknown[]) => { errors.push(args); };
  try {
    await ensureBackupPublicKeysTable(env); // must not throw
  } finally {
    console.error = originalError;
  }
  assert.ok(errors.length >= 1, 'index failure is logged');
  const rows = sqlite.prepare(
    "SELECT key_id, status FROM backup_public_keys ORDER BY key_id"
  ).all() as any[];
  assert.deepEqual(rows.map((r) => [r.key_id, r.status]),
    [['key-a', 'active'], ['key-b', 'active']],
    'neither row deleted or retired');
  const index = sqlite.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_backup_public_keys_single_active'"
  ).get();
  assert.equal(index, undefined, 'index absent while duplicates remain');

  // Once the admin retires one, the next ensure builds the index.
  sqlite.exec("UPDATE backup_public_keys SET status = 'retired' WHERE key_id = 'key-b'");
  await ensureBackupPublicKeysTable(env);
  assert.ok(sqlite.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_backup_public_keys_single_active'"
  ).get(), 'index created on retry after duplicates resolved');
});

test('custom/favorite ALTERs nullable no default; CREATE aligned nullable', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  // Legacy tables predating both columns, with rows whose fallback
  // data lives in equivalent_domains / the cipher data JSON.
  sqlite.exec(
    'CREATE TABLE domain_settings (user_id TEXT PRIMARY KEY, equivalent_domains TEXT NOT NULL, updated_at TEXT NOT NULL)'
  );
  sqlite.exec(
    'CREATE TABLE ciphers (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL, ' +
    'name TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)'
  );
  sqlite.prepare('INSERT INTO domain_settings VALUES (?, ?, ?)')
    .run('u1', '[["a.example","b.example"]]', '2026-01-01');
  sqlite.prepare('INSERT INTO ciphers VALUES (?, ?, 1, ?, ?, ?, ?)')
    .run('c1', 'u1', 'enc-name', '{"favorite":true}', '2026-01-01', '2026-01-01');

  await ensureStorageSchema(db);

  const custom = columnInfo(sqlite, 'domain_settings', 'custom_equivalent_domains');
  assert.equal(custom.notnull, 0, 'custom ALTER nullable');
  assert.equal(custom.dflt_value, null, 'custom ALTER no default');
  const favorite = columnInfo(sqlite, 'ciphers', 'favorite');
  assert.equal(favorite.notnull, 0, 'favorite ALTER nullable');
  assert.equal(favorite.dflt_value, null, 'favorite ALTER no default');
  assert.equal(
    (sqlite.prepare('SELECT custom_equivalent_domains AS v FROM domain_settings').get() as any).v,
    null, 'legacy row reads NULL -> equivalent_domains synthesis fallback');
  assert.equal(
    (sqlite.prepare('SELECT favorite AS v FROM ciphers').get() as any).v,
    null, 'legacy row reads NULL -> data-JSON favorite fallback');

  // Fresh CREATE matches the ALTER shape (nullable, no default) so
  // legacy NULL rows restore into a fresh database (closeout3).
  const fresh = fixture(ctx);
  await ensureStorageSchema(fresh.db);
  const freshCustom = columnInfo(fresh.sqlite, 'domain_settings', 'custom_equivalent_domains');
  assert.equal(freshCustom.notnull, 0);
  assert.equal(freshCustom.dflt_value, null);
  const freshFavorite = columnInfo(fresh.sqlite, 'ciphers', 'favorite');
  assert.equal(freshFavorite.notnull, 0);
  assert.equal(freshFavorite.dflt_value, null);
});

test('cold probe: all tables + all ALTER columns in one batch; missing pieces self-heal', async (ctx) => {
  const { sqlite, db, batches } = fixture(ctx);
  await ensureStorageSchema(db);
  sqlite.prepare('INSERT INTO config(key, value) VALUES (?, ?)')
    .run('schema.version', '2026-12-31-closeout3');
  const storage = new StorageService(db);
  const resetCold = () => { (StorageService as any).schemaVerified = false; };

  // Current version + full shape: one cold batch probes everything,
  // schema ensure does not rerun (no CREATE TABLE batch follows).
  batches.length = 0;
  resetCold();
  await storage.initializeDatabase();
  const probeBatch = batches.find((batch) =>
    batch.some((s) => s.sql.includes("type = 'table'")));
  assert.ok(probeBatch, 'cold probe batch recorded');
  const tableProbe = probeBatch.find((s) => s.sql.includes("type = 'table'"))!;
  assert.deepEqual(new Set(tableProbe.binds), new Set(STORAGE_SCHEMA_TABLES),
    'table probe covers every schema table');
  assert.ok(STORAGE_SCHEMA_TABLES.length >= 25);
  for (const table of Object.keys(STORAGE_SCHEMA_ALTER_COLUMNS)) {
    assert.ok(
      probeBatch.some((s) => s.sql === `PRAGMA table_info(${table})`),
      `column probe for ${table} rides the same batch`);
  }
  assert.ok(!batches.some((batch) =>
    batch.some((s) => /^CREATE TABLE/i.test(s.sql.trim()))),
    'full shape + current version: schema ensure not rerun');

  // A previously unprobed table disappears (legacy drift): version
  // still current, but the probe now fails and ensure recreates it.
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.exec('DROP TABLE invites');
  resetCold();
  await storage.initializeDatabase();
  assert.ok(tableNames(sqlite).includes('invites'), 'missing table self-healed');

  // A previously unprobed ALTER column disappears: same heal.
  sqlite.exec('ALTER TABLE audit_logs DROP COLUMN metadata');
  assert.equal(columnInfo(sqlite, 'audit_logs', 'metadata'), undefined);
  resetCold();
  await storage.initializeDatabase();
  assert.ok(columnInfo(sqlite, 'audit_logs', 'metadata'), 'missing ALTER column self-healed');
});
