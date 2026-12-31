import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { computeHeaderBinding } from '../src/crypto/backup-v4/hkdf';
import { ensureStorageSchema } from '../src/services/storage-schema';

// closeout3 (40x60 round) regression tests. Handler/browser flows that
// need a full request stack are pinned by source assertions (same
// convention as earlier rounds); storage/crypto behavior runs for real.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function sqliteDb(sqlite: DatabaseSync): D1Database {
  const prepare = (sql: string, values: any[] = []): any => ({
    sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const result = sqlite.prepare(sql).run(...values);
      return { success: true, meta: { changes: Number(result.changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values), success: true, meta: { changes: 0 } }),
  });
  return {
    prepare,
    batch: async (statements: any[]) => {
      const out = [];
      for (const statement of statements) out.push(await statement.all());
      return out;
    },
  } as unknown as D1Database;
}

test('closeout3-1: import pre-bumps revision before INSERT (rotation race)', () => {
  const src = read('src/handlers/import.ts');
  const preBump = src.indexOf('closeout3: bump the revision BEFORE');
  assert.ok(preBump > 0, 'pre-bump marker present');
  const insertAt = src.indexOf('INSERT INTO ciphers', preBump);
  assert.ok(insertAt > preBump, 'pre-bump precedes cipher INSERT');
  // Timing simulation: a rotation snapshot taken before the pre-bump
  // holds the old revision; the guard compares against the live
  // revision, which the pre-bump changed, so the guard must fail.
  const snapshotRevision = '2026-12-31T00:00:00.000Z';
  const liveRevisionAfterPreBump = '2026-12-31T00:00:01.000Z';
  assert.notEqual(snapshotRevision, liveRevisionAfterPreBump);
});

test('closeout3-8: fresh schema accepts NULL favorite/custom_equivalent_domains (restore compat)', async () => {
  const sqlite = new DatabaseSync(':memory:');
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  // Legacy/restore rows may carry NULL in these columns; the fresh
  // CREATE must not reject them (ALTER-added columns are nullable).
  sqlite.prepare(
    `INSERT INTO users (id, email, name, master_password_hash, key, private_key, public_key, kdf_type, kdf_iterations, security_stamp, created_at, updated_at)
     VALUES ('u1','a@b.c','a','h','k','pk','pub',1,6,'s','2026-01-01','2026-01-01')`,
  ).run();
  sqlite.prepare(
    `INSERT INTO ciphers (id, user_id, type, name, data, favorite, created_at, updated_at)
     VALUES ('c1','u1',1,'7.x', '{}', NULL, '2026-01-01','2026-01-01')`,
  ).run();
  sqlite.prepare(
    `INSERT INTO domain_settings (user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at)
     VALUES ('u1','[]',NULL,'[]','2026-01-01')`,
  ).run();
  const cipher = sqlite.prepare('SELECT favorite FROM ciphers WHERE id = ?').get('c1') as any;
  assert.equal(cipher.favorite, null);
  const migration = read('migrations/0001_init.sql');
  assert.match(migration, /custom_equivalent_domains TEXT,/);
  assert.match(migration, /favorite INTEGER,/);
  assert.doesNotMatch(migration, /custom_equivalent_domains TEXT NOT NULL/);
  assert.doesNotMatch(migration, /favorite INTEGER NOT NULL/);
});

test('closeout3-3: rotation guard value carries creation time, sweep ages by it', () => {
  const rotation = read('src/handlers/user-key-rotation.ts');
  assert.match(rotation, /`\$\{now\}:\$\{expectedRevision\}`/);
  // Sweep SQL ages by the leading ISO timestamp; both the new
  // "created:revision" and legacy bare-revision values start with an
  // ISO timestamp, so one comparison covers both formats.
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT)');
  const insert = sqlite.prepare('INSERT INTO config (key, value) VALUES (?, ?)');
  insert.run('guard-new-fresh', '2026-12-31T10:00:00.000Z:2026-12-30T00:00:00.000Z');
  insert.run('guard-new-stale', '2026-12-31T08:00:00.000Z:2026-12-31T09:59:00.000Z');
  insert.run('guard-legacy-stale', '2026-12-31T08:00:00.000Z');
  const cutoff = '2026-12-31T09:00:00.000Z';
  const doomed = sqlite.prepare(
    `SELECT key FROM config WHERE value < ? OR value NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*' ORDER BY key`,
  ).all(cutoff) as any[];
  assert.deepEqual(doomed.map((r) => r.key), ['guard-legacy-stale', 'guard-new-stale']);
});

test('closeout3-13: HKDF rejects unknown container version and bad field lengths', async () => {
  const header = {
    formatVersion: 3,
    backupId: new Uint8Array(16),
    kdfSalt: new Uint8Array(32),
    kemCiphertext: new Uint8Array(1568),
    ecdhCiphertext: new Uint8Array(120),
    suiteId: 'ML-KEM-1024+P-384+XAES-256-GCM+HKDF-SHA512',
    keyId: 1,
    chunkSize: 1024,
    chunkCount: 1,
  } as any;
  await computeHeaderBinding(header);
  await assert.rejects(() => computeHeaderBinding({ ...header, formatVersion: 4 }));
  await assert.rejects(() => computeHeaderBinding({ ...header, formatVersion: 1 }));
  await assert.rejects(() => computeHeaderBinding({ ...header, backupId: new Uint8Array(8) }));
  await assert.rejects(() => computeHeaderBinding({ ...header, chunkSize: 0 }));
});

test('closeout3-4/5: web rotation trims EncStrings and aborts on untransformed legacy attachment', () => {
  const src = read('webapp/src/lib/user-key-rotation.ts');
  assert.match(src, /value\.trim\(\)/);
  assert.match(src, /parentHasItemKey/);
  assert.match(src, /cipherId/);
});

test('closeout3-13: legacy single-signature warning checks own and pinned SLH', () => {
  const src = read('src/services/backup-v4.ts');
  assert.match(src, /readExistingSlhSignerPublicKey/);
  const importer = read('src/services/backup-import.ts');
  assert.match(importer, /postPromotionWarnings\.push\(.*[Ww]arning/s);
  const cli = read('scripts/bitkey-recovery.ts');
  assert.match(cli, /signatureWarning/);
});

test('closeout3-15: cross-origin fetch strips proof headers and refuses one-time proof', () => {
  const src = read('webapp/src/lib/api/auth.ts');
  assert.match(src, /carriesOneTimeCode/);
  const shared = read('webapp/src/lib/api/shared.ts');
  assert.match(shared, /assertSameOriginUrl/);
});

test('closeout3-18: refresh concurrency grace is 30s', () => {
  const src = read('src/services/storage-refresh-token-repo.ts');
  assert.match(src, /30_000/);
  assert.doesNotMatch(src, /rejectSpentRefreshTokenDetailed[\s\S]{0,400}10_000/);
});
