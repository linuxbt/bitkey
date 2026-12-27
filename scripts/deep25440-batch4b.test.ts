import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { VAULT_DATA_QUOTA_TRIGGERS } from '../src/services/storage-quota';
import { LIMITS } from '../src/config/limits';
import { deleteFolderAtomic } from '../src/services/storage-folder-repo';
import { deleteUserById } from '../src/services/storage-user-repo';
import { isSafeBackupAttachmentBlobName, validateBackupEntryName } from '../src/services/backup-archive';
import { readPendingPromotion } from '../src/services/backup-import';
import { reclaimExpiredPendingAttachments } from '../src/handlers/attachments';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          const result = sqlite.prepare(sql).run(...values);
          // RETURNING rows surface through run() in D1 batches.
          let results: any[] = [];
          if (/RETURNING/i.test(sql)) {
            // node:sqlite run() already executed; re-reading is not
            // possible, so callers in these tests use first()/all().
            results = [];
          }
          return { success: true, results, meta: { changes: Number(result.changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
  };
  return { sqlite, db };
}

async function seedUser(sqlite: DatabaseSync, id = 'u1') {
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,'h','k',1,6,'s','now','now')"
  ).run(id, `${id}@example.test`);
}

// E1: vault INSERT quota trigger exempts non-growth upsert rewrites.
test('deep25440 E1: over-quota legacy vault can rewrite same-size via upsert, growth still rejected', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  await seedUser(sqlite);
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u1',1,'n','{}','now','now')"
  ).run();
  // Legacy over-quota state: total bytes and row count both past cap.
  sqlite.prepare('UPDATE user_vault_usage SET bytes = ?, cipher_rows = ? WHERE user_id = ?')
    .run(LIMITS.storage.maxUserVaultDataBytes + 1000, LIMITS.storage.maxUserCipherRows + 5, 'u1');
  const upsert = sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u1',1,?,'{}','now','now') " +
    'ON CONFLICT(id) DO UPDATE SET name = excluded.name'
  );
  upsert.run('x'); // same size: exempt
  upsert.run(''); // shrink: exempt
  assert.throws(() => upsert.run('yyyyyyyy'), /Vault data quota exceeded/); // growth
  // Brand-new row still rejected while over quota.
  assert.throws(() => sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c2','u1',1,'n','{}','now','now')"
  ).run(), /Vault data quota exceeded/);
  // Cross-owner collision gets no exemption.
  await seedUser(sqlite, 'u2');
  assert.throws(() => sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u2',1,'n','{}','now','now') " +
    'ON CONFLICT(id) DO UPDATE SET name = excluded.name'
  ).run(), /Vault data quota exceeded/);
});

test('deep25440 E1: row over the single-row cap can rewrite non-growth via upsert', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  await seedUser(sqlite);
  sqlite.exec('DROP TRIGGER quota_vault_ciphers_insert');
  const big = 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 10);
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('big','u1',1,'n',?,'now','now')"
  ).run(big);
  await ensureStorageSchema(db); // reinstalls triggers, reconciles counter
  const upsert = sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('big','u1',1,'m',?,'now','now') " +
    'ON CONFLICT(id) DO UPDATE SET name = excluded.name, data = excluded.data'
  );
  upsert.run(big); // same size over row cap: exempt
  assert.throws(() => upsert.run(big + 'y'), /Vault data quota exceeded/);
});

test('deep25440 E1: migration carries runtime vault triggers verbatim and schema version bumped', () => {
  const migration = read('migrations/0001_init.sql');
  for (const sql of VAULT_DATA_QUOTA_TRIGGERS) assert.ok(migration.includes(sql + ';'), sql.slice(0, 90));
  assert.match(read('src/services/storage.ts'), /STORAGE_SCHEMA_VERSION = '2026-12-27-deep115440'/);
});

// E2: revision bumps COALESCE a NULL strftime (garbage stored date).
test('deep25440 E2: all revision bumps COALESCE like storage-revision-repo', () => {
  for (const file of ['src/services/storage.ts', 'src/services/storage-folder-repo.ts']) {
    const src = read(file);
    assert.ok(!src.includes("\"THEN strftime("), file);
    assert.equal(
      src.split("THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date").length - 1, 2, file);
  }
});

test('deep25440 E2: folder delete bump survives a garbage stored revision_date', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  await seedUser(sqlite);
  sqlite.prepare(
    "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES('f1','u1','n','now','now')"
  ).run();
  // 'garbage' sorts after any ISO date, so the CASE takes the
  // strftime branch, which yields NULL without the COALESCE.
  sqlite.prepare("INSERT INTO user_revisions(user_id, revision_date) VALUES('u1','garbage')").run();
  const fallback = '2026-12-26T00:00:00.000Z';
  const result = await deleteFolderAtomic(db, 'f1', 'u1', fallback);
  assert.equal(result.deletedCount, 1);
  const row = sqlite.prepare("SELECT revision_date FROM user_revisions WHERE user_id='u1'").get() as any;
  assert.equal(row.revision_date, fallback);
});

// E3: restore segment validation == blob segment rule.
test('deep25440 E3: backup blob-name segment rule matches blob store', () => {
  assert.equal(isSafeBackupAttachmentBlobName('abc/def-1_2.3'), true);
  assert.equal(isSafeBackupAttachmentBlobName('.abc/def'), false);
  assert.equal(isSafeBackupAttachmentBlobName('-abc/def'), false);
  assert.equal(isSafeBackupAttachmentBlobName('_abc/def'), false);
  assert.equal(isSafeBackupAttachmentBlobName('a..b/def'), false);
  assert.equal(isSafeBackupAttachmentBlobName(`${'a'.repeat(129)}/def`), false);
  assert.equal(isSafeBackupAttachmentBlobName(`${'a'.repeat(128)}/def`), true);
  assert.throws(() => validateBackupEntryName('attachments/.abc/def.bin'));
  validateBackupEntryName('attachments/abc/def.bin');
});

test('deep25440 E3: pending-promotion liveKey uses blob segment rule', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  const write = (liveKey: string) => sqlite.prepare(
    "INSERT INTO config(key,value) VALUES('restore.pending-promotion.v1',?) " +
    'ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).run(JSON.stringify({
    stagingPrefix: 'restore-staging/tok1/',
    stagedBlobs: [{ stagedKey: `restore-staging/tok1/${liveKey}`, liveKey, size: 1 }],
  }));
  write('.abc/def');
  assert.equal(await readPendingPromotion(db), null);
  write('a..b/def');
  assert.equal(await readPendingPromotion(db), null);
  write('abc/def');
  assert.equal((await readPendingPromotion(db))?.stagedBlobs.length, 1);
  write('sends/send1/file1');
  assert.equal((await readPendingPromotion(db))?.stagedBlobs.length, 1);
});

test('deep25440 E3: reclaim illegal segment skips only the blob, row still reclaimed', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  await seedUser(sqlite);
  sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1','u1',1,'n','{}','now','now')"
  ).run();
  const old = Date.now() - 1000 * 60 * 60 * 24;
  // Illegal segment first (oldest): must not block the good row.
  sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES('../evil','c1','n',5,'s','k',1,?)"
  ).run(old - 1000);
  sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES('a1','c1','n',5,'s','k',1,?)"
  ).run(old);
  const env = {
    DB: db,
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    ATTACHMENTS_KV: {
      getWithMetadata: async () => ({ value: null, metadata: null }),
      put: async () => undefined,
      delete: async () => undefined,
      list: async () => ({ keys: [], list_complete: true }),
    },
  } as unknown as Env;
  // Illegal segment: blob skipped, expired row still deleted (never
  // kept forever); the good sibling reclaims in the same run.
  assert.equal(await reclaimExpiredPendingAttachments(env), 2);
  const remaining = sqlite.prepare('SELECT id FROM attachments').all() as any[];
  assert.deepEqual(remaining, []);
});

test('deep25440 E3: export and admin delete skip illegal segments per row', () => {
  const archive = read('src/services/backup-archive.ts');
  // Completed-row validation and claimed-row key build are per-row try.
  assert.match(archive, /try \{\s*\n\s*getAttachmentObjectKey\(String\(row\.cipher_id\)/);
  assert.match(archive, /claimedKey = cipherId && attachmentId \? getAttachmentObjectKey/);
  const admin = read('src/handlers/admin.ts');
  assert.match(admin, /try \{\s*\n\s*blobKeys\.push\(getAttachmentObjectKey\(cipherId, att\.id\)\);/);
});

// E4: backup_signer_key_v2 in both cleanup lists.
test('deep25440 E4: signer v2 table cleared on empty-instance delete and restore', async (ctx) => {
  assert.match(read('src/services/backup-import.ts'), /BACKUP_TRUST_ANCHOR_TABLES = \[\s*\n\s*'backup_signer_key',[\s\S]*?'backup_signer_key_v2',/);
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  await seedUser(sqlite);
  sqlite.exec('CREATE TABLE backup_signer_key_v2 (singleton INTEGER PRIMARY KEY, key_id TEXT)');
  sqlite.prepare("INSERT INTO backup_signer_key_v2(singleton,key_id) VALUES(1,'k1')").run();
  assert.equal(await deleteUserById(db, 'u1'), true);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM backup_signer_key_v2').get() as any).n, 0);
});
