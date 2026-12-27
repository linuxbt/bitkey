import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Cipher } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner','owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run();
  return { sqlite, storage: new StorageService(db) };
}

function insertCipher(sqlite: DatabaseSync, row: Record<string, unknown>) {
  const now = '2026-12-24T00:00:00.000Z';
  sqlite.prepare(
    'INSERT INTO ciphers(id, user_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
    'VALUES (?, ?, 1, ?, ?, NULL, 0, ?, 0, NULL, ?, ?, ?, ?)'
  ).run(
    row.id as string, 'owner', (row.folder_id as string) ?? null, enc(3),
    JSON.stringify(row.data ?? {}), now, now,
    (row.archived_at as string) ?? null, (row.deleted_at as string) ?? null
  );
  return now;
}

test('deep4560: JSON-only dangling folder no longer locks single-item CAS', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  const now = insertCipher(sqlite, { id: 'c1', data: { folderId: 'gone-folder', name: enc(3) } });
  const cipher = {
    id: 'c1', userId: 'owner', type: 1, folderId: 'gone-folder', name: enc(3),
    notes: null, favorite: false, reprompt: 0, key: null,
    createdAt: now, updatedAt: '2026-12-24T00:01:00.000Z',
    archivedAt: null, deletedAt: '2026-12-24T00:01:00.000Z',
  } as unknown as Cipher;
  assert.equal(await storage.updateCipherIfUnchanged(cipher, now), true);
  // Moving into a *different* nonexistent folder still fails.
  const bad = { ...cipher, folderId: 'other-gone', updatedAt: '2026-12-24T00:02:00.000Z' } as unknown as Cipher;
  assert.equal(await storage.updateCipherIfUnchanged(bad, '2026-12-24T00:01:00.000Z'), false);
});

test('deep4560: whitespace trash stamp is live to bulk soft-delete', async (ctx) => {
  const { sqlite, storage } = await fixture(ctx);
  insertCipher(sqlite, { id: 'c2', deleted_at: '   ', data: { name: enc(4) } });
  const changedOut = { changed: 0 };
  await storage.bulkSoftDeleteCiphers(['c2'], 'owner', null, changedOut);
  assert.equal(changedOut.changed, 1);
  const row = sqlite.prepare('SELECT deleted_at FROM ciphers WHERE id = ?').get('c2') as any;
  assert.match(row.deleted_at, /^\d{4}-\d{2}-\d{2}T/);
});

test('deep4560: CodeQL #143/#144/#145 patterns are gone', () => {
  const recovery = read('scripts/bitkey-recovery.ts');
  assert.doesNotMatch(recovery, /const preStat = lstatSync\(filePath\)/);
  assert.match(recovery, /O_NONBLOCK/);
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.doesNotMatch(auth, /let sameOrigin = true/);
  const deep3480 = read('scripts/deep3480.test.ts');
  assert.doesNotMatch(deep3480, /new RegExp\(action\.replace/);
});

test('deep4560: cross-site origin guard precedes login budget gate', () => {
  const router = read('src/router-public.ts');
  for (const route of ['/identity/connect/token', '/identity/connect/revocation', '/identity/accounts/prelogin', '/identity/accounts/recover-2fa']) {
    const at = router.indexOf(`path === '${route}'`);
    assert.ok(at > 0, route);
    const slice = router.slice(at, at + 500);
    assert.ok(slice.indexOf('sendAccessOriginBlock') > 0, route);
    assert.ok(slice.indexOf('sendAccessOriginBlock') < slice.indexOf('gatePublicBody'), route);
  }
});

test('deep4560: send purge, restore promotion, quiesce window, supply shapes', () => {
  const sends = read('src/handlers/sends-shared.ts');
  // deep4800: the conditional delete dropped its GLOB predicate
  // (exact-equality guard) so garbage deletion_dates can purge;
  // the two selection queries keep theirs.
  assert.equal(sends.split('SEND_PURGE_SELECTION').length - 1, 3);
  assert.match(sends, /SEND_DELETION_DATE_NORM} GLOB \$\{SEND_DELETION_DATE_GLOB\}/);
  const imp = read('src/services/backup-import.ts');
  assert.ok(imp.indexOf('promoted = true;') < imp.indexOf('await clearBackupTrustAnchorsVerified(env);'));
  assert.match(imp, /do not re-run the restore/);
  assert.match(imp, /falseCacheRemainingMs/);
  assert.match(read('scripts/sync-global-domains.mjs'), /flag: 'wx'/);
  assert.match(read('scripts/ensure-kv.cjs'), /changed while resolving/);
  const gitignore = read('.gitignore');
  for (const pat of ['*-export.csv', 'backup.txt', 'export.txt', 'vault-backup.txt']) {
    assert.ok(gitignore.includes(pat), pat);
  }
});
