import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { generateKeyPairSync } from 'node:crypto';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { deleteCipher, saveCipher } from '../src/services/storage-cipher-repo';
import {
  handleBulkPermanentDeleteCiphers,
  handlePermanentDeleteCipher,
  purgeExpiredTrash,
} from '../src/handlers/ciphers';
import { handleAdminDeleteUser } from '../src/handlers/admin';
import { handleGetProfile, handleSetKeys } from '../src/handlers/accounts';
import type { Cipher, Env } from '../src/types';

// Regression tests for the deep60c delete/auth fixes:
// 1. permanent delete / bulk delete / trash purge are conditional on
//    the cipher still being trashed (restore race cannot lose a live
//    cipher),
// 2. legacy auth_requests rows are pruned at startup,
// 3. admin self-delete escape hatch with strong confirmation and a
//    no-orphaned-instance guard,
// 4. setKeys rejects half-rotations and revokes sessions on rotation,
// 5. profile surfaces the Sends export/migration warning.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
  } as unknown as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const safeBind = (stmt: D1PreparedStatement, ...values: any[]) =>
    stmt.bind(...values.map((v) => v === undefined ? null : v));
  const clientHash = 'rVYVKDjWi3RIGkqaz6e4EjTyP1W8GvHY4N8DzGf/1is=';
  const verifier = await new AuthService(env).hashPasswordServer(clientHash);
  const addUser = (id: string, role = 'user', status = 'active') => {
    sqlite.prepare(
      "INSERT INTO users(id,email,master_password_hash,key,private_key,public_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,api_key,created_at,updated_at) " +
      "VALUES(?,?,?,?,?,?,1,6,256,4,?,?,?,?, '2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
    ).run(id, `${id}@example.test`, verifier, 'wrapped-key', '7.oldprivate', 'oldpublic',
      `stamp-${id}`, role, status, `api-${id}`);
  };
  const count = (sql: string, ...args: any[]) =>
    Number((sqlite.prepare(sql).get(...args) as any).n);
  return { sqlite, db, env, storage, safeBind, clientHash, addUser, count };
}

const cipher = (over: Partial<Cipher> = {}): Cipher => ({
  id: 'cipher-1', userId: 'owner', type: 1, folderId: null, name: '2.AAAA|BBBB|CCCC', notes: null,
  favorite: false, reprompt: 0, key: null, createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z', archivedAt: null, deletedAt: null,
  login: { username: '2.AAAA|BBBB|CCCC' }, ...over,
} as Cipher);

const req = (body?: unknown, method = 'DELETE') => new Request('https://vault.example.test/api/x', {
  method,
  headers: { 'Content-Type': 'application/json' },
  body: body === undefined ? undefined : JSON.stringify(body),
});

// Must run before any other test triggers initializeDatabase: the
// startup prune is what is under test.
test('startup prunes expired legacy auth_requests, keeps fresh rows', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  const insert = f.sqlite.prepare(
    'INSERT INTO auth_requests(id,user_id,type,request_device_identifier,request_device_type,access_code,public_key,creation_date) VALUES(?,?,?,?,?,?,?,?)'
  );
  insert.run('old', 'owner', 0, 'dev', 1, 'code', 'pk', new Date(Date.now() - 60 * 60 * 1000).toISOString());
  insert.run('fresh', 'owner', 0, 'dev', 1, 'code', 'pk', new Date().toISOString());
  await f.storage.initializeDatabase();
  const ids = f.sqlite.prepare('SELECT id FROM auth_requests ORDER BY id').all().map((r: any) => r.id);
  assert.deepEqual(ids, ['fresh']);
});

test('permanent delete losing the restore race keeps the live cipher', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  await saveCipher(f.db, f.safeBind, cipher({ deletedAt: '2026-01-02T00:00:00.000Z' }));
  // Restore lands after the handler read the trashed cipher (during
  // attachment capture), before the DELETE.
  ctx.mock.method(StorageService.prototype, 'getAttachmentsByCipherIds', async () => {
    f.sqlite.prepare("UPDATE ciphers SET deleted_at = NULL WHERE id = 'cipher-1'").run();
    return new Map();
  });
  const resp = await handlePermanentDeleteCipher(req({ masterPasswordHash: f.clientHash }), f.env, 'owner', 'cipher-1');
  assert.equal(resp.status, 409);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 1);
  // Repo-level conditional delete agrees on a live cipher.
  assert.equal(await deleteCipher(f.db, 'cipher-1', 'owner', { onlyTrashed: true }), false);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 1);
});

test('bulk permanent delete skips ciphers restored mid-flight', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  await saveCipher(f.db, f.safeBind, cipher({ id: 'gone', deletedAt: '2026-01-02T00:00:00.000Z' }));
  await saveCipher(f.db, f.safeBind, cipher({ id: 'back', deletedAt: '2026-01-02T00:00:00.000Z' }));
  ctx.mock.method(StorageService.prototype, 'getAttachmentsByCipherIds', async () => {
    f.sqlite.prepare("UPDATE ciphers SET deleted_at = NULL WHERE id = 'back'").run();
    return new Map();
  });
  const resp = await handleBulkPermanentDeleteCiphers(req({ ids: ['gone', 'back'], masterPasswordHash: f.clientHash }, 'POST'), f.env, 'owner');
  assert.equal(resp.status, 204);
  const ids = f.sqlite.prepare('SELECT id FROM ciphers').all().map((r: any) => r.id);
  assert.deepEqual(ids, ['back']);
});

test('trash purge skips items restored and re-trashed after the sweep read', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  await saveCipher(f.db, f.safeBind, cipher({ id: 'old', deletedAt: '2026-01-01T00:00:00.000Z' }));
  ctx.mock.method(StorageService.prototype, 'getAttachmentsByCipherIds', async () => {
    // Restored, then trashed again just now: fresh deleted_at.
    f.sqlite.prepare("UPDATE ciphers SET deleted_at = '2026-02-24T00:00:00.000Z' WHERE id = 'old'").run();
    return new Map();
  });
  const purged = await purgeExpiredTrash(f.env, new Date('2026-02-25T00:00:00.000Z'));
  assert.equal(purged, 0);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers'), 1);
});

test('admin self-delete: strong confirmation, no orphaned instance, instance stays closed', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('admin', 'admin');
  f.addUser('other');
  f.sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  const actor = (await f.storage.getUserById('admin'))!;
  const selfDelete = (body: Record<string, unknown>) =>
    handleAdminDeleteUser(req({ masterPasswordHash: f.clientHash, ...body }), f.env, actor, 'admin');

  // No strong confirmation: refused, account intact.
  assert.equal((await selfDelete({})).status, 400);
  assert.equal((await selfDelete({ confirmSelfDelete: true, confirmEmail: 'nope@example.test' })).status, 400);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM users'), 2);

  // Sole admin with other users remaining: refused (would orphan).
  const orphan = await selfDelete({ confirmSelfDelete: true, confirmEmail: 'admin@example.test' });
  assert.equal(orphan.status, 409);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM users'), 2);

  // Delete the other user first, then self-delete succeeds. The
  // registration flag is a permanent lock and must survive, so the
  // emptied instance cannot reopen first-admin registration.
  const delOther = await handleAdminDeleteUser(
    req({ masterPasswordHash: f.clientHash }), f.env, actor, 'other');
  assert.equal(delOther.status, 204);
  const wipe = await selfDelete({ confirmSelfDelete: true, confirmEmail: 'Admin@Example.Test' });
  assert.equal(wipe.status, 204);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM users'), 0);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM config WHERE key = 'registered' AND value = 'true'"), 1);
});

test('admin self-delete allowed when another active admin remains', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('admin', 'admin');
  f.addUser('admin2', 'admin');
  const actor = (await f.storage.getUserById('admin'))!;
  const resp = await handleAdminDeleteUser(req({
    masterPasswordHash: f.clientHash,
    confirmSelfDelete: true,
    confirmEmail: 'admin@example.test',
  }), f.env, actor, 'admin');
  assert.equal(resp.status, 204);
  const ids = f.sqlite.prepare('SELECT id FROM users').all().map((r: any) => r.id);
  assert.deepEqual(ids, ['admin2']);
});

test('setKeys rejects half-rotation and revokes sessions on real rotation', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  f.sqlite.prepare(
    "INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES('tok','owner',?)"
  ).run(Date.now() + 60_000);
  const post = (body: Record<string, unknown>) =>
    handleSetKeys(req({ masterPasswordHash: f.clientHash, ...body }, 'POST'), f.env, 'owner');
  const newPrivate = `7.${Buffer.alloc(80, 3).toString('base64')}`;
  const newPublic = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  // Half-rotations are refused and change nothing.
  assert.equal((await post({ encryptedPrivateKey: newPrivate })).status, 400);
  assert.equal((await post({ publicKey: newPublic })).status, 400);
  assert.equal((await post({ encryptedPrivateKey: newPrivate, publicKey: 'not base64!!' })).status, 400);
  let row = f.sqlite.prepare('SELECT private_key, public_key, security_stamp FROM users WHERE id = ?').get('owner') as any;
  assert.equal(row.private_key, '7.oldprivate');
  assert.equal(row.security_stamp, 'stamp-owner');

  // Full pair rotation succeeds, rotates the stamp, clears the API
  // key and refresh tokens.
  assert.equal((await post({ encryptedPrivateKey: newPrivate, publicKey: newPublic })).status, 200);
  row = f.sqlite.prepare('SELECT private_key, public_key, security_stamp, api_key FROM users WHERE id = ?').get('owner') as any;
  assert.equal(row.private_key, newPrivate);
  assert.equal(row.public_key, newPublic);
  assert.notEqual(row.security_stamp, 'stamp-owner');
  assert.equal(row.api_key, null);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM refresh_tokens'), 0);

  // Re-submitting identical material is a no-op: sessions survive.
  const stampAfterRotation = row.security_stamp;
  assert.equal((await post({ encryptedPrivateKey: newPrivate, publicKey: newPublic })).status, 200);
  row = f.sqlite.prepare('SELECT security_stamp FROM users WHERE id = ?').get('owner') as any;
  assert.equal(row.security_stamp, stampAfterRotation);
});

test('profile surfaces Sends count and migration warning', async (ctx) => {
  const f = await fixture(ctx);
  f.addUser('owner');
  let profile = await (await handleGetProfile(req(undefined, 'GET'), f.env, 'owner')).json() as any;
  assert.equal(profile.sendsCount, 0);
  assert.equal(profile.sendsMigrationWarning, null);
  f.sqlite.prepare(
    "INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES('s1','owner',0,'enc','{}','k','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z')"
  ).run();
  profile = await (await handleGetProfile(req(undefined, 'GET'), f.env, 'owner')).json() as any;
  assert.equal(profile.sendsCount, 1);
  assert.match(profile.sendsMigrationWarning, /not included in vault exports/);
});
