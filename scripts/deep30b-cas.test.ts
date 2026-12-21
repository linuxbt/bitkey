import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { saveCipher, deleteCipher, getCipher, bulkSoftDeleteCiphers } from '../src/services/storage-cipher-repo';
import { saveSend, deleteSend, getSend, incrementSendAccessCount } from '../src/services/storage-send-repo';
import { saveAttachment, deleteAttachment, updateCipherRevisionDate } from '../src/services/storage-attachment-repo';
import { saveFolder, deleteFolder } from '../src/services/storage-folder-repo';
import type { Attachment, Cipher, Folder, Send } from '../src/types';

// Regression tests for the mustExist stale full-row rollback: the guard used
// to bind the NEW updated_at (`updated_at <= newUpdatedAt`, always true), so
// a late read-modify-write snapshot could roll back a just-rotated password,
// resurrect a soft-deleted cipher, or re-enable a just-disabled Send.
// mustExist saves now CAS on the version the handler read and fail closed
// when no expected version is supplied. Runs standalone: tsx --test.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => /^\s*SELECT\b/i.test(sql)
      ? { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } }
      : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } },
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
  sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('owner','owner@example.test','verifier','key',0,600000,'stamp','now','now')").run();
  const safeBind = (stmt: D1PreparedStatement, ...values: any[]) =>
    stmt.bind(...values.map((v) => v === undefined ? null : v));
  const row = (sql: string) => sqlite.prepare(sql).get() as any;
  return { sqlite, db, safeBind, row };
}

const T1 = '2026-01-01T00:00:00.000Z';
const T2 = '2026-01-02T00:00:00.000Z';
const T3 = '2026-01-03T00:00:00.000Z';
const T4 = '2026-01-04T00:00:00.000Z';

const cipher = (over: Partial<Cipher> = {}): Cipher => ({
  id: 'cipher-1', userId: 'owner', type: 1, folderId: null, name: 'enc', notes: null,
  favorite: false, reprompt: 0, key: null, createdAt: T1, updatedAt: T1,
  archivedAt: null, deletedAt: null,
  login: { username: 'enc-user', password: 'enc-old-password' }, ...over,
} as Cipher);

const send = (over: Partial<Send> = {}): Send => ({
  id: 'send-1', userId: 'owner', type: 0, name: 'enc', notes: null, data: '{}', key: 'key',
  passwordHash: '$verifier-v1', passwordSalt: null, passwordIterations: null, authType: 0, emails: null,
  maxAccessCount: 2, accessCount: 0, disabled: false, hideEmail: null,
  createdAt: T1, updatedAt: T1, expirationDate: null, deletionDate: '2099-01-01T00:00:00.000Z', ...over,
} as Send);

test('cipher: stale partial cannot roll back rotated password or resurrect soft delete', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await saveCipher(f.db, f.safeBind, cipher()), true);

  // Password rotation lands first (fresh CAS on the version it read).
  const rotated = cipher({
    updatedAt: T2,
    login: { username: 'enc-user', password: 'enc-new-password' } as Cipher['login'],
  });
  assert.equal(await saveCipher(f.db, f.safeBind, rotated, { mustExist: true, expectedUpdatedAt: T1 }), true);

  // Late partial (favorite toggle) from the pre-rotation snapshot, stamped
  // with an even newer updated_at: must fail, not roll the password back.
  const stalePartial = cipher({ favorite: true, updatedAt: T3 });
  assert.equal(await saveCipher(f.db, f.safeBind, stalePartial, { mustExist: true, expectedUpdatedAt: T1 }), false);
  let stored = await getCipher(f.db, 'cipher-1');
  assert.equal((stored?.login as any)?.password, 'enc-new-password');
  assert.equal(stored?.favorite, false);
  assert.equal(stored?.updatedAt, T2);

  // mustExist without the read version fails closed.
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: T3 }), { mustExist: true }), false);
  assert.equal((await getCipher(f.db, 'cipher-1'))?.updatedAt, T2);

  // Soft delete lands; a stale restore from before it must not resurrect.
  assert.equal(await saveCipher(f.db, f.safeBind,
    cipher({ updatedAt: T3, deletedAt: T3, login: rotated.login }),
    { mustExist: true, expectedUpdatedAt: T2 }), true);
  assert.equal(await saveCipher(f.db, f.safeBind,
    cipher({ updatedAt: T4, deletedAt: null, login: rotated.login }),
    { mustExist: true, expectedUpdatedAt: T2 }), false);
  assert.equal(f.row("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").deleted_at, T3);

  // Fresh restore on the current version still works.
  assert.equal(await saveCipher(f.db, f.safeBind,
    cipher({ updatedAt: T4, deletedAt: null, login: rotated.login }),
    { mustExist: true, expectedUpdatedAt: T3 }), true);
  assert.equal(f.row("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").deleted_at, null);

  // Hard delete: no resurrection even with the last known version.
  await deleteCipher(f.db, 'cipher-1', 'owner');
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: T4 }),
    { mustExist: true, expectedUpdatedAt: T4 }), false);
  assert.equal(f.row('SELECT COUNT(*) AS n FROM ciphers').n, 0);
});

test('send: stale edit cannot re-enable a disabled Send or roll back its password', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await saveSend(f.db, f.safeBind, send()), true);

  // Owner disables and rotates the password.
  assert.equal(await saveSend(f.db, f.safeBind,
    send({ disabled: true, passwordHash: '$verifier-v2', updatedAt: T2 }),
    { mustExist: true, expectedUpdatedAt: T1 }), true);

  // Late edit from the enabled/v1 snapshot with a newer stamp: rejected.
  assert.equal(await saveSend(f.db, f.safeBind,
    send({ disabled: false, passwordHash: '$verifier-v1', name: 'renamed', updatedAt: T3 }),
    { mustExist: true, expectedUpdatedAt: T1 }), false);
  let row = f.row("SELECT disabled, password_hash, name, updated_at FROM sends WHERE id='send-1'");
  assert.equal(row.disabled, 1);
  assert.equal(row.password_hash, '$verifier-v2');
  assert.equal(row.name, 'enc');
  assert.equal(row.updated_at, T2);

  // mustExist without the read version fails closed.
  assert.equal(await saveSend(f.db, f.safeBind, send({ updatedAt: T3 }), { mustExist: true }), false);

  // Fresh edit on the current version still works.
  assert.equal(await saveSend(f.db, f.safeBind,
    send({ disabled: true, passwordHash: '$verifier-v2', name: 'renamed', updatedAt: T3 }),
    { mustExist: true, expectedUpdatedAt: T2 }), true);
  row = f.row("SELECT name FROM sends WHERE id='send-1'");
  assert.equal(row.name, 'renamed');

  // Hard delete: no resurrection.
  await deleteSend(f.db, 'send-1', 'owner');
  assert.equal(await saveSend(f.db, f.safeBind, send({ updatedAt: T4 }),
    { mustExist: true, expectedUpdatedAt: T3 }), false);
  assert.equal(f.row('SELECT COUNT(*) AS n FROM sends').n, 0);
});

test('send: access increment never regresses updated_at to a stale version', async (ctx) => {
  const f = await fixture(ctx);
  // Owner write stamped ahead of wall clock (monotonic CAS version).
  assert.equal(await saveSend(f.db, f.safeBind, send({ updatedAt: '2999-01-01T00:00:00.000Z' })), true);
  assert.equal(await incrementSendAccessCount(f.db, 'send-1'), true);
  const row = f.row("SELECT access_count, updated_at FROM sends WHERE id='send-1'");
  assert.equal(row.access_count, 1);
  assert.equal(row.updated_at, '2999-01-01T00:00:00.000Z');
});

test('attachment: metadata CAS on the read triple, null key included', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await saveCipher(f.db, f.safeBind, cipher()), true);
  const attachment: Attachment = { id: 'att-1', cipherId: 'cipher-1', fileName: 'enc-a', size: 3, sizeName: '3 B', key: 'k1' };
  assert.equal(await saveAttachment(f.db, f.safeBind, attachment), true);

  const expected = { fileName: 'enc-a', sizeName: '3 B', key: 'k1' };
  assert.equal(await saveAttachment(f.db, f.safeBind,
    { ...attachment, fileName: 'enc-b', key: 'k2' },
    { mustExist: true, userId: 'owner', expected }), true);

  // Stale rename/rekey from the old triple: rejected, newer metadata kept.
  assert.equal(await saveAttachment(f.db, f.safeBind,
    { ...attachment, fileName: 'enc-stale', key: 'k1' },
    { mustExist: true, userId: 'owner', expected }), false);
  let row = f.row("SELECT file_name, key FROM attachments WHERE id='att-1'");
  assert.equal(row.file_name, 'enc-b');
  assert.equal(row.key, 'k2');

  // Fail closed without expected metadata or owner.
  assert.equal(await saveAttachment(f.db, f.safeBind, attachment, { mustExist: true, userId: 'owner' }), false);
  assert.equal(await saveAttachment(f.db, f.safeBind, attachment,
    { mustExist: true, expected: { fileName: 'enc-b', sizeName: '3 B', key: 'k2' } }), false);

  // Null-key attachment: `key IS ?` must match NULL.
  const noKey: Attachment = { id: 'att-2', cipherId: 'cipher-1', fileName: 'enc-c', size: 1, sizeName: '1 B', key: null };
  assert.equal(await saveAttachment(f.db, f.safeBind, noKey), true);
  assert.equal(await saveAttachment(f.db, f.safeBind,
    { ...noKey, fileName: 'enc-d' },
    { mustExist: true, userId: 'owner', expected: { fileName: 'enc-c', sizeName: '1 B', key: null } }), true);
  assert.equal(f.row("SELECT file_name FROM attachments WHERE id='att-2'").file_name, 'enc-d');

  // Deleted attachment is not resurrected.
  await deleteAttachment(f.db, 'att-1');
  assert.equal(await saveAttachment(f.db, f.safeBind,
    { ...attachment, fileName: 'enc-b', key: 'k2' },
    { mustExist: true, userId: 'owner', expected: { fileName: 'enc-b', sizeName: '3 B', key: 'k2' } }), false);
  assert.equal(f.row("SELECT COUNT(*) AS n FROM attachments WHERE id='att-1'").n, 0);
});

test('folder: stale rename cannot roll back or resurrect; create path unchanged', async (ctx) => {
  const f = await fixture(ctx);
  const folder: Folder = { id: 'folder-1', userId: 'owner', name: 'enc-a', createdAt: T1, updatedAt: T1 };
  assert.equal(await saveFolder(f.db, folder), true);

  assert.equal(await saveFolder(f.db, { ...folder, name: 'enc-b', updatedAt: T2 },
    { mustExist: true, expectedUpdatedAt: T1 }), true);
  // Stale rename from T1 with a newer stamp: rejected.
  assert.equal(await saveFolder(f.db, { ...folder, name: 'enc-stale', updatedAt: T3 },
    { mustExist: true, expectedUpdatedAt: T1 }), false);
  assert.equal(f.row("SELECT name FROM folders WHERE id='folder-1'").name, 'enc-b');
  // Fail closed without the read version.
  assert.equal(await saveFolder(f.db, { ...folder, name: 'enc-x', updatedAt: T3 }, { mustExist: true }), false);

  await deleteFolder(f.db, 'folder-1', 'owner');
  assert.equal(await saveFolder(f.db, { ...folder, name: 'enc-b', updatedAt: T3 },
    { mustExist: true, expectedUpdatedAt: T2 }), false);
  assert.equal(f.row('SELECT COUNT(*) AS n FROM folders').n, 0);

  // Creation path (no options) still inserts/upserts for the owner only.
  assert.equal(await saveFolder(f.db, folder), true);
  assert.equal(await saveFolder(f.db, { ...folder, userId: 'other', name: 'enc-other', updatedAt: T2 }), false);
  assert.equal(f.row("SELECT name FROM folders WHERE id='folder-1'").name, 'enc-a');
});

test('updateCipherRevisionDate: bump loses race instead of rolling back a rotation', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await saveCipher(f.db, f.safeBind, cipher()), true);

  let raced = false;
  const saveWithRace = async (snapshot: Cipher, expectedUpdatedAt: string) => {
    if (!raced) {
      raced = true;
      // Concurrent rotation lands between the revision bump's read and save.
      const rotated = cipher({
        updatedAt: T2,
        login: { username: 'enc-user', password: 'enc-new-password' } as Cipher['login'],
      });
      assert.equal(await saveCipher(f.db, f.safeBind, rotated,
        { mustExist: true, expectedUpdatedAt: T1 }), true);
    }
    return saveCipher(f.db, f.safeBind, snapshot, { mustExist: true, expectedUpdatedAt });
  };
  const info = await updateCipherRevisionDate(
    (id) => getCipher(f.db, id),
    saveWithRace,
    async () => 'revision-date',
    'cipher-1'
  );
  assert.deepEqual(info, { userId: 'owner', revisionDate: 'revision-date' });
  const stored = await getCipher(f.db, 'cipher-1');
  assert.equal((stored?.login as any)?.password, 'enc-new-password');
  assert.equal(stored?.updatedAt, T2);

  // Hard-deleted mid-bump: nothing to revise.
  const saveWithDelete = async (snapshot: Cipher, expectedUpdatedAt: string) => {
    await deleteCipher(f.db, 'cipher-1', 'owner');
    return saveCipher(f.db, f.safeBind, snapshot, { mustExist: true, expectedUpdatedAt });
  };
  // Recreate (newer than the rotated row), then race a hard delete.
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: T3 })), true);
  assert.equal(await updateCipherRevisionDate(
    (id) => getCipher(f.db, id),
    saveWithDelete,
    async () => 'revision-date',
    'cipher-1'
  ), null);
  assert.equal(f.row('SELECT COUNT(*) AS n FROM ciphers').n, 0);
});

test('bulk soft delete strictly advances the CAS version, even past a future stamp', async (ctx) => {
  const f = await fixture(ctx);
  const future = '2999-01-01T00:00:00.000Z';
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: future })), true);
  await bulkSoftDeleteCiphers(f.db, () => 100, async () => 'revision-date', ['cipher-1'], 'owner');
  const row = f.row("SELECT deleted_at, updated_at FROM ciphers WHERE id='cipher-1'");
  assert.ok(row.deleted_at);
  assert.equal(row.updated_at, '2999-01-01T00:00:00.001Z');
  // Stale snapshot read at the pre-bulk version cannot resurrect it.
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: T4, deletedAt: null }),
    { mustExist: true, expectedUpdatedAt: future }), false);
  assert.ok(f.row("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").deleted_at);
});

test('legacy Send password protection advances the CAS version', async (ctx) => {
  const f = await fixture(ctx);
  const clientHash = Buffer.alloc(32, 7).toString('base64');
  f.sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,data,key,password_hash,auth_type,access_count,disabled,created_at,updated_at,deletion_date) ' +
    'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)'
  ).run('send-legacy', 'owner', 0, 'enc', '{}', 'key', clientHash, 1, 0, 0, T1, T1, '2099-01-01T00:00:00.000Z');
  const protectedSend = await getSend(f.db, 'send-legacy');
  assert.ok(protectedSend);
  assert.notEqual(protectedSend.passwordHash, clientHash);
  assert.ok(protectedSend.updatedAt > T1);
  assert.equal(f.row("SELECT updated_at FROM sends WHERE id='send-legacy'").updated_at, protectedSend.updatedAt);
  // A snapshot from before protection cannot save over the verifier.
  assert.equal(await saveSend(f.db, f.safeBind,
    send({ id: 'send-legacy', passwordHash: protectedSend.passwordHash, updatedAt: T4 }),
    { mustExist: true, expectedUpdatedAt: T1 }), false);
});
