import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { saveAttachment, deleteAttachment, createAttachmentForUpload, claimAttachmentUpload } from '../src/services/storage-attachment-repo';
import { saveSend, deleteSend } from '../src/services/storage-send-repo';
import { STORAGE_QUOTA_ERROR, STORAGE_QUOTA_TRIGGERS, validateBackupFileQuota } from '../src/services/storage-quota';
import { LIMITS } from '../src/config/limits';
import type { Attachment, Send } from '../src/types';
import { putBlobObject } from '../src/services/blob-store';
import type { Env } from '../src/types';

test('blob writes enforce actual bytes against reservations for both R2 and KV', async () => {
  for (const binding of ['ATTACHMENTS', 'ATTACHMENTS_KV']) {
    const saved: Uint8Array[] = [];
    const env = { [binding]: { delete: async () => {}, put: async (_key: string, value: ReadableStream | Uint8Array) => {
      const bytes = new Uint8Array(await new Response(value as BodyInit).arrayBuffer());
      saved.push(bytes);
    } } } as unknown as Env;
    const stream = (size: number) => new ReadableStream({ start(controller) {
      controller.enqueue(new Uint8Array(size)); controller.close();
    } });
    await assert.rejects(putBlobObject(env, 'oversize', stream(2), { size: 1 }));
    await assert.rejects(putBlobObject(env, 'undersize', stream(1), { size: 2 }));
    await assert.rejects(putBlobObject(env, 'buffer', new Uint8Array(2), { size: 1 }));
    assert.equal(saved.length, 0);
    await putBlobObject(env, 'valid', stream(2), { size: 2 });
    assert.equal(saved.length, 1);
    assert.equal(saved[0].byteLength, 2);
  }
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // D1-faithful statement mock: run()/batch() surface RETURNING and
  // SELECT rows; meta.changes counts trigger writes (total_changes).
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      const info = sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return {
        success: true,
        meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) },
        results: [],
      };
    },
    first: async (column?: string) => {
      const row = sqlite.prepare(sql).get(...values) as any;
      if (!row) return null;
      return column ? row[column] ?? null : row;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        if (!nested) sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  for (const owner of ['owner', 'other']) {
    sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,'verifier','key',0,600000,'stamp','now','now')").run(owner, owner + '@example.test');
    sqlite.prepare("INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES(?,?,1,'{}','now','now')").run(owner + '-cipher', owner);
  }
  const safeBind = (stmt: D1PreparedStatement, ...values: any[]) => stmt.bind(...values);
  const attachment = (id: string, size: number, cipherId = 'owner-cipher'): Attachment => ({ id, cipherId, size, fileName: 'encrypted', sizeName: 'size', key: 'encrypted-key' });
  const send = (id: string, size: number, userId = 'owner'): Send => ({ id, userId, type: 1, name: 'encrypted', notes: null, data: JSON.stringify({ id: 'file-' + id, size }), key: 'key', passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 0, emails: null, maxAccessCount: null, accessCount: 0, disabled: false, hideEmail: null, createdAt: 'now', updatedAt: 'now', expirationDate: null, deletionDate: '2099-01-01' });
  return { sqlite, db, attachment, send, saveAttachment: (item: Attachment) => saveAttachment(db, safeBind, item), saveSend: (item: Send) => saveSend(db, safeBind, item) };
}

test('upgrading an existing attachment table leaves legacy rows closed and only new uploads claimable', async ctx => {
  const f = await fixture(ctx);
  const legacy = f.attachment('legacy', 7);
  await f.saveAttachment(legacy);
  f.sqlite.exec('ALTER TABLE attachments DROP COLUMN upload_pending');
  await ensureStorageSchema(f.db);
  assert.equal(await claimAttachmentUpload(f.db, legacy, 'owner'), false);
  const item = f.attachment('new', 7);
  assert.equal(await createAttachmentForUpload(f.db, item, 'other', LIMITS.request.cipherMaxAttachments), false);
  assert.equal(await createAttachmentForUpload(f.db, item, 'owner', LIMITS.request.cipherMaxAttachments), true);
  assert.equal(await claimAttachmentUpload(f.db, item, 'other'), false);
  assert.equal(await claimAttachmentUpload(f.db, { ...item, size: 0 }, 'owner'), false);
  assert.equal(await claimAttachmentUpload(f.db, item, 'owner'), true);
  await f.saveAttachment(item);
  await ensureStorageSchema(f.db);
  assert.equal(await claimAttachmentUpload(f.db, item, 'owner'), false);
});

test('instance quota covers all accounts, file Sends, metadata changes and cascades across upgrades', async ctx => {
  const f = await fixture(ctx);
  const max = LIMITS.storage.maxUserFileBytes;
  for (const user of ['third', 'fourth']) {
    f.sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,'v','k',1,6,'s','now','now')").run(user, user + '@example.test');
  }
  await f.saveAttachment(f.attachment('a', max));
  await f.saveSend(f.send('b', max, 'other'));
  await f.saveSend({ ...f.send('text', 1, 'fourth'), type: 0 });
  await ensureStorageSchema(f.db);
  const results = await Promise.allSettled([f.saveSend(f.send('c', max, 'third')), f.saveSend(f.send('d', max, 'fourth'))]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.match(String((results.find(result => result.status === 'rejected') as PromiseRejectedResult).reason), /Instance file storage quota/);
  const totals = () => f.sqlite.prepare('SELECT bytes, objects FROM instance_file_usage').get()!;
  assert.equal(totals().bytes, LIMITS.storage.maxInstanceFileBytes);
  assert.equal(totals().objects, 3);
  await f.saveAttachment({ ...f.attachment('a', max), fileName: 'renamed' });
  await f.saveSend(f.send('b', max - 1, 'other'));
  await f.saveSend(f.send('text', 1, 'fourth'));
  await assert.rejects(f.saveSend(f.send('b', max, 'other')), /Instance file storage quota/);
  assert.equal(totals().bytes, LIMITS.storage.maxInstanceFileBytes);
  await f.saveSend({ ...f.send('text', 1, 'fourth'), type: 0 });
  f.sqlite.exec("DELETE FROM users WHERE id = 'owner'");
  assert.equal(totals().bytes, 2 * max - 1);
  assert.equal(totals().objects, 2);
  await f.saveSend(f.send('b', max, 'other'));
});

test('instance object and account limits reject growth while cleanup remains available', async ctx => {
  const f = await fixture(ctx);
  const insert = f.sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES(?,?,'v','k',1,6,'s','now','now')");
  for (let i = 2; i < LIMITS.storage.maxInstanceUsers; i++) insert.run('user' + i, 'user' + i + '@example.test');
  assert.throws(() => insert.run('extra', 'extra@example.test'), /Instance account quota/);
  f.sqlite.exec("DELETE FROM users WHERE id = 'user2'");
  insert.run('extra', 'extra@example.test');
  f.sqlite.prepare('UPDATE instance_file_usage SET objects = ?').run(LIMITS.storage.maxInstanceFileObjects - 1);
  await f.saveAttachment(f.attachment('empty', 0));
  await assert.rejects(f.saveSend(f.send('extra', 0, 'other')), /Instance file storage quota/);
  await deleteAttachment(f.db, 'empty');
  await f.saveSend(f.send('extra', 0, 'other'));
  await ensureStorageSchema(f.db);
  assert.equal(f.sqlite.prepare('SELECT objects FROM instance_file_usage').get()?.objects, 1);
});

test('restore preflight rejects aggregate bytes, objects and accounts before writing data', () => {
  const ciphers = Array.from({ length: 4 }, (_, i) => ({ id: String(i), user_id: String(i) }));
  const attachments = ciphers.map(c => ({ cipher_id: c.id, size: LIMITS.storage.maxUserFileBytes }));
  assert.throws(() => validateBackupFileQuota({ ciphers, attachments }), /Instance file storage quota/);
  assert.throws(() => validateBackupFileQuota({ ciphers, attachments: Array.from({ length: LIMITS.storage.maxInstanceFileObjects + 1 }, (_, i) => ({ cipher_id: String(i % 4), size: 0 })) }), /Instance file storage quota/);
  assert.throws(() => validateBackupFileQuota({ ciphers, attachments: [], users: Array(LIMITS.storage.maxInstanceUsers + 1) }), /Instance account quota/);
});

test('concurrent attachment and Send reservations share an atomic per-user byte quota', async ctx => {
  const f = await fixture(ctx);
  const oneHundredMiB = 100 * 1024 * 1024;
  const results = await Promise.allSettled([
    f.saveAttachment(f.attachment('a', oneHundredMiB)),
    f.saveSend(f.send('b', oneHundredMiB)),
    f.saveAttachment(f.attachment('c', oneHundredMiB)),
    f.saveSend(f.send('d', oneHundredMiB)),
  ]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 2);
  for (const result of results) if (result.status === 'rejected') assert.match(String(result.reason), /User file storage quota/);
  const total = f.sqlite.prepare("SELECT (SELECT COALESCE(SUM(size),0) FROM attachments) + (SELECT COALESCE(SUM(json_extract(data,'$.size')),0) FROM sends) total").get() as any;
  assert.equal(total.total, 2 * oneHundredMiB);
  await f.saveSend(f.send('other-send', oneHundredMiB, 'other'));
});

test('upserts do not double reserve; deletion and failed writes release exactly their own capacity', async ctx => {
  const f = await fixture(ctx);
  const max = LIMITS.storage.maxUserFileBytes;
  await f.saveAttachment(f.attachment('attachment', max - 1));
  await f.saveSend(f.send('send', 1));
  await f.saveAttachment(f.attachment('attachment', max - 1));
  await f.saveSend({ ...f.send('send', 1), name: 'renamed' });
  await assert.rejects(f.saveAttachment(f.attachment('rejected', 1)), new RegExp(STORAGE_QUOTA_ERROR));
  assert.equal(f.sqlite.prepare("SELECT COUNT(*) n FROM attachments WHERE id = 'rejected'").get()?.n, 0);
  await deleteSend(f.db, 'send', 'owner');
  await f.saveAttachment(f.attachment('replacement', 1));
  await deleteAttachment(f.db, 'attachment');
  await f.saveSend(f.send('big-send', max - 1));
});

test('zero-byte objects cannot evade count quota and cascaded deletion releases reservations', async ctx => {
  const f = await fixture(ctx);
  for (let i = 0; i < LIMITS.storage.maxUserFileObjects - 1; i++) await f.saveAttachment(f.attachment('a-' + i, 0));
  await f.saveSend(f.send('last', 0));
  await assert.rejects(f.saveSend(f.send('overflow', 0)), new RegExp(STORAGE_QUOTA_ERROR));
  f.sqlite.prepare("DELETE FROM ciphers WHERE id = 'owner-cipher'").run();
  await f.saveSend(f.send('after-cascade', 0));
});

test('raw writes and attachment moves cannot bypass quota; invalid sizes are rejected', async ctx => {
  const f = await fixture(ctx);
  await f.saveSend(f.send('full', LIMITS.storage.maxUserFileBytes));
  await f.saveAttachment(f.attachment('other-attachment', 1, 'other-cipher'));
  assert.throws(() => f.sqlite.prepare("UPDATE attachments SET cipher_id = 'owner-cipher' WHERE id = 'other-attachment'").run(), /User file storage quota/);
  assert.throws(() => f.sqlite.prepare("UPDATE ciphers SET user_id = 'owner' WHERE id = 'other-cipher'").run(), /User file storage quota/);
  await assert.rejects(f.saveAttachment(f.attachment('negative', -1)), /User file storage quota/);
  await assert.rejects(f.saveAttachment(f.attachment('fraction', 0.5)), /User file storage quota/);
  for (const size of [null, -1, 0.5, '12']) {
    await assert.rejects(f.saveSend({ ...f.send('invalid', 0, 'other'), data: JSON.stringify({ size }) }), /User file storage quota/);
  }
});

test('restore checks quota before writing blobs and SQL migration matches runtime trigger definitions', () => {
  const ciphers = [{ id: 'cipher', user_id: 'owner' }];
  assert.throws(() => validateBackupFileQuota({ ciphers, attachments: [{ cipher_id: 'cipher', size: LIMITS.storage.maxUserFileBytes + 1 }] }), /User file storage quota/);
  assert.throws(() => validateBackupFileQuota({ ciphers, attachments: Array.from({ length: 1001 }, () => ({ cipher_id: 'cipher', size: 0 })) }), /User file storage quota/);
  validateBackupFileQuota({ ciphers, attachments: [{ cipher_id: 'cipher', size: LIMITS.storage.maxUserFileBytes }] });
  const migration = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');
  for (const sql of STORAGE_QUOTA_TRIGGERS) assert.ok(migration.includes(sql + ';'));
});
