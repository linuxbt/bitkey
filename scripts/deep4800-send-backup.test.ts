import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleCreateFileSendV2,
  handleUploadSendFile,
} from '../src/handlers/sends-private';
import {
  purgeAllExpiredSends,
  purgeExpiredSend,
  purgeExpiredSendsForUser,
} from '../src/handlers/sends-shared';
import {
  pruneRemoteBackupArchives,
  setBackupDnsResolverForTests,
  uploadRemoteBackupFile,
} from '../src/services/backup-uploader';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import type { Env, Send } from '../src/types';

// deep4800 regressions:
// 1. File-Send promotion failure reported 201 while the claimed row
//    was not publicly ready (recipient refused for up to a day).
// 2. An unregistered ZIP on the backup destination silently blocked
//    orphan-blob reclaim forever; every run reported a clean prune.
// 3. WebDAV PUT answered 207 multistatus counted as upload success.
// 4. A Send with a garbage/empty deletion_date was fail-closed for
//    access but could never be purged (row + blob held forever).

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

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
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const writes: string[] = [];
  const blobDeletes: string[] = [];
  let putImpl: (key: string, body: ReadableStream) => Promise<void> = async (_key, body) => {
    writes.push(await new Response(body).text());
  };
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
    ATTACHMENTS: {
      get: async () => null,
      put: (key: string, body: ReadableStream) => putImpl(key, body),
      delete: async (key: string) => { blobDeletes.push(key); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request('https://vault.test/api/x', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const uploadReq = () => new Request('https://vault.test/api/x', {
    method: 'PUT',
    headers: { 'Content-Length': '7' },
    body: 'payload',
  });
  const makeFileSend = async () => {
    const created = await handleCreateFileSendV2(req({
      type: 1, name: enc(1), key: enc(3), file: { fileName: enc(2) },
      fileLength: 7, deletionDate: inDays(7),
    }), env, OWNER);
    assert.equal(created.status, 200);
    const info = await created.json() as any;
    return { sendId: info.sendResponse.id as string, fileId: info.sendResponse.file.id as string };
  };
  const seedSend = (id: string, deletionDate: string | null, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,data,key,auth_type,access_count,disabled,created_at,updated_at,deletion_date,file_upload_pending) ' +
      'VALUES(?,?,?,?,?,?,0,0,0,?,?,?,0)'
    ).run(
      id, OWNER, (over.type as number) ?? 0, enc(1),
      JSON.stringify(over.data ?? { text: enc(2), hidden: false }), enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', deletionDate
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  return {
    sqlite, env, uploadReq, makeFileSend, seedSend, one, writes, blobDeletes,
    setPut: (fn: typeof putImpl) => { putImpl = fn; },
  };
}

test('deep4800-1: promotion error is not a 201; claimed row and blob are kept', async (ctx) => {
  const f = await fixture(ctx);
  const a = await f.makeFileSend();
  // Promotion UPDATE (pending -> 0) aborts; claim (1 -> 2) is fine.
  f.sqlite.exec(
    'CREATE TRIGGER fail_promotion BEFORE UPDATE OF file_upload_pending ON sends ' +
    "WHEN NEW.file_upload_pending = 0 BEGIN SELECT RAISE(ABORT, 'promotion boom'); END"
  );
  const res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, a.sendId, a.fileId);
  assert.equal(res.status, 500, 'unconfirmed promotion must not fake success');
  assert.equal(f.one('SELECT file_upload_pending AS s FROM sends WHERE id=?', a.sendId).s, 2,
    'row stays claimed for the reclaim sweep');
  assert.deepEqual(f.writes, ['payload'], 'blob write landed');
  assert.deepEqual(f.blobDeletes, [], 'blob kept: reclaim can still promote the row');
});

test('deep4800-1: already-completed row still 201s; row deleted mid-write 404s and drops the blob', async (ctx) => {
  const f = await fixture(ctx);
  const a = await f.makeFileSend();
  f.setPut(async (_key, body) => {
    f.writes.push(await new Response(body).text());
    // A racing reclaim promoted the row while the blob was written.
    f.sqlite.prepare('UPDATE sends SET file_upload_pending = 0 WHERE id = ?').run(a.sendId);
  });
  let res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, a.sendId, a.fileId);
  assert.equal(res.status, 201, 'genuinely completed Send reports success');

  const b = await f.makeFileSend();
  f.setPut(async (_key, body) => {
    f.writes.push(await new Response(body).text());
    f.sqlite.prepare('DELETE FROM sends WHERE id = ?').run(b.sendId);
  });
  res = await handleUploadSendFile(f.uploadReq(), f.env, OWNER, b.sendId, b.fileId);
  assert.equal(res.status, 404);
  assert.deepEqual(f.blobDeletes, [`sends/${b.sendId}/${b.fileId}`],
    'just-written blob of a deleted Send is reconciled, not orphaned');
});

test('deep4800-4: garbage deletion_date Sends purge; future dates survive', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('garbage', 'not-a-date');
  f.seedSend('empty', '');
  f.seedSend('bad-month', '2999-13-01T00:00:00.000Z');
  f.seedSend('file-garbage', 'garbage', {
    type: 1, data: { id: 'file-x', fileName: enc(2), size: 7 },
  });
  f.seedSend('future', inDays(30));
  // JS-parseable future date SQLite date() rejects: selected as a
  // candidate but the per-row due check must keep it.
  f.seedSend('weird-future', '10000-01-01');

  const purged = await purgeAllExpiredSends(f.env);
  assert.equal(purged, 3);
  const remaining = (f.sqlite.prepare('SELECT id FROM sends ORDER BY id').all() as any[])
    .map((row) => row.id);
  assert.deepEqual(remaining, ['bad-month', 'future', 'weird-future']);
  assert.deepEqual(f.blobDeletes, ['sends/file-garbage/file-x'],
    'purged file Send blob is removed with the row');

  // Per-user sweep reaches garbage rows too.
  f.seedSend('garbage-2', '###');
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  assert.equal(await purgeExpiredSendsForUser(f.env, storage, OWNER), 1);
  assert.equal(f.one('SELECT id FROM sends WHERE id=?', 'garbage-2'), undefined);

  // Owner edit after the purge read still wins: the exact-value
  // guard refuses to delete a row whose date changed under it.
  f.seedSend('rescued', 'garbage');
  const stale = {
    id: 'rescued', userId: OWNER, type: 0, deletionDate: 'garbage',
    data: JSON.stringify({ text: enc(2) }),
  } as unknown as Send;
  f.sqlite.prepare('UPDATE sends SET deletion_date = ? WHERE id = ?').run(inDays(30), 'rescued');
  assert.equal(await purgeExpiredSend(f.env, storage, stale), false);
  assert.ok(f.one('SELECT id FROM sends WHERE id=?', 'rescued'), 'edited Send survives');
});

function webDavRecord() {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  return record;
}

test('deep4800-3: WebDAV PUT 207 multistatus is an upload failure', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  let putStatus = 207;
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    if (init.method === 'PUT') {
      return new Response(
        '<?xml version="1.0"?><multistatus xmlns="DAV:"><response><status>HTTP/1.1 507 Insufficient Storage</status></response></multistatus>',
        { status: putStatus }
      );
    }
    return new Response(null, { status: 405 });
  });
  await assert.rejects(
    uploadRemoteBackupFile(webDavRecord(), 'bitkey_backup_x.zip', new Uint8Array([1, 2, 3]), 'backup.example.test'),
    /WebDAV upload failed: 207 multistatus/
  );
  putStatus = 201;
  await uploadRemoteBackupFile(
    webDavRecord(), 'bitkey_backup_x.zip', new Uint8Array([1, 2, 3]), 'backup.example.test');
});

test('deep4800-2: unregistered ZIP blocks orphan reclaim loudly, not silently', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  const entry = (href: string, isDirectory: boolean) =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + '<getcontentlength>10</getcontentlength><getlastmodified>Mon, 21 Dec 2026 03:00:00 GMT</getlastmodified>'
    + '</prop></propstat></response>';
  const listings: Record<string, string> = {
    '/': [
      entry('/bitkey_backup_20261221_030000_abc12.zip', false),
      // Stray/renamed ZIP: never registered, may reference blobs.
      entry('/my-copy.zip', false),
      entry('/attachments/', true),
    ].join(''),
    '/attachments': [entry('/attachments/c1/', true)].join(''),
    '/attachments/c1': [
      entry('/attachments/c1/a1', false),
      entry('/attachments/c1/a-orphan', false),
    ].join(''),
  };
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      const body = listings[pathname.replace(/\/$/, '') || '/'];
      if (body === undefined) return new Response(null, { status: 404 });
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'DELETE') {
      deleted.push(pathname.slice(1));
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  });
  let outcome: any = null;
  const pruned = await pruneRemoteBackupArchives(
    webDavRecord(), 5, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip',
    {
      archiveAttachmentRefs: new Map([
        ['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']],
      ]),
      registeredArchiveNames: new Set(['bitkey_backup_20261221_030000_abc12.zip']),
      onPruned: async (result) => { outcome = result; },
    }
  );
  assert.equal(pruned, 0);
  assert.deepEqual(deleted, [], 'fail-closed: no blob deleted while the ZIP may reference it');
  assert.equal(outcome.attachmentPruneFailedCount, 1,
    'blocked reclaim counts as a failed cleanup, not a clean prune');
  assert.match(outcome.attachmentPruneError, /unregistered ZIP/);
  assert.match(outcome.attachmentPruneError, /my-copy\.zip/,
    'the blocking archive is named so the owner can act');
});
