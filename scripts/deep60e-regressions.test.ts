import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { validateBackupFileQuota, VAULT_DATA_QUOTA_ERROR } from '../src/services/storage-quota';
import { LIMITS } from '../src/config/limits';
import { pruneRemoteBackupArchives, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { createBackupDestinationRecord } from '../shared/backup-schema';

test('vault row cap trigger rejects oversize cipher row, allows shrink', async (ctx) => {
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
    all: async () => ({ results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare, async batch(statements: any[]) { const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN'); try { const results = []; for (const statement of statements) results.push(await statement.run()); if (!nestedTx) sqlite.exec('COMMIT'); return results; } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; } } };
  await ensureStorageSchema(db);
  sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,created_at,updated_at) VALUES('u','u@example.test','v','k',1,6,256,4,'s','now','now')").run();
  const big = 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 1);
  assert.throws(() => sqlite.prepare("INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES('c','u',1,?,'now','now')").run(big), /Vault data quota/);
  sqlite.prepare("INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES('c','u',1,'{}','now','now')").run();
  assert.throws(() => sqlite.prepare("UPDATE ciphers SET data=? WHERE id='c'").run(big), /Vault data quota/);
});

test('backup quota validation rejects oversize vault rows', () => {
  assert.throws(() => validateBackupFileQuota({
    ciphers: [{ id: 'c', user_id: 'u', data: 'x'.repeat(LIMITS.storage.maxVaultRowBytes + 1) }],
    attachments: [],
  }), new RegExp(VAULT_DATA_QUOTA_ERROR));
});

test('prune registry: forged future archive cannot delete registered history', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const deleted: string[] = [];
  const entry = (href: string, modified: string) =>
    `<response><href>${href}</href><propstat><prop><resourcetype/><getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified></prop></propstat></response>`;
  const listing = [
    entry('/bitkey_backup_20990101_030000_forge.zip', 'Fri, 01 Jan 2099 03:00:00 GMT'),
    entry('/bitkey_backup_20261221_030000_abc12.zip', 'Mon, 21 Dec 2026 03:00:00 GMT'),
    entry('/bitkey_backup_20261220_030000_def34.zip', 'Sun, 20 Dec 2026 03:00:00 GMT'),
    entry('/bitkey_backup_20261219_030000_anc00.zip', 'Sat, 19 Dec 2026 03:00:00 GMT'),
  ].join('');
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${listing}</multistatus>`, { status: 207 });
    if (init.method === 'DELETE') { deleted.push(pathname.slice(1)); return new Response(null, { status: 204 }); }
    if (init.method === 'HEAD') return deleted.includes(pathname.slice(1)) ? new Response(null, { status: 404 }) : new Response(null, { status: 200, headers: { 'Content-Length': '10' } });
    return new Response(null, { status: 405 });
  });
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' } as any;
  const pruned = await pruneRemoteBackupArchives(record, 1, 'backup.example.test',
    'bitkey_backup_20261221_030000_abc12.zip',
    { registeredArchiveNames: new Set(['bitkey_backup_20261221_030000_abc12.zip', 'bitkey_backup_20261220_030000_def34.zip', 'bitkey_backup_20261219_030000_anc00.zip']) });
  assert.equal(pruned, 1);
  assert.deepEqual(deleted, ['bitkey_backup_20261220_030000_def34.zip'], 'only registered excess deleted; forged file ignored, newest registered kept');
});
