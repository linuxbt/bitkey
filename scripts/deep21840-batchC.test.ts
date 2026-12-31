import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { executeConfiguredBackup } from '../src/handlers/backup';
import { validateBackupPayloadContents } from '../src/services/backup-archive';
import { getDefaultBackupSettings, saveBackupSettings } from '../src/services/backup-config';
import { listRemoteBackupEntries, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep21840 batch C (backup):
// L1 S3 listing entries with an empty path segment / redundant
//    slashes are aliases of another object once normalized —
//    skip them individually (Contents and CommonPrefixes alike),
//    never normalize them into the listing.
// L2 ensureRowArray requires plain-object rows; anything else is
//    the same invalid-archive error as a non-array table.
// L3 configured-backup failure bookkeeping is best-effort step by
//    step and always rethrows the original error.

function s3Destination(rootPath: string) {
  const record = createBackupDestinationRecord('s3', 0);
  record.destination = {
    endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path',
    region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath,
  } as any;
  return record;
}

function listingXml(entries: string[]): string {
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
    '<Name>backup</Name><IsTruncated>false</IsTruncated>' +
    entries.join('') +
    '</ListBucketResult>';
}
const contents = (key: string) => `<Contents><Key>${key}</Key><Size>3</Size></Contents>`;
const prefix = (value: string) => `<CommonPrefixes><Prefix>${value}</Prefix></CommonPrefixes>`;

test('L1: S3 listing skips empty-segment alias entries, keeps real ones', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  let xml = '';
  ctx.mock.method(globalThis, 'fetch', async () => new Response(xml));

  // Root listing, no configured root path.
  xml = listingXml([
    contents('good.zip'),
    contents('/alias.zip'),
    contents('//double.zip'),
    contents('trailing.zip/'),
    contents('marker/'),
    prefix('gooddir/'),
    prefix('plaindir'),
    prefix('/aliasdir/'),
    prefix('//doubledir/'),
    prefix('trailingdir//'),
  ]);
  const root = await listRemoteBackupEntries(s3Destination(''), '', 's3.example.test');
  assert.deepEqual(
    root.items.map((item) => `${item.isDirectory ? 'd' : 'f'}:${item.path}`).sort(),
    ['d:gooddir', 'd:plaindir', 'f:good.zip']);

  // Subdirectory listing: aliases inside the listed directory.
  xml = listingXml([
    contents('a/good.zip'),
    contents('a//alias.zip'),
    contents('/a/alias2.zip'),
    contents('a/alias3.zip/'),
    prefix('a/gooddir/'),
    prefix('a//aliasdir/'),
    prefix('/a/aliasdir2/'),
    prefix('a/aliasdir3//'),
  ]);
  const sub = await listRemoteBackupEntries(s3Destination(''), 'a', 's3.example.test');
  assert.deepEqual(
    sub.items.map((item) => `${item.isDirectory ? 'd' : 'f'}:${item.path}`).sort(),
    ['d:a/gooddir', 'f:a/good.zip']);

  // Configured root path: only the exact root is stripped, extra
  // slashes after it are still aliases.
  xml = listingXml([
    contents('root/good.zip'),
    contents('root//alias.zip'),
    contents('root/alias2.zip/'),
    contents('/root/alias3.zip'),
    prefix('root/gooddir/'),
    prefix('root//aliasdir/'),
    prefix('root/aliasdir2//'),
  ]);
  const rooted = await listRemoteBackupEntries(s3Destination('root'), '', 's3.example.test');
  assert.deepEqual(
    rooted.items.map((item) => `${item.isDirectory ? 'd' : 'f'}:${item.path}`).sort(),
    ['d:gooddir', 'f:good.zip']);

  // A configured root that itself contains '//' (uploads create
  // keys under it verbatim) must not make its real entries vanish:
  // the relative remainder is clean.
  xml = listingXml([
    contents('root//sub/good.zip'),
    prefix('root//sub/gooddir/'),
    contents('root//sub//alias.zip'),
  ]);
  const doubleRoot = await listRemoteBackupEntries(s3Destination('root//sub'), '', 's3.example.test');
  assert.deepEqual(
    doubleRoot.items.map((item) => `${item.isDirectory ? 'd' : 'f'}:${item.path}`).sort(),
    ['d:gooddir', 'f:good.zip']);
});

function validPayload(): any {
  return {
    manifest: {},
    db: {
      config: [],
      users: [{
        id: 'u1', email: 'owner@example.test', private_key: '7.AA==',
        master_password_hash: 'hash', key: '7.AA==',
        kdf_type: 1, kdf_iterations: 6, kdf_memory: 256, kdf_parallelism: 4,
        role: 'admin', status: 'active',
        created_at: '2026-12-21T03:00:00.000Z', updated_at: '2026-12-21T03:00:00.000Z',
      }],
      domain_settings: [],
      user_revisions: [],
      folders: [],
      ciphers: [],
      attachments: [],
      webauthn_credentials: [],
    },
  };
}

test('L2: non-plain-object rows are the unified invalid-archive error', () => {
  // Baseline: plain-object (and null-prototype) rows validate.
  validateBackupPayloadContents(validPayload(), {});
  const nullProto = validPayload();
  nullProto.db.users = [Object.assign(Object.create(null), nullProto.db.users[0])];
  validateBackupPayloadContents(nullProto, {});

  const badRows: unknown[] = [null, 'row', 42, true, [], new Date(0), new (class Row {})()];
  for (const table of ['config', 'users', 'domain_settings', 'user_revisions',
    'folders', 'ciphers', 'attachments', 'webauthn_credentials']) {
    for (const bad of badRows) {
      const payload = validPayload();
      payload.db[table] = [bad];
      assert.throws(
        () => validateBackupPayloadContents(payload, {}),
        (error: unknown) => error instanceof Error && error.message === `Backup archive table ${table} is invalid`,
        `${table} row ${String(bad)} must be the unified error`);
    }
    // A bad row after a good one is still caught, same error.
    const payload = validPayload();
    payload.db[table] = [...payload.db[table], null];
    assert.throws(
      () => validateBackupPayloadContents(payload, {}),
      (error: unknown) => error instanceof Error && error.message === `Backup archive table ${table} is invalid`);
  }
});

test('L3: configured-backup failure bookkeeping never masks the original error', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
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
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const settings = getDefaultBackupSettings('UTC');
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  destination.includeAttachments = false;
  settings.destinations = [destination];
  await saveBackupSettings(storage, env, settings);

  const original = new Error('original backup failure');
  const steps: string[] = [];
  let keepAliveCalls = 0;
  await assert.rejects(
    executeConfiguredBackup(
      env, storage, 'u1', 'manual', destination.id,
      async () => {
        keepAliveCalls += 1;
        // Calls 1-2 run before/at the start of the attempt; every
        // lease touch during failure bookkeeping fails.
        if (keepAliveCalls >= 3) throw new Error('cleanup lease failure');
      },
      async (event) => {
        steps.push(event.step);
        if (event.step === 'remote_run_prepare') {
          // Break the runtime-state store so the failure
          // bookkeeping runtime update fails too.
          sqlite.exec('ALTER TABLE config RENAME TO config_gone');
          throw original;
        }
        throw new Error('cleanup progress failure');
      }),
    (error: unknown) => error === original,
    'the original error object must be rethrown');
  // The failed-progress step was still attempted after the lease
  // and runtime bookkeeping failures.
  assert.deepEqual(steps, ['remote_run_prepare', 'remote_run_failed']);
});
