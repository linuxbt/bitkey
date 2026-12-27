import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { backupInnerKeyGateError, backupRunPrecheckError } from '../src/handlers/backup';
import { buildBackupArchive } from '../src/services/backup-archive';
import {
  isBackupDestinationRepointed,
  loadBackupSettings,
  loadBackupSettingsSnapshot,
  normalizeBackupSettingsInput,
  saveBackupSettings,
  saveBackupSettingsCas,
} from '../src/services/backup-config';
import { listRemoteBackupEntries, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { keygen } from './bitkey-recovery';
import type { Env } from '../src/types';

// deep23040 batch C (backup):
// C1 repointing a destination id (type/target/account/path) resets
//    its runtime; credential rotation alone keeps it.
// C2 restore precheck carries hasInner; an inner-layer archive
//    with an unset/malformed BACKUP_ENCRYPTION_KEY refuses 409
//    before step-up/quota.
// C3 CLI keygen rolls back already-written files on write failure
//    (force-overwrite restores the old contents).
// C4 manual backup / local export read-only precheck before
//    step-up: active hybrid key, destination config, origin.
// C5 S3 listing dedupes during accumulation; cap counts deduped.
// C7 ZIP/NodeWarden export counts empty-id attachments as skipped;
//    server backup export skips empty-id rows into the same count.
// C8 pending-cleanup owner query failure skips cleanup that round.

const RUNTIME = {
  lastAttemptAt: '2026-12-20T00:00:00.000Z',
  lastAttemptLocalDate: '2026-12-20',
  lastSuccessAt: '2026-12-20T00:01:00.000Z',
  lastErrorAt: null,
  lastErrorMessage: null,
  lastUploadedFileName: 'bitkey_backup_old.zip',
  lastUploadedSizeBytes: 123,
  lastUploadedDestination: 'old/path',
};

function webdavRecord() {
  const record = createBackupDestinationRecord('webdav', 0, { id: 'dest-1' });
  record.destination = {
    baseUrl: 'https://dav.example.test', username: 'user', password: 'old-pass', remotePath: 'backups',
  };
  record.schedule.enabled = false;
  record.runtime = { ...RUNTIME };
  return record;
}

function normalizedWith(previous: ReturnType<typeof webdavRecord>, mutate: (record: any) => void) {
  const input = structuredClone(previous) as any;
  mutate(input);
  return normalizeBackupSettingsInput(
    { destinations: [input] }, { destinations: [structuredClone(previous)] }, 'dav.example.test,s3.example.test'
  ).destinations[0];
}

test('C1: repoint resets runtime, credential rotation keeps it', () => {
  const previous = webdavRecord();

  const rotated = normalizedWith(previous, (r) => { r.destination.password = 'new-pass'; });
  assert.equal(rotated.runtime.lastSuccessAt, RUNTIME.lastSuccessAt);
  assert.equal(isBackupDestinationRepointed(previous, rotated), false);

  const renamed = normalizedWith(previous, (r) => { r.name = 'Renamed'; });
  assert.equal(renamed.runtime.lastSuccessAt, RUNTIME.lastSuccessAt);

  for (const mutate of [
    (r: any) => { r.destination.username = 'other'; r.destination.password = 'new-pass'; },
    (r: any) => { r.destination.remotePath = 'elsewhere'; r.destination.password = 'new-pass'; },
    (r: any) => {
      r.destination.baseUrl = 'https://dav.example.test/other';
      r.destination.password = 'new-pass';
    },
    (r: any) => {
      r.type = 's3';
      r.destination = {
        endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path-style',
        region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: 'bitkey',
      };
    },
  ]) {
    const next = normalizedWith(previous, mutate);
    assert.equal(next.runtime.lastAttemptAt, null);
    assert.equal(next.runtime.lastSuccessAt, null);
    assert.equal(next.runtime.lastUploadedFileName, null);
    assert.equal(isBackupDestinationRepointed(previous, next), true);
  }
});

async function fixture(ctx: test.TestContext, registerKey = true) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  let failOwnerQuery = false;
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
        async all() {
          if (failOwnerQuery && sql.indexOf('SELECT DISTINCT c.user_id') === 0) {
            throw new Error('owner query failed');
          }
          return { success: true, results: sqlite.prepare(sql).all(...values) };
        },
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
    JWT_SECRET: 'x'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('23040c-account-key').digest().toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_ALLOWED_HOSTS: 'dav.example.test,s3.example.test',
  } as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  if (registerKey) {
    const pair = await generateHybridKeyPair();
    await registerBackupPublicKey(
      env,
      (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
      'u1'
    );
  }
  return {
    sqlite, env,
    setFailOwnerQuery(value: boolean) { failOwnerQuery = value; },
  };
}

test('C1: CAS save persists the runtime reset only for repointed ids', async (ctx) => {
  const { env } = await fixture(ctx, false);
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const previous = webdavRecord();
  await saveBackupSettings(storage, env, { destinations: [previous] });

  // Rotation: runtime survives the CAS save.
  let snapshot = await loadBackupSettingsSnapshot(storage, env, 'UTC');
  const rotated = normalizedWith(snapshot.settings.destinations[0] as any,
    (r) => { r.destination.password = 'new-pass'; });
  await saveBackupSettingsCas(storage, env, { destinations: [rotated] }, snapshot.raw, []);
  let loaded = await loadBackupSettings(storage, env, 'UTC');
  assert.equal(loaded.destinations[0].runtime.lastSuccessAt, RUNTIME.lastSuccessAt);

  // Repoint: stored runtime entry is dropped.
  snapshot = await loadBackupSettingsSnapshot(storage, env, 'UTC');
  const repointed = normalizedWith(snapshot.settings.destinations[0] as any,
    (r) => { r.destination.remotePath = 'elsewhere'; r.destination.password = 'new-pass'; });
  await saveBackupSettingsCas(storage, env, { destinations: [repointed] }, snapshot.raw, ['dest-1']);
  loaded = await loadBackupSettings(storage, env, 'UTC');
  assert.equal(loaded.destinations[0].runtime.lastSuccessAt, null);
  assert.equal(loaded.destinations[0].runtime.lastUploadedFileName, null);
});

test('C2: inner-key gate names the key error before step-up/quota', () => {
  const base = {
    JWT_SECRET: 'x'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('23040c-account-key').digest().toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  assert.equal(backupInnerKeyGateError(base, false), null);
  assert.match(backupInnerKeyGateError(base, true) || '', /BACKUP_ENCRYPTION_KEY/);
  assert.match(
    backupInnerKeyGateError({ ...base, BACKUP_ENCRYPTION_KEY: 'not-a-key' } as Env, true) || '',
    /BACKUP_ENCRYPTION_KEY/);
  assert.equal(
    backupInnerKeyGateError(
      { ...base, BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') } as Env, true),
    null);

  const handler = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const restore = handler.slice(handler.indexOf('export async function handleRestoreAdminRemoteBackup'));
  const gate = restore.indexOf('backupInnerKeyGateError(env, signaturePrecheck.hasInner)');
  assert.ok(gate > 0 && gate < restore.indexOf('requireStepUpProof('),
    'remote restore inner-key gate runs before step-up');
  assert.ok(gate < restore.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'"),
    'remote restore inner-key gate runs before quota');
  const localImport = handler.slice(handler.indexOf('export async function handleAdminImportBackup'));
  const importGate = localImport.indexOf('backupInnerKeyGateError(env, signaturePrecheck.hasInner)');
  assert.ok(importGate > 0
    && importGate < localImport.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'"),
    'local import inner-key gate runs before quota');
});

test('C3: keygen write failure rolls back already-written files', async (ctx) => {
  const dir = mkdtempSync(join(tmpdir(), 'bitkey-keygen-rollback-'));
  ctx.after(() => rmSync(dir, { recursive: true, force: true }));
  const outside = join(dir, 'outside.txt');
  writeFileSync(outside, 'outside-original');
  writeFileSync(join(dir, 'backup-public.json'), 'old-public');
  writeFileSync(join(dir, 'backup-private.bitkey'), 'old-private', { mode: 0o600 });
  symlinkSync(outside, join(dir, 'fingerprint.txt'));

  await assert.rejects(
    keygen({ outDir: dir, passphrase: 'Correct Horse Battery Staple 2026!', forceOverwrite: true }),
    /symlinked/);
  // Public was written first, then rolled back to the old contents;
  // private was never reached; the symlink target is untouched.
  assert.equal(readFileSync(join(dir, 'backup-public.json'), 'utf8'), 'old-public');
  assert.equal(readFileSync(join(dir, 'backup-private.bitkey'), 'utf8'), 'old-private');
  assert.equal(readFileSync(outside, 'utf8'), 'outside-original');
});

test('C3: keygen rollback deletes newly created files when there was no old set', async (ctx) => {
  const dir = mkdtempSync(join(tmpdir(), 'bitkey-keygen-rollback-new-'));
  ctx.after(() => rmSync(dir, { recursive: true, force: true }));
  const outside = join(dir, 'outside.txt');
  writeFileSync(outside, 'outside-original');
  symlinkSync(outside, join(dir, 'fingerprint.txt'));

  await assert.rejects(
    keygen({ outDir: dir, passphrase: 'Correct Horse Battery Staple 2026!', forceOverwrite: true }),
    /symlinked/);
  assert.equal(existsSync(join(dir, 'backup-public.json')), false);
  assert.equal(existsSync(join(dir, 'backup-private.bitkey')), false);
  assert.equal(readFileSync(outside, 'utf8'), 'outside-original');
});

test('C4: run precheck catches missing key, incomplete config, disallowed origin', async (ctx) => {
  const noKey = await fixture(ctx, false);
  assert.match(await backupRunPrecheckError(noKey.env, null) || '', /No active backup public key/);
  assert.match(
    await backupRunPrecheckError(noKey.env, webdavRecord()) || '', /No active backup public key/);

  const { env } = await fixture(ctx);
  assert.equal(await backupRunPrecheckError(env, null), null);
  assert.equal(await backupRunPrecheckError(env, webdavRecord()), null);

  const incomplete = webdavRecord();
  (incomplete.destination as any).password = '';
  assert.match(await backupRunPrecheckError(env, incomplete) || '', /WebDAV password is required/);

  const disallowed = webdavRecord();
  (disallowed.destination as any).baseUrl = 'https://other.example.test';
  assert.match(await backupRunPrecheckError(env, disallowed) || '', /BACKUP_ALLOWED_HOSTS/);

  const handler = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const manual = handler.slice(handler.indexOf('export async function handleRunAdminConfiguredBackup'));
  const manualPrecheck = manual.indexOf('backupRunPrecheckError(env, precheckDestination)');
  assert.ok(manualPrecheck > 0 && manualPrecheck < manual.indexOf('requireStepUpProof('),
    'manual backup precheck runs before step-up');
  const localExport = handler.slice(handler.indexOf('export async function handleAdminExportBackup'));
  const exportPrecheck = localExport.indexOf('backupRunPrecheckError(env, null)');
  assert.ok(exportPrecheck > 0 && exportPrecheck < localExport.indexOf('requireStepUpProof('),
    'local export precheck runs before step-up');
});

test('C5: S3 listing dedupes during accumulation and caps the deduped size', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const record = createBackupDestinationRecord('s3', 0, { id: 's3-1' });
  record.destination = {
    endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path-style',
    region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: '',
  } as any;
  const page = (entries: string, token: string) =>
    '<?xml version="1.0" encoding="UTF-8"?>' +
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
    `<Name>backup</Name><IsTruncated>${token ? 'true' : 'false'}</IsTruncated>` +
    entries +
    (token ? `<NextContinuationToken>${token}</NextContinuationToken>` : '') +
    '</ListBucketResult>';
  const contents = (key: string, size: number) =>
    `<Contents><Key>${key}</Key><Size>${size}</Size></Contents>`;

  // 6000 unique entries repeated on the second page: 12000 raw
  // entries (over the 10000 cap) but 6000 deduped.
  const entries = Array.from({ length: 6000 }, (_, i) => contents(`file-${i}.zip`, 3)).join('');
  let pages: string[] = [page(entries, 'token-1'), page(entries, '')];
  ctx.mock.method(globalThis, 'fetch', async () => new Response(pages.shift() || page('', '')));
  const listed = await listRemoteBackupEntries(record, '', 's3.example.test');
  assert.equal(listed.items.length, 6000);

  // Last occurrence wins for a repeated key.
  pages = [page(contents('a.zip', 3), 'token-1'), page(contents('a.zip', 9), '')];
  const relisted = await listRemoteBackupEntries(record, '', 's3.example.test');
  assert.equal(relisted.items.length, 1);
  assert.equal(relisted.items[0].size, 9);
});

test('C7: empty-id attachments count as skipped in ZIP/NodeWarden and server export', async (ctx) => {
  const hook = readFileSync(
    new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(hook, /if \(!cipherId\) \{\s*skippedInvalidAttachments \+= attachments\.length;/);
  assert.match(hook, /if \(!attachmentId\) \{\s*skippedInvalidAttachments \+= 1;/);

  const { sqlite, env } = await fixture(ctx);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO ciphers (id,user_id,type,name,data,created_at,updated_at)
     VALUES ('c1','u1',1,'item','{}',?,?)`).run(now, now);
  sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,upload_pending)
     VALUES ('','c1','empty.bin',3,'3 B',0)`).run();
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: true });
  assert.equal(archive.manifest.skippedInvalidAttachments, 1); // empty id counts invalid, not pending
  assert.equal(archive.manifest.skippedPendingAttachments, 0);
  assert.equal(archive.manifest.tableCounts.attachments, 0);
});

test('C8: owner query failure skips pending cleanup that round', async (ctx) => {
  const { sqlite, env, setFailOwnerQuery } = await fixture(ctx);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO ciphers (id,user_id,type,name,data,created_at,updated_at)
     VALUES ('c1','u1',1,'item','{}',?,?)`).run(now, now);
  sqlite.prepare(
    `INSERT INTO attachments (id,cipher_id,file_name,size,size_name,upload_pending,upload_pending_since)
     VALUES ('a1','c1','pending.bin',3,'3 B',1,?)`).run(Date.now() - 3 * 60 * 60 * 1000);
  const count = () => Number(
    (sqlite.prepare('SELECT COUNT(*) AS n FROM attachments').get() as any).n);

  setFailOwnerQuery(true);
  const skippedRound = await buildBackupArchive(env, new Date(), { includeAttachments: true });
  assert.equal(count(), 1, 'expired pending row survives the failed-owner-query round');
  assert.equal(skippedRound.manifest.skippedPendingAttachments, 1);

  setFailOwnerQuery(false);
  await buildBackupArchive(env, new Date(), { includeAttachments: true });
  assert.equal(count(), 0, 'next round cleans the expired pending row up');
});
