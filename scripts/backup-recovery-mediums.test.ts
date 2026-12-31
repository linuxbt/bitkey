import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  inspectBackupArchiveFileNameChecksum,
  isEncryptedV4BackupArchive,
} from '../src/services/backup-archive';
import { hasBackupSlotBetween, isBackupDueNow } from '../src/services/backup-config';
import { pruneRemoteBackupArchives, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import {
  getActiveBackupPublicKey,
  registerBackupPublicKey,
  retireBackupPublicKey,
} from '../src/services/backup-v4';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import {
  generateBackupRecoveryKey,
  verifyBackupRecoveryFile,
} from '../webapp/src/lib/backup-recovery';
import type { Env } from '../src/types';

// Regression tests for the recovery-key / backup-protocol Medium group:
// 1. an existing (e.g. CLI-generated) recovery file can be imported in the
//    Web Vault: verifyBackupRecoveryFile is wired into the panel and the
//    derived public key registers;
// 2. the "downloaded" gate is a read-back verification of the re-selected
//    file, and PoP answers from that file, not in-memory material;
// 3. retirement is reversible (reactivate an unsuperseded retired key) and
//    the panel surfaces disabledScheduleCount;
// 4. V4 remote archives are detected before step-up/quota are consumed;
// 5. intervals over 24h keep their meaning instead of becoming daily;
// 6. prune batches with lease renewal and reports partial failures.

const PASSPHRASE = 'Correct-Horse-Battery-Staple-42';

async function fixture(ctx: test.TestContext) {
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
    JWT_SECRET: 'test-jwt-secret',
    ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join(''),
  } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('admin','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  return { sqlite, env };
}

async function publicKeyJson() {
  const pair = await generateHybridKeyPair();
  return (await exportPublicKey({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  })).json;
}

test('1. existing recovery file verifies locally and its public key registers', async (ctx) => {
  const f = await fixture(ctx);
  // Same material shape the CLI keygen writes to backup-private.bitkey.
  const material = await generateBackupRecoveryKey(PASSPHRASE);
  const verified = await verifyBackupRecoveryFile(material.recoveryFileJson, PASSPHRASE);
  assert.equal(verified.keyId, material.keyId);
  assert.equal(verified.publicKeyJson, material.publicKeyJson);
  await assert.rejects(
    verifyBackupRecoveryFile(material.recoveryFileJson, 'Wrong-Passphrase-Entirely-42'),
    /authentication failed|wrong passphrase/i
  );
  const registered = await registerBackupPublicKey(f.env, verified.publicKeyJson, 'admin');
  assert.equal(registered.keyId, material.keyId);
  assert.equal(registered.reactivated, false);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, material.keyId);
});

test('2+3. panel gates registration on read-back and surfaces disabled schedules', () => {
  const panel = readFileSync(
    new URL('../webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx', import.meta.url),
    'utf8'
  );
  // Import-existing flow is wired to the previously dead verifier.
  assert.match(panel, /verifyBackupRecoveryFile\(importFile\.text, importPassphrase\)/);
  assert.match(panel, /recoveryFileJson: importFile\.text/);
  // Read-back: PoP answers from the re-selected file, never the
  // in-memory generated material, and registration requires verification.
  assert.match(panel, /verifyBackupRecoveryFile\(readBackFile\.text, registerPassphrase\)/);
  assert.match(panel, /recoveryFileJson: readBackFile\.text/);
  assert.doesNotMatch(panel, /recoveryFileJson: material\.recoveryFileJson/);
  assert.match(panel, /!readBackVerified \|\| !registerPassphrase\) return/);
  // A read-back file for a different key is rejected.
  assert.match(panel, /verified\.keyId !== materialKeyId/);
  // Retirement result is displayed with its disabled-schedule count.
  assert.match(panel, /disabledScheduleCount: response\.disabledScheduleCount/);
  assert.match(panel, /txt_backup_recovery_key_retired_notice/);
});

test('3. retired key reactivates until superseded, then stays retired', async (ctx) => {
  const f = await fixture(ctx);
  const first = await publicKeyJson();
  const second = await publicKeyJson();

  const registered = await registerBackupPublicKey(f.env, first, 'admin');
  await retireBackupPublicKey(f.env, registered.keyId, 'admin');
  assert.equal(await getActiveBackupPublicKey(f.env), null);

  // Reversible: re-registering the same key reactivates it.
  const reactivated = await registerBackupPublicKey(f.env, first, 'admin');
  assert.equal(reactivated.reactivated, true);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, registered.keyId);

  // Rotation: retire, register a successor, retire the successor. The
  // first key has been superseded and must not come back.
  await retireBackupPublicKey(f.env, registered.keyId, 'admin');
  const successor = await registerBackupPublicKey(f.env, second, 'admin');
  await assert.rejects(
    registerBackupPublicKey(f.env, first, 'admin'),
    /active backup key already exists/i
  );
  await retireBackupPublicKey(f.env, successor.keyId, 'admin');
  await assert.rejects(
    registerBackupPublicKey(f.env, first, 'admin'),
    /superseded/i
  );
  // The successor itself is still reactivatable.
  const successorBack = await registerBackupPublicKey(f.env, second, 'admin');
  assert.equal(successorBack.reactivated, true);
});

test('4. V4 archives are detected at inspect time and before step-up/quota', async () => {
  const manifest = new TextEncoder().encode(JSON.stringify({
    formatVersion: 1,
    exportedAt: '2026-12-20T03:00:00.000Z',
  }));
  const v4 = zipSync({
    'manifest.json': manifest,
    'db.enc': new Uint8Array([1, 2, 3, 4]),
  });
  const plain = zipSync({
    'manifest.json': manifest,
    'db.json': new TextEncoder().encode('{}'),
  });
  assert.equal(isEncryptedV4BackupArchive(v4), true);
  assert.equal(isEncryptedV4BackupArchive(plain), false);
  const inspected = await inspectBackupArchiveFileNameChecksum(v4, 'bitkey_backup_20261220_030000_abc12.zip');
  assert.equal(inspected.encryptedV4, true);
  assert.equal(inspected.serverRestorable, false);
  const inspectedPlain = await inspectBackupArchiveFileNameChecksum(plain, 'bitkey_backup_20261220_030000_abc12.zip');
  assert.equal(inspectedPlain.encryptedV4, false);
  assert.equal(inspectedPlain.serverRestorable, true);

  // Handler ordering: V4 rejection precedes step-up consumption and the
  // daily restore budget; the client inspect call stops the flow too.
  const handler = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const restore = handler.slice(handler.indexOf('export async function handleRestoreAdminRemoteBackup'));
  const v4Check = restore.indexOf('isEncryptedV4BackupArchive(remoteFile.bytes)');
  const stepUp = restore.indexOf('requireStepUpProof(');
  const quota = restore.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'");
  assert.ok(v4Check >= 0 && stepUp > v4Check && quota > stepUp,
    'V4 check must run before step-up and quota');
  const api = readFileSync(new URL('../webapp/src/lib/api/backup.ts', import.meta.url), 'utf8');
  assert.match(api, /if \(body\.integrity\.encryptedV4\)/);
});

test('5. intervals over 24h keep their meaning', () => {
  const destination = (runtime: Record<string, unknown>, intervalHours: number) => ({
    id: 'dest',
    schedule: { enabled: true, intervalHours, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    runtime: {
      lastAttemptAt: null, lastAttemptLocalDate: null, lastSuccessAt: null,
      lastErrorAt: null, lastErrorMessage: null, lastUploadedFileName: null,
      lastUploadedSizeBytes: null, lastUploadedDestination: null,
      ...runtime,
    },
  }) as any;

  // 48h grid (anchor 2024-01-01 03:00 UTC): slots Dec 20 and Dec 22.
  const every48 = destination({ lastSuccessAt: '2026-12-20T03:01:00.000Z' }, 48);
  assert.equal(isBackupDueNow(every48, new Date('2026-12-21T03:02:00Z')), false,
    'a 48h schedule that ran yesterday is not due today');
  assert.equal(isBackupDueNow(every48, new Date('2026-12-22T03:01:00Z')), true);
  assert.equal(
    hasBackupSlotBetween(every48, new Date('2026-12-21T00:00:00Z'), new Date('2026-12-22T02:00:00Z')),
    false
  );
  assert.equal(
    hasBackupSlotBetween(every48, new Date('2026-12-21T00:00:00Z'), new Date('2026-12-22T04:00:00Z')),
    true
  );

  // 99h grid: slots Dec 21 00:00 and Dec 25 03:00 UTC.
  const every99 = destination({ lastSuccessAt: '2026-12-21T00:01:00.000Z' }, 99);
  assert.equal(isBackupDueNow(every99, new Date('2026-12-24T03:02:00Z')), false);
  assert.equal(isBackupDueNow(every99, new Date('2026-12-25T03:01:00Z')), true);

  // No attempt yet: due immediately, as with daily schedules.
  assert.equal(isBackupDueNow(destination({}, 48), new Date('2026-12-21T12:00:00Z')), true);
  // 24h semantics unchanged.
  const daily = destination({ lastSuccessAt: '2026-12-20T03:01:00.000Z' }, 24);
  assert.equal(isBackupDueNow(daily, new Date('2026-12-21T03:02:00Z')), true);
});

test('6. prune batches with lease renewal and reports partial failures', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));

  const entry = (href: string, isDirectory: boolean, modified = 'Mon, 21 Dec 2026 03:00:00 GMT') =>
    `<response><href>${href}</href><propstat><prop>`
    + `<resourcetype>${isDirectory ? '<collection/>' : ''}</resourcetype>`
    + `<getcontentlength>10</getcontentlength><getlastmodified>${modified}</getlastmodified>`
    + `</prop></propstat></response>`;
  const listings: Record<string, string> = {
    '/': [
      entry('/bitkey_backup_20261221_030000_abc12.zip', false, 'Mon, 21 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261220_030000_def34.zip', false, 'Sun, 20 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261219_030000_98765.zip', false, 'Sat, 19 Dec 2026 03:00:00 GMT'),
      entry('/bitkey_backup_20261218_030000_anc00.zip', false, 'Fri, 18 Dec 2026 03:00:00 GMT'),
      entry('/attachments/', true),
    ].join(''),
    '/attachments': [
      entry('/attachments/c1/', true),
      entry('/attachments/c2/', true),
      entry('/attachments/c3/', true),
    ].join(''),
    '/attachments/c1': [
      entry('/attachments/c1/a1', false),
      entry('/attachments/c1/a-orphan', false),
      entry('/attachments/c1/a-stuck', false),
    ].join(''),
    '/attachments/c2': [
      entry('/attachments/c2/a2', false),
    ].join(''),
    // c3 listing fails outright (500 below).
  };
  const deleted: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const pathname = decodeURIComponent(new URL(String(input)).pathname);
    if (init.method === 'PROPFIND') {
      if (pathname.replace(/\/$/, '') === '/attachments/c3') {
        return new Response(null, { status: 500 });
      }
      const body = listings[pathname.replace(/\/$/, '') || '/'];
      if (body === undefined) return new Response(null, { status: 404 });
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${body}</multistatus>`, { status: 207 });
    }
    if (init.method === 'HEAD') {
      // deep4320 stat recheck: deleted objects read as gone.
      return new Response(null, { status: deleted.includes(pathname.slice(1)) ? 404 : 200 });
    }
    if (init.method === 'DELETE') {
      // One excess archive and one orphan blob refuse to delete.
      if (pathname.endsWith('98765.zip') || pathname.endsWith('/a-stuck')) {
        return new Response(null, { status: 500 });
      }
      deleted.push(pathname.slice(1));
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  });

  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  let keepAliveCalls = 0;
  let outcome: any = null;
  const pruned = await pruneRemoteBackupArchives(
    record, 1, 'backup.example.test', 'bitkey_backup_20261221_030000_abc12.zip',
    {
      archiveAttachmentRefs: new Map([
        ['bitkey_backup_20261221_030000_abc12.zip', ['c1/a1']],
        ['bitkey_backup_20261220_030000_def34.zip', ['c2/a2']],
        ['bitkey_backup_20261219_030000_98765.zip', ['c1/a-orphan']],
        // Grandfather anchor (oldest): retained on top of retention 1.
        ['bitkey_backup_20261218_030000_anc00.zip', ['c1/a1']],
      ]),
      keepAlive: async () => { keepAliveCalls += 1; },
      attachmentScanBatchSize: 1,
      onPruned: async (result) => { outcome = result; },
    }
  );

  // Only the archive that actually deleted counts as pruned; the failed
  // excess archive stays retained (so its blobs are not orphaned).
  assert.equal(pruned, 1);
  assert.deepEqual(outcome.prunedArchiveNames, ['bitkey_backup_20261220_030000_def34.zip']);
  assert.deepEqual(outcome.failedArchiveNames, ['bitkey_backup_20261219_030000_98765.zip']);
  assert.match(outcome.archivePruneError, /1 excess backup archive\(s\) could not be deleted/);
  assert.ok(outcome.retainedArchiveNames.includes('bitkey_backup_20261219_030000_98765.zip'));

  // Blob scan continued past failures: c2/a2 was orphaned by the pruned
  // archive and deleted; c1/a-orphan is still referenced by the retained
  // (failed-delete) archive; a-stuck and the c3 listing failed and are
  // counted, not silently reported as success.
  assert.deepEqual(outcome.deletedAttachmentBlobNames, ['c2/a2']);
  assert.equal(outcome.attachmentPruneFailedCount, 2);
  assert.match(outcome.attachmentPruneError, /2 attachment blob cleanup operation\(s\) failed/);
  assert.ok(!deleted.includes('attachments/c1/a-orphan'));
  assert.ok(!deleted.includes('attachments/c1/a1'));

  // Lease renewed between batches (3 cipher dirs, batch size 1, plus
  // archive deletes and the final renewal).
  assert.ok(keepAliveCalls >= 4, `expected batched keepAlive calls, got ${keepAliveCalls}`);
});
