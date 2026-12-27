import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import {
  acquireBackupMaintenanceLease,
  type MaintenanceLeaseHandle,
} from '../src/handlers/backup';
import { runScheduledWorkChain } from '../src/index';
import type { Env } from '../src/types';

// deep20640 batch 1 (server auth + backup):
// 1. Admin fresh-actor re-read and the login remember-token guard are
//    primary-anchored (a lagging replica must not defeat them).
// 2. Backup public-key registration audit is best-effort (the
//    registration already committed).
// 3. Maintenance-lease heartbeat failures are recorded on the handle;
//    assertLeaseHeld() aborts manual remote delete, local export byte
//    release, and the remaining scheduled purge groups.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const adminHandler = read('src/handlers/admin.ts');
const identityHandler = read('src/handlers/identity.ts');
const backupHandler = read('src/handlers/backup.ts');
const indexSource = read('src/index.ts');

function slice(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, startMarker);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, endMarker);
  return source.slice(start, end);
}

test('admin fresh-actor re-read is primary-anchored', () => {
  assert.match(
    adminHandler,
    /const freshActor = await storage\.getUserById\(actorUser\.id, \{ primaryConsistent: true \}\);/);
});

test('remember-token guard reads user+device from the primary', () => {
  assert.match(
    identityHandler,
    /import \{ StorageService, primaryConsistentDb \} from '\.\.\/services\/storage';/);
  const guard = slice(
    identityHandler,
    'if (rememberTokenPending && deviceSession) {',
    'if (deviceSession) {');
  assert.match(
    guard,
    /const primaryStorage = new StorageService\(\s*primaryConsistentDb\(env\.DB\), env\.ACCOUNT_ENCRYPTION_KEY\);/);
  assert.match(guard, /primaryStorage\.getUserById\(user\.id\)/);
  assert.match(guard, /primaryStorage\.getDevice\(user\.id, deviceSession\.identifier\)/);
  assert.doesNotMatch(guard, /(?<!primary)storage\.get(UserById|Device)\(/);
});

test('backup public-key registration audit is best-effort', () => {
  const register = slice(
    backupHandler,
    'const result = await registerBackupPublicKey(env, publicKeyJson, actorUser.id);',
    'return attachRotatedRecoveryCode(\n      jsonResponse({ object: \'backup-public-key\'');
  assert.match(
    register,
    /await writeAuditBestEffort\('Backup public key registration', \(\) => writeAuditEvent\(/);
  assert.match(register, /action: 'backup_public_key_registered'/);
});

test('lease checkpoints: delete before removal, export before bytes', () => {
  const del = slice(
    backupHandler,
    'export async function handleDeleteAdminRemoteBackup',
    'export async function handleRestoreAdminRemoteBackup');
  const delAssert = del.indexOf('releaseLease.assertLeaseHeld();');
  assert.ok(delAssert !== -1 && delAssert < del.indexOf('deleteRemoteBackupFile('),
    'assert before the remote delete');

  const exp = slice(
    backupHandler,
    'export async function handleAdminExportBackup',
    'export async function handleDownloadAdminBackupAttachment');
  const expAssert = exp.indexOf('releaseLease.assertLeaseHeld();');
  assert.ok(expAssert !== -1 && expAssert < exp.indexOf('new Response(archive.bytes'),
    'assert before releasing export bytes');
  assert.match(exp.slice(expAssert), /errorResponse\([^)]*409\)/s,
    'lost lease withholds bytes with a 409, not a 500');
});

test('both heartbeat sites record loss instead of swallowing it', () => {
  for (const [name, source] of [['backup', backupHandler], ['index', indexSource]] as const) {
    assert.match(source, /let leaseLost = false;/, name);
    assert.match(source, /let heartbeatSeq = 0;/, name);
    assert.match(source, /const seq = \+\+heartbeatSeq;/, name);
    assert.match(source, /if \(seq === heartbeatSeq\) leaseLost = !touchResponse\.ok;/, name);
    assert.match(source, /\.catch\(\(\) => \{ if \(seq === heartbeatSeq\) leaseLost = true; \}\);/, name);
    assert.match(source, /release\.assertLeaseHeld = \(\) => \{/, name);
    assert.doesNotMatch(
      source,
      /touch-maintenance-lease'[\s\S]{0,300}?\.catch\(\(\) => undefined\)/,
      `${name}: heartbeat failure no longer swallowed`);
  }
});

function leaseEnv(touch: () => Promise<Response>): Env {
  return {
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (url: string) => {
          if (url.endsWith('acquire-maintenance-lease')) {
            return Response.json({ token: 'lease-token' });
          }
          if (url.endsWith('touch-maintenance-lease')) return touch();
          return Response.json({ ok: true });
        },
      }),
    },
  } as unknown as Env;
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

test('heartbeat 409 marks the lease lost; assertLeaseHeld throws', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const lease = await acquireBackupMaintenanceLease(
    leaseEnv(async () => new Response('lost', { status: 409 })));
  assert.ok(lease);
  lease.assertLeaseHeld(); // held until a heartbeat discovers the loss
  t.mock.timers.tick(30_000);
  await flush();
  assert.throws(() => lease.assertLeaseHeld(), /Maintenance lease lost/);
  await lease();
});

test('heartbeat transport failure marks the lease lost', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const lease = await acquireBackupMaintenanceLease(
    leaseEnv(async () => { throw new Error('DO unreachable'); }));
  assert.ok(lease);
  t.mock.timers.tick(30_000);
  await flush();
  assert.throws(() => lease.assertLeaseHeld(), /Maintenance lease lost/);
  await lease();
});

test('healthy heartbeat keeps the lease held', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const lease = await acquireBackupMaintenanceLease(
    leaseEnv(async () => Response.json({ ok: true })));
  assert.ok(lease);
  t.mock.timers.tick(90_000);
  await flush();
  lease.assertLeaseHeld(); // must not throw
  await lease();
});

function stubHandle(assertLeaseHeld: () => void, onRelease: () => void): MaintenanceLeaseHandle {
  const release = (async () => { onRelease(); }) as MaintenanceLeaseHandle;
  release.assertLeaseHeld = assertLeaseHeld;
  return release;
}

test('purge groups: lease lost between groups aborts the rest', async () => {
  const ran: string[] = [];
  let checks = 0;
  let released = false;
  await runScheduledWorkChain({
    backup: async () => undefined,
    purges: [
      ['one', async () => { ran.push('one'); }],
      ['two', async () => { ran.push('two'); }],
      ['three', async () => { ran.push('three'); }],
    ],
    acquirePurgeLease: async () => stubHandle(
      () => {
        checks += 1;
        if (checks > 1) throw new Error('Maintenance lease lost');
      },
      () => { released = true; }),
  });
  assert.deepEqual(ran, ['one'], 'groups after the lost check never run');
  assert.equal(released, true, 'lease still released');
});

test('purge groups: one group failing does not block the rest', async () => {
  const ran: string[] = [];
  await runScheduledWorkChain({
    backup: async () => undefined,
    purges: [
      ['one', async () => { throw new Error('boom'); }],
      ['two', async () => { ran.push('two'); }],
    ],
    acquirePurgeLease: async () => stubHandle(() => undefined, () => undefined),
  });
  assert.deepEqual(ran, ['two']);
});
