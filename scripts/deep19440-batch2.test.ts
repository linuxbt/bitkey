import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { zipSync } from 'fflate';
import { isEncryptedV4BackupArchive } from '../src/services/backup-archive';
import { acquireBackupMaintenanceLease } from '../src/handlers/backup';
import type { Env } from '../src/types';

// deep19440 batch 2 (backup):
// 1. Local export holds the DO maintenance/job lease for the whole
//    export (409 when busy, released on exception paths).
// 2. Manual remote-archive delete takes the same lease first.
// 3. externalDestinationId is validated against settings before the
//    daily restore quota is deducted.
// 4. Post-commit audits (settings save, remote delete, retire /
//    reset / pin add+remove) are best-effort; export/download audits
//    that gate releasing bytes stay strict.
// 5. V4 detection cannot be bypassed by a duplicate entry placed
//    before db.enc in central-directory order.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const backupHandler = read('src/handlers/backup.ts');

function handlerSlice(name: string, nextName: string): string {
  const start = backupHandler.indexOf(`export async function ${name}`);
  assert.notEqual(start, -1, name);
  const end = backupHandler.indexOf(`export async function ${nextName}`, start);
  assert.notEqual(end, -1, nextName);
  return backupHandler.slice(start, end);
}

/** Stored (method 0) ZIP with caller-controlled entry order, duplicates included. */
function storedZip(entries: Array<[string, string]>): Uint8Array {
  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const [name, body] of entries) {
    const nameBytes = encoder.encode(name);
    const bodyBytes = encoder.encode(body);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint32(18, bodyBytes.byteLength, true);
    local.setUint32(22, bodyBytes.byteLength, true);
    local.setUint16(26, nameBytes.byteLength, true);
    chunks.push(new Uint8Array(local.buffer), nameBytes, bodyBytes);

    const header = new DataView(new ArrayBuffer(46));
    header.setUint32(0, 0x02014b50, true);
    header.setUint16(4, 20, true);
    header.setUint16(6, 20, true);
    header.setUint32(20, bodyBytes.byteLength, true);
    header.setUint32(24, bodyBytes.byteLength, true);
    header.setUint16(28, nameBytes.byteLength, true);
    header.setUint32(42, offset, true);
    central.push(new Uint8Array(header.buffer), nameBytes);
    offset += 30 + nameBytes.byteLength + bodyBytes.byteLength;
  }
  const centralSize = central.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const eocd = new DataView(new ArrayBuffer(22));
  eocd.setUint32(0, 0x06054b50, true);
  eocd.setUint16(8, entries.length, true);
  eocd.setUint16(10, entries.length, true);
  eocd.setUint32(12, centralSize, true);
  eocd.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(eocd.buffer)];
  const out = new Uint8Array(all.reduce((sum, chunk) => sum + chunk.byteLength, 0));
  let at = 0;
  for (const chunk of all) { out.set(chunk, at); at += chunk.byteLength; }
  return out;
}

test('V4 detection: duplicate entry before db.enc no longer bypasses', () => {
  const manifest = JSON.stringify({ exportedAt: '2026-01-01T00:00:00.000Z' });
  // Duplicate manifest first: the guarded unzip throws on the second
  // manifest before ever reaching db.enc.
  const bypass = storedZip([
    ['manifest.json', manifest],
    ['manifest.json', manifest],
    ['db.enc', 'ciphertext'],
  ]);
  assert.equal(isEncryptedV4BackupArchive(bypass), true);
  // Duplicate after db.enc was already detected.
  assert.equal(isEncryptedV4BackupArchive(storedZip([
    ['db.enc', 'ciphertext'],
    ['manifest.json', manifest],
    ['manifest.json', manifest],
  ])), true);
  // Plain archives stay plain, duplicates or not.
  assert.equal(isEncryptedV4BackupArchive(storedZip([
    ['manifest.json', manifest],
    ['manifest.json', manifest],
    ['db.json', '{}'],
  ])), false);
  const plain = zipSync({
    'manifest.json': new TextEncoder().encode(manifest),
    'db.json': new TextEncoder().encode('{}'),
  });
  assert.equal(isEncryptedV4BackupArchive(plain), false);
  const v4 = zipSync({
    'manifest.json': new TextEncoder().encode(manifest),
    'db.enc': new TextEncoder().encode('ciphertext'),
  });
  assert.equal(isEncryptedV4BackupArchive(v4), true);
  assert.equal(isEncryptedV4BackupArchive(new Uint8Array([1, 2, 3])), false);
});

test('maintenance lease helper: acquire, busy 409, idempotent release', async () => {
  const calls: string[] = [];
  let busy = false;
  const env = {
    BACKUP_TRANSFER_RUNNER: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (url: string) => {
          calls.push(new URL(url).pathname);
          if (url.endsWith('acquire-maintenance-lease')) {
            return busy
              ? new Response('busy', { status: 409 })
              : Response.json({ token: 'lease-token' });
          }
          return Response.json({ ok: true });
        },
      }),
    },
  } as unknown as Env;

  const release = await acquireBackupMaintenanceLease(env);
  assert.ok(release);
  await release();
  await release(); // second release is a no-op
  assert.deepEqual(calls, [
    '/internal/acquire-maintenance-lease',
    '/internal/release-maintenance-lease',
  ]);

  busy = true;
  assert.equal(await acquireBackupMaintenanceLease(env), null);
});

test('local export holds the lease across build+audit, released in finally', () => {
  const slice = handlerSlice('handleAdminExportBackup', 'handleDownloadAdminBackupAttachment');
  const acquire = slice.indexOf('acquireBackupMaintenanceLease(env)');
  const stepUp = slice.indexOf('requireStepUpProof');
  const build = slice.indexOf('buildBackupArchive');
  assert.ok(acquire !== -1 && acquire < stepUp, 'lease before step-up (busy must not burn proof)');
  assert.ok(stepUp < build);
  assert.match(slice, /if \(!releaseLease\) \{[^}]*409/);
  assert.match(slice, /\} finally \{\s*await releaseLease\(\)\.catch/);
  // Export audit gates releasing bytes: stays strict.
  assert.match(slice, /await writeAuditLog\(storage, actorUser\.id, 'admin\.backup\.export'/);
  assert.doesNotMatch(slice, /writeAuditLogBestEffort\([^)]*'admin\.backup\.export'/);
});

test('manual remote delete takes the lease before step-up and delete', () => {
  const slice = handlerSlice('handleDeleteAdminRemoteBackup', 'handleRestoreAdminRemoteBackup');
  const acquire = slice.indexOf('acquireBackupMaintenanceLease(env)');
  const stepUp = slice.indexOf('requireStepUpProof');
  const del = slice.indexOf('deleteRemoteBackupFile');
  assert.ok(acquire !== -1 && acquire < stepUp && stepUp < del);
  assert.match(slice, /if \(!releaseLease\) \{[^}]*409/);
  assert.match(slice, /\} finally \{\s*await releaseLease\(\)\.catch/);
  // Already-deleted archive: audit best-effort.
  assert.match(slice, /writeAuditLogBestEffort\('Remote backup delete'/);
});

test('externalDestinationId validated before restore quota deduction', () => {
  const slice = handlerSlice('handleAdminImportBackup', 'seedDefaultBackupSettings');
  const validate = slice.indexOf('requireBackupDestination(settings, externalDestinationId)');
  const quota = slice.indexOf("enforceInstanceDailyLimit(env.DB, 'restores'");
  assert.ok(validate !== -1 && quota !== -1 && validate < quota);
  assert.match(slice.slice(0, quota), /loadBackupSettings\(/);
});

test('post-commit audits are best-effort; byte-releasing audits stay strict', () => {
  assert.match(backupHandler, /writeAuditLogBestEffort\('Backup settings update'/);
  for (const label of [
    'Backup signer key reset',
    'Backup public key retirement',
    'Trusted signer key addition',
    'Trusted signer key removal',
  ]) {
    assert.match(backupHandler, new RegExp(`writeAuditBestEffort\\('${label}'`), label);
  }
  // Strict: remote download + attachment download audits precede bytes.
  assert.match(backupHandler, /await writeAuditLog\(storage, actorUser\.id, 'admin\.backup\.remote\.download'/);
  assert.match(backupHandler, /await writeAuditLog\(new StorageService\(env\.DB, env\.ACCOUNT_ENCRYPTION_KEY\),\s*\n?\s*actorUser\.id, 'admin\.backup\.attachment\.download'/);
});
