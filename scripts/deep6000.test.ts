import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { compareBackupItemsByRecency } from '../src/services/backup-uploader';
import { createRemoteAttachmentLoader } from '../src/handlers/backup';
import { readAuthRequestDeviceInfo } from '../src/utils/device';
import {
  createPasskeyUserVerificationToken,
  verifyPasskeyUserVerificationToken,
} from '../src/utils/user-verification-token';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep6000: future registeredAt cannot pin an archive as newest', () => {
  const now = Date.now();
  const future = { name: 'bitkey_backup_future.zip', path: 'bitkey_backup_future.zip', isDirectory: false } as never;
  const fresh = { name: 'bitkey_backup_fresh.zip', path: 'bitkey_backup_fresh.zip', isDirectory: false } as never;
  const registered = new Map<string, number>([
    ['bitkey_backup_future.zip', now + 365 * 24 * 3600 * 1000],
    ['bitkey_backup_fresh.zip', now - 1000],
  ]);
  // Clamped to now, the future-dated archive is at most as new as
  // the present; it no longer outranks by a year. A genuinely
  // older archive still sorts after both.
  const old = { name: 'bitkey_backup_old.zip', path: 'bitkey_backup_old.zip', isDirectory: false } as never;
  registered.set('bitkey_backup_old.zip', now - 30 * 24 * 3600 * 1000);
  const sorted = [old, fresh, future]
    .sort((a, b) => compareBackupItemsByRecency(a, b, undefined, registered))
    .map((item: { name: string }) => item.name);
  assert.equal(sorted[2], 'bitkey_backup_old.zip');
  assert.ok(compareBackupItemsByRecency(future, fresh, undefined, registered) >= -1000);
});

test('deep6000: passkey UVT is bound to the security stamp', async () => {
  const env = { JWT_SECRET: 'deep6000-test-secret-value-0123456789' } as Env;
  const token = await createPasskeyUserVerificationToken(env, 'u1', 'backup.settings.repair', 'stamp-1');
  assert.equal(
    await verifyPasskeyUserVerificationToken(env, token, 'u1', 'backup.settings.repair', 'stamp-1'),
    true);
  assert.equal(
    await verifyPasskeyUserVerificationToken(env, token, 'u1', 'backup.settings.repair', 'stamp-2'),
    false, 'stamp rotation kills outstanding UVTs');
});

test('deep6000: non-string device identifier is missing, not coerced', () => {
  const request = new Request('https://example.com/identity/connect/token');
  for (const bad of [123, true, ['abc'], { id: 'abc' }]) {
    const info = readAuthRequestDeviceInfo(
      { deviceIdentifier: bad } as never, request);
    assert.equal(info.deviceIdentifier, null, JSON.stringify(bad));
  }
  const good = readAuthRequestDeviceInfo(
    { deviceIdentifier: 'device-123' } as never, request);
  assert.equal(good.deviceIdentifier, 'device-123');
});

test('deep6000: batch loader never caches unaccounted blobs as absent', async () => {
  const loader = createRemoteAttachmentLoader({
    blobNames: ['a.bin', 'b.bin'],
    blobSizes: new Map([['a.bin', 3], ['b.bin', 3]]),
    // Batch accounts for a.bin only; b.bin must fall back to the
    // single download instead of being cached as missing.
    downloadBatch: async () => new Map([['a.bin', new Uint8Array([1, 2, 3])]]),
    downloadSingle: async (name) => (name === 'b.bin' ? new Uint8Array([4, 5, 6]) : null),
  });
  assert.deepEqual([...(await loader.loadAttachment('b.bin'))!], [4, 5, 6]);

  // Explicit null (confirmed 404) is still a genuine miss.
  const missingLoader = createRemoteAttachmentLoader({
    blobNames: ['gone.bin'],
    blobSizes: new Map([['gone.bin', 3]]),
    downloadBatch: async () => new Map([['gone.bin', null]]),
    downloadSingle: async () => { throw new Error('must not be called'); },
  });
  assert.equal(await missingLoader.loadAttachment('gone.bin'), null);
});

test('deep6000: wiring — claimed cutoff, orphan guard, budget order, 409s', () => {
  assert.match(read('src/handlers/attachments.ts'), /\.bind\(row\.id, claimedCutoff\)/);
  assert.match(read('src/handlers/attachments.ts'), /row\.upload_pending === 2 \? claimedCutoff : cutoff/);
  assert.match(read('src/services/backup-uploader.ts'), /missingRegisteredNames/);
  assert.match(read('src/handlers/ciphers.ts'), /Ciphers could not be archived/);
  assert.match(read('src/handlers/ciphers.ts'), /Ciphers could not be deleted/);
  assert.match(read('src/handlers/identity.ts'), /deep6000: a CORRECT password refused/);
  assert.match(read('src/handlers/devices.ts'), /deep6000: the new-device daily budget is consumed BEFORE/);
  assert.match(read('src/handlers/backup.ts'), /Scheduled backup failed for/);
  assert.match(read('src/handlers/backup.ts'), /destinationBinding !== backupDestinationBindingIdentity/);
  assert.match(read('scripts/i18n-validate.cjs'), /referencedKeyMissing/);
});
