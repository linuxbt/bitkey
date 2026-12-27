import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { handleCreateCipher } from '../src/handlers/ciphers';
import { handleCreateFileSendV2, handleCreateSend } from '../src/handlers/sends-private';
import { sanitizeSendData } from '../src/handlers/sends-shared';
import { listRemoteBackupEntries, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { mapDeviceRow } from '../src/services/storage-device-repo';
import { isNonPublicHost } from '../src/utils/yubico-otp';
import { BACKUP_SIGNATURE_SCHEME } from '../src/crypto/backup-signing';
import { assertPlaintextRestoreSignature } from './bitkey-recovery';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const future = () => new Date(Date.now() + 86_400_000).toISOString();
const req = (body: unknown) => new Request('https://vault.example.test/api/x', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});
const noDbEnv = { DB: {} } as never; // primaryConsistentDb anchors before validation

test('deep1680 S3 IsTruncated=true without token is refused (real XML)', async (ctx) => {
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const destination = createBackupDestinationRecord('s3', 0);
  destination.destination = {
    endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path',
    region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: '',
  };
  ctx.mock.method(globalThis, 'fetch', async () => new Response(
    '<?xml version="1.0" encoding="UTF-8"?>' +
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
    '<Name>backup</Name><IsTruncated>true</IsTruncated>' +
    '<Contents><Key>a.zip</Key><Size>3</Size></Contents></ListBucketResult>'
  ));
  await assert.rejects(
    listRemoteBackupEntries(destination, '', 's3.example.test'),
    /truncated without continuation token/
  );
});

test('deep1680 sanitizeSendData whitelists fields, keeps stored echo', () => {
  assert.deepEqual(
    sanitizeSendData({ text: enc(1), hidden: true, evil: 'x', response: {} }, 'text'),
    { text: enc(1), hidden: true }
  );
  assert.deepEqual(
    sanitizeSendData({ fileName: enc(1), evil: 1 }, 'file'),
    { fileName: enc(1) }
  );
  // Legacy unknown field echoed verbatim survives; a changed one drops.
  assert.deepEqual(
    sanitizeSendData({ text: enc(1), legacy: 'old' }, 'text', { text: enc(1), legacy: 'old' }),
    { text: enc(1), legacy: 'old' }
  );
  assert.deepEqual(
    sanitizeSendData({ text: enc(1), legacy: 'new' }, 'text', { text: enc(1), legacy: 'old' }),
    { text: enc(1) }
  );
  assert.equal(sanitizeSendData('nope', 'text'), null);
});

test('deep1680 Send create refuses plaintext name/notes/key/text/fileName', async () => {
  const base = {
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2), hidden: false },
    deletionDate: future(),
  };
  for (const over of [
    { name: 'plaintext' },
    { notes: 'plaintext' },
    { key: 'plaintext' },
    { text: { text: 'plaintext', hidden: false } },
  ]) {
    const res = await handleCreateSend(req({ ...base, ...over }), noDbEnv, 'u1');
    assert.equal(res.status, 400, JSON.stringify(Object.keys(over)));
  }
  const fileRes = await handleCreateFileSendV2(req({
    type: 1, name: enc(1), key: enc(3), file: { fileName: 'plaintext' },
    fileLength: 3, deletionDate: future(),
  }), noDbEnv, 'u1');
  assert.equal(fileRes.status, 400);
});

test('deep1680 cipher create refuses arbitrary data string/object', async () => {
  for (const data of ['plaintext', { evil: 1 }, 42]) {
    const res = await handleCreateCipher(req({
      type: 1, name: enc(1), data,
      login: { username: enc(2), password: enc(3) },
    }), noDbEnv, 'u1');
    assert.equal(res.status, 400, JSON.stringify(data));
  }
});

test('deep1680 Yubico host check uses the shared IP classifier', () => {
  // Ranges the old local copy missed.
  assert.equal(isNonPublicHost('198.51.100.1'), true);
  assert.equal(isNonPublicHost('203.0.113.1'), true);
  assert.equal(isNonPublicHost('2001:db8::1'), true);
  assert.equal(isNonPublicHost('192.168.1.1'), true);
  assert.equal(isNonPublicHost('localhost'), true);
  assert.equal(isNonPublicHost('8.8.8.8'), false);
  assert.equal(isNonPublicHost('api.yubico.com'), false);
});

test('deep1680 device row surfaces banned', () => {
  const row = {
    user_id: 'u1', device_identifier: 'd1', name: 'n', type: 1,
    session_stamp: 's', banned: 1, created_at: 'x', updated_at: 'y',
  };
  assert.equal(mapDeviceRow(row).banned, true);
  assert.equal(mapDeviceRow({ ...row, banned: 0 }).banned, false);
});

test('deep1680 recovery CLI requires pinned signer keyId bound to the key', async () => {
  const publicKeyBytes = Buffer.alloc(64, 9);
  const publicKey = publicKeyBytes.toString('base64url');
  const fingerprint = createHash('sha256').update(publicKeyBytes).digest('hex');
  const files = {
    'signature.json': new TextEncoder().encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME,
      signerKeyId: fingerprint,
      signedFields: { signerKeyId: fingerprint, keyId: fingerprint, exportedAt: '2026-01-01T00:00:00Z' },
      signature: 'AA',
    })),
    'manifest.json': new TextEncoder().encode('{}'),
    'db.json': new TextEncoder().encode('{}'),
  };
  await assert.rejects(
    assertPlaintextRestoreSignature(files, JSON.stringify({ publicKey })),
    /missing its keyId/
  );
  await assert.rejects(
    assertPlaintextRestoreSignature(
      files, JSON.stringify({ publicKey, keyId: '0'.repeat(64) })
    ),
    /does not match its public key fingerprint/
  );
});

test('deep1680 source guards: UVT/banned/import/sync/attachment/partial/OAuth/push/SW/autocomplete/QR', () => {
  const identity = read('src/handlers/identity.ts');
  assert.match(identity, /shouldUseWebSession\(request\)\s*\n?\s*\? await createPasskeyUserVerificationToken/);
  assert.match(identity, /lookup\.device\?\.banned/);
  assert.match(identity, /deviceSession === 'banned'/);
  const auth = read('src/services/auth.ts');
  assert.match(auth, /device\.banned/);
  assert.match(auth, /boundDevice\.banned/);
  assert.match(read('src/handlers/import.ts'), /exceedsVaultRowQuota\(/);
  assert.match(read('src/handlers/sync.ts'), /!isSendDeletionDue\(send\) && isSendSyncCompatible\(send\)/);
  assert.match(read('src/services/storage-attachment-repo.ts'), /TRIM\(c\.deleted_at, char\(9,10,13,32\)\) IS NULL/);
  assert.match(read('src/handlers/ciphers.ts'), /Trashed items cannot be favorited/);
  assert.match(read('src/handlers/sends-public.ts'), /candidate\.length > candidateCap/);
  assert.match(read('src/services/push-relay.ts'), /redirect: 'manual'/);
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /runtimeCache\.put\(pathname/);
  assert.doesNotMatch(vite, /runtimeCache\.put\(request/);
  assert.doesNotMatch(read('webapp/src/components/PublicSendPage.tsx'), /autoComplete="current-password"/);
  assert.doesNotMatch(read('webapp/src/components/ImportPage.tsx'), /autoComplete="new-password"/);
  assert.match(read('webapp/src/components/vault/VaultEditor.tsx'), /TOTP_QR_IMAGE_MAX_PIXELS/);
  assert.match(read('Bitkey-新手部署教程.md'), /持久化离线解锁为手动开启/);
});
