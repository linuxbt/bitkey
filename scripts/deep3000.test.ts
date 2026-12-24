import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { assertManifestAttachmentBlobsShape } from '../shared/backup-schema';
import { normalizeCipherForStorage } from '../src/handlers/ciphers';
import { parseBackupSettings } from '../src/services/backup-config';
import { parseRecoveryFile } from '../src/crypto/backup-v4/private-key-file';
import { firstCipherWebHost, hostFromUri } from '../webapp/src/lib/website-utils';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep3000: equivalent-domain tenant suffixes do not collapse', () => {
  const pairs: Array<[string, string]> = [
    ['lb-a-1.us-east-1.elb.amazonaws.com', 'lb-b-2.us-east-1.elb.amazonaws.com'],
    ['bucket-a.s3-us-east-1.amazonaws.com', 'bucket-b.s3-us-east-1.amazonaws.com'],
    ['bucket-a.s3.dualstack.us-east-1.amazonaws.com', 'bucket-b.s3.dualstack.us-east-1.amazonaws.com'],
    ['vault-a.vault.azure.net', 'vault-b.vault.azure.net'],
    ['ns-a.servicebus.windows.net', 'ns-b.servicebus.windows.net'],
    ['app-a.firebasestorage.googleapis.com', 'app-b.firebasestorage.googleapis.com'],
    ['app-a.scm.azurewebsites.net', 'app-b.scm.azurewebsites.net'],
  ];
  for (const [a, b] of pairs) {
    assert.notEqual(normalizeEquivalentDomain(a), normalizeEquivalentDomain(b), a);
    assert.ok(normalizeEquivalentDomain(a).includes(a.split('.')[0]), a);
  }
});

test('deep3000: normalize drops non-object uris/fields/passwordHistory', () => {
  const cipher: any = {
    type: 1,
    login: { uris: ['junk', null, { uri: '2.aaaa|bbbb|cccc' }, 42] },
    fields: ['junk', { name: '2.aaaa|bbbb|cccc', type: 0 }],
    passwordHistory: [null, 'junk', { password: '2.aaaa|bbbb|cccc' }],
  };
  normalizeCipherForStorage(cipher);
  assert.equal(cipher.login.uris.length, 1);
  assert.equal(cipher.fields.length, 1);
  assert.equal(cipher.passwordHistory.length, 1);
});

test('deep3000: manifest attachmentBlobs shape', () => {
  assert.doesNotThrow(() => assertManifestAttachmentBlobsShape({}));
  assert.doesNotThrow(() => assertManifestAttachmentBlobsShape({
    attachmentBlobs: [{ cipherId: 'c', attachmentId: 'a', blobName: 'c/a', sizeBytes: 3 }],
  }));
  for (const bad of [
    { attachmentBlobs: 'junk' },
    { attachmentBlobs: [42] },
    { attachmentBlobs: [{ blobName: 42 }] },
    { attachmentBlobs: [{ sizeBytes: -1 }] },
    { attachmentBlobs: [{ sizeBytes: 1.5 }] },
    { attachmentBlobs: [{ sha256Hex: 'zz' }] },
  ]) {
    assert.throws(() => assertManifestAttachmentBlobsShape(bad));
  }
});

test('deep3000: retention/interval reject bool/array/object/non-decimal', () => {
  const settings = (schedule: Record<string, unknown>) => JSON.stringify({
    destinations: [{
      id: 'd1', type: 'webdav', name: 'x',
      destination: { baseUrl: 'https://dav.example.com', username: 'u', password: 'p', remotePath: 'r' },
      schedule: { enabled: false, startTime: '03:00', timezone: 'UTC', ...schedule },
    }],
  });
  for (const bad of [true, [5], { v: 5 }, '0x10', '1e1', ' 5.0 ']) {
    assert.throws(() => parseBackupSettings(settings({ intervalHours: bad, retentionCount: 30 })), String(bad));
    assert.throws(() => parseBackupSettings(settings({ intervalHours: 24, retentionCount: bad })), String(bad));
  }
  const ok = parseBackupSettings(settings({ intervalHours: '24', retentionCount: '30' }));
  assert.equal(ok.destinations[0].schedule.intervalHours, 24);
  assert.equal(ok.destinations[0].schedule.retentionCount, 30);
});

test('deep3000: lastAttemptLocalDate only real YYYY-MM-DD', () => {
  const withDate = (lastAttemptLocalDate: string) => JSON.stringify({
    destinations: [{
      id: 'd1', type: 'webdav', name: 'x',
      destination: { baseUrl: 'https://dav.example.com', username: 'u', password: 'p', remotePath: 'r' },
      schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
      runtime: { lastAttemptLocalDate },
    }],
  });
  assert.equal(parseBackupSettings(withDate('2026-12-24')).destinations[0].runtime.lastAttemptLocalDate, '2026-12-24');
  for (const bad of ['2026-13-01', '2026-02-30', '24-12-2026', 'junk', '2026-12-24T00:00:00Z']) {
    assert.equal(parseBackupSettings(withDate(bad)).destinations[0].runtime.lastAttemptLocalDate, null, bad);
  }
});

test('deep3000: recovery file kdf/aead shape', () => {
  const header = {
    format: 'bitkey-recovery-private', formatVersion: 1, kem: 'ML-KEM-1024',
    classical: 'P-384', ecdhPublicKey: 'x', privateKeyEncoding: 'y', keyId: 'z',
    kdf: { name: 'a', profile: 'b', salt: 'c' },
    aead: { name: 'd', nonce: 'e' },
  };
  assert.doesNotThrow(() => parseRecoveryFile(JSON.stringify({ header, ciphertext: 'x' })));
  for (const badHeader of [
    { ...header, kdf: null },
    { ...header, kdf: [] },
    { ...header, kdf: { name: 'a' } },
    { ...header, aead: 'junk' },
    { ...header, aead: { name: 'd', nonce: 42 } },
  ]) {
    assert.throws(
      () => parseRecoveryFile(JSON.stringify({ header: badHeader, ciphertext: 'x' })),
      /Invalid recovery file structure/);
  }
});

test('deep3000: website icon host scans past app schemes, IDN punycode', () => {
  assert.equal(hostFromUri('androidapp://com.example.app'), '');
  assert.equal(hostFromUri('https://münchen.de/login'), 'xn--mnchen-3ya.de');
  const cipher: any = {
    login: { uris: [{ decUri: 'androidapp://com.example' }, { decUri: 'https://example.com/x' }] },
  };
  assert.equal(firstCipherWebHost(cipher), 'example.com');
});

test('deep3000: source guards', () => {
  // bulk move chunk binds
  assert.match(read('src/services/storage-cipher-repo.ts'), /sqlChunkSize\(7\)/);
  assert.match(read('src/services/storage-cipher-repo.ts'), /typeof\(.*\) = 'text'/);
  // gitignore shapes + validate anchors
  for (const p of ['logins.csv', 'vault.json', 'backup.json', 'export.zip',
    'bitwarden.json', 'my-vault.json', '*-export.zip']) {
    assert.ok(read('.gitignore').split('\n').includes(p), p);
  }
  assert.match(read('scripts/validate-supply-chain.mjs'), /'logins\.csv'/);
  // actionlint read-only mount
  assert.match(read('.github/workflows/security-extra.yml'), /:\/repo:ro"/);
  // guides: no two-secret wording left
  assert.doesNotMatch(read('Bitkey-新手部署教程.md'), /两个永久运行时密钥/);
  assert.doesNotMatch(read('Bitkey-Beginners-Guide.md'), /two permanent runtime secrets/);
  // clear-push CAS binds token; update-trust audit actual only
  assert.match(read('src/services/storage-device-repo.ts'), /push_token IS \?/);
  assert.match(read('src/handlers/devices.ts'), /changedDevices: actuallyChanged/);
  // scheduledTime slot判定
  assert.match(read('src/index.ts'), /controller\.scheduledTime/);
  // export entry cap
  assert.match(read('src/services/backup-archive.ts'), /MAX_BACKUP_ARCHIVE_ENTRY_COUNT - 3/);
});
