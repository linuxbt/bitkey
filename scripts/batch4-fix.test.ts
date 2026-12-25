import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { parseBackupSettings } from '../src/services/backup-config';
import { MAX_BACKUP_ARCHIVE_BYTES } from '../src/services/backup-archive';
import { REMOTE_ATTACHMENT_CACHE_MAX_BYTES } from '../src/handlers/backup';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';
import { buildPlainBitwardenJsonDocument } from '../webapp/src/lib/export-formats';

test('stored backup settings preserve an empty S3 rootPath', () => {
  const stored = JSON.stringify({
    destinations: [{
      id: 'dest-1',
      name: 'S3',
      type: 's3',
      includeAttachments: false,
      destination: {
        endpoint: 'https://s3.example.com',
        bucket: 'bucket',
        addressingStyle: 'path-style',
        region: 'auto',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
        rootPath: '',
      },
      schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
    }],
  });
  const parsed = parseBackupSettings(stored);
  const config = parsed.destinations[0].destination;
  assert.ok('rootPath' in config);
  assert.equal(config.rootPath, '', 'stored empty rootPath must not gain the new-destination default');
});

test('external-blob restore cache budget aligns with the 64 MiB batch budget', () => {
  assert.equal(MAX_BACKUP_ARCHIVE_BYTES, 64 * 1024 * 1024);
  assert.equal(REMOTE_ATTACHMENT_CACHE_MAX_BYTES, MAX_BACKUP_ARCHIVE_BYTES);
});

test('demo Pages build writes _headers security headers', () => {
  const script = readFileSync('scripts/pages-spa-redirects.cjs', 'utf8');
  assert.match(script, /'_headers'/);
  assert.match(script, /X-Frame-Options: DENY/);
  assert.match(script, /X-Content-Type-Options: nosniff/);
  assert.match(script, /Content-Security-Policy:/);
  assert.match(script, /! X-Frame-Options/, 'framed connector keeps its allowance');

});

test('TOTP budget comment matches the ±1-step window', () => {
  const limits = readFileSync('src/config/limits.ts', 'utf8');
  assert.doesNotMatch(limits, /current-step-only/);
  assert.match(limits, /±1-step window, three valid/);
});

test('plaintext export warns about damaged unused folders instead of blanking silently', async () => {
  const enc = new Uint8Array(32).fill(7);
  const mac = new Uint8Array(16).fill(9);
  const damaged = (await encryptStr('Folder', enc, mac)).replace(/.$/, (c) => (c === 'A' ? 'B' : 'A'));
  let warned = 0;
  const doc = await buildPlainBitwardenJsonDocument({
    folders: [{ id: 'folder-1', name: damaged }] as never,
    ciphers: [{
      id: 'cipher-1', type: 2, name: await encryptStr('Note', enc, mac), notes: null,
      favorite: false, reprompt: 0, key: null, folderId: null,
      login: null, fields: [], card: null, identity: null,
      secureNote: { type: 0 }, sshKey: null,
      bankAccount: null, driversLicense: null, passport: null, passwordHistory: [],
    }] as never,
    userEncB64: bytesToBase64(enc),
    userMacB64: bytesToBase64(mac),
    onDamagedUnusedFolders: (count) => { warned = count; },
  });
  assert.equal(warned, 1);
  assert.equal((doc.folders as Array<{ name: string }>)[0].name, '');
});

test('cipher responses only carry completed attachments', () => {
  const handler = readFileSync('src/handlers/ciphers.ts', 'utf8');
  const responseFetches = handler.match(/getAttachmentsByCipher\([^)]*\)/g) || [];
  const unfiltered = responseFetches.filter((call) =>
    !call.includes('completedOnly') && !call.includes('cipherId') && !call.includes('existingCipher.id)'));
  assert.deepEqual(unfiltered, [], `unfiltered response attachment fetches: ${unfiltered.join(', ')}`);
  assert.match(handler, /getAttachmentsByCipher\(storedCipher\.id, \{ completedOnly: true \}\)/);
});
