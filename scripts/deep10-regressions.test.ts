import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { normalizeBackupSettingsInput, getDefaultBackupSettings } from '../src/services/backup-config';

const s3Destination = (rootPath: string) => ({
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
    rootPath,
  },
  schedule: { enabled: false, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
});

test('new S3 destination defaults to bitkey/ prefix, existing empty rootPath preserved', () => {
  const created = normalizeBackupSettingsInput(
    { destinations: [s3Destination('')] } as never,
    getDefaultBackupSettings(),
    's3.example.com'
  );
  const createdConfig = created.destinations[0].destination;
  assert.ok('rootPath' in createdConfig);
  assert.equal(createdConfig.rootPath, 'bitkey');

  // Same id already stored with empty rootPath: keep empty so old backups
  // at the bucket root stay discoverable.
  const previous = structuredClone(created);
  (previous.destinations[0].destination as { rootPath: string }).rootPath = '';
  const updated = normalizeBackupSettingsInput(
    { destinations: [s3Destination('')] } as never,
    previous,
    's3.example.com'
  );
  const updatedConfig = updated.destinations[0].destination;
  assert.ok('rootPath' in updatedConfig);
  assert.equal(updatedConfig.rootPath, '');
});

test('permanent device trust sends step-up proof from Web Vault', () => {
  const auth = readFileSync('webapp/src/lib/api/auth.ts', 'utf8');
  assert.match(auth, /trustAuthorizedDevicePermanently\([\s\S]*?stepUpProofFromInput\(stepUpCode\)/);
  const hook = readFileSync('webapp/src/hooks/useAccountSecurityActions.ts', 'utf8');
  assert.match(hook, /requireStepUpCode: true,\s*\n\s*onConfirm: \(masterPassword, stepUpCode\)/);
});

test('attachment upload promotes claimed row after blob write', () => {
  const handler = readFileSync('src/handlers/attachments.ts', 'utf8');
  const putIndex = handler.indexOf('await putBlobObject');
  const completeIndex = handler.indexOf('completeClaimedAttachmentUpload');
  assert.ok(putIndex > 0 && completeIndex > putIndex);
});
