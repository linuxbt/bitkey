import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { zipSync } from 'fflate';
import { accountPasskeyTokenTtlMs } from '../src/utils/account-passkeys';
import { mapUserRow } from '../src/services/storage-user-repo';
import { cipherToResponse, stripDecAndProofFieldsDeep } from '../src/handlers/ciphers';
import { decodeContinuationToken, encodeContinuationToken } from '../src/utils/pagination';
import { isStoredApiKeyHash } from '../src/utils/api-key';
import { inspectBackupArchiveFileNameChecksum } from '../src/services/backup-archive';
import { getDefaultBackupSettings, normalizeBackupSettingsInput } from '../src/services/backup-config';
import { handleCreateSend } from '../src/handlers/sends-private';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = (seed: number) => `2.${Buffer.from(`iv-${seed}`).toString('base64')}|${Buffer.from(`ct-${seed}`).toString('base64')}|${Buffer.from(`mac-${seed}`).toString('base64')}`;

test('deep1560 passkey authentication challenge TTL is 5 minutes', () => {
  assert.equal(accountPasskeyTokenTtlMs('Authentication'), 5 * 60 * 1000);
  assert.equal(accountPasskeyTokenTtlMs('TwoFactorAuthentication'), 5 * 60 * 1000);
  assert.equal(accountPasskeyTokenTtlMs('CreateCredential'), 7 * 60 * 1000);
  assert.equal(accountPasskeyTokenTtlMs('TwoFactorCreate'), 7 * 60 * 1000);
  assert.equal(accountPasskeyTokenTtlMs('UpdateKeySet'), 17 * 60 * 1000);
});

test('deep1560 unknown user status maps to banned', async () => {
  const base = {
    id: 'u1', email: 'u@example.test', name: 'U', master_password_hash: 'h',
    key: 'k', kdf_type: 0, kdf_iterations: 1, security_stamp: 's', role: 'user',
    created_at: '2026-01-01T00:00:00.000Z', updated_at: '2026-01-01T00:00:00.000Z',
  };
  assert.equal((await mapUserRow({ ...base, status: 'active' })).status, 'active');
  assert.equal((await mapUserRow({ ...base, status: 'banned' })).status, 'banned');
  assert.equal((await mapUserRow({ ...base, status: 'pending' })).status, 'banned');
  assert.equal((await mapUserRow({ ...base, status: null })).status, 'banned');
});

test('deep1560 dec/proof fields are stripped well past depth 6', () => {
  let node: any = { decPassword: 'x', masterPasswordHash: 'y', keep: 1 };
  for (let i = 0; i < 20; i += 1) node = { next: node };
  stripDecAndProofFieldsDeep(node);
  let cursor = node;
  while (cursor.next) cursor = cursor.next;
  assert.equal(cursor.decPassword, undefined);
  assert.equal(cursor.masterPasswordHash, undefined);
  assert.equal(cursor.keep, 1);
});

test('deep1560 pagination offset is clamped', () => {
  assert.equal(decodeContinuationToken(encodeContinuationToken(42)), 42);
  assert.equal(decodeContinuationToken(encodeContinuationToken(10_000_000)), 1_000_000);
  assert.equal(decodeContinuationToken(encodeContinuationToken(-1)), 0);
  assert.equal(decodeContinuationToken('!!!'), 0);
});

test('deep1560 invalid passwordHistory date stays null, never now', () => {
  const response: any = cipherToResponse({
    id: 'c1', userId: 'u1', type: 1, name: enc(1), favorite: false,
    reprompt: 0, createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    passwordHistory: [
      { password: enc(2), lastUsedDate: 'not-a-date' },
      { password: enc(3), lastUsedDate: '2026-01-02T00:00:00.000Z' },
    ],
  } as never);
  assert.equal(response.passwordHistory[0].lastUsedDate, null);
  assert.equal(response.passwordHistory[1].lastUsedDate, '2026-01-02T00:00:00.000Z');
});

test('deep1560 Send create refuses non-string password/notes', async () => {
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const body = (extra: Record<string, unknown>) => new Request('https://vault.example.test/api/sends', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
      deletionDate: future, ...extra,
    }),
  });
  const env = { DB: {} } as never; // primaryConsistentDb anchors before validation
  for (const extra of [{ password: 12345 }, { password: true }, { notes: { x: 1 } }, { notes: 7 }]) {
    const res = await handleCreateSend(body(extra), env, 'u1');
    assert.equal(res.status, 400, JSON.stringify(extra));
  }
});

test('deep1560 recovery CLI refuses a repeated option', () => {
  let output = '';
  try {
    execFileSync(
      new URL('../node_modules/.bin/tsx', import.meta.url).pathname,
      ['scripts/bitkey-recovery.ts', 'verify', '--recovery-file', 'a', '--recovery-file', 'b'],
      { cwd: new URL('..', import.meta.url).pathname, encoding: 'utf8', timeout: 60_000 }
    );
    assert.fail('duplicate option must fail');
  } catch (error: any) {
    output = `${error.stdout || ''}${error.stderr || ''}`;
  }
  assert.match(output, /Duplicate option --recovery-file/);
});

test('deep1560 exportedAt is readable from a >1MiB manifest', async () => {
  const exportedAt = new Date().toISOString();
  const manifest = JSON.stringify({ exportedAt, pad: 'x'.repeat(2 * 1024 * 1024) });
  const bytes = zipSync({ 'manifest.json': new TextEncoder().encode(manifest) });
  const result = await inspectBackupArchiveFileNameChecksum(bytes, 'bitkey_backup.zip');
  assert.equal(result.manifestExportedAt, exportedAt);
});

test('deep1560 legacy weekly/monthly intervals (168/720) save', () => {
  const destination = (intervalHours: number) => ({
    id: 'dest-1', name: 'S3', type: 's3', includeAttachments: false,
    destination: {
      endpoint: 'https://s3.example.com', bucket: 'bucket',
      addressingStyle: 'path-style', region: 'auto',
      accessKeyId: 'ak', secretAccessKey: 'sk', rootPath: 'bitkey',
    },
    schedule: { enabled: false, intervalHours, startTime: '03:00', timezone: 'UTC', retentionCount: 30 },
  });
  for (const hours of [168, 720]) {
    const settings = normalizeBackupSettingsInput(
      { destinations: [destination(hours)] } as never,
      getDefaultBackupSettings(),
      's3.example.com'
    );
    assert.equal(settings.destinations[0].schedule.intervalHours, hours);
  }
  assert.throws(() => normalizeBackupSettingsInput(
    { destinations: [destination(721)] } as never,
    getDefaultBackupSettings(),
    's3.example.com'
  ), /between 1 and 720/);
});

test('deep1560 stored API key hash shape is strict', () => {
  assert.equal(isStoredApiKeyHash(`sha256:${'a'.repeat(64)}`), true);
  assert.equal(isStoredApiKeyHash('sha256:old-key'), false);
  assert.equal(isStoredApiKeyHash(`sha256:${'A'.repeat(64)}`), false);
  assert.equal(isStoredApiKeyHash(`sha256:${'a'.repeat(63)}`), false);
  assert.equal(isStoredApiKeyHash(`sha256:${'a'.repeat(65)}`), false);
  assert.equal(isStoredApiKeyHash(null), false);
});

test('deep1560 source guards: sync/S3/DO/i18n/vite/clipboard/package', () => {
  const sync = read('webapp/src/lib/api/vault-sync.ts');
  assert.match(sync, /Malformed vault sync response/);
  assert.match(sync, /!Array\.isArray\(body\.ciphers\)/);

  const uploader = read('src/services/backup-uploader.ts');
  assert.match(uploader, /IsTruncated/);
  assert.match(uploader, /truncated without continuation token/);

  const runner = read('src/durable/backup-transfer-runner.ts');
  assert.match(runner, /session\.download\(path, sizeBytes\)/);

  const i18n = read('webapp/src/lib/i18n.ts');
  assert.match(i18n, /if \(!loaded\) return;/);

  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /devices\|auth-requests\|webauthn\|accounts\|two-factor\|fill-assist\|web-bootstrap\|v1/);
  assert.match(vite, /while \(end > 0 && pathname\[end - 1\] === '\/'\) end -= 1;/); // manual trailing-slash trim

  const detail = read('webapp/src/components/vault/VaultDetailView.tsx');
  assert.match(detail, /decUsername \|\| '', \{ secret: false \}/);
  assert.match(detail, /decFingerprint \|\| '', \{ secret: false \}/);

  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.packageManager, undefined);

  const attachments = read('src/handlers/attachments.ts');
  assert.match(attachments, /if \(metadataChanged\n\s+&& !\(await storage\.saveAttachment/);
  const folders = read('src/handlers/folders.ts');
  assert.match(folders, /name: folderName\.trim\(\)/);
  assert.match(folders, /folder\.name = folderName\.trim\(\)/);
});
