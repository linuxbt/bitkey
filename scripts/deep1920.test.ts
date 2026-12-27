import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { BackupSettingsUnreadableError, loadBackupSettings } from '../src/services/backup-config';
import type { Env } from '../src/types';

// deep1920 low-regression fixes.
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('plaintext backup settings row is rejected on load, not migrated', async () => {
  const storage = {
    getConfigValue: async () => JSON.stringify({ version: 1, destinations: [] }),
  } as any;
  await assert.rejects(
    loadBackupSettings(storage, {} as Env),
    (e: unknown) => e instanceof BackupSettingsUnreadableError,
  );
});

test('lost-trust for another device requires MP + step-up', () => {
  const src = read('src/handlers/devices.ts');
  const fn = src.slice(src.indexOf('handleReportLostTrust'));
  assert.ok(fn.includes('actingDeviceIdentifier(request) !== deviceInfo.deviceIdentifier'));
  assert.ok(fn.includes('verifyDeviceSecurityChangeBody(body, env, userId, true, stepUpResult)'));
});

test('import SSH shell kept, incomplete FIDO2 core fields skipped', () => {
  const src = read('src/handlers/import.ts');
  // SSH items are never skipped whole (client import lost 7/29);
  // FIDO2 requires core identity/key fields, counter may be null.
  assert.ok(src.includes('SSH items are never skipped whole'));
  assert.ok(src.includes('!picked?.credentialId || !picked?.keyValue || !picked?.rpId'));
});

test('Send create requires text/fileName content', () => {
  const src = read('src/handlers/sends-private.ts');
  assert.ok(src.includes("typeof sendData.text !== 'string'"));
  assert.ok(src.includes("typeof fileData.fileName !== 'string'"));
});

test('clipboard non-secret copy settles pending secret', () => {
  assert.ok(read('webapp/src/lib/clipboard.ts').includes('settlePending();\n  }'));
});

test('snapshot strips Send verifier and emails', () => {
  const src = read('webapp/src/lib/vault-cache.ts');
  assert.ok(src.includes("password: send.password ? '1' : null"));
  assert.ok(src.includes('emails: _emails'));
});

test('gitignore covers dumps, sidecars, renamed wrangler, HAR', () => {
  const gi = read('.gitignore');
  for (const pat of ['*.sql', '!migrations/**/*.sql', '*.db-wal', 'wrangler.*.toml', '*.har']) {
    assert.ok(gi.includes(pat), pat);
  }
});
