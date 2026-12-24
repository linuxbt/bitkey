import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mapUserDomainSettingsRow } from '../src/services/storage-domain-rules-repo';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep3480: custom=[] is trusted, not resurrected from equivalent', () => {
  const row = {
    equivalent_domains: JSON.stringify([['example.com', 'example.org']]),
    custom_equivalent_domains: '[]',
    excluded_global_equivalent_domains: '[]',
    updated_at: null,
  };
  const mapped = mapUserDomainSettingsRow('u1', row);
  assert.deepEqual(mapped.customEquivalentDomains, []);
  assert.deepEqual(mapped.equivalentDomains, []);
  // Legacy equivalent-only row still synthesizes.
  const legacy = mapUserDomainSettingsRow('u1', { ...row, custom_equivalent_domains: null });
  assert.ok(legacy.customEquivalentDomains.length > 0);
  // Corrupt custom column falls back to synthesis.
  const corrupt = mapUserDomainSettingsRow('u1', { ...row, custom_equivalent_domains: '{bad' });
  assert.ok(corrupt.customEquivalentDomains.length > 0);
});

test('deep3480: disclosure audit, stamp-bound trust clears, deactivate precheck', () => {
  const accounts = read('src/handlers/accounts.ts');
  for (const action of ['two_factor.authenticator.disclose', 'two_factor.yubikey.disclose', 'two_factor.recovery_code.disclose']) {
    assert.match(accounts, new RegExp(action.replace(/\./g, '\\.')), action);
  }
  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /deleteTrustedTwoFactorTokensByUserId\(userId, verification\)/);
  assert.match(devices, /clearBoundDeviceKeys\(env, userId, deviceIdentifier, captured, verification\)/); // deep3840: row-bound
  assert.match(devices, /clearBoundDeviceKeys\(env, userId, deviceInfo\.deviceIdentifier, capturedLostTrust, lostTrustStamp\)/); // deep3840: row-bound
  const deactivate = devices.slice(devices.indexOf('handleDeactivateDevice'));
  assert.ok(deactivate.indexOf('hasDeviceDeleteTargets') < deactivate.indexOf('verifyDeviceSecurityChange'));
  const repo = read('src/services/storage-device-repo.ts');
  assert.match(repo, /expectedSecurityStamp\?: string/);
});

test('deep3480: cipher key-only update, dedup attachments, legacy match', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /incomingKeyNormalized === storedKey/);
  assert.match(ciphers, /created \? \[\] : await storage\.getAttachmentsByCipher/);
  assert.match(ciphers, /Number\.isInteger\(next\.match\)/);
});

test('deep3480: send/icon/cors tightening', () => {
  assert.match(read('src/router-public.ts'), /'test', 'invalid', 'alt', 'arpa'/);
  assert.match(read('src/handlers/sends-public.ts'), /send-file/);
  assert.match(read('src/handlers/sends-private.ts'), /send\.update\.sensitive/);
  const response = read('src/utils/response.ts');
  assert.match(response, /Retry-After, X-RateLimit-Remaining/);
  assert.doesNotMatch(response, /Access-Control-Expose-Headers': '\*'/);
});

test('deep3480: backup quiesce memo, retention-null orphan, delete error bodies', () => {
  const imp = read('src/services/backup-import.ts');
  assert.match(imp, /memo\?\.active \? QUIESCE_REQUEST_MEMO_TTL_MS : QUIESCE_CACHE_TTL_MS/);
  const uploader = read('src/services/backup-uploader.ts');
  assert.doesNotMatch(uploader, /if \(retentionCount === null\) return 0;/);
  assert.match(uploader, /207 multistatus/);
  assert.match(uploader, /S3 delete failed: 200 response carried an XML error/);
  assert.match(read('src/services/backup-v4.ts'), /invalid signed key id/);
  assert.match(read('scripts/bitkey-recovery.ts'), /64 MiB local merge limit/);
});

test('deep3480: frontend print/aria/entropy/trim/totp', () => {
  assert.match(read('webapp/src/styles.css'), /@media print \{\s*\/\* deep3480[^\n]*\n\s*body > \*/);
  assert.doesNotMatch(read('webapp/src/components/PasswordGeneratorPage.tsx'), /generator-output-card" aria-live/);
  assert.match(read('webapp/src/lib/password-generator.ts'), /passphraseEntropyBits/);
  assert.doesNotMatch(read('webapp/src/components/AppGlobalOverlays.tsx'), /confirmPassword\.trim\(\)/);
  assert.match(read('webapp/src/components/TotpCodesPage.tsx'), /cached\.remain > 0/);
});

test('deep3480: vars secret keys, gitignore zip, i18n empty, vite deny', () => {
  assert.match(read('scripts/validate-supply-chain.mjs'), /encryption\[_-\]\?key/);
  const gitignore = read('.gitignore');
  for (const pat of ['backup-*.zip', 'export-*.zip', '*.sqlite-journal']) {
    assert.ok(gitignore.includes(pat), pat);
  }
  assert.match(read('scripts/i18n-validate.cjs'), /emptyTranslation/);
  assert.match(read('webapp/vite.config.ts'), /recovery-codes/);
});
