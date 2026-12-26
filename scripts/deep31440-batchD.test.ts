import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { base64ToBytes, bytesToBase64, calcTotpNow } from '../webapp/src/lib/crypto';
import { parseSealedCipherBlob } from '../shared/cipher-blob';
import { localizeBackupWarning } from '../webapp/src/lib/backup-warning-i18n';
// @ts-expect-error plain .mjs gate, no type declarations
import { compareWranglerConfigs, trackedIgnoredProblems } from './validate-supply-chain.mjs';

// deep31440 batch D: frontend / crypto / supply-chain / docs fixes.
// Functional checks where the logic is pure; source anchors pin the
// UI wiring that has no headless harness.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('base64ToBytes accepts only canonical standard base64', () => {
  assert.deepEqual([...base64ToBytes('aGVsbG8=')], [...new TextEncoder().encode('hello')]);
  assert.equal(base64ToBytes('').length, 0);
  assert.equal(bytesToBase64(base64ToBytes('AAECAw==')), 'AAECAw==');
  for (const bad of [
    'aGVsbG8', // missing padding
    'aGVs bG8=', // whitespace
    'aGVsbG8=\n', // trailing newline
    'aGVsbG9=', // non-zero trailing bits (decodes to same bytes leniently)
    'aGVsbG8==', // excess padding
    'aGVsbG8===',
    '-_8=', // base64url alphabet
    'aGVsbG8*',
    '====',
    'A===',
  ]) {
    assert.throws(() => base64ToBytes(bad), /Invalid base64/, bad);
  }
});

test('sealed cipher blob rejects non-canonical base64', () => {
  const key = `7.${bytesToBase64(new Uint8Array(72).fill(7))}`;
  const envelope = bytesToBase64(new Uint8Array(64).fill(9));
  const blob = JSON.stringify({ format_version: 1, wrapped_cek: key, envelope });
  assert.ok(parseSealedCipherBlob(blob, key));
  // Flip a trailing-bit-only character in the envelope padding group.
  const badEnvelope = `${envelope.slice(0, -3)}B==`;
  assert.equal(
    parseSealedCipherBlob(JSON.stringify({ format_version: 1, wrapped_cek: key, envelope: badEnvelope }), key),
    null
  );
  const badKey = `7.${key.slice(2, -3)}B==`;
  assert.equal(parseSealedCipherBlob(blob, badKey), null);
  // Legacy 2. wrapped key with non-canonical MAC segment.
  const iv = bytesToBase64(new Uint8Array(16).fill(1));
  const ct = bytesToBase64(new Uint8Array(48).fill(2));
  const mac = bytesToBase64(new Uint8Array(32).fill(3));
  const legacy = `2.${iv}|${ct}|${mac}`;
  assert.ok(parseSealedCipherBlob(
    JSON.stringify({ format_version: 1, wrapped_cek: legacy, envelope }), key));
  const badLegacy = `2.${iv}|${ct}|${mac.slice(0, -2)}B=`;
  assert.equal(parseSealedCipherBlob(
    JSON.stringify({ format_version: 1, wrapped_cek: badLegacy, envelope }), key), null);
});

test('TOTP digits clamp to 6-8 and period to 10-300; Steam unchanged', async () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  const at = 1_700_000_000_000;
  const low = await calcTotpNow(`otpauth://totp/x?secret=${secret}&digits=0&period=1`, at);
  assert.equal(low?.code.length, 6);
  assert.equal(low?.period, 10);
  const high = await calcTotpNow(`otpauth://totp/x?secret=${secret}&digits=10&period=9999`, at);
  assert.equal(high?.code.length, 8);
  assert.equal(high?.period, 300);
  const normal = await calcTotpNow(`otpauth://totp/x?secret=${secret}&digits=7&period=60`, at);
  assert.equal(normal?.code.length, 7);
  assert.equal(normal?.period, 60);
  const steam = await calcTotpNow(`steam://${secret}`, at);
  assert.equal(steam?.code.length, 5);
  assert.equal(steam?.period, 30);
});

test('server backup warnings localize; unknown warnings pass through', () => {
  assert.ok(localizeBackupWarning(
    '3 attachment(s) were retrieved from the staged copies of a previous failed restore attempt'
  ).includes('3'));
  const skipped = localizeBackupWarning(
    'Unverified manifest: 2 pending attachment(s) had no uploaded blob and were skipped at export; this backup does not contain them'
  );
  assert.ok(skipped.includes('2') && skipped.length > 20);
  const failed = localizeBackupWarning('Backup signature verification failed: signer key mismatch');
  assert.ok(failed.includes('signer key mismatch'), 'detail preserved');
  assert.equal(localizeBackupWarning('some future warning'), 'some future warning');
});

test('template pair compares vars values, route zone and R2 bucket; local copy exempt', () => {
  const template = read('wrangler.kv.toml');
  const pair = { compareRoutes: true, templatePair: true };
  const withVars = (v: string) => template.replace('[vars]', `[vars]\nDISABLE_ICON_DOWNLOAD = "${v}"`);
  assert.ok(compareWranglerConfigs(withVars('1'), withVars('0'), 'wrangler.toml', pair)
    .some((p: string) => p.includes('[vars] key=value')));
  assert.ok(!compareWranglerConfigs(withVars('1'), withVars('0'), 'wrangler.my.toml', { compareRoutes: false })
    .some((p: string) => p.includes('[vars] key=value')), 'local vars values stay free');

  const route = (zoneId: string) =>
    `${template}\n[[routes]]\npattern = "vault.example.com"\ncustom_domain = true\nzone_name = "example.com"\nzone_id = "${zoneId}"\n`;
  assert.ok(compareWranglerConfigs(route('aaa'), route('bbb'), 'wrangler.toml', pair)
    .some((p: string) => p.includes('zone_id')));

  const bucket = (name: string) =>
    `${template}\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "${name}"\n`;
  assert.ok(compareWranglerConfigs(bucket('one'), bucket('two'), 'wrangler.toml', pair)
    .some((p: string) => p.includes('bucket_name')));
  assert.ok(!compareWranglerConfigs(bucket('one'), bucket('two'), 'wrangler.my.toml', { compareRoutes: false })
    .some((p: string) => p.includes('bucket_name')), 'local bucket name stays identity');
});

test('tracked-but-ignored check is full-run only', () => {
  assert.deepEqual(trackedIgnoredProblems([]), []);
  assert.equal(trackedIgnoredProblems(['a.env', 'b.json']).length, 2);
  assert.ok(trackedIgnoredProblems(Array.from({ length: 25 }, (_, i) => `f${i}`)).length <= 21);
  const src = read('scripts/validate-supply-chain.mjs');
  assert.ok(src.includes("if (mode === 'all') summary.push(`${checkTrackedIgnoredFiles()}"));
  assert.ok(src.includes("'ls-files', '-ci', '--exclude-standard'"));
});

test('vite fs.deny anchors and demo scripts use the local gate/wrangler', () => {
  const vite = read('webapp/vite.config.ts');
  for (const pattern of [
    '**/.ssh/**', '**/*.swp', '**/*.jks', '**/.envrc',
    '**/*service-account*.json', '**/*backup-settings*.json',
    '**/attachments/**', '**/credentials/**', '**/secrets/**',
    '**/*_export_*.json', '**/id_dsa*', '**/*.tfstate.*',
  ]) {
    assert.ok(vite.includes(`'${pattern}'`), pattern);
  }
  const pkg = JSON.parse(read('package.json'));
  assert.ok(pkg.scripts['build:demo'].includes('--templates-only'));
  assert.ok(pkg.scripts['deploy:demo'].includes('node node_modules/wrangler/bin/wrangler.js pages deploy'));
  assert.ok(!/(^|&&\s*)wrangler pages/.test(pkg.scripts['deploy:demo']));
});

test('edit-conflict retry: revision baseline, passkey/history fingerprint, one-shot', () => {
  const src = read('webapp/src/lib/api/vault.ts');
  assert.ok(src.includes('draft.revisionDate !== cipher.revisionDate'));
  assert.ok(src.includes('conflictRetryAttempted: true'));
  assert.ok(!src.includes('delete draft.loginFido2Credentials;\n  return'));
  const fingerprint = src.slice(src.indexOf('decryptedContentFingerprint'));
  assert.ok(fingerprint.includes('cipher.login?.fido2Credentials'));
  assert.ok(fingerprint.includes('cipher.passwordHistory'));
});

test('dirty draft link guard wired; focus effect keeps editor draft', () => {
  for (const page of ['webapp/src/components/VaultPage.tsx', 'webapp/src/components/SendsPage.tsx']) {
    assert.ok(read(page).includes('installDirtyDraftLinkGuard(isDraftDirty, requestDiscardDraft)'), page);
  }
  const vault = read('webapp/src/components/VaultPage.tsx');
  assert.ok(vault.includes('if (isEditing || isCreating) return;'));
  const guard = read('webapp/src/lib/dirty-draft-navigation.ts');
  assert.ok(guard.includes("document.addEventListener('click', onClick, true)"));
  assert.ok(guard.includes('url.origin !== window.location.origin'));
});

test('controllerchange toast and chunk error boundary', () => {
  const pwa = read('webapp/src/lib/pwa.ts');
  assert.ok(pwa.includes("addEventListener('controllerchange'"));
  assert.ok(pwa.includes('hadController'));
  assert.ok(pwa.includes("t('txt_app_update_available')"));
  const routes = read('webapp/src/components/AppMainRoutes.tsx');
  assert.equal(routes.split('<ChunkErrorBoundary>').length - 1,
    routes.split('<Suspense ').length - 1);
  assert.ok(read('webapp/src/components/ChunkErrorBoundary.tsx').includes('window.location.reload()'));
});

test('backup UI: localized notes, non-interactive file rows, busy disabling', () => {
  const browser = read('webapp/src/components/backup-center/RemoteBackupBrowser.tsx');
  assert.ok(browser.includes("t('txt_backup_remote_v4_note')"));
  assert.ok(!browser.includes('consuming verification or quota'));
  assert.ok(browser.includes('<span className="backup-browser-entry file">'));
  const panel = read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx');
  assert.ok(panel.includes("t('txt_backup_recovery_key_active_blocked', { keyId:"));
  assert.ok(!panel.includes('A recovery key is already active ('));
  const sidebar = read('webapp/src/components/backup-center/BackupDestinationSidebar.tsx');
  assert.ok(sidebar.includes('disabled={props.disableWhileBusy}'));
  assert.ok(sidebar.includes('aria-expanded={props.showAddChooser}'));
  const center = read('webapp/src/components/BackupCenterPage.tsx');
  assert.ok(center.includes('localizeBackupWarning(warning)'));
  assert.ok(center.includes('formatDateTime(result.exportedAt)'));
});

test('double-submit guards, import snapshot, aria-expanded', () => {
  const settings = read('webapp/src/components/SettingsPage.tsx');
  for (const ref of ['masterPasswordPromptInFlightRef', 'totpEnableInFlightRef', 'changePasswordInFlightRef']) {
    assert.ok(settings.includes(ref), ref);
  }
  assert.ok(settings.includes('aria-expanded={yubiKeyConfigOpen}'));
  const imp = read('webapp/src/components/ImportPage.tsx');
  assert.ok(imp.includes('interface ImportOptionsSnapshot'));
  assert.ok(imp.includes('options: pending.options'));
  assert.ok(imp.includes('const importBusy = isSubmitting || isPasswordSubmitting || isZipPasswordSubmitting'));
  assert.ok(read('webapp/src/components/DomainRulesPage.tsx').includes('aria-expanded={props.expanded}'));
  assert.ok(read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx').includes('aria-expanded={open}'));
});

test('PRF short output refused; key material wiped in finally blocks', () => {
  const passkeys = read('webapp/src/lib/account-passkeys.ts');
  assert.ok(passkeys.includes('MIN_PRF_OUTPUT_BYTES = 32'));
  assert.ok(passkeys.includes('prfOutput.byteLength < MIN_PRF_OUTPUT_BYTES'));
  assert.ok(passkeys.includes('prfResult.byteLength >= MIN_PRF_OUTPUT_BYTES'));
  const hybrid = read('webapp/src/lib/hybrid-kem-passkey.ts');
  assert.ok(hybrid.includes('pair.mlkemSecretKey.fill(0)'));
  assert.ok(hybrid.includes('mlkemSecretKey?.fill(0)'));
  const crypto = read('webapp/src/lib/crypto.ts');
  assert.ok(crypto.includes('keyBytes.fill(0)'));
  assert.ok(crypto.includes('previous.fill(0)'));
});

test('HEAD config/version mirrors GET with empty body', () => {
  const src = read('src/router-public.ts');
  assert.ok(src.includes("(path === '/config' || path === '/api/config') && (method === 'GET' || method === 'HEAD')"));
  assert.ok(src.includes("path === '/api/version' && (method === 'GET' || method === 'HEAD')"));
  assert.ok(src.includes("new Response(null, response)"));
});

test('docs: budget 5/h, fill-assist GET, push default off, variable count, dedupe', () => {
  for (const doc of ['README.md', 'README_ZH.md']) {
    const text = read(doc);
    assert.ok(!text.includes('POST /fill-assist'), doc);
    assert.ok(text.includes('GET /fill-assist/manifest.json'), doc);
    assert.ok(text.includes('ENABLE_PUSH_RELAY=1'), doc);
    assert.ok(!text.includes('10 attempts per 2-minute'), doc);
    assert.ok(!text.includes('每 2 分钟固定窗口最多 10 次'), doc);
  }
  assert.ok(read('README.md').includes('5 attempts per hour'));
  assert.ok(read('README_ZH.md').includes('各 5 次/小时'));
  const zh = read('README_ZH.md');
  assert.equal(zh.split('Bitkey 自有密码面只用最高 NIST 类别').length - 1, 1);
  const contributing = read('CONTRIBUTING.md');
  assert.ok(contributing.startsWith('# Contributing to Bitkey'));
  assert.ok(contributing.includes('## Documentation Sync'));
  assert.ok(contributing.includes('--lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry'));
  for (const doc of ['README.md', 'README_ZH.md', 'Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    assert.ok(read(doc).includes('Deep31440'), doc);
  }
});
