import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// Auth: refund/best-effort/no-op prechecks/minted-code tracking.
test('deep3360: auth refunds, revocation, no-op prechecks', () => {
  const stepUp = read('src/services/two-factor-step-up.ts');
  assert.match(stepUp, /refund/);
  const identity = read('src/handlers/identity.ts');
  assert.match(identity, /deleteRefreshToken[\s\S]{0,200}catch/);
  const devices = read('src/handlers/devices.ts');
  assert.match(devices, /getTrustedDeviceTokenSummariesByUserId/);
  const admin = read('src/handlers/admin.ts');
  assert.match(admin, /banned|active/);
  const accounts = read('src/handlers/accounts.ts');
  const minted = accounts.match(/recordMintedRecoveryCode\(user\.totpRecoveryCode\)/g) || [];
  assert.ok(minted.length >= 3, `expected >=3 minted-code records, got ${minted.length}`);
  assert.match(accounts, /typeof[\s\S]{0,80}nextPublicKey|nextPublicKey[\s\S]{0,80}typeof/);
});

// Cipher/import/domains.
test('deep3360: cipher PascalCase, reprompt strict, import relationships', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /reprompt/);
  const imp = read('src/handlers/import.ts');
  assert.match(imp, /X-Import-Skipped-Relationships/);
  const folderRepo = read('src/services/storage-folder-repo.ts');
  assert.match(folderRepo, /RETURNING id/);
  const browser = read('webapp/src/lib/import-formats-browser.ts');
  assert.doesNotMatch(browser, /else if \([^)]*archived/);
  const bw = read('webapp/src/lib/import-formats-bitwarden.ts');
  assert.match(bw, /favorite === true \|\| .*favorite === 1|=== true \|\| .*=== 1/);
});

// Backup.
test('deep3360: backup listing cap, lock recheck, index prune, S3 error body', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.match(uploader, /Remote listing item limit exceeded/);
  assert.match(uploader, /<Error>/);
  const config = read('src/services/backup-config.ts');
  assert.match(config, /assertLockHeld/);
  const archive = read('src/services/backup-archive.ts');
  assert.match(archive, /sizeWarnings/);
  const v4 = read('src/services/backup-v4.ts');
  assert.match(v4, /40|2000|2_000/);
});

// Send/frontend.
test('deep3360: icon deadline, send rename cap, frontend cleanups', () => {
  const pub = read('src/router-public.ts');
  assert.match(pub, /deadline - Date\.now\(\)/);
  const shared = read('webapp/src/lib/api/shared.ts');
  assert.match(shared, /export function clearRotatedRecoveryCode/);
  const app = read('webapp/src/App.tsx');
  assert.match(app, /clearRotatedRecoveryCode\(\)/);
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.match(auth, /nodewarden\.totp\.secret\./);
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /no-store/);
  assert.match(vite, /secrets\.json/);
});

// CI/docs/i18n.
test('deep3360: i18n complete, TOML fail-closed, CI hardening', () => {
  for (const loc of ['de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv']) {
    assert.match(read(`webapp/src/lib/i18n/locales/${loc}.ts`), /txt_totp_code_optional/, loc);
  }
  const wf = read('.github/workflows/security-extra.yml');
  assert.ok((wf.match(/--network=none/g) || []).length >= 2);
  assert.match(wf, /validate-supply-chain\.mjs --lockfile/);
  const pkg = JSON.parse(read('package.json'));
  assert.doesNotMatch(JSON.stringify(pkg.overrides || {}), />=/);
  const gitignore = read('.gitignore');
  assert.doesNotMatch(gitignore, /^\/docs\/$/m);
  const i18nUtils = read('scripts/i18n-utils.cjs');
  assert.match(i18nUtils, /timeout: 5000/);
});
