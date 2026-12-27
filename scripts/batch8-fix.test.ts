import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { getAccountPasskeyRpConfig, isValidWebAuthnRpId } from '../src/utils/account-passkeys';
import { validationUrls, YUBICO_MAX_VALIDATION_URLS } from '../src/utils/yubico-otp';
import { getAuthorizedDevices } from '../webapp/src/lib/api/auth';
import type { Env } from '../src/types';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('menu/tabs/search semantics, h1, aria-current, document title', () => {
  const shell = read('webapp/src/components/AppAuthenticatedShell.tsx');
  assert.match(shell, /<nav className="side-nav-main" aria-label=/);
  assert.match(shell, /<h1 className="mobile-page-title">/);
  assert.ok((shell.match(/aria-current=/g) || []).length >= 7);
  const settings = read('webapp/src/components/SettingsPage.tsx');
  assert.match(settings, /role="tablist"/);
  assert.match(settings, /role="tab"[\s\S]*aria-selected=/);
  assert.match(settings, /role="tabpanel"/);
  for (const path of [
    'webapp/src/components/vault/VaultListPanel.tsx',
    'webapp/src/components/SendsPage.tsx',
    'webapp/src/components/DomainRulesPage.tsx',
    'webapp/src/components/LogCenterPage.tsx',
  ]) assert.match(read(path), /type="search"/, path);
  assert.match(read('webapp/src/App.tsx'), /document\.title = phase === 'app'/);
});

test('offline unlock checkbox resyncs; dialog closing restores focus inert', () => {
  const settings = read('webapp/src/components/SettingsPage.tsx');
  assert.match(settings, /OFFLINE_UNLOCK_OPT_IN_KEY/);
  assert.match(settings, /addEventListener\('storage', onStorage\)/);
  const dialog = read('webapp/src/components/ConfirmDialog.tsx');
  assert.match(dialog, /aria-hidden=\{closing \|\| undefined\}/);
  assert.match(dialog, /closing \? \{ inert: true \}/);
  assert.match(dialog, /Restore focus the moment closing starts/);
});

test('theme and language sync across tabs', () => {
  assert.match(read('webapp/src/App.tsx'), /event\.key === THEME_STORAGE_KEY/);
  const i18n = read('webapp/src/lib/i18n.ts');
  assert.match(i18n, /localeStorageSyncInstalled/);
  assert.match(i18n, /event\.newValue !== locale\) window\.location\.reload\(\)/);
});

test('backup exists failure aborts before upload, no residual ZIP', () => {
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /Remote backup existence check failed/);
  assert.doesNotMatch(backup, /remoteSession\.exists\(archive\.fileName\)\.catch\(\(\) => true\)/);
});

test('WEBAUTHN_RP_ID syntax validation', () => {
  assert.equal(isValidWebAuthnRpId('vault.example.com'), true);
  assert.equal(isValidWebAuthnRpId('example.com'), true);
  for (const bad of ['https://vault.example.com', 'vault.example.com:443', 'vault.example.com/', '*.example.com', 'vault_example.com', '-bad.example.com', 'vault.example.com.', 'VAULT.example.com', '']) {
    assert.equal(isValidWebAuthnRpId(bad), false, bad);
  }
  const request = new Request('https://vault.example.com/');
  const bad = getAccountPasskeyRpConfig(request, { WEBAUTHN_RP_ID: 'https://evil.example.com' } as Env);
  assert.equal(bad.rpId, 'vault.example.com');
  assert.equal(bad.origins.some((origin) => origin === 'https://evil.example.com'), false);
  const good = getAccountPasskeyRpConfig(request, { WEBAUTHN_RP_ID: 'example.com' } as Env);
  assert.equal(good.rpId, 'example.com');
  assert.ok(good.origins.some((origin) => origin === 'https://example.com'));
});

test('YUBICO_VALIDATION_URLS capped', () => {
  const many = Array.from({ length: 12 }, (_, i) => `https://mirror-${i}.example.test/verify`).join(',');
  const urls = validationUrls({ YUBICO_VALIDATION_URLS: many } as Env);
  assert.equal(urls.length, YUBICO_MAX_VALIDATION_URLS);
  const long = `https://example.test/${'a'.repeat(3000)}`;
  // Over-long entry is dropped; configured-but-unusable fails closed (deep31440).
  assert.equal(validationUrls({ YUBICO_VALIDATION_URLS: long } as Env).length, 0);
});

test('vite fs.deny synced with gitignore final-low shapes', () => {
  const vite = read('webapp/vite.config.ts');
  const gitignore = read('.gitignore');
  const section = (gitignore.split('# final-low:')[1] || '').split('\n\n# ')[0];
  const shapes = section.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#') && !line.includes(' '));
  assert.ok(shapes.length >= 30);
  for (const shape of shapes) assert.ok(vite.includes(`'**/${shape}'`), shape);
  // deep18240: the deep14640 .gitignore segment (separator-less zip
  // renames + local wrangler config) must stay synced too — the two
  // shapes that were missing from fs.deny are named explicitly.
  const deep14640Section = (gitignore.split('# deep14640:')[1] || '').split('\n\n# ')[0];
  const deep14640Shapes = deep14640Section.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#') && !line.includes(' '));
  assert.ok(deep14640Shapes.length >= 4);
  for (const shape of ['vault*.zip', 'wrangler.toml.local']) {
    assert.ok(deep14640Shapes.includes(shape), shape);
  }
  for (const shape of deep14640Shapes) assert.ok(vite.includes(`'**/${shape}'`), shape);
});

test('backup restore progress overlay is a modal dialog with focus trap', () => {
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(page, /import ConfirmDialog, \{ useDialogFocusTrap, useDialogLifecycle \} from '@\/components\/ConfirmDialog';/);
  assert.match(page, /const restoreProgressTrap = useDialogFocusTrap<HTMLElement>\(!!restoreProgress\);/);
  assert.match(
    page,
    /<section ref=\{restoreProgressTrap\.ref\} tabIndex=\{-1\} onKeyDown=\{restoreProgressTrap\.onKeyDown\} className="restore-progress-card restore-progress-modal" role="dialog" aria-modal="true" aria-label=\{t\(getBackupProgressTitleKey\(restoreProgress\)\)\}>/,
  );
});

test('encryptedPrivateKey length cap on key rotation paths', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /body\.encryptedPrivateKey\.length > 16384/);
  assert.match(accounts, /nextPrivateKey\.length > 16384/);
});

test('authorized devices pagination merges and de-duplicates', async () => {
  const pages: Record<string, unknown> = {
    '/api/devices/authorized': {
      data: [{ id: '1', identifier: 'a' }, { id: '2', identifier: 'b' }],
      continuationToken: 'tok1',
    },
    '/api/devices/authorized?pageSize=500&continuationToken=tok1': {
      data: [{ id: '2', identifier: 'b' }, { id: '3', identifier: 'c' }],
      continuationToken: null,
    },
  };
  const devices = await getAuthorizedDevices(async (path: string) =>
    Response.json(pages[path] ?? { data: [] }));
  assert.deepEqual(devices.map((d) => d.identifier), ['a', 'b', 'c']);
});
