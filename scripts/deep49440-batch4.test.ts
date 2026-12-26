import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { zipSync } from 'fflate';
import { verifyBackupFileIntegrity } from '../webapp/src/lib/api/backup';
import { buildBitwardenCsvString } from '../webapp/src/lib/export-formats';
import { parseBitwardenCsv } from '../webapp/src/lib/import-formats-browser';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
// @ts-expect-error plain .mjs gate, no type declarations
import { compareWranglerConfigs, foreignPackageManagerProblems } from './validate-supply-chain.mjs';

// deep49440 batch 4: frontend / supply-chain / docs fixes (D2, D4-D8,
// C1 frontend half, C6, C8, C9, E1-E3, E6-E8; D3 full retranslation
// deliberately not in this batch). Functional checks where the logic
// is pure; source anchors pin UI wiring with no headless harness.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('D2: backup destination + domain rule drafts guard leaving and refresh', () => {
  const backup = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(backup, /installDirtyDraftLinkGuard\(\s*\(\) => destinationDraftsDirtyRef\.current/);
  assert.match(backup, /destinationDraftsDirty[\s\S]{0,400}addEventListener\('beforeunload'/);
  assert.match(backup, /txt_discard_unsaved_changes/);
  const domain = read('webapp/src/components/DomainRulesPage.tsx');
  assert.match(domain, /installDirtyDraftLinkGuard\(\(\) => rulesDraftDirtyRef\.current, requestDiscardRulesDraft\)/);
  assert.match(domain, /rulesDraftDirty[\s\S]{0,400}addEventListener\('beforeunload'/);
  // Refresh reloads props.rules over the draft: dirty refresh asks first.
  assert.match(domain, /onClick=\{\(\) => requestDiscardRulesDraft\(props\.onRefresh\)\}/);
});

test('D4: admin api errors use parseErrorMessage with localized fallbacks', () => {
  const admin = read('webapp/src/lib/api/admin.ts');
  assert.doesNotMatch(admin, /throw new Error\('[A-Z]/);
  for (const key of [
    'txt_admin_load_users_failed',
    'txt_admin_load_invites_failed',
    'txt_create_invite_failed',
    'txt_delete_invite_failed',
    'txt_delete_invalid_invites_failed',
    'txt_delete_all_invites_failed',
    'txt_admin_update_user_status_failed',
    'txt_admin_delete_user_failed',
    'txt_admin_load_audit_logs_failed',
    'txt_admin_load_audit_log_settings_failed',
    'txt_admin_save_audit_log_settings_failed',
    'txt_admin_clear_audit_logs_failed',
  ]) {
    assert.match(admin, new RegExp(`parseErrorMessage\\(resp, t\\('${key}'\\)\\)`), key);
  }
});

test('D5/D6: link text is localized, decorative logos have empty alt, local errors alert', () => {
  const detail = read('webapp/src/components/backup-center/BackupDestinationDetail.tsx');
  assert.doesNotMatch(detail, />My Page<\/a>|>Buckets<\/a>|>Application Keys<\/a>/);
  assert.match(detail, /txt_backup_recommend_infinicloud_my_page_link/);
  assert.match(detail, /txt_backup_recommend_backblaze_buckets_link/);
  assert.match(detail, /txt_backup_recommend_backblaze_application_keys_link/);
  for (const page of [
    'webapp/src/components/AppAuthenticatedShell.tsx',
    'webapp/src/components/NotFoundPage.tsx',
    'webapp/src/components/StandalonePageFrame.tsx',
  ]) {
    assert.doesNotMatch(read(page), /alt="Bitkey logo"/, page);
    assert.match(read(page), /alt=""/, page);
  }
  for (const page of [
    'webapp/src/components/AdminPage.tsx',
    'webapp/src/components/LogCenterPage.tsx',
    'webapp/src/components/PublicSendPage.tsx',
    'webapp/src/components/SecurityDevicesPage.tsx',
    'webapp/src/components/vault/VaultEditor.tsx',
  ]) {
    const source = read(page);
    const errors = source.match(/className="local-error"[^>]*>/g) || [];
    assert.ok(errors.length >= 1, page);
    for (const tag of errors) assert.match(tag, /role="alert"/, `${page}: ${tag}`);
  }
});

test('new i18n keys exist in all 11 locales', () => {
  const keys = [
    'txt_admin_load_users_failed',
    'txt_admin_load_invites_failed',
    'txt_admin_update_user_status_failed',
    'txt_admin_delete_user_failed',
    'txt_admin_load_audit_logs_failed',
    'txt_admin_load_audit_log_settings_failed',
    'txt_admin_save_audit_log_settings_failed',
    'txt_admin_clear_audit_logs_failed',
    'txt_backup_recommend_infinicloud_my_page_link',
    'txt_backup_recommend_backblaze_buckets_link',
    'txt_backup_recommend_backblaze_application_keys_link',
    'txt_backup_replace_confirm_attachments_deleted',
  ];
  for (const locale of ['en', 'zh-CN', 'zh-TW', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv']) {
    const source = read(`webapp/src/lib/i18n/locales/${locale}.ts`);
    for (const key of keys) {
      assert.match(source, new RegExp(`"${key}": "[^"]+"`), `${locale} ${key}`);
    }
  }
});

test('D7: mobile sidebar Escape + focus in/restore on both pages', () => {
  const hook = read('webapp/src/lib/mobile-sidebar.ts');
  assert.match(hook, /event\.key !== 'Escape' \|\| event\.isComposing/);
  assert.match(hook, /restoreFocusRef/);
  assert.match(hook, /mobile-sidebar-toggle/);
  for (const page of ['webapp/src/components/VaultPage.tsx', 'webapp/src/components/SendsPage.tsx']) {
    assert.match(read(page), /useMobileSidebarFocus<HTMLElement>\(\s*isMobileLayout && mobileSidebarOpen/, page);
  }
  assert.match(read('webapp/src/components/vault/VaultSidebar.tsx'), /ref=\{props\.sidebarRef\}/);
});

test('D8: restore progress overlay takes the body scroll lock', () => {
  const backup = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(backup, /useDialogLifecycle\(!!restoreProgress, null\)/);
});

test('C1: local integrity reads manifest includes.attachments', async () => {
  const archive = (includes: unknown) => zipSync({
    'manifest.json': new TextEncoder().encode(JSON.stringify({
      exportedAt: new Date().toISOString(),
      ...(includes === undefined ? {} : { includes }),
    })),
    'db.json': new TextEncoder().encode('{}'),
  });
  assert.equal(
    (await verifyBackupFileIntegrity(archive({ attachments: false }), 'backup.zip')).includesAttachments,
    false
  );
  assert.equal(
    (await verifyBackupFileIntegrity(archive({ attachments: true }), 'backup.zip')).includesAttachments,
    true
  );
  // Absent / non-boolean stays unknown, never guessed.
  assert.equal(
    (await verifyBackupFileIntegrity(archive(undefined), 'backup.zip')).includesAttachments,
    null
  );
  assert.equal(
    (await verifyBackupFileIntegrity(archive({ attachments: 'yes' }), 'backup.zip')).includesAttachments,
    null
  );
  // Replace confirmations mention attachment deletion when excluded.
  const backup = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(backup, /includesAttachments === false \? ` \$\{t\('txt_backup_replace_confirm_attachments_deleted'\)\}`/);
  assert.match(backup, /remoteRestoreIncludesAttachments === false/);
  assert.match(backup, /payload\.includesAttachments \?\? payload\.integrity\.includesAttachments/);
});

test('C6: plaintext import keeps creationDate', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1,
      name: 'Example',
      creationDate: '2020-01-02T03:04:05.000Z',
      login: { username: 'u', password: 'p', uris: [] },
    }, {
      type: 2,
      name: 'Note',
      creationDate: 12345,
      secureNote: { type: 0 },
    }],
  });
  assert.equal(payload.ciphers[0].creationDate, '2020-01-02T03:04:05.000Z');
  assert.equal(payload.ciphers[1].creationDate, null);
  // The plaintext pipeline passes it to the server like the state dates.
  assert.match(
    read('webapp/src/hooks/useVaultSendActions.ts'),
    /\['deletedDate', 'archivedDate', 'creationDate'\]/
  );
});

test('C8: CSV extension round-trips secureNote.type and creationDate', () => {
  const csv = buildBitwardenCsvString({
    folders: [],
    items: [{
      type: 2,
      name: 'Note',
      notes: 'body',
      favorite: false,
      reprompt: 0,
      secureNote: { type: 1 },
      creationDate: '2019-05-06T07:08:09.000Z',
      fields: [],
    }, {
      type: 1,
      name: 'Login',
      notes: null,
      favorite: false,
      reprompt: 0,
      creationDate: '2018-03-04T05:06:07.000Z',
      login: { username: 'u', password: 'p', totp: null, uris: [] },
      fields: [],
    }],
  });
  const payload = parseBitwardenCsv(csv);
  assert.equal(payload.ciphers.length, 2);
  const note = payload.ciphers.find((c) => c.type === 2) as Record<string, unknown>;
  const login = payload.ciphers.find((c) => c.type === 1) as Record<string, unknown>;
  assert.deepEqual(note.secureNote, { type: 1 });
  assert.equal(note.creationDate, '2019-05-06T07:08:09.000Z');
  assert.equal(login.creationDate, '2018-03-04T05:06:07.000Z');
});

test('C9: recovery key panel does not claim none_active before load', () => {
  const panel = read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx');
  assert.match(panel, /activeKeyUnavailable \|\| !activeKeyLoaded \? null/);
  assert.match(panel, /setActiveKeyLoaded\(true\)/);
});

test('E1: foreign package manager files are rejected', () => {
  assert.deepEqual(foreignPackageManagerProblems([]), []);
  const problems = foreignPackageManagerProblems(['yarn.lock', 'pnpm-workspace.yaml']);
  assert.equal(problems.length, 2);
  assert.match(problems[0], /^yarn\.lock: present/);
  const gate = read('scripts/validate-supply-chain.mjs');
  assert.match(gate, /rejectForeignPackageManagerFiles\(\)/);
  assert.match(gate, /'bun\.lockb'/);
  assert.match(gate, /'deno\.lock'/);
  assert.match(gate, /packageManager/);
});

test('E2: ensure-kv fails when both candidate namespaces exist', () => {
  const ensureKv = read('scripts/ensure-kv.cjs');
  assert.match(ensureKv, /bareHit && suffixedHit/);
  assert.match(ensureKv, /refusing to guess which one holds the attachments/);
});

test('E3: template pinned values include keep_vars/compatibility_flags/crons', () => {
  const template = read('wrangler.kv.toml');
  const pair = { compareRoutes: true, templatePair: true };
  assert.deepEqual(compareWranglerConfigs(template, template, 'wrangler.toml', pair), []);
  for (const [from, to, key] of [
    ['keep_vars = true', 'keep_vars = false', 'keep_vars'],
    ['compatibility_flags = ["nodejs_compat"]', 'compatibility_flags = []', 'compatibility_flags'],
    ['crons = [ "*/5 * * * *" ]', 'crons = [ "0 * * * *" ]', 'crons'],
  ] as const) {
    // Same wrong value in BOTH templates: drift comparison alone
    // would pass, the pinned check must fail.
    const mutated = template.replace(from, to);
    assert.notEqual(mutated, template, key);
    const problems = compareWranglerConfigs(mutated, mutated, 'wrangler.toml', pair);
    assert.ok(
      problems.some((p: string) => new RegExp(`${key} must be`).test(p)),
      `${key}: ${problems.join('; ')}`
    );
  }
});

test('E6: public html/js/md publish by exact filename whitelist', () => {
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /PUBLIC_CODE_ASSET_ALLOWLIST/);
  assert.match(vite, /'webauthn-connector\.html'/);
  assert.match(vite, /'payment-logos\/NOTICE\.md'/);
  assert.match(vite, /PUBLIC_CODE_ASSET_EXTENSIONS\.has\(ext\) && !PUBLIC_CODE_ASSET_ALLOWLIST\.has\(rel\)/);
});

test('E7: fs.deny/gitignore gaps closed and anchored in MUST_IGNORE', () => {
  const gitignore = read('.gitignore');
  for (const pattern of ['*.crt', '*.cer', 'backup.md', 'vault.html', 'backup.xlsx', '*totp*.json']) {
    assert.match(gitignore, new RegExp(`^${pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'm'), pattern);
  }
  const vite = read('webapp/vite.config.ts');
  for (const pattern of ['**/backup.json', '**/backup.txt', '**/*.crt', '**/vault.html', '**/*totp*.json']) {
    assert.match(vite, new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), pattern);
  }
  const gate = read('scripts/validate-supply-chain.mjs');
  for (const anchor of ['cert.crt', 'backup.md', 'vault.html', 'backup.xlsx', 'nested/credentials/prod.json']) {
    assert.match(gate, new RegExp(`'${anchor.replace(/\//g, '\\/')}'`), anchor);
  }
});

test('E8: guides list the three optional variables and the count accounting', () => {
  const en = read('Bitkey-Beginners-Guide.md');
  for (const name of ['HIDE_WEB_VAULT', 'DISABLE_ICON_DOWNLOAD', 'ENABLE_PUSH_RELAY']) {
    assert.match(en, new RegExp(`\\| \`${name}\` \\| Optional:`), name);
  }
  assert.match(en, /required set is five variables/);
  assert.match(en, /Remote backups add three more/);
  const zh = read('Bitkey-新手部署教程.md');
  for (const name of ['HIDE_WEB_VAULT', 'DISABLE_ICON_DOWNLOAD', 'ENABLE_PUSH_RELAY']) {
    assert.match(zh, new RegExp(name), name);
  }
  const example = read('.dev.vars.example');
  assert.match(example, /without remote\s*\n# backups, production needs five variables/);
  assert.match(example, /Remote backups add three more/);
  assert.match(example, /leftover placeholder value\s*\n# fails the whole site closed/);
});
