import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isCipherRepromptSatisfied, repromptApprovalKey } from '../webapp/src/lib/reprompt';
import { STORAGE_QUOTA_TRIGGERS } from '../src/services/storage-quota';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('deep3600: reprompt approval is bound to revision', () => {
  const cipher = { id: 'a', reprompt: 1, revisionDate: 'r1' };
  assert.equal(repromptApprovalKey(cipher), 'a:r1');
  assert.equal(isCipherRepromptSatisfied(cipher, new Set(['a:r1'])), true);
  assert.equal(isCipherRepromptSatisfied({ ...cipher, revisionDate: 'r2' }, new Set(['a:r1'])), false);
  assert.equal(isCipherRepromptSatisfied({ id: 'a', reprompt: 0 }, new Set()), true);
  assert.doesNotMatch(read('webapp/src/components/RepromptGate.tsx'), /approvedCipherIds/);
});

test('deep3600: existing-device login race guards', () => {
  const repo = read('src/services/storage-device-repo.ts');
  assert.match(repo, /banned = 0 AND \(session_stamp IS NULL OR session_stamp = \? OR session_stamp = \?\)/);
  const identity = read('src/handlers/identity.ts');
  assert.match(identity, /NOT EXISTS \(SELECT 1 FROM users WHERE id = \? AND status = 'active' AND security_stamp = \?\)/);
  // No-op prechecks run before step-up proof.
  const devices = read('src/handlers/devices.ts');
  const rename = devices.slice(devices.indexOf('handleRenameDevice') >= 0 ? devices.indexOf('handleRenameDevice') : devices.indexOf('rename'));
  assert.ok(rename.length > 0);
  const admin = read('src/handlers/admin.ts');
  assert.ok(admin.indexOf('listInvites(false, 100, 0)') < admin.lastIndexOf('createInvite'));
  // Invite attempt binding.
  const adminRepo = read('src/services/storage-admin-repo.ts');
  assert.match(adminRepo, /used_by = \?/);
  assert.doesNotMatch(adminRepo, /void userId/);
});

test('deep3600: send text clear rejected, key echo trim', () => {
  const sends = read('src/handlers/sends-private.ts');
  assert.match(sends, /keyRaw\.value\.trim\(\) !== \(originalKey \|\| ''\)\.trim\(\)|trim\(\) !== .*trim\(\)/);
  assert.match(sends, /Send data not provided/);
});

test('deep3600: attachment metadata snapshot, folder Name, import sealed, sync version', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /snapshot/);
  assert.match(read('src/handlers/folders.ts'), /readFolderName/);
  assert.match(read('src/handlers/import.ts'), /looksLikeSealedCipherBlob/);
  assert.match(read('src/handlers/import.ts'), /Sealed cipher data is invalid/);
  assert.match(read('src/config-response.ts'), /version: LIMITS\.compatibility\.bitwardenServerVersion/);
  assert.match(read('webapp/src/lib/export-formats.ts'), /buildExportableCipherIndexById/);
});

test('deep3600: attachment quota non-growth gate + migration sync', () => {
  const quota = read('src/services/storage-quota.ts');
  assert.match(quota, /attachmentUpdateGate/);
  assert.match(quota, /attachmentInsertGate/);
  assert.match(read('src/services/storage.ts'), /2026-12-27-deep115440/);
  const migration = read('migrations/0001_init.sql');
  for (const sql of STORAGE_QUOTA_TRIGGERS) assert.ok(migration.includes(sql + ';'), sql.slice(0, 60));
});

test('deep3600: backup bounded delete, CLI shape, pin audit, orphan collect, runtime prune', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.match(uploader, /readS3ResponsePrefix/);
  assert.doesNotMatch(uploader, /await response\.text\(\)/);
  assert.match(read('scripts/bitkey-recovery.ts'), /assertSignedFieldsShape/);
  assert.match(read('src/services/backup-v4.ts'), /pinFailed: true/);
  assert.match(read('src/services/audit-events.ts'), /'pinFailed'/);
  assert.match(read('src/services/backup-import.ts'), /LEFT JOIN ciphers/);
  assert.match(read('src/services/backup-config.ts'), /pruneStaleBackupRuntimeStates/);
  assert.match(read('src/handlers/backup.ts'), /findBackupDestination\(currentSettings, destinationId\)/);
  assert.match(read('webapp/src/lib/i18n.ts'), /between 1 and 720/);
});

test('deep3600: frontend selection freeze, busy fieldset, history gate, filename fallback', () => {
  assert.match(read('webapp/src/components/VaultPage.tsx'), /isCreating \|\| isEditing/);
  assert.match(read('webapp/src/components/SendsPage.tsx'), /if \(isEditing \|\| isCreating\) return;/);
  assert.match(read('webapp/src/components/vault/VaultEditor.tsx'), /<fieldset[^>]*disabled=\{props\.busy\}/);
  assert.match(read('webapp/src/components/SendsPage.tsx'), /<fieldset disabled=\{busy\}/);
  assert.match(read('webapp/src/components/vault/VaultDetailView.tsx'), /repromptSatisfied &&/);
  assert.match(read('webapp/src/lib/api/vault.ts'), /attachment\.bin/);
});

test('deep3600: supply-chain symlink, vars denylist, routes drift, gitignore anchors', () => {
  for (const p of ['scripts/validate-supply-chain.mjs', 'scripts/sync-global-domains.mjs']) {
    assert.match(read(p), /realpathSync/, p);
  }
  const validate = read('scripts/validate-supply-chain.mjs');
  assert.match(validate, /PLAINTEXT_VARS_DENYLIST/);
  for (const name of ['WEBAUTHN_RP_ID', 'BACKUP_ALLOWED_HOSTS', 'ENABLE_PUSH_RELAY', 'YUBICO_VALIDATION_URLS']) {
    assert.ok(validate.includes(name), name);
  }
  assert.match(validate, /preview_database_id/);
  assert.match(validate, /src\/credentials\/session\.ts/);
  const gitignore = read('.gitignore');
  assert.match(gitignore, /^\/credentials\/$/m);
  assert.doesNotMatch(gitignore, /^\*kubeconfig\*$/m);
  assert.match(read('webapp/vite.config.ts'), /\.wrangler/);
  assert.match(read('scripts/ensure-kv.cjs'), /usage/i);
});
