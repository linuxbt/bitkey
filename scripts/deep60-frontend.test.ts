import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cipherRequiresReprompt, isCipherRepromptSatisfied } from '../webapp/src/lib/reprompt';
import { bumpLockGeneration, getLockGeneration, isLockGenerationCurrent } from '../webapp/src/lib/lock-generation';
import { assessFreshVaultSnapshotForExport, assessVaultExportReadiness } from '../webapp/src/lib/vault-export-readiness';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- (14) reprompt predicate: same water level as the vault detail view ---

test('reprompt predicate matches detail view: only reprompt===1 is gated', () => {
  assert.equal(cipherRequiresReprompt({ reprompt: 1 }), true);
  assert.equal(cipherRequiresReprompt({ reprompt: 0 }), false);
  assert.equal(cipherRequiresReprompt({ reprompt: undefined }), false);
  assert.equal(cipherRequiresReprompt({ reprompt: null }), false);
  assert.equal(cipherRequiresReprompt(null), false);
  assert.equal(cipherRequiresReprompt(undefined), false);
});

test('reprompt approval is per cipher and never bulk-approves', () => {
  const gated = { id: 'a', reprompt: 1 };
  const otherGated = { id: 'b', reprompt: 1 };
  const plain = { id: 'c', reprompt: 0 };
  assert.equal(isCipherRepromptSatisfied(gated, new Set()), false);
  assert.equal(isCipherRepromptSatisfied(gated, new Set(['a:'])), true);
  // Approving one reprompt cipher must not approve another.
  assert.equal(isCipherRepromptSatisfied(otherGated, new Set(['a:'])), false);
  assert.equal(isCipherRepromptSatisfied(plain, new Set()), true);
  assert.equal(isCipherRepromptSatisfied(null, new Set(['a:'])), false);
});

// --- (13) lock/logout must not leave a confirm executable ---

test('lock and logout clear confirm and disable-TOTP dialog state', () => {
  const app = read('webapp/src/App.tsx');
  const lockBody = app.slice(app.indexOf('function lockCurrentSession'), app.indexOf('function handleLock'));
  assert.match(lockBody, /setConfirm\(null\);/);
  assert.match(lockBody, /setDisableTotpOpen\(false\);/);
  assert.match(lockBody, /setDisableTotpPassword\(''\);/);
  assert.match(lockBody, /setDisableTotpStepUpCode\(''\);/);
  const logoutBody = app.slice(app.indexOf('function logoutNow'), app.indexOf('function handleLogout'));
  assert.match(logoutBody, /setConfirm\(null\);/);
  assert.match(logoutBody, /setDisableTotpOpen\(false\);/);
  assert.match(logoutBody, /setDisableTotpPassword\(''\);/);
  assert.match(logoutBody, /setDisableTotpStepUpCode\(''\);/);
});

test('non-app phases render sensitive confirms inert; only the password hint is exempt', () => {
  const app = read('webapp/src/App.tsx');
  // Auth-phase (login/register/locked) overlays are confirmLocked...
  assert.match(app, /confirm=\{confirm\}\s+confirmLocked/);
  // ...and the only allowWhenLocked confirm is the benign password hint,
  // whose onConfirm merely closes the dialog.
  assert.equal(app.match(/allowWhenLocked: true/g)?.length, 1);
  assert.match(app, /allowWhenLocked: true,\s+onConfirm: \(\) => setConfirm\(null\)/);
  // The change-master-password confirm (closure captures entered
  // passwords) must not opt out of the lock gate.
  const accountActions = read('webapp/src/hooks/useAccountSecurityActions.ts');
  assert.doesNotMatch(accountActions, /allowWhenLocked/);

  const overlays = read('webapp/src/components/AppGlobalOverlays.tsx');
  assert.match(
    overlays,
    /const visibleConfirm = props\.confirm && \(!props\.confirmLocked \|\| props\.confirm\.allowWhenLocked\)/
  );
  // The dialog is driven solely by visibleConfirm, and confirming with no
  // visible confirm is a no-op.
  assert.match(overlays, /open=\{!!visibleConfirm\}/);
  assert.match(overlays, /onConfirm=\{\(\) => \{\s+if \(!visibleConfirm\) return;/);
  assert.doesNotMatch(overlays, /props\.confirm\?\./);
});

// --- (14) TOTP page and password-health page enforce reprompt ---

test('reprompt gate verifies master password before running the queued action', () => {
  const gate = read('webapp/src/components/RepromptGate.tsx');
  assert.match(gate, /await options\.onVerifyMasterPassword\(options\.emailForReprompt, repromptPassword\);/);
  // Approval is recorded per cipher, then the queued reveal/copy runs.
  assert.match(gate, /next\.add\(approvalKey\);/);
  assert.match(gate, /action\?\.\(\);/);
  // Unsatisfied ciphers open the dialog instead of running the action.
  assert.match(gate, /if \(isCipherRepromptSatisfied\(cipher, approvedCipherKeys\)\) return true;/);
  assert.match(gate, /setPendingApprovalKey\(repromptApprovalKey\(cipher\)\);\s+return false;/);
});

test('TOTP page masks, does not compute, and gates copy for reprompt ciphers', () => {
  const page = read('webapp/src/components/TotpCodesPage.tsx');
  // Display: masked until satisfied.
  assert.match(page, /!props\.repromptSatisfied \? '••• •••'/);
  assert.match(page, /repromptSatisfied=\{reprompt\.isSatisfied\(cipher\)\}/);
  // Codes for unapproved reprompt ciphers are not even computed.
  assert.match(page, /const visibleItems = totpItems\.filter\(\s+\(cipher\) => !cipherRequiresReprompt\(cipher\) \|\| approvedCipherKeys\.has\(repromptApprovalKey\(cipher\)\)/);
  // Copy goes through the gate; the raw copy helper is only reached via it.
  assert.match(page, /if \(!reprompt\.ensureReprompt\(cipher, \(\) => void doCopyCode\(cipher\)\)\) return;/);
  assert.equal(page.match(/doCopyCode\(cipher\)/g)?.length, 2);
  assert.match(page, /<RepromptDialog \{\.\.\.reprompt\.repromptDialogProps\} \/>/);
});

test('password-health page gates single reveal and never bulk-reveals reprompt ciphers', () => {
  const page = read('webapp/src/components/PasswordSecurityPage.tsx');
  // Single reveal prompts first for reprompt ciphers.
  assert.match(page, /if \(!reprompt\.ensureReprompt\(cipher, \(\) => revealPassword\(cipherId\)\)\) return;/);
  // Show-all only reveals already-satisfied ciphers.
  assert.match(page, /const revealableItems = \(report\?\.items \|\| \[\]\)\.filter/);
  assert.match(page, /reprompt\.isSatisfied\(cipher\)/);
  assert.match(page, /new Set\(revealableItems\.map\(\(item\) => item\.cipherId\)\)/);
  assert.doesNotMatch(page, /new Set\(report\.items\.map/);
  // Render guard: even a stale revealed id stays masked while unsatisfied.
  assert.match(
    page,
    /const passwordVisible = revealedPasswordIds\.has\(item\.cipherId\) && !!cipher && reprompt\.isSatisfied\(cipher\);/
  );
  assert.match(page, /<RepromptDialog \{\.\.\.reprompt\.repromptDialogProps\} \/>/);
});

test('routes wire the same master-password verifier used by vault detail reprompt', () => {
  const routes = read('webapp/src/components/AppMainRoutes.tsx');
  // Vault detail, settings, TOTP page, password-health page.
  assert.equal(routes.match(/onVerifyMasterPassword=\{props\.onVerifyMasterPassword\}/g)?.length, 4);
  assert.equal(routes.match(/emailForReprompt=\{props\.profile\?\.email \|\| props\.session\?\.email \|\| ''\}/g)?.length, 3);
});


// --- export readiness gate + lock generation guard ---

test('export readiness blocks unloaded or undecrypted vault, allows settled vault', () => {
  const base = {
    encryptedFolders: [{}],
    encryptedCiphers: [{}, {}],
    decryptedFolderCount: 1,
    decryptedCipherCount: 2,
    decryptDone: true,
    decryptError: false,
  };
  assert.equal(assessVaultExportReadiness(base), null);
  // Query not resolved yet: undefined must block, not coerce to empty arrays.
  assert.equal(assessVaultExportReadiness({ ...base, encryptedCiphers: undefined }), 'not-loaded');
  assert.equal(assessVaultExportReadiness({ ...base, encryptedFolders: undefined }), 'not-loaded');
  assert.equal(assessVaultExportReadiness({ ...base, decryptDone: false }), 'decrypt-incomplete');
  assert.equal(assessVaultExportReadiness({ ...base, decryptError: true }), 'decrypt-incomplete');
  // Decrypted side lagging the encrypted snapshot (decrypt still running or
  // an optimistic patch not yet settled) blocks.
  assert.equal(assessVaultExportReadiness({ ...base, decryptedCipherCount: 1 }), 'decrypt-incomplete');
  assert.equal(assessVaultExportReadiness({ ...base, decryptedFolderCount: 0 }), 'decrypt-incomplete');
});

test('fresh snapshot gate blocks empty vault export, allows folders-only vault', () => {
  assert.equal(assessFreshVaultSnapshotForExport({ folders: [], ciphers: [] }), 'empty');
  assert.equal(assessFreshVaultSnapshotForExport({ folders: undefined, ciphers: [] }), 'not-loaded');
  assert.equal(assessFreshVaultSnapshotForExport({ folders: [{}], ciphers: [] }), null);
  assert.equal(assessFreshVaultSnapshotForExport({ folders: [], ciphers: [{}] }), null);
});

test('lock generation invalidates work captured before the lock', () => {
  const captured = getLockGeneration();
  assert.equal(isLockGenerationCurrent(captured), true);
  bumpLockGeneration();
  assert.equal(isLockGenerationCurrent(captured), false);
  assert.equal(isLockGenerationCurrent(getLockGeneration()), true);
});

test('export path wires readiness, strict refresh and generation gate before download', () => {
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  const exportStart = hook.indexOf('async exportVault');
  const exportBody = hook.slice(exportStart, hook.indexOf('downloadingAttachmentKey,', exportStart));
  // The old dead-code check must not come back.
  assert.doesNotMatch(exportBody, /encryptedFolders \|\| \[\]/);
  assert.match(exportBody, /assessVaultExportReadiness\(/);
  assert.match(exportBody, /const fresh = await refreshVaultSnapshot\(\);/);
  assert.match(exportBody, /if \(!fresh\) throw new Error\(t\('txt_vault_export_stale'\)\);/);
  assert.match(exportBody, /freshBlockReason === 'empty'/);
  // Generation is re-checked after password verify, after refresh, and
  // immediately before the download lands.
  assert.ok(exportBody.match(/assertStillUnlocked\(\);/g)!.length >= 3);
  assert.match(exportBody, /assertStillUnlocked\(\);\s+downloadBytesAsFile\(result\.bytes/);
  // Strict refresh never falls back to the stale cache.
  const sync = read('webapp/src/lib/api/vault-sync.ts');
  assert.match(sync, /options\?: \{ strict\?: boolean; force\?: boolean; integritySecret\?: string \| null \}/);
  assert.match(sync, /if \(strict\) throw error;/);
  const app = read('webapp/src/App.tsx');
  assert.match(app, /loadVaultCoreSyncSnapshot\(authedFetch, vaultCacheKey, \{ strict: true, integritySecret: session\?\.symEncKey \}\)/);
});

test('lock/logout bump generation and notification upserts drop post-lock results', () => {
  const app = read('webapp/src/App.tsx');
  const lockBody = app.slice(app.indexOf('function lockCurrentSession'), app.indexOf('function handleLock'));
  assert.match(lockBody, /bumpLockGeneration\(\);/);
  const logoutBody = app.slice(app.indexOf('function logoutNow'), app.indexOf('function handleLogout'));
  assert.match(logoutBody, /bumpLockGeneration\(\);/);
  for (const name of ['upsertCipherFromNotification', 'upsertFolderFromNotification', 'upsertSendFromNotification']) {
    const start = app.indexOf(`async function ${name}`);
    const body = app.slice(start, app.indexOf('\n  }', start));
    assert.match(body, /const generation = getLockGeneration\(\);/, name);
    // Checked after the fetch (before snapshot/IndexedDB write) and before
    // decrypted data re-enters memory, plus in the 404 delete path.
    assert.ok(body.match(/isLockGenerationCurrent\(generation\)/g)!.length >= 3, name);
  }
  // Central guards: snapshot patches and decrypted patches are dropped
  // while locked, whatever stale closure invokes them.
  assert.match(app, /if \(!sessionRef\.current\?\.symEncKey \|\| !sessionRef\.current\?\.symMacKey\) return;/);
  assert.equal(app.match(/if \(sessionRef\.current\?\.symEncKey && sessionRef\.current\?\.symMacKey\) setDecrypted/g)?.length, 3);
  // Attachment and backup downloads are generation-gated too.
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.match(hook, /if \(!isLockGenerationCurrent\(generation\)\) throw new Error\(t\('txt_download_cancelled_locked'\)\);\s+const fileName/);
  const backup = read('webapp/src/hooks/useBackupActions.ts');
  assert.equal(backup.match(/isLockGenerationCurrent\(generation\)/g)?.length, 3);
});
