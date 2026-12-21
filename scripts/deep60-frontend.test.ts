import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cipherRequiresReprompt, isCipherRepromptSatisfied } from '../webapp/src/lib/reprompt';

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
  assert.equal(isCipherRepromptSatisfied(gated, new Set(['a'])), true);
  // Approving one reprompt cipher must not approve another.
  assert.equal(isCipherRepromptSatisfied(otherGated, new Set(['a'])), false);
  assert.equal(isCipherRepromptSatisfied(plain, new Set()), true);
  assert.equal(isCipherRepromptSatisfied(null, new Set(['a'])), false);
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
  assert.match(gate, /next\.add\(cipherId\);/);
  assert.match(gate, /action\?\.\(\);/);
  // Unsatisfied ciphers open the dialog instead of running the action.
  assert.match(gate, /if \(isCipherRepromptSatisfied\(cipher, approvedCipherIds\)\) return true;/);
  assert.match(gate, /setPendingCipherId\(cipher\.id\);\s+return false;/);
});

test('TOTP page masks, does not compute, and gates copy for reprompt ciphers', () => {
  const page = read('webapp/src/components/TotpCodesPage.tsx');
  // Display: masked until satisfied.
  assert.match(page, /!props\.repromptSatisfied \? '••• •••'/);
  assert.match(page, /repromptSatisfied=\{reprompt\.isSatisfied\(cipher\)\}/);
  // Codes for unapproved reprompt ciphers are not even computed.
  assert.match(page, /const visibleItems = totpItems\.filter\(\s+\(cipher\) => !cipherRequiresReprompt\(cipher\) \|\| approvedCipherIds\.has\(cipher\.id\)/);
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
