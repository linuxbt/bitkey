import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { isSendDeletionDue } from '../src/handlers/sends-shared';
import { isValidEncString } from '../src/handlers/ciphers';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('web plaintext import keeps unlabelled fields with data', () => {
  const draft = importCipherToDraft({
    type: 1, name: 'x',
    fields: [
      { name: null, value: 'secret-value', type: 1, linkedId: null },
      { name: '', value: '', type: 0, linkedId: null },
      { name: 'label', value: 'v', type: 0, linkedId: null },
    ],
  }, null);
  assert.equal(draft.customFields.length, 2);
  assert.equal(draft.customFields[0].label, '');
  assert.equal(draft.customFields[0].value, 'secret-value');
  assert.match(read('webapp/src/lib/api/vault.ts'), /Unlabelled data \(imported\) encrypts with an empty name/);
});

test('numeric epoch and invalid ISO deletion dates purge safely', () => {
  const now = Date.parse('2026-12-26T00:00:00.000Z');
  const send = (deletionDate: string) => ({ deletionDate } as any);
  assert.equal(isSendDeletionDue(send(String(Math.floor((now + 86400000) / 1000))), now), false);
  assert.equal(isSendDeletionDue(send(String(now - 86400000)), now), true);
  assert.equal(isSendDeletionDue(send('2027-99-99T00:00:00.000Z'), now), false);
  assert.equal(isSendDeletionDue(send('2026-12-25T00:00:00.000Z'), now), true);
  const purge = read('src/handlers/ciphers.ts');
  assert.match(purge, /date\(\$\{trashedAt\}\) IS NOT NULL/);
  assert.match(purge, /length\(\$\{trashedAt\}\) BETWEEN 10 AND 13/);
  const repo = read('src/services/storage-cipher-repo.ts');
  assert.match(repo, /date\(\$\{TRASHED_AT_EXPRESSION\}\) IS NOT NULL/);
});

test('legacy Send protection bumps revision; type7 filename is EncString', () => {
  assert.match(read('src/services/storage-send-repo.ts'), /await updateRevisionDate\(db, send\.userId\)/);
  const type7 = `7.${Buffer.alloc(80, 7).toString('base64url')}`;
  assert.equal(isValidEncString(type7), true);
  assert.match(read('src/handlers/sends-public.ts'), /isValidEncString\(rawFileName\) \? 'send-file'/);
});

test('hardcoded recovery copy is i18n in every locale', () => {
  const panel = read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx');
  assert.doesNotMatch(panel, /Register an existing recovery key|Verify your downloaded copy|Verify recovery file/);
  const dir = new URL('../webapp/src/lib/i18n/locales/', import.meta.url);
  for (const file of readdirSync(dir).filter((name) => name.endsWith('.ts'))) {
    const source = readFileSync(new URL(file, dir), 'utf8');
    assert.match(source, /txt_backup_recovery_key_import_title/, file);
    assert.match(source, /txt_backup_recovery_key_readback_title/, file);
  }
});

test('date sort numeric, icon timeout detaches, aria, assertive errors', () => {
  assert.doesNotMatch(read('webapp/src/lib/import-formats-onepassword.ts'), /lastUsedDate.*localeCompare/);
  const icon = read('webapp/src/lib/website-icon-cache.ts');
  assert.match(icon, /late onload after timeout/);
  assert.match(icon, /current\.loadToken \+= 1/);
  assert.match(read('webapp/src/components/RecoverTwoFactorPage.tsx'), /eye-btn" aria-label=/);
  const toast = read('webapp/src/components/ToastHost.tsx');
  // deep43440 F5: role=alert is its own assertive live region; no nested aria-live.
  assert.doesNotMatch(toast, /aria-live=/);
  assert.match(toast, /toast\.type === 'error' \? 'alert'/);
});
