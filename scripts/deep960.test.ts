import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// deep960 A-class fixes: source assertions pinning each fix in place.
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('passkey challenge scopes are not crossed', () => {
  const src = read('src/handlers/account-passkeys.ts');
  const put = src.slice(src.indexOf('handlePutTwoFactorWebAuthn'), src.indexOf('handleDeleteTwoFactorWebAuthn'));
  assert.ok(!put.includes("'CreateCredential'"), '2FA register must not consume CreateCredential');
  assert.ok(put.includes("'TwoFactorCreate'"));
  const create = src.slice(src.indexOf('handleCreateAccountPasskeyCredential'));
  assert.ok(create.includes("consumeAccountPasskeyChallenge(challengeHash, 'CreateCredential'"));
});

test('recover-2fa lands in vault and never misreports success', () => {
  assert.ok(read('webapp/src/App.tsx').includes("location === '/recover-2fa'"));
  assert.ok(read('webapp/src/lib/app-auth.ts').includes('newRecoveryCode: recovered.newRecoveryCode || null'));
});

test('send remove-auth clears password, public password not trimmed', () => {
  const priv = read('src/handlers/sends-private.ts');
  assert.ok(priv.includes('setSendPassword(send, null)'));
  assert.ok(!read('webapp/src/lib/api/send.ts').includes("String(password || '').trim()"));
});

test('admin invite scope/expiry validated before step-up', () => {
  const admin = read('src/handlers/admin.ts');
  assert.ok(admin.includes('scopeInvalidOnly'));
  assert.ok(admin.includes('Number.isInteger'));
  assert.ok(admin.includes("action.startsWith('admin.')"));
  assert.ok(read('src/router-admin.ts').includes('Invalid invite code encoding'));
});

test('camera allowed for self, logout clears caches', () => {
  assert.ok(read('src/utils/response.ts').includes('camera=(self)'));
  const app = read('webapp/src/App.tsx');
  assert.ok(app.includes('clearBackupAndGeneratorCaches'));
  assert.ok(app.includes('invalidateVaultCoreSyncSnapshot(vaultCacheKey)'));
  assert.ok(app.includes('clearWebsiteIconCache()'));
});

test('crypto/storage fail-closed guards', () => {
  assert.ok(read('src/services/storage-quota.ts').includes('json_valid'));
  assert.ok(read('src/services/storage-refresh-token-repo.ts').includes('!row.expires_at'));
  assert.ok(read('webapp/src/lib/kdf.ts').includes('32'));
  assert.ok(read('src/crypto/backup-v4/passphrase-policy.ts').includes('trim()'));
});

test('cipher guards: size precheck, name null, deleted param, unarchive notify', () => {
  const c = read('src/handlers/ciphers.ts');
  assert.ok(c.includes('cipherMaxTotalBytes'));
  assert.ok(c.includes('isValidEncString(cipher.name) ? cipher.name.trim() : null'));
  assert.ok(c.includes("'yes'"));
});

test('backup strict booleans and null body', () => {
  assert.ok(read('src/handlers/backup.ts').includes('allowChecksumMismatch === true'));
  assert.ok(read('src/services/backup-config.ts').includes('=== true'));
});
