import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import {
  normalizeCipherForStorage,
  validateCipherEncryptedFieldsForCompatibility,
} from '../src/handlers/ciphers';

const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const cred = (i: number) => ({
  credentialId: enc(i + 1), keyValue: enc(i + 2), rpId: enc(i + 3),
});

test('batch3: progressive delay dead code removed', () => {
  for (const p of [
    'src/config/limits.ts', 'src/services/ratelimit.ts', 'src/services/auth.ts',
    'src/services/two-factor-step-up.ts', 'src/handlers/identity.ts', 'src/handlers/accounts.ts',
  ]) {
    assert.ok(!src(p).includes('delayMs'), p);
    assert.ok(!src(p).includes('accountLoginDelay'), p);
  }
});

test('batch3: credential cap applies to PascalCase aliases', () => {
  const over = Array.from({ length: 51 }, (_, i) => cred(i));
  const alias: any = { name: enc(1), Login: { Fido2Credentials: over } };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(alias) || '',
    /FIDO2 credentials exceed/);
  const nested: any = { name: enc(1), login: { Fido2Credentials: over } };
  assert.match(
    validateCipherEncryptedFieldsForCompatibility(nested) || '',
    /FIDO2 credentials exceed/);
  // PascalCase-only login folds into storage instead of dropping.
  const folded: any = { name: enc(1), Login: { Username: enc(2), Fido2Credentials: [cred(1)] } };
  normalizeCipherForStorage(folded);
  assert.equal(folded.login.username, enc(2));
  assert.equal(folded.login.fido2Credentials.length, 1);
  assert.equal(folded.Login, undefined);
});

test('batch3: attachment download name never ciphertext; trash mints no token', () => {
  const s = src('src/handlers/attachments.ts');
  assert.match(s, /isValidEncString\(attachment\.fileName\) \? null : attachment\.fileName/);
  const get = s.slice(s.indexOf('handleGetAttachment'), s.indexOf('handleUpdateAttachmentMetadata'));
  assert.ok(get.indexOf('cipher.deletedAt') >= 0
    && get.indexOf('cipher.deletedAt') < get.indexOf('createFileDownloadToken'));
});

test('batch3: legacy echo exemptions removed', () => {
  assert.ok(!src('src/handlers/sends-private.ts').includes('value === stored'));
  const ciphers = src('src/handlers/ciphers.ts');
  assert.ok(!ciphers.includes('echoing the stored value back'));
  const attachments = src('src/handlers/attachments.ts');
  assert.ok(!attachments.includes('echoing the stored value stays allowed'));
});

test('batch3: remote path validation covers encoded segments', () => {
  const s = src('src/services/backup-uploader.ts');
  assert.match(s, /decodeURIComponent\(part\)/);
  assert.match(s, /normalized\.length > 1024/);
  assert.match(src('src/services/backup-config.ts'), /\\u0000-\\u001F/);
});

test('batch3: Chinese tutorial has backup endpoint section', () => {
  assert.match(src('Bitkey-新手部署教程.md'), /### 备份端点重定向或使用 HTTP/);
});

test('batch3: JWT warning page derives Worker name from hostname', () => {
  const s = src('webapp/src/components/JwtWarningPage.tsx');
  assert.ok(!s.includes('/view/bitkey/'));
  assert.match(s, /endsWith\('\.workers\.dev'\)/);
});
