import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { decodeXmlText } from '../src/services/backup-uploader';
import { sealAccountSecret, openAccountSecret } from '../src/services/account-secret-crypto';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('CDATA content is literal, entities outside decode', () => {
  assert.equal(decodeXmlText('<![CDATA[a&amp;b]]>&amp;c'), 'a&amp;b&c');
  assert.equal(decodeXmlText('x&lt;y<![CDATA[<z>]]>'), 'x<y<z>');
});

test('index save failure merges into pruneError', () => {
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /indexSaveError = `Remote attachment index could not be saved/);
  assert.match(backup, /let pruneErrorMessage: string \| null = indexSaveError;/);
});

test('package.json prompts for BACKUP_ENCRYPTION_KEY binding', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.match(pkg.cloudflare.bindings.BACKUP_ENCRYPTION_KEY.description, /Secret/);
});

test('guides: generic DB 500 wording and icon upstreams named', () => {
  for (const doc of ['Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    const text = read(doc);
    const hosts = [...text.matchAll(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi)].map((m) => m[0].toLowerCase());
    assert.ok(hosts.some((host) => host === 'favicon.im')
      && hosts.some((host) => host === 'icons.bitwarden.net'), doc);
    assert.ok(!text.includes('names the database initialization failure verbatim'), doc);
    assert.ok(!text.includes('直接显示数据库初始化失败的具体原因'), doc);
  }
});

test('account key tolerates surrounding whitespace', async () => {
  const key = 'Wf1qcxmWemU188F71/YhS3mDUt8VG8Wc06HVlasRaY0=';
  const sealed = await sealAccountSecret('s3cret', `  ${key}\n`, 'u1', 'totp_secret');
  assert.equal(await openAccountSecret(sealed, key, 'u1', 'totp_secret'), 's3cret');
  const settings = read('src/services/backup-settings-crypto.ts');
  assert.match(settings, /BACKUP_SETTINGS_ENCRYPTION_KEY \|\| ''\)\.trim\(\)/);
});

test('vars denylist covers SKIP_DEPENDENCY_INSTALL, gitignore residual shapes', () => {
  assert.match(read('scripts/validate-supply-chain.mjs'), /BUILD_ONLY_VARS_DENYLIST = new Set\(\[\n  'SKIP_DEPENDENCY_INSTALL',/);
  const ignore = read('.gitignore');
  for (const shape of ['backup*.tar', 'secrets.csv', 'api-keys.json', 'session*.json']) {
    assert.ok(ignore.includes(shape), shape);
  }
});
