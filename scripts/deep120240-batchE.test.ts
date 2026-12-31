import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// deep120240 batchE (supply chain / docs): Git-integration builds cannot
// pin production IDs (the validator rejects pinned IDs in the tracked
// templates, private fork or not); binding descriptions mark the
// remote-backup-only secrets and the WebAuthn either/or; CI.md requires
// both CodeQL suppression forms; WireGuard client configs (wg*.conf,
// they carry private keys) are ignored, dev-server-denied and anchored.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const ROOT = new URL('..', import.meta.url).pathname;

const EN_DOCS = ['Bitkey-Beginners-Guide.md', 'README.md'];
const ZH_DOCS = ['Bitkey-新手部署教程.md', 'README_ZH.md'];

test('deep120240 batchE: no doc tells users to pin IDs in a private fork template', () => {
  for (const f of [...EN_DOCS, ...ZH_DOCS]) {
    const t = read(f);
    for (const banned of [
      "private fork's templates",
      'private fork template',
      '私有 fork 的模板',
      '私有fork的模板',
    ]) {
      assert.ok(!t.includes(banned), `${f} still contains: ${banned}`);
    }
  }
});

test('deep120240 batchE: all four docs state Git integration cannot pin, deploy:local or accept by-name risk', () => {
  for (const f of EN_DOCS) {
    const t = read(f);
    assert.ok(t.includes('cannot pin'), `${f}: missing "cannot pin"`);
    assert.ok(
      t.includes('validator rejects pinned production IDs in the tracked templates'),
      `${f}: missing validator-rejects-template-pin wording`);
    assert.ok(t.includes('npm run deploy:local'), `${f}: missing deploy:local`);
    assert.ok(t.includes('by-name resolution risk'), `${f}: missing by-name risk`);
  }
  for (const f of ZH_DOCS) {
    const t = read(f);
    assert.ok(t.includes('无法 pin ID'), `${f}: missing 无法 pin ID`);
    assert.ok(t.includes('拒绝受跟踪模板里固定的生产 ID'), `${f}: missing validator wording`);
    assert.ok(t.includes('npm run deploy:local'), `${f}: missing deploy:local`);
    assert.ok(t.includes('按名称解析的风险'), `${f}: missing by-name risk`);
  }
  // The validator itself is not relaxed to make the docs true.
  assert.ok(
    read('scripts/validate-supply-chain.mjs').includes('tracked template must not pin'),
    'validator template-pin rejection must stay');
});

test('deep120240 batchE: binding descriptions mark backup-only and WebAuthn either/or', () => {
  const pkg = JSON.parse(read('package.json'));
  const bindings = pkg.cloudflare.bindings;
  for (const key of [
    'BACKUP_SETTINGS_ENCRYPTION_KEY',
    'BACKUP_ALLOWED_HOSTS',
  ]) {
    assert.ok(
      bindings[key].description.startsWith('Remote backup only — do not set otherwise.'),
      `${key} must be marked remote-backup-only`);
  }
  // The inner layer applies to local backups too — never remote-only.
  assert.ok(
    bindings.BACKUP_ENCRYPTION_KEY.description.startsWith(
      'Recommended for any backup (local or remote).'),
    'BACKUP_ENCRYPTION_KEY must not be marked remote-backup-only');
  assert.ok(
    bindings.WEBAUTHN_RP_ID.description.startsWith('Recommended'),
    'WEBAUTHN_RP_ID is the recommended one');
  assert.ok(
    bindings.WEBAUTHN_RP_ID.description.includes('set either this or WEBAUTHN_ALLOWED_ORIGINS, or both'),
    'WEBAUTHN_RP_ID states either/or-both');
  assert.ok(
    bindings.WEBAUTHN_ALLOWED_ORIGINS.description.startsWith('For Web Vault Passkeys'),
    'WEBAUTHN_ALLOWED_ORIGINS is the alternative');
  assert.ok(
    bindings.WEBAUTHN_ALLOWED_ORIGINS.description.includes('set either this or WEBAUTHN_RP_ID, or both'),
    'WEBAUTHN_ALLOWED_ORIGINS states either/or-both');
});

test('deep120240 batchE: CI.md requires both CodeQL suppression forms', () => {
  const ci = read('.github/CI.md');
  assert.ok(ci.includes('BOTH forms together'), 'CI.md must require both forms');
  assert.ok(ci.includes('`// codeql[<rule-id>]`'), 'standalone codeql[] form documented');
  assert.ok(ci.includes('`// lgtm[<rule-id>]`'), 'sink-line lgtm[] form documented');
  assert.ok(ci.includes('on the sink line itself'), 'lgtm[] goes on the sink line');
});

test('deep120240 batchE: wg*.conf ignored, denied and anchored, test file not ignored', () => {
  assert.ok(
    read('.gitignore').split('\n').includes('wg*.conf'),
    '.gitignore must carry wg*.conf');
  assert.ok(
    read('webapp/vite.config.ts').includes("'**/wg*.conf'"),
    'vite fs.deny must carry **/wg*.conf');
  const validator = read('scripts/validate-supply-chain.mjs');
  assert.ok(validator.includes("'wg0.conf'"), 'MUST_IGNORE anchor wg0.conf');
  assert.ok(
    validator.includes("'nested/wg-client.conf'"),
    'MUST_IGNORE anchor nested/wg-client.conf');

  const isIgnored = (p: string) => {
    try {
      execFileSync('git', ['check-ignore', '-q', '--no-index', '--', p], {
        cwd: ROOT,
        stdio: 'ignore',
      });
      return true;
    } catch {
      return false;
    }
  };
  assert.ok(isIgnored('wg0.conf'), 'wg0.conf must be ignored');
  assert.ok(isIgnored('nested/wg-client.conf'), 'nested/wg-client.conf must be ignored');
  assert.ok(
    !isIgnored('scripts/deep120240-batchE.test.ts'),
    'this test file must not be ignored');
});
