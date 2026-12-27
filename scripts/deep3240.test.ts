import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { normalizeIconHost } from '../src/router-public';
import { buildAuditLog } from '../src/services/audit-events';
import { LIMITS } from '../src/config/limits';
// @ts-ignore -- plain .mjs validator, exported helpers under test
import {
  compareWranglerConfigs,
  validateCustomDomainRules,
  validateDomainSync,
  validateLockfilePackages,
  validateLockfileRegistry,
} from './validate-supply-chain.mjs';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// Auth 1/2/3/4/6 wiring.
test('deep3240: yubikey short-circuit hides secret, totp short-circuit budgets', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /includeSecretKey: false/);
  // deep19440: includeSecretKey:false now omits the client id too.
  assert.match(accounts, /options\.includeSecretKey !== false/);
  const budgets = accounts.match(/reserveStepUpProofBudget\(env, user\.id\)/g) || [];
  assert.ok(budgets.length >= 3, `expected >=3 budget reservations, got ${budgets.length}`);
  const passkeys = read('src/handlers/account-passkeys.ts');
  assert.match(passkeys, /Start passkey registration again/);
  assert.match(passkeys, /credentials\.length < 2\s*\n\s*&& !isTotpEnabled\(user\.totpSecret\) && !isYubiKeyEnabled\(user\)/);
  const stepUp = read('src/services/two-factor-step-up.ts');
  assert.match(stepUp, /value\.trim\(\) !== ''/);
  assert.match(stepUp, /totpCode\.length <= 64/);
  assert.match(stepUp, /recoveryCode\.length <= 256/);
});

// Cipher 7/11/12 + import 9/10 + CSV warning 8.
test('deep3240: cipher folder-move budget, type gating, empty attachment name', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /folderMoveTransition/);
  assert.match(ciphers, /login: responseType === 1 \? normalizedLogin : null/);
  assert.match(ciphers, /card: responseType === 3 \? normalizedCard : null/);
  assert.match(ciphers, /identity: responseType === 4 \? normalizedIdentity : null/);
  assert.match(ciphers, /sshKey: responseType === 5 \? normalizedSshKey : null/);
  assert.match(ciphers, /Attachment fileName must be an encrypted string/);
  const imp = read('src/handlers/import.ts');
  assert.match(imp, /typeof importedType !== 'number'/);
  assert.match(imp, /Cipher reprompt must be the integer 0 or 1/);
  assert.match(imp, /Cipher favorite must be a boolean/);
  assert.match(imp, /createdAt: importedCreatedAt \?\? now/);
  const actions = read('webapp/src/hooks/useVaultSendActions.ts');
  // deep122640 batch2: CSV warning is unconditional now.
  assert.doesNotMatch(actions, /hasBitwardenCsvFormulaRisk\(doc\)/);
  assert.match(actions, /txt_csv_formula_warning/);
});

// Backup 13-22 wiring.
test('deep3240: backup orphan/list/rebuild/retry/CLI guards', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.match(uploader, /multistatus/);
  assert.match(uploader, /ListBucketResult/);
  assert.match(uploader, /deletesSinceFencing >= 25/);
  assert.match(uploader, /\/\\\.zip\$\/i\.test\(item\.name\)/);
  const backup = read('src/handlers/backup.ts');
  assert.match(backup, /downloadFailed/);
  assert.match(backup, /exportedMs > Date\.now\(\)/);
  assert.match(backup, /the PUT itself is inside the retry loop/);
  const runner = read('src/durable/backup-transfer-runner.ts');
  assert.match(runner, /bufferedBytes \+ ownCap > batchBudget/);
  const cli = read('scripts/bitkey-recovery.ts');
  assert.match(cli, /CLI_MAX_SIGNATURE_BYTES = 1024 \* 1024/);
  assert.ok(
    cli.indexOf("writeTracked('backup-public.json'") < cli.indexOf("writeTracked('backup-private.bitkey'"),
    'private key written last');
  assert.match(cli, /fsyncSync/);
  const imp = read('src/services/backup-import.ts');
  assert.match(imp, /object\.size !== expectedSize/);
});

// Send 23-28 + audit 29/30 behavior.
test('deep3240: send caps, public context, icon suffixes', () => {
  assert.equal(LIMITS.request.sendPasswordMaxLength, 1024);
  const pub = read('src/handlers/sends-public.ts');
  assert.doesNotMatch(pub, /notifySendUpdateForRequest/);
  assert.match(pub, /notifySendUpdatePublic/);
  const priv = read('src/handlers/sends-private.ts');
  assert.match(priv, /Send fileName is required/);
  assert.match(priv, /!isSendDeletionDue\(send\)/);
  const admin = read('src/handlers/admin.ts');
  assert.match(admin, /offset \+= 8/);
  for (const host of ['nas.home', 'srv.corp', 'x.intranet', 'y.onion', 'z.example']) {
    assert.equal(normalizeIconHost(host), null, host);
  }
  assert.equal(normalizeIconHost('example.com'), 'example.com');
});

test('deep3240: audit metadata keyIds, truncation, per-key drop', () => {
  const keyId = 'a'.repeat(64);
  const row = buildAuditLog({
    action: 'test', category: 'security',
    metadata: { keyId, previousKeyId: 'not-hex', pinnedPreviousSigner: true },
  } as any);
  const meta = JSON.parse(row.metadata);
  assert.equal(meta.keyId, keyId);
  assert.equal(meta.previousKeyId, undefined);
  assert.equal(meta.pinnedPreviousSigner, true);
  // Over-limit metadata drops largest keys, keeps the rest + flag.
  const big = buildAuditLog({
    action: 'test', category: 'security',
    metadata: Object.fromEntries(
      Array.from({ length: 20 }, (_, i) => ['reason', 'x'.repeat(250)]).map(
        ([k, v], i) => [`${k}${i}`, v])),
  } as any);
  // reasonN keys are not allowlisted; use allowlisted long values instead
  const big2 = buildAuditLog({
    action: 'test', category: 'security',
    metadata: {
      reason: 'word '.repeat(50), error: 'word '.repeat(50),
      path: `/${'word '.repeat(50)}`, userAgent: 'word '.repeat(50),
      remotePath: 'word '.repeat(50), destinationName: 'word '.repeat(50),
      fileName: 'word '.repeat(50), source: 'word '.repeat(50),
      provider: 'word '.repeat(50),
    },
  } as any);
  assert.ok(new TextEncoder().encode(big2.metadata).byteLength <= 2048);
  assert.equal(JSON.parse(big2.metadata).truncated, true);
  assert.ok(Object.keys(JSON.parse(big2.metadata)).length > 1, 'not all-or-nothing');
  void big;
});

// Frontend 31-36 wiring.
test('deep3240: frontend persistent toast, clipboard seq, same-origin, print', () => {
  assert.match(read('webapp/src/lib/api/shared.ts'), /persistent: true/);
  assert.match(read('webapp/src/hooks/useToastManager.ts'), /toast\.persistent/);
  assert.match(read('webapp/src/lib/clipboard.ts'), /copySequence/);
  assert.match(read('webapp/src/lib/api/auth.ts'), /sameOrigin/);
  assert.match(read('webapp/src/components/TotpCodesPage.tsx'), /always compute at copy time/);
  assert.match(read('webapp/src/styles.css'), /@media print/);
  for (const p of [
    'webapp/public/webauthn-connector.js',
    'webapp/public/webauthn-mobile-connector.js',
    'webapp/public/webauthn-fallback-connector.js',
  ]) {
    const src = read(p);
    assert.match(src, /65536/, p);
    assert.match(src, /allowCredentials\.length > 64/, p);
    assert.match(src, /length > 4096/, p);
  }
});

// CI 37/38/41/42/46 behavior.
test('deep3240: validator vars/custom/hasShrinkwrap/duplicates/meta', async () => {
  const template = '[vars]\nFOO = "1"\n';
  const secretVars = '[vars]\nFOO = "1"\nMY_API_TOKEN = "x"\n';
  assert.ok(compareWranglerConfigs(template, secretVars, 'local.toml')
    .some((p: string) => /looks like a secret/.test(p)));
  const dup = '[vars]\nFOO = "1"\n[vars]\nFOO = "2"\n';
  assert.ok(compareWranglerConfigs(template, dup, 'local.toml')
    .some((p: string) => /duplicate wrangler section/.test(p)));
  const dupKey = '[vars]\nFOO = "1"\nFOO = "2"\n';
  assert.ok(compareWranglerConfigs(template, dupKey, 'local.toml')
    .some((p: string) => /duplicate wrangler key/.test(p)));
  const bothClasses = '[[migrations]]\ntag = "v1"\nnew_classes = ["A"]\nnew_sqlite_classes = ["A"]\n';
  assert.ok(compareWranglerConfigs(template, bothClasses, 'local.toml')
    .some((p: string) => /both new_classes and new_sqlite_classes/.test(p)));

  assert.deepEqual(validateCustomDomainRules([], [{ type: 1 }]), []);
  assert.ok(validateCustomDomainRules(
    [{ type: 1, excluded: false, domains: ['a.example.com', 'b.example.com'] }],
    [{ type: 1 }]).some((p: string) => /collides/.test(p)));

  const shrink = validateLockfilePackages({
    '': { name: 'x', version: '1.0.0' },
    'node_modules/foo': {
      version: '1.0.0', hasShrinkwrap: true,
      resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
      integrity: `sha512-${Buffer.alloc(64).toString('base64')}`,
    },
  });
  assert.ok(shrink.some((p: string) => /hasShrinkwrap/.test(p)));

  const registry = await validateLockfileRegistry(
    {
      'node_modules/foo': {
        version: '1.0.0', os: ['linux'],
        resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
        integrity: 'sha512-x',
      },
    },
    async () => ({
      name: 'foo', version: '1.0.0', os: ['darwin'],
      dist: { integrity: 'sha512-x', tarball: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz' },
    }));
  assert.ok(registry.some((p: string) => / os differ/.test(p)), registry.join(';'));

  const metaProblems = validateDomainSync(
    [{ type: 1, excluded: false, domains: ['a.example.com', 'b.example.com'] }],
    {
      rulesCount: 1, domainsCount: 2,
      source: 'https://github.com/bitwarden/server',
      ref: '../evil', generatedAt: 'not-a-date',
    });
  assert.ok(metaProblems.some((p: string) => /invalid ref/.test(p)));
  assert.ok(metaProblems.some((p: string) => /invalid generatedAt/.test(p)));
});

// Docs/CI 39/40/43/44/45/47/48/49/50 wiring.
test('deep3240: docs and workflow guards', () => {
  for (const p of ['README.md', 'README_ZH.md', 'Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    assert.match(read(p), /validate-supply-chain\.mjs --lockfile/, p);
  }
  assert.match(read('Bitkey-Beginners-Guide.md'), /Deep3240/);
  assert.match(read('Bitkey-新手部署教程.md'), /Deep3240/);
  assert.match(read('webapp/vite.config.ts'), /deny:/);
  assert.match(read('.github/workflows/security-extra.yml'), /--network=none/);
  assert.match(read('.github/workflows/codeql.yml'), /ruleIndex/);
  assert.match(read('.github/workflows/security-extra.yml'), /ruleIndex/);
  const pkg = JSON.parse(read('package.json'));
  for (const key of ['HIDE_WEB_VAULT', 'DISABLE_ICON_DOWNLOAD', 'ENABLE_PUSH_RELAY',
    'WEBAUTHN_RP_NAME', 'YUBICO_VALIDATION_URLS']) {
    assert.ok(pkg.cloudflare.bindings[key], key);
  }
  assert.match(pkg.cloudflare.bindings.BACKUP_ALLOWED_HOSTS.description, /Secret/);
  assert.match(read('.github/ISSUE_TEMPLATE/bug_report.yml'), /Redact before posting/);
  assert.doesNotMatch(read('.github/ISSUE_TEMPLATE/bug_report.yml'), /docker logs/);
  const gitignore = read('.gitignore');
  for (const pat of ['backup-*.json', 'export-*.json', '*credential*.csv', '*.orig']) {
    assert.ok(gitignore.includes(pat), pat);
  }
});
