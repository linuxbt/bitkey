import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  compareWranglerConfigs,
  forbiddenSurfaceProblems,
  suppressionDirectiveProblems,
} from './validate-supply-chain.mjs';

// deep127440 batch C (supply chain / CI):
// 1. Scanner-suppression configs refused at any depth.
// 2. In-source suppression directives bound to a registry.
// 3. workers_dev/preview_urls pinned false in both templates;
//    routes zone_id must not be pinned in a tracked template.
// 4. public/ hard links refused; emergency/passphrase/otp/2fa/
//    two-factor/verification/setup-key/sshkey/screenshot/bounded-qr
//    stems refused, current assets (incl. webauthn connectors) pass.
// 5. .gitignore stem x data-extension matrix + MUST_IGNORE anchors
//    + vite fs.deny mirror, source/docs not swallowed.
// 6. Nested .gitignore (except .codegraph), root .gitattributes
//    and .gitmodules refused.
// 7. [vars] secret stems passphrase/access_key/dsn/webhook/bearer/
//    session/cookie/seed/mnemonic/signing.
// 8. SARIF gates fail closed on empty/malformed SARIF.
// 9. pages-spa-redirects refuses to write through symlinks.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url).pathname;

function isIgnored(relPath: string): boolean {
  try {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', relPath], {
      cwd: root,
      stdio: 'ignore',
    });
    return true;
  } catch (err: any) {
    if (err.status === 1) return false;
    throw err;
  }
}

test('deep127440 C1/C6: scanner configs, nested gitignore, gitattributes, gitmodules refused', () => {
  for (const p of [
    '.gitleaks.toml', 'nested/.gitleaks.toml', '.gitleaksignore',
    'webapp/.semgrepignore', 'osv-scanner.toml', 'nested/osv-scanner.toml',
    'zizmor.yml', '.github/zizmor.yml', '.github/actionlint.yaml',
    'nested/actionlint.yml',
    'src/.gitignore', 'webapp/src/.gitignore', 'nested/deep/.gitignore',
    '.gitattributes', '.gitmodules', 'nested/.gitmodules',
  ]) {
    assert.equal(forbiddenSurfaceProblems([p]).length, 1, `${p} must be refused`);
  }
  for (const p of [
    '.gitignore', '.codegraph/.gitignore', '.github/codeql-exclusions.yml',
    'nested/.gitattributes', 'src/index.ts', 'webapp/public/icon-512.png',
  ]) {
    assert.deepEqual(forbiddenSurfaceProblems([p]), [], `${p} must stay allowed`);
  }
});

test('deep127440 C2: suppression directives bound to the registry', () => {
  const registered = read('scripts/sync-global-domains.mjs');
  assert.deepEqual(
    suppressionDirectiveProblems([{ file: 'scripts/sync-global-domains.mjs', content: registered }]),
    [],
    'the registered file at its registered counts passes'
  );
  // An extra directive in the registered file breaks the count.
  const extra = `${registered}\n// codeql[js/http-to-file-access]\n`;
  assert.equal(
    suppressionDirectiveProblems([{ file: 'scripts/sync-global-domains.mjs', content: extra }]).length,
    1
  );
  // A directive anywhere else is unregistered (all three kinds).
  for (const content of [
    '// codeql[js/xss]\n', 'foo(); // lgtm[js/xss]\n', '// nosemgrep: rule-id\n', '// nosemgrep\n',
  ]) {
    const problems = suppressionDirectiveProblems([
      { file: 'scripts/sync-global-domains.mjs', content: registered },
      { file: 'src/evil.ts', content },
    ]);
    assert.equal(problems.length, 1, content);
    assert.match(problems[0], /unregistered/);
  }
  // Removing the registered directives is also a mismatch.
  assert.equal(suppressionDirectiveProblems([]).length, 2);
  // Prose placeholders are not directives.
  assert.deepEqual(
    suppressionDirectiveProblems([
      { file: 'scripts/sync-global-domains.mjs', content: registered },
      { file: 'src/doc.ts', content: '// the codeql[...] and lgtm[...] forms\n' },
    ]),
    []
  );
});

test('deep127440 C3: workers_dev/preview_urls pinned false, zone_id not pinned', () => {
  const kv = read('wrangler.kv.toml');
  const toml = read('wrangler.toml');
  assert.deepEqual(
    compareWranglerConfigs(kv, toml, 'wrangler.toml', { compareRoutes: true, templatePair: true }),
    [],
    'tracked templates pass as shipped'
  );
  for (const key of ['workers_dev', 'preview_urls']) {
    const flipped = toml.replace(`${key} = false`, `${key} = true`);
    const problems = compareWranglerConfigs(kv, flipped, 'wrangler.toml', {
      compareRoutes: true, templatePair: true,
    });
    assert.ok(
      problems.some((p: string) => p.includes(`${key} must be false`)),
      `${key}=true in one template must fail: ${problems.join('; ')}`
    );
    const bothFlipped = kv.replace(`${key} = false`, `${key} = true`);
    const bothProblems = compareWranglerConfigs(bothFlipped, flipped, 'wrangler.toml', {
      compareRoutes: true, templatePair: true,
    });
    assert.ok(
      bothProblems.some((p: string) => p.includes(`${key} must be false`)),
      `${key}=true in both templates must fail`
    );
  }
  const zoned = `${toml}\n[[routes]]\npattern = "vault.example.com"\ncustom_domain = true\nzone_id = "0123456789abcdef0123456789abcdef"\n`;
  const zonedKv = `${kv}\n[[routes]]\npattern = "vault.example.com"\ncustom_domain = true\nzone_id = "0123456789abcdef0123456789abcdef"\n`;
  const zoneProblems = compareWranglerConfigs(zonedKv, zoned, 'wrangler.toml', {
    compareRoutes: true, templatePair: true,
  });
  assert.ok(
    zoneProblems.some((p: string) => p.includes('must not pin routes zone_id')),
    `pinned zone_id must fail: ${zoneProblems.join('; ')}`
  );
});

test('deep127440 C7: [vars] secret stems refused', () => {
  const kv = read('wrangler.kv.toml');
  for (const key of [
    'MY_PASSPHRASE', 'ACCESS_KEY_ID', 'SENTRY_DSN', 'WEBHOOK_URL',
    'BEARER_VALUE', 'SESSION_VALUE', 'COOKIE_VALUE', 'SEED_PHRASE',
    'MNEMONIC_VALUE', 'SIGNING_VALUE',
  ]) {
    const withVar = kv.replace('[vars]\n', `[vars]\n${key} = "x"\n`);
    const problems = compareWranglerConfigs(withVar, withVar, 'wrangler.toml', {
      compareRoutes: true, templatePair: true,
    });
    assert.ok(
      problems.some((p: string) => p.includes(`[vars] key ${key} looks like a secret`)),
      `${key} in [vars] must fail: ${problems.join('; ')}`
    );
  }
});

test('deep127440 C4: public secret stems + hard-link refusal, current assets pass', () => {
  const vite = read('webapp/vite.config.ts');
  for (const stem of [
    'emergency', 'passphrase', 'otp', '2fa', 'two-factor', 'verification',
    'setup-key', 'sshkey', 'screenshot',
  ]) {
    assert.ok(vite.includes(stem), `vite public stem ${stem}`);
  }
  assert.ok(vite.includes('(^|[-_.])qr([-_.]|$)'), 'bounded qr segment');
  assert.ok(vite.includes('lstatSync(full).nlink > 1'), 'hard-link refusal');
  assert.ok(!vite.includes('|auth|'), 'no bare auth stem (webauthn connectors must publish)');
  // Every current public/ segment passes the widened pattern and is
  // not hard-linked.
  const re = /(secret|credential|export|backup|recovery|restore|token|password|passwd|passphrase|private|keystore|seed|mnemonic|vault|apikey|authtoken|session|cookie|master(?!card)|wallet|keypair|totp|qrcode|qr-code|encryption|jwt|bearer|emergency|otp|2fa|two-factor|verification|setup-key|sshkey|screenshot)|(^|[-_.])qr([-_.]|$)|^\.env|\.(env|pem|key|p12|pfx|kdbx|zip|json|csv|sql|toml|ya?ml|txt)$/i;
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      assert.ok(!entry.name.startsWith('.') && !re.test(entry.name),
        `public asset ${entry.name} must stay publishable`);
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else assert.equal(lstatSync(full).nlink, 1, `${full} must not be hard-linked`);
    }
  };
  walk(path.join(root, 'webapp/public'));
  for (const name of [
    'emergency-kit.png', 'passphrase.svg', 'otp.png', '2fa.png',
    'two-factor.png', 'verification.png', 'setup-key.png', 'sshkey.png',
    'screenshot.png', 'qr.png', 'totp-qr.svg', 'qr_code.png',
  ]) {
    assert.ok(re.test(name), `${name} must be refused`);
  }
  for (const name of ['webauthn-connector.js', 'mastercard.svg', 'square.png']) {
    assert.ok(!re.test(name), `${name} must stay publishable`);
  }
});

test('deep127440 C5: gitignore stem matrix, anchors and vite deny mirror', () => {
  for (const p of [
    'my-emergency-kit.json', 'nested/emergency_kit.yaml', 'emergencyKit.pdf',
    'two-factor.json', 'nested/two_factor.csv', 'twoFactor.txt',
    '2fa.json', 'nested/my-2fa.yaml', 'apikey.json', 'nested/apikey.csv',
    'passphrase.txt', 'nested/my-passphrase.json', 'src/passphrase.json',
    'otp-codes.txt', 'nested/otp_codes.json', 'otpCodes.yaml',
    'verification-codes.txt', 'nested/verification_codes.json',
    'verificationCodes.csv', 'serviceAccountKey.json',
    'nested/service-account-key.yaml', 'service_account_key.txt',
    'totp-qr.png.json', 'nested/totp_qr.txt', 'totpQr.pdf',
  ]) {
    assert.equal(isIgnored(p), true, `${p} must be ignored`);
  }
  for (const p of [
    'src/passphrase.ts', 'webapp/src/lib/two-factor.ts',
    'src/serviceAccountKey.ts', 'scripts/totp-qr-check.ts',
    'docs/emergency-kit.md', 'src/two-factor.ts', 'scripts/2fa-check.ts',
  ]) {
    assert.equal(isIgnored(p), false, `${p} must stay committable`);
  }
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const anchor of [
    "'my-emergency-kit.json'", "'serviceAccountKey.json'", "'totpQr.pdf'",
    "'src/passphrase.ts'", "'docs/emergency-kit.md'",
  ]) {
    assert.ok(validator.includes(anchor), `validator anchor ${anchor}`);
  }
  const vite = read('webapp/vite.config.ts');
  for (const stem of [
    'emergency-kit', 'two-factor', '2fa', 'apikey', 'passphrase',
    'otp-codes', 'verification-codes', 'serviceAccountKey', 'totp-qr',
  ]) {
    assert.ok(vite.includes(`'**/*${stem}*`), `vite fs.deny mirror for ${stem}`);
  }
});

test('deep127440 C8: SARIF gates fail closed on empty/malformed SARIF', () => {
  for (const [wf, driver] of [
    ['.github/workflows/codeql.yml', 'codeql'],
    ['.github/workflows/security-extra.yml', 'semgrep'],
    ['.github/workflows/security-extra.yml', 'scorecard'],
  ] as const) {
    const text = read(wf);
    assert.ok(text.includes(`startswith("${driver}")`), `${wf} driver check ${driver}`);
  }
  for (const wf of ['.github/workflows/codeql.yml', '.github/workflows/security-extra.yml']) {
    const text = read(wf);
    assert.ok(text.includes('SARIF has no runs; failing closed'), wf);
    assert.ok(text.includes('SARIF run has no results array; failing closed'), wf);
    assert.ok(text.includes('SARIF invocation failed; failing closed'), wf);
    assert.ok(!text.includes('sarif.get("runs", [])'), `${wf} must not default runs to []`);
  }
});

test('deep127440 C9: pages-spa-redirects refuses symlinked dist and targets', () => {
  const script = read('scripts/pages-spa-redirects.cjs');
  assert.ok(script.includes('O_NOFOLLOW'), 'O_NOFOLLOW open');
  assert.ok(script.includes('assertNotSymlink(distDir)'), 'dist symlink check');
  // Functional: a symlinked _redirects must not be written through.
  const dir = mkdtempSync(path.join(tmpdir(), 'bitkey-pages-spa-'));
  try {
    const outside = path.join(dir, 'outside.txt');
    writeFileSync(outside, 'original\n');
    const dist = path.join(root, 'dist');
    mkdirSync(dist, { recursive: true });
    const redirects = path.join(dist, '_redirects');
    const backup = (() => {
      try { return readFileSync(redirects, 'utf8'); } catch { return null; }
    })();
    rmSync(redirects, { force: true });
    symlinkSync(outside, redirects);
    try {
      assert.throws(
        () => execFileSync('node', [path.join(root, 'scripts/pages-spa-redirects.cjs')], {
          cwd: root, stdio: 'pipe',
        }),
        'symlinked _redirects must fail'
      );
      assert.equal(readFileSync(outside, 'utf8'), 'original\n', 'link target untouched');
    } finally {
      rmSync(redirects, { force: true });
      if (backup !== null) writeFileSync(redirects, backup);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
