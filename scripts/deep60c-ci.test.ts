import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Static assertions over the CI gate configuration (deep60 group C).
// These tests read workflow/package files as text on purpose: the point
// is to pin the gate semantics (thresholds, triggers, no deploy path) so
// a later edit cannot silently turn a blocking scanner back into an
// upload-only one. YAML validity itself is checked by actionlint in CI.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

const codeql = read('.github/workflows/codeql.yml');
const extra = read('.github/workflows/security-extra.yml');
const dependabot = read('.github/dependabot.yml');
const ciDoc = read('.github/CI.md');
const changelog = read('CHANGELOG.md');
const pkg = JSON.parse(read('package.json')) as {
  version: string;
  cloudflare: { bindings: Record<string, { description: string }> };
  scripts: Record<string, string>;
};

test('both scanner workflows run on a weekly schedule and manually', () => {
  for (const workflow of [codeql, extra]) {
    assert.match(workflow, /schedule:\s*\n\s*- cron: "[^"]+"/);
    assert.match(workflow, /workflow_dispatch:/);
    assert.match(workflow, /pull_request:/);
  }
});

test('CodeQL gate fails on unsuppressed high/critical results only', () => {
  assert.match(codeql, /Fail on high\/critical CodeQL findings/);
  // Threshold: rule security-severity >= 7.0, level=error fallback.
  assert.match(codeql, /severity >= 7\.0/);
  assert.match(codeql, /severity is None and level == "error"/);
  // Source-suppressed (dismissed) findings must not re-block.
  assert.match(codeql, /result\.get\("suppressions"\)/);
  // Fail closed when the SARIF output is missing.
  assert.match(codeql, /failing closed/);
  assert.match(codeql, /sys\.exit\(1\)/);
});

test('Semgrep gate fails on unsuppressed ERROR-level findings only', () => {
  assert.match(extra, /Fail on ERROR-level Semgrep findings/);
  assert.match(extra, /if level == "error":/);
  assert.match(extra, /result\.get\("suppressions"\)/);
  // SARIF upload stays before the gate so findings remain visible.
  assert.ok(extra.indexOf('Upload Semgrep SARIF') < extra.indexOf('Fail on ERROR-level Semgrep findings'));
});

test('Scorecard gate blocks binary high-signal checks, not posture', () => {
  assert.match(extra, /Fail on gated Scorecard checks/);
  assert.match(extra, /GATED = \{"Dangerous-Workflow", "Binary-Artifacts"\}/);
  // Scorecard still evaluates the default branch only (deep37440
  // F7: expressed via the repository default branch, not a
  // hardcoded main).
  assert.match(extra, /if: github\.ref == format\('refs\/heads\/\{0\}', github\.event\.repository\.default_branch\)/);
});

test('no gate is neutralised with continue-on-error', () => {
  assert.doesNotMatch(codeql, /continue-on-error/);
  assert.doesNotMatch(extra, /continue-on-error/);
});

test('CI packages the Worker with a credential-free dry-run', () => {
  assert.match(extra, /Worker bundle dry-run/);
  assert.match(extra, /node scripts\/worker\.cjs deploy --dry-run/);
  // Both shipped configs, both define-injection paths.
  assert.match(extra, /config: wrangler\.kv\.toml/);
  assert.match(extra, /config: wrangler\.toml/);
  // deep37440 F7: the generated deploy copy leg exists in the
  // workflow, CI.md's gate table and its required-checks list.
  assert.match(extra, /config: wrangler\.deploy\.toml/);
  assert.match(ciDoc, /Worker bundle dry-run \(wrangler\.deploy\.toml\)/);
  assert.match(ciDoc, /generated `wrangler\.deploy\.toml` copy/);
  // The regression job runs registry validation before the full gate.
  assert.match(extra, /validate-supply-chain\.mjs --lockfile-registry && node scripts\/validate-supply-chain\.mjs\n/);
  assert.match(ciDoc, /--lockfile-registry && node scripts\/validate-supply-chain\.mjs/);
  // No Cloudflare credentials and no real deploy anywhere in CI.
  for (const workflow of [codeql, extra]) {
    assert.doesNotMatch(workflow, /CLOUDFLARE_API_TOKEN|CLOUDFLARE_ACCOUNT_ID/);
    for (const line of workflow.split('\n')) {
      if (/wrangler(\.js)?\s+deploy|worker\.cjs deploy/.test(line) && !line.trimStart().startsWith('#')) {
        assert.match(line, /--dry-run/, `non-dry-run deploy in CI: ${line}`);
      }
    }
  }
});

test('deploy linkage is documented in workflows and .github/CI.md', () => {
  assert.match(codeql, /\.github\/CI\.md/);
  assert.match(extra, /\.github\/CI\.md/);
  assert.match(ciDoc, /merging\s+to `main` does not deploy/i);
  assert.match(ciDoc, /required status checks/i);
  assert.match(ciDoc, /security-severity/);
});

test('Dependabot github-actions updates are not disabled', () => {
  const actionsBlock = dependabot.slice(dependabot.indexOf('package-ecosystem: "github-actions"'));
  const limit = /open-pull-requests-limit:\s*(\d+)/.exec(actionsBlock);
  assert.ok(limit, 'github-actions open-pull-requests-limit missing');
  assert.ok(Number(limit[1]) > 0, 'github-actions limit must stay above 0');
});

test('package.json version and bindings match the 2.2 deployment story', () => {
  assert.equal(pkg.version, '2.2.0');
  const bindings = pkg.cloudflare.bindings;
  for (const name of [
    'JWT_SECRET',
    'ACCOUNT_ENCRYPTION_KEY',
    'BACKUP_SETTINGS_ENCRYPTION_KEY',
    'ADMIN_SETUP_KEY',
    'WEBAUTHN_ALLOWED_ORIGINS',
    'WEBAUTHN_RP_ID',
    'DB',
    'ATTACHMENTS_KV',
    'ATTACHMENTS',
  ]) {
    assert.ok(bindings[name]?.description, `binding ${name} missing a description`);
  }
  // R2 is optional; KV is the default file store.
  assert.match(bindings.ATTACHMENTS.description, /Optional R2/);
  assert.match(bindings.ATTACHMENTS.description, /Not required/);
  assert.match(bindings.ATTACHMENTS_KV.description, /Default KV/);
  assert.match(bindings.ATTACHMENTS_KV.description, /R2 is not required/);
  // Secrets are recommended as Secret, not plain Text.
  for (const name of [
    'JWT_SECRET',
    'ACCOUNT_ENCRYPTION_KEY',
    'BACKUP_SETTINGS_ENCRYPTION_KEY',
    'ADMIN_SETUP_KEY',
    'WEBAUTHN_ALLOWED_ORIGINS',
    'WEBAUTHN_RP_ID',
  ]) {
    assert.match(bindings[name].description, /Secret/, `${name} must recommend Secret storage`);
  }
  assert.match(bindings.ADMIN_SETUP_KEY.description, /first-administrator/);
  assert.match(bindings.WEBAUTHN_ALLOWED_ORIGINS.description, /set either this or WEBAUTHN_RP_ID/);
  assert.match(bindings.WEBAUTHN_RP_ID.description, /set either this or WEBAUTHN_ALLOWED_ORIGINS/);
});

test('shipped wrangler configs bind KV by default and no R2 bucket', () => {
  for (const config of ['wrangler.toml', 'wrangler.kv.toml']) {
    const text = read(config);
    assert.match(text, /\[\[kv_namespaces\]\][\s\S]*?binding = "ATTACHMENTS_KV"/);
    assert.doesNotMatch(text, /\[\[r2_buckets\]\]/);
  }
});

test('CHANGELOG records the 2.2 line', () => {
  assert.match(changelog, /## \[2\.2\.0\]/);
  assert.match(changelog, /ML-KEM-1024/);
  assert.match(changelog, /dry-run/);
  assert.match(changelog, /R2[\s\S]{0,40}optional/i);
});

test('this suite is wired into the audit-boundaries script', () => {
  assert.match(pkg.scripts['test:audit-boundaries'], /scripts\/deep60c-ci\.test\.ts/);
});
