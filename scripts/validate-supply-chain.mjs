#!/usr/bin/env node
/*
 * Supply-chain / packaging gate (no network, no dependencies).
 *
 * 1. package-lock.json: every non-bundled package must resolve to an
 *    https tarball on registry.npmjs.org with a sha512 integrity hash.
 *    A lockfile edit that points `resolved` at another host (or drops
 *    integrity) would make `npm ci` fetch attacker-controlled code while
 *    package.json still looks clean, so it fails here before install.
 *    `inBundle` entries ship inside their parent's tarball and are
 *    covered by the parent's integrity hash; they have no own resolved.
 * 2. Global equivalent domains: the generated Bitwarden rules and their
 *    meta file must be structurally sane (unique types, hostname-shaped
 *    domains, counts matching meta, upstream source pinned to
 *    bitwarden/server). These rules decide where autofill may offer a
 *    credential, so a malformed or injected rule is a phishing surface.
 * 3. .gitignore: plaintext backup-credential / export / recovery files
 *    must be ignored at any depth, and source files whose names merely
 *    resemble exports must NOT be ignored (a silently ignored source
 *    file once broke the deployed build). Checked with
 *    `git check-ignore --no-index`, i.e. against the patterns, not the
 *    current index.
 *
 * Usage: node scripts/validate-supply-chain.mjs [--lockfile|--domains|--gitignore]
 * Default runs all three. Exit code is non-zero on any failure.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const failures = [];
const fail = (msg) => failures.push(msg);

function readJson(rel) {
  return JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8'));
}

/* ---------------- lockfile resolved sources ---------------- */

function checkLockfile() {
  const lock = readJson('package-lock.json');
  const packages = lock.packages;
  if (!packages || typeof packages !== 'object') {
    fail('package-lock.json: missing "packages" object (lockfileVersion 3 expected)');
    return;
  }
  let checked = 0;
  for (const [name, entry] of Object.entries(packages)) {
    if (name === '') continue; // root package
    if (entry.link) continue; // workspace link, no tarball
    if (entry.inBundle) {
      if (entry.resolved) {
        fail(`package-lock.json: bundled entry ${name} unexpectedly has resolved=${entry.resolved}`);
      }
      continue;
    }
    checked += 1;
    if (!entry.version) fail(`package-lock.json: ${name} has no version`);
    const resolved = entry.resolved;
    if (!resolved) {
      fail(`package-lock.json: ${name}@${entry.version} has no resolved URL`);
      continue;
    }
    let url;
    try {
      url = new URL(resolved);
    } catch {
      fail(`package-lock.json: ${name} resolved is not a URL: ${resolved}`);
      continue;
    }
    if (url.protocol !== 'https:' || url.hostname !== 'registry.npmjs.org') {
      fail(`package-lock.json: ${name} resolves outside registry.npmjs.org: ${resolved}`);
    }
    if (!url.pathname.endsWith('.tgz')) {
      fail(`package-lock.json: ${name} resolved is not a tarball: ${resolved}`);
    }
    if (url.username || url.password || url.search) {
      fail(`package-lock.json: ${name} resolved carries credentials/query: ${resolved}`);
    }
    if (!/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity || '')) {
      fail(`package-lock.json: ${name}@${entry.version} lacks a sha512 integrity hash`);
    }
  }
  if (checked === 0) fail('package-lock.json: no packages checked');
  return checked;
}

/* ---------------- global equivalent domains ---------------- */

const HOSTNAME_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function validateDomainRules(rules, label) {
  const problems = [];
  if (!Array.isArray(rules) || rules.length === 0) {
    return [`${label}: expected a non-empty array of rules`];
  }
  const types = new Set();
  const seenDomains = new Map();
  for (const [i, rule] of rules.entries()) {
    const where = `${label}[${i}]`;
    if (!Number.isInteger(rule?.type) || rule.type < 0) {
      problems.push(`${where}: type must be a non-negative integer`);
      continue;
    }
    if (types.has(rule.type)) problems.push(`${where}: duplicate type ${rule.type}`);
    types.add(rule.type);
    if (typeof rule.excluded !== 'boolean') problems.push(`${where}: excluded must be boolean`);
    if (!Array.isArray(rule.domains) || rule.domains.length < 2) {
      problems.push(`${where}: domains must list at least two hostnames`);
      continue;
    }
    for (const domain of rule.domains) {
      if (typeof domain !== 'string' || domain !== domain.toLowerCase() || !HOSTNAME_RE.test(domain)) {
        problems.push(`${where}: not a plain lowercase hostname: ${JSON.stringify(domain)}`);
        continue;
      }
      if (domain === 'localhost' || domain.endsWith('.local') || domain.endsWith('.internal')) {
        problems.push(`${where}: local/internal domain must not be an equivalent domain: ${domain}`);
      }
      const prev = seenDomains.get(domain);
      if (prev !== undefined) {
        problems.push(`${where}: domain ${domain} already appears in rule type ${prev}`);
      }
      seenDomains.set(domain, rule.type);
    }
  }
  return problems;
}

function checkDomains() {
  const rules = readJson('src/static/global_domains.bitwarden.json');
  const meta = readJson('src/static/global_domains.bitwarden.meta.json');
  for (const p of validateDomainRules(rules, 'global_domains.bitwarden.json')) fail(p);
  const domainsCount = Array.isArray(rules)
    ? rules.reduce((sum, r) => sum + (Array.isArray(r.domains) ? r.domains.length : 0), 0)
    : 0;
  if (meta.rulesCount !== (Array.isArray(rules) ? rules.length : -1)) {
    fail(`global_domains meta: rulesCount ${meta.rulesCount} != actual ${rules?.length}`);
  }
  if (meta.domainsCount !== domainsCount) {
    fail(`global_domains meta: domainsCount ${meta.domainsCount} != actual ${domainsCount}`);
  }
  if (meta.source !== 'https://github.com/bitwarden/server') {
    fail(`global_domains meta: unexpected source ${meta.source}`);
  }
  if (meta.resolvedSha !== undefined && !/^[0-9a-f]{40}$/.test(meta.resolvedSha)) {
    fail(`global_domains meta: resolvedSha is not a full commit SHA: ${meta.resolvedSha}`);
  }
  for (const url of meta.sourceUrls || []) {
    if (!/^https:\/\/raw\.githubusercontent\.com\/bitwarden\/server\/[A-Za-z0-9._/-]+$/.test(url)) {
      fail(`global_domains meta: sourceUrl outside bitwarden/server raw content: ${url}`);
    }
  }
  return domainsCount;
}

/* ---------------- .gitignore anchors ---------------- */

// Files that must never be committable, at root or nested.
const MUST_IGNORE = [
  'backup-credentials.json',
  'nested/backup-credentials.json',
  'backup_credentials.txt',
  'bitkey-backup-settings.json',
  'nested/backup-settings-export.json',
  'backup-destination-credentials.json',
  'webdav-credentials.json',
  's3-credentials.txt',
  'vault-credentials.json',
  'backup-private.bitkey',
  'backup-private-abcd1234.json',
  'nested/backup-private.json',
  'bitwarden_export_20261222.json',
  'nested/bitkey_export.csv',
  'vault-export.zip',
  'bitkey-restore-20261222.zip',
  'bitkey_backup_20261222_030000_abcde.zip',
  '.dev.vars',
  '.dev.vars.local',
  'wrangler.my.toml',
  'recovery-codes.txt',
];
// Source files that must stay committable even though their names
// resemble exports/credentials, plus templates that ship on purpose.
const MUST_NOT_IGNORE = [
  'src/lib/vault-export.ts',
  'shared/vault-export.ts',
  'webapp/src/lib/vault-export-readiness.ts',
  'webapp/src/components/backup-export.tsx',
  'scripts/backup-settings.ts',
  'scripts/vault-export-check.ts',
  'src/services/backup-config.ts',
  'webapp/src/lib/backup-credentials.ts',
  '.dev.vars.example',
  'wrangler.toml',
  'wrangler.kv.toml',
  'package-lock.json',
];

function isIgnored(relPath) {
  try {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', relPath], {
      cwd: ROOT,
      stdio: 'ignore',
    });
    return true;
  } catch (err) {
    if (err.status === 1) return false;
    throw err;
  }
}

function checkGitignore() {
  for (const p of MUST_IGNORE) {
    if (!isIgnored(p)) fail(`.gitignore: ${p} is NOT ignored (plaintext secret/export could be committed)`);
  }
  for (const p of MUST_NOT_IGNORE) {
    if (isIgnored(p)) fail(`.gitignore: source/template file ${p} is wrongly ignored`);
  }
  return MUST_IGNORE.length + MUST_NOT_IGNORE.length;
}

/* ---------------- main ---------------- */

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
const mode = isMain ? process.argv[2] || 'all' : 'import';
const summary = [];
if (mode === 'all' || mode === '--lockfile') summary.push(`${checkLockfile()} lockfile tarballs`);
if (mode === 'all' || mode === '--domains') summary.push(`${checkDomains()} equivalent domains`);
if (mode === 'all' || mode === '--gitignore') summary.push(`${checkGitignore()} gitignore anchors`);

if (mode !== 'import' && failures.length) {
  console.error('Supply-chain validation FAILED:');
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
if (mode !== 'import') console.log(`Supply-chain validation passed (${summary.join(', ')}).`);
