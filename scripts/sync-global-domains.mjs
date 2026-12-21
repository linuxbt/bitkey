#!/usr/bin/env node

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { validateDomainRules } from './validate-supply-chain.mjs';

const DEFAULT_REF = 'main';
const OUTPUT_DIR = path.join(process.cwd(), 'src', 'static');
const OUT_FILE = path.join(OUTPUT_DIR, 'global_domains.bitwarden.json');
const META_FILE = path.join(OUTPUT_DIR, 'global_domains.bitwarden.meta.json');
const ENUM_PATH = 'src/Core/Enums/GlobalEquivalentDomainsType.cs';
const STATIC_STORE_PATH = 'src/Core/Utilities/StaticStore.cs';

function parseArgs(argv) {
  const args = { ref: process.env.BITWARDEN_SERVER_REF || DEFAULT_REF };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ref' && argv[i + 1]) {
      args.ref = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--ref=')) {
      args.ref = arg.slice('--ref='.length);
    } else if (arg === '--allow-large-change') {
      args.allowLargeChange = true;
    }
  }
  return args;
}

function rawUrl(ref, filePath) {
  return `https://raw.githubusercontent.com/bitwarden/server/${encodeURIComponent(ref)}/${filePath}`;
}

const MAX_SOURCE_BYTES = 1024 * 1024;

async function fetchText(url, accept = 'text/plain') {
  const headers = {
    'User-Agent': 'NodeWarden global domains sync',
    Accept: accept,
  };
  // Optional: lifts the GitHub API rate limit in CI. Never required, and
  // only ever sent to api.github.com (see resolveRefToSha).
  if (process.env.GITHUB_TOKEN && url.startsWith('https://api.github.com/')) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const response = await fetch(url, {
    headers,
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch ${url}: HTTP ${response.status}`);
  }
  const text = await response.text();
  if (text.length > MAX_SOURCE_BYTES) {
    throw new Error(`Refusing oversized upstream source (${text.length} bytes): ${url}`);
  }
  return text;
}

// A branch/tag name is mutable: whatever it points at when the files are
// fetched is what would land in the PR, with no record of the exact
// upstream state. Resolve the ref to a full commit SHA first, fetch both
// source files at that SHA, and record it in the meta file so the sync
// is reproducible and reviewable after the fact.
async function resolveRefToSha(ref) {
  if (/^[0-9a-f]{40}$/.test(ref)) return ref;
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(ref) || ref.includes('..')) {
    throw new Error(`Invalid bitwarden ref: ${ref}`);
  }
  const apiUrl = `https://api.github.com/repos/bitwarden/server/commits/${encodeURIComponent(ref)}`;
  const body = JSON.parse(await fetchText(apiUrl, 'application/vnd.github+json'));
  if (!/^[0-9a-f]{40}$/.test(body.sha || '')) {
    throw new Error(`Could not resolve bitwarden/server@${ref} to a commit SHA`);
  }
  return body.sha;
}

function parseEnumTypes(source) {
  const map = new Map();
  const enumMatch = source.match(/enum\s+GlobalEquivalentDomainsType\b[\s\S]*?\{([\s\S]*?)\}/);
  if (!enumMatch) {
    throw new Error('GlobalEquivalentDomainsType enum was not found');
  }

  const body = enumMatch[1].replace(/\/\/.*$/gm, '');
  const entryRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\b/g;
  let match;
  while ((match = entryRe.exec(body)) !== null) {
    map.set(match[1], Number(match[2]));
  }

  if (!map.size) {
    throw new Error('No enum values were parsed from GlobalEquivalentDomainsType');
  }
  return map;
}

function parseStringList(source) {
  const domains = [];
  const stringRe = /"((?:\\.|[^"\\])*)"/g;
  let match;
  while ((match = stringRe.exec(source)) !== null) {
    domains.push(match[1].replace(/\\"/g, '"').trim().toLowerCase());
  }
  return Array.from(new Set(domains.filter(Boolean)));
}

function parseGlobalDomains(source, enumTypes) {
  const out = [];
  const addRe = /GlobalDomains\.Add\s*\(\s*GlobalEquivalentDomainsType\.([A-Za-z_][A-Za-z0-9_]*)\s*,\s*new\s+List(?:<\s*string\s*>)?\s*\{([\s\S]*?)\}\s*\)\s*;/g;
  let match;
  while ((match = addRe.exec(source)) !== null) {
    const name = match[1];
    const type = enumTypes.get(name);
    if (!Number.isInteger(type)) {
      throw new Error(`GlobalDomains references unknown enum value ${name}`);
    }

    const domains = parseStringList(match[2]);
    if (domains.length < 2) {
      throw new Error(`GlobalDomains.${name} has fewer than two domains`);
    }

    out.push({
      type,
      domains,
      excluded: false,
    });
  }

  if (!out.length) {
    throw new Error('No GlobalDomains.Add(...) rules were parsed from StaticStore.cs');
  }
  return out;
}

function formatRulesJson(rules) {
  return `[\n${rules.map((rule) => `  ${JSON.stringify(rule)}`).join(',\n')}\n]`;
}

function formatMetaJson(meta) {
  return JSON.stringify(meta, null, 2);
}

const { ref, allowLargeChange } = parseArgs(process.argv.slice(2));
const resolvedSha = await resolveRefToSha(ref);
const enumUrl = rawUrl(resolvedSha, ENUM_PATH);
const staticStoreUrl = rawUrl(resolvedSha, STATIC_STORE_PATH);

const [enumSource, staticStoreSource] = await Promise.all([
  fetchText(enumUrl),
  fetchText(staticStoreUrl),
]);

const enumTypes = parseEnumTypes(enumSource);
const rules = parseGlobalDomains(staticStoreSource, enumTypes);
// Upstream content is untrusted input to a credential-autofill surface:
// every rule must be hostname-shaped, types/domains unique, and the
// change versus the committed rules must not be implausibly large (a
// compromised or restructured upstream must fail here, not land as a
// routine-looking sync PR). A deliberate large change is re-run with
// --allow-large-change after human review of the upstream diff.
const problems = validateDomainRules(rules, 'upstream global domains');
if (problems.length) {
  throw new Error(`Upstream domain rules failed validation:\n  - ${problems.join('\n  - ')}`);
}
const domainsCount = rules.reduce((sum, rule) => sum + rule.domains.length, 0);
const rulesJson = formatRulesJson(rules);

async function readJsonFile(filePath) {
  try {
    return JSON.parse(await readFile(filePath, 'utf8'));
  } catch {
    return null;
  }
}

const existingRules = await readJsonFile(OUT_FILE);
const existingMeta = await readJsonFile(META_FILE);
const unchangedRules = JSON.stringify(existingRules) === JSON.stringify(rules);
const unchangedRef = existingMeta?.ref === ref && existingMeta?.resolvedSha === resolvedSha;

if (!allowLargeChange && Array.isArray(existingRules) && existingRules.length) {
  const prevDomains = existingRules.reduce((sum, r) => sum + (r.domains?.length || 0), 0);
  const ruleDelta = Math.abs(rules.length - existingRules.length) / existingRules.length;
  const domainDelta = prevDomains ? Math.abs(domainsCount - prevDomains) / prevDomains : 0;
  if (ruleDelta > 0.25 || domainDelta > 0.25) {
    throw new Error(
      `Upstream domain change is implausibly large (rules ${existingRules.length} -> ${rules.length}, ` +
        `domains ${prevDomains} -> ${domainsCount}); review bitwarden/server@${resolvedSha} manually, ` +
        'then re-run with --allow-large-change if it is genuine.'
    );
  }
}

const meta = {
  source: 'https://github.com/bitwarden/server',
  ref,
  resolvedSha,
  generatedAt: unchangedRules && unchangedRef && existingMeta?.generatedAt
    ? existingMeta.generatedAt
    : new Date().toISOString(),
  rulesCount: rules.length,
  domainsCount,
  sourceFiles: [
    ENUM_PATH,
    STATIC_STORE_PATH,
  ],
  sourceUrls: [
    enumUrl,
    staticStoreUrl,
  ],
};

await mkdir(OUTPUT_DIR, { recursive: true });
await writeFile(OUT_FILE, `${rulesJson}\n`, 'utf8');
await writeFile(META_FILE, `${formatMetaJson(meta)}\n`, 'utf8');

console.log(`Wrote ${rules.length} global domain rules (${domainsCount} domains) from bitwarden/server@${ref} (${resolvedSha}).`);
