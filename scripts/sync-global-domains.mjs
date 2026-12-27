#!/usr/bin/env node
/*
 * Sync Bitwarden global equivalent-domain rules from bitwarden/server.
 *
 * Upstream content is untrusted input to a credential-autofill surface,
 * so the sync fails closed at three levels:
 *  1. Parsing: C# comments (// and /* *\/) and `#if false` blocks are
 *     stripped before parsing, so a domain upstream commented out or
 *     disabled cannot be revived into the generated rules. Every
 *     GlobalDomains.Add(...) call must parse as plain string literals;
 *     a syntax change upstream refuses the sync instead of silently
 *     syncing a partial rule set.
 *  2. Validation: every rule must be hostname-shaped with unique
 *     types/domains (validateDomainRules).
 *  3. Content diff: the change versus the committed rules is assessed
 *     by content, not just counts. A same-count swap (remove N domains,
 *     add N attacker domains) keeps every count identical, so added /
 *     removed / moved-between-rules domains are each capped far below
 *     the old 25% count threshold, and any domain moving to a
 *     different equivalence group or any excluded-flag flip blocks
 *     the sync. A deliberate large change is re-run locally with
 *     --allow-large-change after human review of the upstream diff;
 *     the scheduled workflow never passes that flag.
 */
import { realpathSync } from 'node:fs';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessDomainChange, validateDomainRules } from './validate-supply-chain.mjs';

// Re-exported for regression tests and existing importers: the caps
// live in validate-supply-chain.mjs so the sync workflow's write job
// can re-apply them against the HEAD baseline without importing this
// network-fetching script.
export { assessDomainChange, DOMAIN_CHANGE_LIMITS } from './validate-supply-chain.mjs';

const DEFAULT_REF = 'main';
// deep1080: anchor to the repo root (script dir), never cwd — running
// from elsewhere must not write rules into a stray src/static tree.
const OUTPUT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'static');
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
    } else {
      // deep840: unknown arguments fail loudly instead of being ignored.
      throw new Error(`Unknown argument: ${arg} (expected --ref <ref> or --allow-large-change)`);
    }
  }
  if (!args.ref || !String(args.ref).trim()) {
    throw new Error('--ref requires a non-empty value');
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
  // only ever sent to api.github.com (see resolveRefToSha). In CI this
  // runs in the read-only sync job, never with a write token.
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
  // deep840: stream with a hard cap instead of buffering the whole
  // body first and measuring afterwards.
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > MAX_SOURCE_BYTES) {
    throw new Error(`Refusing oversized upstream source (${declared} bytes): ${url}`);
  }
  if (!response.body) {
    const text = await response.text();
    if (text.length > MAX_SOURCE_BYTES) {
      throw new Error(`Refusing oversized upstream source (${text.length} bytes): ${url}`);
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_SOURCE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error(`Refusing oversized upstream source (>${MAX_SOURCE_BYTES} bytes): ${url}`);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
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

/* ---------------- C# source stripping ---------------- */

/**
 * Remove // and /* *\/ comments, replacing them with spaces (newlines
 * preserved). String/char literals are copied verbatim so a `//` inside
 * a string is not mistaken for a comment, and commented-out code —
 * including commented-out domains — cannot be parsed back to life.
 * Handles regular, verbatim (@"..."), interpolated-verbatim and raw
 * ("""...""") strings. Exported for regression tests.
 */
export function stripCSharpComments(source) {
  let out = '';
  let i = 0;
  const n = source.length;
  while (i < n) {
    const c = source[i];
    const d = source[i + 1] || '';
    if (c === '/' && d === '/') {
      while (i < n && source[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }
    if (c === '/' && d === '*') {
      out += '  ';
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        out += source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < n) {
        out += '  ';
        i += 2;
      }
      continue;
    }
    // Verbatim string: @"..." or @$"..." / $@ handled by the $ copy +
    // this branch on the next iteration. "" is an escaped quote.
    const verbatim = /^@\$*"/.exec(source.slice(i, i + 4));
    if (verbatim) {
      out += verbatim[0];
      i += verbatim[0].length;
      while (i < n) {
        const ch = source[i];
        out += ch;
        i += 1;
        if (ch === '"') {
          if (source[i] === '"') {
            out += '"';
            i += 1;
            continue;
          }
          break;
        }
      }
      continue;
    }
    if (c === '"') {
      let quotes = 0;
      while (source[i + quotes] === '"') quotes += 1;
      if (quotes >= 3) {
        // Raw string literal: ends at the same-length quote fence.
        const fence = '"'.repeat(quotes);
        const end = source.indexOf(fence, i + quotes);
        const stop = end === -1 ? n : end + quotes;
        out += source.slice(i, stop);
        i = stop;
        continue;
      }
      out += c;
      i += 1;
      while (i < n) {
        const ch = source[i];
        out += ch;
        i += 1;
        if (ch === '\\' && i < n) {
          out += source[i];
          i += 1;
          continue;
        }
        if (ch === '"' || ch === '\n') break;
      }
      continue;
    }
    if (c === "'") {
      const charLiteral = /^'(?:\\.|[^'\\\n])'/.exec(source.slice(i, i + 8));
      if (charLiteral) {
        out += charLiteral[0];
        i += charLiteral[0].length;
        continue;
      }
      out += c;
      i += 1;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/**
 * Drop `#if false` (and `#if true` else-branch) blocks: disabled code
 * must not be revived either. Branches with unknown conditions are all
 * kept, so a rule defined under two branches surfaces as a duplicate
 * and fails validation rather than silently picking one.
 */
export function stripDisabledBlocks(source) {
  const lines = source.split('\n');
  const kept = [];
  const stack = []; // { parentActive, taken, currentActive }
  const active = () => stack.every((frame) => frame.currentActive);
  for (const line of lines) {
    const directive = /^\s*#\s*(if|elif|else|endif)\b(.*)$/.exec(line);
    if (!directive) {
      kept.push(active() ? line : '');
      continue;
    }
    const [, kind, rest] = directive;
    const cond = rest.trim();
    if (kind === 'if') {
      const parentActive = active();
      stack.push({
        parentActive,
        taken: cond === 'true',
        currentActive: parentActive && cond !== 'false',
      });
    } else if (kind === 'elif' || kind === 'else') {
      const frame = stack[stack.length - 1];
      if (!frame) throw new Error(`Unbalanced #${kind} in upstream source`);
      if (frame.taken) {
        frame.currentActive = false;
      } else if (kind === 'else') {
        frame.currentActive = frame.parentActive;
        frame.taken = true;
      } else {
        frame.currentActive = frame.parentActive && cond !== 'false';
        if (cond === 'true') frame.taken = true;
      }
    } else {
      if (!stack.pop()) throw new Error('Unbalanced #endif in upstream source');
    }
    kept.push('');
  }
  if (stack.length) throw new Error('Unbalanced #if in upstream source');
  return kept.join('\n');
}

function prepareSource(source) {
  return stripDisabledBlocks(stripCSharpComments(source));
}

/* ---------------- upstream parsing ---------------- */

export function parseEnumTypes(source) {
  const map = new Map();
  const byValue = new Map();
  const enumMatch = prepareSource(source).match(
    /enum\s+GlobalEquivalentDomainsType\b[\s\S]*?\{([\s\S]*?)\}/
  );
  if (!enumMatch) {
    throw new Error('GlobalEquivalentDomainsType enum was not found');
  }

  const entryRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\b/g;
  let match;
  while ((match = entryRe.exec(enumMatch[1])) !== null) {
    const [, name, rawValue] = match;
    const value = Number(rawValue);
    if (map.has(name)) throw new Error(`Duplicate enum name ${name} in GlobalEquivalentDomainsType`);
    if (byValue.has(value)) {
      throw new Error(
        `Duplicate enum value ${value} (${byValue.get(value)}, ${name}) in GlobalEquivalentDomainsType`
      );
    }
    map.set(name, value);
    byValue.set(value, name);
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

export function parseGlobalDomains(source, enumTypes) {
  const stripped = prepareSource(source);
  const addCalls = (stripped.match(/GlobalDomains\s*\.\s*Add\s*\(/g) || []).length;
  const out = [];
  const seenTypes = new Set();
  const addRe = /GlobalDomains\.Add\s*\(\s*GlobalEquivalentDomainsType\.([A-Za-z_][A-Za-z0-9_]*)\s*,\s*new\s+List(?:<\s*string\s*>)?\s*\{([\s\S]*?)\}\s*\)\s*;/g;
  let match;
  while ((match = addRe.exec(stripped)) !== null) {
    const name = match[1];
    const type = enumTypes.get(name);
    if (!Number.isInteger(type)) {
      throw new Error(`GlobalDomains references unknown enum value ${name}`);
    }
    if (seenTypes.has(type)) {
      throw new Error(`GlobalDomains.${name} (type ${type}) is defined more than once`);
    }
    seenTypes.add(type);

    // The list must be plain string literals only: a variable,
    // constant or concatenation would otherwise be silently dropped
    // or misread, shrinking/altering the rule without a trace.
    const remainder = match[2].replace(/"((?:\\.|[^"\\])*)"/g, '');
    if (!/^[\s,]*$/.test(remainder)) {
      throw new Error(
        `GlobalDomains.${name} contains non-literal entries (${remainder.trim().slice(0, 80)}); refusing to guess`
      );
    }
    const literalCount = (match[2].match(/"((?:\\.|[^"\\])*)"/g) || []).length;
    const domains = parseStringList(match[2]);
    if (domains.length !== literalCount) {
      throw new Error(`GlobalDomains.${name} has empty or duplicate domain literals`);
    }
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
  if (out.length !== addCalls) {
    throw new Error(
      `Parsed ${out.length} of ${addCalls} GlobalDomains.Add(...) calls; upstream syntax changed, refusing a partial sync`
    );
  }
  return out;
}

function formatRulesJson(rules) {
  return `[\n${rules.map((rule) => `  ${JSON.stringify(rule)}`).join(',\n')}\n]`;
}

function formatMetaJson(meta) {
  return JSON.stringify(meta, null, 2);
}

/* ---------------- main ---------------- */

async function main() {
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
  // deep1080: missing/unreadable committed rules must fail, not skip
  // the content-diff caps (assessDomainChange treats empty as no-op).
  if (!Array.isArray(existingRules) || !existingRules.length || !existingMeta) {
    throw new Error('Committed global domain rules/meta are missing or unreadable; refusing to sync without a baseline');
  }
  const unchangedRules = JSON.stringify(existingRules) === JSON.stringify(rules);
  const unchangedRef = existingMeta?.ref === ref && existingMeta?.resolvedSha === resolvedSha;

  if (!allowLargeChange) {
    const assessment = assessDomainChange(existingRules, rules);
    if (assessment.problems.length) {
      throw new Error(
        `Upstream domain change is implausibly large or suspicious:\n  - ${assessment.problems.join('\n  - ')}\n` +
          `Review bitwarden/server@${resolvedSha} manually, then re-run locally with ` +
          '--allow-large-change if it is genuine.'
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

  // Only validated rule JSON (types, domains, booleans) may be written;
  // anything else means the parser/validator above was bypassed.
  if (!/^[\[\]{},":a-zA-Z0-9._\- \n]+$/.test(rulesJson)) {
    throw new Error('Refusing to write global domain rules: unexpected characters in generated JSON');
  }
  const metaJson = formatMetaJson(meta);
  // Same fail-closed charset guard as the rules write below: the meta
  // file may only contain the fixed source label, the validated ref /
  // resolved SHA, counts, an ISO timestamp and the constant source
  // paths/URLs. Anything else means a field above was not validated.
  if (!/^[\[\]{},":a-zA-Z0-9._\-/+ \n]+$/.test(metaJson)) {
    throw new Error('Refusing to write global domain meta: unexpected characters in generated JSON');
  }
  await mkdir(OUTPUT_DIR, { recursive: true });
  // deep1080: atomic writes (tmp + rename) so an interrupted sync
  // cannot leave a truncated rules/meta pair behind.
  const writeAtomic = async (file, content) => {
    const tmp = `${file}.tmp-${process.pid}`;
    // deep4560: 'wx' so a pre-planted symlink at the predictable tmp
    // path cannot redirect the write (same guard as ensure-kv).
    await writeFile(tmp, content, { encoding: 'utf8', flag: 'wx' }); // lgtm[js/http-to-file-access]
    await rename(tmp, file);
  };
  // codeql[js/http-to-file-access]
  // codeql[js/http-to-file-access]
  await writeAtomic(OUT_FILE, `${rulesJson}\n`); // lgtm[js/http-to-file-access]
  // Each suppression comment covers only the single line below it;
  // the meta write needs its own (alert #91 was this line). The
  // charset guard above is the real fix; the directives stay as a
  // second line of defence if the analyzer does not credit the guard.
  // The preceding-line codeql[...] form alone did not dismiss #91
  // (nor auth.ts #161), so each sink line also carries the same-line
  // lgtm[...] form the JS AlertSuppression query matches.
  // codeql[js/http-to-file-access]
  // codeql[js/http-to-file-access]
  await writeAtomic(META_FILE, `${metaJson}\n`); // lgtm[js/http-to-file-access]

  console.log(`Wrote ${rules.length} global domain rules (${domainsCount} domains) from bitwarden/server@${ref} (${resolvedSha}).`);
}

// deep3600: realpath both sides — through a symlink the old spelling
// comparison silently no-oped and the sync never ran.
const isMain = (() => {
  if (!process.argv[1]) return false;
  const self = fileURLToPath(import.meta.url);
  try {
    return realpathSync(process.argv[1]) === realpathSync(self);
  } catch {
    return path.resolve(process.argv[1]) === self;
  }
})();
if (isMain) {
  await main();
}
