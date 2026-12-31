#!/usr/bin/env node
/*
 * Supply-chain / packaging gate (no dependencies). Every mode is
 * offline except `--lockfile-registry`, which is the only network
 * mode: it fetches version metadata from registry.npmjs.org (see
 * checkLockfileRegistry) and fails closed when metadata cannot be
 * fetched. The default run includes that mode, so a bare invocation
 * needs network; the build path's `--lockfile`, `--domains`,
 * `--gitignore`, `--config-drift` and `--templates-only` modes
 * never touch the network.
 *
 * 1. package-lock.json: every non-bundled package must resolve to the
 *    exact https tarball for its own name+version on
 *    registry.npmjs.org (`/<name>/-/<basename>-<version>.tgz`) with a
 *    canonical sha512 integrity hash (64 decoded bytes, unique per
 *    package identity). Checking only the host is not enough: pointing
 *    `resolved`+`integrity` at a *different* package's genuine tarball
 *    on the same registry would make `npm ci` install that package
 *    under this package's name while package.json still looks clean,
 *    so identity mismatch fails here before install.
 *    Identity alone is still not enough: the lockfile must also be
 *    bound to the dependency graph. Every entry must be reachable
 *    from the root package's declared dependencies (resolved the way
 *    npm resolves: nested node_modules first, then hoisted ancestors)
 *    at a version satisfying the declared range (peerDependencies
 *    included: a peer-only entry is bound to the peer range its
 *    declarer stated, and an optional peer that is present must still
 *    satisfy it — only a *missing* optional peer is tolerated), the
 *    root entry must
 *    match package.json, and the local-code substitution shapes are
 *    refused outright: `link:`/workspace entries, `file:`/`git:`/
 *    `npm:`/URL dependency specifiers, and `inBundle` entries the
 *    parent does not declare in `bundleDependencies`. A package that
 *    no declared dependency reaches ("graph-outside") would otherwise
 *    be installed by `npm ci` without ever appearing in package.json.
 *    Install-time code is allowlisted too (deep1200): a package whose
 *    lockfile entry carries `hasInstallScript`, or any `bin` entry,
 *    must be on the explicit allowlists below with exactly the listed
 *    bin name=path pairs — a new dependency's postinstall otherwise
 *    runs on the deploy machine during `npm ci`, and a new bin lands
 *    on PATH for later build steps. The registry check additionally
 *    binds `bin` and the presence of preinstall/install/postinstall
 *    scripts to registry metadata, so omitting `hasInstallScript`
 *    from a forged lockfile entry cannot hide an install script.
 * 2. Global equivalent domains: the generated Bitwarden rules and their
 *    meta file must be structurally sane (unique types, hostname-shaped
 *    domains, counts matching meta, upstream source pinned to
 *    bitwarden/server). These rules decide where autofill may offer a
 *    credential, so a malformed or injected rule is a phishing surface.
 *    With `--baseline <committed-rules.json>` (the sync workflow's
 *    write job, re-checking the artifact it received) the check is
 *    stricter: meta `resolvedSha` is mandatory, both source URLs must
 *    be pinned to that exact SHA, and the content change versus the
 *    committed baseline must stay inside the unattended-sync caps
 *    (assessDomainChange) — structural sanity alone would let a
 *    tampered artifact swap in attacker domains at identical counts.
 * 3. .gitignore: plaintext backup-credential / export / recovery files
 *    must be ignored at any depth, and source files whose names merely
 *    resemble exports must NOT be ignored (a silently ignored source
 *    file once broke the deployed build). Checked with
 *    `git check-ignore --no-index`, i.e. against the patterns, not the
 *    current index. The full (no-argument) run additionally fails on
 *    any already-tracked file that matches an ignore pattern
 *    (`git ls-files -ci --exclude-standard`): a secret/export file
 *    force-added once stays tracked and keeps shipping in clones even
 *    though .gitignore looks right. That check stays out of the
 *    build-path modes (--lockfile/--domains/--templates-only and
 *    --gitignore), where a fresh export without .git must still build.
 * 4. Wrangler config drift: wrangler.my.toml is a hand-copied local
 *    config (gitignored, holds the pinned production IDs); nothing
 *    regenerates it when the tracked template gains a binding,
 *    migration or compatibility change, so a stale copy silently
 *    deploys without them. `--config-drift` compares the structural
 *    surface (main, compatibility, workers_dev/preview_urls,
 *    build/assets, crons, bindings, migrations) of wrangler.my.toml
 *    against wrangler.kv.toml and fails on drift; instance identity
 *    (Worker name, database/KV/R2 names, vars values, routes) may
 *    legitimately differ, but the pinned IDs may not be absent: a
 *    local copy must pin a real database_id and, while KV-bound, a
 *    real KV id (placeholder values fail). Binding both
 *    ATTACHMENTS_KV and ATTACHMENTS is the documented KV->R2
 *    migration state and is allowed with a warning, not an error;
 *    binding neither still fails. The two tracked templates are also
 *    compared against each other in the default run (templates carry
 *    no pinned IDs by design, so the pin requirement applies only to
 *    the local copy). The two tracked templates must also agree on
 *    [[routes]] pattern/custom_domain sets (deep3600); a local
 *    wrangler.my.toml may legitimately carry its own custom domain.
 *    Runtime variables that must be Cloudflare Secrets are denied in
 *    plaintext [vars] by explicit name (deep3600), not only by
 *    secret-shaped name pattern; the ENABLE_API_KEY/ENABLE_SEND/
 *    ENABLE_INVITES build variables are denied there too (deep3840:
 *    they are build-time flags, and a [vars] copy would silently do
 *    nothing while looking enabled). `--templates-only` (deep3840)
 *    runs only the tracked-template comparison — no wrangler.my.toml
 *    required or read — so the default build/deploy:kv path (Workers
 *    Builds has no local copy) still gates plaintext [vars] secrets,
 *    unknown sections and template drift. Section headers are allowlisted (deep1200):
 *    an unknown section in either file (e.g. an injected
 *    `[observability]`, `[[routes]]` or `[[services]]` binding) fails
 *    instead of being silently ignored by the drift comparison.
 *
 * Usage: node scripts/validate-supply-chain.mjs
 *          [--lockfile|--lockfile-registry|--domains [--baseline <path>]|--gitignore|--config-drift|--templates-only]
 * Arguments are a strict whitelist: exactly one of the forms above,
 * nothing else. Unknown, duplicate or extra arguments fail before any
 * check runs, so a typo'd flag can never silently narrow the gate.
 * Default runs all checks (config drift: templates always, plus
 * wrangler.my.toml when it exists). Exit code is non-zero on failure.
 */
import { execFileSync } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const failures = [];
const fail = (msg) => failures.push(msg);

// CodeQL js/file-system-race: read directly and treat ENOENT as
// absent instead of an exists-check-then-read on the same path.
// Any other error (permissions, is-a-directory) still throws, as
// the exists-check form did when the file was present but unreadable.
function readFileIfPresent(filePath) {
  try {
    return readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error && error.code === 'ENOENT') return null;
    throw error;
  }
}

function readJson(rel) {
  return JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8'));
}

/* ---------------- lockfile resolved sources ---------------- */

// npm package name (scoped or not), as it appears after node_modules/.
const PACKAGE_NAME_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
// Plain release/prerelease versions only: build metadata or range-like
// strings have no place in a lockfile identity and would make the
// expected tarball filename ambiguous.
const PACKAGE_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

/* ---- minimal semver ranges (dependency-free) ----
 * Only the shapes npm writes into a lockfile are supported; anything
 * unparseable fails closed in the caller. This binds each installed
 * version to the range its parent actually declared. */

function parseVersion(version) {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(version || '');
  if (!m) return null;
  return {
    triple: [Number(m[1]), Number(m[2]), Number(m[3])],
    prerelease: m[4] ? m[4].split('.') : null,
  };
}

function compareVersions(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a.triple[i] !== b.triple[i]) return a.triple[i] < b.triple[i] ? -1 : 1;
  }
  if (!a.prerelease && !b.prerelease) return 0;
  if (!a.prerelease) return 1;
  if (!b.prerelease) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const x = a.prerelease[i];
    const y = b.prerelease[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) {
      if (Number(x) !== Number(y)) return Number(x) < Number(y) ? -1 : 1;
    } else if (xn !== yn) {
      return xn ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

// One comparator -> { test(version), prereleaseTriple|null } or null
// when the comparator shape is not a plain semver range.
function parseComparator(raw) {
  const m = /^(\^|~|>=|<=|>|<|=)?\s*v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(raw);
  if (!m) return null;
  const op = m[1] || '';
  const parts = [m[2], m[3], m[4]].map((p) =>
    p === undefined || /^[xX*]$/.test(p) ? null : Number(p)
  );
  const prerelease = m[5] ? m[5].split('.') : null;
  if (prerelease && parts.some((p) => p === null)) return null;
  const floor = {
    triple: parts.map((p) => p ?? 0),
    prerelease,
  };
  const prereleaseTriple = prerelease ? floor.triple : null;
  const below = (triple) => (v) => compareVersions(v, { triple, prerelease: null }) < 0;
  const atLeastFloor = (v) => compareVersions(v, floor) >= 0;
  const firstWild = parts.indexOf(null);

  if (op === '' || op === '=') {
    if (firstWild === -1) {
      return { prereleaseTriple, test: (v) => compareVersions(v, floor) === 0 };
    }
    if (firstWild === 0) return { prereleaseTriple, test: () => true };
    const ceil = [...floor.triple];
    ceil[firstWild - 1] += 1;
    for (let i = firstWild; i < 3; i += 1) ceil[i] = 0;
    const under = below(ceil);
    return { prereleaseTriple, test: (v) => atLeastFloor(v) && under(v) };
  }
  if (op === '^') {
    if (firstWild === 0) return { prereleaseTriple, test: () => true };
    // Caret: left-most non-zero (or first specified) component is fixed.
    let pivot = parts.findIndex((p) => p !== null && p !== 0);
    if (pivot === -1) pivot = (firstWild === -1 ? 3 : firstWild) - 1;
    const ceil = [...floor.triple];
    ceil[pivot] += 1;
    for (let i = pivot + 1; i < 3; i += 1) ceil[i] = 0;
    const under = below(ceil);
    return { prereleaseTriple, test: (v) => atLeastFloor(v) && under(v) };
  }
  if (op === '~') {
    if (firstWild === 0) return { prereleaseTriple, test: () => true };
    const pivot = firstWild === 1 ? 0 : 1;
    const ceil = [...floor.triple];
    ceil[pivot] += 1;
    for (let i = pivot + 1; i < 3; i += 1) ceil[i] = 0;
    const under = below(ceil);
    return { prereleaseTriple, test: (v) => atLeastFloor(v) && under(v) };
  }
  if (op === '>=') return { prereleaseTriple, test: atLeastFloor };
  if (op === '<') {
    const under = below(floor.triple);
    return { prereleaseTriple, test: (v) => (prerelease ? compareVersions(v, floor) < 0 : under(v)) };
  }
  if (op === '>') {
    if (firstWild === -1) {
      return { prereleaseTriple, test: (v) => compareVersions(v, floor) > 0 };
    }
    // >1.2 means >=1.3.0 in npm semver.
    const ceil = [...floor.triple];
    ceil[firstWild - 1] += 1;
    for (let i = firstWild; i < 3; i += 1) ceil[i] = 0;
    return { prereleaseTriple, test: (v) => compareVersions(v, { triple: ceil, prerelease: null }) >= 0 };
  }
  if (op === '<=') {
    if (firstWild === -1) {
      return { prereleaseTriple, test: (v) => compareVersions(v, floor) <= 0 };
    }
    const ceil = [...floor.triple];
    ceil[firstWild - 1] += 1;
    for (let i = firstWild; i < 3; i += 1) ceil[i] = 0;
    const under = below(ceil);
    return { prereleaseTriple, test: under };
  }
  return null;
}

/**
 * True/false when `version` satisfies the npm range `spec`, or null
 * when the spec is not a plain semver range (file:/git:/tag/URL...).
 * Exported for regression tests.
 */
export function satisfiesRange(version, spec) {
  const parsed = parseVersion(version);
  if (!parsed || typeof spec !== 'string' || !spec.trim()) return null;
  // Only range characters: a colon or slash means file:/link:/git:/
  // npm:/URL specifier, a bare word means a dist-tag. Both fail closed.
  if (!/^[0-9A-Za-z.*xX^~<>=| -]+$/.test(spec)) return null;
  for (const alternative of spec.split('||')) {
    const alt = alternative.trim();
    if (!alt) return null;
    let comparators;
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alt);
    if (hyphen) {
      comparators = [parseComparator(`>=${hyphen[1]}`), parseComparator(`<=${hyphen[2]}`)];
    } else {
      comparators = alt
        .replace(/(>=|<=|>|<|=|\^|~)\s+/g, '$1')
        .split(/\s+/)
        .map(parseComparator);
    }
    if (comparators.some((c) => c === null)) return null;
    if (!comparators.every((c) => c.test(parsed))) continue;
    // npm prerelease rule: a prerelease version only satisfies a
    // comparator set that mentions a prerelease of the same release.
    if (
      parsed.prerelease &&
      !comparators.some(
        (c) => c.prereleaseTriple && c.prereleaseTriple.join('.') === parsed.triple.join('.')
      )
    ) {
      continue;
    }
    return true;
  }
  return false;
}

const DEP_FIELDS = ['dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies'];

function packageNameOfKey(key) {
  const marker = 'node_modules/';
  const at = key.lastIndexOf(marker);
  return at === -1 ? '' : key.slice(at + marker.length);
}

function parentPathOfKey(key) {
  const at = key.lastIndexOf('/node_modules/');
  return at === -1 ? '' : key.slice(0, at);
}

// npm resolution: <from>/node_modules/<name>, then each ancestor's
// node_modules (hoisting), finally the root node_modules.
function resolveDependencyKey(fromKey, name, packages) {
  let scope = fromKey;
  for (;;) {
    const candidate = scope ? `${scope}/node_modules/${name}` : `node_modules/${name}`;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (!scope) return null;
    scope = parentPathOfKey(scope);
  }
}

// deep1200: install-script / bin allowlists. Adding a dependency that
// runs code at install time or ships a CLI must be a deliberate,
// reviewed edit here — never a silent side effect of a lockfile bump.
const ALLOWED_INSTALL_SCRIPT_PACKAGES = new Set([
  'cbor-extract',
  'esbuild',
  'fsevents',
  'workerd',
]);
const ALLOWED_BIN_PACKAGES = new Map(Object.entries({
  '@babel/parser': ['parser=bin/babel-parser.js'],
  'baseline-browser-mapping': ['baseline-browser-mapping=dist/cli.cjs'],
  browserslist: ['browserslist=cli.js'],
  'cbor-extract': ['download-cbor-prebuilds=bin/download-prebuilds.js'],
  esbuild: ['esbuild=bin/esbuild'],
  jiti: ['jiti=lib/jiti-cli.mjs'],
  jsesc: ['jsesc=bin/jsesc'],
  json5: ['json5=lib/cli.js'],
  nanoid: ['nanoid=bin/nanoid.cjs'],
  'node-gyp-build-optional-packages': [
    'node-gyp-build-optional-packages=bin.js',
    'node-gyp-build-optional-packages-optional=optional.js',
    'node-gyp-build-optional-packages-test=build-test.js',
  ],
  rolldown: ['rolldown=bin/cli.mjs'],
  semver: ['semver=bin/semver.js'],
  tsx: ['tsx=dist/cli.mjs'],
  typescript: ['tsc=bin/tsc', 'tsserver=bin/tsserver'],
  'update-browserslist-db': ['update-browserslist-db=cli.js'],
  vite: ['vite=bin/vite.js'],
  workerd: ['workerd=bin/workerd'],
  wrangler: ['cf-wrangler=bin/cf-wrangler.js', 'wrangler=bin/wrangler.js', 'wrangler2=bin/wrangler.js'],
}));

// Normalize a lockfile/registry `bin` value to sorted "name=path"
// pairs (string form names the bin after the unscoped package name).
// Returns null for a malformed shape.
function normalizeBinPairs(bin, packageName) {
  if (bin === undefined || bin === null) return [];
  const clean = (v) => (typeof v === 'string' ? v.replace(/^\.\//, '') : null);
  if (typeof bin === 'string') {
    const target = clean(bin);
    return target ? [`${packageName.split('/').pop()}=${target}`] : null;
  }
  if (typeof bin !== 'object' || Array.isArray(bin)) return null;
  const pairs = [];
  for (const [binName, target] of Object.entries(bin)) {
    const cleaned = clean(target);
    if (!binName || !cleaned) return null;
    pairs.push(`${binName}=${cleaned}`);
  }
  return pairs.sort();
}

function installScriptProblems(name, entry, where) {
  const problems = [];
  if (entry.hasInstallScript && !ALLOWED_INSTALL_SCRIPT_PACKAGES.has(name)) {
    problems.push(
      `package-lock.json: ${where} has an install script but is not on the install-script allowlist ` +
        '(its preinstall/install/postinstall would run on the deploy machine during npm ci)'
    );
  }
  const binPairs = normalizeBinPairs(entry.bin, name);
  if (binPairs === null) {
    problems.push(`package-lock.json: ${where} has a malformed bin entry`);
  } else if (binPairs.length) {
    const allowed = ALLOWED_BIN_PACKAGES.get(name);
    if (!allowed || JSON.stringify([...allowed].sort()) !== JSON.stringify(binPairs)) {
      problems.push(
        `package-lock.json: ${where} bin [${binPairs.join(', ')}] is not on the bin allowlist ` +
          `(allowed for ${name}: ${allowed ? allowed.join(', ') : '(none)'})`
      );
    }
  }
  return problems;
}

/**
 * Validate lockfile `packages`: tarball identity per entry (see
 * header) plus dependency-graph binding — every entry reachable from
 * the root's declared dependencies at a satisfying version, no
 * link/file:/git:/alias shapes, inBundle only where the parent
 * declares it. `overrides` is package.json's top-level string
 * overrides map: an overridden dependency's effective range is the
 * override, not the range its parent declared. Returns problem
 * strings; exported for regression tests.
 */
export function validateLockfilePackages(packages, overrides = {}) {
  const problems = [];
  if (!packages || typeof packages !== 'object') {
    return ['package-lock.json: missing "packages" object (lockfileVersion 3 expected)'];
  }
  const root = packages[''];
  if (!root || typeof root !== 'object') {
    problems.push('package-lock.json: missing root "" entry (dependency graph has no anchor)');
  }

  /* --- per-entry identity + forbidden shapes --- */
  let checked = 0;
  const integrityOwner = new Map(); // integrity -> "name@version"
  for (const [key, entry] of Object.entries(packages)) {
    if (key === '') continue; // root package
    if (!entry || typeof entry !== 'object') {
      problems.push(`package-lock.json: ${key} entry is not an object`);
      continue;
    }
    const name = packageNameOfKey(key);
    if (!PACKAGE_NAME_RE.test(name)) {
      problems.push(`package-lock.json: ${key} is not a node_modules/<package> path`);
      continue;
    }
    problems.push(...installScriptProblems(name, entry, key));
    // deep3240: a shrinkwrap flag means bundled deps ride the tarball
    // outside the lockfile graph binding.
    if (entry.hasShrinkwrap) {
      problems.push(`package-lock.json: ${key} hasShrinkwrap (bundled shrinkwrap is not allowed)`);
    }
    if (entry.link) {
      // A workspace/link entry installs local code under a package
      // name with no tarball identity at all. This repo has no
      // workspaces; fail closed.
      problems.push(`package-lock.json: ${key} is a link entry (local code substitution is not allowed)`);
      continue;
    }
    if (!PACKAGE_VERSION_RE.test(entry.version || '')) {
      problems.push(`package-lock.json: ${name} has no plain release version: ${entry.version}`);
      continue;
    }
    if (entry.inBundle) {
      // Bundled code ships inside the parent's tarball and is covered
      // by the parent's integrity — but only when the parent actually
      // declares it bundled. An undeclared inBundle entry is code
      // with no tarball, no integrity and no provenance.
      if (entry.resolved || entry.integrity) {
        problems.push(`package-lock.json: bundled entry ${key} unexpectedly has resolved/integrity`);
      }
      const parent = packages[parentPathOfKey(key)];
      const declared = [...(parent?.bundleDependencies || []), ...(parent?.bundledDependencies || [])];
      if (!declared.includes(name)) {
        problems.push(
          `package-lock.json: ${key} is inBundle but its parent does not declare it in bundleDependencies`
        );
      }
      continue;
    }
    checked += 1;
    // An entry `name` differing from the install path is an npm alias
    // (foo -> npm:bar). Aliases are exactly the shape a tarball swap
    // hides behind, this repo uses none, so fail closed on them.
    if (entry.name !== undefined && entry.name !== name) {
      problems.push(
        `package-lock.json: ${key} declares name=${entry.name} (npm alias / identity mismatch is not allowed)`
      );
    }
    const identity = `${name}@${entry.version}`;
    const resolved = entry.resolved;
    if (!resolved) {
      problems.push(`package-lock.json: ${identity} has no resolved URL`);
      continue;
    }
    let url;
    try {
      url = new URL(resolved);
    } catch {
      problems.push(`package-lock.json: ${name} resolved is not a URL: ${resolved}`);
      continue;
    }
    if (url.protocol !== 'https:' || url.hostname !== 'registry.npmjs.org' || url.port) {
      problems.push(`package-lock.json: ${name} resolves outside registry.npmjs.org: ${resolved}`);
    }
    if (url.username || url.password || url.search || url.hash) {
      problems.push(`package-lock.json: ${name} resolved carries credentials/query/fragment: ${resolved}`);
    }
    // The tarball must be this package's own: swapping in another
    // package's (or another version's) genuine registry tarball, with
    // its genuine integrity, is a package substitution, not a mirror.
    const basename = name.split('/').pop();
    const expectedPath = `/${name}/-/${basename}-${entry.version}.tgz`;
    if (url.pathname !== expectedPath) {
      problems.push(
        `package-lock.json: ${identity} resolved tarball identity mismatch: ${resolved} (expected path ${expectedPath})`
      );
    }
    const integrityMatch = /^sha512-([A-Za-z0-9+/]+={0,2})$/.exec(entry.integrity || '');
    const decoded = integrityMatch ? Buffer.from(integrityMatch[1], 'base64') : null;
    if (!decoded || decoded.length !== 64 || decoded.toString('base64') !== integrityMatch[1]) {
      problems.push(`package-lock.json: ${identity} lacks a canonical sha512 integrity hash`);
    } else {
      const owner = integrityOwner.get(entry.integrity);
      if (owner !== undefined && owner !== identity) {
        problems.push(
          `package-lock.json: ${identity} shares its integrity hash with ${owner} (same tarball under two identities)`
        );
      } else {
        integrityOwner.set(entry.integrity, identity);
      }
    }
  }
  if (checked === 0) problems.push('package-lock.json: no packages checked');

  /* --- dependency-graph binding --- */
  // Every declared specifier must be a plain semver range: file:,
  // link:, git:, npm:, URL and dist-tag specifiers install code the
  // tarball-identity check above cannot see.
  for (const [key, entry] of Object.entries(packages)) {
    if (!entry || typeof entry !== 'object') continue;
    for (const field of DEP_FIELDS) {
      const deps = entry[field];
      if (deps === undefined) continue;
      if (!deps || typeof deps !== 'object' || Array.isArray(deps)) {
        problems.push(`package-lock.json: ${key || '(root)'} ${field} is not an object`);
        continue;
      }
      for (const [depName, spec] of Object.entries(deps)) {
        if (!PACKAGE_NAME_RE.test(depName)) {
          problems.push(`package-lock.json: ${key || '(root)'} ${field} has invalid package name ${depName}`);
        }
        if (satisfiesRange('0.0.0', spec) === null && satisfiesRange('1.0.0', spec) === null) {
          problems.push(
            `package-lock.json: ${key || '(root)'} ${field}.${depName} is not a plain semver range: ${spec} ` +
              '(file:/link:/git:/npm:/URL/tag specifiers are not allowed)'
          );
        }
      }
    }
    // Declared bundled children must exist as inBundle entries.
    for (const bundledName of [...(entry.bundleDependencies || []), ...(entry.bundledDependencies || [])]) {
      const childKey = key ? `${key}/node_modules/${bundledName}` : `node_modules/${bundledName}`;
      if (!packages[childKey]?.inBundle) {
        problems.push(
          `package-lock.json: ${key || '(root)'} declares bundled ${bundledName} but ${childKey} is not an inBundle entry`
        );
      }
    }
  }
  for (const [depName, spec] of Object.entries(overrides || {})) {
    // closeout3: override keys must be plain package names (no
    // name@range selector syntax) and ranges must not be wildcards
    // (*, x, latest, >=0) that silently float to any version.
    if (!PACKAGE_NAME_RE.test(depName)) {
      problems.push(`package.json: overrides key ${depName} is not a plain package name`);
    }
    if (typeof spec === 'string'
        && (/^(?:\*|x|X|latest)$/.test(spec.trim())
          || /(?:^|\|\|)\s*(?:\*|x|X)(?:\s|$)/.test(spec)
          || /^>=\s*0(?:\.0){0,2}$/.test(spec.trim()))) {
      problems.push(`package.json: overrides.${depName} is a wildcard range: ${spec}`);
    }
    if (typeof spec === 'string' && satisfiesRange('0.0.0', spec) === null && satisfiesRange('1.0.0', spec) === null) {
      problems.push(`package.json: overrides.${depName} is not a plain semver range: ${spec}`);
    }
  }

  if (root && typeof root === 'object') {
    const visited = new Set(['']);
    const queue = [''];
    while (queue.length) {
      const key = queue.shift();
      const entry = packages[key];
      if (!entry || typeof entry !== 'object') continue;
      const edges = [];
      for (const field of ['dependencies', 'optionalDependencies']) {
        for (const [depName, spec] of Object.entries(entry[field] || {})) {
          edges.push({ depName, spec, field, fromKey: key, bindVersion: true });
        }
      }
      // Only the root's devDependencies are installed; a dependency's
      // own devDependencies are inert metadata in a lockfile.
      if (key === '') {
        for (const [depName, spec] of Object.entries(entry.devDependencies || {})) {
          edges.push({ depName, spec, field: 'devDependencies', fromKey: key, bindVersion: true });
        }
      }
      // Peers resolve as siblings of the declaring package. Installs
      // here use --legacy-peer-deps, so npm tolerates a missing or
      // out-of-range peer — but the lockfile graph binding must not:
      // a package reachable only through a peer edge would otherwise
      // enter the graph at ANY version (the peer range was never
      // checked), which is exactly the substitution shape this gate
      // exists to refuse. Peer edges are therefore version-bound like
      // every other edge. The one legacy-peer-deps tolerance kept is
      // a *missing* peer explicitly marked optional in
      // peerDependenciesMeta; a present peer must satisfy its range,
      // and a missing non-optional peer is an incomplete graph.
      if (key !== '') {
        for (const [depName, spec] of Object.entries(entry.peerDependencies || {})) {
          const optional = entry.peerDependenciesMeta?.[depName]?.optional === true;
          edges.push({
            depName,
            spec,
            field: 'peerDependencies',
            fromKey: parentPathOfKey(key),
            bindVersion: true,
            allowMissing: optional,
          });
        }
      }
      for (const edge of edges) {
        const targetKey = resolveDependencyKey(edge.fromKey, edge.depName, packages);
        if (!targetKey) {
          if (edge.bindVersion && !edge.allowMissing) {
            problems.push(
              `package-lock.json: ${key || '(root)'} ${edge.field}.${edge.depName}@${edge.spec} has no lockfile entry (graph is incomplete)`
            );
          }
          continue;
        }
        const target = packages[targetKey];
        if (edge.bindVersion && target && typeof target === 'object') {
          const effectiveSpec =
            typeof overrides?.[edge.depName] === 'string' ? overrides[edge.depName] : edge.spec;
          const satisfied = satisfiesRange(target.version, effectiveSpec);
          if (satisfied === false) {
            problems.push(
              `package-lock.json: ${key || '(root)'} ${edge.field}.${edge.depName}@${effectiveSpec} ` +
                `is bound to ${targetKey}@${target.version}, which does not satisfy the declared range`
            );
          }
        }
        if (!visited.has(targetKey)) {
          visited.add(targetKey);
          queue.push(targetKey);
        }
      }
    }
    for (const key of Object.keys(packages)) {
      if (key !== '' && !visited.has(key)) {
        problems.push(
          `package-lock.json: ${key} is outside the dependency graph (no declared dependency reaches it; npm ci would install it anyway)`
        );
      }
    }
  }
  return problems;
}

const canonicalJson = (value) =>
  JSON.stringify(
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)))
      : value ?? null
  );

/**
 * deep55440 G3: foreign package-manager keys in package.json.
 * `pnpm` (pnpm overrides/patchedDependencies), `resolutions`
 * (yarn), `volta` (Volta toolchain pin) and `devEngines`
 * (corepack/runtime provisioning) all let another tool reshape
 * the install or toolchain outside the validated npm lockfile
 * path, while package.json still looks like a plain npm manifest.
 * Presence of the key is refused, whatever its value. Exported
 * for regression tests.
 */
export function validatePackageManagerKeys(pkg) {
  const problems = [];
  for (const key of ['pnpm', 'resolutions', 'volta', 'devEngines']) {
    if (pkg && Object.prototype.hasOwnProperty.call(pkg, key)) {
      problems.push(
        `package.json: "${key}" is not allowed (only the validated npm lockfile path may drive installs/toolchain)`);
    }
  }
  return problems;
}

/**
 * Bind the lockfile root entry to package.json: same name/version and
 * exactly the same declared dependencies. Without this, a lockfile
 * could declare (and install) dependencies package.json never asked
 * for. Exported for regression tests.
 */
export function validateLockfileRoot(lockRoot, pkg) {
  const problems = [];
  if (!lockRoot || typeof lockRoot !== 'object') return ['package-lock.json: missing root "" entry'];
  if (lockRoot.name !== pkg?.name) {
    problems.push(`package-lock.json: root name ${lockRoot.name} != package.json name ${pkg?.name}`);
  }
  if (lockRoot.version !== pkg?.version) {
    problems.push(`package-lock.json: root version ${lockRoot.version} != package.json version ${pkg?.version}`);
  }
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    if (canonicalJson(lockRoot[field] || {}) !== canonicalJson(pkg?.[field] || {})) {
      problems.push(
        `package-lock.json: root ${field} do not match package.json ${field} (lockfile is not bound to the declared dependencies)`
      );
    }
  }
  // deep25440 F6: lockfile root engines must match package.json —
  // otherwise the installed tree was resolved under a different
  // Node range than the one declared.
  if (canonicalJson(lockRoot.engines || null) !== canonicalJson(pkg?.engines || null)) {
    problems.push('package-lock.json: root engines do not match package.json engines');
  }
  if (pkg?.workspaces) {
    problems.push('package.json: workspaces are not allowed (link entries install local code)');
  }
  problems.push(...validatePackageManagerKeys(pkg));
  // deep2040: root lifecycle scripts run on the deploy machine
  // during npm ci/install; this package needs none, so any of them
  // appearing is install-time code smuggled past the dependency
  // allowlists above. deep37440 F2: npm also runs pre<X>/post<X>
  // around ANY script X (prebuild, postdeploy, pretest, ...), so a
  // fixed hook list misses the general shape — every pre*/post*
  // script key is refused, plus the bare lifecycle names that do
  // not carry the prefix.
  for (const hook of Object.keys(pkg?.scripts || {})) {
    if (/^(pre|post)/.test(hook)
      || ['install', 'prepare', 'prepublishOnly'].includes(hook)) {
      problems.push(`package.json: lifecycle script "${hook}" is not allowed (install-time code)`);
    }
  }
  return problems;
}

/**
 * deep2040: a repo .npmrc is honored by npm ci before any gate
 * output is read — registry redirects, script-shell, prefix/cache
 * relocation and ignore-scripts=false all change what install
 * does. Only inert keys are allowed; anything else fails.
 * Exported for regression tests.
 */
export function validateNpmrc(content) {
  const problems = [];
  // deep2520: values are whitelisted too, not just keys — a safe
  // key with an arbitrary value (audit=<url>, loglevel=<path>,
  // engine-strict=...) is still install behavior from repo config.
  const SAFE_VALUES = new Map([
    ['engine-strict', new Set(['true', 'false'])],
    ['legacy-peer-deps', new Set(['true', 'false'])],
    ['fund', new Set(['true', 'false'])],
    ['audit', new Set(['true', 'false'])],
    ['loglevel', new Set(['silent', 'error', 'warn', 'notice', 'http', 'timing', 'info', 'verbose', 'silly'])],
  ]);
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const eq = line.indexOf('=');
    const key = (eq >= 0 ? line.slice(0, eq) : line).trim().toLowerCase();
    const value = eq >= 0 ? line.slice(eq + 1).trim().toLowerCase() : 'true';
    if (!SAFE_VALUES.has(key)) {
      problems.push(`.npmrc: "${key}" is not allowed (install behavior must come from the lockfile/CLI, not a repo config)`);
    } else if (!SAFE_VALUES.get(key).has(value)) {
      problems.push(`.npmrc: "${key}=${value}" is not an allowed value`);
    }
  }
  return problems;
}

/**
 * deep25440 F6: bind .node-version to package.json engines.node.
 * CI and Workers Builds select Node from .node-version while npm
 * enforces (or warns on) engines — if the two drift apart, the
 * build silently runs a Node the declared range excludes (or the
 * range is widened without the pinned toolchain following).
 * .node-version must be one exact release satisfying engines.node.
 * Exported for regression tests.
 */
export function validateNodeVersionBinding(pkg, nodeVersionContent) {
  const problems = [];
  const range = pkg?.engines?.node;
  if (typeof range !== 'string' || !range.trim()) {
    problems.push('package.json: engines.node is missing (Node range must be declared)');
    return problems;
  }
  const pinned = String(nodeVersionContent ?? '').trim().replace(/^v/, '');
  if (!/^\d+\.\d+\.\d+$/.test(pinned)) {
    problems.push(`.node-version: ${JSON.stringify(String(nodeVersionContent ?? '').trim())} is not one exact Node release (x.y.z)`);
    return problems;
  }
  const satisfied = satisfiesRange(pinned, range);
  if (satisfied !== true) {
    problems.push(
      `.node-version: pinned Node ${pinned} does not satisfy package.json engines.node "${range}"`
    );
  }
  return problems;
}

/**
 * deep55440 G3: alternate Node version files must agree with
 * .node-version. CI/Workers Builds read .node-version, but a
 * stray .nvmrc (nvm/fnm) or .tool-versions (asdf/mise) silently
 * selects a different Node for whoever uses that tool, so the
 * validated toolchain is no longer the one that installs/builds.
 * Either file may exist only if it pins exactly the .node-version
 * release (a floating alias like `lts/*` or a bare major is a
 * disagreement, not a pin). Contents are passed in (null = file
 * absent) so this stays a pure check. Exported for tests.
 */
export function validateNodeVersionFiles(nodeVersionContent, nvmrcContent, toolVersionsContent) {
  const problems = [];
  const pinned = String(nodeVersionContent ?? '').trim().replace(/^v/, '');
  if (nvmrcContent !== null && nvmrcContent !== undefined) {
    const nvmrc = String(nvmrcContent).trim().replace(/^v/, '');
    if (!pinned || nvmrc !== pinned) {
      problems.push(
        `.nvmrc: ${JSON.stringify(String(nvmrcContent).trim())} does not match .node-version ` +
        `${JSON.stringify(pinned || '(missing)')} (one Node pin only; remove .nvmrc or align it exactly)`);
    }
  }
  if (toolVersionsContent !== null && toolVersionsContent !== undefined) {
    const nodeLines = String(toolVersionsContent).split(/\r?\n/)
      .map((line) => {
        const hashAt = line.indexOf('#');
        return (hashAt >= 0 ? line.slice(0, hashAt) : line).trim();
      })
      .filter(Boolean)
      .map((line) => line.split(/\s+/))
      .filter(([tool]) => tool === 'nodejs' || tool === 'node');
    if (!nodeLines.length) {
      problems.push(
        '.tool-versions: present without a nodejs pin (one Node pin only; ' +
        'remove .tool-versions or pin nodejs to the .node-version release)');
    }
    for (const [tool, version] of nodeLines) {
      if (!pinned || String(version || '').replace(/^v/, '') !== pinned) {
        problems.push(
          `.tool-versions: ${tool} ${JSON.stringify(version || '')} does not match .node-version ` +
          `${JSON.stringify(pinned || '(missing)')} (one Node pin only; remove .tool-versions or align it exactly)`);
      }
    }
  }
  return problems;
}

/**
 * Bind transitive edges to registry metadata (deep480). The graph
 * check above trusts the lockfile's own dependency declarations, so
 * a forged transitive edge plus a genuine registry tarball for the
 * injected package passed every offline check and reached the
 * deploy machine. Comparing each entry's declared dependencies and
 * dist identity against the registry's version document closes
 * that: the injected edge's parent does not declare it upstream.
 * `fetchVersion(name, version)` is injectable for tests.
 */
export async function validateLockfileRegistry(packages, fetchVersion) {
  const problems = [];
  // Group by identity so the registry document is fetched once, but
  // EVERY lockfile copy is validated against it (deep600 #11): npm
  // installs each nested copy from its own resolved/integrity, so
  // checking only the first same-name@version entry let a forged
  // second copy (different tarball or dependency edges) through.
  const byIdentity = new Map();
  const entries = Object.entries(packages || {}).filter(
    ([key, entry]) => key !== '' && entry && typeof entry === 'object' && !entry.link && !entry.inBundle
  );
  // deep115440 batch3: an empty entry list verified nothing yet
  // returned no problems, so `--lockfile-registry` passed on a
  // lockfile with no packages (or only link/inBundle entries the
  // registry check cannot see). Fail closed like the offline
  // lockfile check's "no packages checked".
  if (entries.length === 0) {
    return [
      'package-lock.json: no packages checked (lockfile-registry entries is empty; failing closed)',
    ];
  }
  for (const [key, entry] of entries) {
    const name = packageNameOfKey(key);
    const identity = `${name}@${entry.version}`;
    if (!byIdentity.has(identity)) byIdentity.set(identity, { name, version: entry.version, copies: [] });
    byIdentity.get(identity).copies.push({ key, entry });
  }
  const queue = [...byIdentity.values()];
  // deep37440 F4: libc joins os/cpu/engines — it selects which
    // native binary variant npm installs, so an unbound libc in the
    // lockfile is the same substitution shape as an unbound cpu.
    const fields = ['dependencies', 'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta', 'bundleDependencies', 'bundledDependencies', 'os', 'cpu', 'libc', 'engines'];
  async function worker() {
    while (queue.length) {
      const { name, version, copies } = queue.shift();
      const identity = `${name}@${version}`;
      let doc;
      try {
        doc = await fetchVersion(name, version);
      } catch (err) {
        problems.push(`package-lock.json: ${identity} registry metadata unavailable: ${err?.message || err}`);
        continue;
      }
      if (!doc || doc.name !== name || doc.version !== version) {
        problems.push(`package-lock.json: ${identity} registry metadata identity mismatch`);
        continue;
      }
      const norm = (v) =>
        v == null || (typeof v === 'object' && Object.keys(v).length === 0) ? null : v;
      for (const { key, entry } of copies) {
        const where = copies.length > 1 ? `${identity} (${key})` : identity;
        if (doc.dist?.integrity !== entry.integrity || doc.dist?.tarball !== entry.resolved) {
          problems.push(`package-lock.json: ${where} dist identity differs from registry metadata`);
        }
        for (const field of fields) {
          // bundleDependencies/bundledDependencies are aliases; npm
          // normalizes to the former in the lockfile.
          const lockVal = field.startsWith('bundl')
            ? [...(entry.bundleDependencies || []), ...(entry.bundledDependencies || [])].sort()
            : entry[field];
          const regVal = field.startsWith('bundl')
            ? [...(doc.bundleDependencies || []), ...(doc.bundledDependencies || [])].sort()
            : doc[field];
          if (field === 'bundledDependencies') continue;
          // npm never records `libc` in package-lock.json entries
          // (verified against the committed lockfile: every native
          // optional package omits it while registry metadata
          // declares ['glibc'] / ['musl']), so requiring equality
          // failed --lockfile-registry on every native package and
          // kept the regression / feature-flag / worker-dry-run CI
          // jobs red before npm ci (CI 2026-12-27). An absent
          // lockfile libc binds nothing and the entry identity
          // (name, resolved, integrity) is already registry-bound
          // above; a PRESENT lockfile libc must still match the
          // registry exactly, so a forged widening/narrowing of
          // the variant selector is still refused.
          if (field === 'libc' && norm(lockVal) === null) continue;
          if (canonicalJson(norm(lockVal)) !== canonicalJson(norm(regVal))) {
            problems.push(
              `package-lock.json: ${where} ${field} differ from registry metadata (forged transitive edge?)`
            );
          }
        }
        // deep1200: bind install-time code to registry metadata. A
        // forged lockfile entry that simply omits hasInstallScript
        // (or invents/drops a bin) must not slip past the allowlists
        // above: npm ci runs the tarball's scripts, not the flag.
        const lockBin = normalizeBinPairs(entry.bin, name);
        const regBin = normalizeBinPairs(doc.bin, name);
        if (JSON.stringify(lockBin) !== JSON.stringify(regBin)) {
          problems.push(
            `package-lock.json: ${where} bin differs from registry metadata (forged bin?)`
          );
        }
        const registryHasInstallScript = ['preinstall', 'install', 'postinstall'].some(
          (script) => typeof doc.scripts?.[script] === 'string' && doc.scripts[script].trim()
        );
        if (registryHasInstallScript && !entry.hasInstallScript) {
          problems.push(
            `package-lock.json: ${where} registry metadata declares an install script ` +
              'but the lockfile entry omits hasInstallScript (hidden install-time code)'
          );
        }
        if (registryHasInstallScript && !ALLOWED_INSTALL_SCRIPT_PACKAGES.has(name)) {
          problems.push(
            `package-lock.json: ${where} has an install script but is not on the install-script allowlist`
          );
        }
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(8, queue.length) }, worker));
  return problems.sort();
}

// deep49440 E1: other package managers' lockfiles and shadow
// install configs. This gate validates package-lock.json only; a
// yarn/pnpm/bun/deno lockfile (or their workspace/install config)
// in the tree means some other tool can install a different,
// unvalidated dependency graph from the same checkout, and
// Workers Builds / CI auto-detection may pick that tool up.
export const FOREIGN_PACKAGE_MANAGER_FILES = [
  'yarn.lock',
  '.yarnrc',
  '.yarnrc.yml',
  '.yarn',
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  '.pnpmrc',
  'bun.lock',
  'bun.lockb',
  'bunfig.toml',
  'deno.lock',
  'deno.json',
  'deno.jsonc',
  '.pnp.cjs',
  '.pnp.loader.mjs',
  // deep55440 G3: install-time hook/config entry points — a
  // .pnpmfile.cjs rewrites dependency resolution during pnpm
  // install and yarn.config.cjs is executable Yarn configuration;
  // either one is install code even without its lockfile present.
  '.pnpmfile.cjs',
  'yarn.config.cjs',
];
export function foreignPackageManagerProblems(presentFiles) {
  return (presentFiles || []).map((name) =>
    `${name}: present (only the validated package-lock.json may drive installs; ` +
    'remove the other package manager lockfile/config)');
}
function rejectForeignPackageManagerFiles() {
  // deep122640 F2: only ENOENT means absent. Any other lstat error
  // (permissions, I/O) must fail the gate, not read as "not present"
  // and wave a foreign lockfile/config through.
  const present = FOREIGN_PACKAGE_MANAGER_FILES.filter((name) => {
    try { lstatSync(path.join(ROOT, name)); return true; } catch (error) {
      if (error && error.code === 'ENOENT') return false;
      fail(`${name}: could not check for foreign package-manager file (${error?.code || error?.message || error}); failing closed`);
      return true;
    }
  });
  for (const problem of foreignPackageManagerProblems(present)) fail(problem);
  return present.length > 0;
}

// deep55440 G3: nested manifests/lockfiles. The root check above
// only sees the repository root; a package.json (or any manager's
// lockfile) in a subdirectory is a second, unvalidated install
// surface — `npm ci` run there, a workspace glob, or a tool's
// auto-detection installs a graph this gate never bound. The web
// vault deliberately has no package.json of its own. Pure problem
// list over relative paths, exported for tests; the walk below
// supplies the paths.
const NESTED_MANIFEST_NAMES = new Set([
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json',
  'yarn.lock', 'pnpm-lock.yaml', 'pnpm-workspace.yaml',
  'bun.lock', 'bun.lockb', 'deno.lock',
  '.pnpmfile.cjs', 'yarn.config.cjs',
]);
export function nestedManifestProblems(relativePaths) {
  const problems = [];
  for (const rel of relativePaths || []) {
    const normalized = String(rel).split(path.sep).join('/');
    if (normalized === 'package.json' || normalized === 'package-lock.json') continue;
    if (NESTED_MANIFEST_NAMES.has(normalized.split('/').pop())) {
      problems.push(
        `${normalized}: nested package manifest/lockfile is not allowed ` +
        '(only the root package.json/package-lock.json may drive installs; remove it)');
    }
  }
  return problems;
}

// deep127440 C1/C6: scanner-suppression configs and git surface
// files are refused at any depth. A .gitleaks.toml/.gitleaksignore,
// .semgrepignore, osv-scanner.toml, zizmor config or actionlint
// config committed to the tree silently narrows the CI scanners
// (allowlist paths, ignored rules) without touching the workflows
// themselves; the reviewed suppression registry is
// .github/codeql-exclusions.yml plus the in-source registry below,
// and no other scanner config may exist. A nested .gitignore can
// un-ignore a secret shape the root patterns cover (only the
// .codegraph tool's own ignore file is allowlisted), a root
// .gitattributes can rewrite diff/merge/export behavior for every
// clone, and .gitmodules pulls in submodule code this gate never
// validated. Pure problem list over relative paths, exported for
// tests; the walk below supplies the paths.
const SCANNER_SUPPRESSION_CONFIG_NAMES = new Set([
  '.gitleaks.toml', '.gitleaksignore', '.semgrepignore',
  'osv-scanner.toml', 'zizmor.yml', 'zizmor.yaml',
  'actionlint.yaml', 'actionlint.yml',
  // A CodeQL config file can exclude paths/queries just as
  // silently; the reviewed registry is codeql-exclusions.yml.
  'codeql-config.yml', 'codeql-config.yaml',
]);
const NESTED_GITIGNORE_ALLOWLIST = new Set(['.codegraph/.gitignore']);
export function forbiddenSurfaceProblems(relativePaths) {
  const problems = [];
  for (const rel of relativePaths || []) {
    const normalized = String(rel).split(path.sep).join('/');
    const base = normalized.split('/').pop();
    if (SCANNER_SUPPRESSION_CONFIG_NAMES.has(base)) {
      problems.push(
        `${normalized}: scanner suppression config is not allowed ` +
        '(it would silently narrow a CI scanner; reviewed suppressions live in ' +
        '.github/codeql-exclusions.yml and the in-source registry — remove it)');
    } else if (base === '.gitignore'
      && normalized !== '.gitignore'
      && !NESTED_GITIGNORE_ALLOWLIST.has(normalized)) {
      problems.push(
        `${normalized}: nested .gitignore is not allowed ` +
        '(it can un-ignore secret/export shapes the root .gitignore covers; remove it)');
    } else if (normalized === '.gitattributes') {
      problems.push(
        '.gitattributes: root .gitattributes is not allowed ' +
        '(it rewrites diff/merge/export behavior for every clone; remove it)');
    } else if (base === '.gitmodules') {
      problems.push(
        `${normalized}: .gitmodules is not allowed ` +
        '(submodule code bypasses this gate; remove it)');
    }
  }
  return problems;
}

// deep127440 C2: in-source scanner suppression directives are bound
// to a registry of file + directive kind + rule id + exact count.
// A suppression comment added anywhere else (or an extra one in a
// registered file) silently dismisses a scanner finding with no
// review record; the only reviewed suppressions today are the
// js/http-to-file-access directives in scripts/sync-global-domains.mjs
// (see .github/codeql-exclusions.yml). Adding one is a deliberate
// edit here plus the exclusions file. The directive spellings are
// assembled from fragments so this file does not match its own scan.
const SUPPRESSION_DIRECTIVE_REGISTRY = [
  { file: 'scripts/sync-global-domains.mjs', kind: 'codeql', rule: 'js/http-to-file-access', count: 4 },
  { file: 'scripts/sync-global-domains.mjs', kind: 'lgtm', rule: 'js/http-to-file-access', count: 3 },
];
const SUPPRESSION_DIRECTIVE_RE = new RegExp(
  `\\b(codeql|lgtm)\\[([A-Za-z0-9/_.-]+)\\]|\\b(nose${'mgrep'})(?::\\s*([A-Za-z0-9/_.-]+))?`,
  'g');
export function suppressionDirectiveProblems(entries) {
  const found = new Map(); // file|kind|rule -> count
  for (const { file, content } of entries || []) {
    for (const match of String(content).matchAll(SUPPRESSION_DIRECTIVE_RE)) {
      const kind = match[1] || 'semgrep';
      const rule = match[2] || match[4] || '(none)';
      if (/^\.+$/.test(rule)) continue; // prose placeholder, not a directive
      const key = `${file}|${kind}|${rule}`;
      found.set(key, (found.get(key) || 0) + 1);
    }
  }
  const problems = [];
  const registered = new Map(SUPPRESSION_DIRECTIVE_REGISTRY.map(
    (r) => [`${r.file}|${r.kind}|${r.rule}`, r.count]));
  for (const [key, count] of found) {
    const [file, kind, rule] = key.split('|');
    const allowed = registered.get(key);
    if (allowed === undefined) {
      problems.push(
        `${file}: unregistered ${kind} suppression directive for ${rule} x${count} ` +
        '(register it in validate-supply-chain.mjs and .github/codeql-exclusions.yml, or remove it)');
    } else if (count !== allowed) {
      problems.push(
        `${file}: ${kind} suppression directive for ${rule} appears ${count} time(s), ` +
        `registry allows exactly ${allowed} (update the registry deliberately, or remove the extra)`);
    }
  }
  for (const [key, allowed] of registered) {
    if (!found.has(key)) {
      const [file, kind, rule] = key.split('|');
      problems.push(
        `${file}: registered ${kind} suppression directive for ${rule} x${allowed} is missing ` +
        '(the registry and the source must agree; update both deliberately)');
    }
  }
  return problems;
}
function rejectUnregisteredSuppressions() {
  // Scan the whole tree (non-test code files) for suppression
  // directives. closeout P1-10: the old src/webapp/scripts/shared
  // roots missed .github workflows, root-level files and
  // migrations, where a directive comment is just as effective.
  // Only code extensions are read (markdown prose quoting a
  // directive is not a suppression), root-level build/VCS dirs
  // are skipped, and test files stay excluded: they legitimately
  // quote directive spellings as fixtures and are never shipped
  // or scanned as sinks.
  const CODE_EXTENSIONS = new Set([
    '.ts', '.tsx', '.js', '.mjs', '.cjs', '.yml', '.yaml',
    // Directive comments are just as effective in markup/styles/
    // SQL/migrations and the remaining JS/TS spellings.
    '.html', '.css', '.svg', '.sql', '.mts', '.cts', '.jsx',
  ]);
  const SKIP_ROOT_DIRS = new Set(['node_modules', 'dist', '.git', '.wrangler']);
  const entries = [];
  let unreadable = false;
  const walk = (dir, rel) => {
    let dirents;
    try {
      dirents = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      if (error && error.code === 'ENOENT') return;
      unreadable = true;
      fail(`suppression scan: could not read ${rel || '.'} (${error?.code || error?.message || error}); failing closed`);
      return;
    }
    for (const dirent of dirents) {
      const childRel = rel ? `${rel}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory() && !dirent.isSymbolicLink()) {
        if (rel !== '' || !SKIP_ROOT_DIRS.has(dirent.name)) {
          walk(path.join(dir, dirent.name), childRel);
        }
      } else if (dirent.isFile()
        && CODE_EXTENSIONS.has(path.extname(dirent.name).toLowerCase())
        && !/\.test\.[^.]+$/.test(dirent.name)) {
        try {
          entries.push({ file: childRel, content: readFileSync(path.join(dir, dirent.name), 'utf8') });
        } catch (error) {
          unreadable = true;
          fail(`suppression scan: could not read ${childRel} (${error?.code || error?.message || error}); failing closed`);
        }
      }
    }
  };
  walk(ROOT, '');
  if (unreadable) return true;
  const problems = suppressionDirectiveProblems(entries);
  for (const problem of problems) fail(problem);
  return problems.length > 0;
}
function rejectNestedManifests() {
  // Build output and local state are not source install surfaces;
  // everything else (including .github) is scanned. Symlinked
  // directories are not followed (a symlinked manifest file is
  // still seen by name); the entry cap fails closed instead of
  // scanning an unbounded tree on the build path.
  // deep117840 F1: the skip applies at the repository root only.
  // A nested node_modules/dist/.wrangler/.git directory is not
  // build output of this tree — it is a second install surface
  // hiding behind a familiar name, so it is scanned like any
  // other directory and a manifest inside it is rejected.
  const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.wrangler']);
  const found = [];
  let entries = 0;
  let unreadable = false;
  const walk = (dir, rel) => {
    let dirents;
    try {
      dirents = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      // deep122640 F2: only ENOENT (a directory that vanished
      // mid-walk) may be skipped. An unreadable directory could
      // hide a nested manifest, so anything else fails closed
      // instead of silently narrowing the scan.
      if (error && error.code === 'ENOENT') return;
      unreadable = true;
      fail(`nested manifest scan: could not read ${rel || '.'} (${error?.code || error?.message || error}); failing closed`);
      return;
    }
    for (const dirent of dirents) {
      entries += 1;
      if (entries > 20000) return;
      const childRel = rel ? `${rel}/${dirent.name}` : dirent.name;
      // deep127440 C1/C6: every entry is collected, not only
      // manifest names — the same walk feeds the scanner-config /
      // nested-.gitignore / .gitattributes / .gitmodules refusal.
      found.push(childRel);
      if (dirent.isDirectory() && !dirent.isSymbolicLink()) {
        if (rel !== '' || !SKIP_DIRS.has(dirent.name)) {
          walk(path.join(dir, dirent.name), childRel);
        }
      }
    }
  };
  walk(ROOT, '');
  if (unreadable) return true;
  if (entries > 20000) {
    fail('nested manifest scan: tree too large to scan exhaustively (failing closed)');
    return true;
  }
  const problems = [
    ...nestedManifestProblems(found),
    ...forbiddenSurfaceProblems(found),
  ];
  for (const problem of problems) fail(problem);
  return problems.length > 0;
}

function rejectShrinkwrap() {
  // deep5760: npm ci prefers npm-shrinkwrap.json over the validated
  // package-lock.json; its mere presence bypasses this gate.
  // deep122640 F2: only ENOENT means absent; any other error
  // fails closed (see rejectForeignPackageManagerFiles).
  try { lstatSync(path.join(ROOT, 'npm-shrinkwrap.json')); } catch (error) {
    if (error && error.code === 'ENOENT') return false;
    fail(`npm-shrinkwrap.json: could not check for shrinkwrap (${error?.code || error?.message || error}); failing closed`);
    return true;
  }
  fail('npm-shrinkwrap.json: present (npm ci would prefer it over the validated package-lock.json; remove it)');
  return true;
}

// deep55440 G3: one surface check for both lockfile modes, so the
// registry mode cannot be run alone to skip the foreign-manager /
// nested-manifest rejection (and vice versa).
function rejectPackageManagerSurface() {
  const shrinkwrap = rejectShrinkwrap();
  const foreign = rejectForeignPackageManagerFiles();
  const nested = rejectNestedManifests();
  const suppressions = rejectUnregisteredSuppressions();
  return shrinkwrap || foreign || nested || suppressions;
}

async function checkLockfileRegistry() {
  if (rejectPackageManagerSurface()) return 0;
  const lock = readJson('package-lock.json');
  const fetchVersion = async (name, version) => {
    // This gate runs before `npm ci` on the deploy/CI path (deep600
    // #12) and fails closed: any metadata that cannot be fetched is a
    // validation problem, never a skip. One bounded retry on
    // transport errors / 5xx keeps a transient registry blip from
    // blocking a deploy; a second failure still fails closed.
    let lastError;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`, {
          headers: { accept: 'application/json' },
          // deep2160: a registry redirect must fail the gate, not
          // silently fetch metadata from another origin.
          redirect: 'error',
          signal: AbortSignal.timeout(30000),
        });
        if (res.ok) {
          // deep1320: bounded read; registry metadata for one
          // version is far below 8 MiB. deep2160: stream with a
          // byte cap — content-length can lie or be absent, and
          // text.length counts characters, not bytes.
          const declared = Number(res.headers.get('content-length') || 0);
          if (declared > 8 * 1024 * 1024) throw new Error('registry metadata too large');
          const chunks = [];
          let total = 0;
          for await (const chunk of res.body) {
            total += chunk.byteLength;
            if (total > 8 * 1024 * 1024) throw new Error('registry metadata too large');
            chunks.push(chunk);
          }
          return JSON.parse(Buffer.concat(chunks).toString('utf8'));
        }
        lastError = new Error(`HTTP ${res.status}`);
        if (res.status < 500) break;
      } catch (err) {
        lastError = err;
      }
      if (attempt === 0) await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    throw lastError;
  };
  const problems = await validateLockfileRegistry(lock.packages, fetchVersion);
  for (const p of problems) fail(p);
  return Object.keys(lock.packages || {}).filter((k) => k !== '').length;
}

// deep43440 G6: the lockfile top level is exactly the five keys npm
// writes for lockfileVersion 3, and its name/version bind to
// package.json (the root "" entry alone could agree while the
// top-level identity was swapped). Exported for tests.
export function validateLockfileTopLevel(lock, pkg) {
  const problems = [];
  if (!lock || typeof lock !== 'object' || Array.isArray(lock)) {
    return ['package-lock.json: top level is not an object'];
  }
  const keys = Object.keys(lock).sort();
  const expected = ['lockfileVersion', 'name', 'packages', 'requires', 'version'];
  if (JSON.stringify(keys) !== JSON.stringify(expected)) {
    problems.push(
      `package-lock.json: top-level keys must be exactly ${expected.join(', ')}, found ${keys.join(', ') || '(none)'}`);
  }
  if (lock.lockfileVersion !== 3) {
    problems.push(`package-lock.json: lockfileVersion must be 3, found ${JSON.stringify(lock.lockfileVersion)}`);
  }
  if (lock.name !== pkg?.name) {
    problems.push(`package-lock.json: name ${lock.name} != package.json name ${pkg?.name}`);
  }
  if (lock.version !== pkg?.version) {
    problems.push(`package-lock.json: version ${lock.version} != package.json version ${pkg?.version}`);
  }
  return problems;
}

function checkLockfile() {
  if (rejectPackageManagerSurface()) return 0;
  const lock = readJson('package-lock.json');
  const pkg = readJson('package.json');
  // deep49440 E1: a packageManager pin for another manager makes
  // corepack provision that tool instead of the validated npm path.
  if (pkg.packageManager !== undefined
    && !/^npm@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(String(pkg.packageManager))) {
    fail(`package.json: packageManager ${JSON.stringify(pkg.packageManager)} is not an npm pin (only the validated npm lockfile path may drive installs)`);
  }
  // deep1080: a non-string override (nested object form) must fail
  // loudly, not be silently dropped from validation.
  for (const [depName, spec] of Object.entries(pkg.overrides || {})) {
    if (typeof spec !== 'string') {
      fail(`package.json: overrides.${depName} must be a plain semver range string`);
    }
  }
  const overrides = Object.fromEntries(
    Object.entries(pkg.overrides || {}).filter(([, spec]) => typeof spec === 'string')
  );
  for (const p of validateLockfileTopLevel(lock, pkg)) fail(p);
  for (const p of validateLockfilePackages(lock.packages, overrides)) fail(p);
  for (const p of validateLockfileRoot(lock.packages?.[''], pkg)) fail(p);
  const npmrcContent = readFileIfPresent(path.join(ROOT, '.npmrc'));
  if (npmrcContent !== null) {
    for (const p of validateNpmrc(npmrcContent)) fail(p);
  }
  // deep25440 F6: .node-version must exist and satisfy engines.
  const nodeVersionContent = readFileIfPresent(path.join(ROOT, '.node-version'));
  if (nodeVersionContent === null) {
    fail('.node-version: missing (CI/Workers Builds Node pin must be bound to engines)');
  } else {
    for (const p of validateNodeVersionBinding(pkg, nodeVersionContent)) fail(p);
  }
  // deep55440 G3: .nvmrc/.tool-versions, when present, must pin
  // exactly the .node-version release (see validateNodeVersionFiles).
  const readIfPresent = (name) => readFileIfPresent(path.join(ROOT, name));
  for (const p of validateNodeVersionFiles(
    nodeVersionContent, readIfPresent('.nvmrc'), readIfPresent('.tool-versions'))) fail(p);
  return Object.keys(lock.packages || {}).filter(
    (k) => k !== '' && !lock.packages[k]?.link && !lock.packages[k]?.inBundle
  ).length;
}

/* ---------------- global equivalent domains ---------------- */

const HOSTNAME_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// deep6240: canonical form. At runtime every global domain is run
// through normalizeEquivalentDomain (shared/domain-normalize.ts),
// which truncates a host to its registrable root — so a synced
// entry like www.example.com or login.example.co.uk would silently
// widen the group to example.com / example.co.uk, and a duplicate
// check on the raw spelling would miss the collision. Entries must
// therefore already be registrable roots: two labels, or three
// only in the <name>.<ccSLD>.<ccTLD> shape (amazon.co.uk). Anything
// deeper, or a three-label host outside that shape, is rejected
// for human review instead of being truncated at runtime. The
// ccSLD label set mirrors CC_SECOND_LEVEL_SUFFIX_LABELS in
// shared/domain-normalize.ts; keep the two in step.
const CC_SECOND_LEVEL_SUFFIX_LABELS = new Set([
  'com', 'co', 'org', 'net', 'ac', 'gov', 'edu', 'sch', 'go', 'or', 'ne',
  'ad', 'ed', 'gr', 'lg', 'idv', 'per', 'firm', 'info', 'biz', 'name',
  'pro', 'mil', 'int', 'asn', 'nic', 'res', 'gen', 'ind', 'pe', 're',
  'sc', 'es', 'hs', 'ms', 'kg', 'gob', 'gouv', 'govt', 'gub', 'plc',
  'ltd', 'asso', 'nom',
]);
// Known upstream entries that are public suffixes themselves: the
// runtime normalizer drops them, so they never widen a group, and
// rejecting them would break every unattended sync against
// bitwarden/server. Any other suffix-shaped entry is rejected.
const KNOWN_DROPPED_SUFFIX_DOMAINS = new Set([
  'net.cn', 'statuspage.io', 'atlassian.net',
]);

function isCanonicalGlobalDomain(domain) {
  if (KNOWN_DROPPED_SUFFIX_DOMAINS.has(domain)) return true;
  const labels = domain.split('.');
  if (labels.length === 2) {
    // <ccSLD>.<ccTLD> alone (net.cn shape) is a public suffix, not
    // a registrable root.
    return !(labels[1].length === 2
      && CC_SECOND_LEVEL_SUFFIX_LABELS.has(labels[0]));
  }
  if (labels.length === 3) {
    return labels[2].length === 2
      && CC_SECOND_LEVEL_SUFFIX_LABELS.has(labels[1]);
  }
  return false;
}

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
      // deep37440 F6: reserved TLDs (RFC 2606/6761 + special-use)
      // can never be a real credential site; an equivalent-domain
      // entry under one only widens autofill to a name anyone can
      // claim locally. Small fixed list, checked by TLD label.
      const tld = domain.split('.').pop();
      // deep55440 G6: arpa (reverse-DNS/special-use), the
      // undelegated corp/home/lan/mail/intranet/private/
      // localdomain names resolvers and home routers claim
      // locally join the same list for the same reason.
      if (domain === 'localhost'
        || ['local', 'internal', 'example', 'invalid', 'test', 'localhost', 'onion', 'alt',
          'arpa', 'corp', 'home', 'lan', 'mail', 'intranet', 'private', 'localdomain'].includes(tld)) {
        problems.push(`${where}: reserved/local domain must not be an equivalent domain: ${domain}`);
      }
      if (!isCanonicalGlobalDomain(domain)) {
        problems.push(`${where}: not a canonical registrable domain (runtime would truncate or drop it): ${domain}`);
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

/* ---- content-level change assessment ----
 * Caps for an unattended (scheduled) sync, relative to the committed
 * rule set. Legitimate upstream edits are a domain or two; anything
 * beyond these is either a deliberate upstream restructuring or a
 * compromise, and both need a human to re-run the sync locally with
 * --allow-large-change after reviewing the upstream diff. The sync
 * script applies these caps before writing; the workflow's write job
 * re-applies them against the HEAD baseline before opening the PR,
 * so dependency code that ran in the sync job cannot widen the
 * change by tampering with the artifact in between. */
export const DOMAIN_CHANGE_LIMITS = {
  addedFloor: 5,
  addedRatio: 0.03,
  removedFloor: 2,
  removedRatio: 0.02,
  churnFloor: 6,
  churnRatio: 0.03,
  typeChurnLimit: 2,
  netRatioLimit: 0.25,
};

function domainTypeMap(rules) {
  const map = new Map();
  for (const rule of rules || []) {
    for (const domain of rule.domains || []) map.set(domain, rule.type);
  }
  return map;
}

const sample = (list) =>
  list.length ? ` (${list.slice(0, 10).join(', ')}${list.length > 10 ? ', …' : ''})` : '';

/**
 * Compare candidate rules against the committed ones by content.
 * Returns { problems, added, removed, moved } — problems non-empty
 * means the change is too large/suspicious for an unattended sync.
 * Exported for regression tests.
 */
export function assessDomainChange(existingRules, rules) {
  const empty = { problems: [], added: [], removed: [], moved: [] };
  if (!Array.isArray(existingRules) || !existingRules.length) return empty;
  const prev = domainTypeMap(existingRules);
  const next = domainTypeMap(rules);
  const added = [...next.keys()].filter((d) => !prev.has(d)).sort();
  const removed = [...prev.keys()].filter((d) => !next.has(d)).sort();
  const moved = [...next.keys()]
    .filter((d) => prev.has(d) && prev.get(d) !== next.get(d))
    .sort();
  const prevTypes = new Map(existingRules.map((r) => [r.type, r]));
  const nextTypes = new Map(rules.map((r) => [r.type, r]));
  const addedTypes = [...nextTypes.keys()].filter((t) => !prevTypes.has(t));
  const removedTypes = [...prevTypes.keys()].filter((t) => !nextTypes.has(t));
  const excludedFlips = [...nextTypes.keys()].filter(
    (t) => prevTypes.has(t) && Boolean(prevTypes.get(t).excluded) !== Boolean(nextTypes.get(t).excluded)
  );

  const L = DOMAIN_CHANGE_LIMITS;
  const prevCount = prev.size;
  const problems = [];
  // A domain joining a different equivalence group changes where its
  // credential may be autofilled; never let that ride a routine sync.
  if (moved.length) {
    problems.push(`${moved.length} domain(s) moved to a different rule type${sample(moved)}`);
  }
  if (excludedFlips.length) {
    problems.push(`excluded flag flipped for rule type(s) ${excludedFlips.join(', ')}`);
  }
  const addedLimit = Math.max(L.addedFloor, Math.ceil(prevCount * L.addedRatio));
  if (added.length > addedLimit) {
    problems.push(`${added.length} domain(s) added (limit ${addedLimit})${sample(added)}`);
  }
  const removedLimit = Math.max(L.removedFloor, Math.ceil(prevCount * L.removedRatio));
  if (removed.length > removedLimit) {
    problems.push(`${removed.length} domain(s) removed (limit ${removedLimit})${sample(removed)}`);
  }
  // Same-count replacement: net counts stay flat while content churns.
  const churnLimit = Math.max(L.churnFloor, Math.ceil(prevCount * L.churnRatio));
  if (added.length + removed.length > churnLimit) {
    problems.push(
      `${added.length + removed.length} domain(s) churned (added+removed, limit ${churnLimit})`
    );
  }
  if (addedTypes.length + removedTypes.length > L.typeChurnLimit) {
    problems.push(
      `rule types churned: +[${addedTypes.join(', ')}] -[${removedTypes.join(', ')}] (limit ${L.typeChurnLimit})`
    );
  }
  const ruleDelta = Math.abs(rules.length - existingRules.length) / existingRules.length;
  const domainDelta = prevCount ? Math.abs(next.size - prevCount) / prevCount : 0;
  if (ruleDelta > L.netRatioLimit || domainDelta > L.netRatioLimit) {
    problems.push(
      `net size change too large (rules ${existingRules.length} -> ${rules.length}, domains ${prevCount} -> ${next.size})`
    );
  }
  return { problems, added, removed, moved };
}

const DOMAIN_SOURCE_FILES = [
  'src/Core/Enums/GlobalEquivalentDomainsType.cs',
  'src/Core/Utilities/StaticStore.cs',
];

/**
 * Validate rules + meta together. With `baselineRules` (the committed
 * HEAD rules, supplied by the sync workflow's write job when it
 * re-checks the artifact), additionally: meta resolvedSha is
 * mandatory, sourceFiles/sourceUrls must be exactly the two upstream
 * files pinned to that SHA, and the content change versus the
 * baseline must stay inside the unattended-sync caps. Without a
 * baseline this is the committed-state check, which still tolerates
 * the pre-resolvedSha meta already in the repo. Exported for tests.
 */
export function validateDomainSync(rules, meta, baselineRules = null) {
  const problems = validateDomainRules(rules, 'global_domains.bitwarden.json');
  const domainsCount = Array.isArray(rules)
    ? rules.reduce((sum, r) => sum + (Array.isArray(r.domains) ? r.domains.length : 0), 0)
    : 0;
  if (!meta || typeof meta !== 'object') {
    problems.push('global_domains meta: not an object');
    return problems;
  }
  if (meta.rulesCount !== (Array.isArray(rules) ? rules.length : -1)) {
    problems.push(`global_domains meta: rulesCount ${meta.rulesCount} != actual ${rules?.length}`);
  }
  if (meta.domainsCount !== domainsCount) {
    problems.push(`global_domains meta: domainsCount ${meta.domainsCount} != actual ${domainsCount}`);
  }
  if (meta.source !== 'https://github.com/bitwarden/server') {
    problems.push(`global_domains meta: unexpected source ${meta.source}`);
  }
  // deep3240: ref/generatedAt are part of the provenance record —
  // a malformed ref or unparseable/future timestamp is tampering
  // or a broken sync, not metadata to wave through.
  if (meta.ref !== undefined
    && (typeof meta.ref !== 'string'
      || !/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(meta.ref) || meta.ref.includes('..'))) {
    problems.push(`global_domains meta: invalid ref ${JSON.stringify(meta.ref)}`);
  }
  if (meta.generatedAt !== undefined) {
    const generatedMs = typeof meta.generatedAt === 'string'
      ? Date.parse(meta.generatedAt) : NaN;
    if (!Number.isFinite(generatedMs)
      || generatedMs > Date.now() + 24 * 60 * 60 * 1000) {
      problems.push(`global_domains meta: invalid generatedAt ${JSON.stringify(meta.generatedAt)}`);
    }
  }
  if (baselineRules) {
    if (!/^[0-9a-f]{40}$/.test(meta.resolvedSha || '')) {
      problems.push(
        `global_domains meta: resolvedSha is mandatory for a synced artifact and must be a full commit SHA: ${meta.resolvedSha}`
      );
    } else {
      const expectedUrls = DOMAIN_SOURCE_FILES.map(
        (f) => `https://raw.githubusercontent.com/bitwarden/server/${meta.resolvedSha}/${f}`
      );
      if (JSON.stringify(meta.sourceUrls) !== JSON.stringify(expectedUrls)) {
        problems.push(
          `global_domains meta: sourceUrls must be exactly the two upstream files pinned to resolvedSha ${meta.resolvedSha}: ${JSON.stringify(meta.sourceUrls)}`
        );
      }
    }
    if (JSON.stringify(meta.sourceFiles) !== JSON.stringify(DOMAIN_SOURCE_FILES)) {
      problems.push(`global_domains meta: unexpected sourceFiles ${JSON.stringify(meta.sourceFiles)}`);
    }
    if (!Array.isArray(baselineRules) || !baselineRules.length) {
      problems.push('global_domains baseline: committed baseline rules are missing or empty');
    } else {
      for (const p of assessDomainChange(baselineRules, rules).problems) {
        problems.push(`global_domains change vs committed baseline: ${p}`);
      }
    }
  } else {
    if (meta.resolvedSha !== undefined && !/^[0-9a-f]{40}$/.test(meta.resolvedSha)) {
      problems.push(`global_domains meta: resolvedSha is not a full commit SHA: ${meta.resolvedSha}`);
    }
    // deep43440 G11: even without a baseline, sourceUrls must be
    // exactly the two upstream files (at the pinned resolvedSha, or
    // the recorded ref for the pre-resolvedSha committed meta) —
    // a third URL, a swapped file, or a .. path segment is
    // provenance tampering, not metadata drift.
    const sourceRef = meta.resolvedSha || meta.ref;
    const expectedUrls = DOMAIN_SOURCE_FILES.map(
      (f) => `https://raw.githubusercontent.com/bitwarden/server/${sourceRef}/${f}`
    );
    if (!sourceRef || JSON.stringify(meta.sourceUrls) !== JSON.stringify(expectedUrls)
      || (meta.sourceUrls || []).some(
        (url) => typeof url !== 'string' || url.split('/').includes('..'))) {
      problems.push(
        `global_domains meta: sourceUrls must be exactly the two upstream files at ${sourceRef}: ${JSON.stringify(meta.sourceUrls)}`);
    }
    if (meta.sourceFiles !== undefined
      && JSON.stringify(meta.sourceFiles) !== JSON.stringify(DOMAIN_SOURCE_FILES)) {
      problems.push(`global_domains meta: unexpected sourceFiles ${JSON.stringify(meta.sourceFiles)}`);
    }
  }
  return problems;
}

export function validateCustomDomainRules(customRules, bitwardenRules) {
  // deep3240: the custom file ships empty; when populated it must
  // pass the same rule validation and its types must not collide
  // with upstream types (a collision merges credential groups).
  if (Array.isArray(customRules) && customRules.length === 0) return [];
  const problems = validateDomainRules(customRules, 'global_domains.custom.json');
  const upstreamTypes = new Set((bitwardenRules || []).map((r) => r?.type));
  // deep37440 F6: a custom domain that already sits in an upstream
  // group merges the two credential groups at runtime even when the
  // custom type itself is fresh — intersection is an error, not
  // just type collision.
  const upstreamDomains = new Map();
  for (const rule of bitwardenRules || []) {
    for (const domain of rule?.domains || []) upstreamDomains.set(domain, rule?.type);
  }
  for (const rule of Array.isArray(customRules) ? customRules : []) {
    if (upstreamTypes.has(rule?.type)) {
      problems.push(
        `global_domains.custom.json: type ${rule.type} collides with a bitwarden rule type`);
    }
    for (const domain of rule?.domains || []) {
      if (upstreamDomains.has(domain)) {
        problems.push(
          `global_domains.custom.json: domain ${domain} already appears in bitwarden rule type ${upstreamDomains.get(domain)} (custom/upstream intersection merges credential groups)`);
      }
    }
  }
  return problems;
}

function checkDomains(baselinePath) {
  const rules = readJson('src/static/global_domains.bitwarden.json');
  const meta = readJson('src/static/global_domains.bitwarden.meta.json');
  const customRules = readJson('src/static/global_domains.custom.json');
  for (const p of validateCustomDomainRules(customRules, rules)) fail(p);
  let baselineRules = null;
  if (baselinePath) {
    baselineRules = JSON.parse(readFileSync(path.resolve(baselinePath), 'utf8'));
  }
  for (const p of validateDomainSync(rules, meta, baselineRules)) fail(p);
  return Array.isArray(rules)
    ? rules.reduce((sum, r) => sum + (Array.isArray(r.domains) ? r.domains.length : 0), 0)
    : 0;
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
  'bitkey-recovery.json',
  'my-backup.zip',
  'bitwarden-export.zip',
  'passwords.txt',
  'seed-phrase.json',
  'mnemonic.json',
  'bitkey-restore-20261222.zip',
  'bitkey_backup_20261222_030000_abcde.zip',
  '.dev.vars',
  '.dev.vars.local',
  'wrangler.my.toml',
  'recovery-codes.txt',
  // deep1080: credential data under source trees (negation guard).
  'src/backup-credentials.json',
  'webapp/src/credentials.json',
  'shared/s3-credential.json',
  'scripts/webdav-credentials.txt',
  'src/.env',
  'webapp/.env.local',
  // deep1200: common credential shapes.
  'id_rsa',
  'nested/id_ed25519',
  'id_nodewarden',
  'nested/id_nodewarden',
  '.netrc',
  '.git-credentials',
  '.aws/credentials',
  'service-account.json',
  'nested/my-private-key.json',
  'secrets.yaml',
  'api-token.txt',
  'nested/token.json',
  'auth.json',
  'cookies.txt',
  'vault.kdbx',
  'keystore.jks',
  'signing.asc',
  'backup-dump.sql',
  'terraform.tfstate',
  'client.ovpn',
  // deep120240 batchE: WireGuard client configs (private keys).
  'wg0.conf',
  'nested/wg-client.conf',
  'src/secrets.json',
  'webapp/src/api-token.txt',
  // deep1680: remaining credential/export shapes.
  'prod.env',
  'nested/prod.env',
  'src/prod.env',
  'putty.ppk',
  'cert.pkcs12',
  'wrangler.my.toml.bak',
  // deep2520: template config backups carry pinned IDs too.
  'wrangler.toml.bak',
  'wrangler.kv.toml.bak',
  '.dev.vars~',
  'wrangler.my.toml~',
  'vault.sqlite3-wal',
  'vault.sqlite3-shm',
  'vault-backup.zip',
  'nested/vault-backup-20261223.zip',
  'export.json',
  'nested/vault-export.json',
  // deep2040: more credential/export shapes.
  'export.1pux',
  'vault.psafe3',
  'nested/pubring.kbx',
  'krb5.keytab',
  'private.jwk',
  'app.truststore',
  '.vault-token',
  'seed-phrase.txt',
  'wallet-mnemonic.txt',
  'prod.kubeconfig',
  'nested/vault.agilekeychain/data.js',
  'nested/vault.opvault/profile.js',
  // deep2760: wrangler JSON/JSONC configs and editor backups.
  'wrangler.json',
  'wrangler.my.jsonc',
  'nested/wrangler.prod.json',
  'nested/config.bak',
  // deep3000: plainly-named vault exports / login dumps.
  'logins.csv',
  'nested/logins.csv',
  'vault.json',
  'nested/vault.json',
  'backup.json',
  'export.zip',
  'bitwarden.json',
  'my-vault.json',
  'nested/my-export.zip',
  // deep3120: more plainly-named export shapes.
  'logins.json',
  'nested/logins.json',
  'bitwarden.csv',
  'bitkey.json',
  'my-passwords.csv',
  'my-passwords.txt',
  'vault-data.json',
  'backup-data.json',
  // deep3240: renamed backup/export dumps + editor rejects.
  'backup-20261224.json',
  'nested/backup-20261224.json',
  'export-20261224.json',
  'nested/export-20261224.json',
  'my-credentials.csv',
  'nested/credential-dump.csv',
  'config.toml.orig',
  'nested/wrangler.toml.orig',
  'backup-20261224.csv',
  'export-20261224.csv',
  // deep3480: zip renames + sqlite journal.
  'backup-20261224.zip',
  'nested/backup-20261224.zip',
  'export-20261224.zip',
  'nested/export-20261224.zip',
  'vault.sqlite-journal',
  // deep1800: root-level restore-drill dumps.
  'db.json',
  'data.json',
  'attachments/blob.bin',
  // deep3600: root credentials/ and kubeconfig data shapes stay
  // ignored after the patterns were narrowed (see MUST_NOT_IGNORE).
  'credentials/prod.json',
  'kubeconfig',
  'kubeconfig.yaml',
  'nested/kubeconfig.yml',
  'prod.kubeconfig',
  // deep4560: export/backup txt + csv renames.
  'my-export.csv',
  'nested/my-export.csv',
  'backup.txt',
  'export.txt',
  'vault-backup.txt',
  'backup-20261224.txt',
  'export-20261224.txt',
  // deep5760: underscore variants + deep5040 plain names.
  'backup_20261224.json',
  'export_20261224.zip',
  'nested/my_export.csv',
  'vault_backup.zip',
  'master_password.txt',
  'api_key.txt',
  'my_passwords.csv',
  'seed_phrase.json',
  'nested/private_key.json',
  'vault.zip',
  'passwords.zip',
  'logins.zip',
  'recovery.txt',
  'master-password.txt',
  'api-key.txt',
  'session.json',
  'vault_export.json',
  // deep6000: KeePass XML/kdb, tarball backups, plain secret
  // names, arbitrary SSH key names.
  'vault.xml',
  'nested/export.xml',
  'keepass.xml',
  'vault.kdb',
  'backup.tar.gz',
  'nested/vault.tar.gz',
  'logins.txt',
  'session.txt',
  'cookies.csv',
  'credentials',
  'secrets',
  'key.json',
  'nested/private.json',
  'id_bitkey',
  'nested/id_custom',
  // deep6240: remaining backup/export shapes + agent state dir.
  'foo-backup.zip',
  'nested/foo-backup.zip',
  'vault.7z',
  'nested/backup.rar',
  'export.tgz',
  'nested/passwords.1pif',
  'password.txt',
  'nested/password.txt',
  'prod.dev.vars',
  'nested/prod.dev.vars',
  '.codex/config.toml',
  'nested/.codex/session.json',
  // final-low: remaining archive/secret shapes.
  'backup.tar',
  'nested/vault.tar.xz',
  'export.tar.zst',
  'foo-backup.7z',
  'nested/foo_backup.rar',
  'secrets.csv',
  'tokens.csv',
  'api-keys.json',
  'nested/auth_token.txt',
  'session-20261226.json',
  // deep14640: separator-less zip renames + local wrangler config.
  'backup20261226.zip',
  'nested/backup20261226.zip',
  'export20261226.zip',
  'nested/export20261226.zip',
  'vault20261226.zip',
  'nested/vault20261226.zip',
  'wrangler.toml.local',
  'nested/wrangler.toml.local',
  // deep19440: bare/prefixed dev-vars + any local wrangler config.
  'staging.dev.vars',
  'nested/staging.dev.vars',
  'wrangler.kv.toml.local',
  'nested/wrangler.kv.toml.local',
  // deep21840: deploy:kv generates wrangler.deploy.toml with pinned
  // D1/KV IDs (ensure-kv); it must never become committable. The
  // anchor only asserts git check-ignore, so the generated file's
  // presence during a CF build does not trip the validator.
  'wrangler.deploy.toml',
  // deep43440 G7: config-extension credential shapes + plain .gz.
  'credentials.yaml',
  'nested/credential.yml',
  'my-credentials.ini',
  'nested/token.toml',
  'auth.yaml',
  'nested/session.yml',
  'cookies.ini',
  'nested/auth-token.toml',
  'api-key.json',
  'nested/api_key.json',
  'backup.gz',
  'nested/my-backup.gz',
  'export20261226.gz',
  'nested/vault.gz',
  'foo_vault.gz',
  // deep49440 E7: certificate + markdown/html/spreadsheet dump +
  // authenticator export shapes, nested credential/secret dirs.
  'cert.crt',
  'nested/cert.cer',
  'backup.md',
  'nested/export.md',
  'vault.html',
  'nested/passwords.html',
  'backup.xlsx',
  'nested/vault.xlsx',
  'passwords.xls',
  'authenticator-backup.json',
  'nested/totp-export.txt',
  'nested/credentials/prod.json',
  'nested/secrets/prod.txt',
  // deep55440 G2: conf/cfg/ini sensitive names, plain csv/tsv,
  // pdf/docx/jsonl/ndjson dumps, bare zst/xz/bz2 archives,
  // tfplan, cloud CLI credential dirs, keychain/mobileprovision,
  // camelCase sensitive names in data extensions.
  'credential.conf',
  'nested/token.cfg',
  'secret.ini',
  'auth.conf',
  'nested/session.cfg',
  'password.conf',
  'vault.ini',
  'backup.conf',
  'nested/export.cfg',
  'api-key.conf',
  'secret.csv',
  'nested/token.tsv',
  'passwords.tsv',
  'vault.tsv',
  'nested/backup.tsv',
  'export.csv',
  'auth.csv',
  'nested/session.csv',
  'cookies.tsv',
  'backup.pdf',
  'nested/export.docx',
  'vault.pdf',
  'passwords.docx',
  'nested/credentials.pdf',
  'backup.jsonl',
  'nested/export.ndjson',
  'vault.jsonl',
  'dump.jsonl',
  'nested/dump.ndjson',
  'backup.zst',
  'nested/export.xz',
  'vault.bz2',
  'foo-backup.zst',
  'nested/my-export.xz',
  'plan.tfplan',
  'nested/tfplan',
  '.cloudflared/config.yml',
  'nested/.cloudflared/cert.pem',
  '.azure/accessTokens.json',
  'nested/.azure/msal_token_cache.json',
  'login.keychain',
  'nested/login.keychain-db',
  'app.mobileprovision',
  'nested/app.mobileprovision',
  'backupCredentials.json',
  'nested/vaultExport.json',
  'myPasswords.csv',
  'apiKey.txt',
  'nested/authToken.json',
  'privateKey.json',
  'recoveryKey.txt',
  'nested/seedPhrase.json',
  'masterPassword.txt',
  'backupSettings.json',
  'nested/backupCredentials.yaml',
  'src/backupCredentials.json',
  'webapp/src/vaultExport.txt',
  // deep117840 F3: keystore/seed/wallet/keypair/firebase-adminsdk/
  // ssh-key data shapes (json/txt), root and nested. Mirrored in
  // .gitignore and the vite fs.deny list.
  'keystore.json',
  'nested/my-keystore.json',
  'src/keystore.json',
  'keystore.txt',
  'seed.txt',
  'nested/seed.txt',
  'my-seed.txt',
  'seed.json',
  'nested/seed.json',
  'wallet.json',
  'nested/wallet.json',
  'my-wallet.txt',
  'keypair.json',
  'nested/keypair.json',
  'keypair.txt',
  'firebase-adminsdk.json',
  'nested/firebase-adminsdk-abc123.json',
  'ssh-key.txt',
  'nested/ssh-key.txt',
  'my-ssh_key.txt',
  'sshkey.txt',
  // deep122640 F3: sensitive-stem document/data-extension
  // matrix + service-account/firebase-adminsdk config shapes +
  // wrangler*.toml.old. Mirrored in .gitignore and vite fs.deny.
  'seed-phrase.pdf',
  'seed-phrase.docx',
  'seed-phrase.xlsx',
  'seed-phrase.xls',
  'seed-phrase.jsonl',
  'seed-phrase.ndjson',
  'mnemonic.pdf',
  'mnemonic.docx',
  'mnemonic.xlsx',
  'mnemonic.xls',
  'mnemonic.jsonl',
  'mnemonic.ndjson',
  'private-key.pdf',
  'private-key.docx',
  'private-key.xlsx',
  'private-key.xls',
  'private-key.jsonl',
  'private-key.ndjson',
  'api-key.pdf',
  'api-key.docx',
  'api-key.xlsx',
  'api-key.xls',
  'api-key.jsonl',
  'api-key.ndjson',
  'master-password.pdf',
  'master-password.docx',
  'master-password.xlsx',
  'master-password.xls',
  'master-password.jsonl',
  'master-password.ndjson',
  'keystore.pdf',
  'keystore.docx',
  'keystore.xlsx',
  'keystore.xls',
  'keystore.jsonl',
  'keystore.ndjson',
  'wallet.pdf',
  'wallet.docx',
  'wallet.xlsx',
  'wallet.xls',
  'wallet.jsonl',
  'wallet.ndjson',
  'keypair.pdf',
  'keypair.docx',
  'keypair.xlsx',
  'keypair.xls',
  'keypair.jsonl',
  'keypair.ndjson',
  'ssh-key.pdf',
  'ssh-key.docx',
  'ssh-key.xlsx',
  'ssh-key.xls',
  'ssh-key.jsonl',
  'ssh-key.ndjson',
  'nested/seed-phrase.pdf',
  'nested/my-wallet.xlsx',
  'src/keystore.ndjson',
  'seed_phrase.pdf',
  'nested/seed_phrase.xlsx',
  'seedPhrase.pdf',
  'nested/seedPhrase.xlsx',
  'private_key.pdf',
  'nested/private_key.xlsx',
  'ssh_key.pdf',
  'nested/ssh_key.xlsx',
  'sshkey.pdf',
  'nested/sshkey.xlsx',
  'privateKey.xlsx',
  'privateKey.xls',
  'apiKey.xlsx',
  'apiKey.xls',
  'masterPassword.xlsx',
  'masterPassword.xls',
  'master_password.xlsx',
  'master_password.xls',
  'api_key.xlsx',
  'api_key.xls',
  'service-account.yaml',
  'service-account.yml',
  'service-account.txt',
  'service-account.toml',
  'service-account.pdf',
  'service-account.docx',
  'service-account.xlsx',
  'service-account.xls',
  'service-account.jsonl',
  'service-account.ndjson',
  'nested/service_account.yaml',
  'service_account.txt',
  'firebase-adminsdk.txt',
  'firebase-adminsdk.yaml',
  'firebase-adminsdk.yml',
  'firebase-adminsdk.toml',
  'firebase-adminsdk.pdf',
  'firebase-adminsdk.docx',
  'firebase-adminsdk.xlsx',
  'firebase-adminsdk.xls',
  'firebase-adminsdk.jsonl',
  'firebase-adminsdk.ndjson',
  'nested/firebase-adminsdk-abc123.txt',
  'wrangler.toml.old',
  'wrangler.kv.toml.old',
  'nested/wrangler.prod.toml.old',
  // deep125040 F1: key / two-factor / emergency-kit txt+pdf dumps.
  // Mirrored in .gitignore and vite fs.deny.
  'my-key.txt',
  'nested/my-key.txt',
  'apikey.txt',
  'nested/apikey.txt',
  'my-two-factor.txt',
  'two-factor-codes.txt',
  'nested/two-factor.txt',
  '2fa.txt',
  '2fa-codes.txt',
  'emergency-kit.txt',
  'emergency-kit.pdf',
  'nested/emergency-kit.pdf',
  // deep127440 C5: stem x data-extension matrix (root, nested and
  // under a source tree). Mirrored in .gitignore and vite fs.deny.
  'my-emergency-kit.json',
  'nested/emergency_kit.yaml',
  'emergencyKit.pdf',
  'two-factor.json',
  'nested/two_factor.csv',
  'twoFactor.txt',
  '2fa.json',
  'nested/my-2fa.yaml',
  'apikey.json',
  'nested/apikey.csv',
  'passphrase.txt',
  'nested/my-passphrase.json',
  'src/passphrase.json',
  'otp-codes.txt',
  'nested/otp_codes.json',
  'otpCodes.yaml',
  'verification-codes.txt',
  'nested/verification_codes.json',
  'verificationCodes.csv',
  'serviceAccountKey.json',
  'nested/service-account-key.yaml',
  'service_account_key.txt',
  'totp-qr.png.json',
  'nested/totp_qr.txt',
  'totpQr.pdf',
  // closeout3: serviceAccount/access-key/signing-key/login/bearer/passwd shapes.
  'serviceAccount.json',
  'nested/my-access-key.txt',
  'signingKey.yaml',
  'login-dump.csv',
  'bearer-token.json',
  'passwd.txt',
  'nested/access_key.toml',
];
// Source files that must stay committable even though their names
// resemble exports/credentials, plus templates that ship on purpose.
const MUST_NOT_IGNORE = [
  'src/lib/vault-export.ts',
  'shared/vault-export.ts',
  'webapp/src/lib/vault-export-readiness.ts',
  'webapp/src/components/backup-export.tsx',
  'scripts/backup-settings.ts',
  'scripts/backup_export.ts',
  'scripts/vault-export-check.ts',
  'src/services/backup-config.ts',
  'webapp/src/lib/backup-credentials.ts',
  '.dev.vars.example',
  'wrangler.toml',
  'wrangler.kv.toml',
  'package-lock.json',
  'src/static/global_domains.bitwarden.json',
  'src/static/global_domains.custom.json',
  // deep1200: credential-shaped names in source form stay committable.
  'scripts/deep1200-frontend.test.ts',
  'src/config/known-dummy-secrets.ts',
  'src/crypto/backup-v4/private-key-file.ts',
  'scripts/secret-storage-audit.test.ts',
  'webapp/src/styles/tokens.css',
  'migrations/0001_init.sql',
  // deep1680: the new shapes must not swallow source/templates.
  '.env.example',
  'src/services/export.ts',
  'webapp/src/lib/vault-backup.ts',
  'scripts/deep1680.test.ts',
  'scripts/deep3120.test.ts',
  'scripts/deep3240.test.ts',
  // deep3360: /docs/ was dropped from .gitignore; documentation
  // must stay committable.
  'docs/guide.md',
  // deep3600: /credentials/ is root-anchored and *kubeconfig* is
  // narrowed to data shapes, so these source files stay committable.
  'src/credentials/session.ts',
  'scripts/kubeconfig-check.ts',
  // deep6000: id_* source files stay committable.
  'src/id_foo.ts',
  'scripts/id_check.test.ts',
  // deep6240: archive-shaped patterns must not swallow source.
  'src/services/backup-archive.ts',
  'webapp/src/lib/password-strength.ts',
  // deep55440 G2: camelCase/data-extension patterns must not
  // swallow source, plain docs, or the package-manager surface
  // files the lockfile gate itself must be able to see/reject.
  'src/backupCredentials.ts',
  'webapp/src/lib/vaultExport.ts',
  'scripts/secretKey-check.ts',
  'src/services/authToken-refresh.tsx',
  'docs/guide.pdf',
  'docs/guide.docx',
  'webapp/package.json',
  // deep117840 F3: the new data shapes must not swallow source.
  'webapp/src/lib/ssh-key-generator.ts',
  'src/services/wallet.ts',
  'scripts/keystore-check.ts',
  // deep122640 F3: document-extension matrix must not swallow source.
  'webapp/src/lib/seed-phrase-generator.ts',
  'src/services/service-account.ts',
  'scripts/firebase-adminsdk-check.ts',
  'webapp/src/lib/mnemonic.ts',
  '.nvmrc',
  '.tool-versions',
  '.pnpmfile.cjs',
  'yarn.config.cjs',
  // deep125040 F1: txt/pdf-only shapes must not swallow source.
  'src/two-factor.ts',
  'scripts/2fa-check.ts',
  'webapp/src/lib/emergency-kit.ts',
  'src/api-key.ts',
  // deep127440 C5: the stem matrix must not swallow source or docs.
  'src/passphrase.ts',
  'webapp/src/lib/two-factor.ts',
  'src/serviceAccountKey.ts',
  'scripts/totp-qr-check.ts',
  'docs/emergency-kit.md',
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

// deep31440: tracked-but-ignored files. Exported as a pure problem
// list so tests can anchor the shape without touching the index.
export function trackedIgnoredProblems(paths) {
  const list = (paths || []).filter(Boolean);
  const shown = list.slice(0, 20);
  const problems = shown.map((p) =>
    `git: ${p} is tracked but matches .gitignore — a force-added secret/export ` +
    'stays in the repo; remove it from the index (git rm --cached) and rotate it if it held a secret');
  if (list.length > shown.length) {
    problems.push(`git: ...and ${list.length - shown.length} more tracked-but-ignored file(s)`);
  }
  return problems;
}

function checkTrackedIgnoredFiles() {
  let out = '';
  try {
    out = execFileSync('git', ['ls-files', '-ci', '--exclude-standard', '-z'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
  } catch (err) {
    fail(`git: could not list tracked-but-ignored files (${err.message})`);
    return 0;
  }
  const paths = out.split('\0').filter(Boolean);
  for (const problem of trackedIgnoredProblems(paths)) fail(problem);
  return paths.length;
}

/* ---------------- wrangler config drift ---------------- */

// Minimal TOML surface extraction: section headers and key = value
// lines (comments stripped). Enough to compare the structural keys
// below; this is a drift detector, not a TOML parser, and wrangler
// itself remains the authority on config validity.
/**
 * Strip a trailing TOML comment from one line. deep122640 F1: the
 * scan is quote-aware — a '#' inside a basic ("...") or literal
 * ('...') string is value content, not a comment (the old scan cut
 * `name = "a # b"` at the '#' and compared a truncated value, so
 * drift after an in-string '#' was invisible). Backslash escapes
 * are honored inside basic strings only (literal strings have
 * none). A '#' outside any string starts a comment only at line
 * start or after whitespace, as before. Multi-line strings are
 * not special-cased: wrangler values here are single-line, and an
 * unterminated quote simply keeps the rest of the line as value,
 * which the comparison then sees verbatim. Exported for tests.
 */
export function stripTomlComment(rawLine) {
  let quote = null; // '"' basic string, "'" literal string
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (quote === '"') {
      if (ch === '\\') i += 1; // escaped char cannot close the string
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(rawLine[i - 1]))) {
      return rawLine.slice(0, i);
    }
  }
  return rawLine;
}

function parseTomlSurface(text) {
  const sections = new Map(); // header -> array of block maps
  // deep3240: duplicate [section] headers / duplicate keys are
  // invalid TOML that wrangler may read last-wins while this drift
  // check read first-wins — record them as problems.
  const problems = [];
  sections.problems = problems;
  const seenPlainSections = new Set();
  let currentSection = '';
  let current = {};
  sections.set('', [current]);
  for (const rawLine of String(text).split('\n')) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;
    const header = /^(\[\[?[^\]]+\]?\]?)$/.exec(line);
    if (header && line.startsWith('[')) {
      const isArray = line.startsWith('[[');
      const name = line.replace(/^\[\[?/, '').replace(/\]\]?$/, '').trim();
      currentSection = name;
      if (!isArray) {
        if (seenPlainSections.has(name)) {
          problems.push(`duplicate wrangler section [${name}]`);
        }
        seenPlainSections.add(name);
      }
      current = {};
      if (!sections.has(name)) sections.set(name, []);
      sections.get(name).push(current);
      continue;
    }
    const kv = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line);
    if (kv) {
      const value = kv[2].trim().replace(/\s+/g, ' ');
      if (Object.prototype.hasOwnProperty.call(current, kv[1])) {
        problems.push(
          `duplicate wrangler key ${kv[1]} in [${currentSection || 'top-level'}]`);
      }
      current[kv[1]] = value;
      // deep2520: a multi-line array value is invisible to this
      // line-based surface (continuation lines are dropped, both
      // sides compare as "[") — mark it so the comparison rejects
      // it instead of silently passing drift inside the array.
      const opens = (value.match(/\[/g) || []).length;
      const closes = (value.match(/\]/g) || []).length;
      if (opens > closes) current.__multiline__ = kv[1];
      continue;
    }
    // A quoted key (`"evil key" = 1`) is not an array continuation.
    if (/^["'][^"']*["']\s*=/.test(line)) {
      problems.push(
        `unrecognized wrangler line in [${currentSection || 'top-level'}] ` +
        '(not a section header or plain key = value; spaced dotted/quoted keys are not allowed)');
      continue;
    }
    // A bare continuation line (array element / closing bracket on
    // its own line) likewise means a multi-line value.
    if (/^["'\],]/.test(line)) {
      current.__multiline__ = current.__multiline__ || '(continuation)';
      continue;
    }
    // deep3360: anything else (spaced dotted key `vars . X = ...`,
    // quoted key, trailing junk after a header, ...) used to be
    // silently dropped, so it bypassed the section/key allowlists
    // below while wrangler still deployed it. Fail closed. The line
    // itself is not echoed: it may carry a pasted secret value.
    problems.push(
      `unrecognized wrangler line in [${currentSection || 'top-level'}] ` +
      '(not a section header or plain key = value; spaced dotted/quoted keys are not allowed)');
  }
  return sections;
}

const unquote = (value) => (value || '').replace(/^["']|["']$/g, '');

/**
 * Structural drift between a tracked template and a local copy.
 * Instance identity may differ (Worker name, database/KV/R2 names,
 * vars values, routes); the deploy shape may not: entrypoint,
 * compatibility, workers_dev/preview_urls, build/assets, crons,
 * binding names/classes and DO migrations must match, or the local
 * copy is stale relative to the template. Attachment storage may be
 * KV-only, R2-only, or dual-bound (the documented KV->R2 migration
 * state: writes to R2, reads fall back to KV, deletes cover both) —
 * dual binding is allowed with a warning, binding neither fails, and
 * a local copy that drops a storage binding the template still has
 * (or switches KV<->R2 without mirroring the template) is drift.
 * With `requirePinnedIds` (the local wrangler.my.toml only; tracked
 * templates carry no production IDs by design) every D1 block must
 * pin a real database_id and every KV block a real id — missing or
 * placeholder IDs fail, because name-only resolution is how a second
 * instance silently attaches to production data. Warnings are pushed
 * to `options.warnings` when provided. Returns problem strings.
 */
const KNOWN_WRANGLER_SECTIONS = new Set([
  '',
  'assets',
  'build',
  'd1_databases',
  'durable_objects.bindings',
  'kv_namespaces',
  'migrations',
  'r2_buckets',
  'routes',
  'triggers',
  'vars',
]);

// deep1320: per-section key allowlists. Section allowlisting alone
// let top-level inline tables (routes = [...], services = {...}),
// dotted keys and unknown keys inside known sections deploy
// unreviewed; every key must now be known, and inline-table /
// array-of-table values are refused outside the array keys below.
const KNOWN_WRANGLER_KEYS = {
  '': new Set(['name', 'main', 'compatibility_date', 'compatibility_flags', 'keep_vars', 'workers_dev', 'preview_urls']),
  assets: new Set(['binding', 'directory', 'html_handling', 'not_found_handling', 'run_worker_first']),
  build: new Set(['command']),
  d1_databases: new Set(['binding', 'database_name', 'database_id', 'preview_database_id', 'migrations_dir', 'migrations_table']),
  'durable_objects.bindings': new Set(['name', 'class_name', 'script_name', 'environment']),
  kv_namespaces: new Set(['binding', 'id', 'preview_id']),
  migrations: new Set(['tag', 'new_classes', 'new_sqlite_classes', 'deleted_classes', 'renamed_classes']),
  r2_buckets: new Set(['binding', 'bucket_name', 'preview_bucket_name', 'jurisdiction']),
  routes: new Set(['pattern', 'custom_domain', 'zone_name', 'zone_id']),
  triggers: new Set(['crons']),
  // vars keys are compared against the template separately.
  vars: null,
};
const WRANGLER_ARRAY_VALUE_KEYS = new Set(['compatibility_flags', 'crons', 'new_classes', 'new_sqlite_classes', 'deleted_classes', 'renamed_classes']);

// deep3600: runtime variables that must never sit in plaintext
// [vars] — the guides configure every runtime variable as a
// Cloudflare Secret. deep3840: the legacy Yubico alias
// globalSettings__yubico__validationUrls is read at runtime exactly
// like YUBICO_VALIDATION_URLS, so it is denied by name too.
// Exported for regression tests.
export const SECRET_VARS_DENYLIST = new Set([
  'WEBAUTHN_ALLOWED_ORIGINS',
  'WEBAUTHN_RP_ID',
  'WEBAUTHN_RP_NAME',
  'BACKUP_ALLOWED_HOSTS',
  'BACKUP_ENCRYPTION_KEY',
  'HIDE_WEB_VAULT',
  'DISABLE_ICON_DOWNLOAD',
  'ENABLE_PUSH_RELAY',
  'YUBICO_VALIDATION_URLS',
  'globalSettings__yubico__validationUrls',
]);
// deep3840: the only plain variables are these build-time flags
// (Settings > Builds / shell env). In [vars] they would be inert
// runtime vars that look enabled but change nothing, so they are
// denied there with build-variable wording, not Secret wording.
export const BUILD_ONLY_VARS_DENYLIST = new Set([
  'SKIP_DEPENDENCY_INSTALL',
  'ENABLE_API_KEY',
  'ENABLE_SEND',
  'ENABLE_INVITES',
]);
export const PLAINTEXT_VARS_DENYLIST = new Set([
  ...SECRET_VARS_DENYLIST,
  ...BUILD_ONLY_VARS_DENYLIST,
]);

export function compareWranglerConfigs(templateText, localText, localLabel = 'wrangler.my.toml', options = {}) {
  const problems = [];
  const warn = (msg) => { if (Array.isArray(options.warnings)) options.warnings.push(msg); };
  const template = parseTomlSurface(templateText);
  const local = parseTomlSurface(localText);
  // deep1200: section allowlist. The drift comparison below only
  // reads known sections, so an unknown one (injected routes,
  // observability, service bindings, env overrides, ...) would
  // otherwise deploy unreviewed.
  for (const [cfg, label] of [[template, 'template'], [local, localLabel]]) {
    for (const problem of cfg.problems || []) {
      problems.push(`${label}: ${problem}`);
    }
    // deep3240: a migrations block carrying both class keys is
    // ambiguous (which class set deploys?).
    for (const block of cfg.get('migrations') || []) {
      if (block.new_classes && block.new_sqlite_classes) {
        problems.push(
          `${label}: [[migrations]] block sets both new_classes and new_sqlite_classes`);
      }
    }
    for (const section of cfg.keys()) {
      if (!KNOWN_WRANGLER_SECTIONS.has(section)) {
        problems.push(
          `${label}: unknown wrangler section [${section}] is not on the section allowlist ` +
            `(${[...KNOWN_WRANGLER_SECTIONS].filter(Boolean).join(', ')})`
        );
        continue;
      }
      const allowedKeys = KNOWN_WRANGLER_KEYS[section];
      for (const block of cfg.get(section) || []) {
        if (block.__multiline__) {
          problems.push(
            `${label}: multi-line array value for ${block.__multiline__} in [${section || 'top-level'}] ` +
            'is not allowed; keep array values on one line so drift comparison sees them');
          delete block.__multiline__;
        }
        for (const [key, value] of Object.entries(block)) {
          if (key.includes('.')) {
            problems.push(`${label}: dotted wrangler key ${key} in [${section || 'top-level'}] is not allowed; use a section`);
            continue;
          }
          if (allowedKeys && !allowedKeys.has(key)) {
            problems.push(`${label}: unknown wrangler key ${key} in [${section || 'top-level'}] is not on the key allowlist`);
            continue;
          }
          const trimmed = String(value).trim();
          if (trimmed.startsWith('{') || (trimmed.startsWith('[') && !WRANGLER_ARRAY_VALUE_KEYS.has(key))) {
            problems.push(`${label}: wrangler key ${key} in [${section || 'top-level'}] must not use an inline table/array value`);
          }
        }
      }
    }
    // Custom-domain routes: exact hostname pattern + custom_domain.
    for (const block of cfg.get('routes') || []) {
      const pattern = unquote(block.pattern).trim().toLowerCase();
      if (!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(pattern)) {
        problems.push(`${label}: [[routes]] pattern ${JSON.stringify(block.pattern || '')} is not a plain custom-domain hostname`);
      }
      if (String(block.custom_domain || '').trim() !== 'true') {
        problems.push(`${label}: [[routes]] for ${pattern || '(missing pattern)'} must set custom_domain = true`);
      }
      const zoneName = unquote(block.zone_name).trim().toLowerCase();
      if (zoneName && pattern && pattern !== zoneName && !pattern.endsWith(`.${zoneName}`)) {
        problems.push(`${label}: [[routes]] pattern ${pattern} is not under zone_name ${zoneName}`);
      }
      // deep43440 G4: a pinned zone_id is a Cloudflare 32-hex id;
      // anything else routes the deploy at a zone that cannot exist
      // (or a pasted placeholder).
      if (block.zone_id !== undefined && !/^[0-9a-fA-F]{32}$/.test(unquote(block.zone_id).trim())) {
        problems.push(`${label}: [[routes]] zone_id must be a 32-hex Cloudflare zone id`);
      }
    }
    // deep43440 G3: duplicate identity blocks. The drift comparison
    // below compares sorted lists between the two configs, so the
    // same duplicated block in BOTH passed; wrangler resolves a
    // repeated D1 binding / DO name / migration tag unpredictably.
    const uniqueBlocks = (section, keyOf, what) => {
      const seen = new Set();
      for (const block of cfg.get(section) || []) {
        const identity = keyOf(block);
        if (!identity) continue;
        if (seen.has(identity)) {
          problems.push(`${label}: duplicate [[${section}]] block for ${what} ${identity}`);
        }
        seen.add(identity);
      }
    };
    uniqueBlocks('d1_databases', (b) => unquote(b.binding).trim(), 'binding');
    uniqueBlocks('durable_objects.bindings', (b) => unquote(b.name).trim(), 'name');
    uniqueBlocks('migrations', (b) => unquote(b.tag).trim(), 'tag');
  }
  const drift = (what, expected, actual) =>
    problems.push(
      `${localLabel} drift: ${what} is ${actual ?? '(missing)'} but the template has ${expected ?? '(missing)'} — re-copy the template and re-pin your IDs`
    );

  const compareKeys = (section, keys) => {
    const t = template.get(section)?.[0] || {};
    const l = local.get(section)?.[0] || {};
    for (const key of keys) {
      if (t[key] !== l[key]) drift(`${section ? `[${section}] ` : ''}${key}`, t[key], l[key]);
    }
  };
  // workers_dev/preview_urls decide whether the deployment is publicly
  // reachable at all; a stale local copy silently re-enabling (or
  // disabling) workers.dev is structural drift, not identity. The
  // guides promise mirroring them, so they are compared like the rest.
  compareKeys('', ['main', 'compatibility_date', 'compatibility_flags', 'keep_vars', 'workers_dev', 'preview_urls']);
  compareKeys('build', ['command']);
  compareKeys('assets', ['binding', 'directory', 'html_handling', 'not_found_handling', 'run_worker_first']);
  compareKeys('triggers', ['crons']);
  // deep3240: [vars] is plaintext config — secret-shaped keys there
  // mean a credential was pasted into vars instead of Secrets.
  // deep127440 C7: the secret-shape pattern also covers
  // passphrase/access_key/dsn/webhook/bearer/session/cookie/seed/
  // mnemonic/signing stems (a SENTRY_DSN or SESSION_SIGNING var in
  // plaintext [vars] is a committed credential).
  // deep3600: the runtime variables the guides require as Secrets are
  // denied by explicit name too — none of them matches the pattern
  // above, so WEBAUTHN_*/BACKUP_ALLOWED_HOSTS/etc. could sit in
  // plaintext [vars] (committed in a template, or echoed by wrangler)
  // while every doc said Secret. Values are never echoed here.
  for (const [cfg, label] of [[template, 'template'], [local, localLabel]]) {
    for (const block of cfg.get('vars') || []) {
      for (const key of Object.keys(block)) {
        if (BUILD_ONLY_VARS_DENYLIST.has(key)) {
          problems.push(
            `${label}: [vars] key ${key} is a build variable, not a runtime var — ` +
            'set it as a plain build variable (Settings > Builds / shell env), never in plaintext [vars] ' +
            '(a [vars] copy does not enable the feature)');
        } else if (SECRET_VARS_DENYLIST.has(key)) {
          problems.push(
            `${label}: [vars] key ${key} must be a Cloudflare Secret, not a plaintext var ` +
            '(runtime variables are Secrets)');
        } else if (/(secret|password|passwd|passphrase|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|encryption[_-]?key|setup[_-]?key|signing|dsn|webhook|bearer|session|cookie|seed|mnemonic|_key$)/i.test(key)) {
          problems.push(
            `${label}: [vars] key ${key} looks like a secret — use a Cloudflare Secret, not a plaintext var`);
        }
      }
    }
  }
  // deep3600: [[routes]] drift between the two tracked templates.
  // A route added to one template only would deploy from one path
  // and not the other. The local wrangler.my.toml is exempt: its
  // custom domain is instance identity, like the Worker name.
  const compareRoutes = options.compareRoutes ?? (localLabel !== 'wrangler.my.toml');
  if (compareRoutes) {
    // deep31440: between the two tracked templates the zone identity
    // must agree too — a zone_name/zone_id present in one template
    // only deploys the route into a different zone from that path.
    const routeSet = (cfg) => (cfg.get('routes') || [])
      .map((b) => options.templatePair
        ? `${unquote(b.pattern).trim().toLowerCase()}|${String(b.custom_domain || '').trim()}|${unquote(b.zone_name).trim().toLowerCase()}|${unquote(b.zone_id).trim()}`
        : `${unquote(b.pattern).trim().toLowerCase()}|${String(b.custom_domain || '').trim()}`)
      .sort();
    if (JSON.stringify(routeSet(template)) !== JSON.stringify(routeSet(local))) {
      drift(
        options.templatePair ? '[[routes]] pattern/custom_domain/zone_name/zone_id sets' : '[[routes]] pattern/custom_domain sets',
        routeSet(template).join(','), routeSet(local).join(','));
    }
  }
  // Vars: same keys (a new template var must reach the local copy),
  // values are the deployer's choice.
  const templateVarKeys = Object.keys(template.get('vars')?.[0] || {}).sort();
  const localVarKeys = Object.keys(local.get('vars')?.[0] || {}).sort();
  if (JSON.stringify(templateVarKeys) !== JSON.stringify(localVarKeys)) {
    drift('[vars] keys', templateVarKeys.join(','), localVarKeys.join(','));
  }
  // deep31440: between the tracked templates, [vars] values are
  // deploy shape too (e.g. the icon-download default) — a value
  // changed in one template only silently splits behavior by deploy
  // path. The local copy keeps value freedom.
  if (options.templatePair) {
    const varEntries = (cfg) => Object.entries(cfg.get('vars')?.[0] || {})
      .map(([key, value]) => `${key}=${String(value).trim()}`).sort();
    if (JSON.stringify(varEntries(template)) !== JSON.stringify(varEntries(local))) {
      drift('[vars] key=value sets', varEntries(template).join(','), varEntries(local).join(','));
    }
  }
  // D1: binding name is structural; database_name is identity, but the
  // pinned database_id must exist in the local copy (see header).
  // preview_database_id (deep3600) is allowlisted and deliberately
  // NOT compared, like database_id/KV preview_id: it is instance
  // identity for preview deployments, not deploy shape. A placeholder
  // value in the local copy still fails below.
  // deep1440: migrations_dir/table are structural too.
  const d1Bindings = (cfg) => (cfg.get('d1_databases') || [])
    .map((b) => `${unquote(b.binding)}:${unquote(b.migrations_dir)}:${unquote(b.migrations_table)}`).sort();
  if (JSON.stringify(d1Bindings(template)) !== JSON.stringify(d1Bindings(local))) {
    drift('[[d1_databases]] bindings', d1Bindings(template).join(','), d1Bindings(local).join(','));
  }
  // Durable Objects + migrations: a stale copy missing a new class or
  // migration deploys a Worker that cannot construct its DOs.
  const doBindings = (cfg) =>
    (cfg.get('durable_objects.bindings') || [])
      .map((b) => `${unquote(b.name)}=${unquote(b.class_name)}:${unquote(b.script_name)}:${unquote(b.environment)}`).sort();
  if (JSON.stringify(doBindings(template)) !== JSON.stringify(doBindings(local))) {
    drift('[[durable_objects.bindings]]', doBindings(template).join(','), doBindings(local).join(','));
  }
  const migrations = (cfg) =>
    (cfg.get('migrations') || []).map(
      (m) => `${unquote(m.tag)}:${m.new_sqlite_classes || m.new_classes || ''}:${m.deleted_classes || ''}:${m.renamed_classes || ''}`
    );
  if (JSON.stringify(migrations(template)) !== JSON.stringify(migrations(local))) {
    drift('[[migrations]]', migrations(template).join(' | '), migrations(local).join(' | '));
  }
  // Attachment storage: KV (ATTACHMENTS_KV), R2 (ATTACHMENTS), or both
  // during migration. Dual binding must not block deploy:local — the
  // migration order in the guides (add R2, keep KV, copy, verify, then
  // drop KV) is impossible if the drift gate refuses the dual state.
  const storageShape = (cfg) => {
    const bindings = [
      ...(cfg.get('kv_namespaces') || []).map((b) => `kv:${unquote(b.binding)}`),
      ...(cfg.get('r2_buckets') || []).map((b) => `r2:${unquote(b.binding)}:${unquote(b.jurisdiction)}`),
    ];
    return {
      bindings,
      hasKv: bindings.includes('kv:ATTACHMENTS_KV'),
      hasR2: bindings.some((b) => b.startsWith('r2:ATTACHMENTS:')),
      extra: bindings.filter((b) => b !== 'kv:ATTACHMENTS_KV' && !b.startsWith('r2:ATTACHMENTS:')),
    };
  };
  const templateStorage = storageShape(template);
  const localStorage = storageShape(local);
  for (const [shape, label] of [[templateStorage, 'template'], [localStorage, localLabel]]) {
    if (!shape.hasKv && !shape.hasR2) {
      problems.push(
        `${label}: attachment storage must bind ATTACHMENTS_KV (KV), ATTACHMENTS (R2), or both during KV->R2 migration, found [${shape.bindings.join(', ')}]`
      );
    } else if (shape.hasKv && shape.hasR2) {
      warn(
        `${label}: ATTACHMENTS_KV and ATTACHMENTS are both bound (KV->R2 migration state: writes go to R2, reads fall back to KV, deletes cover both). ` +
          'Finish the copy, verify, then remove the KV binding from every config.'
      );
    }
    if (shape.extra.length) problems.push(`${label}: unexpected storage bindings [${shape.extra.join(', ')}]`);
    // deep37440 F5: a duplicated storage binding block (two
    // [[kv_namespaces]] ATTACHMENTS_KV, two R2 ATTACHMENTS, or the
    // same binding name in both sections) passed the shape check
    // above — hasKv/hasR2 only test presence — while wrangler
    // resolves the duplicate unpredictably. Any repeated storage
    // binding name is an error.
    const seenStorage = new Set();
    for (const binding of shape.bindings) {
      const name = binding.split(':')[1];
      if (seenStorage.has(name)) {
        problems.push(`${label}: duplicate storage binding block for ${name} (repeated [[kv_namespaces]]/[[r2_buckets]] binding)`);
      }
      seenStorage.add(name);
    }
  }
  // Cross-shape drift: the local copy may be *ahead* into the dual
  // migration state, but it may not silently drop a binding the
  // template still relies on, nor complete a KV<->R2 switch the
  // template does not show (deploy:local would then run a different
  // storage shape than every other deploy path).
  const shapeName = (shape) => (shape.hasKv && shape.hasR2 ? 'dual KV+R2' : shape.hasKv ? 'KV' : shape.hasR2 ? 'R2' : 'none');
  if (templateStorage.hasKv && templateStorage.hasR2 && !(localStorage.hasKv && localStorage.hasR2)) {
    problems.push(
      `${localLabel} drift: attachment storage is ${shapeName(localStorage)} but the template is dual KV+R2 (migration in progress) — ` +
        'mirror both bindings in the local copy, or finish the migration in the template first'
    );
  } else if (
    (templateStorage.hasKv !== localStorage.hasKv || templateStorage.hasR2 !== localStorage.hasR2) &&
    !(localStorage.hasKv && localStorage.hasR2)
  ) {
    problems.push(
      `${localLabel} drift: attachment storage is ${shapeName(localStorage)} but the template is ${shapeName(templateStorage)} — mirror the storage binding in both files`
    );
  }
  // deep17040: template-vs-template only (the local copy keeps its
  // identity exemptions below). Neither tracked template may carry a
  // pinned/preview resource ID — a real ID committed to one template
  // would silently point every fresh deploy from it at that
  // instance's data — and the Worker/database names the guides and
  // ensure-kv resolve by must agree between the two templates.
  if (options.templatePair) {
    // deep43440 G2: main, build.command and the five [assets] keys
    // are pinned to their known values in BOTH tracked templates.
    // Drift comparison alone let the same wrong value land in both
    // files (a swapped entrypoint or assets directory deploys from
    // every path at once); changing one is a reviewed edit here.
    const pinned = [
      ['', 'main', '"src/index.ts"'],
      // deep49440 E3: keep_vars / compatibility_flags / crons are
      // pinned too — drift comparison alone let the same wrong
      // value (vars wiped on deploy, nodejs_compat dropped, cron
      // schedule changed) land in both templates at once.
      ['', 'keep_vars', 'true'],
      // deep127440 C3: workers_dev/preview_urls are pinned false in
      // BOTH templates — drift comparison alone let the same true
      // land in both, publicly exposing every fresh deploy on
      // workers.dev / preview URLs.
      ['', 'workers_dev', 'false'],
      ['', 'preview_urls', 'false'],
      ['', 'compatibility_flags', '["nodejs_compat"]'],
      ['triggers', 'crons', '[ "*/5 * * * *" ]'],
      ['build', 'command', '"npm run build"'],
      ['assets', 'binding', '"ASSETS"'],
      ['assets', 'directory', '"./dist"'],
      ['assets', 'html_handling', '"none"'],
      ['assets', 'not_found_handling', '"single-page-application"'],
      ['assets', 'run_worker_first', 'true'],
    ];
    for (const [cfg, label] of [[template, 'wrangler.kv.toml'], [local, localLabel]]) {
      for (const [section, key, expected] of pinned) {
        const actual = cfg.get(section)?.[0]?.[key];
        if (actual !== expected) {
          problems.push(
            `${label}: ${section ? `[${section}] ` : ''}${key} must be ${expected}, found ${actual ?? '(missing)'}`);
        }
      }
    }
    const templateName = template.get('')?.[0]?.name;
    const otherName = local.get('')?.[0]?.name;
    if (templateName !== otherName) {
      problems.push(
        `${localLabel} drift: name is ${otherName ?? '(missing)'} but wrangler.kv.toml has ${templateName ?? '(missing)'}`
      );
    }
    // deep31440: R2 bucket_name is template identity the same way
    // database_name is; drift splits attachment storage by path.
    const bucketNames = (cfg) => (cfg.get('r2_buckets') || [])
      .map((b) => `${unquote(b.binding)}=${unquote(b.bucket_name)}`).sort();
    if (JSON.stringify(bucketNames(template)) !== JSON.stringify(bucketNames(local))) {
      problems.push(
        `${localLabel} drift: [[r2_buckets]] bucket_name is ${bucketNames(local).join(',') || '(missing)'} ` +
          `but wrangler.kv.toml has ${bucketNames(template).join(',') || '(missing)'}`
      );
    }
    const dbNames = (cfg) => (cfg.get('d1_databases') || []).map((b) => unquote(b.database_name)).sort();
    if (JSON.stringify(dbNames(template)) !== JSON.stringify(dbNames(local))) {
      problems.push(
        `${localLabel} drift: [[d1_databases]] database_name is ${dbNames(local).join(',') || '(missing)'} ` +
          `but wrangler.kv.toml has ${dbNames(template).join(',') || '(missing)'}`
      );
    }
    for (const [cfg, label] of [[template, 'wrangler.kv.toml'], [local, localLabel]]) {
      for (const block of cfg.get('d1_databases') || []) {
        for (const key of ['database_id', 'preview_database_id']) {
          if (block[key] !== undefined) {
            problems.push(`${label}: tracked template must not pin ${key} — pin IDs only in the local wrangler.my.toml`);
          }
        }
      }
      for (const block of cfg.get('kv_namespaces') || []) {
        for (const key of ['id', 'preview_id']) {
          if (block[key] !== undefined) {
            problems.push(`${label}: tracked template must not pin kv_namespaces ${key} — pin IDs only in the local wrangler.my.toml`);
          }
        }
      }
      for (const block of cfg.get('r2_buckets') || []) {
        if (block.preview_bucket_name !== undefined) {
          problems.push(`${label}: tracked template must not pin preview_bucket_name — pin IDs only in the local wrangler.my.toml`);
        }
      }
      // deep127440 C3: a pinned zone_id in a tracked template
      // routes every fresh deploy into that instance's zone, like
      // a pinned database/KV id.
      for (const block of cfg.get('routes') || []) {
        if (block.zone_id !== undefined) {
          problems.push(`${label}: tracked template must not pin routes zone_id — pin IDs only in the local wrangler.my.toml`);
        }
      }
    }
  }
  // Pinned IDs (local copy only): name-only resolution is a
  // first-deploy bootstrap, not a steady state. A missing or
  // placeholder database_id / KV id in wrangler.my.toml means
  // deploy:local resolves by name and can attach to production data
  // from a second instance, or provision an empty namespace on rename.
  if (options.requirePinnedIds) {
    const isPlaceholderId = (value) => {
      const id = unquote(value).trim();
      return !id || /\s/.test(id) || /replace|placeholder|your[_-]|xxx/i.test(id) || id.includes('替换');
    };
    // deep43440 G4: pinned IDs must also have the real shape — a
    // D1 database_id is a UUID, a KV namespace id is 32 hex. A
    // well-formed-looking wrong value (another resource's id, a
    // truncated paste) otherwise deploys against nothing/wrong data.
    const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
    const HEX32_RE = /^[0-9a-fA-F]{32}$/;
    for (const block of local.get('d1_databases') || []) {
      if (block.preview_database_id !== undefined && isPlaceholderId(block.preview_database_id)) {
        problems.push(
          `${localLabel}: [[d1_databases]] ${unquote(block.binding) || 'DB'} preview_database_id is a placeholder ` +
            '— pin the real preview database ID or remove the line'
        );
      }
      if (isPlaceholderId(block.database_id)) {
        problems.push(
          `${localLabel}: [[d1_databases]] ${unquote(block.binding) || 'DB'} has no pinned database_id ` +
            '(missing or placeholder) — pin the existing database ID; name-only resolution can attach to the production database'
        );
      } else if (!UUID_RE.test(unquote(block.database_id).trim())) {
        problems.push(
          `${localLabel}: [[d1_databases]] ${unquote(block.binding) || 'DB'} database_id is not a UUID — pin the existing database ID verbatim`);
      }
      if (block.preview_database_id !== undefined
        && !isPlaceholderId(block.preview_database_id)
        && !UUID_RE.test(unquote(block.preview_database_id).trim())) {
        problems.push(
          `${localLabel}: [[d1_databases]] ${unquote(block.binding) || 'DB'} preview_database_id is not a UUID`);
      }
    }
    for (const block of local.get('kv_namespaces') || []) {
      // deep5040: a placeholder preview_id silently points preview
      // deploys at a nonexistent/wrong namespace, like
      // preview_database_id above.
      if (block.preview_id !== undefined && isPlaceholderId(block.preview_id)) {
        problems.push(
          `${localLabel}: [[kv_namespaces]] ${unquote(block.binding) || 'ATTACHMENTS_KV'} preview_id is a placeholder ` +
            '— pin the real preview namespace ID or remove the line'
        );
      }
      if (isPlaceholderId(block.id)) {
        problems.push(
          `${localLabel}: [[kv_namespaces]] ${unquote(block.binding) || 'ATTACHMENTS_KV'} has no pinned id ` +
            '(missing or placeholder) — pin the existing namespace ID; name-only resolution provisions an empty namespace on rename'
        );
      } else if (!HEX32_RE.test(unquote(block.id).trim())) {
        problems.push(
          `${localLabel}: [[kv_namespaces]] ${unquote(block.binding) || 'ATTACHMENTS_KV'} id is not a 32-hex KV namespace id — pin the existing namespace ID verbatim`);
      }
      if (block.preview_id !== undefined
        && !isPlaceholderId(block.preview_id)
        && !HEX32_RE.test(unquote(block.preview_id).trim())) {
        problems.push(
          `${localLabel}: [[kv_namespaces]] ${unquote(block.binding) || 'ATTACHMENTS_KV'} preview_id is not a 32-hex KV namespace id`);
      }
    }
    for (const block of local.get('r2_buckets') || []) {
      // deep5040: placeholder preview_bucket_name, same rule.
      if (block.preview_bucket_name !== undefined && isPlaceholderId(block.preview_bucket_name)) {
        problems.push(
          `${localLabel}: [[r2_buckets]] ${unquote(block.binding) || 'ATTACHMENTS'} preview_bucket_name is a placeholder ` +
            '— pin the real preview bucket name or remove the line'
        );
      }
      if (!unquote(block.bucket_name).trim()) {
        problems.push(`${localLabel}: [[r2_buckets]] ${unquote(block.binding) || 'ATTACHMENTS'} has no bucket_name`);
      }
    }
  }
  return problems;
}

// deep3840: templatesOnly compares just the two tracked templates
// and neither requires nor reads wrangler.my.toml, so build and
// deploy:kv (Workers Builds, where no local copy exists) run the
// same [vars]/section/drift gate deploy:local always had.
function checkConfigDrift(requireLocal, templatesOnly = false) {
  const template = readFileSync(path.join(ROOT, 'wrangler.kv.toml'), 'utf8');
  let checked = 0;
  const warnings = [];
  // The two tracked templates must not drift from each other either.
  // Templates carry no pinned production IDs by design, so the pin
  // requirement applies only to the local copy below.
  const otherTemplate = readFileSync(path.join(ROOT, 'wrangler.toml'), 'utf8');
  for (const p of compareWranglerConfigs(template, otherTemplate, 'wrangler.toml', { warnings, compareRoutes: true, templatePair: true })) fail(p);
  checked += 1;
  const localContent = templatesOnly
    ? null
    : readFileIfPresent(path.join(ROOT, 'wrangler.my.toml'));
  if (localContent !== null) {
    for (const p of compareWranglerConfigs(template, localContent, 'wrangler.my.toml', {
      requirePinnedIds: true,
      compareRoutes: false,
      warnings,
    })) fail(p);
    checked += 1;
  } else if (!templatesOnly && requireLocal) {
    fail(
      'wrangler.my.toml is missing: copy wrangler.kv.toml to wrangler.my.toml, pin database_id and the KV id (or bind R2 ATTACHMENTS), then deploy with npm run deploy:local'
    );
  }
  for (const w of warnings) console.warn(`Supply-chain validation WARNING: ${w}`);
  return checked;
}

/* ---------------- main ---------------- */

// deep3600: compare realpaths on both sides — invoked through a
// symlink (or from a symlinked checkout), argv[1] and import.meta.url
// spell the same file differently and the gate silently no-oped.
const isMain = (() => {
  if (!process.argv[1]) return false;
  const self = fileURLToPath(import.meta.url);
  try {
    return realpathSync(process.argv[1]) === realpathSync(self);
  } catch {
    return path.resolve(process.argv[1]) === self;
  }
})();
// Strict argv whitelist, checked before any gate runs: no arguments
// (all checks), one known mode flag, or --domains with exactly one
// --baseline <path>. Anything else — unknown/duplicate/extra flags,
// --baseline in another mode or without a path, a flag-like baseline
// path, a bare positional — fails closed instead of being ignored
// while a narrower check than intended passes.
const SINGLE_MODES = ['--lockfile', '--lockfile-registry', '--domains', '--gitignore', '--config-drift', '--templates-only'];
let mode = 'import';
let baselinePath = null;
if (isMain) {
  const args = process.argv.slice(2);
  const [first, ...rest] = args;
  const isBaselineForm = first === '--domains' && rest.length === 2
    && rest[0] === '--baseline' && Boolean(rest[1]) && !rest[1].startsWith('-');
  if (!(args.length === 0 || (args.length === 1 && SINGLE_MODES.includes(first)) || isBaselineForm)) {
    console.error(
      'Supply-chain validation FAILED:\n'
      + '  - unknown arguments; expected no arguments, one of '
      + `${SINGLE_MODES.join('|')}, or --domains --baseline <path>`
    );
    process.exit(1);
  }
  mode = first || 'all';
  if (isBaselineForm) baselinePath = rest[1];
}
const summary = [];
if (mode === 'all' || mode === '--lockfile') summary.push(`${checkLockfile()} lockfile tarballs`);
if (mode === 'all' || mode === '--lockfile-registry') {
  summary.push(`${await checkLockfileRegistry()} registry-bound packages`);
}
if (mode === 'all' || mode === '--domains') {
  summary.push(`${checkDomains(baselinePath)} equivalent domains`);
}
if (mode === 'all' || mode === '--gitignore') summary.push(`${checkGitignore()} gitignore anchors`);
// deep31440: tracked-but-ignored check is full-run only; it must not
// enter the build path (fresh exports may have no .git at all).
if (mode === 'all') summary.push(`${checkTrackedIgnoredFiles()} tracked-but-ignored files`);
if (mode === 'all' || mode === '--config-drift' || mode === '--templates-only') {
  const templatesOnly = mode === '--templates-only';
  summary.push(
    `${checkConfigDrift(mode === '--config-drift', templatesOnly)} wrangler ${templatesOnly ? 'templates' : 'configs'}`
  );
}

if (mode !== 'import' && failures.length) {
  console.error('Supply-chain validation FAILED:');
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
if (mode !== 'import') console.log(`Supply-chain validation passed (${summary.join(', ')}).`);
