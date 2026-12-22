import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { validateLockfilePackages } from './validate-supply-chain.mjs';
import {
  assessDomainChange,
  parseEnumTypes,
  parseGlobalDomains,
  stripCSharpComments,
} from './sync-global-domains.mjs';

// deep120 group C: CI supply chain (findings 18-21).
// 18 write token and dependency-code execution must not share a job.
// 19 lockfile validation must bind tarball identity, not just host.
// 20 production deploy scripts must run the local gate first.
// 21 domain sync must reject content replacement and must not revive
//    commented-out / disabled upstream domains.

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

/* ---------------- 18: workflow job split ---------------- */

const workflow = read('.github/workflows/sync-global-domains.yml');
const stripYamlComments = (text) =>
  text
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('#'))
    .join('\n');
const syncJobStart = workflow.indexOf('\n  sync-and-validate:');
const writeJobStart = workflow.indexOf('\n  create-pull-request:');
assert.ok(syncJobStart !== -1 && writeJobStart > syncJobStart, 'both jobs must exist');
const syncJob = stripYamlComments(workflow.slice(syncJobStart, writeJobStart));
const writeJob = stripYamlComments(workflow.slice(writeJobStart));

test('18: dependency-code job is read-only and only uploads the two files', () => {
  assert.match(syncJob, /permissions:\s*\n\s+contents: read/);
  assert.doesNotMatch(syncJob, /contents: write|pull-requests: write/);
  // It is the job that executes dependency code...
  assert.match(syncJob, /npm ci --legacy-peer-deps/);
  assert.match(syncJob, /npm run test:all/);
  assert.match(syncJob, /npm run build/);
  // ...and its only hand-off is the two generated files as an artifact.
  assert.match(syncJob, /actions\/upload-artifact@[0-9a-f]{40}/);
  assert.match(syncJob, /src\/static\/global_domains\.bitwarden\.json/);
  assert.match(syncJob, /src\/static\/global_domains\.bitwarden\.meta\.json/);
  assert.doesNotMatch(syncJob, /create-pull-request@/);
});

test('18: write job runs no dependency code and re-validates the artifact', () => {
  assert.match(writeJob, /needs: sync-and-validate/);
  assert.match(writeJob, /contents: write/);
  assert.match(writeJob, /pull-requests: write/);
  // No dependency installation/execution in the write-token job.
  assert.doesNotMatch(writeJob, /setup-node/);
  assert.doesNotMatch(writeJob, /npm (ci|install|run)/);
  assert.doesNotMatch(writeJob, /test:all/);
  // It only receives the artifact, re-validates it dependency-free,
  // and opens the PR limited to the two generated files.
  assert.match(writeJob, /actions\/download-artifact@[0-9a-f]{40}/);
  assert.match(writeJob, /node scripts\/validate-supply-chain\.mjs --domains/);
  assert.match(writeJob, /peter-evans\/create-pull-request@[0-9a-f]{40}/);
  const addPaths = /add-paths: \|([\s\S]*)$/.exec(writeJob)[1].trim().split('\n').map((s) => s.trim());
  assert.deepEqual(addPaths, [
    'src/static/global_domains.bitwarden.json',
    'src/static/global_domains.bitwarden.meta.json',
  ]);
});

test('18: every action in the sync workflow is pinned to a full commit SHA', () => {
  for (const line of workflow.split('\n')) {
    const uses = /uses:\s*(\S+)/.exec(line);
    if (uses) assert.match(uses[1], /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, `unpinned action: ${line}`);
  }
});

/* ---------------- 19: lockfile tarball identity ---------------- */

const integrity = (fill) => `sha512-${Buffer.alloc(64, fill).toString('base64')}`;
const entry = (name, version, fill, extra = {}) => ({
  version,
  resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`,
  integrity: integrity(fill),
  ...extra,
});

test('19: well-formed lockfile entries pass, including scoped and nested duplicates', () => {
  const packages = {
    '': {
      name: 'root',
      version: '1.0.0',
      dependencies: { foo: '^1.0.0', '@scope/bar': '0.4.0-beta.0', other: '^1.0.0', parent: '^1.0.0' },
    },
    'node_modules/foo': entry('foo', '1.2.3', 1, { dependencies: { baz: '^2.0.0' } }),
    'node_modules/@scope/bar': entry('@scope/bar', '0.4.0-beta.0', 2),
    'node_modules/foo/node_modules/baz': entry('baz', '2.0.0', 3),
    // Same identity nested elsewhere legitimately shares integrity.
    'node_modules/other': entry('other', '1.0.0', 4, { dependencies: { foo: '^1.0.0' } }),
    'node_modules/other/node_modules/foo': entry('foo', '1.2.3', 1),
    // Bundled only where the parent declares it (deep240: undeclared
    // inBundle and link entries are refused; see deep240-ci.test.mjs).
    'node_modules/parent': entry('parent', '1.0.0', 5, {
      dependencies: { bundled: '^1.0.0' },
      bundleDependencies: ['bundled'],
    }),
    'node_modules/parent/node_modules/bundled': { version: '1.0.0', inBundle: true },
  };
  assert.deepEqual(validateLockfilePackages(packages), []);
});

test('19: swapping in another package tarball (with its own integrity) fails', () => {
  const packages = {
    '': { name: 'root', version: '1.0.0', dependencies: { foo: '^1.0.0' } },
    'node_modules/foo': {
      version: '1.2.3',
      // Genuine registry tarball + genuine integrity, wrong package.
      resolved: 'https://registry.npmjs.org/evil/-/evil-1.2.3.tgz',
      integrity: integrity(9),
    },
  };
  const problems = validateLockfilePackages(packages);
  assert.ok(problems.some((p) => p.includes('identity mismatch')), problems.join('\n'));
});

test('19: wrong version, alias name, and shared integrity all fail', () => {
  const wrongVersion = validateLockfilePackages({
    '': { name: 'root', version: '1.0.0', dependencies: { foo: '^1.0.0' } },
    'node_modules/foo': {
      version: '1.2.3',
      resolved: 'https://registry.npmjs.org/foo/-/foo-9.9.9.tgz',
      integrity: integrity(1),
    },
  });
  assert.ok(wrongVersion.some((p) => p.includes('identity mismatch')));

  const alias = validateLockfilePackages({
    '': { name: 'root', version: '1.0.0', dependencies: { foo: '^1.0.0' } },
    'node_modules/foo': entry('evil', '1.2.3', 1, { name: 'evil' }),
  });
  assert.ok(alias.some((p) => p.includes('identity mismatch') || p.includes('alias')));

  const shared = validateLockfilePackages({
    '': { name: 'root', version: '1.0.0', dependencies: { foo: '^1.0.0', bar: '^1.0.0' } },
    'node_modules/foo': entry('foo', '1.2.3', 5),
    'node_modules/bar': entry('bar', '1.2.3', 5), // same integrity bytes
  });
  assert.ok(shared.some((p) => p.includes('shares its integrity')));
});

test('19: malformed integrity, foreign host, and query strings fail', () => {
  for (const bad of [
    { ...entry('foo', '1.2.3', 1), integrity: 'sha512-aGVsbG8=' }, // decodes to 5 bytes
    { ...entry('foo', '1.2.3', 1), integrity: undefined },
    { ...entry('foo', '1.2.3', 1), integrity: `sha1-${Buffer.alloc(20, 1).toString('base64')}` },
    { ...entry('foo', '1.2.3', 1), resolved: 'https://evil.example/foo/-/foo-1.2.3.tgz' },
    { ...entry('foo', '1.2.3', 1), resolved: 'https://registry.npmjs.org/foo/-/foo-1.2.3.tgz?x=1' },
    { ...entry('foo', '1.2.3', 1), version: 'latest' },
  ]) {
    assert.ok(
      validateLockfilePackages({
        '': { name: 'root', version: '1.0.0', dependencies: { foo: '>=0.0.0' } },
        'node_modules/foo': bad,
      }).length > 0,
      `expected failure for ${JSON.stringify(bad)}`
    );
  }
});

test('19: the committed package-lock.json passes identity validation', () => {
  const lock = JSON.parse(read('package-lock.json'));
  const pkg = JSON.parse(read('package.json'));
  const overrides = Object.fromEntries(
    Object.entries(pkg.overrides || {}).filter(([, spec]) => typeof spec === 'string')
  );
  assert.deepEqual(validateLockfilePackages(lock.packages, overrides), []);
});

/* ---------------- 20: deploy gate ---------------- */

test('20: every deploy script runs supply-chain + tsc + tests before deploying', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts.deploy, 'npm run deploy:kv');
  const gateSteps = [
    'node scripts/validate-supply-chain.mjs --lockfile',
    'node scripts/validate-supply-chain.mjs --domains',
    'npx --no-install tsc --noEmit',
    'npx --no-install tsc --noEmit -p webapp/tsconfig.json',
    'npm run test:all',
  ];
  for (const name of ['deploy:kv', 'deploy:local', 'deploy:demo']) {
    const script = pkg.scripts[name];
    assert.ok(script, `${name} missing`);
    let cursor = -1;
    for (const step of gateSteps) {
      const at = script.indexOf(step);
      assert.ok(at > cursor, `${name}: gate step missing or out of order: ${step}`);
      cursor = at;
    }
    // The actual deploy action comes after the whole gate, chained
    // with && so a gate failure aborts the deploy.
    const deployAt = Math.max(
      script.indexOf('ensure-kv.cjs'),
      script.indexOf('build:demo'),
      script.indexOf('worker.cjs deploy')
    );
    assert.ok(deployAt > cursor, `${name}: deploy action must follow the gate`);
    assert.ok(script.slice(0, deployAt).includes('&&'), `${name}: gate must be &&-chained`);
  }
});

/* ---------------- 21: comment revival + content replacement ---------------- */

const enumTypes = () =>
  parseEnumTypes(`
    enum GlobalEquivalentDomainsType
    {
        Google = 0,
        Apple = 1,
        // Ghost = 9,
        /* Phantom = 10, */
    }`);

test('21: commented-out domains, rules, and enum values are not revived', () => {
  const types = enumTypes();
  assert.deepEqual([...types.keys()], ['Google', 'Apple']);
  const rules = parseGlobalDomains(
    `
    GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> {
        "google.com",
        // "evil-line.example",
        /* "evil-block.example", */
        "gmail.com"
    });
    // GlobalDomains.Add(GlobalEquivalentDomainsType.Apple, new List<string> { "apple.com", "evil2.example" });
    /*
    GlobalDomains.Add(GlobalEquivalentDomainsType.Apple, new List<string> { "apple.com", "evil3.example" });
    */
    GlobalDomains.Add(GlobalEquivalentDomainsType.Apple, new List<string> { "apple.com", "icloud.com" });
    `,
    types
  );
  assert.deepEqual(rules, [
    { type: 0, domains: ['google.com', 'gmail.com'], excluded: false },
    { type: 1, domains: ['apple.com', 'icloud.com'], excluded: false },
  ]);
});

test('21: #if false blocks are dropped, #else branch is kept', () => {
  const rules = parseGlobalDomains(
    `
    #if false
    GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", "evil.example" });
    #else
    GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", "gmail.com" });
    #endif
    GlobalDomains.Add(GlobalEquivalentDomainsType.Apple, new List<string> { "apple.com", "icloud.com" });
    `,
    enumTypes()
  );
  assert.deepEqual(rules[0].domains, ['google.com', 'gmail.com']);
});

test('21: comment markers inside string literals do not eat code', () => {
  const stripped = stripCSharpComments(
    'var u = "https://example.com"; var v = @"C:\\x//y"; // real comment\nvar w = 1;'
  );
  assert.ok(stripped.includes('https://example.com'));
  assert.match(stripped, /var w = 1;/);
  assert.doesNotMatch(stripped, /real comment/);
});

test('21: non-literal entries and partial parses fail closed', () => {
  const types = enumTypes();
  assert.throws(
    () =>
      parseGlobalDomains(
        'GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", SomeConstant });',
        types
      ),
    /non-literal/
  );
  // Upstream syntax change (collection expression): one Add call does
  // not parse, so the whole sync refuses instead of going partial.
  assert.throws(
    () =>
      parseGlobalDomains(
        `
        GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", "gmail.com" });
        GlobalDomains.Add(GlobalEquivalentDomainsType.Apple, ["apple.com", "icloud.com"]);
        `,
        types
      ),
    /refusing a partial sync/
  );
  assert.throws(
    () =>
      parseGlobalDomains(
        `
        GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", "gmail.com" });
        GlobalDomains.Add(GlobalEquivalentDomainsType.Google, new List<string> { "google.com", "youtube.com" });
        `,
        types
      ),
    /more than once/
  );
});

const baseRules = () =>
  Array.from({ length: 10 }, (_, t) => ({
    type: t,
    domains: Array.from({ length: 20 }, (_, i) => `d${t}-${i}.example.com`),
    excluded: false,
  }));
const clone = (rules) => JSON.parse(JSON.stringify(rules));

test('21: small legitimate additions pass the content assessment', () => {
  const next = clone(baseRules());
  next[0].domains.push('new1.example.com', 'new2.example.com');
  assert.deepEqual(assessDomainChange(baseRules(), next).problems, []);
  assert.deepEqual(assessDomainChange(baseRules(), baseRules()).problems, []);
  assert.deepEqual(assessDomainChange(null, next).problems, []);
});

test('21: same-count content replacement is blocked', () => {
  const next = clone(baseRules());
  // Swap 4 domains for 4 attacker domains: every count stays identical.
  next[0].domains.splice(0, 4, 'evil1.example.com', 'evil2.example.com', 'evil3.example.com', 'evil4.example.com');
  const { problems, added, removed } = assessDomainChange(baseRules(), next);
  assert.equal(added.length, 4);
  assert.equal(removed.length, 4);
  assert.ok(problems.length > 0, 'same-count swap must be blocked');
});

test('21: moved domains, excluded flips, and mass changes are blocked', () => {
  const moved = clone(baseRules());
  moved[1].domains.push(moved[0].domains.pop());
  assert.ok(assessDomainChange(baseRules(), moved).problems.some((p) => p.includes('moved')));

  const flipped = clone(baseRules());
  flipped[0].excluded = true;
  assert.ok(assessDomainChange(baseRules(), flipped).problems.some((p) => p.includes('excluded')));

  const massAdd = clone(baseRules());
  for (let i = 0; i < 30; i += 1) massAdd[0].domains.push(`mass${i}.example.com`);
  assert.ok(assessDomainChange(baseRules(), massAdd).problems.length > 0);

  const massRemove = clone(baseRules());
  massRemove.splice(0, 3);
  assert.ok(assessDomainChange(baseRules(), massRemove).problems.length > 0);
});

test('21: committed rules assess clean against themselves', () => {
  const committed = JSON.parse(read('src/static/global_domains.bitwarden.json'));
  assert.deepEqual(assessDomainChange(committed, clone(committed)).problems, []);
});
