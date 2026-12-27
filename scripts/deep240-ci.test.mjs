import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';

import {
  compareWranglerConfigs,
  satisfiesRange,
  validateDomainSync,
  validateLockfilePackages,
  validateLockfileRoot,
} from './validate-supply-chain.mjs';

// deep240 shard A: CI / supply chain + config scripts.
// 1  domain-sync artifact must be sealed before dependency code runs,
//    and the write job must re-check content caps + resolvedSha
//    against its own HEAD baseline (not just structure).
// 10 deploy/build gates: supply-chain validation, then npm ci, then
//    both tsc passes and the full test suite, all before build/deploy.
// 11 lockfile validation binds the dependency graph: graph-outside
//    packages, link entries, undeclared inBundle and file:/git:/npm:
//    specifiers are refused; versions must satisfy declared ranges.
// 14 ensure-kv: R2-only configs must not recreate a deleted KV
//    namespace; pin failures throw instead of silently succeeding.
// 15 wrangler.my.toml drift detection (script side).

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8');

/* ---------------- 1: artifact sealing + write-job baseline ---------------- */

const workflow = read('.github/workflows/sync-global-domains.yml');
const stripYamlComments = (text) =>
  text
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('#'))
    .join('\n');
const syncJob = stripYamlComments(
  workflow.slice(workflow.indexOf('\n  sync-and-validate:'), workflow.indexOf('\n  create-pull-request:'))
);
const writeJob = stripYamlComments(workflow.slice(workflow.indexOf('\n  create-pull-request:')));

test('1: artifact is uploaded before any dependency code executes', () => {
  const uploadAt = syncJob.indexOf('actions/upload-artifact@');
  assert.ok(uploadAt !== -1, 'upload step exists');
  for (const depStep of ['npm ci', 'npm run test:all', 'npm run build']) {
    const at = syncJob.indexOf(depStep);
    assert.ok(at > uploadAt, `${depStep} must run after the artifact upload`);
  }
  // Baseline captured before the sync overwrites the committed rules,
  // and the synced files validated against it before upload.
  const baselineAt = syncJob.indexOf('git show HEAD:src/static/global_domains.bitwarden.json');
  const syncAt = syncJob.indexOf('node scripts/sync-global-domains.mjs'); // direct, no npm scripts pre-validation
  const validateAt = syncJob.indexOf('--domains --baseline');
  assert.ok(baselineAt !== -1 && baselineAt < syncAt, 'baseline captured before sync');
  assert.ok(validateAt > syncAt && validateAt < uploadAt, 'baseline validation before upload');
  // Gate integrity: files re-checksummed after tests/build.
  assert.match(syncJob, /sha256sum --check/);
});

test('1: write job re-validates against its own HEAD baseline', () => {
  assert.match(writeJob, /git show HEAD:src\/static\/global_domains\.bitwarden\.json/);
  assert.match(writeJob, /node scripts\/validate-supply-chain\.mjs --domains --baseline/);
  assert.doesNotMatch(writeJob, /npm (ci|install|run)/);
});

const baseRules = () =>
  Array.from({ length: 10 }, (_, t) => ({
    type: t,
    domains: Array.from({ length: 20 }, (_, i) => `d${t}x${i}.com`), // registrable, not subdomains
    excluded: false,
  }));
const clone = (value) => JSON.parse(JSON.stringify(value));
const SHA = 'a'.repeat(40);
const metaFor = (rules, extra = {}) => ({
  source: 'https://github.com/bitwarden/server',
  ref: 'main',
  resolvedSha: SHA,
  rulesCount: rules.length,
  domainsCount: rules.reduce((sum, r) => sum + r.domains.length, 0),
  sourceFiles: [
    'src/Core/Enums/GlobalEquivalentDomainsType.cs',
    'src/Core/Utilities/StaticStore.cs',
  ],
  sourceUrls: [
    `https://raw.githubusercontent.com/bitwarden/server/${SHA}/src/Core/Enums/GlobalEquivalentDomainsType.cs`,
    `https://raw.githubusercontent.com/bitwarden/server/${SHA}/src/Core/Utilities/StaticStore.cs`,
  ],
  ...extra,
});

test('1: baseline validation accepts a small genuine sync', () => {
  const next = clone(baseRules());
  next[0].domains.push('new1.com');
  assert.deepEqual(validateDomainSync(next, metaFor(next), baseRules()), []);
});

test('1: baseline validation rejects same-count artifact tampering', () => {
  const next = clone(baseRules());
  next[0].domains.splice(0, 4, 'evil1.com', 'evil2.com', 'evil3.com', 'evil4.com');
  const problems = validateDomainSync(next, metaFor(next), baseRules());
  assert.ok(problems.some((p) => p.includes('baseline')), problems.join('\n'));
  // Structurally the tampered file is perfectly sane — that was the hole.
  assert.deepEqual(validateDomainSync(next, metaFor(next)), []);
});

test('1: baseline validation forces resolvedSha and SHA-pinned source URLs', () => {
  const rules = baseRules();
  const noSha = metaFor(rules);
  delete noSha.resolvedSha;
  assert.ok(
    validateDomainSync(rules, noSha, baseRules()).some((p) => p.includes('resolvedSha is mandatory'))
  );
  const branchUrls = metaFor(rules, {
    sourceUrls: [
      'https://raw.githubusercontent.com/bitwarden/server/main/src/Core/Enums/GlobalEquivalentDomainsType.cs',
      'https://raw.githubusercontent.com/bitwarden/server/main/src/Core/Utilities/StaticStore.cs',
    ],
  });
  assert.ok(
    validateDomainSync(rules, branchUrls, baseRules()).some((p) => p.includes('pinned to resolvedSha'))
  );
  const wrongFiles = metaFor(rules, { sourceFiles: ['src/Core/Utilities/StaticStore.cs'] });
  assert.ok(
    validateDomainSync(rules, wrongFiles, baseRules()).some((p) => p.includes('sourceFiles'))
  );
  // Without a baseline the committed pre-resolvedSha meta still
  // passes, with sourceUrls at the recorded ref.
  noSha.sourceUrls = noSha.sourceUrls.map((url) => url.replace(SHA, 'main'));
  assert.deepEqual(validateDomainSync(rules, noSha), []);
});

/* ---------------- 10: deploy gate order ---------------- */

test('10: deploy/build stay fast; full gates live in CI', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts['build:ci'], 'npm run build');
  assert.equal(pkg.scripts.deploy, 'npm run deploy:kv');
  for (const name of ['deploy:kv', 'deploy:local', 'deploy:demo']) {
    const script = pkg.scripts[name];
    assert.ok(script.indexOf('--lockfile') !== -1, name);
    assert.ok(!/test:all|tsc|lockfile-registry|npm ci/.test(script), name);
    assert.ok(!script.includes('||'), name);
  }
  assert.ok(pkg.scripts['deploy:local'].indexOf('--config-drift') <
    pkg.scripts['deploy:local'].indexOf('ensure-kv.cjs'));
  const ci = read('.github/workflows/security-extra.yml');
  assert.match(ci, /--lockfile-registry/);
  assert.match(ci, /npm run test:all/);
});

/* ---------------- 11: lockfile dependency-graph binding ---------------- */

const integrity = (fill) => `sha512-${Buffer.alloc(64, fill).toString('base64')}`;
const entry = (name, version, fill, extra = {}) => ({
  version,
  resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`,
  integrity: integrity(fill),
  ...extra,
});
const rootWith = (dependencies, extra = {}) => ({
  name: 'root',
  version: '1.0.0',
  dependencies,
  ...extra,
});

test('11: graph-outside packages are refused even with genuine tarballs', () => {
  const problems = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0' }),
    'node_modules/foo': entry('foo', '1.2.3', 1),
    // Genuine tarball + integrity, but nothing declares it: npm ci
    // would install it anyway.
    'node_modules/evil': entry('evil', '6.6.6', 2),
  });
  assert.ok(problems.some((p) => p.includes('outside the dependency graph')), problems.join('\n'));
});

test('11: link entries and local-code specifiers are refused', () => {
  const linked = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0' }),
    'node_modules/foo': { version: '1.0.0', link: true, resolved: 'packages/foo' },
  });
  assert.ok(linked.some((p) => p.includes('link entry')), linked.join('\n'));

  for (const spec of ['file:../evil', 'link:../evil', 'git+https://example.com/x.git', 'npm:evil@1.0.0', 'https://example.com/x.tgz', 'latest', 'workspace:*']) {
    const problems = validateLockfilePackages({
      '': rootWith({ foo: spec }),
      'node_modules/foo': entry('foo', '1.2.3', 1),
    });
    assert.ok(
      problems.some((p) => p.includes('not a plain semver range')),
      `${spec}: ${problems.join('\n')}`
    );
  }
  // Same for a transitive specifier.
  const transitive = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0' }),
    'node_modules/foo': entry('foo', '1.2.3', 1, { dependencies: { bar: 'file:../bar' } }),
    'node_modules/bar': entry('bar', '1.0.0', 2),
  });
  assert.ok(transitive.some((p) => p.includes('not a plain semver range')));
});

test('11: inBundle only where the parent declares it', () => {
  const undeclared = validateLockfilePackages({
    '': rootWith({ parent: '^1.0.0' }),
    'node_modules/parent': entry('parent', '1.0.0', 1, { dependencies: { bundled: '^1.0.0' } }),
    'node_modules/parent/node_modules/bundled': { version: '1.0.0', inBundle: true },
  });
  assert.ok(undeclared.some((p) => p.includes('does not declare it')), undeclared.join('\n'));

  const declaredButMissing = validateLockfilePackages({
    '': rootWith({ parent: '^1.0.0' }),
    'node_modules/parent': entry('parent', '1.0.0', 1, { bundleDependencies: ['bundled'] }),
  });
  assert.ok(declaredButMissing.some((p) => p.includes('not an inBundle entry')));

  const declared = validateLockfilePackages({
    '': rootWith({ parent: '^1.0.0' }),
    'node_modules/parent': entry('parent', '1.0.0', 1, {
      dependencies: { bundled: '^1.0.0' },
      bundleDependencies: ['bundled'],
    }),
    'node_modules/parent/node_modules/bundled': { version: '1.0.0', inBundle: true },
  });
  assert.deepEqual(declared, []);
});

test('11: installed versions must satisfy declared ranges (overrides bind instead)', () => {
  const outOfRange = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0' }),
    'node_modules/foo': entry('foo', '2.0.0', 1),
  });
  assert.ok(outOfRange.some((p) => p.includes('does not satisfy')), outOfRange.join('\n'));

  const missing = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0' }),
  });
  assert.ok(missing.some((p) => p.includes('no lockfile entry')));

  // package.json overrides replace the parent-declared range.
  const overridden = validateLockfilePackages(
    {
      '': rootWith({ foo: '^1.0.0' }),
      'node_modules/foo': entry('foo', '2.0.0', 1),
    },
    { foo: '2.0.0' }
  );
  assert.deepEqual(overridden, []);

  // Hoisted resolution: a transitive dep satisfied from the root
  // node_modules is reachable; a nested copy shadows it.
  const hoisted = validateLockfilePackages({
    '': rootWith({ foo: '^1.0.0', bar: '^2.0.0' }),
    'node_modules/foo': entry('foo', '1.0.0', 1, { dependencies: { bar: '^2.0.0' } }),
    'node_modules/bar': entry('bar', '2.1.0', 2),
  });
  assert.deepEqual(hoisted, []);
});

test('11: lockfile root is bound to package.json', () => {
  const pkg = { name: 'root', version: '1.0.0', dependencies: { foo: '^1.0.0' }, devDependencies: {} };
  assert.deepEqual(validateLockfileRoot(rootWith({ foo: '^1.0.0' }), pkg), []);
  const extraDep = validateLockfileRoot(rootWith({ foo: '^1.0.0', evil: '^6.0.0' }), pkg);
  assert.ok(extraDep.some((p) => p.includes('do not match package.json')));
  const workspaces = validateLockfileRoot(rootWith({ foo: '^1.0.0' }), { ...pkg, workspaces: ['packages/*'] });
  assert.ok(workspaces.some((p) => p.includes('workspaces')));
});

test('11: semver range shapes used by real lockfiles', () => {
  const cases = [
    ['1.2.3', '^1.0.0', true],
    ['2.0.0', '^1.0.0', false],
    ['0.2.9', '^0.2.3', true],
    ['0.3.0', '^0.2.3', false],
    ['0.0.3', '^0.0.3', true],
    ['0.0.4', '^0.0.3', false],
    ['1.2.9', '~1.2.3', true],
    ['1.3.0', '~1.2.3', false],
    ['1.5.0', '>=1.2.3 <2.0.0', true],
    ['2.0.0', '>=1.2.3 <2.0.0', false],
    ['1.5.0', '1.x', true],
    ['0.30.0', '0.x >= 0.26.0', true],
    ['1.0.0-alpha.1', '^1.0.0-alpha.0', true],
    ['1.0.0-alpha.1', '^1.0.0', false],
    ['3.0.0', '^1.0.0 || ^3.0.0', true],
    ['1.5.0', '1.2.3 - 2.3.4', true],
    ['1.2.3', 'file:../x', null],
    ['1.2.3', 'latest', null],
  ];
  for (const [version, spec, expected] of cases) {
    assert.equal(satisfiesRange(version, spec), expected, `${version} vs ${spec}`);
  }
});

test('11: committed lockfile passes graph binding', () => {
  const lock = JSON.parse(read('package-lock.json'));
  const pkg = JSON.parse(read('package.json'));
  const overrides = Object.fromEntries(
    Object.entries(pkg.overrides || {}).filter(([, spec]) => typeof spec === 'string')
  );
  assert.deepEqual(validateLockfilePackages(lock.packages, overrides), []);
  assert.deepEqual(validateLockfileRoot(lock.packages[''], pkg), []);
});

/* ---------------- 14: ensure-kv R2-only + pin verification ---------------- */

function makeFakeFs(getConfig, setConfig, persist = true) {
  // ensure-kv is fd-based now (openSync/readSync/write via tmp fd +
  // rename); model config + tmp contents in memory.
  let tmpContent = '';
  const fds = new Map();
  let nextFd = 10;
  const contentOf = (fd) => (fds.get(fd)?.isTmp ? tmpContent : getConfig());
  return {
    readFileSync: () => getConfig(),
    writeFileSync: (target, value) => {
      if (typeof target === 'number') {
        if (persist) tmpContent = value;
      } else if (persist) setConfig(value);
    },
    openSync: (file) => {
      const fd = nextFd++;
      fds.set(fd, { isTmp: String(file).includes('.tmp-') });
      return fd;
    },
    closeSync: () => {},
    fstatSync: (fd) => ({
      size: Buffer.byteLength(contentOf(fd)), nlink: 1, mode: 0o100644,
    }),
    readSync: (fd, buffer, offset, length, position) => {
      const bytes = Buffer.from(contentOf(fd));
      const chunk = bytes.subarray(position, position + length);
      chunk.copy(buffer, offset);
      return chunk.length;
    },
    fchmodSync: () => {},
    fsyncSync: () => {},
    unlinkSync: () => { tmpContent = ''; },
    renameSync: () => { if (persist) setConfig(tmpContent); },
  };
}

function runEnsureKv(initialConfig, wranglerImpl) {
  const calls = [];
  let config = initialConfig;
  const logs = [];
  const modules = {
    'node:buffer': { Buffer },
    'node:path': path,
    'node:fs': makeFakeFs(() => config, (value) => { config = value; }),
    'node:child_process': {
      execFileSync(file, args, options) {
        calls.push({ file, args, options });
        return wranglerImpl(args);
      },
    },
  };
  const run = () =>
    vm.runInNewContext(read('scripts/ensure-kv.cjs'), {
      require: (name) => {
        assert.ok(name in modules, name);
        return modules[name];
      },
      __dirname: path.resolve('scripts'),
      process: { execPath: process.execPath, argv: [], env: {}, pid: 1234 },
      console: { log: (...a) => logs.push(a.join(' ')), warn: (...a) => logs.push(a.join(' ')) },
    });
  return { run, calls, logs, config: () => config };
}
const ID = 'a'.repeat(32);
// list (empty) -> create -> list again: create output is not
// trusted, the titled namespace is re-resolved from a fresh list.
const makeListEmptyThenCreate = () => {
  let created = false;
  return (args) => {
    if (args.at(-1) === 'list') {
      return created ? JSON.stringify([{ title: 'bitkey', id: ID }]) : '[]';
    }
    created = true;
    return `id = "${ID}"`;
  };
};
const listEmptyThenCreate = makeListEmptyThenCreate();

test('14: R2-only config does not recreate a KV namespace', () => {
  const config = [
    'name = "bitkey"',
    '[[r2_buckets]]',
    'binding = "ATTACHMENTS"',
    'bucket_name = "bitkey-attachments"',
    '',
  ].join('\n');
  const harness = runEnsureKv(config, () => {
    throw new Error('wrangler must not be called for R2-only configs');
  });
  harness.run();
  assert.equal(harness.calls.length, 0);
  assert.equal(harness.config(), config);
  assert.ok(harness.logs.some((l) => l.includes('R2-only')));
});

test('14: config with neither KV nor R2 binding fails loudly', () => {
  const harness = runEnsureKv('name = "bitkey"\n', makeListEmptyThenCreate());
  assert.throws(() => harness.run(), /binds neither/);
  assert.equal(harness.calls.length, 0);
});

test('14: KV config still provisions and pins (flexible block shape)', () => {
  // id key order/quotes differ from the template; pinning must still
  // land inside the right block and be verified.
  const config = [
    'name = "bitkey"',
    '[[kv_namespaces]]',
    "binding = 'ATTACHMENTS_KV'",
    '',
    '[[d1_databases]]',
    'binding = "DB"',
    '',
  ].join('\n');
  const harness = runEnsureKv(config, makeListEmptyThenCreate());
  harness.run();
  assert.equal(harness.calls.length, 3); // list, create, re-list
  assert.match(harness.config(), new RegExp(`binding = 'ATTACHMENTS_KV'\\nid = "${ID}"`));
});

test('14: placeholder id and unpersisted pin throw instead of silent success', () => {
  const placeholder = runEnsureKv(
    'name = "bitkey"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\nid = "REPLACE_WITH_YOUR_EXISTING_KV_NAMESPACE_ID"\n',
    makeListEmptyThenCreate()
  );
  assert.throws(() => placeholder.run(), /not a 32-hex KV namespace id/);
  assert.equal(placeholder.calls.length, 0);

  // Write that does not persist (read-back still shows no id).
  const calls = [];
  const unpersistedWrangler = makeListEmptyThenCreate();
  let unpersistedConfig = 'name = "bitkey"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\n';
  const modules = {
    'node:buffer': { Buffer },
    'node:path': path,
    'node:fs': makeFakeFs(
      () => unpersistedConfig, (value) => { unpersistedConfig = value; }, false),
    'node:child_process': {
      execFileSync(_file, args) {
        calls.push(args);
        return unpersistedWrangler(args);
      },
    },
  };
  assert.throws(
    () =>
      vm.runInNewContext(read('scripts/ensure-kv.cjs'), {
        require: (name) => modules[name],
        __dirname: path.resolve('scripts'),
        process: { execPath: process.execPath, argv: [], env: {}, pid: 1234 },
        console: { log() {}, warn() {} },
      }),
    /did not persist/
  );

  // Already pinned: no wrangler call, no rewrite.
  const pinned = runEnsureKv(
    `name = "bitkey"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\nid = "${ID}"\n`,
    () => {
      throw new Error('wrangler must not be called when pinned');
    }
  );
  pinned.run();
  assert.equal(pinned.calls.length, 0);
});

/* ---------------- 15: wrangler.my.toml drift ---------------- */

test('15: tracked templates do not drift from each other', () => {
  assert.deepEqual(
    compareWranglerConfigs(read('wrangler.kv.toml'), read('wrangler.toml'), 'wrangler.toml'),
    []
  );
});

test('15: identity differences pass, structural drift fails', () => {
  // Template [vars] ships empty (runtime vars are Secrets); add a
  // synthetic var so key-drift has something to compare.
  const template = read('wrangler.kv.toml').replace('[vars]', '[vars]\nEXAMPLE_FLAG = "1"');
  const local = template
    .replace('name = "bitkey"', 'name = "my-vault"')
    .replace('database_name = "bitkey-db"', 'database_name = "my-db"\ndatabase_id = "1234"')
    .replace('# id = "REPLACE_WITH_YOUR_EXISTING_KV_NAMESPACE_ID"', `id = "${ID}"`)
    .replace('EXAMPLE_FLAG = "1"', 'EXAMPLE_FLAG = "0"');
  assert.deepEqual(compareWranglerConfigs(template, local), []);

  // Completing a KV->R2 switch only locally (template still KV) is
  // drift: the storage binding must be mirrored in both files
  // (deep360 group 5). Dual binding during migration is allowed.
  const r2Local = local.replace(
    `[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\nid = "${ID}"`,
    '[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "my-attachments"'
  );
  assert.ok(compareWranglerConfigs(template, r2Local).length > 0);
  // Dual KV+R2 binding is the documented migration state: allowed.
  const dualLocal = `${local}\n[[r2_buckets]]\nbinding = "ATTACHMENTS"\nbucket_name = "x"\n`;
  assert.deepEqual(compareWranglerConfigs(template, dualLocal), []);

  for (const [label, mutated] of [
    ['compatibility_date', local.replace(/compatibility_date = "[^"]+"/, 'compatibility_date = "2020-01-01"')],
    ['migration dropped', local.replace(/\[\[migrations\]\]\ntag = "v2-backup-transfer-runner"\nnew_sqlite_classes = \[ "BackupTransferRunner" \]/, '')],
    ['DO binding dropped', local.replace(/\[\[durable_objects\.bindings\]\]\nname = "BACKUP_TRANSFER_RUNNER"\nclass_name = "BackupTransferRunner"/, '')],
    ['build command', local.replace('command = "npm run build"', 'command = "true"')],
    ['new template var missing locally', local.replace(/EXAMPLE_FLAG = "0"\n/, '')],
    ['no storage bound', local.replace(/\[\[kv_namespaces\]\]\nbinding = "ATTACHMENTS_KV"\nid = "[^"]+"/, '')],
  ]) {
    const problems = compareWranglerConfigs(template, mutated);
    assert.ok(problems.length > 0, `${label} must be flagged as drift`);
  }
});

test('15: deploy:local and dev:local run the drift check first', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.ok(
    pkg.scripts['deploy:local'].indexOf('--config-drift') <
      pkg.scripts['deploy:local'].indexOf('ensure-kv.cjs'),
    'drift check before ensure-kv/deploy'
  );
  assert.match(pkg.scripts['dev:local'], /^node scripts\/validate-supply-chain\.mjs --config-drift &&/);
});
