import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync,
  rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { installDirtyDraftLinkGuard } from '../webapp/src/lib/dirty-draft-navigation';
import {
  deriveMasterKey, isKdfWorkerTerminatedError, terminateKdfWorker, warmUpKdf,
} from '../webapp/src/lib/kdf';
// @ts-expect-error plain .mjs validator, no type declarations
import { stripTomlComment } from './validate-supply-chain.mjs';

// deep122640 batch 3 (frontend E + supply chain F): E1 trusted
// popstate across a pathname change guards dirty drafts, E2 KDF
// worker terminates on lock/logout without main-thread fallback,
// F1 quote-aware TOML comment stripping, F2 supply-chain gate
// fails closed on non-ENOENT filesystem errors, F3 sensitive-stem
// document-extension matrix across .gitignore/MUST_IGNORE/vite
// deny, F4 WEBAUTHN either-or-both union wording, F5 second
// instance gets its own checkout, F6 SARIF gates honor
// suppression status.

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function defineGlobal(name: string, value: unknown): () => void {
  const old = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  return () => {
    if (old) Object.defineProperty(globalThis, name, old);
    else delete (globalThis as Record<string, unknown>)[name];
  };
}

/* ---------------- E1: trusted popstate pathname guard ---------------- */

test('E1: trusted back/forward across pathname restores dirty page, asks once', () => {
  const handlers = new Map<string, (event: never) => void>();
  const dispatched: string[] = [];
  const location = { href: 'https://vault.example.test/vault', origin: 'https://vault.example.test' };
  const fakeWindow = {
    location,
    history: {
      pushState: (_s: unknown, _t: string, url: string) => {
        location.href = new URL(url, location.href).href;
      },
      replaceState: (_s: unknown, _t: string, url: string) => {
        location.href = new URL(url, location.href).href;
      },
    },
    addEventListener: (type: string, fn: (event: never) => void) => { handlers.set(type, fn); },
    removeEventListener: (type: string) => { handlers.delete(type); },
    dispatchEvent: (event: Event) => { dispatched.push(event.type); return true; },
  };
  const restores = [
    defineGlobal('window', fakeWindow),
    defineGlobal('document', {
      addEventListener: (type: string, fn: (event: never) => void) => { handlers.set(type, fn); },
      removeEventListener: (type: string) => { handlers.delete(type); },
    }),
    defineGlobal('PopStateEvent', class extends Event {}),
    defineGlobal('HashChangeEvent', class extends Event {}),
  ];
  try {
    let dirty = true;
    const discardActions: Array<() => void> = [];
    const uninstall = installDirtyDraftLinkGuard(
      () => dirty,
      (action) => { discardActions.push(action); },
    );
    const popstate = handlers.get('popstate') as (event: unknown) => void;
    const hashchange = handlers.get('hashchange') as (event: unknown) => void;

    // Trusted back across a pathname change while dirty: the dirty
    // page URL is pushed back, popstate dispatched for the router,
    // and the destination only replays after confirmation.
    location.href = 'https://vault.example.test/settings';
    popstate({ isTrusted: true });
    assert.equal(location.href, 'https://vault.example.test/vault');
    assert.deepEqual(dispatched, ['popstate']);
    assert.equal(discardActions.length, 1);
    discardActions[0]();
    assert.equal(location.href, 'https://vault.example.test/settings');

    // Declining (never running the action) stays on the dirty page.
    location.href = 'https://vault.example.test/vault';
    popstate({ isTrusted: true });
    assert.equal(location.href, 'https://vault.example.test/settings');
    assert.equal(discardActions.length, 2);
    // (action intentionally not run)

    // Synthetic popstate (router's own navigation) passes through
    // even while dirty, and re-syncs the guard's lastUrl.
    location.href = 'https://vault.example.test/generator';
    popstate({ isTrusted: false });
    assert.equal(location.href, 'https://vault.example.test/generator');
    assert.equal(discardActions.length, 2);

    // Hash-only trusted popstate is left to hashchange: popstate
    // alone must not ask, hashchange asks exactly once.
    location.href = 'https://vault.example.test/generator#/settings/account';
    popstate({ isTrusted: true });
    assert.equal(discardActions.length, 2);
    hashchange({});
    assert.equal(location.href, 'https://vault.example.test/generator');
    assert.equal(discardActions.length, 3);
    discardActions[2]();
    assert.equal(location.href, 'https://vault.example.test/generator#/settings/account');

    // Not dirty: trusted pathname popstate just syncs, no ask.
    dirty = false;
    location.href = 'https://vault.example.test/vault';
    popstate({ isTrusted: true });
    assert.equal(location.href, 'https://vault.example.test/vault');
    assert.equal(discardActions.length, 3);
    uninstall();
  } finally {
    for (const restore of restores.reverse()) restore();
  }
});

/* ---------------- E2: KDF worker termination ---------------- */

test('E2: terminateKdfWorker rejects in-flight derive, no fallback, respawns', async () => {
  class FakeWorker {
    static instances: FakeWorker[] = [];
    terminated = false;
    posted: Array<{ id: number }> = [];
    private listeners = new Map<string, Array<(event: never) => void>>();
    constructor() { FakeWorker.instances.push(this); }
    addEventListener(type: string, fn: (event: never) => void) {
      this.listeners.set(type, [...(this.listeners.get(type) || []), fn]);
    }
    postMessage(message: { id: number }) { this.posted.push(message); }
    terminate() { this.terminated = true; }
    emit(type: string, event: unknown) {
      for (const fn of this.listeners.get(type) || []) fn(event as never);
    }
  }
  const restoreWorker = defineGlobal('Worker', FakeWorker);
  const kdf = { kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 };
  try {
    // Warmup spawns a worker; termination kills it and resets the
    // warmed-up flag so a later warmUpKdf() spawns a fresh one.
    warmUpKdf();
    assert.equal(FakeWorker.instances.length, 1);
    terminateKdfWorker();
    assert.equal(FakeWorker.instances[0].terminated, true);
    warmUpKdf();
    assert.equal(FakeWorker.instances.length, 2);
    terminateKdfWorker();

    // A derive in flight at lock time rejects as terminated
    // instead of falling back to main-thread Argon2 (which would
    // resolve, slowly, with the captured password).
    const pendingDerive = deriveMasterKey('a@example.test', 'pw', kdf);
    // Let deriveMasterKey reach the worker post (salt digest first).
    for (let i = 0; i < 200 && FakeWorker.instances.length < 3; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(FakeWorker.instances.length, 3);
    terminateKdfWorker();
    await assert.rejects(pendingDerive, (error: unknown) =>
      isKdfWorkerTerminatedError(error));
    assert.equal(FakeWorker.instances[2].terminated, true);

    // The next derive respawns a worker (not marked broken) and
    // resolves from its reply.
    const nextDerive = deriveMasterKey('a@example.test', 'pw', kdf);
    for (let i = 0; i < 200 && FakeWorker.instances.length < 4; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(FakeWorker.instances.length, 4);
    const posted = FakeWorker.instances[3].posted[0];
    FakeWorker.instances[3].emit('message', {
      data: { id: posted.id, ok: true, result: new Uint8Array(32).fill(7) },
    });
    const key = await nextDerive;
    assert.equal(key.length, 32);
    assert.equal(key[0], 7);
    terminateKdfWorker();
  } finally {
    terminateKdfWorker();
    restoreWorker();
  }

  // Lock and logout both terminate the KDF worker next to the
  // vault worker.
  const app = read('webapp/src/App.tsx');
  assert.equal(app.match(/terminateKdfWorker\(\);/g)?.length, 2);
  assert.match(app, /terminateVaultWorker\(\);\s*\n\s*terminateKdfWorker\(\);/);
});

/* ---------------- F1: quote-aware TOML comments ---------------- */

test('F1: stripTomlComment keeps # inside quoted strings', () => {
  assert.equal(stripTomlComment('name = "a # b" # comment'), 'name = "a # b" ');
  assert.equal(stripTomlComment("name = 'a # b' # comment"), "name = 'a # b' ");
  assert.equal(stripTomlComment('name = "a \\" # b" # comment'), 'name = "a \\" # b" ');
  assert.equal(stripTomlComment('name = "x#y"'), 'name = "x#y"');
  assert.equal(stripTomlComment('# whole line comment'), '');
  assert.equal(stripTomlComment('name = "x" # trailing'), 'name = "x" ');
  assert.equal(stripTomlComment('crons = ["0 # 0 * * *"] # daily'), 'crons = ["0 # 0 * * *"] ');
  assert.equal(stripTomlComment('name = "unterminated # value'), 'name = "unterminated # value');
});

/* ---------------- F2: fail closed on non-ENOENT ---------------- */

test('F2: foreign/shrinkwrap/nested checks only treat ENOENT as absent', () => {
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const fn of ['rejectForeignPackageManagerFiles', 'rejectNestedManifests', 'rejectShrinkwrap']) {
    const start = validator.indexOf(`function ${fn}`);
    assert.ok(start >= 0, fn);
    const body = validator.slice(start, start + 2200);
    assert.match(body, /error\.code === 'ENOENT'/, fn);
    assert.match(body, /failing closed/, fn);
    assert.doesNotMatch(body, /catch \{ return (false|true); \}/, fn);
    assert.doesNotMatch(body, /catch \{ return; \}/, fn);
  }
});

test('F2: unreadable directory fails the nested-manifest scan closed', (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('running as root: chmod cannot make a directory unreadable');
    return;
  }
  const root = mkdtempSync(path.join(tmpdir(), 'bitkey-deep122640-'));
  const locked = path.join(root, 'locked');
  try {
    mkdirSync(path.join(root, 'scripts'), { recursive: true });
    copyFileSync(
      path.join(repoRoot, 'scripts/validate-supply-chain.mjs'),
      path.join(root, 'scripts/validate-supply-chain.mjs'));
    mkdirSync(locked, { recursive: true });
    writeFileSync(path.join(locked, 'package.json'), '{}\n');
    chmodSync(locked, 0o000);
    const run = spawnSync(
      process.execPath,
      [path.join(root, 'scripts/validate-supply-chain.mjs'), '--lockfile'],
      { cwd: root, encoding: 'utf8' });
    assert.notEqual(run.status, 0, `${run.stdout}\n${run.stderr}`);
    assert.match(`${run.stdout}\n${run.stderr}`, /nested manifest scan: could not read locked/);
  } finally {
    try { chmodSync(locked, 0o700); } catch { /* already gone */ }
    rmSync(root, { recursive: true, force: true });
  }
});

/* ---------------- F3: sensitive-stem matrix ---------------- */

test('F3: document-extension matrix ignored, source stays committable', () => {
  const stems = [
    'seed-phrase', 'mnemonic', 'private-key', 'api-key', 'master-password',
    'keystore', 'wallet', 'keypair', 'ssh-key',
    'seed_phrase', 'seedPhrase', 'private_key', 'ssh_key', 'sshkey',
  ];
  const docExts = ['pdf', 'docx', 'xlsx', 'xls', 'jsonl', 'ndjson'];
  const mustIgnore = [
    ...stems.flatMap((stem) => docExts.map((ext) => `${stem}.${ext}`)),
    'privateKey.xlsx', 'apiKey.xls', 'masterPassword.xlsx',
    'master_password.xls', 'api_key.xlsx',
    ...['yaml', 'yml', 'txt', 'toml', ...docExts].map((ext) => `service-account.${ext}`),
    'service_account.yaml', 'nested/service_account.txt',
    ...['txt', 'yaml', 'yml', 'toml', ...docExts].map((ext) => `firebase-adminsdk.${ext}`),
    'nested/firebase-adminsdk-abc123.txt',
    'wrangler.toml.old', 'wrangler.kv.toml.old', 'nested/wrangler.prod.toml.old',
    'nested/seed-phrase.pdf', 'src/keystore.ndjson',
  ];
  const mustNotIgnore = [
    'webapp/src/lib/seed-phrase-generator.ts',
    'src/services/service-account.ts',
    'scripts/firebase-adminsdk-check.ts',
    'webapp/src/lib/mnemonic.ts',
    'webapp/src/lib/ssh-key-generator.ts',
    'src/services/wallet.ts',
    'docs/guide.pdf',
  ];
  const check = (paths: string[]) => {
    const run = spawnSync(
      'git', ['check-ignore', '--no-index', '--', ...paths],
      { cwd: repoRoot, encoding: 'utf8' });
    return new Set(run.stdout.split('\n').filter(Boolean));
  };
  const ignored = check(mustIgnore);
  for (const p of mustIgnore) assert.ok(ignored.has(p), `${p} must be ignored`);
  const wronglyIgnored = check(mustNotIgnore);
  for (const p of mustNotIgnore) assert.ok(!wronglyIgnored.has(p), `${p} must stay committable`);

  // Mirrored in MUST_IGNORE anchors and the vite fs.deny list.
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const anchor of ['seed-phrase.pdf', 'wallet.xlsx', 'ssh-key.ndjson',
    'service-account.yaml', 'firebase-adminsdk.txt', 'wrangler.toml.old']) {
    assert.ok(validator.includes(`'${anchor}'`), `MUST_IGNORE anchor ${anchor}`);
  }
  const vite = read('webapp/vite.config.ts');
  for (const pattern of [
    "'**/*[Ss]eed-phrase*.{pdf,docx,xlsx,xls,jsonl,ndjson}'",
    "'**/*[Kk]eystore*.{pdf,docx,xlsx,xls,jsonl,ndjson}'",
    "'**/*[Ss]ervice-account*.{yaml,yml,txt,toml,pdf,docx,xlsx,xls,jsonl,ndjson}'",
    "'**/*[Ff]irebase-adminsdk*.{txt,yaml,yml,toml,pdf,docx,xlsx,xls,jsonl,ndjson}'",
    "'**/wrangler*.toml.old'",
  ]) {
    assert.ok(vite.includes(pattern), `vite deny ${pattern}`);
  }
});

/* ---------------- F4/F5: wording ---------------- */

test('F4: package.json WEBAUTHN descriptions say either or both, union', () => {
  const pkg = JSON.parse(read('package.json'));
  const text = JSON.stringify(pkg);
  assert.doesNotMatch(text, /not both/);
  assert.match(text, /set either this or WEBAUTHN_RP_ID, or both/);
  assert.match(text, /set either this or WEBAUTHN_ALLOWED_ORIGINS, or both/);
  assert.match(text, /union/);
});

test('F5: second instance gets its own checkout in both guides', () => {
  const en = read('Bitkey-Beginners-Guide.md');
  assert.match(en, /own separate checkout/);
  assert.match(en, /copy `wrangler\.kv\.toml` to `wrangler\.my\.toml` in that checkout/);
  assert.doesNotMatch(en, /different local filename/);
  const zh = read('Bitkey-新手部署教程.md');
  assert.match(zh, /单独一份仓库 checkout/);
  assert.match(zh, /把 `wrangler\.kv\.toml` 复制为 `wrangler\.my\.toml`/);
  assert.doesNotMatch(zh, /另起一个本地文件名/);
});

/* ---------------- F6: SARIF suppression status ---------------- */

function sarifGateScripts(): Array<{ name: string; script: string }> {
  const gates: Array<{ name: string; script: string }> = [];
  for (const file of ['.github/workflows/codeql.yml', '.github/workflows/security-extra.yml']) {
    const text = read(file);
    for (const match of text.matchAll(/python3 - <<'PY'\n([\s\S]*?)\n\s*PY\n/g)) {
      const raw = match[1];
      if (!raw.includes('suppressions')) continue;
      const lines = raw.split('\n');
      const indent = Math.min(...lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length));
      const script = lines.map((l) => l.slice(indent)).join('\n');
      const name = script.includes('sarif-results') ? 'codeql'
        : script.includes('semgrep.sarif') ? 'semgrep' : 'scorecard';
      gates.push({ name, script });
    }
  }
  return gates;
}

function runSarifGate(
  gate: { name: string; script: string },
  suppressions: unknown,
): number | null {
  const root = mkdtempSync(path.join(tmpdir(), 'bitkey-sarif-'));
  try {
    const result: Record<string, unknown> = gate.name === 'scorecard'
      ? { ruleId: 'Dangerous-Workflow', message: { text: 'x' } }
      : { ruleId: 'r1', level: 'error' };
    if (suppressions !== undefined) result.suppressions = suppressions;
    const sarif = {
      runs: [{
        tool: { driver: { name: gate.name, rules: /* deep127440 C8: gates fail closed without the expected driver name */ [{ id: gate.name === 'scorecard' ? 'Dangerous-Workflow' : 'r1',
          properties: { 'security-severity': '9.0' } }] } },
        results: [result],
      }],
    };
    if (gate.name === 'codeql') {
      mkdirSync(path.join(root, 'sarif-results'), { recursive: true });
      writeFileSync(path.join(root, 'sarif-results', 'javascript-typescript.sarif'), JSON.stringify(sarif));
    } else {
      writeFileSync(path.join(root, `${gate.name}.sarif`), JSON.stringify(sarif));
    }
    const run = spawnSync('python3', ['-'], { cwd: root, input: gate.script, encoding: 'utf8' });
    return run.status;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('F6: SARIF gates skip only standing suppressions, rejected gates again', () => {
  const gates = sarifGateScripts();
  assert.deepEqual(gates.map((g) => g.name).sort(), ['codeql', 'scorecard', 'semgrep']);
  for (const gate of gates) {
    assert.equal(runSarifGate(gate, [{ kind: 'inSource', status: 'rejected' }]), 1,
      `${gate.name}: rejected suppression must gate`);
    assert.equal(runSarifGate(gate, [{ kind: 'inSource', status: 'accepted' }]), 0,
      `${gate.name}: accepted suppression skips`);
    assert.equal(runSarifGate(gate, [{ kind: 'inSource', status: 'underReview' }]), 1,
      `${gate.name}: underReview suppression gates (whitelist: absent/accepted only)`);
    assert.equal(runSarifGate(gate, [{ kind: 'inSource' }]), 0,
      `${gate.name}: absent status defaults to accepted`);
    assert.equal(runSarifGate(gate, [
      { kind: 'inSource', status: 'rejected' },
      { kind: 'external', status: 'accepted' },
    ]), 1, `${gate.name}: a rejected suppression gates even beside an accepted one (all must stand)`);
    assert.equal(runSarifGate(gate, []), 1, `${gate.name}: no suppression gates`);
    assert.equal(runSarifGate(gate, undefined), 1, `${gate.name}: missing suppressions gates`);
  }
});

/* ---------------- docs: offline mode lists ---------------- */

test('docs: CI.md and CONTRIBUTING offline lists include --config-drift', () => {
  assert.match(read('.github/CI.md'),
    /`--lockfile`\/`--domains`\/`--gitignore`\/`--config-drift`\/`--templates-only` are offline/);
  assert.match(read('CONTRIBUTING.md'),
    /`--domains`, `--gitignore`, `--config-drift` and `--templates-only`\s*\n?are offline/);
});
