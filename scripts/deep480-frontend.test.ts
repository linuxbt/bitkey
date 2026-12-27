import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import ts from 'typescript';

// deep480 group C (frontend offline):
//  1. Snapshot MAC must not downgrade to unkeyed SHA-256: reprompt /
//     savedAt / revision stamp forgery via a rewritten IndexedDB
//     record, and pre-v2 snapshots are invalidated and re-saved.
//  2. Service worker navigation/static caching validates path and
//     Content-Type, so the shell and hashed chunks cannot be poisoned
//     by type-confused responses.
//  3. Concurrent multi-tab snapshot saves must not fork the
//     generation chain or let the older save overwrite the newer.
//  4. Settings sensitive prompts check the lock generation after
//     their async action before landing anything (relaxed auto-lock
//     must not persist after a lock).

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

// --- shared fakes: IndexedDB + localStorage ---------------------------
const idbRecords = new Map<string, any>();
function completeRequest(result: unknown) {
  const request: any = { result, onsuccess: () => {}, onerror: () => {}, onupgradeneeded: () => {}, onblocked: () => {} };
  queueMicrotask(() => request.onsuccess());
  return request;
}
const idbStore = {
  get: (key: string) => completeRequest(idbRecords.get(key)),
  put: (value: any) => completeRequest(idbRecords.set(value.cacheKey, value)),
  delete: (key: string) => completeRequest(idbRecords.delete(key)),
};
const idbDatabase = { transaction: () => ({ objectStore: () => idbStore, onerror: null, onabort: null }) };
Object.defineProperty(globalThis, 'indexedDB', {
  configurable: true,
  value: { open: () => completeRequest(idbDatabase) },
});
const localEntries = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: {
    getItem: (name: string) => localEntries.get(name) ?? null,
    setItem: (name: string, value: string) => localEntries.set(name, value),
    removeItem: (name: string) => localEntries.delete(name),
  },
});

const { loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot } =
  await import('../webapp/src/lib/vault-cache');

const SECRET = Buffer.alloc(32, 11).toString('base64');
const snapshotOf = (...ciphers: any[]): any => ({ ciphers, folders: [], sends: [] });
const gatedCipher = { id: 'c1', reprompt: 1, name: '7.encrypted' };

function v1Payload(record: any, generation: number, prevHash: string): string {
  return JSON.stringify([
    'bitkey.vault-snapshot.v1', record.cacheKey, record.revisionStamp,
    record.stampVerified === true, record.sendsEnabled === true,
    record.savedAt, generation, prevHash, record.snapshot,
  ]);
}

// --- 1. no unkeyed downgrade ------------------------------------------

test('1: forged unkeyed v1 record (reprompt cleared, re-dated, stamped) is rejected and cleared', async () => {
  await saveCachedVaultCoreSnapshot('d480-downgrade', 100, snapshotOf(gatedCipher), true, Date.now() - 29 * 86400000, SECRET);
  const genuine = structuredClone(idbRecords.get('d480-downgrade'));
  assert.equal(genuine.integrity.v, 2);
  assert.equal(genuine.integrity.keyed, true);

  // Attacker with profile access rewrites the record and recomputes
  // the old unkeyed SHA-256 correctly, at a higher generation.
  const forged = structuredClone(genuine);
  forged.snapshot.ciphers[0].reprompt = 0;
  forged.savedAt = Date.now();
  forged.revisionStamp = 999999;
  forged.stampVerified = true;
  const generation = genuine.integrity.generation + 10;
  forged.integrity = {
    v: 1, generation, prevHash: genuine.integrity.mac, keyed: false,
    mac: createHash('sha256').update(v1Payload(forged, generation, genuine.integrity.mac)).digest('hex'),
  };
  idbRecords.set('d480-downgrade', forged);
  assert.equal(await loadCachedVaultCoreSnapshot('d480-downgrade', SECRET), null);
  assert.equal(idbRecords.has('d480-downgrade'), false, 'forged record is cleared, not trusted');
});

test('1: v1 keyed records are invalidated too; the next keyed save re-creates the snapshot', async () => {
  await saveCachedVaultCoreSnapshot('d480-v1keyed', 100, snapshotOf(gatedCipher), true, Date.now(), SECRET);
  const genuine = structuredClone(idbRecords.get('d480-v1keyed'));
  const legacy = structuredClone(genuine);
  legacy.integrity = {
    v: 1, generation: genuine.integrity.generation, prevHash: '', keyed: true,
    mac: createHmac('sha256', Buffer.from(SECRET, 'base64'))
      .update(v1Payload(legacy, genuine.integrity.generation, '')).digest('hex'),
  };
  idbRecords.set('d480-v1keyed', legacy);
  assert.equal(await loadCachedVaultCoreSnapshot('d480-v1keyed', SECRET), null, 'pre-v2 snapshot must not be trusted');
  assert.equal(idbRecords.has('d480-v1keyed'), false);

  await saveCachedVaultCoreSnapshot('d480-v1keyed', 200, snapshotOf(gatedCipher), true, Date.now(), SECRET);
  const resaved = idbRecords.get('d480-v1keyed');
  assert.equal(resaved.integrity.v, 2);
  assert.ok(resaved.integrity.generation > genuine.integrity.generation, 'generation keeps moving forward past the tombstone');
  assert.equal((await loadCachedVaultCoreSnapshot('d480-v1keyed', SECRET))?.revisionStamp, 200);
});

test('1: saving without valid key material persists nothing and never overwrites a keyed record', async () => {
  await saveCachedVaultCoreSnapshot('d480-nokey', 100, snapshotOf(gatedCipher), true, Date.now());
  assert.equal(idbRecords.has('d480-nokey'), false, 'unkeyed save must not create a record');
  await saveCachedVaultCoreSnapshot('d480-nokey', 100, snapshotOf(gatedCipher), true, Date.now(), 'AAAA');
  assert.equal(idbRecords.has('d480-nokey'), false, 'too-short secret is no secret');
  await saveCachedVaultCoreSnapshot('d480-nokey', 100, snapshotOf(gatedCipher), true, Date.now(), 'not!base64!');
  assert.equal(idbRecords.has('d480-nokey'), false, 'malformed secret is no secret');

  await saveCachedVaultCoreSnapshot('d480-nokey', 100, snapshotOf(gatedCipher), true, Date.now(), SECRET);
  const genuine = structuredClone(idbRecords.get('d480-nokey'));
  await saveCachedVaultCoreSnapshot('d480-nokey', 999, snapshotOf({ id: 'evil', reprompt: 0 }), true, Date.now());
  assert.deepEqual(idbRecords.get('d480-nokey'), genuine, 'keyless save must not downgrade/overwrite the keyed record');
});

test('1: load without key material fails closed but does not wipe the keyed record', async () => {
  await saveCachedVaultCoreSnapshot('d480-loadnokey', 100, snapshotOf(gatedCipher), true, Date.now(), SECRET);
  assert.equal(await loadCachedVaultCoreSnapshot('d480-loadnokey'), null);
  assert.equal(idbRecords.has('d480-loadnokey'), true, 'a keyless caller must not clear a verifiable record');
  assert.equal((await loadCachedVaultCoreSnapshot('d480-loadnokey', SECRET))?.revisionStamp, 100);
  // Wrong key: MAC failure clears, as before.
  const wrong = Buffer.alloc(32, 99).toString('base64');
  assert.equal(await loadCachedVaultCoreSnapshot('d480-loadnokey', wrong), null);
  assert.equal(idbRecords.has('d480-loadnokey'), false);
});

test('1: tampering reprompt/savedAt/stamp on a v2 record breaks the MAC', async () => {
  await saveCachedVaultCoreSnapshot('d480-tamper', 100, snapshotOf(gatedCipher), true, Date.now() - 86400000, SECRET);
  const tampered = structuredClone(idbRecords.get('d480-tamper'));
  tampered.snapshot.ciphers[0].reprompt = 0;
  tampered.savedAt = Date.now();
  tampered.revisionStamp = 999999;
  idbRecords.set('d480-tamper', tampered);
  assert.equal(await loadCachedVaultCoreSnapshot('d480-tamper', SECRET), null);
  assert.equal(idbRecords.has('d480-tamper'), false);
  const source = read('webapp/src/lib/vault-cache.ts');
  assert.doesNotMatch(source, /keyed: false/, 'no unkeyed record form may be written');
  assert.doesNotMatch(source, /digest\('SHA-256', payload/, 'no plain-SHA-256 MAC fallback');
});

// --- 3. concurrent saves ----------------------------------------------

test('3: concurrent saves in one tab serialize into a single generation chain', async () => {
  await saveCachedVaultCoreSnapshot('d480-concurrent', 1, snapshotOf({ id: 'a' }), true, Date.now(), SECRET);
  const base = idbRecords.get('d480-concurrent').integrity.generation;
  await Promise.all([
    saveCachedVaultCoreSnapshot('d480-concurrent', 2, snapshotOf({ id: 'b' }), true, Date.now(), SECRET),
    saveCachedVaultCoreSnapshot('d480-concurrent', 3, snapshotOf({ id: 'c' }), true, Date.now(), SECRET),
    saveCachedVaultCoreSnapshot('d480-concurrent', 4, snapshotOf({ id: 'd' }), true, Date.now(), SECRET),
  ]);
  const final = idbRecords.get('d480-concurrent');
  assert.equal(final.integrity.generation, base + 3, 'each save advances the generation exactly once');
  assert.equal(final.snapshot.ciphers[0].id, 'd', 'last save wins, in call order');
  assert.equal((await loadCachedVaultCoreSnapshot('d480-concurrent', SECRET))?.revisionStamp, 4,
    'marker matches the final record (no fork, no spurious clear)');
});

test('3: cross-tab saves without Web Locks cannot fork: CAS loser does not overwrite the winner', async (ctx) => {
  // A second module instance = a second tab (own queue, own db
  // promise), sharing IndexedDB/localStorage. Web Locks are stubbed
  // to a pass-through so the compare-and-swap is what protects us.
  const tab2 = await import('../webapp/src/lib/vault-cache.ts?deep480tab2' as any);
  const oldNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  ctx.after(() => {
    if (oldNavigator) Object.defineProperty(globalThis, 'navigator', oldNavigator);
    else delete (globalThis as any).navigator;
  });
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { locks: { request: async (_name: string, cb: () => Promise<unknown>) => cb() } },
  });

  await saveCachedVaultCoreSnapshot('d480-tabs', 1, snapshotOf({ id: 'a' }), true, Date.now(), SECRET);
  const base = idbRecords.get('d480-tabs').integrity.generation;
  await Promise.all([
    saveCachedVaultCoreSnapshot('d480-tabs', 2, snapshotOf({ id: 'tab1' }), true, Date.now(), SECRET),
    tab2.saveCachedVaultCoreSnapshot('d480-tabs', 3, snapshotOf({ id: 'tab2' }), true, Date.now(), SECRET),
  ]);
  const final = idbRecords.get('d480-tabs');
  assert.equal(final.integrity.generation, base + 1,
    'exactly one of the racing saves lands at the next generation (no fork)');
  assert.ok(['tab1', 'tab2'].includes(final.snapshot.ciphers[0].id));
  const loaded = await loadCachedVaultCoreSnapshot('d480-tabs', SECRET);
  assert.ok(loaded, 'winner record verifies against the marker instead of being cleared');
  assert.equal(loaded.snapshot.ciphers[0].id, final.snapshot.ciphers[0].id);

  // The next save chains cleanly onto the winner.
  await tab2.saveCachedVaultCoreSnapshot('d480-tabs', 4, snapshotOf({ id: 'next' }), true, Date.now(), SECRET);
  assert.equal(idbRecords.get('d480-tabs').integrity.generation, base + 2);
  assert.equal((await loadCachedVaultCoreSnapshot('d480-tabs', SECRET))?.revisionStamp, 4);
});

// --- 2. service worker -------------------------------------------------

function buildSwSource(precacheUrls: string[]): string {
  const source = ts.createSourceFile('vite.config.ts', read('webapp/vite.config.ts'), ts.ScriptTarget.Latest, true);
  const declaration = source.statements.find(
    (statement) => ts.isFunctionDeclaration(statement) && statement.name?.text === 'buildServiceWorkerSource'
  );
  assert.ok(declaration);
  const generator = ts.transpileModule(declaration.getText(source), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return vm.runInNewContext(`${generator}\nbuildServiceWorkerSource(${JSON.stringify(precacheUrls)}, "deep480")`);
}

const shellHtml = (label: string, extra = '') =>
  `<!doctype html><html><body><div id="root">${label}</div>${extra}</body></html>`;

function makeSw(fetchImpl: (url: string) => Promise<Response>, precacheUrls: string[] = []) {
  const listeners: Record<string, (event: any) => void> = {};
  const stores = new Map<string, Map<string, { body: string; type: string; status: number }>>();
  const keyOf = (request: any, options?: any) => {
    const raw = typeof request === 'string' ? request : request.url;
    const url = new URL(raw, 'https://vault.test');
    return options?.ignoreSearch ? url.pathname : url.pathname + url.search;
  };
  const cacheFor = (name: string) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const store = stores.get(name)!;
    return {
      match: async (request: any, options?: any) => {
        const entry = store.get(keyOf(request, options));
        return entry
          ? new Response(entry.body, { status: entry.status, headers: { 'Content-Type': entry.type } })
          : undefined;
      },
      put: async (request: any, response: Response) => {
        store.set(keyOf(request), {
          body: await response.text(),
          type: response.headers.get('content-type') || '',
          status: response.status,
        });
      },
      delete: async (request: any, options?: any) => store.delete(keyOf(request, options)),
      keys: async () => [...store.keys()].map((url) => ({ url: `https://vault.test${url}` })),
      add: async () => { throw new Error('cache.add must not be used without validation'); },
      addAll: async () => { throw new Error('cache.addAll must not be used without validation'); },
    };
  };
  const fetchCalls: string[] = [];
  vm.runInNewContext(buildSwSource(precacheUrls), {
    self: {
      addEventListener: (name: string, handler: (event: any) => void) => { listeners[name] = handler; },
      location: { origin: 'https://vault.test' },
      clients: { claim: async () => {} },
      skipWaiting: async () => {},
    },
    caches: {
      keys: async () => [...stores.keys()],
      delete: async (name: string) => stores.delete(name),
      open: async (name: string) => cacheFor(name),
    },
    URL,
    Response,
    setTimeout,
    clearTimeout,
    AbortController,
    Headers,
    Request,
    fetch: (input: any) => {
      const url = typeof input === 'string' ? new URL(input, 'https://vault.test').href : input.url;
      fetchCalls.push(url);
      return fetchImpl(url);
    },
  });
  const shellStore = () => stores.get('nodewarden-pwa-deep480-shell');
  const runtimeStore = () => stores.get('nodewarden-pwa-deep480-runtime');
  async function dispatch(request: any) {
    let responded = false;
    let responsePromise: Promise<Response> | undefined;
    let waitPromise: Promise<unknown> = Promise.resolve();
    listeners.fetch({
      request,
      respondWith: (promise: Promise<Response>) => { responded = true; responsePromise = promise; },
      waitUntil: (promise: Promise<unknown>) => { waitPromise = promise; },
    });
    const response = responded ? await responsePromise : undefined;
    await waitPromise.catch(() => {});
    // Let fire-and-forget cache puts settle.
    await new Promise((resolve) => setImmediate(resolve));
    return { responded, response };
  }
  const navigate = (path: string) => dispatch({ url: `https://vault.test${path}`, method: 'GET', mode: 'navigate', destination: 'document' });
  const subresource = (path: string, destination: string) =>
    dispatch({ url: `https://vault.test${path}`, method: 'GET', mode: 'cors', destination });
  return { listeners, stores, shellStore, runtimeStore, fetchCalls, dispatch, navigate, subresource };
}

function typed(body: string, type: string, status = 200, url?: string): Response {
  const response = new Response(body, { status, headers: { 'Content-Type': type } });
  if (url) Object.defineProperty(response, 'url', { value: url });
  return response;
}

test('2: shell navigation caches only validated app shell; other navigations cannot poison it', async () => {
  let mode = 'shell';
  const sw = makeSw(async (url) => {
    const path = new URL(url).pathname;
    if (path === '/assets/app-abc.js') return typed('chunk', 'text/javascript');
    if (mode === 'offline') throw new Error('offline');
    if (path === '/robots.txt') return typed('User-agent: *', 'text/plain');
    if (path === '/assets/app-abc.js') return typed('chunk', 'text/javascript');
    if (path === '/unknown-route') return typed(shellHtml('unknown shell'), 'text/html');
    if (path === '/vault' && mode === 'captive') return typed('<html><body>Sign in to Wi-Fi</body></html>', 'text/html');
    if (path === '/vault' && mode === 'redirected') {
      return typed(shellHtml('redirected shell'), 'text/html', 200, 'https://vault.test/assets/evil.js');
    }
    return typed(shellHtml('genuine shell', '<script src="/assets/app-abc.js"></script>'), 'text/html');
  });

  const first = await sw.navigate('/vault');
  assert.match(await first.response!.text(), /genuine shell/);
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/, 'validated shell is cached');
  assert.equal(sw.runtimeStore()?.get('/assets/app-abc.js')?.body, 'chunk', 'shell assets are warmed');

  // Navigating to a file serves the file but never overwrites the shell.
  const robots = await sw.navigate('/robots.txt');
  assert.match(await robots.response!.text(), /User-agent/);
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/, 'robots.txt must not poison the shell');
  const chunkNav = await sw.navigate('/assets/app-abc.js');
  assert.equal(await chunkNav.response!.text(), 'chunk');
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/, 'a chunk must not poison the shell');

  // Unknown SPA route: served online, not allowed to replace the shell.
  const unknown = await sw.navigate('/unknown-route');
  assert.match(await unknown.response!.text(), /unknown shell/);
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/);

  // Captive-portal / wrong-vhost HTML at an app route is not the shell.
  mode = 'captive';
  await sw.navigate('/vault');
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/, 'non-app HTML must not replace the shell');
  // Redirect landing outside shell paths is not cached either.
  mode = 'redirected';
  await sw.navigate('/vault');
  assert.match(sw.shellStore()!.get('/')!.body, /genuine shell/);

  mode = 'offline';
  const offlineVault = await sw.navigate('/vault');
  assert.match(await offlineVault.response!.text(), /genuine shell/, 'offline app route serves cached shell');
  const offlineUnknown = await sw.navigate('/unknown-route');
  assert.match(await offlineUnknown.response!.text(), /genuine shell/, 'offline extensionless route falls back to shell');
  const offlineRobots = await sw.navigate('/robots.txt');
  assert.equal(offlineRobots.response!.status, 503, 'offline file navigation is not answered with the shell');
});

test('2: static cache-first requires allowlisted path, matching destination and Content-Type', async () => {
  let assetMode = 'html-fallback';
  const sw = makeSw(async (url) => {
    const path = new URL(url).pathname;
    if (path === '/assets/app-abc.js') {
      return assetMode === 'html-fallback'
        ? typed(shellHtml('spa fallback'), 'text/html')
        : typed('real chunk', 'text/javascript');
    }
    if (path === '/assets/app-abc.css') return typed('body{}', 'text/css');
    throw new Error(`unexpected fetch ${path}`);
  });

  // SPA-fallback HTML for a missing chunk: served to the page (the
  // browser will reject it as a script) but never cached as the chunk.
  const poisoned = await sw.subresource('/assets/app-abc.js', 'script');
  assert.match(await poisoned.response!.text(), /spa fallback/);
  assert.equal(sw.runtimeStore()?.has('/assets/app-abc.js') ?? false, false, 'HTML must not be cached as a chunk');
  await sw.subresource('/assets/app-abc.js', 'script');
  assert.equal(sw.fetchCalls.filter((u) => u.includes('app-abc.js')).length, 2, 'uncached poison is refetched, not served cache-first');

  assetMode = 'js';
  const real = await sw.subresource('/assets/app-abc.js', 'script');
  assert.equal(await real.response!.text(), 'real chunk');
  assert.equal(sw.runtimeStore()!.get('/assets/app-abc.js')!.body, 'real chunk');
  const cached = await sw.subresource('/assets/app-abc.js', 'script');
  assert.equal(await cached.response!.text(), 'real chunk');
  assert.equal(sw.fetchCalls.filter((u) => u.includes('app-abc.js')).length, 3, 'validated chunk is served from cache');

  // Destination/path confusion is not intercepted at all.
  assert.equal((await sw.subresource('/vault', 'script')).responded, false, 'script destination to an app route is not static caching');
  assert.equal((await sw.subresource('/assets/app-abc.js', 'image')).responded, false, 'image destination to a chunk is not static caching');
  assert.equal((await sw.subresource('/send/abc123', 'style')).responded, false);
  assert.equal((await sw.subresource('/assets/evil.html', 'script')).responded, false, 'html under /assets is not a static asset');
  const css = await sw.subresource('/assets/app-abc.css', 'style');
  assert.equal(await css.response!.text(), 'body{}');
});

test('2: a type-confused entry already in cache is evicted, not served', async () => {
  const sw = makeSw(async () => typed('fresh chunk', 'text/javascript'));
  // Seed the runtime cache directly with poisoned HTML under a chunk URL.
  const { stores } = sw;
  stores.set('nodewarden-pwa-deep480-runtime', new Map([
    ['/assets/app-xyz.js', { body: shellHtml('poison'), type: 'text/html', status: 200 }],
  ]));
  const result = await sw.subresource('/assets/app-xyz.js', 'script');
  assert.equal(await result.response!.text(), 'fresh chunk', 'poisoned cached entry must not be served');
  assert.equal(sw.runtimeStore()!.get('/assets/app-xyz.js')!.body, 'fresh chunk', 'entry is replaced by the validated response');
});

test('2: connector handling is limited to the known connector documents', async () => {
  let offline = false;
  const sw = makeSw(async (url) => {
    if (offline) throw new Error('offline');
    const path = new URL(url).pathname;
    if (path === '/webauthn-connector.html') return typed('<html>connector</html>', 'text/html');
    if (path === '/evil-connector.html') return typed(shellHtml('evil shell'), 'text/html');
    throw new Error(`unexpected fetch ${path}`);
  });
  const connector = await sw.navigate('/webauthn-connector.html');
  assert.match(await connector.response!.text(), /connector/);
  assert.ok(sw.runtimeStore()?.has('/webauthn-connector.html'), 'validated connector is cached for offline');

  const evil = await sw.navigate('/evil-connector.html');
  assert.match(await evil.response!.text(), /evil shell/, 'unknown connector-like page is an ordinary navigation');
  assert.equal(sw.shellStore()?.has('/') ?? false, false, 'it must not become the cached shell');
  assert.equal(sw.runtimeStore()?.has('/evil-connector.html') ?? false, false, 'it must not be cached as a connector');

  offline = true;
  const offlineConnector = await sw.navigate('/webauthn-connector.html');
  assert.match(await offlineConnector.response!.text(), /connector/, 'known connector works offline from cache');
  const offlineEvil = await sw.navigate('/evil-connector.html');
  assert.equal(offlineEvil.response!.status, 503, 'unknown connector-like page gets no shell/connector fallback');
});

test('2: precache validates every response; a bad critical shell fails install', async () => {
  const precache = ['/', '/index.html', '/vault', '/assets/app-abc.js', '/manifest.webmanifest', '/webauthn-connector.html'];
  const sw = makeSw(async (url) => {
    const path = new URL(url).pathname;
    if (path === '/assets/app-abc.js') return typed(shellHtml('spa fallback'), 'text/html');
    if (path === '/manifest.webmanifest') return typed('{}', 'application/manifest+json');
    if (path === '/webauthn-connector.html') return typed('<html>connector</html>', 'text/html');
    return typed(shellHtml('precached shell'), 'text/html');
  }, precache);
  let installPromise!: Promise<unknown>;
  sw.listeners.install({ waitUntil: (promise: Promise<unknown>) => { installPromise = promise; } });
  await installPromise;
  assert.match(sw.shellStore()!.get('/')!.body, /precached shell/);
  assert.equal(sw.shellStore()!.has('/assets/app-abc.js'), false, 'type-confused precache asset is skipped');
  assert.ok(sw.shellStore()!.has('/manifest.webmanifest'));
  assert.ok(sw.shellStore()!.has('/webauthn-connector.html'));

  const bad = makeSw(async () => typed('<html>captive portal</html>', 'text/html'), precache);
  let badPromise!: Promise<unknown>;
  bad.listeners.install({ waitUntil: (promise: Promise<unknown>) => { badPromise = promise; } });
  await assert.rejects(badPromise, 'install must fail rather than precache a non-shell document');
});

// --- 4. Settings lock generation ---------------------------------------

test('4: Settings sensitive prompt captures lock generation and re-checks after every await', () => {
  const settings = read('webapp/src/components/SettingsPage.tsx');
  assert.match(settings, /import \{ getLockGeneration, isLockGenerationCurrent \} from '@\/lib\/lock-generation';/);
  // Captured when the prompt opens, so lock+unlock before submit also aborts.
  assert.match(settings, /function openMasterPasswordPrompt[\s\S]*?masterPasswordPromptGenerationRef\.current = getLockGeneration\(\);/);
  const submit = settings.slice(
    settings.indexOf('async function submitMasterPasswordPrompt'),
    settings.indexOf('function handleLockTimeoutChange')
  );
  assert.match(submit, /const generation = masterPasswordPromptGenerationRef\.current \?\? getLockGeneration\(\);/);
  assert.match(submit, /if \(!stillUnlocked\(\)\) \{[\s\S]*?return;\s*\}\s*setMasterPasswordPromptSubmitting\(true\);/,
    'stale prompt aborts before any server action');
  // One post-await guard per sensitive branch (12 branches + final).
  const guards = submit.match(/if \(!stillUnlocked\(\)\) return;/g) || [];
  assert.ok(guards.length >= 12, `expected a guard in every branch, found ${guards.length}`);
  // The relaxation only persists after the post-proof guard.
  assert.match(submit,
    /relaxLockTimeout'\) \{[\s\S]*?await props\.onVerifyMasterPassword\(props\.profile\.email, masterPassword\);\s*if \(!stillUnlocked\(\)\) return;\s*if \(pendingLockTimeout !== null\) props\.onLockTimeoutChange\(pendingLockTimeout\);/);
  assert.match(submit,
    /relaxSessionTimeoutAction'\) \{[\s\S]*?await props\.onVerifyMasterPassword\(props\.profile\.email, masterPassword\);\s*if \(!stillUnlocked\(\)\) return;\s*props\.onSessionTimeoutActionChange\('lock'\);/);
  // Secrets/dialogs are only landed after their guard.
  assert.match(submit, /onGetRecoveryCode\(masterPassword, snapshotStepUpCode\);\s*if \(!stillUnlocked\(\)\) return;\s*setRecoveryCode\(code\);/);
  assert.match(submit, /onGetApiKey\(masterPassword, snapshotStepUpCode\);\s*if \(!stillUnlocked\(\)\) return;/);
  assert.match(submit, /onRotateApiKey\(masterPassword, snapshotStepUpCode\);\s*if \(!stillUnlocked\(\)\) return;/);
  // Locking mid-flight clears the prompt and every parked secret.
  assert.match(submit, /finally \{[\s\S]*?if \(!stillUnlocked\(\)\) \{[\s\S]*?setPendingLockTimeout\(null\);[\s\S]*?setRecoveryCode\(''\);[\s\S]*?setApiKey\(''\);[\s\S]*?setTotpManagePassword\(''\);[\s\S]*?setCreatePasskeyMasterPassword\(''\);/);
  // Account-passkey refresh inside the prompt is generation-guarded too.
  assert.match(settings, /refreshAccountPasskeys\(generation\)/);
  assert.match(settings, /if \(generation !== undefined && !isLockGenerationCurrent\(generation\)\) return;\s*setAccountPasskeys\(credentials\);/);
});
