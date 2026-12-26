import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import ts from 'typescript';
import { bytesToBase64, decryptStr, encryptStr } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { createVaultCipher, updateCipher } from '../webapp/src/lib/api/vault';
import { createEmptyDraft, draftFromCipher } from '../webapp/src/components/vault/vault-page-helpers';

// deep37440 batch 3b (frontend):
// - Editing an item and deleting a Passkey in the editor, then
//   saving, resurrected the Passkey: the update payload took the
//   stored cipher's credential list over the draft's. The draft is
//   now authoritative, merged three ways against the editor-open
//   baseline so concurrent additions survive, concurrent deletions
//   stay deleted, and a Passkey-only save conflict retries with
//   the merge instead of resurrecting or erasing credentials.
// - Service worker navigation/connector cache writes are
//   best-effort and ride waitUntil: the network response is served
//   first, and a rejected or slow cache write can neither delay
//   nor replace it.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(16).fill(2);
const session: any = {
  symEncKey: bytesToBase64(enc),
  symMacKey: bytesToBase64(mac),
  accessToken: 'token',
};

function passkey(id: string, counter = '0'): Record<string, unknown> {
  return {
    credentialId: id,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: `key-${id}`,
    rpId: 'example.test',
    rpName: null,
    userHandle: `handle-${id}`,
    userName: 'user',
    userDisplayName: 'User',
    counter,
    discoverable: 'true',
    creationDate: '2026-01-01T00:00:00.000Z',
  };
}

async function encryptedPasskey(id: string, counter = '0'): Promise<Record<string, unknown>> {
  const plain = passkey(id, counter);
  const out: Record<string, unknown> = {};
  for (const [field, value] of Object.entries(plain)) {
    out[field] = field === 'creationDate' || value == null
      ? value
      : await encryptStr(String(value), enc, mac);
  }
  return out;
}

function makeDraft(
  draftCredentials: Array<Record<string, unknown>>,
  baseline?: Array<Record<string, unknown>>
): any {
  const draft: any = createEmptyDraft(1);
  draft.id = 'cipher-1';
  draft.revisionDate = 'rev-1';
  draft.name = 'Item';
  draft.loginUsername = 'user';
  draft.loginPassword = 'pw';
  draft.loginUris = [{ uri: 'https://example.test', match: null, originalUri: '', extra: {} }];
  draft.loginFido2Credentials = draftCredentials;
  if (baseline) draft.loginFido2BaselineCredentials = baseline;
  return draft;
}

function makeCipher(currentCredentials: Array<Record<string, unknown>>): any {
  return {
    id: 'cipher-1',
    type: 1,
    revisionDate: 'rev-1',
    favorite: false,
    reprompt: 0,
    folderId: null,
    login: {
      username: null,
      password: null,
      totp: null,
      decUsername: 'user',
      decPassword: 'pw',
      decTotp: '',
      uris: [],
      fido2Credentials: currentCredentials,
    },
    fields: [],
    passwordHistory: null,
    attachments: [],
  };
}

async function captureUpdate(cipher: any, draft: any): Promise<any> {
  const payloads: any[] = [];
  const authedFetch = async (_path: string, init: any = {}) => {
    payloads.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ id: 'cipher-1', revisionDate: 'rev-2' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  await updateCipher(authedFetch as any, session, cipher, draft);
  assert.equal(payloads.length, 1, 'exactly one update request');
  return payloads[0];
}

async function payloadPasskeys(payload: any): Promise<Array<{ id: string; counter: string }>> {
  const credentials = payload?.login?.fido2Credentials;
  if (!credentials) return [];
  const out = [];
  for (const credential of credentials) {
    out.push({
      id: await decryptStr(credential.credentialId, enc, mac),
      counter: await decryptStr(credential.counter, enc, mac),
    });
  }
  return out;
}

test('passkey update: draft wins, editor deletion does not resurrect', async () => {
  // No baseline (background repair / other callers): the stored
  // list must not override the draft list.
  const payload = await captureUpdate(
    makeCipher([passkey('cred-a'), passkey('cred-b')]),
    makeDraft([passkey('cred-b')])
  );
  assert.deepEqual(await payloadPasskeys(payload), [{ id: 'cred-b', counter: '0' }]);

  // Deleting the last Passkey saves an empty list, not the stored one.
  const emptied = await captureUpdate(
    makeCipher([passkey('cred-a')]),
    makeDraft([], [passkey('cred-a')])
  );
  assert.deepEqual(await payloadPasskeys(emptied), []);
});

test('passkey update: baseline merge keeps concurrent additions, applies deletions', async () => {
  // Editor opened with A+B, user deleted A, another client added C
  // (and B's counter moved): result is B (fresh counter) + C.
  const payload = await captureUpdate(
    makeCipher([passkey('cred-a'), passkey('cred-b', '5'), passkey('cred-c')]),
    makeDraft([passkey('cred-b')], [passkey('cred-a'), passkey('cred-b')])
  );
  assert.deepEqual(await payloadPasskeys(payload), [
    { id: 'cred-b', counter: '5' },
    { id: 'cred-c', counter: '0' },
  ]);

  // No editor Passkey change, concurrent addition only: kept.
  const kept = await captureUpdate(
    makeCipher([passkey('cred-a'), passkey('cred-b'), passkey('cred-c')]),
    makeDraft(
      [passkey('cred-a'), passkey('cred-b')],
      [passkey('cred-a'), passkey('cred-b')]
    )
  );
  assert.deepEqual(
    (await payloadPasskeys(kept)).map((row) => row.id),
    ['cred-a', 'cred-b', 'cred-c']
  );

  // Empty baseline: every stored Passkey arrived concurrently.
  const fromEmpty = await captureUpdate(
    makeCipher([passkey('cred-c')]),
    makeDraft([], [])
  );
  assert.deepEqual(
    (await payloadPasskeys(fromEmpty)).map((row) => row.id),
    ['cred-c']
  );
});

test('passkey update: concurrent deletion is not resurrected from the draft', async () => {
  // Editor opened with A+B and kept both; another client deleted A.
  const payload = await captureUpdate(
    makeCipher([passkey('cred-b')]),
    makeDraft(
      [passkey('cred-a'), passkey('cred-b')],
      [passkey('cred-a'), passkey('cred-b')]
    )
  );
  assert.deepEqual(
    (await payloadPasskeys(payload)).map((row) => row.id),
    ['cred-b']
  );

  // User addition and concurrent addition both survive.
  const both = await captureUpdate(
    makeCipher([passkey('cred-a'), passkey('cred-c')]),
    makeDraft([passkey('cred-a'), passkey('cred-d')], [passkey('cred-a')])
  );
  assert.deepEqual(
    (await payloadPasskeys(both)).map((row) => row.id),
    ['cred-a', 'cred-d', 'cred-c']
  );
});

test('passkey update: merge matches re-encrypted credentials by decrypted id', async () => {
  // Baseline/draft carry the ciphertext copies from editor open;
  // the current list was re-encrypted by a concurrent save, so no
  // ciphertext byte matches. Identity must come from decryption.
  const baseline = [await encryptedPasskey('cred-a'), await encryptedPasskey('cred-b')];
  const draft = makeDraft([{ ...baseline[1] }], baseline.map((row) => ({ ...row })));
  const current = [
    await encryptedPasskey('cred-a'),
    await encryptedPasskey('cred-b'),
    await encryptedPasskey('cred-c'),
  ];
  const payload = await captureUpdate(makeCipher(current), draft);
  assert.deepEqual(
    (await payloadPasskeys(payload)).map((row) => row.id),
    ['cred-b', 'cred-c']
  );
});

async function storedCipherWithPasskeys(ids: string[]): Promise<any> {
  const draft: any = createEmptyDraft(1);
  draft.name = 'Item';
  draft.loginUsername = 'user';
  draft.loginPassword = 'pw';
  draft.loginUris = [{ uri: 'https://example.test', match: null, originalUri: '', extra: {} }];
  draft.loginFido2Credentials = ids.map((id) => passkey(id));
  let payload: any = null;
  const authedFetch = async (_path: string, init: any = {}) => {
    payload = JSON.parse(init.body);
    return new Response(
      JSON.stringify({ ...payload, id: 'cipher-1', revisionDate: 'rev-1' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
  await createVaultCipher(authedFetch as any, session, draft);
  return { ...payload, id: 'cipher-1', revisionDate: 'rev-1' };
}

const OUT_OF_DATE = 'The client copy of this cipher is out of date. Resync the client and try again.';

test('passkey conflict retry: merges concurrent addition, deletion stays deleted', async () => {
  const stored = await storedCipherWithPasskeys(['cred-a', 'cred-b']);
  const baseDecrypted: any = await decryptSingleCipher(stored, enc, mac);
  const draft: any = draftFromCipher(baseDecrypted);
  draft.loginFido2BaselineCredentials = draft.loginFido2Credentials.map(
    (credential: any) => ({ ...credential })
  );
  // User deleted the first Passkey (cred-a) in the editor.
  draft.loginFido2Credentials = draft.loginFido2Credentials.slice(1);

  // Another client added cred-c and re-encrypted everything.
  const fresh = {
    ...stored,
    revisionDate: 'rev-2',
    login: {
      ...stored.login,
      fido2Credentials: await Promise.all(
        ['cred-a', 'cred-b', 'cred-c'].map((id) => encryptedPasskey(id))
      ),
    },
  };

  const puts: any[] = [];
  let putCount = 0;
  const authedFetch = async (path: string, init: any = {}) => {
    const method = init.method || 'GET';
    if (method === 'GET') {
      assert.equal(path, '/api/ciphers/cipher-1');
      return new Response(JSON.stringify(fresh), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    putCount += 1;
    puts.push(JSON.parse(init.body));
    if (putCount === 1) {
      return new Response(JSON.stringify({ message: OUT_OF_DATE }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ id: 'cipher-1', revisionDate: 'rev-3' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const updated: any = await updateCipher(authedFetch as any, session, baseDecrypted, draft);
  assert.equal(updated.revisionDate, 'rev-3');
  assert.equal(putCount, 2, 'one conflict, one merged retry');
  assert.equal(puts[1].lastKnownRevisionDate, 'rev-2', 'retry binds the fresh revision');
  assert.deepEqual(
    (await payloadPasskeys(puts[1])).map((row) => row.id),
    ['cred-b', 'cred-c'],
    'cred-a stays deleted and cred-c is not erased'
  );
});

test('passkey conflict retry: non-Passkey difference still surfaces as conflict', async () => {
  const stored = await storedCipherWithPasskeys(['cred-a', 'cred-b']);
  const baseDecrypted: any = await decryptSingleCipher(stored, enc, mac);
  const draft: any = draftFromCipher(baseDecrypted);
  draft.loginFido2BaselineCredentials = draft.loginFido2Credentials.map(
    (credential: any) => ({ ...credential })
  );
  draft.loginFido2Credentials = draft.loginFido2Credentials.slice(1);

  // Another client renamed the item and added cred-c: a real
  // conflict, so no merged retry may overwrite the rename.
  const fresh = {
    ...stored,
    revisionDate: 'rev-2',
    name: await encryptStr('Renamed elsewhere', enc, mac),
    login: {
      ...stored.login,
      fido2Credentials: await Promise.all(
        ['cred-a', 'cred-b', 'cred-c'].map((id) => encryptedPasskey(id))
      ),
    },
  };

  let putCount = 0;
  const authedFetch = async (_path: string, init: any = {}) => {
    const method = init.method || 'GET';
    if (method === 'GET') {
      return new Response(JSON.stringify(fresh), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    putCount += 1;
    return new Response(JSON.stringify({ message: OUT_OF_DATE }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  await assert.rejects(updateCipher(authedFetch as any, session, baseDecrypted, draft));
  assert.equal(putCount, 1, 'no retry over a real content conflict');
});

test('VaultPage wires the editor-open Passkey baseline into the save', () => {
  const page = read('webapp/src/components/VaultPage.tsx');

  const startEdit = page.indexOf('const startEdit = useCallback');
  const cancelEdit = page.indexOf('const cancelEdit = useCallback');
  assert.ok(startEdit >= 0 && cancelEdit > startEdit, 'startEdit located');
  const editBlock = page.slice(startEdit, cancelEdit);
  assert.ok(
    editBlock.indexOf(
      'passkeyBaselineRef.current = initial.loginFido2Credentials.map((credential) => ({ ...credential }));'
    ) >= 0,
    'baseline captured when the editor opens'
  );

  const saveStart = page.indexOf('async function saveDraftOnce()');
  const saveEnd = page.indexOf('async function deleteSelected()', saveStart);
  assert.ok(saveStart >= 0 && saveEnd > saveStart, 'saveDraftOnce located');
  const save = page.slice(saveStart, saveEnd);
  const attach = save.indexOf('loginFido2BaselineCredentials: passkeyBaselineRef.current.map');
  const update = save.indexOf('await props.onUpdate(editedCipher, draftWithPasskeyBaseline, {');
  assert.ok(attach >= 0 && update > attach, 'baseline attached before onUpdate');
  assert.ok(
    save.indexOf('passkeyBaselineRef.current = null;') > update,
    'baseline cleared after a successful save'
  );

  // Creating or cancelling must not leak a previous baseline.
  const startCreate = page.indexOf('const startCreate = useCallback');
  const createBlock = page.slice(startCreate, startEdit);
  assert.ok(createBlock.indexOf('passkeyBaselineRef.current = null;') >= 0, 'create clears baseline');
  const cancelBlock = page.slice(cancelEdit, page.indexOf('const requestCancelEdit', cancelEdit));
  assert.ok(cancelBlock.indexOf('passkeyBaselineRef.current = null;') >= 0, 'cancel clears baseline');
});

// --- service worker ---------------------------------------------------

function buildSwSource(): string {
  const source = ts.createSourceFile(
    'vite.config.ts',
    read('webapp/vite.config.ts'),
    ts.ScriptTarget.Latest,
    true
  );
  const declaration = source.statements.find(
    (statement) => ts.isFunctionDeclaration(statement) && statement.name?.text === 'buildServiceWorkerSource'
  );
  assert.ok(declaration);
  const generator = ts.transpileModule(declaration.getText(source), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return vm.runInNewContext(`${generator}\nbuildServiceWorkerSource([], "deep37440")`);
}

const shellHtml = (label: string, extra = '') =>
  `<!doctype html><html><body><div id="root">${label}</div>${extra}</body></html>`;

function typed(body: string, type: string, status = 200): Response {
  return new Response(body, { status, headers: { 'Content-Type': type } });
}

interface SwHarnessOptions {
  fetchImpl: (path: string) => Promise<Response>;
  putImpl?: (cacheName: string, key: string, store: () => Promise<void>) => Promise<void>;
  openImpl?: (cacheName: string) => Promise<unknown>;
}

function makeSw(options: SwHarnessOptions) {
  const listeners: Record<string, (event: any) => void> = {};
  const stores = new Map<string, Map<string, { body: string; type: string; status: number }>>();
  const keyOf = (request: any, matchOptions?: any) => {
    const raw = typeof request === 'string' ? request : request.url;
    const url = new URL(raw, 'https://vault.test');
    return matchOptions?.ignoreSearch ? url.pathname : url.pathname + url.search;
  };
  const cacheFor = (name: string) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const store = stores.get(name)!;
    return {
      match: async (request: any, matchOptions?: any) => {
        const entry = store.get(keyOf(request, matchOptions));
        return entry
          ? new Response(entry.body, { status: entry.status, headers: { 'Content-Type': entry.type } })
          : undefined;
      },
      put: async (request: any, response: Response) => {
        const key = keyOf(request);
        const doStore = async () => {
          store.set(key, {
            body: await response.text(),
            type: response.headers.get('content-type') || '',
            status: response.status,
          });
        };
        if (options.putImpl) await options.putImpl(name, key, doStore);
        else await doStore();
      },
      delete: async (request: any, matchOptions?: any) => store.delete(keyOf(request, matchOptions)),
      keys: async () => [...store.keys()].map((url) => ({ url: `https://vault.test${url}` })),
    };
  };
  vm.runInNewContext(buildSwSource(), {
    self: {
      addEventListener: (name: string, handler: (event: any) => void) => { listeners[name] = handler; },
      location: { origin: 'https://vault.test' },
      clients: { claim: async () => {} },
      skipWaiting: async () => {},
    },
    caches: {
      keys: async () => [...stores.keys()],
      delete: async (name: string) => stores.delete(name),
      open: async (name: string) => {
        if (options.openImpl) await options.openImpl(name);
        return cacheFor(name);
      },
      match: async () => undefined,
    },
    URL,
    Response,
    fetch: (input: any) => {
      const url = typeof input === 'string' ? new URL(input, 'https://vault.test') : new URL(input.url);
      return options.fetchImpl(url.pathname);
    },
  });
  function dispatch(request: any) {
    let responsePromise: Promise<Response> | undefined;
    let waitPromise: Promise<unknown> = Promise.resolve();
    let waitRegistered = false;
    listeners.fetch({
      request,
      respondWith: (promise: Promise<Response>) => { responsePromise = promise; },
      waitUntil: (promise: Promise<unknown>) => { waitRegistered = true; waitPromise = promise; },
    });
    return { responsePromise, waitPromise, waitRegistered };
  }
  const navigate = (path: string) =>
    dispatch({ url: `https://vault.test${path}`, method: 'GET', mode: 'navigate', destination: 'document' });
  return { stores, navigate };
}

async function responseWithin(promise: Promise<Response> | undefined, label: string): Promise<Response> {
  assert.ok(promise, `${label}: respondWith called`);
  return Promise.race([
    promise,
    new Promise<Response>((_resolve, reject) => {
      setTimeout(() => reject(new Error(`${label}: response blocked on cache work`)), 1000);
    }),
  ]);
}

test('SW navigation: rejected shell cache write neither fails nor replaces the response', async () => {
  const sw = makeSw({
    fetchImpl: async (path) => {
      if (path === '/assets/app-abc.js') return typed('chunk', 'text/javascript');
      return typed(shellHtml('genuine shell', '<script src="/assets/app-abc.js"></script>'), 'text/html');
    },
    putImpl: async (cacheName, _key, store) => {
      if (cacheName.endsWith('-shell')) throw new Error('quota exceeded');
      await store();
    },
  });
  const { responsePromise, waitPromise, waitRegistered } = sw.navigate('/vault');
  assert.equal(waitRegistered, true, 'warming registered with waitUntil');
  const response = await responseWithin(responsePromise, 'navigation');
  assert.match(await response.text(), /genuine shell/);
  await assert.doesNotReject(waitPromise, 'warming failure is swallowed');
  // Warming still ran past the failed shell writes.
  const runtime = sw.stores.get('nodewarden-pwa-deep37440-runtime');
  assert.equal(runtime?.get('/assets/app-abc.js')?.body, 'chunk', 'assets still warmed');
});

test('SW navigation: slow shell cache write does not delay the network response', async () => {
  let releasePut: () => void = () => {};
  const putGate = new Promise<void>((resolve) => { releasePut = resolve; });
  const sw = makeSw({
    fetchImpl: async () => typed(shellHtml('genuine shell'), 'text/html'),
    putImpl: async (cacheName, _key, store) => {
      if (cacheName.endsWith('-shell')) await putGate;
      await store();
    },
  });
  const { responsePromise, waitPromise } = sw.navigate('/vault');
  let waitSettled = false;
  void waitPromise.then(() => { waitSettled = true; }, () => { waitSettled = true; });
  const response = await responseWithin(responsePromise, 'navigation');
  assert.match(await response.text(), /genuine shell/);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(waitSettled, false, 'cache write still pending in waitUntil, response already served');
  releasePut();
  await assert.doesNotReject(waitPromise);
  const shell = sw.stores.get('nodewarden-pwa-deep37440-shell');
  assert.match(shell?.get('/')?.body || '', /genuine shell/, 'shell cached once the write lands');
});

test('SW navigation: warming still refuses a shell redirected outside shell paths', async () => {
  // Validation runs on a clone in the warming task; the redirect
  // target check must use the original response URL, or a shell
  // document served from a non-shell path would poison the cache.
  const sw = makeSw({
    fetchImpl: async () => {
      const response = typed(shellHtml('redirected shell'), 'text/html');
      Object.defineProperty(response, 'url', { value: 'https://vault.test/assets/evil.js' });
      return response;
    },
  });
  const { responsePromise, waitPromise } = sw.navigate('/vault');
  const response = await responseWithin(responsePromise, 'navigation');
  assert.match(await response.text(), /redirected shell/, 'network response still served');
  await assert.doesNotReject(waitPromise);
  const shell = sw.stores.get('nodewarden-pwa-deep37440-shell');
  assert.equal(shell?.has('/') ?? false, false, 'redirected shell not cached as the app shell');
});

test('SW connector: rejected cache write keeps the fresh connector page', async () => {
  const sw = makeSw({
    fetchImpl: async () => typed('<html>connector</html>', 'text/html'),
    putImpl: async () => { throw new Error('quota exceeded'); },
  });
  const { responsePromise, waitPromise, waitRegistered } = sw.navigate('/webauthn-connector.html');
  assert.equal(waitRegistered, true, 'connector cache write registered with waitUntil');
  const response = await responseWithin(responsePromise, 'connector');
  assert.equal(response.status, 200);
  assert.match(await response.text(), /connector/);
  await assert.doesNotReject(waitPromise, 'warming failure is swallowed');
});

test('SW connector: slow cache write does not delay the connector page', async () => {
  let releasePut: () => void = () => {};
  const putGate = new Promise<void>((resolve) => { releasePut = resolve; });
  const sw = makeSw({
    fetchImpl: async () => typed('<html>connector</html>', 'text/html'),
    putImpl: async (_cacheName, _key, store) => {
      await putGate;
      await store();
    },
  });
  const { responsePromise, waitPromise } = sw.navigate('/webauthn-connector.html');
  let waitSettled = false;
  void waitPromise.then(() => { waitSettled = true; }, () => { waitSettled = true; });
  const response = await responseWithin(responsePromise, 'connector');
  assert.match(await response.text(), /connector/);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(waitSettled, false, 'cache write still pending in waitUntil, page already served');
  releasePut();
  await assert.doesNotReject(waitPromise);
  const runtime = sw.stores.get('nodewarden-pwa-deep37440-runtime');
  assert.ok(runtime?.has('/webauthn-connector.html'), 'connector cached once the write lands');
});

test('SW: cache storage unavailable degrades to network online, fallback offline', async () => {
  let offline = false;
  const sw = makeSw({
    fetchImpl: async (path) => {
      if (offline) throw new Error('offline');
      if (path === '/webauthn-connector.html') return typed('<html>connector</html>', 'text/html');
      return typed(shellHtml('genuine shell'), 'text/html');
    },
    openImpl: async () => { throw new Error('cache storage unavailable'); },
  });

  const navigation = sw.navigate('/vault');
  const navigationResponse = await responseWithin(navigation.responsePromise, 'navigation');
  assert.match(await navigationResponse.text(), /genuine shell/);
  await assert.doesNotReject(navigation.waitPromise);

  const connector = sw.navigate('/webauthn-connector.html');
  const connectorResponse = await responseWithin(connector.responsePromise, 'connector');
  assert.match(await connectorResponse.text(), /connector/);
  await assert.doesNotReject(connector.waitPromise);

  offline = true;
  const offlineConnector = sw.navigate('/webauthn-connector.html');
  const offlineConnectorResponse = await responseWithin(
    offlineConnector.responsePromise,
    'offline connector'
  );
  assert.equal(offlineConnectorResponse.status, 503);

  const offlineNavigation = sw.navigate('/vault');
  const offlineNavigationResponse = await responseWithin(
    offlineNavigation.responsePromise,
    'offline navigation'
  );
  assert.match(await offlineNavigationResponse.text(), /Offline cache is not ready/);
});
