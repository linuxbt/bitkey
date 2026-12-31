import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  clearRememberTwoFactorToken,
  createAuthedFetch,
  getCurrentDeviceIdentifier,
  loginWithPassword,
  parseRetryAfterMs,
  saveSession,
} from '../webapp/src/lib/api/auth';
import { setOfflineUnlockEnabled } from '../webapp/src/lib/offline-auth';
import { probeNodeWardenService } from '../webapp/src/lib/network-status';
import { installDirtyDraftLinkGuard } from '../webapp/src/lib/dirty-draft-navigation';

// deep55440 batch 4: F1 localStorage throw guards, F2 connector
// script network-first, F3 connector stop during ceremony, F4
// dirty-draft hash-route guard, F5 fresh offline probe, F10
// accessibility small items, J4 429 Retry-After, G1 vite fs.deny
// sync, G5 public LICENSE allowlist. Functional checks where the
// logic runs headless; source anchors pin SW/UI wiring.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function defineGlobal(name: string, value: unknown): () => void {
  const old = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  return () => {
    if (old) Object.defineProperty(globalThis, name, old);
    else delete (globalThis as Record<string, unknown>)[name];
  };
}

const throwingStorage = {
  getItem(): string | null { throw new Error('storage blocked'); },
  setItem(): void { throw new Error('storage blocked'); },
  removeItem(): void { throw new Error('storage blocked'); },
  key(): string | null { throw new Error('storage blocked'); },
  length: 0,
};

test('F1: blocked localStorage does not abort session/remember/device bookkeeping', async () => {
  const restoreStorage = defineGlobal('localStorage', throwingStorage);
  const restoreFetch = defineGlobal('fetch', async (_input: string, init: RequestInit) => {
    const body = new URLSearchParams(String(init.body || ''));
    return Response.json({ access_token: 'token', device: body.get('deviceIdentifier') });
  });
  try {
    assert.equal(getCurrentDeviceIdentifier(), '');
    saveSession({ email: 'a@example.test', authMode: 'web-cookie' });
    saveSession(null);
    clearRememberTwoFactorToken();
    // The temporary device id is minted once and reused, so login
    // and the device page agree within the page load.
    const first = await loginWithPassword('a@example.test', 'hash') as { device?: string };
    const second = await loginWithPassword('a@example.test', 'hash') as { device?: string };
    assert.ok(first.device);
    assert.equal(second.device, first.device);
    assert.equal(getCurrentDeviceIdentifier(), first.device);
  } finally {
    restoreFetch();
    restoreStorage();
  }
});

test('F1: offline-unlock toggle reports the persisted state when storage is blocked', () => {
  const restoreStorage = defineGlobal('localStorage', throwingStorage);
  try {
    assert.equal(setOfflineUnlockEnabled('a@example.test', true), false);
    assert.equal(setOfflineUnlockEnabled('a@example.test', false), false);
  } finally {
    restoreStorage();
  }
  const store = new Map<string, string>();
  const restoreWorking = defineGlobal('localStorage', {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => { store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
    key: (i: number) => Array.from(store.keys())[i] ?? null,
    get length() { return store.size; },
  });
  try {
    assert.equal(setOfflineUnlockEnabled('a@example.test', true), true);
    assert.equal(setOfflineUnlockEnabled('a@example.test', false), false);
  } finally {
    restoreWorking();
  }
  // Settings renders the returned (persisted) state; logout cleanup
  // steps are isolated so one throw cannot abort the rest.
  // closeout P2: enabling requires master-password proof first;
  // the persisted-state render now happens in the proof branch
  // (and immediately when disabling).
  assert.match(read('webapp/src/components/SettingsPage.tsx'),
    /setOfflineUnlock\(setOfflineUnlockEnabled\(props\.profile\.email, true\)\)/);
  assert.match(read('webapp/src/components/SettingsPage.tsx'),
    /openMasterPasswordPrompt\('enableOfflineUnlock'\)/);
  assert.match(read('webapp/src/App.tsx'),
    /for \(const cleanup of \[\s*\(\) => setSession\(null\),[\s\S]{0,500}clearWebsiteIconCache\(\),[\s\S]{0,200}\]\) \{\s*try \{ cleanup\(\); \} catch/);
});

test('J4: 429 Retry-After over 2s is surfaced without retrying; short waits floor the delay', async () => {
  assert.equal(parseRetryAfterMs(null), null);
  assert.equal(parseRetryAfterMs('30'), 30000);
  assert.equal(parseRetryAfterMs('0'), 0);
  assert.equal(parseRetryAfterMs('not-a-date'), null);
  const future = new Date(Date.now() + 10000).toUTCString();
  const parsedDate = parseRetryAfterMs(future);
  assert.ok(parsedDate !== null && parsedDate > 8000 && parsedDate <= 10000);

  const session = { email: 'a@example.test', accessToken: 'token', authMode: 'token' as const };
  let calls = 0;
  const restoreFetch = defineGlobal('fetch', async () => {
    calls += 1;
    return new Response('slow down', { status: 429, headers: { 'Retry-After': '30' } });
  });
  try {
    const authedFetch = createAuthedFetch(() => session, () => {});
    const resp = await authedFetch('/api/accounts/profile');
    assert.equal(resp.status, 429);
    assert.equal(calls, 1);
  } finally {
    restoreFetch();
  }

  calls = 0;
  const restoreRetryFetch = defineGlobal('fetch', async () => {
    calls += 1;
    return calls === 1
      ? new Response('slow down', { status: 429, headers: { 'Retry-After': '0' } })
      : Response.json({ ok: true });
  });
  try {
    const authedFetch = createAuthedFetch(() => session, () => {});
    const resp = await authedFetch('/api/accounts/profile');
    assert.equal(resp.status, 200);
    assert.equal(calls, 2);
  } finally {
    restoreRetryFetch();
  }
});

test('F5: forced probe bypasses the cache window and navigator.onLine', async () => {
  let fetches = 0;
  const restoreWindow = defineGlobal('window', globalThis);
  const restoreNavigator = defineGlobal('navigator', { onLine: true });
  const restoreFetch = defineGlobal('fetch', async () => {
    fetches += 1;
    return Response.json({ defaultKdfIterations: 6, registrationEnabled: true });
  });
  try {
    assert.equal(await probeNodeWardenService({ force: true }), true);
    assert.equal(fetches, 1);
    // Unforced: served from the 5s cache.
    assert.equal(await probeNodeWardenService(), true);
    assert.equal(fetches, 1);
    // Forced: a fresh fetch even inside the cache window.
    assert.equal(await probeNodeWardenService({ force: true }), true);
    assert.equal(fetches, 2);
    // Browser reports offline: unforced trusts it, forced fetches.
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true, writable: true, value: { onLine: false },
    });
    assert.equal(await probeNodeWardenService(), false);
    assert.equal(fetches, 2);
    assert.equal(await probeNodeWardenService({ force: true }), true);
    assert.equal(fetches, 3);
  } finally {
    restoreFetch();
    restoreNavigator();
    restoreWindow();
  }
  // Every offline determination in app-auth uses the forced probe.
  const appAuth = read('webapp/src/lib/app-auth.ts');
  assert.doesNotMatch(appAuth, /probeNodeWardenService\(\)/);
  assert.match(appAuth, /probeNodeWardenService\(\{ force: true \}\)/);
});

test('F4: dirty draft guard covers hash-route clicks and bare hashchange', () => {
  const handlers = new Map<string, (event: never) => void>();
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
    dispatchEvent: () => true,
  };
  const restoreWindow = defineGlobal('window', fakeWindow);
  const restoreDocument = defineGlobal('document', {
    addEventListener: (type: string, fn: (event: never) => void) => { handlers.set(type, fn); },
    removeEventListener: (type: string) => { handlers.delete(type); },
  });
  const restorePop = defineGlobal('PopStateEvent', class extends Event {});
  const restoreHash = defineGlobal('HashChangeEvent', class extends Event {});
  try {
    let discardAction: (() => void) | null = null;
    const uninstall = installDirtyDraftLinkGuard(
      () => true,
      (action) => { discardAction = action; }
    );
    const click = handlers.get('click') as (event: unknown) => void;
    const makeClick = (href: string) => {
      const state = { prevented: false };
      return {
        state,
        event: {
          defaultPrevented: false, button: 0,
          metaKey: false, ctrlKey: false, shiftKey: false, altKey: false,
          target: {
            closest: () => ({
              href, hasAttribute: () => false, getAttribute: () => null,
            }),
          },
          preventDefault: () => { state.prevented = true; },
          stopPropagation: () => {},
        },
      };
    };
    // Same-pathname hash-route link: guarded.
    const hashClick = makeClick('https://vault.example.test/vault#/settings/account');
    click(hashClick.event);
    assert.equal(hashClick.state.prevented, true);
    assert.ok(discardAction);
    (discardAction as () => void)();
    assert.equal(location.href, 'https://vault.example.test/vault#/settings/account');
    discardAction = null;
    // Pure in-page anchor on the same route: passes.
    const anchorClick = makeClick('https://vault.example.test/vault#main');
    // Current effective route is /settings/account via hash; an
    // anchor link back to the bare pathname changes the route, so
    // reset to a plain route first via a confirmed navigation.
    location.href = 'https://vault.example.test/vault';
    (handlers.get('popstate') as (event: unknown) => void)({});
    click(anchorClick.event);
    assert.equal(anchorClick.state.prevented, false);
    assert.equal(discardAction, null);
    // Bare hashchange to another hash route: reverted, then asked.
    const onHashChange = handlers.get('hashchange') as (event: unknown) => void;
    location.href = 'https://vault.example.test/vault#/generator';
    onHashChange({});
    assert.equal(location.href, 'https://vault.example.test/vault');
    assert.ok(discardAction);
    (discardAction as () => void)();
    assert.equal(location.href, 'https://vault.example.test/vault#/generator');
    uninstall();
  } finally {
    restoreHash();
    restorePop();
    restoreDocument();
    restoreWindow();
  }
});

test('F3: connector stop during the ceremony suppresses its result; start re-runs', async () => {
  const posted: string[] = [];
  let messageHandler: ((event: unknown) => void) | null = null;
  const button = {
    textContent: '',
    onclick: null as unknown,
    setAttribute: () => {},
  };
  const credential = {
    id: 'cred-id',
    rawId: Uint8Array.from([1, 2, 3]).buffer,
    type: 'public-key',
    getClientExtensionResults: () => ({}),
    response: {
      authenticatorData: Uint8Array.from([4, 5]).buffer,
      clientDataJSON: Uint8Array.from([6, 7]).buffer,
      signature: Uint8Array.from([8, 9]).buffer,
    },
  };
  let getCalls = 0;
  let resolveFirst: ((value: unknown) => void) | null = null;
  let firstSignal: AbortSignal | undefined;
  const parent = { postMessage: (message: string) => { posted.push(message); } };
  const data = Buffer.from(JSON.stringify({
    data: JSON.stringify({ challenge: 'AQID', rpId: 'vault.example.test' }),
  }), 'utf8').toString('base64');
  const fakeWindow = {
    location: {
      search: `?parent=${encodeURIComponent('https://vault.example.test/frame')}&data=${encodeURIComponent(data)}`,
      hostname: 'vault.example.test',
      origin: 'https://vault.example.test',
      ancestorOrigins: [],
    },
    parent,
    PublicKeyCredential: class {},
    addEventListener: (_type: string, fn: (event: unknown) => void) => { messageHandler = fn; },
  };
  const restores = [
    defineGlobal('window', fakeWindow),
    defineGlobal('document', {
      readyState: 'complete',
      getElementById: () => button,
      addEventListener: () => {},
    }),
    defineGlobal('navigator', {
      userAgent: 'Chrome',
      credentials: {
        get: (options: { signal?: AbortSignal }) => {
          getCalls += 1;
          if (getCalls === 1) {
            firstSignal = options.signal;
            return new Promise((resolve) => { resolveFirst = resolve; });
          }
          return Promise.resolve(credential);
        },
      },
    }),
  ];
  try {
    await import('../webapp/public/webauthn-connector.js?deep55440-batch4');
    // Auto-execute started the ceremony.
    assert.equal(getCalls, 1);
    assert.ok(messageHandler);
    const send = messageHandler as (event: unknown) => void;
    send({ source: parent, origin: 'https://vault.example.test', data: 'stop' });
    assert.equal(firstSignal?.aborted, true);
    // The authenticator still resolves (abort unsupported/late):
    // its success must not be posted to the stopped parent.
    (resolveFirst as (value: unknown) => void)(credential);
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.deepEqual(posted.filter((m) => m.startsWith('success|')), []);
    // Explicit start re-runs and posts.
    send({ source: parent, origin: 'https://vault.example.test', data: 'start' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(getCalls, 2);
    assert.equal(posted.filter((m) => m.startsWith('success|')).length, 1);
  } finally {
    for (const restore of restores.reverse()) restore();
  }
});

test('F2/G1/G5: vite SW connector scripts network-first, deny sync, LICENSE allowlist', () => {
  const vite = read('webapp/vite.config.ts');
  assert.match(vite, /async function networkFirstConnectorScript\(request\)/);
  assert.match(vite, /CONNECTOR_SCRIPT_PATHS\.has\(url\.pathname\)[\s\S]{0,200}networkFirstConnectorScript\(request\)/);
  // Connector-script handling precedes the cache-first static path.
  assert.ok(vite.indexOf('networkFirstConnectorScript(request)')
    < vite.indexOf('event.respondWith(cacheFirst(request))'));
  assert.match(vite, /const extensionlessLicense = rel === 'payment-logos\/LICENSE';/);
  assert.doesNotMatch(vite, /extensionlessLicense = entry\.name === 'LICENSE'/);
  for (const pattern of [
    "'**/id_*'", "'**/.mcp.json'", "'**/settings.json'", "'**/.claude/**'",
    "'**/.cursor/**'", "'**/.vscode/**'", "'**/*.log'", "'**/tmp/**'",
    "'**/.tmp/**'", "'**/*-export.zip'", "'**/bitwarden.csv'",
    "'**/my-passwords.txt'", "'**/*recovery-key*.json'",
    "'**/bitkey-recovery*.json'", "'**/*backup_settings*'",
    "'**/*backup_destination*'", "'**/*-export.xml'", "'**/*_export.xml'",
    "'**/bitkey*.tar.gz'", "'**/credentials'", "'**/secrets'",
    "'**/*.kubeconfig'",
  ]) {
    assert.match(vite, new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), pattern);
  }
});

test('F10: aria-current role, checkbox select names, generator output, QR alt, busy', () => {
  const vaultList = read('webapp/src/components/vault/VaultListPanel.tsx');
  assert.doesNotMatch(vaultList, /<div\s+aria-current=/);
  assert.match(vaultList, /className="row-main" aria-current=\{props\.selected \? 'true' : undefined\}/);
  assert.match(vaultList, /aria-label=\{t\('txt_select_device_name', \{ name: props\.cipher\.decName/);
  const sends = read('webapp/src/components/SendsPage.tsx');
  assert.doesNotMatch(sends, /aria-current=\{selectedId === send\.id \? 'true' : undefined\}\s+className=/);
  assert.match(sends, /className="row-main"\s+aria-current=\{selectedId === send\.id \? 'true' : undefined\}/);
  assert.match(sends, /aria-label=\{t\('txt_select_device_name', \{ name: send\.decName/);
  const generator = read('webapp/src/components/PasswordGeneratorPage.tsx');
  assert.match(generator, /<output className=\{`generator-value[\s\S]{0,120}aria-live="off" tabIndex=\{0\}>/);
  assert.doesNotMatch(generator, /<output[^>]*aria-label=/);
  assert.match(generator, /aria-busy=\{sshKeyLoading\}/);
  const authViews = read('webapp/src/components/AuthViews.tsx');
  assert.match(authViews, /aria-busy=\{unlockBusy \|\| passkeyBusy \|\| props\.unlockPreparing\}/);
  assert.match(authViews, /aria-busy=\{registerBusy\}/);
  assert.match(authViews, /aria-busy=\{loginBusy \|\| passkeyBusy\}/);
  assert.match(read('webapp/src/components/SettingsPage.tsx'),
    /alt=\{t\('txt_totp_qr_code_alt'\)\}/);
  for (const locale of ['en', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv', 'zh-CN', 'zh-TW']) {
    assert.match(read(`webapp/src/lib/i18n/locales/${locale}.ts`),
      /"txt_totp_qr_code_alt": "[^"]+"/, locale);
  }
});
