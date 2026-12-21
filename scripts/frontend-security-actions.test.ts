import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createAuthedFetch, deleteAuthorizedDevice, deleteAuthorizedDevices, trustAuthorizedDevicePermanently, getApiKey, rotateApiKey } from '../webapp/src/lib/api/auth';
import { errorResponse, identityErrorResponse } from '../src/utils/response';
import { validateMasterPasswordBreached, validateMasterPasswordStrength } from '../webapp/src/lib/password-security';

test('master password gate enforces length, character classes and rejects common passwords', () => {
  assert.equal(validateMasterPasswordStrength('Admin123456'), 'txt_master_password_too_short');
  assert.equal(validateMasterPasswordStrength('1234567890123456'), 'txt_master_password_too_predictable');
  assert.equal(validateMasterPasswordStrength('adminadminadmin1A!'), 'txt_master_password_common_fragment');
  assert.equal(validateMasterPasswordStrength('correct horse battery staple'), 'txt_master_password_missing_classes');
  assert.equal(validateMasterPasswordStrength('AAAAAAAAAAAAAAA1a!'), 'txt_master_password_low_variety');
  assert.ok(validateMasterPasswordStrength('Kd9#AbcdefghiXz2!', 'abcdefghi@example.test')?.startsWith('txt_master_password_'));
  assert.equal(validateMasterPasswordStrength('Tr7!vQ9#zLmP2xKd'), null);
});

test('breach check rejects a leaked password and tolerates an unavailable service', async () => {
  const hash = '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8';
  const leaked = async (input: RequestInfo | URL) => {
    assert.ok(String(input).endsWith(hash.slice(0, 5)));
    return new Response(`0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${hash.slice(5)}:12345`);
  };
  const clean = async () => new Response('0018A45C4D1DEF81644B54AB7F969B88D65:1');
  const offline = async () => { throw new Error('network down'); };
  assert.equal(await validateMasterPasswordBreached('password', leaked as typeof fetch), 'txt_master_password_breached');
  assert.equal(await validateMasterPasswordBreached('password', clean as typeof fetch), null);
  assert.equal(await validateMasterPasswordBreached('password', offline as typeof fetch), null);
});

test('device mutation clients carry master-password proof for every stored-device target', async () => {
  const requests: Request[] = [];
  const fetcher = async (path: string | Request, init?: RequestInit) => {
    requests.push(new Request('https://vault.test' + path, init));
    return Response.json({});
  };
  await trustAuthorizedDevicePermanently(fetcher as any, 'device/id', 'derived-proof');
  await deleteAuthorizedDevice(fetcher as any, 'device/id', 'derived-proof');
  await deleteAuthorizedDevices(fetcher as any, [{ identifier: 'one', hasStoredDevice: true }, { identifier: 'two', hasStoredDevice: true }], 'derived-proof');
  assert.equal(requests.length, 4);
  for (const request of requests) {
    assert.equal(request.headers.get('content-type'), 'application/json');
    assert.deepEqual(await request.json(), { masterPasswordHash: 'derived-proof' });
  }
});

test('API-key client differentiates one-time creation, existing hidden keys and rotation', async () => {
  const responses = [{ apiKey: 'first-secret', hasApiKey: true }, { apiKey: null, hasApiKey: true }, { apiKey: 'rotated-secret', hasApiKey: true }];
  const fetcher = async (_path: unknown, init?: RequestInit) => {
    assert.deepEqual(JSON.parse(String(init?.body)), { masterPasswordHash: 'derived-proof' });
    return Response.json(responses.shift());
  };
  assert.equal(await getApiKey(fetcher as any, 'derived-proof'), 'first-secret');
  assert.equal(await getApiKey(fetcher as any, 'derived-proof'), null);
  assert.equal(await rotateApiKey(fetcher as any, 'derived-proof'), 'rotated-secret');
});

function stubFetch(handler: (input: string, init?: RequestInit) => Promise<Response>): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: unknown, init?: RequestInit) => handler(String(input), init)) as typeof fetch;
  return () => { globalThis.fetch = original; };
}

function stubLocalStorage(): () => void {
  const original = (globalThis as any).localStorage;
  const store = new Map<string, string>();
  (globalThis as any).localStorage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => { store.set(key, value); },
    removeItem: (key: string) => { store.delete(key); },
  };
  return () => { (globalThis as any).localStorage = original; };
}

const baseSession = (refreshToken: string) => ({
  email: 'user@example.test',
  accessToken: 'old-access',
  refreshToken,
  authMode: 'token',
  symEncKey: 'enc-key',
  symMacKey: 'mac-key',
}) as any;

test('authedFetch never replays non-idempotent POST/PATCH after 429, 5xx or network error', async () => {
  for (const [method, respond] of [
    ['POST', async () => new Response('err', { status: 500 })],
    ['POST', async () => new Response('err', { status: 429 })],
    ['PATCH', async () => { throw new Error('network down'); }],
    ['POST', async () => { throw new Error('network down'); }],
  ] as const) {
    let calls = 0;
    const restore = stubFetch(async () => { calls += 1; return respond(); });
    try {
      const authedFetch = createAuthedFetch(() => baseSession(`rt-${method}-${calls}`), () => {});
      await authedFetch('/api/ciphers', { method, body: '{}' }).catch(() => undefined);
      assert.equal(calls, 1, `${method} must be sent exactly once`);
    } finally {
      restore();
    }
  }
});

test('authedFetch still retries idempotent GET/PUT/DELETE after 429, 5xx or network error', async () => {
  for (const [method, fail] of [
    ['GET', async () => new Response('err', { status: 500 })],
    ['PUT', async () => { throw new Error('network down'); }],
    ['DELETE', async () => new Response('err', { status: 429 })],
    ['HEAD', async () => new Response('err', { status: 503 })],
  ] as const) {
    let calls = 0;
    const restore = stubFetch(async () => {
      calls += 1;
      return calls === 1 ? fail() : new Response('ok', { status: 200 });
    });
    try {
      const authedFetch = createAuthedFetch(() => baseSession(`rt-retry-${method}`), () => {});
      const resp = await authedFetch('/api/ciphers', { method });
      assert.equal(resp.status, 200);
      assert.equal(calls, 2, `${method} should retry once then succeed`);
    } finally {
      restore();
    }
  }
});

test('401 refresh completing after lock does not resurrect the unlocked session', async () => {
  let session: any = baseSession('rt-lock-guard');
  let generation = 0;
  const applied: unknown[] = [];
  let apiCalls = 0;
  let resolveRefresh!: (resp: Response) => void;
  const restore = stubFetch(async (input) => {
    if (input.includes('/identity/connect/token')) {
      return new Promise<Response>((resolve) => { resolveRefresh = resolve; });
    }
    apiCalls += 1;
    return new Response('unauthorized', { status: 401 });
  });
  try {
    const authedFetch = createAuthedFetch(
      () => session,
      (next) => { applied.push(next); session = next; },
      { getSessionGeneration: () => generation }
    );
    const pending = authedFetch('/api/sync');
    await new Promise((resolve) => setTimeout(resolve, 10));
    // User locks while the refresh is in flight: keys stripped, generation bumped.
    generation += 1;
    session = { ...session };
    delete session.symEncKey;
    delete session.symMacKey;
    resolveRefresh(Response.json({ access_token: 'new-access', refresh_token: 'rt-lock-guard-2' }));
    await assert.rejects(pending);
    assert.deepEqual(applied, [], 'refresh must not setSession after lock');
    assert.equal(session.symEncKey, undefined, 'locked session must stay locked');
    assert.equal(apiCalls, 1, 'request must not be replayed after lock');
  } finally {
    restore();
  }
});

test('401 refresh completing after logout does not resurrect the session', async () => {
  let session: any = baseSession('rt-logout-guard');
  const applied: unknown[] = [];
  let resolveRefresh!: (resp: Response) => void;
  const restore = stubFetch(async (input) => {
    if (input.includes('/identity/connect/token')) {
      return new Promise<Response>((resolve) => { resolveRefresh = resolve; });
    }
    return new Response('unauthorized', { status: 401 });
  });
  try {
    const authedFetch = createAuthedFetch(() => session, (next) => { applied.push(next); session = next; });
    const pending = authedFetch('/api/sync');
    await new Promise((resolve) => setTimeout(resolve, 10));
    session = null;
    resolveRefresh(Response.json({ access_token: 'new-access', refresh_token: 'rt-logout-guard-2' }));
    await assert.rejects(pending);
    assert.deepEqual(applied, []);
    assert.equal(session, null);
  } finally {
    restore();
  }
});

test('401 refresh still applies and replays when the session is untouched', async () => {
  let session: any = baseSession('rt-refresh-ok');
  let apiCalls = 0;
  const restoreFetch = stubFetch(async (input, init) => {
    if (input.includes('/identity/connect/token')) {
      return Response.json({ access_token: 'new-access', refresh_token: 'rt-refresh-ok-2' });
    }
    apiCalls += 1;
    const auth = new Headers(init?.headers).get('Authorization');
    return auth === 'Bearer new-access'
      ? new Response('ok', { status: 200 })
      : new Response('unauthorized', { status: 401 });
  });
  const restoreStorage = stubLocalStorage();
  try {
    const authedFetch = createAuthedFetch(() => session, (next) => { session = next; }, { getSessionGeneration: () => 0 });
    const resp = await authedFetch('/api/sync');
    assert.equal(resp.status, 200);
    assert.equal(apiCalls, 2);
    assert.equal(session.accessToken, 'new-access');
    assert.equal(session.symEncKey, 'enc-key');
  } finally {
    restoreFetch();
    restoreStorage();
  }
});

test('API error shape carries official top-level message plus legacy fields', async () => {
  const body = await errorResponse('Something broke', 400).json() as any;
  assert.equal(body.message, 'Something broke');
  assert.equal(body.error, 'Something broke');
  assert.equal(body.error_description, 'Something broke');
  assert.deepEqual(body.ErrorModel, { Message: 'Something broke', Object: 'error' });

  const identity = await identityErrorResponse('Invalid grant reason', 'invalid_grant', 400).json() as any;
  assert.equal(identity.message, 'Invalid grant reason');
  assert.equal(identity.error, 'invalid_grant');
  assert.equal(identity.error_description, 'Invalid grant reason');
  assert.equal(identity.ErrorModel.Message, 'Invalid grant reason');
});

test('step-up rejections tell official-client users to use the Web Vault', async () => {
  for (const raw of ['Two-factor step-up verification failed.', 'Two-factor step-up verification is required']) {
    const body = await errorResponse(raw, 400).json() as any;
    assert.match(body.message, /Two-factor step-up verification/);
    assert.match(body.message, /Web Vault/);
    assert.equal(body.error_description, body.message);
    assert.equal(body.ErrorModel.Message, body.message);
  }
  const other = await errorResponse('Invalid password', 400).json() as any;
  assert.equal(other.message, 'Invalid password');
});

test('auto-lock return path checks elapsed time instead of resetting the timer', () => {
  const app = readFileSync(new URL('../webapp/src/App.tsx', import.meta.url), 'utf8');
  assert.match(app, /const elapsedMs = Date\.now\(\) - lastActivityAt;/);
  assert.match(app, /if \(elapsedMs >= timeoutMs\) \{[\s\S]*?runTimeoutAction\(\);/);
  assert.doesNotMatch(app, /visibilityState === 'visible'\) markActivity\(\)/);
  assert.match(app, /sessionGenerationRef\.current \+= 1;/);
});
