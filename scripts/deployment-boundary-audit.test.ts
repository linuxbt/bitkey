import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { Buffer } from 'node:buffer';
import ts from 'typescript';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import { StorageService } from '../src/services/storage';
import { AuthService } from '../src/services/auth';
import { handleAdminClearAuditLogs } from '../src/handlers/admin';
import type { Env, User } from '../src/types';
import { NotificationsHub } from '../src/durable/notifications-hub';

test('notification hubs cap connections, bound frames and close established sessions on logout', async () => {
  const closed: number[] = [];
  const sockets = [false, true].map(handshakeComplete => ({
    deserializeAttachment: () => ({ kind: 'user', handshakeComplete, protocol: 'json' }),
    send() {}, close: (code: number) => { closed.push(code); },
  }));
  const hub = Object.create(NotificationsHub.prototype) as NotificationsHub;
  (hub as any).ctx = { getWebSockets: () => sockets };
  const logout = await hub.fetch(new Request('https://notifications/internal/notify', {
    method: 'POST', body: JSON.stringify({ userId: 'owner', updateType: 11 }),
  }));
  assert.equal(logout.status, 204);
  assert.deepEqual(closed, [1008, 1008]);
  await hub.webSocketMessage(sockets[0] as unknown as WebSocket, 'x'.repeat(65537));
  assert.equal(closed.at(-1), 1009);
  for (const [pathname, count] of [['/notifications/hub?nw_uid=owner', 32]] as const) {
    (hub as any).ctx = { getWebSockets: () => Array(count).fill(sockets[0]) };
    const response = await hub.fetch(new Request('https://notifications' + pathname, { headers: { Upgrade: 'websocket' } }));
    assert.equal(response.status, 429);
  }
});

test('local restore, remote restore and exports reject the same active backup lease', async ctx => {
  const entries = new Map<string, unknown>([['backup.job.state.v1', { token: 'existing', expiresAtMs: Date.now() + 60000 }]]);
  const storage: any = {
    get: async (key: string) => entries.get(key),
    put: async (key: string, value: unknown) => { entries.set(key, value); },
    delete: async (key: string) => entries.delete(key),
  };
  storage.transaction = async (fn: any) => fn(storage);
  const state = { storage } as unknown as DurableObjectState;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({ id: 'admin', role: 'admin', status: 'active' }) as User);
  const env = { NOTIFICATIONS_HUB: { idFromName: () => 'notification', get: () => ({ fetch: async () => new Response() }) } } as unknown as Env;
  const runner = new BackupTransferRunner(state, env);
  for (const endpoint of ['restore-local-backup', 'restore-remote-backup', 'run-configured-backup', 'run-scheduled-backups']) {
    const response = await runner.fetch(new Request('https://backup/internal/' + endpoint, {
      method: 'POST', headers: { 'X-Backup-Actor': 'admin' }, body: JSON.stringify({ actorUserId: 'admin' }),
    }));
    assert.equal(response.status, 409, endpoint);
  }
  assert.equal((entries.get('backup.job.state.v1') as any).token, 'existing');
  entries.clear();
  const invalid = await runner.fetch(new Request('https://backup/internal/restore-local-backup', {
    method: 'POST', headers: { 'X-Backup-Actor': 'admin' }, body: 'invalid archive',
  }));
  assert.equal(invalid.status, 400);
  assert.equal(entries.has('backup.job.state.v1'), false, 'failed restores release their lease');
});

test('clearing audit history requires fresh proof before deleting any row', async ctx => {
  const actor = { id: 'admin', role: 'admin', status: 'active', masterPasswordHash: 'stored', email: 'admin@example.test', securityStamp: 'stamp' } as User;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => actor);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (proof: string) => proof === 'correct');
  // The handler clears via the repo function on env.DB directly;
  // count the delete batches on a fake DB (3 rows, then done).
  let clearCalls = 0;
  const fakeDb = {
    prepare: (sql: string) => ({
      bind: () => ({
        run: async () => {
          if (sql.startsWith('DELETE FROM audit_logs')) {
            clearCalls += 1;
            return { success: true, meta: { changes: 3 } };
          }
          return { success: true, meta: { changes: 0 } };
        },
        first: async () => null,
        all: async () => ({ success: true, results: [] }),
      }),
    }),
    batch: async (statements: any[]) => Promise.all(statements.map((st) => st.run())),
  };
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  const submit = (masterPasswordHash?: string) => handleAdminClearAuditLogs(new Request('https://vault/api/admin/audit', {
    method: 'DELETE', body: JSON.stringify({ masterPasswordHash }),
  }), { DB: fakeDb } as unknown as Env, actor);
  assert.equal((await submit()).status, 400);
  assert.equal((await submit('wrong')).status, 400);
  assert.equal(clearCalls, 0);
  const response = await submit('correct');
  assert.equal(response.status, 200);
  const cleared = await response.json() as any;
  assert.equal(cleared.deleted, 3);
  assert.equal(cleared.truncated, false);
  assert.equal(clearCalls, 1);
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
});

test('KV provisioning rejects malicious project names before invoking Wrangler (deep480)', () => {
  const calls: { file: string; args: string[]; options: any }[] = [];
  const title = 'vault$(whoami)&other';
  let config = `name = "${title}"\n[[kv_namespaces]]\nbinding = "ATTACHMENTS_KV"\n`;
  const id = 'a'.repeat(32);
  const modules: Record<string, unknown> = {
    'node:buffer': { Buffer },
    'node:path': path,
    'node:fs': {
      readFileSync: () => config,
      writeFileSync: (_file: string, value: string) => { config = value; },
      // ensure-kv reads the config through a single fd now.
      openSync: () => 3,
      closeSync: () => {},
      fstatSync: () => ({ size: Buffer.byteLength(config), nlink: 1, mode: 0o644 }),
      readSync: (_fd: number, buffer: Buffer, offset: number, length: number, position: number) =>
        Buffer.from(config).copy(buffer, offset, position, position + length),
    },
    'node:child_process': { execFileSync(file: string, args: string[], options: any) {
      calls.push({ file, args, options });
      return args.at(-1) === 'list' ? '[]' : `id = "${id}"`;
    } },
  };
  assert.throws(() => vm.runInNewContext(readFileSync('scripts/ensure-kv.cjs', 'utf8'), {
    require: (name: string) => { assert.ok(name in modules, name); return modules[name]; },
    __dirname: path.resolve('scripts'), process: { execPath: process.execPath }, console: { log() {}, warn() {} },
  }), /invalid Worker name/);
  assert.equal(calls.length, 0, 'wrangler never invoked with a malicious name');
  assert.ok(!config.includes(id));
});

test('PWA activation purges older-than-previous caches, keeps the previous pair, and never serves their connector while offline', async () => {
  const source = ts.createSourceFile('vite.config.ts', readFileSync('webapp/vite.config.ts', 'utf8'), ts.ScriptTarget.Latest, true);
  const declaration = source.statements.find(statement => ts.isFunctionDeclaration(statement) && statement.name?.text === 'buildServiceWorkerSource');
  assert.ok(declaration);
  const generator = ts.transpileModule(declaration.getText(source), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  const swSource = vm.runInNewContext(generator + '\nbuildServiceWorkerSource([], "new-release")');
  const listeners: Record<string, (event: any) => void> = {};
  const cacheNames = new Set(['nodewarden-pwa-old-runtime', 'nodewarden-pwa-runtime', 'nodewarden-pwa-new-release-shell', 'nodewarden-pwa-new-release-runtime', 'other-app']);
  const opened: string[] = [];
  vm.runInNewContext(swSource, {
    self: { addEventListener: (name: string, handler: (event: any) => void) => { listeners[name] = handler; }, location: { origin: 'https://vault.test' }, clients: { claim: async () => {} } },
    caches: { keys: async () => [...cacheNames], delete: async (name: string) => cacheNames.delete(name),
      open: async (name: string) => { opened.push(name); return { match: async () => name === 'nodewarden-pwa-runtime' ? new Response('old connector') : undefined }; } },
    URL, Response, navigator: { onLine: false }, fetch: async () => { throw new Error('offline'); },
  });
  let activation!: Promise<unknown>;
  listeners.activate({ waitUntil: (promise: Promise<unknown>) => { activation = promise; } });
  await activation;
  // The previous version's pair survives activation (a pre-deploy
  // page may still lazy-load its chunks); anything older is purged.
  assert.deepEqual([...cacheNames].sort(), ['nodewarden-pwa-new-release-runtime', 'nodewarden-pwa-new-release-shell', 'nodewarden-pwa-runtime', 'other-app']);
  let response!: Promise<Response>;
  listeners.fetch({ request: new Request('https://vault.test/webauthn-connector.html'), respondWith: (promise: Promise<Response>) => { response = promise; }, waitUntil: () => {} });
  assert.equal((await response).status, 503);
  assert.ok(opened.every(name => name.startsWith('nodewarden-pwa-new-release-')));
});

test('PWA navigation is network-first with the cached shell as offline fallback', async () => {
  const source = ts.createSourceFile('vite.config.ts', readFileSync('webapp/vite.config.ts', 'utf8'), ts.ScriptTarget.Latest, true);
  const declaration = source.statements.find(statement => ts.isFunctionDeclaration(statement) && statement.name?.text === 'buildServiceWorkerSource');
  assert.ok(declaration);
  const generator = ts.transpileModule(declaration.getText(source), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  const swSource = vm.runInNewContext(generator + '\nbuildServiceWorkerSource([], "new-release")');
  const listeners: Record<string, (event: any) => void> = {};
  const stores = new Map<string, Map<string, string>>();
  const cacheFor = (name: string) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const store = stores.get(name)!;
    const keyOf = (request: any) => typeof request === 'string' ? request : new URL(request.url).pathname;
    return {
      match: async (request: any) => store.has(keyOf(request)) ? new Response(store.get(keyOf(request)), { headers: { 'Content-Type': 'text/html' } }) : undefined,
      put: async (request: any, response: Response) => { store.set(keyOf(request), await response.text()); },
      add: async (url: string) => { store.set(url, `precached:${url}`); },
      keys: async () => [...store.keys()].map(url => ({ url })),
      delete: async (request: any) => store.delete(keyOf(request)),
    };
  };
  stores.set('nodewarden-pwa-new-release-shell', new Map([['/', 'stale shell'], ['/index.html', 'stale shell']]));
  let fetchImpl: () => Promise<Response> = async () => new Response(
    '<html><body><div id="root">fresh shell</div><script src="/assets/app-fresh.js"></script></body></html>',
    { headers: { 'Content-Type': 'text/html' } },
  );
  vm.runInNewContext(swSource, {
    self: { addEventListener: (name: string, handler: (event: any) => void) => { listeners[name] = handler; }, location: { origin: 'https://vault.test' }, clients: { claim: async () => {} }, skipWaiting: async () => {} },
    caches: { keys: async () => [...stores.keys()], delete: async (name: string) => stores.delete(name), open: async (name: string) => cacheFor(name) },
    URL, Response, fetch: (input: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (String(url).includes('/assets/')) {
        return Promise.resolve(new Response('fresh chunk', { headers: { 'Content-Type': 'text/javascript' } }));
      }
      return fetchImpl();
    },
  });
  const navigate = async () => {
    let response!: Promise<Response>;
    let settled!: Promise<unknown>;
    listeners.fetch({
      request: { url: 'https://vault.test/vault', method: 'GET', mode: 'navigate' },
      respondWith: (promise: Promise<Response>) => { response = promise; },
      waitUntil: (promise: Promise<unknown>) => { settled = promise; },
    });
    const result = await response;
    await settled;
    return result;
  };
  // Online: the fresh shell wins over the cached one and replaces it.
  assert.match(await (await navigate()).text(), /fresh shell/);
  assert.match(stores.get('nodewarden-pwa-new-release-shell')!.get('/')!, /fresh shell/);
  // Offline: the last known-good shell is served instead of an error page.
  fetchImpl = async () => { throw new Error('offline'); };
  assert.match(await (await navigate()).text(), /fresh shell/);
  // Server error: same fallback, the 500 is not shown while a shell exists.
  fetchImpl = async () => new Response('deploying', { status: 500 });
  assert.match(await (await navigate()).text(), /fresh shell/);
});

test('PWA cache version hashes bundle and public file contents', () => {
  const config = readFileSync('webapp/vite.config.ts', 'utf8');
  assert.match(config, /output\.type === 'chunk' \? output\.code : output\.source/);
  assert.match(config, /hashPublicDirContents\(hash, path\.resolve\(rootDir, 'public'\)\)/);
  assert.match(config, /'\/webauthn-fallback-connector\.js'/);
});
