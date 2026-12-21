import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import preact from '@preact/preset-vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, type Plugin } from 'vite';

const rootDir = fileURLToPath(new URL('.', import.meta.url));

function buildServiceWorkerSource(precacheUrls: string[], version: string): string {
  return `const CACHE_VERSION = ${JSON.stringify(`nodewarden-pwa-${version}`)};
const APP_SHELL_CACHE = \`\${CACHE_VERSION}-shell\`;
const RUNTIME_CACHE = \`\${CACHE_VERSION}-runtime\`;

const PRECACHE_URLS = ${JSON.stringify(precacheUrls, null, 2)};
const CRITICAL_SHELL_URLS = ['/', '/index.html'];
const STATIC_PATH_RE = /^\\/(?:assets\\/|payment-logos\\/|icon-|logo-|favicon|apple-touch-icon|nodewarden-|manifest\\.webmanifest$)/;
const NEVER_CACHE_PATH_RE = /^\\/(?:api|identity|setup|config|notifications|icons|\\.well-known|cdn-cgi)(?:\\/|$)/;
const OFFLINE_FALLBACK_HTML = '<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Bitkey</title><style>html,body{height:100%;margin:0;background:#eef4ff;color:#0f172a;font-family:ui-sans-serif,system-ui,sans-serif}.boot-screen{min-height:100%;display:grid;place-items:center;padding:24px;box-sizing:border-box}.boot-card{width:min(420px,100%);display:grid;gap:12px;justify-items:center;padding:28px;border:1px solid rgba(148,163,184,.35);border-radius:22px;background:rgba(255,255,255,.86);box-shadow:0 20px 45px rgba(15,23,42,.1)}.boot-logo{width:74px;height:58px;object-fit:contain}.boot-title{font-weight:700}.boot-sub{color:#475569;text-align:center;font-size:14px;line-height:1.5}</style></head><body><div class="boot-screen"><div class="boot-card"><img class="boot-logo" src="/nodewarden-logo.svg" alt=""><div class="boot-title">Bitkey</div><div class="boot-sub">Offline cache is not ready on this device. Open Bitkey once while online, then try offline again.</div></div></div></body></html>';

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(APP_SHELL_CACHE)
      .then(async (cache) => {
        await cache.addAll(CRITICAL_SHELL_URLS);
        const nonCriticalUrls = PRECACHE_URLS.filter((url) => !CRITICAL_SHELL_URLS.includes(url));
        await Promise.allSettled(nonCriticalUrls.map((url) => cache.add(url)));
      })
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys
          .filter((key) => key.startsWith('nodewarden-pwa-') && key !== APP_SHELL_CACHE && key !== RUNTIME_CACHE)
          .map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

function isSameOriginHttpGet(request) {
  if (request.method !== 'GET') return false;
  const url = new URL(request.url);
  return url.origin === self.location.origin;
}

function isCacheableResponse(response) {
  return response && response.ok && (response.type === 'basic' || response.type === 'default');
}

async function networkFirstNavigation(request) {
  let response;
  try {
    response = await fetch(request);
  } catch {
    // Offline: the cached shell is the only option.
    return { response: await cachedAppShell(request), warming: Promise.resolve() };
  }
  // A manual-redirect navigation surfaces redirects as an opaque response;
  // hand it back untouched so the browser follows it.
  if (response.type === 'opaqueredirect') {
    return { response, warming: Promise.resolve() };
  }
  let warming = Promise.resolve();
  if (isCacheableResponse(response)) {
    const cache = await caches.open(APP_SHELL_CACHE);
    await cache.put('/', response.clone());
    await cache.put('/index.html', response.clone());
    warming = warmStaticDependencies(response.clone());
  }
  if (response.ok) return { response, warming };
  // Server error (e.g. mid-deploy): prefer the last known-good shell.
  const cached = await cachedAppShell(request, false);
  return { response: cached || response, warming };
}

async function warmStaticDependencies(response) {
  try {
    const html = await response.text();
    const runtimeCache = await caches.open(RUNTIME_CACHE);
    const urls = Array.from(html.matchAll(/\\b(?:src|href)=["']([^"']+)["']/g))
      .map((match) => {
        try {
          return new URL(match[1], self.location.origin);
        } catch {
          return null;
        }
      })
      .filter((url) => url && url.origin === self.location.origin && STATIC_PATH_RE.test(url.pathname))
      .map((url) => url.pathname + url.search);
    await Promise.allSettled(Array.from(new Set(urls)).map((url) => runtimeCache.add(url)));
    await trimRuntimeCache(runtimeCache, 120);
  } catch {
    // Dependency warming is best-effort; never slow or break navigation for it.
  }
}

async function cachedAppShell(request, withOfflineFallback = true) {
  const cache = await caches.open(APP_SHELL_CACHE);
  const url = new URL(request.url);
  const cached =
    (await cache.match(request, { ignoreSearch: true }))
    || (await cache.match(url.pathname, { ignoreSearch: true }))
    || (await cache.match('/'))
    || (await cache.match('/index.html'));
  if (cached || !withOfflineFallback) return cached || null;
  return new Response(OFFLINE_FALLBACK_HTML, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=UTF-8' },
  });
}

async function connectorNavigation(request) {
  const runtimeCache = await caches.open(RUNTIME_CACHE);
  try {
    const response = await fetch(request);
    if (isCacheableResponse(response)) {
      await runtimeCache.put(request, response.clone());
      await trimRuntimeCache(runtimeCache, 120);
    }
    return response;
  } catch {
    const shellCache = await caches.open(APP_SHELL_CACHE);
    const cached =
      (await shellCache.match(request, { ignoreSearch: true }))
      || (await runtimeCache.match(request, { ignoreSearch: true }));
    return cached || new Response('WebAuthn connector is unavailable while offline.', {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=UTF-8' },
    });
  }
}

async function trimRuntimeCache(cache, maxEntries) {
  const keys = await cache.keys();
  if (keys.length <= maxEntries) return;
  await Promise.all(keys.slice(0, keys.length - maxEntries).map((key) => cache.delete(key)));
}

async function cacheFirst(request) {
  const shellCache = await caches.open(APP_SHELL_CACHE);
  const cachedShell = await shellCache.match(request);
  if (cachedShell) return cachedShell;

  const runtimeCache = await caches.open(RUNTIME_CACHE);
  const cachedRuntime = await runtimeCache.match(request);
  if (cachedRuntime) return cachedRuntime;

  const response = await fetch(request);
  if (isCacheableResponse(response)) {
    void runtimeCache.put(request, response.clone()).then(() => trimRuntimeCache(runtimeCache, 120));
  }
  return response;
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (!isSameOriginHttpGet(request)) return;

  const url = new URL(request.url);
  if (NEVER_CACHE_PATH_RE.test(url.pathname)) return;

  // Connector navigations are protocol pages, not application routes. They must
  // never be replaced with the SPA shell, even when the device is offline.
  if (url.pathname.endsWith('-connector.html')) {
    event.respondWith(connectorNavigation(request));
    return;
  }

  if (request.mode === 'navigate') {
    // Network-first: a fresh shell (and its hashed assets) wins whenever the
    // server is reachable, so a deploy takes effect on the next navigation
    // instead of one stale load later. The cached shell is only the
    // offline / server-error fallback.
    const navigation = networkFirstNavigation(request);
    event.respondWith(navigation.then((result) => result.response));
    event.waitUntil(navigation.then((result) => result.warming).catch(() => {}));
    return;
  }

  if (STATIC_PATH_RE.test(url.pathname) || request.destination === 'script' || request.destination === 'style' || request.destination === 'font' || request.destination === 'image' || request.destination === 'worker') {
    event.respondWith(cacheFirst(request));
  }
});
`;
}

function hashPublicDirContents(hash: ReturnType<typeof createHash>, dir: string, prefix = ''): void {
  const entries = readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      hashPublicDirContents(hash, path.join(dir, entry.name), relative);
    } else if (entry.isFile()) {
      hash.update(`\npublic:${relative}\n`);
      hash.update(readFileSync(path.join(dir, entry.name)));
    }
  }
}

type BundleContents = Record<
  string,
  { type: 'chunk'; code: string } | { type: 'asset'; source: string | Uint8Array }
>;

function buildCacheVersion(isDemo: boolean, urls: string[], bundle: BundleContents): string {
  const hash = createHash('sha256');
  hash.update(`${isDemo ? 'demo' : 'app'}\n${urls.join('\n')}`);
  // Hash actual file contents, not just names: unhashed files (public/ files
  // copied verbatim, index.html, connector pages and scripts) must bump the
  // cache version when their bytes change, or cache-first serving would keep
  // the stale copy indefinitely.
  for (const fileName of Object.keys(bundle).sort()) {
    if (fileName === 'sw.js') continue;
    const output = bundle[fileName];
    hash.update(`\nbundle:${fileName}\n`);
    hash.update(output.type === 'chunk' ? output.code : output.source);
  }
  hashPublicDirContents(hash, path.resolve(rootDir, 'public'));
  // A service-worker strategy change must also purge the old caches.
  hash.update(buildServiceWorkerSource(urls, ''));
  return `${isDemo ? 'demo' : 'app'}-${hash.digest('hex').slice(0, 16)}`;
}

function pwaServiceWorkerPlugin(isDemo: boolean): Plugin {
  return {
    name: 'nodewarden-pwa-service-worker',
    generateBundle(_, bundle) {
      const urls = new Set<string>([
        '/',
        '/index.html',
        '/vault',
        '/manifest.webmanifest',
        '/nodewarden-logo.svg',
        '/nodewarden-logo-bg.svg',
        '/nodewarden-wordmark.svg',
        '/favicon.ico',
        '/favicon-32.png',
        '/apple-touch-icon.png',
        '/icon-192.png',
        '/icon-512.png',
        '/logo-64.png',
        // Connector pages and their external scripts: precached so the
        // offline fallback in connectorNavigation has a current copy, and
        // refreshed whenever their contents bump the cache version.
        '/webauthn-connector.html',
        '/webauthn-connector.js',
        '/webauthn-fallback-connector.html',
        '/webauthn-fallback-connector.js',
        '/webauthn-mobile-connector.html',
        '/webauthn-mobile-connector.js',
      ]);
      const buildUrls = new Set<string>(urls);

      for (const [fileName, output] of Object.entries(bundle)) {
        if (output.type !== 'chunk' && output.type !== 'asset') continue;
        if (fileName === 'sw.js' || fileName === 'robots.txt') continue;
        if (fileName.endsWith('.map')) continue;
        buildUrls.add(`/${fileName}`);
      }

      const sortedUrls = Array.from(buildUrls).sort();
      const version = buildCacheVersion(isDemo, sortedUrls, bundle);
      this.emitFile({
        type: 'asset',
        fileName: 'sw.js',
        source: buildServiceWorkerSource(sortedUrls, version),
      });
    },
  };
}

function searchIndexPolicyPlugin(isDemo: boolean): Plugin {
  return {
    name: 'nodewarden-search-index-policy',
    transformIndexHtml(html: string) {
      if (isDemo) return html;
      return html.replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1.0" />',
        '<meta name="viewport" content="width=device-width, initial-scale=1.0" />\n    <meta name="robots" content="noindex, nofollow, noarchive, nosnippet" />'
      );
    },
    generateBundle() {
      this.emitFile({
        type: 'asset',
        fileName: 'robots.txt',
        source: isDemo
          ? 'User-agent: *\nAllow: /\n'
          : 'User-agent: *\nDisallow: /\n',
      });
    },
  };
}

export default defineConfig(({ mode }) => {
  const isDemo = mode === 'demo';

  return {
    root: rootDir,
    plugins: [preact(), tailwindcss(), {
      name: 'nodewarden-development-csp',
      apply: 'serve',
      // Preact's development refresh preamble is inline. Production keeps the
      // strict source policy and uses only the external bundled scripts.
      transformIndexHtml(html) {
        return html.replace("script-src 'self';", "script-src 'self' 'unsafe-inline';");
      },
    }, searchIndexPolicyPlugin(isDemo), pwaServiceWorkerPlugin(isDemo)],
    define: {
      __NODEWARDEN_DEMO__: JSON.stringify(isDemo),
      __BITKEY_ENABLE_API_KEY__: JSON.stringify(process.env.ENABLE_API_KEY === '1'),
      __BITKEY_ENABLE_SEND__: JSON.stringify(process.env.ENABLE_SEND === '1'),
      __BITKEY_ENABLE_INVITES__: JSON.stringify(process.env.ENABLE_INVITES === '1'),
    },
    resolve: {
      alias: {
        '@/lib/demo': path.resolve(rootDir, isDemo ? 'src/lib/demo.ts' : 'src/lib/demo.empty.ts'),
        '@/lib/demo-brand-icons': path.resolve(
          rootDir,
          isDemo ? 'src/lib/demo-brand-icons.ts' : 'src/lib/demo.empty.ts'
        ),
        '@': path.resolve(rootDir, 'src'),
        '@shared': path.resolve(rootDir, '../shared'),
      },
    },
    build: {
      outDir: path.resolve(rootDir, '../dist'),
      emptyOutDir: true,
      sourcemap: false,
      target: 'esnext',
      chunkSizeWarningLimit: 800,
      rolldownOptions: {
        checks: {
          pluginTimings: false,
        },
        output: {
          codeSplitting: {
            groups: [
              {
                name: 'shared',
                minShareCount: 2,
                minSize: 50 * 1024,
                priority: 10,
              },
              {
                name(id) {
                  const normalized = id.replace(/\\/g, '/');
                  const localeMatch = normalized.match(/\/src\/lib\/i18n\/locales\/(.+)\.ts$/);
                  return localeMatch && localeMatch[1] !== 'en' ? `i18n-${localeMatch[1]}` : null;
                },
                test: /[\\/]src[\\/]lib[\\/]i18n[\\/]locales[\\/]/,
                priority: 20,
              },
            ],
          },
        },
      },
    },
    server: {
      port: 5173,
      fs: {
        allow: [path.resolve(rootDir, '..')],
      },
      proxy: {
        '/api': 'http://127.0.0.1:8787',
        '/identity': 'http://127.0.0.1:8787',
        '/setup': 'http://127.0.0.1:8787',
        '/icons': 'http://127.0.0.1:8787',
        '/config': 'http://127.0.0.1:8787',
        '/notifications': 'http://127.0.0.1:8787',
        '/.well-known': 'http://127.0.0.1:8787',
      },
    },
  };
});
