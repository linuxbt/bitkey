import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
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
const NEVER_CACHE_PATH_RE = /^\\/(?:api|identity|setup|config|notifications|icons|\\.well-known|cdn-cgi|devices|auth-requests|webauthn|accounts|two-factor|fill-assist|web-bootstrap|v1)(?:\\/|$)/;
// Only known application routes may write the cached shell. A
// navigation anywhere else (a chunk, robots.txt, an unknown HTML
// endpoint, a redirect target) is served from the network but never
// stored as '/' or '/index.html', so it cannot poison the offline
// shell. Unknown extensionless routes still fall back to the cached
// shell offline (the app renders its own not-found view) without
// being allowed to replace it.
const SHELL_PATHS = new Set([
  '/', '/index.html', '/login', '/register', '/lock', '/recover-2fa',
  '/vault', '/vault/totp', '/security/password-health', '/generator',
  '/sends', '/admin', '/logs', '/security/devices',
  '/settings/security/device-management', '/backup', '/settings',
  '/settings/account', '/settings/domain-rules', '/help',
  '/backup/import-export', '/tools/import', '/tools/import-export',
  '/tools/import-data', '/import', '/import-export',
]);
const CONNECTOR_PATHS = new Set([
  '/webauthn-connector.html',
  '/webauthn-fallback-connector.html',
  '/webauthn-mobile-connector.html',
]);
const CONNECTOR_SCRIPT_PATHS = new Set([
  '/webauthn-connector.js',
  '/webauthn-fallback-connector.js',
  '/webauthn-mobile-connector.js',
]);
// Static caching is allowlisted by path shape AND extension, and a
// response is only stored/served from cache when its Content-Type
// matches that extension. An SPA-fallback HTML page returned for a
// missing hashed chunk (or any other type confusion) is therefore
// never cached as JavaScript/CSS and never served cache-first later.
const STATIC_CONTENT_TYPES = {
  js: ['text/javascript', 'application/javascript', 'application/x-javascript', 'text/ecmascript', 'application/ecmascript'],
  css: ['text/css'],
  svg: ['image/svg+xml'],
  png: ['image/png'],
  jpg: ['image/jpeg'],
  jpeg: ['image/jpeg'],
  gif: ['image/gif'],
  webp: ['image/webp'],
  avif: ['image/avif'],
  ico: ['image/x-icon', 'image/vnd.microsoft.icon', 'image/ico', 'image/x-ico'],
  webmanifest: ['application/manifest+json', 'application/json'],
  json: ['application/json', 'text/json'],
  woff: ['font/woff', 'application/font-woff'],
  woff2: ['font/woff2', 'application/font-woff2', 'application/x-font-woff2'],
  ttf: ['font/ttf', 'application/x-font-ttf'],
  otf: ['font/otf', 'application/x-font-otf'],
};
const OFFLINE_FALLBACK_HTML = '<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Bitkey</title><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; img-src \\'self\\'; style-src \\'unsafe-inline\\'; base-uri \\'none\\'; form-action \\'none\\'"><style>html,body{height:100%;margin:0;background:#eef4ff;color:#0f172a;font-family:ui-sans-serif,system-ui,sans-serif}.boot-screen{min-height:100%;display:grid;place-items:center;padding:24px;box-sizing:border-box}.boot-card{width:min(420px,100%);display:grid;gap:12px;justify-items:center;padding:28px;border:1px solid rgba(148,163,184,.35);border-radius:22px;background:rgba(255,255,255,.86);box-shadow:0 20px 45px rgba(15,23,42,.1)}.boot-logo{width:74px;height:58px;object-fit:contain}.boot-title{font-weight:700}.boot-sub{color:#475569;text-align:center;font-size:14px;line-height:1.5}</style></head><body><div class="boot-screen"><div class="boot-card"><img class="boot-logo" src="/nodewarden-logo.svg" alt=""><div class="boot-title">Bitkey</div><div class="boot-sub">Offline cache is not ready on this device. Open Bitkey once while online, then try offline again.</div></div></div></body></html>';

function pathExtension(pathname) {
  const segment = pathname.slice(pathname.lastIndexOf('/') + 1);
  const dot = segment.lastIndexOf('.');
  return dot > 0 ? segment.slice(dot + 1).toLowerCase() : '';
}

function isShellPath(pathname) {
  let normalized = pathname;
  if (pathname.length > 1) {
    let end = pathname.length;
    while (end > 0 && pathname[end - 1] === '/') end -= 1;
    normalized = pathname.slice(0, end) || '/';
  }
  return SHELL_PATHS.has(normalized)
    || /^\\/send\\/[^/]+(?:\\/[^/]+)?\\/?$/.test(pathname);
}

function isStaticPath(pathname) {
  if (CONNECTOR_SCRIPT_PATHS.has(pathname)) return true;
  const extension = pathExtension(pathname);
  if (!STATIC_CONTENT_TYPES[extension]) return false;
  if (pathname.startsWith('/assets/')) {
    return pathname.length > '/assets/'.length && !pathname.endsWith('/');
  }
  if (pathname.startsWith('/payment-logos/')) return extension === 'svg';
  if (pathname === '/manifest.webmanifest') return true;
  return /^\\/(?:icon-|logo-|favicon|apple-touch-icon|nodewarden-)[^/]*$/.test(pathname);
}

function destinationMatchesStaticPath(request, pathname) {
  const destination = request.destination || '';
  if (!destination) return true;
  const extension = pathExtension(pathname);
  if (destination === 'script' || destination === 'worker') return extension === 'js';
  if (destination === 'style') return extension === 'css';
  if (destination === 'font') return ['woff', 'woff2', 'ttf', 'otf'].includes(extension);
  if (destination === 'image') return ['svg', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico'].includes(extension);
  if (destination === 'manifest') return extension === 'webmanifest';
  return false;
}

function isSameOriginHttpGet(request) {
  if (request.method !== 'GET') return false;
  const url = new URL(request.url);
  return url.origin === self.location.origin;
}

function isCacheableResponse(response) {
  return response && response.ok && (response.type === 'basic' || response.type === 'default');
}

function contentTypeOf(response) {
  try {
    return (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  } catch {
    return '';
  }
}

// A redirect must not smuggle a different resource into a cache slot:
// the final URL has to stay on this origin at the expected path.
function finalUrlPathIs(response, pathname) {
  if (!response.url) return true;
  try {
    const url = new URL(response.url);
    return url.origin === self.location.origin && url.pathname === pathname;
  } catch {
    return false;
  }
}

function isHtmlResponse(response) {
  return isCacheableResponse(response) && response.status === 200
    && contentTypeOf(response) === 'text/html';
}

function isExpectedStaticResponse(pathname, response) {
  if (!isCacheableResponse(response) || response.status !== 200) return false;
  const expected = STATIC_CONTENT_TYPES[pathExtension(pathname)];
  if (!expected || !expected.includes(contentTypeOf(response))) return false;
  return finalUrlPathIs(response, pathname);
}

// The shell is HTML at a shell path whose body is the app document
// (root mount point), not just any text/html the origin or a captive
// portal happened to return for that navigation.
async function isShellResponse(response, requestPathname, responseUrl = response.url) {
  if (!isHtmlResponse(response)) return false;
  // deep37440: callers validating a synchronously-taken clone pass
  // the original final URL explicitly; the redirect target check
  // must not depend on what a clone reports as its URL.
  if (responseUrl) {
    try {
      const finalUrl = new URL(responseUrl);
      if (finalUrl.origin !== self.location.origin) return false;
      if (finalUrl.pathname !== requestPathname && !isShellPath(finalUrl.pathname)) return false;
    } catch {
      return false;
    }
  }
  try {
    const html = await response.clone().text();
    return /id=["']root["']/.test(html);
  } catch {
    return false;
  }
}

async function precacheUrl(cache, url) {
  const pathname = new URL(url, self.location.origin).pathname;
  // deep21840: unhashed paths (shell, logos, manifest, connector
  // pages/scripts) must bypass the HTTP cache when a new service
  // worker precaches them — a heuristically-cached stale copy would
  // otherwise be pinned into the new version's shell cache. Hashed
  // /assets/ chunks are content-addressed, so the HTTP cache is fine.
  const hashedAsset = /^\\/assets\\/[^/]+-[A-Za-z0-9_-]{8}\\.[^/]+$/.test(pathname);
  const response = await fetch(url, hashedAsset ? undefined : { cache: 'reload' });
  const valid = isShellPath(pathname)
    ? await isShellResponse(response, pathname)
    : CONNECTOR_PATHS.has(pathname)
      ? isHtmlResponse(response) && finalUrlPathIs(response, pathname)
      : isStaticPath(pathname) && isExpectedStaticResponse(pathname, response);
  if (!valid) throw new Error('Refusing to precache unexpected response for ' + url);
  await cache.put(url, response);
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(APP_SHELL_CACHE)
      .then(async (cache) => {
        await Promise.all(CRITICAL_SHELL_URLS.map((url) => precacheUrl(cache, url)));
        const nonCriticalUrls = PRECACHE_URLS.filter((url) => !CRITICAL_SHELL_URLS.includes(url));
        // Sequential, not a parallel burst: on first visit the install
        // runs while the user is logging in, and ~40 simultaneous
        // downloads starved the login requests and Argon2id of
        // bandwidth/CPU (first login felt stuck for many seconds).
        // Also deferred: even sequential precaching of every page chunk
        // competed with the login KDF after a hard refresh (21s to the
        // TOTP prompt on an older desktop). The shell is already cached
        // above; page chunks can wait until the login is done.
        await new Promise((resolve) => setTimeout(resolve, 20000));
        for (const url of nonCriticalUrls) {
          try { await precacheUrl(cache, url); } catch { /* best effort */ }
        }
      })
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => {
        // deep4320: keep the previous version's caches beside the
        // current pair. A page opened before this deploy may still
        // lazy-load its old hashed chunks; deleting every old cache
        // at activate broke that page mid-session. caches.keys()
        // is in creation order, so the last other version seen is
        // the previous one; anything older is purged.
        let previousVersion = null;
        for (const key of keys) {
          if (!key.startsWith('nodewarden-pwa-')) continue;
          const version = key.replace(/-(?:shell|runtime)$/, '');
          if (version !== CACHE_VERSION) previousVersion = version;
        }
        const keep = new Set([APP_SHELL_CACHE, RUNTIME_CACHE]);
        if (previousVersion) {
          keep.add(previousVersion + '-shell');
          keep.add(previousVersion + '-runtime');
        }
        return Promise.all(
          keys
            .filter((key) => key.startsWith('nodewarden-pwa-') && !keep.has(key))
            .map((key) => caches.delete(key))
        );
      })
      .then(() => self.clients.claim())
  );
});

async function networkFirstNavigation(request) {
  const pathname = new URL(request.url).pathname;
  // Offline/error fallback to the shell only makes sense for app
  // routes (known, or extensionless SPA-style paths); a failed
  // navigation to a file must surface as itself, not as the shell.
  const shellFallback = isShellPath(pathname) || pathExtension(pathname) === '';
  let response;
  try {
    response = await fetch(request);
  } catch {
    if (!shellFallback) {
      return {
        response: new Response('This page is unavailable while offline.', {
          status: 503,
          // deep2880: synthetic offline responses carry the same
          // framing denial as server responses.
          headers: { 'Content-Type': 'text/plain; charset=UTF-8', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' },
        }),
        warming: Promise.resolve(),
      };
    }
    return { response: await cachedAppShell(request), warming: Promise.resolve() };
  }
  // A manual-redirect navigation surfaces redirects as an opaque response;
  // hand it back untouched so the browser follows it.
  if (response.type === 'opaqueredirect') {
    return { response, warming: Promise.resolve() };
  }
  // deep37440: the network response goes back first; shell
  // validation, cache writes and dependency warming run as the
  // waitUntil warming task. Cache Storage can reject (quota,
  // private mode, eviction races) and a slow write must neither
  // delay nor fail a navigation the network already answered.
  // Clones are taken synchronously, before the browser starts
  // consuming the returned body.
  let warming = Promise.resolve();
  if (response.ok && isShellPath(pathname)) {
    try {
      const validationCopy = response.clone();
      const shellCopy = response.clone();
      const indexCopy = response.clone();
      const warmingCopy = response.clone();
      const finalUrl = response.url;
      warming = (async () => {
        try {
          if (!(await isShellResponse(validationCopy, pathname, finalUrl))) return;
          const cache = await caches.open(APP_SHELL_CACHE);
          try { await cache.put('/', shellCopy); } catch { /* best effort */ }
          try { await cache.put('/index.html', indexCopy); } catch { /* best effort */ }
          await warmStaticDependencies(warmingCopy);
        } catch { /* cache warming is best-effort */ }
      })();
    } catch { /* cloning failed: serve the response uncached */ }
  }
  if (response.ok) return { response, warming };
  // deep2520: only a 5xx (server error, e.g. mid-deploy) falls
  // back to the last known-good shell. A 4xx is a real answer
  // (gone/forbidden route) and must surface as itself, not be
  // masked by a stale shell that then fails confusingly.
  if (shellFallback && response.status >= 500) {
    const cached = await cachedAppShell(request, false);
    if (cached) return { response: cached, warming };
  }
  return { response, warming };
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
      .filter((url) => url && url.origin === self.location.origin
        && !url.search && !url.hash && isStaticPath(url.pathname))
      .map((url) => url.pathname);
    await Promise.allSettled(Array.from(new Set(urls)).map(async (url) => {
      const asset = await fetch(url);
      if (isExpectedStaticResponse(url, asset)) await runtimeCache.put(url, asset);
    }));
    await trimRuntimeCache(runtimeCache, 120);
  } catch {
    // Dependency warming is best-effort; never slow or break navigation for it.
  }
}

async function cachedAppShell(request, withOfflineFallback = true) {
  // deep37440: a Cache Storage failure here must degrade to the
  // offline fallback (or null for the 5xx path), never reject the
  // navigation.
  try {
    const cache = await caches.open(APP_SHELL_CACHE);
    const url = new URL(request.url);
    const candidates = [
      [request, { ignoreSearch: true }],
      [url.pathname, { ignoreSearch: true }],
      ['/', undefined],
      ['/index.html', undefined],
    ];
    for (const [key, options] of candidates) {
      let cached;
      try { cached = await cache.match(key, options); } catch { continue; }
      if (!cached) continue;
      if (isHtmlResponse(cached)) return cached;
      // A poisoned or type-confused shell entry is evicted, not served.
      try { await cache.delete(key, options); } catch { /* keep looking */ }
    }
    // deep43440 F3: the current version's shell cache missed (fresh
    // deploy whose precache has not landed, eviction race) — the
    // previous version's shell, kept at activate, is still a valid
    // offline shell. Cross-cache lookup only after the current
    // cache missed, and the candidate must pass the full shell
    // validation (HTML content type + root mount point + same-origin
    // shell final URL), not just exist.
    for (const key of ['/', '/index.html']) {
      let cached;
      try { cached = await caches.match(key); } catch { continue; }
      if (!cached) continue;
      if (await isShellResponse(cached, key)) return cached;
    }
  } catch { /* fall through to the offline fallback */ }
  if (!withOfflineFallback) return null;
  return new Response(OFFLINE_FALLBACK_HTML, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=UTF-8', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' },
  });
}

async function connectorNavigation(request) {
  const pathname = new URL(request.url).pathname;
  // deep37440: cache access is best-effort around the network
  // response. Previously a rejected cache write landed in the same
  // catch as a failed fetch, so a quota error replaced the fresh
  // connector page with the offline fallback; a slow write also
  // delayed the page. The write now runs as the waitUntil warming
  // task and its failure changes nothing the user sees.
  let runtimeCache = null;
  try { runtimeCache = await caches.open(RUNTIME_CACHE); } catch { runtimeCache = null; }
  let response;
  try {
    response = await fetch(request);
  } catch {
    try {
      let shellCache = null;
      try { shellCache = await caches.open(APP_SHELL_CACHE); } catch { shellCache = null; }
      for (const cache of [shellCache, runtimeCache]) {
        if (!cache) continue;
        let cached;
        try { cached = await cache.match(request, { ignoreSearch: true }); } catch { continue; }
        if (cached && isHtmlResponse(cached)) {
          return { response: cached, warming: Promise.resolve() };
        }
      }
    } catch { /* fall through to the offline response */ }
    return {
      response: new Response('WebAuthn connector is unavailable while offline.', {
        status: 503,
        headers: { 'Content-Type': 'text/plain; charset=UTF-8', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' },
      }),
      warming: Promise.resolve(),
    };
  }
  let warming = Promise.resolve();
  if (runtimeCache && isHtmlResponse(response) && finalUrlPathIs(response, pathname)) {
    // The async task evaluates the clone synchronously, before the
    // browser starts consuming the returned body. Key by pathname
    // only: connector URLs can carry sensitive query parameters
    // that must not persist in Cache Storage. The offline fallback
    // above already matches with ignoreSearch.
    warming = (async () => {
      try {
        await runtimeCache.put(pathname, response.clone());
        await trimRuntimeCache(runtimeCache, 120);
      } catch { /* cache write is best-effort */ }
    })();
  }
  return { response, warming };
}

// deep55440 F2: connector scripts are network-first with cache
// fallback, like their documents. They are unhashed protocol code:
// cache-first paired a fresh connector page with a stale script
// from the previous deploy until the service worker updated, and
// the two halves must agree on the postMessage contract. The
// precached/runtime copy remains the offline fallback, validated
// by content type like every other static entry.
async function networkFirstConnectorScript(request) {
  const pathname = new URL(request.url).pathname;
  let response;
  try {
    response = await fetch(request);
  } catch {
    for (const cacheName of [APP_SHELL_CACHE, RUNTIME_CACHE]) {
      let cache = null;
      try { cache = await caches.open(cacheName); } catch { cache = null; }
      if (!cache) continue;
      let cached = null;
      try { cached = await cache.match(pathname); } catch { cached = null; }
      if (cached && isExpectedStaticResponse(pathname, cached)) return cached;
    }
    return new Response('WebAuthn connector is unavailable while offline.', {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=UTF-8', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' },
    });
  }
  if (isExpectedStaticResponse(pathname, response)) {
    try {
      const copy = response.clone();
      void caches.open(RUNTIME_CACHE)
        .then((cache) => cache.put(pathname, copy))
        .then(() => caches.open(RUNTIME_CACHE))
        .then((cache) => trimRuntimeCache(cache, 120))
        .catch(() => { /* cache write is best-effort */ });
    } catch { /* cloning failed: serve the response uncached */ }
  }
  return response;
}

async function trimRuntimeCache(cache, maxEntries) {
  // deep37440: trimming is cache housekeeping; its failure must
  // never surface to a navigation or connector page.
  try {
    const keys = await cache.keys();
    if (keys.length <= maxEntries) return;
    await Promise.allSettled(keys.slice(0, keys.length - maxEntries).map((key) => cache.delete(key)));
  } catch { /* best effort */ }
}

async function cacheFirst(request) {
  const pathname = new URL(request.url).pathname;
  // deep1680: key by pathname only (like connectorNavigation) — a
  // query string on a static asset must not persist in Cache Storage
  // keys, and query variants of one asset share one entry.
  // deep43440 F1: Cache Storage can reject open/match (quota,
  // private mode, eviction races); a static asset must degrade to
  // the network, never fail the load the network could answer.
  let shellCache = null;
  try { shellCache = await caches.open(APP_SHELL_CACHE); } catch { shellCache = null; }
  if (shellCache) {
    let cachedShell = null;
    try { cachedShell = await shellCache.match(pathname); } catch { cachedShell = null; }
    if (cachedShell) {
      if (isExpectedStaticResponse(pathname, cachedShell)) return cachedShell;
      try { await shellCache.delete(pathname); } catch { /* refetch below */ }
    }
  }

  let runtimeCache = null;
  try { runtimeCache = await caches.open(RUNTIME_CACHE); } catch { runtimeCache = null; }
  if (runtimeCache) {
    let cachedRuntime = null;
    try { cachedRuntime = await runtimeCache.match(pathname); } catch { cachedRuntime = null; }
    if (cachedRuntime) {
      if (isExpectedStaticResponse(pathname, cachedRuntime)) return cachedRuntime;
      try { await runtimeCache.delete(pathname); } catch { /* refetch below */ }
    }
  }

  // deep4320: cross-cache fallback — the previous version's caches
  // (kept at activate) may hold the hashed chunk an already-open
  // page from before the deploy is asking for. Same content-type
  // validation as the current caches; a type-confused entry is
  // ignored, not served.
  // deep15840: only a hashed /assets/ chunk may come from another
  // version's cache — its name pins its bytes. An unhashed path
  // (logo, manifest, connector script, ...) missed in the current
  // caches goes to the network instead of serving the previous
  // version's stale copy.
  if (/^\\/assets\\/[^/]+-[A-Za-z0-9_-]{8}\\.[^/]+$/.test(pathname)) {
    try {
      const cachedAny = await caches.match(pathname);
      if (cachedAny && isExpectedStaticResponse(pathname, cachedAny)) return cachedAny;
    } catch { /* fall through to the network */ }
  }

  const response = await fetch(request);
  if (runtimeCache && isExpectedStaticResponse(pathname, response)) {
    void runtimeCache.put(pathname, response.clone())
      .then(() => trimRuntimeCache(runtimeCache, 120))
      .catch(() => { /* cache write is best-effort */ });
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
  // Only the three known connector documents get this treatment; any
  // other *-connector.html path is an ordinary navigation.
  if (CONNECTOR_PATHS.has(url.pathname)) {
    // deep37440: same shape as navigation below — the network
    // response is served first, the cache write rides waitUntil.
    const connector = connectorNavigation(request);
    event.respondWith(connector.then((result) => result.response));
    event.waitUntil(connector.then((result) => result.warming).catch(() => {}));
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

  if (CONNECTOR_SCRIPT_PATHS.has(url.pathname)
    && destinationMatchesStaticPath(request, url.pathname)) {
    event.respondWith(networkFirstConnectorScript(request));
    return;
  }

  if (isStaticPath(url.pathname) && destinationMatchesStaticPath(request, url.pathname)) {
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
        // Locale chunks are ~40% of the precache bytes and only one
        // language is ever used; the used one is runtime-cached when
        // loaded through the service worker. Precaching all of them
        // on first visit competed with the first login.
        if (/^assets\/i18n-[^/]+\.js$/.test(fileName)) continue;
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

// deep1320: feature-flag values are exactly '1'/'0'/unset.
for (const flag of ['ENABLE_API_KEY', 'ENABLE_SEND', 'ENABLE_INVITES']) {
  const value = process.env[flag];
  if (value !== undefined && value !== '0' && value !== '1') {
    throw new Error(`${flag} must be '1', '0' or unset, got ${JSON.stringify(value)}`);
  }
}

// deep25440: Vite copies public/ verbatim (following symlinks) into
// dist and empties dist before writing. A symlinked public/ entry
// would publish whatever it points at, and a symlinked dist would
// make emptyOutDir/write land outside the tree. Assert at config
// load — before any build step touches either path.
// deep37440 F1: verbatim copying also publishes anything else that
// lands in public/ — a vault export, backup archive or credential
// file dropped there (or committed by mistake) would ship in dist
// and be served unauthenticated. Only the extensions public/ uses
// today may publish, and secret/export-shaped names are refused
// even with an allowed extension. Adding a new asset type is a
// deliberate edit to this allowlist.
const PUBLIC_ASSET_EXTENSIONS = new Set([
  '.png', '.ico', '.svg', '.webmanifest', '.html', '.js', '.md',
]);
// deep49440 E6: code/document assets (.html/.js/.md) publish by
// exact relative-path whitelist, not by extension — any other
// html/js/md dropped into public/ would otherwise ship verbatim
// and be served unauthenticated (a stray export, notes file or
// injected page). Adding one is a deliberate edit here.
const PUBLIC_CODE_ASSET_ALLOWLIST = new Set([
  'webauthn-connector.html',
  'webauthn-connector.js',
  'webauthn-fallback-connector.html',
  'webauthn-fallback-connector.js',
  'webauthn-mobile-connector.html',
  'webauthn-mobile-connector.js',
  'payment-logos/NOTICE.md',
]);
const PUBLIC_CODE_ASSET_EXTENSIONS = new Set(['.html', '.js', '.md']);
// deep117840 F2: stems match as substrings, not only as
// delimiter-bounded words — concatenated names (mysecret.png,
// apikey.png, masterkey.png) publish just as verbatim. Stems
// added: apikey/authtoken/session/cookie/master/wallet/keypair.
// master(?!card) keeps the shipped payment-logos mastercard.svg
// publishable; no other current public/ segment contains a stem.
// deep125040 F2: totp/qrcode/qr-code/encryption/jwt/bearer stems —
// a TOTP QR image or JWT/bearer dump in public/ publishes verbatim.
// No current public/ segment (incl. webauthn-*-connector) matches.
// deep127440 C4: emergency/passphrase/otp/2fa/two-factor/
// verification/setup-key/sshkey/screenshot stems plus a bounded
// qr segment (qr.png, totp-qr.svg, qr_code.png) — an emergency-kit
// or 2FA screenshot in public/ publishes verbatim. qr is bounded
// so ordinary names merely containing the letters stay publishable,
// and there is deliberately no bare auth stem (it would refuse the
// shipped webauthn-*-connector assets). Every current public/
// segment was checked against the widened pattern.
const PUBLIC_SECRET_SHAPE_RE =
  /(secret|credential|export|backup|recovery|restore|token|password|passwd|passphrase|private|keystore|seed|mnemonic|vault|apikey|authtoken|session|cookie|master(?!card)|wallet|keypair|totp|qrcode|qr-code|encryption|jwt|bearer|emergency|otp|2fa|two-factor|verification|setup-key|sshkey|screenshot)|(^|[-_.])qr([-_.]|$)|^\.env|\.(env|pem|key|p12|pfx|kdbx|zip|json|csv|sql|toml|ya?ml|txt)$/i;
function assertNoSymlinkedBuildPaths(): void {
  const publicDir = path.resolve(rootDir, 'public');
  const walk = (dir: string, relPrefix = ''): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing to build: symlinked public asset ${full}`);
      }
      // deep43440 G1: every path segment is checked, not just the
      // leaf file — a secret-shaped or dot directory (public/backup/,
      // public/.hidden/) publishes its whole subtree verbatim, so
      // the segment itself must refuse before recursing into it.
      if (entry.name.startsWith('.') || PUBLIC_SECRET_SHAPE_RE.test(entry.name)) {
        throw new Error(
          `Refusing to build: public asset ${full} is not a publishable static asset ` +
          '(secret/export-shaped or dot path segment; public/ is copied verbatim into dist)');
      }
      if (entry.isDirectory()) {
        walk(full, rel);
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      // deep55440 G5: only the payment-logos license may publish
      // extensionless; a LICENSE dropped anywhere else in public/
      // is refused like any other non-allowlisted file.
      const extensionlessLicense = rel === 'payment-logos/LICENSE';
      // deep43440 G1: a non-directory must be a regular file — a
      // FIFO/socket/device node is not a publishable asset.
      if (!entry.isFile()
        || (!extensionlessLicense && !PUBLIC_ASSET_EXTENSIONS.has(ext))) {
        throw new Error(
          `Refusing to build: public asset ${full} is not a publishable static asset ` +
          '(secret/export-shaped or non-allowlisted extension; public/ is copied verbatim into dist)');
      }
      if (PUBLIC_CODE_ASSET_EXTENSIONS.has(ext) && !PUBLIC_CODE_ASSET_ALLOWLIST.has(rel)) {
        throw new Error(
          `Refusing to build: public asset ${full} is not a publishable static asset ` +
          '(html/js/md publish by exact filename whitelist only; public/ is copied verbatim into dist)');
      }
      // deep127440 C4: a hard link publishes the linked inode's
      // content verbatim, exactly like a symlink — a public asset
      // hard-linked to a credential/export file outside public/
      // would ship it unauthenticated under an innocent name.
      if (lstatSync(full).nlink > 1) {
        throw new Error(
          `Refusing to build: hard-linked public asset ${full} ` +
          '(public/ is copied verbatim into dist; a hard link can publish a file outside public/)');
      }
    }
  };
  try {
    if (lstatSync(publicDir).isSymbolicLink()) {
      throw new Error(`Refusing to build: symlinked public directory ${publicDir}`);
    }
    walk(publicDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
  const distDir = path.resolve(rootDir, '../dist');
  try {
    if (lstatSync(distDir).isSymbolicLink()) {
      throw new Error(`Refusing to build: symlinked dist directory ${distDir}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
}

export default defineConfig(({ mode }) => {
  assertNoSymlinkedBuildPaths();
  const isDemo = mode === 'demo';

  return {
    root: rootDir,
    plugins: [preact(), tailwindcss(), {
      name: 'nodewarden-development-csp',
      apply: 'serve',
      // Preact's development refresh preamble is inline. Production keeps the
      // strict source policy and uses only the external bundled scripts.
      transformIndexHtml(html) {
        // deep1440: index.html ships "script-src 'self'
        // 'wasm-unsafe-eval';" — match that exact string.
        return html.replace(
          "script-src 'self' 'wasm-unsafe-eval';",
          "script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline';"
        );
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
        // deep3240: dev server must never serve secret-shaped files
        // from the repo root it is allowed to read.
        deny: [
          '**/.env*',
          '**/.dev.vars*',
          '**/*.pem',
          '**/*.key',
          '**/wrangler.my.toml',
          // deep25440: the tracked templates too — dev server never
          // serves any Wrangler config from the allowed repo root.
          '**/wrangler.toml',
          '**/wrangler.kv.toml',
          '**/*credential*.json',
          '**/backup-private*',
          '**/secrets.json',
          '**/*.sqlite3',
          '**/wrangler*.toml.bak',
          '**/vault-export.json',
          '**/db.json',
          '**/*.sqlite',
          '**/*.db',
          '**/*.har',
          '**/*.bitkey',
          '**/*token*.json',
          '**/recovery-codes*.txt',
          '**/export*.json',
          '**/export*.zip',
          '**/logins.*',
          '**/data.json',
          '**/.npmrc',
          '**/id_rsa*',
          // deep3600: remaining secret/export shapes the dev server
          // must never serve from the allowed repo root.
          '**/.git/**',
          '**/.wrangler/**',
          '**/*.crt',
          '**/*.p12',
          '**/*.pfx',
          '**/*.age',
          '**/*.kdbx',
          '**/*secret*.json',
          '**/*secret*.txt',
          '**/*secret*.yaml',
          '**/*private-key*',
          '**/auth.json',
          '**/*cookies*.json',
          '**/backup*.zip',
          '**/vault*.json',
          '**/vault*.csv',
          '**/passwords*',
          '**/*credential*.txt',
          '**/*credential*.env',
          '**/*credential*.yaml',
          '**/*credential*.csv',
          // deep4560: remaining secret/export shapes (dev only).
          '**/*.env',
          '**/id_ed25519*',
          '**/id_ecdsa*',
          '**/.netrc',
          '**/.git-credentials',
          '**/*.ppk',
          '**/*.jwk',
          '**/*.ovpn',
          '**/*.tfstate',
          '**/*seed-phrase*',
          '**/*mnemonic*',
          '**/backup-*.json',
          '**/*-export.json',
          '**/*-export.csv',
          '**/bitwarden.json',
          '**/bitkey.json',
          '**/my-passwords.csv',
          '**/*token*.txt',
          '**/kubeconfig*',
          // deep5040: plainly-named exports / secret text files.
          '**/vault.zip',
          '**/passwords.zip',
          '**/logins.zip',
          '**/recovery.txt',
          '**/master-password.txt',
          '**/api-key.txt',
          '**/session.json',
          '**/vault_export.json',
          // deep5760: underscore variants.
          '**/*_export.json',
          '**/*_export.csv',
          '**/*_export.zip',
          '**/*_export.txt',
          '**/backup_*.json',
          '**/backup_*.csv',
          '**/backup_*.txt',
          '**/vault_backup.zip',
          '**/vault_backup.txt',
          '**/my_vault.json',
          '**/my_passwords.csv',
          '**/my_passwords.txt',
          '**/backup_data.json',
          '**/master_password.txt',
          '**/api_key.txt',
          '**/*seed_phrase*',
          '**/*private_key*',
          '**/*recovery_code*',
          '**/*recovery_key*',
          '**/bitkey_recovery*.json',
          // deep6000: KeePass/tarball/plain secret shapes.
          '**/vault*.xml',
          '**/export*.xml',
          '**/keepass*.xml',
          '**/*.kdb',
          '**/backup*.tar.gz',
          '**/vault*.tar.gz',
          '**/logins.txt',
          '**/session.txt',
          '**/cookies.csv',
          '**/key.json',
          '**/private.json',
          // deep6240: remaining backup/export shapes (dev only).
          '**/*-backup.zip',
          '**/*.7z',
          '**/*.rar',
          '**/*.tgz',
          '**/*.1pif',
          '**/password.txt',
          '**/prod.dev.vars',
          '**/.codex/**',
          // final-low: keep fs.deny in sync with .gitignore archive/secret shapes.
          '**/backup*.tar',
          '**/vault*.tar',
          '**/export*.tar',
          '**/*-backup.tar',
          '**/*_backup.tar',
          '**/backup*.tar.xz',
          '**/vault*.tar.xz',
          '**/export*.tar.xz',
          '**/backup*.tar.bz2',
          '**/vault*.tar.bz2',
          '**/export*.tar.bz2',
          '**/backup*.tar.zst',
          '**/vault*.tar.zst',
          '**/export*.tar.zst',
          '**/*-backup.7z',
          '**/*_backup.7z',
          '**/*-backup.rar',
          '**/*_backup.rar',
          '**/secrets.csv',
          '**/tokens.csv',
          '**/api-keys.json',
          '**/api-keys.txt',
          '**/api_keys.json',
          '**/api_keys.txt',
          '**/auth-token.json',
          '**/auth-token.txt',
          '**/auth_token.json',
          '**/auth_token.txt',
          '**/session*.json',
          '**/session*.txt',
          // deep18240: sync the deep14640 .gitignore shapes the dev
          // server could otherwise serve from the allowed repo root
          // (separator-less vault zip renames, local wrangler config
          // with pinned IDs). backup*.zip/export*.zip already above.
          '**/vault*.zip',
          '**/wrangler.toml.local',
          // deep19440: mirror the bare/prefixed dev-vars and local
          // wrangler shapes added to .gitignore.
          '**/dev.vars',
          '**/*.dev.vars',
          '**/wrangler*.toml.local',
          // deep20640: remaining .gitignore secret/restore shapes the
          // dev server could otherwise serve from the allowed repo
          // root (renamed wrangler configs, plaintext restore
          // archives and drill output, recovery/backup/export dumps,
          // key containers, wireguard/terraform/wallet files, editor
          // backups, wrangler JSON configs). None of these shapes
          // matches a frontend asset.
          '**/wrangler.*.toml',
          '**/bitkey-restore*.zip',
          '**/*.restore.zip',
          '**/restored/**',
          '**/recovered/**',
          '**/decrypted/**',
          '**/restore-drill/**',
          '**/recovery*.json',
          '**/*_backup*.zip',
          '**/export.csv',
          '**/*.sql',
          '**/*.dump',
          '**/*.keystore',
          '**/*.der',
          '**/*.asc',
          '**/*.p8',
          '**/*.pkcs12',
          '**/*wireguard*.conf',
          '**/wg*.conf',
          '**/*.tfvars',
          '**/wallet.dat',
          '**/*.bak',
          '**/wrangler*.json',
          '**/wrangler*.jsonc',
          // deep23040: align with .gitignore sidecar/editor/export
          // shapes (SQLite WAL/SHM/journal, ensure-kv tmp configs,
          // editor backups/rejects, 1Password export).
          '**/*.sqlite3-wal',
          '**/*.sqlite3-shm',
          '**/*.sqlite3-journal',
          '**/*.db-wal',
          '**/*.db-shm',
          '**/*.db-journal',
          '**/*.sqlite-wal',
          '**/*.sqlite-shm',
          '**/*.sqlite-journal',
          '**/*.toml.tmp-*',
          '**/*~',
          '**/*.orig',
          '**/*.rej',
          '**/*.1pux',
          // deep31440: remaining .gitignore secret/export shapes
          // (editor swaps, credential dirs/files, key containers,
          // service-account/backup-destination dumps). None matches
          // a frontend asset path.
          '**/*.swp',
          '**/*.swo',
          '**/.aws/**',
          '**/.gnupg/**',
          '**/.ssh/**',
          '**/.docker/**',
          '**/.kube/**',
          '**/*.jks',
          '**/*.gpg',
          '**/*.pgp',
          '**/*.psafe3',
          '**/*.kbx',
          '**/*.keytab',
          '**/*.truststore',
          '**/.vault-token',
          '**/.envrc',
          '**/.pypirc',
          '**/*.agilekeychain/**',
          '**/*.opvault/**',
          '**/*service-account*.json',
          '**/*service_account*.json',
          '**/*backup*credential*.ini',
          '**/*backup*credential*.yml',
          '**/*webdav*credential*',
          '**/*s3*credential*.json',
          '**/*s3*credential*.txt',
          '**/vault-credentials*.json',
          '**/vault-credentials*.txt',
          '**/bitkey-credentials*.json',
          '**/*.restore.json',
          '**/*.backup.zip',
          '**/*recovery-private*.json',
          '**/*_export_*.json',
          '**/*_export_*.csv',
          '**/*_export_*.zip',
          '**/bitkey-backup*.json',
          '**/*backup-settings*.json',
          '**/*backup-settings*.txt',
          '**/*backup-destination*.json',
          '**/id_dsa*',
          '**/id_nodewarden*',
          '**/secrets.yml',
          '**/secrets.txt',
          '**/*secret*.yml',
          '**/*cookies*.txt',
          '**/*.tfstate.*',
          '**/*recovery-code*.json',
          '**/*recovery-code*.txt',
          '**/attachments/**',
          '**/credentials/**',
          '**/secrets/**',
          // deep43440 G7: mirror the .gitignore config-extension
          // credential shapes + plain .gz archives.
          '**/*credential*.yaml',
          '**/*credential*.yml',
          '**/*credential*.ini',
          '**/*credential*.toml',
          '**/*token*.yaml',
          '**/*token*.yml',
          '**/*token*.ini',
          '**/*token*.toml',
          '**/*auth*.yaml',
          '**/*auth*.yml',
          '**/*auth*.ini',
          '**/*auth*.toml',
          '**/*session*.yaml',
          '**/*session*.yml',
          '**/*session*.ini',
          '**/*session*.toml',
          '**/*cookies*.yaml',
          '**/*cookies*.yml',
          '**/*cookies*.ini',
          '**/*cookies*.toml',
          '**/api-key.json',
          '**/api_key.json',
          '**/backup*.gz',
          '**/*-backup.gz',
          '**/*_backup.gz',
          '**/export*.gz',
          '**/*-export.gz',
          '**/*_export.gz',
          '**/vault*.gz',
          '**/*-vault.gz',
          '**/*_vault.gz',
          // deep49440 E7: mirror the remaining .gitignore
          // secret/export shapes (plain backup/export txt+csv+json
          // names, recovery-key text, wallet/tmp files) and the new
          // certificate/markdown/html/spreadsheet/authenticator
          // dump shapes, so the dev server never serves them from
          // the allowed repo root.
          '**/backup.json',
          '**/backup-data.json',
          '**/backup.txt',
          '**/export.txt',
          '**/vault-backup.txt',
          '**/backup-*.txt',
          '**/export-*.txt',
          '**/*-export.txt',
          '**/backup-*.csv',
          '**/export-*.csv',
          '**/*recovery-key*.txt',
          '**/*.wallet',
          '**/*.tmp-*',
          '**/*.crt',
          '**/*.cer',
          '**/backup.md',
          '**/export.md',
          '**/vault.md',
          '**/passwords.md',
          '**/credentials.md',
          '**/secrets.md',
          '**/*-export.md',
          '**/*_export.md',
          '**/backup.html',
          '**/export.html',
          '**/vault.html',
          '**/passwords.html',
          '**/credentials.html',
          '**/secrets.html',
          '**/*-export.html',
          '**/*_export.html',
          '**/backup.xlsx',
          '**/export.xlsx',
          '**/vault.xlsx',
          '**/passwords.xlsx',
          '**/credentials.xlsx',
          '**/secrets.xlsx',
          '**/*-export.xlsx',
          '**/*_export.xlsx',
          '**/backup.xls',
          '**/export.xls',
          '**/vault.xls',
          '**/passwords.xls',
          '**/*authenticator*.json',
          '**/*authenticator*.txt',
          '**/*totp*.json',
          '**/*totp*.txt',
          // deep55440 G1: remaining .gitignore shapes the deny list
          // had not mirrored — arbitrary SSH key names, agent/IDE
          // state, logs, tmp trees, renamed exports/recovery files,
          // underscore backup-settings/destination dumps, XML and
          // tarball exports, bare credential/secret files and
          // kubeconfigs. None matches a frontend asset path.
          '**/id_*',
          '**/.mcp.json',
          '**/settings.json',
          '**/opencode.jsonc',
          '**/.claude/**',
          '**/.cursor/**',
          '**/.vscode/**',
          '**/.idea/**',
          '**/.reasonix/**',
          '**/*.log',
          '**/tmp/**',
          '**/.tmp/**',
          '**/.tmp-bitwarden-clients/**',
          '**/*-export.zip',
          '**/bitwarden.csv',
          '**/my-passwords.txt',
          '**/*recovery-key*.json',
          '**/bitkey-recovery*.json',
          '**/*backup_settings*',
          '**/*backup_destination*',
          '**/*-export.xml',
          '**/*_export.xml',
          '**/bitwarden*.xml',
          '**/bitkey*.tar.gz',
          '**/credentials',
          '**/secrets',
          '**/*.kubeconfig',
          '**/kubeconfig',
          '**/*kubeconfig*.yaml',
          '**/*kubeconfig*.yml',
          '**/*kubeconfig*.json',
          '**/*kubeconfig*.txt',
          '**/*.tsbuildinfo',
          '**/Thumbs.db',
          '**/.DS_Store',
          '**/seed-phrase*.json',
          '**/mnemonic*.json',
          '**/vault-export*.json',
          '**/vault-export*.csv',
          '**/vault-export*.zip',
          '**/vault-export*.txt',
          '**/bitkey-backup*.zip',
          '**/bitkey_backup*.zip',
          '**/nodewarden_backup*.zip',
          '**/nodewarden_remote_backup*.zip',
          '**/backup_*.zip',
          '**/my_backup.zip',
          '**/vault_data.json',
          '**/recovery_codes*.txt',
          '**/*backup*credential*.json',
          '**/*backup*credential*.txt',
          '**/*backup*credential*.env',
          '**/wrangler.my.toml.*',
          // deep115440 batch3: mirror the deep55440 G2 .gitignore
          // shapes the deny list had not caught up with —
          // conf/cfg/ini sensitive names, plain csv/tsv dumps,
          // pdf/docx/jsonl/ndjson documents, bare zst/xz/bz2
          // archives, tfplan, .azure/.cloudflared credential
          // dirs, keychain/mobileprovision, and camelCase
          // sensitive names (backupCredentials, vaultExport,
          // apiKey, ...) across the data extensions. Brace
          // groups are picomatch expansion of the exact
          // stem/extension sets in .gitignore G2a-G2f (Vite
          // compiles fs.deny with picomatch, nocase + dot), so
          // coverage matches MUST_IGNORE in
          // validate-supply-chain.mjs without 400 extra lines.
          // Every pattern is scoped to a data/config extension,
          // so no frontend asset (.ts/.tsx/.css/.html/.js) is
          // denied. my-vault.json is also named explicitly.
          '**/*[Cc]redential*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,zst,xz,bz2,json,txt,yaml,yml,toml,xml}',
          '**/*[Tt]oken*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Ss]ecret*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Aa]uth*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Ss]ession*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Cc]ookie*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Pp]assword*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Vv]ault*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,zst,xz,bz2,json,txt,yaml,yml,toml,xml}',
          '**/*[Bb]ackup*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,zst,xz,bz2,json,txt,yaml,yml,toml,xml}',
          '**/*[Ee]xport*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,zst,xz,bz2,json,txt,yaml,yml,toml,xml}',
          '**/*[Aa]uthenticator*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Mm]nemonic*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*[Rr]ecovery*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Tt]otp*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*TOTP*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*api-key*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*api_key*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*private-key*.{conf,cfg,ini,csv,tsv,yaml,yml,toml,xml}',
          '**/*private_key*.{conf,cfg,ini,csv,tsv,yaml,yml,toml,xml}',
          '**/*seed-phrase*.{conf,cfg,ini,csv,tsv,json,yaml,yml,toml,xml}',
          '**/*seed_phrase*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*master-password*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*master_password*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*kubeconfig*.{conf,cfg,ini,csv,tsv,toml,xml}',
          '**/*apiKey*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*privateKey*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*recoveryKey*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*secretKey*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*seedPhrase*.{conf,cfg,ini,csv,tsv,json,txt,yaml,yml,toml,xml}',
          '**/*backupSettings*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*vaultData*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*backupData*.{conf,cfg,ini,csv,tsv,pdf,docx,jsonl,ndjson,json,txt,yaml,yml,toml,xml}',
          '**/*[Dd]ump*.{pdf,docx,jsonl,ndjson}',
          '**/*[Pp]asswords*.{zst,xz,bz2}',
          '**/*[Ll]ogins*.{zst,xz,bz2}',
          '**/tfplan',
          '**/*.tfplan',
          '**/*.tfplan.*',
          '**/.cloudflared/**',
          '**/.azure/**',
          '**/*.keychain',
          '**/*.keychain-db',
          '**/*.mobileprovision',
          '**/my-vault.json',
          // deep117840 F3: mirror the .gitignore keystore/seed/
          // wallet/keypair/firebase-adminsdk/ssh-key data shapes
          // (json/txt only, so ssh-key-generator.ts and other
          // source stay servable in dev).
          '**/*[Kk]eystore*.{json,txt}',
          '**/[Ss]eed.{json,txt}',
          '**/*-[Ss]eed.{json,txt}',
          '**/[Ss]eed-*.{json,txt}',
          '**/*_[Ss]eed.{json,txt}',
          '**/[Ss]eed_*.{json,txt}',
          '**/*[Ww]allet*.{json,txt}',
          '**/*[Kk]eypair*.{json,txt}',
          '**/*[Ff]irebase-adminsdk*.json',
          '**/*[Ss]sh-key*.{json,txt}',
          '**/*[Ss]sh_key*.{json,txt}',
          '**/*[Ss]shkey*.{json,txt}',
          // deep122640 F3: mirror the .gitignore sensitive-stem
          // document/data-extension matrix (pdf/docx/xlsx/xls/
          // jsonl/ndjson), service-account/firebase-adminsdk
          // config shapes, and wrangler*.toml.old backups.
          // Data extensions only; no frontend asset is denied.
          '**/*[Ss]eed-phrase*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Mm]nemonic*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Pp]rivate-key*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*api-key*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Mm]aster-password*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Kk]eystore*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Ww]allet*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Kk]eypair*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Ss]sh-key*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*seed_phrase*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*seedPhrase*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*private_key*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*ssh_key*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*sshkey*.{pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*privateKey*.{xlsx,xls}',
          '**/*apiKey*.{xlsx,xls}',
          '**/*masterPassword*.{xlsx,xls}',
          '**/*master_password*.{xlsx,xls}',
          '**/*api_key*.{xlsx,xls}',
          '**/*[Ss]ervice-account*.{yaml,yml,txt,toml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*service_account*.{yaml,yml,txt,toml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Ff]irebase-adminsdk*.{txt,yaml,yml,toml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/wrangler*.toml.old',
          // deep125040 F1: mirror the .gitignore key / two-factor /
          // emergency-kit txt+pdf shapes.
          '**/*-key.txt',
          '**/apikey.txt',
          '**/*two-factor*.txt',
          '**/2fa*.txt',
          '**/emergency-kit.txt',
          '**/emergency-kit.pdf',
          // deep127440 C5: mirror the .gitignore emergency-kit /
          // two-factor / 2fa / apikey / passphrase / otp-codes /
          // verification-codes / serviceAccountKey / totp-qr
          // stem x data-extension matrix.
          '**/*emergency-kit*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*emergency_kit*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*emergencyKit*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*two-factor*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*two_factor*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*twoFactor*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*2fa*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*apikey*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*passphrase*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*otp-codes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*otp_codes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*otpCodes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*verification-codes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*verification_codes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*verificationCodes*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*serviceAccountKey*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*service-account-key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*service_account_key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*totp-qr*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*totp_qr*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*totpQr*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          // closeout3: serviceAccount/access-key/signing-key/login/bearer/passwd shapes.
          '**/*serviceAccount*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*access-key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*accessKey*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*access_key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*signing-key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*signingKey*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*signing_key*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Ll]ogin*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Bb]earer*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
          '**/*[Pp]asswd*.{json,txt,yaml,yml,toml,ini,conf,cfg,csv,tsv,xml,pdf,docx,xlsx,xls,jsonl,ndjson}',
        ],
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
