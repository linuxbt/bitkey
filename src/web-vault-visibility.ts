import type { Env } from './types';
import { envBooleanOr } from './utils/env-bool';

const BACKEND_PATH_PREFIXES = [
  '/api',
  '/identity',
  '/icons',
  '/fill-assist',
  '/notifications',
  '/.well-known',
  // Compatibility aliases retained for older Bitwarden clients.
  '/devices',
  '/auth-requests',
  '/webauthn',
  // deep840: legacy client aliases without the /api prefix.
  '/accounts',
  '/two-factor',
] as const;

// The six official-client Passkey connector files are static assets;
// maybeServeAsset must let exactly these through its backend-path
// exclusion or they 404 (deep1800).
export const WEBAUTHN_CONNECTOR_ASSET_PATHS = new Set([
  '/webauthn-connector.html',
  '/webauthn-connector.js',
  '/webauthn-fallback-connector.html',
  '/webauthn-fallback-connector.js',
  '/webauthn-mobile-connector.html',
  '/webauthn-mobile-connector.js',
]);

const BACKEND_EXACT_PATHS = new Set([
  // Official-client Passkey connector pages/scripts: these are part of the
  // client protocol surface, not the web vault UI, so HIDE_WEB_VAULT must
  // not 404 them or passkey login from official clients breaks.
  '/webauthn-connector.html',
  '/webauthn-connector.js',
  '/webauthn-fallback-connector.html',
  '/webauthn-fallback-connector.js',
  '/webauthn-mobile-connector.html',
  '/webauthn-mobile-connector.js',
  '/v1/assetlinks:check',
  '/web-bootstrap',
  '/config',
  '/accounts/kdf',
  '/settings/domains',
]);

export function isBackendRequestPath(pathname: string): boolean {
  const path = pathname.toLowerCase();
  if (BACKEND_EXACT_PATHS.has(path)) return true;

  return BACKEND_PATH_PREFIXES.some((prefix) => (
    path === prefix || path.startsWith(`${prefix}/`)
  ));
}

export function isWebVaultHidden(env: Env): boolean {
  // Fail closed: an unrecognized value hides the vault.
  return envBooleanOr(env.HIDE_WEB_VAULT, String(env.HIDE_WEB_VAULT || '').trim() !== '');
}

export function webVaultNotFoundResponse(request: Request): Response {
  const body = request.method === 'HEAD' ? null : 'Not Found';
  return new Response(body, {
    status: 404,
    headers: {
      // deep1800: HSTS on hidden-vault answers too (applyCors is not
      // in this path).
      ...(new URL(request.url).protocol === 'https:'
        ? { 'Strict-Transport-Security': 'max-age=31536000' }
        : {}),
      'Cache-Control': 'no-store, max-age=0',
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), publickey-credentials-get=(), publickey-credentials-create=()',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'", 
      'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
    },
  });
}

// HIDE_WEB_VAULT must also retire a service worker installed while the
// vault was visible: the old worker's navigation handler falls back to
// its cached app shell on any non-OK response, so answering /sw.js
// with the plain 404 above would leave the cached vault UI serving
// indefinitely. Serve a self-destroying worker instead (deep360 #20):
// on activation it deletes every Bitkey cache, unregisters itself,
// and reloads open clients so they land on the hidden 404. It has no
// fetch handler, so nothing is intercepted while it retires.
export const HIDDEN_WEB_VAULT_SERVICE_WORKER_SOURCE = [
  "self.addEventListener('install', (event) => { event.waitUntil(self.skipWaiting()); });",
  "self.addEventListener('activate', (event) => {",
  '  event.waitUntil((async () => {',
  '    const keys = await caches.keys();',
  "    await Promise.all(keys.filter((key) => key.startsWith('nodewarden-pwa-')).map((key) => caches.delete(key)));",
  '    await self.registration.unregister();',
  "    const clients = await self.clients.matchAll({ type: 'window' });",
  '    await Promise.all(clients.map((client) => client.navigate(client.url).catch(() => undefined)));',
  '  })());',
  '});',
  '',
].join('\n');

export function isServiceWorkerRequestPath(pathname: string): boolean {
  return pathname.toLowerCase() === '/sw.js';
}

export function hiddenWebVaultServiceWorkerResponse(request: Request): Response {
  const body = request.method === 'HEAD' ? null : HIDDEN_WEB_VAULT_SERVICE_WORKER_SOURCE;
  return new Response(body, {
    status: 200,
    headers: {
      ...(new URL(request.url).protocol === 'https:'
        ? { 'Strict-Transport-Security': 'max-age=31536000' }
        : {}),
      'Cache-Control': 'no-store, max-age=0',
      'Content-Type': 'application/javascript; charset=utf-8',
      'Service-Worker-Allowed': '/',
      // No CSP here: a blocking policy could stop the self-destroying
      // worker from running and strand the cached shell.
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), publickey-credentials-get=(), publickey-credentials-create=()',
      'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
    },
  });
}
