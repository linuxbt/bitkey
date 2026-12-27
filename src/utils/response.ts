import { LIMITS } from '../config/limits';
import type { Env } from '../types';
import {
  isBrowserExtensionOrigin,
  isConfiguredWebAuthnAllowedOrigin,
  isOfficialBitwardenDesktopOrigin,
  normalizeOrigin,
} from './origins';

const CORS_METHODS = 'GET, POST, PUT, DELETE, PATCH, OPTIONS';
const DEFAULT_CORS_HEADERS = [
  'Content-Type',
  'Authorization',
  'Accept',
  'Device-Type',
  'Device-Identifier',
  'Device-Name',
  'Bitwarden-Client-Name',
  'Bitwarden-Client-Version',
  'Bitwarden-Package-Type',
  'Is-Prerelease',
  'X-Device-Identifier',
  'X-Device-Name',
  'X-NodeWarden-Web-Session',
];

function isWildcardCorsPath(path: string): boolean {
  return (
    path.startsWith('/icons/')
    || path.startsWith('/fill-assist/')
    || path === '/v1/assetlinks:check'
    || path === '/api/v1/assetlinks:check'
    || path === '/config'
    || path === '/api/config'
    || path === '/api/version'
  );
}

function getCorsPolicy(request: Request, env: Env): { allowOrigin: string | null; allowCredentials: boolean } {
  const url = new URL(request.url);
  const originHeader = request.headers.get('Origin');
  if (!originHeader) {
    return isWildcardCorsPath(url.pathname)
      ? { allowOrigin: '*', allowCredentials: false }
      : { allowOrigin: null, allowCredentials: false };
  }
  const origin = normalizeOrigin(originHeader);
  if (origin === url.origin) {
    return { allowOrigin: origin, allowCredentials: true };
  }
  if (
    (isBrowserExtensionOrigin(origin) || isOfficialBitwardenDesktopOrigin(origin))
    && isConfiguredWebAuthnAllowedOrigin(env, origin)
  ) {
    return { allowOrigin: origin, allowCredentials: true };
  }
  if (isWildcardCorsPath(url.pathname)) {
    return { allowOrigin: '*', allowCredentials: false };
  }
  return { allowOrigin: null, allowCredentials: false };
}

function buildCorsHeaders(request: Request, env: Env): Record<string, string> {
  // deep1440: echo only plausible client headers, bounded in count
  // and length; arbitrary preflight header names are not reflected.
  const requestedHeaders = String(request.headers.get('Access-Control-Request-Headers') || '')
    .slice(0, 2048)
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0 && value.length <= 64
      && /^[A-Za-z0-9-]+$/.test(value)
      && /^(x-|bitwarden-|device-|is-prerelease$|content-type$|authorization$|accept$)/i.test(value))
    .slice(0, 32);
  const allowHeaders = Array.from(new Set([...DEFAULT_CORS_HEADERS, ...requestedHeaders]));

  const headers: Record<string, string> = {
    'Access-Control-Allow-Methods': CORS_METHODS,
    'Access-Control-Allow-Headers': allowHeaders.join(', '),
    // deep5040: the rotated recovery-code header (two-factor-step-up
    // ROTATED_RECOVERY_CODE_HEADER) must be readable cross-origin or
    // an extension/desktop client loses the only copy of the new code.
    'Access-Control-Expose-Headers': 'Retry-After, X-RateLimit-Remaining, Content-Disposition, Content-Length, X-NodeWarden-New-Recovery-Code',
    'Access-Control-Max-Age': String(LIMITS.cors.preflightMaxAgeSeconds),
  };

  // deep1800: Vary even when the origin is rejected, so a shared
  // cache cannot replay this response to an allowed origin.
  headers['Vary'] = 'Origin, Access-Control-Request-Headers';
  const corsPolicy = getCorsPolicy(request, env);
  if (corsPolicy.allowOrigin) {
    headers['Access-Control-Allow-Origin'] = corsPolicy.allowOrigin;
    if (corsPolicy.allowCredentials) {
      headers['Access-Control-Allow-Credentials'] = 'true';
    }
  }

  return headers;
}

export function applyCors(
  request: Request,
  response: Response,
  env: Env
): Response {
  // WebSocket upgrade responses must be returned untouched.
  const webSocket = (response as Response & { webSocket?: unknown }).webSocket;
  if (response.status === 101 || webSocket) {
    return response;
  }

  const headers = new Headers(response.headers);
  const corsHeaders = buildCorsHeaders(request, env);
  for (const [k, v] of Object.entries(corsHeaders)) {
    if (k === 'Vary') {
      // deep3480: merge with any upstream Vary instead of replacing.
      const existing = headers.get('Vary');
      const merged = Array.from(new Set(
        [...(existing ? existing.split(',') : []), ...v.split(',')]
          .map((part) => part.trim()).filter(Boolean)));
      headers.set(k, merged.join(', '));
    } else {
      headers.set(k, v);
    }
  }
  // Security headers applied to every response.
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  if (!headers.has('Permissions-Policy')) {
    // deep840/deep960: deny powerful features the vault never uses;
    // camera stays allowed for self only (the Web Vault TOTP QR
    // scanner in VaultEditor uses getUserMedia) and denied on the
    // connector pages; passkeys stay allowed for self (Web Vault)
    // and the connector iframe is cross-origin, so it needs the
    // wildcard form on that one page.
    const connectorPath = new URL(request.url).pathname;
    const isConnector = connectorPath === '/webauthn-connector.html'
      || connectorPath === '/webauthn-fallback-connector.html'
      || connectorPath === '/webauthn-mobile-connector.html';
    // deep1440: only the framed connector needs the wildcard
    // publickey form; the top-level fallback/mobile pages are
    // same-origin and get (self).
    // deep1320: deny the remaining powerful features the vault
    // never uses (camera/publickey carve-outs above unchanged).
    const deniedFeatures = 'microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), midi=(), display-capture=(), autoplay=(), accelerometer=(), gyroscope=(), magnetometer=(), idle-detection=(), screen-wake-lock=(), xr-spatial-tracking=(), picture-in-picture=(), web-share=()';
    // deep1440: clipboard-read=(self) on the vault itself — the
    // timed clipboard clear must read back before wiping a copied
    // secret; connectors never read the clipboard.
    headers.set('Permissions-Policy', connectorPath === '/webauthn-connector.html'
      ? `camera=(), ${deniedFeatures}, clipboard-read=(), publickey-credentials-get=*, publickey-credentials-create=*`
      : isConnector
        ? `camera=(), ${deniedFeatures}, clipboard-read=(), publickey-credentials-get=(self), publickey-credentials-create=(self)`
        : `camera=(self), ${deniedFeatures}, clipboard-read=(self), publickey-credentials-get=(self), publickey-credentials-create=(self)`);
  }
  // A password manager must only ever be reached over TLS. Only advertise HSTS on
  // HTTPS responses (local `wrangler dev` over http stays usable) and do not
  // include subdomains, so unrelated hosts on the same zone are unaffected.
  if (new URL(request.url).protocol === 'https:' && !headers.has('Strict-Transport-Security')) {
    headers.set('Strict-Transport-Security', 'max-age=31536000');
  }
  const isWebAuthnFrameConnector = new URL(request.url).pathname === '/webauthn-connector.html';
  if (isWebAuthnFrameConnector) {
    // Official desktop and browser clients render this exact endpoint inside a
    // 40px cross-origin iframe. The connector validates its parent before any
    // WebAuthn request or postMessage, so only this protocol page may be framed.
    headers.delete('X-Frame-Options');
    headers.set(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"
    );
  } else {
    headers.set('X-Frame-Options', 'DENY');
  }
  if (!isWebAuthnFrameConnector && !headers.has('Content-Security-Policy')) {
    // Full CSP for HTML documents and SPA assets: restrict script/style/worker
    // sources to same-origin, block object/base/form actions, and disallow embedding.
    // WebAuthn connector has its own stricter policy above; API responses inherit
    // this policy without breaking JSON responses.
    const contentType = String(headers.get('Content-Type') || '').toLowerCase();
    const isHtmlOrAsset =
      /\.(html|css|js|mjs|png|svg|webmanifest|woff2?|ico)$/i.test(new URL(request.url).pathname)
      || contentType.includes('text/html');
    if (isHtmlOrAsset) {
      headers.set(
        'Content-Security-Policy',
        [
          "default-src 'self'",
          // 'wasm-unsafe-eval' permits WebAssembly compilation only (the
          // Argon2id login KDF); it does not allow eval()/new Function.
          "script-src 'self' 'wasm-unsafe-eval'",
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data:",
          // api.pwnedpasswords.com is required for the k-anonymity breach check
          // performed by the Web Vault (only a 5-char SHA-1 prefix is sent).
          // The notification WebSocket is same-origin, so 'self' covers ws/wss
          // without opening every host on the internet.
          "connect-src 'self' https://api.pwnedpasswords.com",
          "worker-src 'self'",
          "font-src 'self'",
          "manifest-src 'self'",
          "frame-src 'none'",
          "object-src 'none'",
          "base-uri 'none'",
          "form-action 'none'",
          "frame-ancestors 'none'",
          "upgrade-insecure-requests",
        ].join('; ')
      );
    } else {
      // API endpoints: no scripts or styles, block embedding and upgrade HTTP.
      headers.set('Content-Security-Policy', "default-src 'none'; img-src 'self' data:; frame-ancestors 'none'; upgrade-insecure-requests");
    }
  }
  // deep2040: the app shell (HTML) and the service worker script
  // must revalidate on every load — a cached shell/sw.js pins the
  // vault to a stale build (and a stale worker) after an upgrade.
  // Hashed assets keep their cache headers.
  const responsePath = new URL(request.url).pathname.toLowerCase();
  if (responsePath === '/sw.js'
    || String(headers.get('Content-Type') || '').toLowerCase().includes('text/html')) {
    headers.set('Cache-Control', 'no-cache');
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// JSON response helper
export function jsonResponse(data: any, status: number = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...headers,
    },
  });
}

// Step-up rejections reach official Bitwarden clients, which cannot supply
// the extra proof; tell the user where the action can be completed instead
// of leaving a bare verification failure.
const STEP_UP_WEB_VAULT_GUIDANCE =
  'Use the Web Vault to complete this action with your two-factor code or recovery code.';

export function withStepUpWebVaultGuidance(message: string): string {
  if (!/^Two-factor step-up verification (failed\.|is required\.?)$/.test(message.trim())) return message;
  const base = message.trim().endsWith('.') ? message.trim() : `${message.trim()}.`;
  return `${base} ${STEP_UP_WEB_VAULT_GUIDANCE}`;
}

// Error response helper. Official Bitwarden clients read the top-level
// `message` field; `error`/`error_description`/`ErrorModel` are kept for
// existing Web Vault and protocol consumers.
export function errorResponse(
  rawMessage: string,
  status: number = 400,
  // deep55440 J3: optional headers (e.g. Retry-After on a 429) ride
  // the response from construction; callers previously had to mutate
  // response.headers after the fact, and several 429 paths simply
  // forgot. Default empty keeps every existing call unchanged.
  headers: Record<string, string> = {}
): Response {
  const message = withStepUpWebVaultGuidance(rawMessage);
  return jsonResponse(
    {
      message,
      error: message,
      error_description: message,
      ErrorModel: {
        Message: message,
        Object: 'error',
      },
    },
    status,
    headers
  );
}

export function unsupportedResponse(message: string = 'This feature is not supported by this server.'): Response {
  return errorResponse(message, 501);
}

// Identity endpoint error response (for /identity/connect/token)
export function identityErrorResponse(
  rawMessage: string,
  error: string = 'invalid_grant',
  status: number = 400,
  headers: Record<string, string> = {}
): Response {
  const message = withStepUpWebVaultGuidance(rawMessage);
  return jsonResponse(
    {
      message,
      error: error,
      error_description: message,
      ErrorModel: {
        Message: message,
        Object: 'error',
      },
    },
    status,
    { 'Cache-Control': 'no-store', Pragma: 'no-cache', ...headers }
  );
}

// Handle CORS preflight
export function handleCors(request: Request, env: Env): Response {
  const headers = buildCorsHeaders(request, env);
  // deep1800: preflight answers carry HSTS like every other HTTPS
  // response (applyCors is not in this path).
  if (new URL(request.url).protocol === 'https:') {
    headers['Strict-Transport-Security'] = 'max-age=31536000';
  }
  return new Response(null, {
    status: 204,
    headers,
  });
}

// HTML response helper
export function htmlResponse(html: string, status: number = 200): Response {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
    },
  });
}
