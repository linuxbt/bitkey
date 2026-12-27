import { LIMITS } from './config/limits';
import { normalizeBackupEndpointUrl } from './services/backup-config';
import {
  handleAccessSend,
  handleAccessSendFile,
  handleAccessSendV2,
  handleAccessSendFileV2,
  handleDownloadSendFile,
} from './handlers/sends';
import { ACCOUNT_KDF } from '../shared/kdf';
import {
  handleDigitalAssetLinkCheck,
  handleFillAssistForms,
  handleFillAssistManifest,
} from './handlers/fill-assist';
import { handleToken, handlePrelogin, handleRevocation } from './handlers/identity';
import { handleGetAccountPasskeyAssertionOptions } from './handlers/account-passkeys';
import {
  handleRegister,
  handleGetPasswordHint,
  handleRecoverTwoFactor,
} from './handlers/accounts';
import {
  handleCreateAuthRequest,
  handleGetAuthRequestResponse,
} from './handlers/auth-requests';
import { handlePublicDownloadAttachment } from './handlers/attachments';
import { handlePublicUploadAttachment } from './handlers/attachments';
import {
  handleNotificationsHub,
  handleNotificationsNegotiate,
} from './handlers/notifications';
import { handlePublicUploadSendFile } from './handlers/sends';
import { canonicalWebsiteIconContentType } from './utils/content-type';
import { errorResponse, jsonResponse, unsupportedResponse } from './utils/response';
import { StorageService } from './services/storage';
import type { Env } from './types';
import { isConfiguredWebAuthnAllowedOrigin } from './utils/origins';
import { buildConfigResponse } from './config-response';
import { isInviteEnabled } from '../shared/features';
import { getSafeJwtSecret } from './utils/direct-upload';
import {
  verifyAttachmentUploadToken,
  verifyFileDownloadToken,
  verifyJWT,
  verifySendFileDownloadToken,
  verifySendFileUploadToken,
} from './utils/jwt';
import { verifyWebSocketConnectionToken } from './utils/websocket-connection-token';

type PublicRateLimiter = (category?: string, maxRequests?: number) => Promise<Response | null>;
// Applies the unauthenticated body cap (streaming count, abort past the
// cap). The router supplies it; direct callers in tests may omit it.
type PublicBodyGate = (request: Request) => Promise<Request | Response>;
type JwtUnsafeReason = 'missing' | 'too_short' | null;

export interface WebBootstrapResponse {
  defaultKdfIterations: number;
  jwtUnsafeReason: JwtUnsafeReason;
  jwtSecretMinLength: number;
  registrationInviteRequired: boolean;
  registrationEnabled: boolean;
  websiteIconsEnabled: boolean;
}

function isWebsiteIconProxyEnabled(env: Env): boolean {
  // deep1800: only the exact documented opt-in '0' enables icon
  // downloads. 'false'/'no'/'off' used to enable them too, contrary
  // to every guide/README, which promise only DISABLE_ICON_DOWNLOAD=0
  // sends vault domains to third-party icon services.
  return String(env.DISABLE_ICON_DOWNLOAD || '').trim() === '0';
}

function isSameOriginWriteRequest(request: Request): boolean {
  const targetOrigin = new URL(request.url).origin;
  const origin = request.headers.get('Origin');
  if (origin) {
    return origin === targetOrigin;
  }

  const referer = request.headers.get('Referer');
  if (referer) {
    try {
      return new URL(referer).origin === targetOrigin;
    } catch {
      return false;
    }
  }

  return false;
}

// deep3840: public Send access / file-mint POSTs carry the Send
// password and burn maxAccessCount + password-attempt budget, so a
// cross-origin page must not be able to drive them from a victim
// browser that merely holds the link. Origin-if-present: native
// clients send no Origin and pass; the web vault is same-origin;
// the official extension/desktop origins (and any origin the
// operator configured in WEBAUTHN_ALLOWED_ORIGINS) pass; anything
// else — including the opaque 'null' origin — is refused before
// the rate-limit/body gate and before any budget is consumed.
function sendAccessOriginBlock(request: Request, env: Env): Response | null {
  const origin = request.headers.get('Origin');
  if (!origin) return null;
  if (origin === new URL(request.url).origin) return null;
  if (isConfiguredWebAuthnAllowedOrigin(env, origin)) return null;
  return new Response(JSON.stringify({ message: 'Forbidden origin', error: 'Forbidden origin' }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' },
  });
}

// deep5040: cheap signature precheck for token-bearing public
// routes, run BEFORE the shared IP bucket deduction. A cross-site
// page (or anyone) spraying forged/expired tokens from the victim's
// IP used to burn the public-file/public-upload/public-read bucket
// and lock the owner out of real downloads/uploads/hub connects.
// Signature+expiry+id-match only (no D1); the handlers keep their
// full validation (single-use, owner status, blob state).
async function publicTokenPrecheck(
  env: Env,
  verify: (secret: string) => Promise<boolean>
): Promise<Response | null> {
  const secret = getSafeJwtSecret(env);
  if (!secret) return errorResponse('Server configuration error', 500);
  return await verify(secret) ? null : errorResponse('Invalid or expired token', 401);
}

function getDefaultWebsiteIconSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96" viewBox="0 0 96 96" role="img" aria-label="Globe icon"><circle cx="48" cy="48" r="34" fill="none" stroke="#8ea9c7" stroke-width="6"/><path d="M14 48h68M48 14c10 10 16 21.5 16 34s-6 24-16 34c-10-10-16-21.5-16-34s6-24 16-34zm-24 10c8 5 17 8 24 8s16-3 24-8m-48 48c8-5 17-8 24-8s16 3 24 8" fill="none" stroke="#8ea9c7" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function handleNwFavicon(fallback = false): Response {
  return new Response(getDefaultWebsiteIconSvg(), {
    status: 200,
    headers: {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      // deep840 M6: the generic-globe fallback must not be cached
      // immutably for the full icon TTL, or a host that later gains a
      // real icon (or icons being enabled) stays masked.
      'Cache-Control': fallback ? 'public, max-age=300' : `public, max-age=${LIMITS.cache.iconTtlSeconds}, immutable`,
    },
  });
}

function handleMissingWebsiteIcon(): Response {
  return new Response(null, {
    status: 404,
    headers: {
      'Cache-Control': 'public, max-age=300',
    },
  });
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any dot run.
function stripTrailingDots(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '.') end -= 1;
  return value.slice(0, end);
}

export function normalizeIconHost(rawHost: string): string | null {
  let decoded: string;
  try {
    decoded = stripTrailingDots(decodeURIComponent(String(rawHost || '').trim()).toLowerCase());
  } catch {
    return null;
  }
  if (!decoded || decoded.includes('/') || decoded.includes('\\')) return null;
  // deep2760: DNS length limits (total 253, label 63).
  if (decoded.length > 253 || decoded.split('.').some((label) => label.length > 63)) return null;
  try {
    const parsed = new URL(`https://${decoded}`);
    normalizeBackupEndpointUrl(parsed.toString(), 'Icon source');
    // deep3000: canonicalize IDN hosts to punycode (parsed.hostname)
    // instead of rejecting them; the ASCII shape check then applies
    // to the canonical form. A hostname that loses labels in parsing
    // (userinfo/port tricks) still fails the shape check below via
    // the label-count comparison.
    const canonical = stripTrailingDots(parsed.hostname.toLowerCase());
    if (canonical.split('.').length !== decoded.split('.').length) return null;
    if (canonical.length > 253 || canonical.split('.').some((label) => label.length > 63)) return null;
    // deep3120: labels must start/end alphanumeric (no -foo / foo-)
    // and a punycode IDN TLD (xn--...) is a valid TLD.
    const labels = canonical.split('.');
    const tld = labels[labels.length - 1];
    const labelOk = (label: string) => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label);
    if (labels.length < 2 || !labels.every(labelOk)) return null;
    // deep3240: reserved/internal suffixes never go to icon services.
    // deep5040: .private/.ip/.mail/.domain are reserved/internal-use
    // suffixes too (RFC 6762/8375-style private namespaces).
    if (['home', 'corp', 'intranet', 'onion', 'example', 'test', 'invalid', 'alt', 'arpa', 'local', 'internal', 'lan', 'localhost', 'localdomain', 'private', 'ip', 'mail', 'domain'].includes(tld)) return null;
    // deep5040: FRITZ!Box home-router names (*.fritz.box) are LAN-only.
    if (canonical === 'fritz.box' || canonical.endsWith('.fritz.box')) return null;
    // deep4320: Tailscale MagicDNS names are private tailnet hosts;
    // never disclose them to third-party icon services.
    if (canonical === 'ts.net' || canonical.endsWith('.ts.net')) return null;
    // deep31440: DDNS / router-vendor dynamic names point at a home
    // router/NAS, not a public website; never disclose them to
    // third-party icon services (same direction as fritz.box/ts.net
    // above — the fallback globe is served instead).
    const DDNS_SUFFIXES = [
      'myfritz.net', 'synology.me', 'quickconnect.to',
      'asuscomm.com', 'tplinkwifi.net', 'routerlogin.net',
      'routerlogin.com', 'duckdns.org',
      'no-ip.com', 'no-ip.org', 'no-ip.biz', 'no-ip.info',
      'dyndns.org', 'dyndns.com', 'dyndns.biz', 'dyndns.info',
      'dyndns.tv', 'dyndns.ws',
      // deep43440 C1: No-IP / Dynu / FreeDNS / deSEC dynamic names.
      'ddns.net', 'zapto.org', 'hopto.org', 'sytes.net',
      'myftp.org', 'servegame.com', 'dynu.com', 'afraid.org',
      'dynv6.net', 'dedyn.io',
    ];
    if (DDNS_SUFFIXES.some((suffix) => canonical === suffix
      || canonical.endsWith(`.${suffix}`))) return null;
    // deep125040 F5: tunnel-provider names point at a private/local
    // service behind the tunnel, not a public website; never
    // disclose them to third-party icon services either.
    const TUNNEL_SUFFIXES = [
      'ngrok.app', 'ngrok.io', 'ngrok-free.app',
      'trycloudflare.com', 'loca.lt', 'serveo.net',
    ];
    if (TUNNEL_SUFFIXES.some((suffix) => canonical === suffix
      || canonical.endsWith(`.${suffix}`))) return null;
    return /^[a-z]{2,}$/.test(tld) || /^xn--[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(tld)
      ? canonical
      : null;
  } catch {
    return null;
  }
}

const ICON_UPSTREAM_TIMEOUT_MS = 2500;
const ICON_MAX_BUFFER_BYTES = 256 * 1024;
const BITWARDEN_DEFAULT_GLOBE_ICON_BYTES = 500;
const BITWARDEN_DEFAULT_GLOBE_ICON_SHA256 = 'aaa64871332ad5b7d28fe8874efb19c2d9cc2f1e6de75d52b080b438225a0783';

type IconSource = {
  url: string;
  rejectImage?: {
    byteLength: number;
    sha256: string;
  };
  headers?: HeadersInit;
};

async function fetchIconSource(source: { url: string; headers?: HeadersInit }, deadline: number): Promise<Response> {
  const controller = new AbortController();
  // One deadline per source covers headers and body together, so a
  // slow-drip upstream cannot stack two full timeouts per source.
  const timeout = setTimeout(() => controller.abort(), Math.max(0, deadline - Date.now()));
  try {
    return await fetch(source.url, {
      headers: source.headers,
      redirect: 'manual',
      signal: controller.signal,
      cf: {
        cacheEverything: true,
        // deep43440 C7: a flat 7-day TTL also pinned upstream
        // 404/5xx answers at the edge for a week; only a real icon
        // (2xx) earns the long TTL, misses/errors retry soon.
        cacheTtlByStatus: {
          '200-299': LIMITS.cache.iconTtlSeconds,
          '404': 300,
          '500-599': 60,
        },
      },
    } as RequestInit & {
      cf: { cacheEverything: boolean; cacheTtlByStatus: Record<string, number> };
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function getPositiveContentLength(headers: Headers): number | null {
  const raw = headers.get('Content-Length');
  if (!raw) return null;
  const value = Number(raw);
  return Number.isFinite(value) && value > 0 ? value : null;
}

async function readIconBytes(response: Response, maxBytes: number, deadline: number): Promise<ArrayBuffer | null> {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    void reader.cancel().catch(() => undefined);
  }, Math.max(0, deadline - Date.now()));

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }

  if (timedOut || totalBytes === 0) return null;

  const output = new ArrayBuffer(totalBytes);
  const bytes = new Uint8Array(output);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function iconResponse(body: BodyInit | null, contentType: string | null): Response {
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': contentType || 'image/png',
      // deep2760: proxied upstream bytes must not be sniffed into
      // another type than the canonical one declared here.
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': `public, max-age=${LIMITS.cache.iconTtlSeconds}, immutable`,
      'Content-Security-Policy': "default-src 'none'; img-src 'self' data:; sandbox",
    },
  });
}

async function handleWebsiteIcon(env: Env, host: string, fallbackMode: 'default' | 'not-found' = 'default'): Promise<Response> {
  if (!isWebsiteIconProxyEnabled(env)) {
    return fallbackMode === 'not-found' ? handleMissingWebsiteIcon() : handleNwFavicon(true);
  }

  const normalizedHost = normalizeIconHost(host);
  if (!normalizedHost) return fallbackMode === 'not-found' ? handleMissingWebsiteIcon() : handleNwFavicon(true);

  const encodedHost = encodeURIComponent(normalizedHost);
  const requestHeaders = { 'User-Agent': 'NodeWarden/1.0' };
  const upstreamSources: IconSource[] = [
    {
          url: `https://favicon.im/${encodedHost}?larger=true&throw-error-on-404=true`,
      headers: requestHeaders,
    },
    {
      url: `https://icons.bitwarden.net/${encodedHost}/icon.png`,
      // Third-party icon services can answer with their generic globe for an
      // unknown host; that would disclose the queried domain for nothing.
      rejectImage: {
        byteLength: BITWARDEN_DEFAULT_GLOBE_ICON_BYTES,
        sha256: BITWARDEN_DEFAULT_GLOBE_ICON_SHA256,
      },
      headers: requestHeaders,
    },
  ];

  for (const source of upstreamSources) {
    try {
      const deadline = Date.now() + ICON_UPSTREAM_TIMEOUT_MS;
      const resp = await fetchIconSource(source, deadline);

      // deep3120: cancel skipped bodies — an unread upstream body
      // keeps downloading against the subrequest budget.
      if (!resp.ok) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }
      const contentType = canonicalWebsiteIconContentType(resp.headers.get('Content-Type'));
      if (!contentType) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }

      const contentLength = getPositiveContentLength(resp.headers);
      if (contentLength !== null && contentLength > ICON_MAX_BUFFER_BYTES) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }

      const bytes = await readIconBytes(resp, ICON_MAX_BUFFER_BYTES, deadline);
      if (!bytes) continue;
      if (
        source.rejectImage &&
        bytes.byteLength === source.rejectImage.byteLength &&
        (await sha256Hex(bytes)) === source.rejectImage.sha256
      ) {
        continue;
      }

      return iconResponse(bytes, contentType);
    } catch {
      continue;
    }
  }

  return fallbackMode === 'not-found' ? handleMissingWebsiteIcon() : handleNwFavicon(true);
}

export async function buildWebBootstrapResponse(env: Env): Promise<WebBootstrapResponse> {
  const secret = (env.JWT_SECRET || '').trim();
  const jwtUnsafeReason =
    !secret
      ? 'missing'
      : secret.length < LIMITS.auth.jwtSecretMinLength
          ? 'too_short'
          : null;
  const storage = new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY);
  const userCount = await storage.getUserCount();

  return {
    defaultKdfIterations: ACCOUNT_KDF.kdfIterations,
    jwtUnsafeReason,
    jwtSecretMinLength: LIMITS.auth.jwtSecretMinLength,
    registrationInviteRequired: userCount > 0,
    registrationEnabled: userCount === 0 || isInviteEnabled(),
    websiteIconsEnabled: isWebsiteIconProxyEnabled(env),
  };
}

export async function handlePublicRoute(
  request: Request,
  env: Env,
  path: string,
  method: string,
  enforcePublicRateLimit: PublicRateLimiter,
  preparePublicBody?: PublicBodyGate
): Promise<Response | null> {
  // Every public write endpoint goes through this gate: consume the IP
  // rate-limit bucket first, only then read the body under the
  // unauthenticated cap. Returns the (possibly rebuilt) request to hand
  // to the handler, or the blocking response.
  async function gatePublicBody(
    category?: string,
    maxRequests?: number
  ): Promise<Request | Response> {
    const blocked = await enforcePublicRateLimit(category, maxRequests);
    if (blocked) return blocked;
    return preparePublicBody ? preparePublicBody(request) : request;
  }
  if (path === '/.well-known/appspecific/com.chrome.devtools.json' && method === 'GET') {
    return new Response('{}', {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  if ((path === '/api/web-bootstrap' || path === '/web-bootstrap') && method === 'GET') {
    // deep4080: own bucket — a cross-site <img> flood here must not
    // burn the shared public-read bucket notifications negotiate uses.
    const blocked = await enforcePublicRateLimit('public-bootstrap', LIMITS.rateLimit.publicReadRequestsPerMinute);
    if (blocked) return blocked;
    return jsonResponse(await buildWebBootstrapResponse(env));
  }

  if (path === '/fill-assist/manifest.json' && method === 'GET') {
    // Static cacheable body: no D1-backed rate bucket (each bucket hit is
    // a D1 write an unauthenticated caller could force at will).
    return handleFillAssistManifest();
  }

  if ((path === '/v1/assetlinks:check' || path === '/api/v1/assetlinks:check') && method === 'GET') {
    // Static cacheable body: no D1-backed rate bucket (each bucket hit is
    // a D1 write an unauthenticated caller could force at will).
    return handleDigitalAssetLinkCheck();
  }

  const fillAssistFormsMatch = path.match(/^\/fill-assist\/([^/]+)$/i);
  if (fillAssistFormsMatch && method === 'GET') {
    // Static cacheable body: no D1-backed rate bucket (see manifest above).
    return handleFillAssistForms(fillAssistFormsMatch[1]);
  }

  const iconMatch = path.match(/^\/icons\/([^/]+)\/icon\.png$/i);
  if (iconMatch && method === 'GET') {
    const fallbackMode = new URL(request.url).searchParams.get('fallback') === '404' ? 'not-found' : 'default';
    // Proxy disabled: answer with the local fallback immediately, without
    // consuming a D1-backed rate-limit bucket (no D1 write per request).
    if (!isWebsiteIconProxyEnabled(env)) {
      return fallbackMode === 'not-found' ? handleMissingWebsiteIcon() : handleNwFavicon(true);
    }
    const blocked = await enforcePublicRateLimit('public-icon', LIMITS.rateLimit.publicIconRequestsPerMinute);
    if (blocked) return blocked;
    return handleWebsiteIcon(env, iconMatch[1], fallbackMode);
  }

  // deep49440 B4: [^/]+ ids, like the authenticated routes; the
  // signed-token claims below must still match both ids exactly.
  const publicAttachmentMatch = path.match(/^\/api\/attachments\/([^/]+)\/([^/]+)$/i);
  if (publicAttachmentMatch && method === 'GET') {
    const token = new URL(request.url).searchParams.get('token');
    if (!token) return errorResponse('Token required', 401);
    const precheck = await publicTokenPrecheck(env, async (secret) => {
      const claims = await verifyFileDownloadToken(token, secret);
      return !!claims && claims.cipherId === publicAttachmentMatch[1]
        && claims.attachmentId === publicAttachmentMatch[2];
    });
    if (precheck) return precheck;
    const blocked = await enforcePublicRateLimit('public-file', LIMITS.rateLimit.publicReadRequestsPerMinute);
    if (blocked) return blocked;
    return handlePublicDownloadAttachment(request, env, publicAttachmentMatch[1], publicAttachmentMatch[2]);
  }

  const publicAttachmentUploadMatch = path.match(/^\/api\/ciphers\/([^/]+)\/attachment\/([^/]+)$/i);
  if (publicAttachmentUploadMatch && (method === 'POST' || method === 'PUT') && new URL(request.url).searchParams.has('token')) {
    // deep5040: Origin + token precheck before the bucket, like the
    // Send upload path (deep4320).
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    const token = new URL(request.url).searchParams.get('token') || '';
    const precheck = await publicTokenPrecheck(env, async (secret) => {
      const claims = await verifyAttachmentUploadToken(token, secret);
      return !!claims && claims.cipherId === publicAttachmentUploadMatch[1]
        && claims.attachmentId === publicAttachmentUploadMatch[2];
    });
    if (precheck) return precheck;
    const gated = await gatePublicBody('public-upload');
    if (gated instanceof Response) return gated;
    return handlePublicUploadAttachment(gated, env, publicAttachmentUploadMatch[1], publicAttachmentUploadMatch[2]);
  }

  const publicSendUploadMatch = path.match(/^\/api\/sends\/([^/]+)\/file\/([^/]+)\/?$/i);
  if (publicSendUploadMatch && (method === 'POST' || method === 'PUT') && new URL(request.url).searchParams.has('token')) {
    // deep4320: Origin check before the bucket deduction, like Send
    // access — a cross-origin page holding an upload token must not
    // burn the victim IP's public-upload bucket (or drive the upload).
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    // deep5280: token signature precheck before the bucket, like
    // the attachment upload above — forged/expired Send upload
    // tokens sprayed from the victim IP must not burn the shared
    // public-upload bucket. Handler keeps its full validation.
    const token = new URL(request.url).searchParams.get('token') || '';
    const precheck = await publicTokenPrecheck(env, async (secret) => {
      const claims = await verifySendFileUploadToken(token, secret);
      return !!claims && claims.sendId === publicSendUploadMatch[1]
        && claims.fileId === publicSendUploadMatch[2];
    });
    if (precheck) return precheck;
    const gated = await gatePublicBody('public-upload');
    if (gated instanceof Response) return gated;
    return handlePublicUploadSendFile(gated, env, publicSendUploadMatch[1], publicSendUploadMatch[2]);
  }

  const sendAccessMatch = path.match(/^\/api\/sends\/access\/([^/]+)$/i);
  if (sendAccessMatch && method === 'POST') {
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    const gated = await gatePublicBody('send-access', LIMITS.rateLimit.sendAccessRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleAccessSend(gated, env, sendAccessMatch[1]);
  }

  if (path === '/api/sends/access' && method === 'POST') {
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    const gated = await gatePublicBody('send-access', LIMITS.rateLimit.sendAccessRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleAccessSendV2(gated, env);
  }

  const sendAccessFileV2Match = path.match(/^\/api\/sends\/access\/file\/([^/]+)\/?$/i);
  if (sendAccessFileV2Match && method === 'POST') {
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    const gated = await gatePublicBody('send-access', LIMITS.rateLimit.sendAccessRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleAccessSendFileV2(gated, env, sendAccessFileV2Match[1]);
  }

  const sendAccessFileMatch = path.match(/^\/api\/sends\/([^/]+)\/access\/file\/([^/]+)\/?$/i);
  if (sendAccessFileMatch && method === 'POST') {
    const originBlock = sendAccessOriginBlock(request, env);
    if (originBlock) return originBlock;
    // deep1320: legacy file-access path shares the send-access gate
    // (10/min), aligned with the V2 path above.
    const gated = await gatePublicBody('send-access', LIMITS.rateLimit.sendAccessRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleAccessSendFile(gated, env, sendAccessFileMatch[1], sendAccessFileMatch[2]);
  }

  const sendDownloadMatch = path.match(/^\/api\/sends\/([^/]+)\/([^/]+)\/?$/i);
  if (sendDownloadMatch && method === 'GET') {
    const url = new URL(request.url);
    const token = url.searchParams.get('t') || url.searchParams.get('token');
    if (!token) return errorResponse('Token required', 401);
    const precheck = await publicTokenPrecheck(env, async (secret) => {
      const claims = await verifySendFileDownloadToken(token, secret);
      return !!claims && claims.sendId === sendDownloadMatch[1]
        && claims.fileId === sendDownloadMatch[2];
    });
    if (precheck) return precheck;
    const blocked = await enforcePublicRateLimit('public-file', LIMITS.rateLimit.publicReadRequestsPerMinute);
    if (blocked) return blocked;
    return handleDownloadSendFile(request, env, sendDownloadMatch[1], sendDownloadMatch[2]);
  }

  if ((path === '/api/auth-requests' || path === '/api/auth-requests/' || path === '/auth-requests' || path === '/auth-requests/') && method === 'POST') {
    // deep4080: auth-requests are disabled; refuse without deducting
    // the shared public-sensitive bucket a cross-site page could
    // otherwise burn to block the owner's login from the same IP.
    return handleCreateAuthRequest(request, env);
  }

  const authRequestResponseMatch = path.match(/^\/(?:api\/)?auth-requests\/([a-f0-9-]+)\/response$/i);
  if (authRequestResponseMatch && method === 'GET') {
    // deep4080: disabled stub, no bucket deduction (see above).
    return handleGetAuthRequestResponse(request, env, authRequestResponseMatch[1]);
  }

  if (path === '/identity/connect/token' && method === 'POST') {
    // deep4560: cross-site simple requests must not burn the owner's
    // IP/account login budgets (same Origin-if-present guard as Send
    // access; native clients send no Origin and pass).
    const originBlocked = sendAccessOriginBlock(request, env);
    if (originBlocked) return originBlocked;
    const gated = await gatePublicBody('public-sensitive', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleToken(gated, env);
  }

  // No public clear-token stub: PUT/POST
  // /api/devices/identifier/:id/clear-token falls through to the
  // authenticated device route, which requires master-password +
  // step-up proof. An unauthenticated 200 stub here would shadow that
  // gate (and silently never clear anything).

  if ((path === '/identity/connect/revocation' || path === '/identity/connect/revoke') && method === 'POST') {
    const originBlocked = sendAccessOriginBlock(request, env);
    if (originBlocked) return originBlocked;
    const gated = await gatePublicBody('public-sensitive', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleRevocation(gated, env);
  }

  if ((path === '/identity/accounts/prelogin' || path === '/identity/accounts/prelogin/password') && method === 'POST') {
    const originBlocked = sendAccessOriginBlock(request, env);
    if (originBlocked) return originBlocked;
    const gated = await gatePublicBody('public-sensitive', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handlePrelogin(gated);
  }

  if (path === '/identity/accounts/webauthn/assertion-options' && method === 'GET') {
    // deep6240: Origin-if-present before the bucket, like
    // token/prelogin — a cross-origin page must not burn the
    // victim IP's webauthn-options bucket (native clients send
    // no Origin and pass; configured origins pass).
    const originBlocked = sendAccessOriginBlock(request, env);
    if (originBlocked) return originBlocked;
    // deep4080: own bucket so cross-site floods cannot burn the
    // login bucket (token/prelogin) from the victim's IP.
    const blocked = await enforcePublicRateLimit('public-webauthn-options', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (blocked) return blocked;
    return handleGetAccountPasskeyAssertionOptions(request, env);
  }

  if ((path === '/identity/accounts/recover-2fa' || path === '/api/accounts/recover-2fa') && method === 'POST') {
    const originBlocked = sendAccessOriginBlock(request, env);
    if (originBlocked) return originBlocked;
    const gated = await gatePublicBody('public-sensitive', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleRecoverTwoFactor(gated, env);
  }

  const publicMailBackedPaths = new Set([
    '/api/accounts/resend-new-device-otp',
    '/accounts/resend-new-device-otp',
    '/api/accounts/register/send-verification-email',
    '/accounts/register/send-verification-email',
    '/identity/accounts/register/send-verification-email',
    '/api/accounts/register/verification-email-clicked',
    '/accounts/register/verification-email-clicked',
    '/identity/accounts/register/verification-email-clicked',
    '/api/accounts/register/finish',
    '/accounts/register/finish',
    '/identity/accounts/register/finish',
    '/api/accounts/verify-email-token',
    '/accounts/verify-email-token',
    '/api/two-factor/send-email-login',
    '/two-factor/send-email-login',
  ]);
  if (publicMailBackedPaths.has(path) && method === 'POST') {
    // deep4080: unsupported stubs refuse without deducting the
    // shared public-sensitive bucket (see auth-requests above).
    return unsupportedResponse('Email delivery is not supported by this server.');
  }

  if (path === '/api/accounts/password-hint' && method === 'POST') {
    // deep4080: origin check before the bucket deduction, so a
    // cross-site POST cannot burn the victim IP's login bucket.
    if (!isSameOriginWriteRequest(request)) {
      return new Response(JSON.stringify({ message: 'Forbidden origin', error: 'Forbidden origin' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    const blocked = await enforcePublicRateLimit('public-sensitive', LIMITS.rateLimit.sensitivePublicRequestsPerMinute);
    if (blocked) return blocked;
    const gated = preparePublicBody ? await preparePublicBody(request) : request;
    if (gated instanceof Response) return gated;
    return handleGetPasswordHint(gated, env);
  }

  // deep31440: HEAD mirrors GET status/headers with an empty body
  // (health checks and clients probe these two public endpoints);
  // every other route keeps its exact method set.
  if ((path === '/config' || path === '/api/config') && (method === 'GET' || method === 'HEAD')) {
    // Static per-origin body: no D1-backed rate bucket; short public cache
    // lets the edge absorb unauthenticated hammering instead of D1 writes.
    const origin = new URL(request.url).origin;
    const response = jsonResponse(buildConfigResponse(origin), 200, { 'Cache-Control': 'public, max-age=300' });
    return method === 'HEAD' ? new Response(null, response) : response;
  }

  if (path === '/api/version' && (method === 'GET' || method === 'HEAD')) {
    const response = jsonResponse(LIMITS.compatibility.bitwardenServerVersion, 200, { 'Cache-Control': 'public, max-age=3600' });
    return method === 'HEAD' ? new Response(null, response) : response;
  }

  if (path === '/api/accounts/register' && method === 'POST') {
    // deep4080: origin check before the bucket deduction (above).
    if (!isSameOriginWriteRequest(request)) {
      return new Response(JSON.stringify({ message: 'Forbidden origin', error: 'Forbidden origin' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    const blocked = await enforcePublicRateLimit('register', LIMITS.rateLimit.registerRequestsPerMinute);
    if (blocked) return blocked;
    const gated = preparePublicBody ? await preparePublicBody(request) : request;
    if (gated instanceof Response) return gated;
    return handleRegister(gated, env);
  }

  if (path === '/notifications/hub/negotiate' && method === 'POST') {
    // deep4320: no Authorization at all is a certain 401 — answer it
    // before deducting the shared public-read bucket.
    if (!String(request.headers.get('Authorization') || '').trim()) {
      return errorResponse('Unauthorized', 401);
    }
    // deep5040: a forged access token is a certain 401 — verify the
    // signature before deducting the shared public-read bucket.
    const bearer = String(request.headers.get('Authorization') || '').match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || '';
    const negotiatePrecheck = await publicTokenPrecheck(env, async (secret) =>
      !!bearer && !!(await verifyJWT(bearer, secret)));
    if (negotiatePrecheck) return errorResponse('Unauthorized', 401);
    const gated = await gatePublicBody('public-read', LIMITS.rateLimit.publicReadRequestsPerMinute);
    if (gated instanceof Response) return gated;
    return handleNotificationsNegotiate(gated, env);
  }

  if (path === '/notifications/hub' && method === 'GET') {
    // deep4320: non-websocket hub requests are a certain 426 — answer
    // before deducting the shared public-read bucket.
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return errorResponse('Expected websocket', 426);
    }
    // deep5040: forged hub credentials (access JWT or connection
    // ticket) are a certain 401 — signature-check before deducting
    // the shared public-read bucket. The handler still consumes
    // the ticket and re-verifies stamps against D1.
    const hubPrecheck = await publicTokenPrecheck(env, async (secret) => {
      if (request.headers.has('Authorization')) {
        const bearer = String(request.headers.get('Authorization') || '')
          .match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || '';
        return !!bearer && !!(await verifyJWT(bearer, secret));
      }
      const ticket = String(new URL(request.url).searchParams.get('id') || '').trim();
      return !!ticket && !!(await verifyWebSocketConnectionToken(ticket, secret));
    });
    if (hubPrecheck) return errorResponse('Unauthorized', 401);
    const blocked = await enforcePublicRateLimit('public-read', LIMITS.rateLimit.publicReadRequestsPerMinute);
    if (blocked) return blocked;
    return handleNotificationsHub(request, env);
  }

  return null;
}
