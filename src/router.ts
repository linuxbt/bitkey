import { Env } from './types';
import { isSendEnabled } from '../shared/features';
import { AuthService } from './services/auth';
import { UserWriteConflictError } from './services/storage-user-repo';
import { RateLimitService, enforceInstanceDailyLimit, refundInstanceDailyLimit, getClientIdentifier } from './services/ratelimit';
import { handleCors, errorResponse } from './utils/response';
import { LIMITS } from './config/limits';
import { anyServerSecretsShareBytes, isLowEntropyServerKey, knownDummyServerSecretName } from './config/known-dummy-secrets';
import {
  RestoreQuiesceWriteBlockedError,
  gateD1WritesDuringRestoreQuiesce,
  isRestoreQuiesceActive,
  runWithQuiesceRequestMemo,
} from './services/backup-import';
import { handleAuthenticatedRoute } from './router-authenticated';
import { accountPasskeySchemaReady, markAccountPasskeySchemaReady } from './services/storage-account-passkey-repo';
import { attachRotatedRecoveryCode, runWithRotatedRecoveryCodeTracking, type TwoFactorStepUpResult } from './services/two-factor-step-up';
import { handlePublicRoute } from './router-public';
import { INSTANCE_FILE_QUOTA_ERROR, STORAGE_QUOTA_ERROR, VAULT_DATA_QUOTA_ERROR } from './services/storage-quota';

let jwtLowDiversityWarned = false;
let serverSecretsReuseWarned = false;

function jwtSecretUnsafeReason(env: Env): 'missing' | 'too_short' | null {
  const secret = (env.JWT_SECRET || '').trim();
  if (!secret) return 'missing';
  if (secret.length < LIMITS.auth.jwtSecretMinLength) return 'too_short';
  return null;
}

function canServeWithUnsafeJwtSecret(path: string, method: string): boolean {
  if (method === 'OPTIONS') return true;
  if (method === 'GET' && (path === '/api/web-bootstrap' || path === '/web-bootstrap')) return true;
  if (method === 'GET' && (path === '/config' || path === '/api/config' || path === '/api/version')) return true;
  // deep43440 C8: HEAD is the bodyless twin of the GET probes
  // above (health checks use it); the public route already serves
  // HEAD for both paths.
  if (method === 'HEAD' && (path === '/config' || path === '/api/config' || path === '/api/version')) return true;
  if (method === 'GET' && path === '/.well-known/appspecific/com.chrome.devtools.json') return true;
  if (method === 'GET' && path === '/fill-assist/manifest.json') return true;
  if (method === 'GET' && /^\/fill-assist\/[^/]+$/i.test(path)) return true;
  if (method === 'GET' && (path === '/v1/assetlinks:check' || path === '/api/v1/assetlinks:check')) return true;
  if (method === 'GET' && /^\/icons\/[^/]+\/icon\.png$/i.test(path)) return true;
  return false;
}

function isImportRequest(request: Request, path: string, method: string): boolean {
  if (request.headers.get('X-NodeWarden-Import') !== '1') return false;

  if (method === 'POST') {
    if (path === '/api/ciphers/import') return true;
    if (/^\/api\/ciphers\/[^/]+\/attachment\/v2$/i.test(path)) return true;
    if (/^\/api\/ciphers\/[^/]+\/attachment\/[^/]+$/i.test(path)) return true;
  }

  return false;
}

const ACTING_DEVICE_HEADER = 'X-NodeWarden-Acting-Device-Id';

function isVaultWrite(path: string, method: string): boolean {
  if (method !== 'POST' && method !== 'PUT') return false;
  // deep120240: attachment metadata creation is a vault write. The
  // v2 form also matches the large-upload shape (v2 reads as an
  // attachment id), so it used to consume no daily budget at all and
  // pending-row churn was unbounded; the bare form already counted.
  // Byte uploads (POST/PUT .../attachment/:id) stay on the
  // fileUploads budget only, as before.
  if (method === 'POST' && /^\/api\/ciphers\/[^/]+\/attachment(\/v2)?$/i.test(path)) return true;
  if (!/^\/api\/(ciphers|folders|sends)(\/|$)/i.test(path)) return false;
  // Cleanup stays available. Imports and file bodies have their own shared budgets.
  return path !== '/api/ciphers/import' && !/\/(delete|delete-permanent|share)$/i.test(path) && !isLargeUploadPath(path);
}

const BODY_LIMIT_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

// Unauthenticated bodies are credentials, keys and small JSON/form
// payloads (register carries the largest: wrapped keys and signatures,
// still only a few KiB). They get a far smaller cap than the
// authenticated JSON limit so an anonymous caller cannot make the
// worker buffer megabytes before any rate limit applies.
export const UNAUTHENTICATED_MAX_BODY_BYTES = 256 * 1024;

// Paths whose body is unauthenticated even when a stale Authorization
// header rides along. This only selects the Content-Length precheck
// cap; the public-route gate enforces the same cap before reading the
// body regardless, so a path missing here is still capped, just after
// its IP rate-limit bucket is consumed.
const UNAUTHENTICATED_BODY_PATH_PREFIXES = [
  '/identity/',
  '/api/sends/access',
  '/api/auth-requests',
  '/auth-requests',
  '/notifications/hub/negotiate',
];
const UNAUTHENTICATED_BODY_PATHS = new Set([
  '/api/accounts/register',
  '/api/accounts/password-hint',
  '/api/accounts/recover-2fa',
]);

function isUnauthenticatedBodyPath(path: string): boolean {
  return UNAUTHENTICATED_BODY_PATHS.has(path) ||
    UNAUTHENTICATED_BODY_PATH_PREFIXES.some((prefix) => path.startsWith(prefix));
}

function isLargeUploadPath(path: string): boolean {
  return (
    /^\/api\/ciphers\/[^/]+\/attachment\/[^/]+$/i.test(path) ||
    /^\/api\/sends\/[a-f0-9-]+\/file\/[a-f0-9-]+$/i.test(path) ||
    path === '/api/admin/backup/import'
  );
}

function parseContentLength(request: Request): number | null {
  const raw = request.headers.get('Content-Length');
  if (!raw || !/^\d+$/.test(raw.trim())) return null;
  return Number(raw.trim());
}

// Reject an oversized declared body before reading a byte and before
// any D1-backed rate-limit bucket is consumed.
function precheckContentLength(request: Request, path: string, method: string): Response | null {
  if (!BODY_LIMIT_METHODS.has(method) || isLargeUploadPath(path)) return null;
  const contentLength = parseContentLength(request);
  if (contentLength === null) return null;
  const cap = !request.headers.has('Authorization') || isUnauthenticatedBodyPath(path)
    ? UNAUTHENTICATED_MAX_BODY_BYTES
    : LIMITS.request.maxBodyBytes;
  return contentLength > cap ? errorResponse('Request body too large', 413) : null;
}

// Enforce a body cap. A declared Content-Length within the cap is
// trusted (the HTTP layer delivers exactly that many bytes) and the
// body is left unread for the handler. Chunked or undeclared bodies
// are counted as they stream and aborted the moment they pass the
// cap, buffering at most the cap. Callers must apply their rate limit
// (public IP bucket, or authenticated user bucket) before this, so
// buffering is never the first thing an untrusted request can force.
async function enforceRequestBodyLimit(
  request: Request,
  path: string,
  method: string,
  maxBodyBytes: number
): Promise<Request | Response> {
  if (!BODY_LIMIT_METHODS.has(method) || isLargeUploadPath(path)) {
    return request;
  }

  const contentLength = parseContentLength(request);
  if (contentLength !== null) {
    return contentLength > maxBodyBytes
      ? errorResponse('Request body too large', 413)
      : request;
  }
  if (!request.body) return request;

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBodyBytes) {
      try {
        await reader.cancel();
      } catch {
        // Ignore cancellation races after the oversized body is rejected.
      }
      return errorResponse('Request body too large', 413);
    }
    chunks.push(value);
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new Request(request.url, {
    method: request.method,
    headers: request.headers,
    body,
    redirect: request.redirect,
  });
}

export async function handleRequest(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
  // Track any recovery code rotated/minted during this request so an
  // exception after rotation cannot lose the only copy of the new code.
  // Enter via AsyncLocalStorage.run(): workerd does not implement
  // enterWith() and throws on every request (bootstrap included), which
  // left first-visit users stuck on the login page.
  const rotatedTracking: TwoFactorStepUpResult = {};
  return runWithRotatedRecoveryCodeTracking(rotatedTracking, () =>
    runWithQuiesceRequestMemo(() => handleRequestInner(request, env, rotatedTracking, ctx)));
}

async function handleRequestInner(
  request: Request,
  env: Env,
  rotatedTracking: TwoFactorStepUpResult,
  ctx?: ExecutionContext
): Promise<Response> {
  const url = new URL(request.url);
  if (url.protocol !== 'https:') return errorResponse('HTTPS is required', 403);
  const path = url.pathname;
  const method = request.method;
  const clientId = getClientIdentifier(request);

  async function enforcePublicRateLimit(
    category: string = 'public',
    maxRequests: number = LIMITS.rateLimit.publicRequestsPerMinute
  ): Promise<Response | null> {
    if (!clientId) {
      return new Response(
        JSON.stringify({
          message: 'Client IP is required',
          error: 'Forbidden',
          error_description: 'Client IP is required',
        }),
        {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    }

    const rateLimit = new RateLimitService(env.DB);
    const shouldUseStrictBudget =
      category === 'public-sensitive' ||
      category === 'register' ||
      category === 'send-access' ||
      category === 'send-access-grant';
    const check = shouldUseStrictBudget
      ? await rateLimit.consumeStrictBudget(`${clientId}:${category}`, maxRequests)
      : await rateLimit.consumeBudget(`${clientId}:${category}`, maxRequests);
    if (check.allowed) return null;

    return new Response(
      JSON.stringify({
        message: `Rate limit exceeded. Try again in ${check.retryAfterSeconds} seconds.`,
        error: 'Too many requests',
        error_description: `Rate limit exceeded. Try again in ${check.retryAfterSeconds} seconds.`,
      }),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(check.retryAfterSeconds || 60),
          'X-RateLimit-Remaining': '0',
        },
      }
    );
  }

  if (method === 'OPTIONS') {
    return handleCors(request, env);
  }
  // Restore quiesce: while a whole-instance restore swaps the database,
  // every mutating request is refused with 503 instead of being silently
  // swallowed by the swap. This is default-deny by method, not an
  // allowlist of path prefixes: write routes also live outside /api/ and
  // /identity/ (the /devices, /accounts, /auth-requests, /webauthn,
  // /two-factor and /notifications aliases), and a future alias must not
  // reopen the hole. Reads (GET/HEAD) and CORS preflight stay available;
  // the only exemption is POST to the two restore endpoints themselves,
  // so a restore can be re-run to finish a failed promotion.
  const isRestoreEndpoint =
    method === 'POST' &&
    (path === '/api/admin/backup/import' || path === '/api/admin/backup/remote/restore');
  const restoreQuiesceBlocked = async (): Promise<Response | null> => {
    if (
      method === 'GET' || method === 'HEAD' || method === 'OPTIONS' ||
      isRestoreEndpoint ||
      !await isRestoreQuiesceActive(env.DB)
    ) {
      return null;
    }
    const response = errorResponse('Instance restore in progress; retry shortly', 503);
    response.headers.set('Retry-After', '60');
    return response;
  };
  const quiesceBlockedAtEntry = await restoreQuiesceBlocked();
  if (quiesceBlockedAtEntry) return quiesceBlockedAtEntry;
  // Entry check is only the fast path. A request that entered before the
  // quiesce was acquired must not write after the swap and resurrect
  // pre-restore rows, so every non-restore request runs on a D1 handle
  // that re-checks the quiesce immediately before each mutating
  // statement (reads pass through). The restore endpoints keep the raw
  // handle: they own the lease.
  if (!isRestoreEndpoint && env.DB) {
    const gated = gateD1WritesDuringRestoreQuiesce(env.DB);
    // The gated wrapper is a different handle identity; carry the
    // schema-bootstrap table-ready marks across so cold isolates do
    // not re-run rate-limit DDL through it.
    if (RateLimitService.tablesReady(env.DB)) RateLimitService.markTablesReady(gated);
    // Same carry-over for the account-passkey schema mark: without
    // it, the first sync/login in every cold isolate re-ran the
    // CREATE/PRAGMA/index DDL through the gated handle (~11 extra
    // remote round trips) despite initializeDatabase marking ready.
    if (accountPasskeySchemaReady(env.DB)) markAccountPasskeySchemaReady(gated);
    env = { ...env, DB: gated };
  }
  if (!isSendEnabled() && /^\/api\/sends(?:\/|$)/i.test(path)) {
    return errorResponse('Not found', 404);
  }

  // X-NodeWarden-Acting-Device-Id is an internal header that is derived from the
  // verified access token below. Never trust a client-supplied copy: strip it
  // before any public or authenticated handler can read it.
  if (request.headers.has(ACTING_DEVICE_HEADER)) {
    const sanitizedHeaders = new Headers(request.headers);
    sanitizedHeaders.delete(ACTING_DEVICE_HEADER);
    request = new Request(request, { headers: sanitizedHeaders });
  }

  try {
    const contentLengthBlocked = precheckContentLength(request, path, method);
    if (contentLengthBlocked) return contentLengthBlocked;

    const secretIssue = jwtSecretUnsafeReason(env);
    if (secretIssue && !canServeWithUnsafeJwtSecret(path, method)) {
      return errorResponse('Server configuration error: JWT_SECRET is not set or too weak', 500);
    }
    // deep43440 H1: a long but low-diversity JWT_SECRET on a live
    // instance only warns (once per isolate) — refusing it would
    // lock out every session; first-admin setup already refuses to
    // create such an instance. Rotate it at the next opportunity.
    if (!secretIssue && !jwtLowDiversityWarned
      && isLowEntropyServerKey((env.JWT_SECRET || '').trim())) {
      jwtLowDiversityWarned = true;
      console.warn('JWT_SECRET has low character diversity; replace it with a strong random value (existing sessions will need to sign in again)');
    }
    // deep125040: first-admin setup refuses reused server secrets,
    // but a later manual edit can still set e.g. ACCOUNT_ENCRYPTION_KEY
    // equal to JWT_SECRET (same bytes in any encoding) and nothing
    // said so at runtime. Warn once per isolate, never refuse:
    // the instance keeps serving while the operator untangles it
    // (rotating an encryption key needs its data re-sealed /
    // re-encrypted, rotating JWT_SECRET signs everyone out).
    if (!serverSecretsReuseWarned && anyServerSecretsShareBytes([
      env.JWT_SECRET,
      env.ACCOUNT_ENCRYPTION_KEY,
      env.BACKUP_SETTINGS_ENCRYPTION_KEY,
      env.BACKUP_ENCRYPTION_KEY,
      env.ADMIN_SETUP_KEY,
    ])) {
      serverSecretsReuseWarned = true;
      console.warn('Two or more server secrets (JWT_SECRET, ACCOUNT_ENCRYPTION_KEY, BACKUP_SETTINGS_ENCRYPTION_KEY, BACKUP_ENCRYPTION_KEY, ADMIN_SETUP_KEY) share the same value; give each an independent random value');
    }

    // Fail closed on the public example/dummy secret values: they pass
    // length/format checks but are known to anyone who read the repo.
    const dummySecretName = knownDummyServerSecretName(env);
    if (dummySecretName && method !== 'OPTIONS' && !(method === 'GET' && (path === '/api/web-bootstrap' || path === '/web-bootstrap'))) {
      console.error(`Server configuration error: ${dummySecretName} is a known public dummy/placeholder value`);
      return errorResponse('Server configuration error: a server secret is set to a known public dummy value; generate a real secret', 500);
    }

    // Public routes consume their IP rate-limit bucket first and only
    // then read the body under the unauthenticated cap. Non-public
    // requests keep their body unread until the access token verifies
    // and the per-user bucket is consumed, so neither an anonymous nor
    // a forged-token caller can force body buffering.
    const publicResponse = await handlePublicRoute(
      request,
      env,
      path,
      method,
      enforcePublicRateLimit,
      (publicRequest) => enforceRequestBodyLimit(publicRequest, path, method, UNAUTHENTICATED_MAX_BODY_BYTES)
    );
    if (publicResponse) return publicResponse;

    const auth = new AuthService(env);
    const authHeader = request.headers.get('Authorization');
    const verified = await auth.verifyAccessTokenWithUser(authHeader);
    if (!verified) {
      return errorResponse('Unauthorized', 401);
    }
    const { payload, user: currentUser } = verified;

    const actingDeviceId = String(payload.did || '').trim();
    if (actingDeviceId) {
      const nextHeaders = new Headers(request.headers);
      nextHeaders.set(ACTING_DEVICE_HEADER, actingDeviceId);
      request = new Request(request, { headers: nextHeaders });
    }

    const userId = payload.sub;
    if (currentUser.status !== 'active') {
      return errorResponse('Account is disabled', 403);
    }

    // deep1200: a vault-write daily-quota unit is refunded when the
    // request demonstrably never reaches a write handler (rate
    // denied, body too large, restore quiesce, no such route) —
    // same principle as the delete-budget refund. Handler outcomes
    // are not refunded: a partial write may have landed.
    const vaultWriteReservation: { bucketKey?: string } = {};
    let vaultWriteQuotaConsumed = false;
    const refundVaultWriteQuota = async (): Promise<void> => {
      if (!vaultWriteQuotaConsumed) return;
      vaultWriteQuotaConsumed = false;
      await refundInstanceDailyLimit(env.DB, 'vaultWrites', 1, vaultWriteReservation.bucketKey);
    };
    {
      const rateLimit = new RateLimitService(env.DB);
      const importing = isImportRequest(request, path, method);
      // API budget and the vault-write daily quota are independent
      // buckets: consume in parallel (one sequential stage, not two).
      const [rateLimitCheck, dailyLimitDenied] = await Promise.all([
        rateLimit.consumeBudget(
          `${userId}:${importing ? 'import' : 'api'}`,
          importing ? LIMITS.rateLimit.importRequestsPerMinute : LIMITS.rateLimit.apiRequestsPerMinute
        ),
        isVaultWrite(path, method)
          ? enforceInstanceDailyLimit(env.DB, 'vaultWrites', 1, vaultWriteReservation)
          : Promise.resolve(null),
      ]);
      vaultWriteQuotaConsumed = isVaultWrite(path, method) && !dailyLimitDenied;
      if (!rateLimitCheck.allowed) {
        await refundVaultWriteQuota();
        return new Response(
          JSON.stringify({
            message: `Rate limit exceeded. Try again in ${rateLimitCheck.retryAfterSeconds} seconds.`,
            error: 'Too many requests',
            error_description: `Rate limit exceeded. Try again in ${rateLimitCheck.retryAfterSeconds} seconds.`,
          }),
          {
            status: 429,
            headers: {
              'Content-Type': 'application/json',
              'Retry-After': String(rateLimitCheck.retryAfterSeconds || 60),
              'X-RateLimit-Remaining': '0',
            },
          }
        );
      }
      if (dailyLimitDenied) return dailyLimitDenied;
    }
    const bodyLimitResult = await enforceRequestBodyLimit(request, path, method, LIMITS.request.maxBodyBytes);
    if (bodyLimitResult instanceof Response) {
      await refundVaultWriteQuota();
      return bodyLimitResult;
    }
    request = bodyLimitResult;
    const quiesceBlockedBeforeWrite = await restoreQuiesceBlocked();
    if (quiesceBlockedBeforeWrite) {
      await refundVaultWriteQuota();
      return quiesceBlockedBeforeWrite;
    }
    const authenticatedResponse = await handleAuthenticatedRoute(request, env, userId, currentUser, path, method, ctx);
    if (authenticatedResponse) return authenticatedResponse;

    await refundVaultWriteQuota();
    return errorResponse('Not found', 404);
  } catch (error) {
    if (error instanceof RestoreQuiesceWriteBlockedError) {
      const response = errorResponse(error.message, 503);
      response.headers.set('Retry-After', '60');
      return attachRotatedRecoveryCode(response, rotatedTracking);
    }
    if (error instanceof UserWriteConflictError) return attachRotatedRecoveryCode(errorResponse(error.message, 409), rotatedTracking);
    if (error instanceof Error && error.message.includes(INSTANCE_FILE_QUOTA_ERROR)) return attachRotatedRecoveryCode(errorResponse(INSTANCE_FILE_QUOTA_ERROR, 413), rotatedTracking);
    if (error instanceof Error && error.message.includes(STORAGE_QUOTA_ERROR)) return attachRotatedRecoveryCode(errorResponse(STORAGE_QUOTA_ERROR, 413), rotatedTracking);
    if (error instanceof Error && error.message.includes(VAULT_DATA_QUOTA_ERROR)) return attachRotatedRecoveryCode(errorResponse(VAULT_DATA_QUOTA_ERROR, 413), rotatedTracking);
    console.error('Request error:', error);
    if (error instanceof Error && error.name === 'AccountSecretConfigError') {
      return attachRotatedRecoveryCode(errorResponse(error.message, 500), rotatedTracking);
    }
    // Stale/reused D1 schema: name the missing column/table so the
    // operator can act instead of facing a generic 500 at login.
    if (error instanceof Error && /no such (column|table)/i.test(error.message)) {
      return attachRotatedRecoveryCode(
        errorResponse(`Database schema is outdated (${error.message}); redeploy so schema migration reruns`, 500),
        rotatedTracking
      );
    }
    return attachRotatedRecoveryCode(errorResponse('Internal server error', 500), rotatedTracking);
  }
}
