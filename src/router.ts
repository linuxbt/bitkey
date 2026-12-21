import { Env } from './types';
import { isSendEnabled } from '../shared/features';
import { AuthService } from './services/auth';
import { UserWriteConflictError } from './services/storage-user-repo';
import { RateLimitService, enforceInstanceDailyLimit, getClientIdentifier } from './services/ratelimit';
import { handleCors, errorResponse } from './utils/response';
import { LIMITS } from './config/limits';
import { isRestoreQuiesceActive } from './services/backup-import';
import { handleAuthenticatedRoute } from './router-authenticated';
import { handlePublicRoute } from './router-public';
import { INSTANCE_FILE_QUOTA_ERROR, STORAGE_QUOTA_ERROR } from './services/storage-quota';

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
    if (/^\/api\/ciphers\/[a-f0-9-]+\/attachment\/v2$/i.test(path)) return true;
    if (/^\/api\/ciphers\/[a-f0-9-]+\/attachment\/[a-f0-9-]+$/i.test(path)) return true;
  }

  return false;
}

const ACTING_DEVICE_HEADER = 'X-NodeWarden-Acting-Device-Id';

function isVaultWrite(path: string, method: string): boolean {
  if (method !== 'POST' && method !== 'PUT') return false;
  if (!/^\/api\/(ciphers|folders|sends)(\/|$)/i.test(path)) return false;
  // Cleanup stays available. Imports and file bodies have their own shared budgets.
  return path !== '/api/ciphers/import' && !/\/(delete|delete-permanent|share)$/i.test(path) && !isLargeUploadPath(path);
}

const BODY_LIMIT_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function isLargeUploadPath(path: string): boolean {
  return (
    /^\/api\/ciphers\/[a-f0-9-]+\/attachment\/[a-f0-9-]+$/i.test(path) ||
    /^\/api\/sends\/[a-f0-9-]+\/file\/[a-f0-9-]+$/i.test(path) ||
    path === '/api/admin/backup/import'
  );
}

async function enforceRequestBodyLimit(
  request: Request,
  path: string,
  method: string
): Promise<Request | Response> {
  if (!BODY_LIMIT_METHODS.has(method) || isLargeUploadPath(path) || !request.body) {
    return request;
  }

  const contentLengthRaw = request.headers.get('Content-Length');
  if (contentLengthRaw) {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > LIMITS.request.maxBodyBytes) {
      return errorResponse('Request body too large', 413);
    }
    if (Number.isFinite(contentLength) && contentLength >= 0) {
      return request;
    }
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > LIMITS.request.maxBodyBytes) {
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

export async function handleRequest(request: Request, env: Env): Promise<Response> {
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
  // mutating requests are refused with 503 instead of being silently
  // swallowed by the swap. Reads stay available; the restore endpoints
  // themselves are exempt.
  if (
    (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') &&
    (/^\/api\//i.test(path) || /^\/identity\//i.test(path)) &&
    path !== '/api/admin/backup/import' &&
    path !== '/api/admin/backup/remote/restore' &&
    await isRestoreQuiesceActive(env.DB)
  ) {
    const response = errorResponse('Instance restore in progress; retry shortly', 503);
    response.headers.set('Retry-After', '60');
    return response;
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
    const bodyLimitResult = await enforceRequestBodyLimit(request, path, method);
    if (bodyLimitResult instanceof Response) {
      return bodyLimitResult;
    }
    request = bodyLimitResult;

    const secretIssue = jwtSecretUnsafeReason(env);
    if (secretIssue && !canServeWithUnsafeJwtSecret(path, method)) {
      return errorResponse('Server configuration error: JWT_SECRET is not set or too weak', 500);
    }

    const publicResponse = await handlePublicRoute(request, env, path, method, enforcePublicRateLimit);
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

    {
      const rateLimit = new RateLimitService(env.DB);
      const importing = isImportRequest(request, path, method);
      const rateLimitCheck = await rateLimit.consumeBudget(
        `${userId}:${importing ? 'import' : 'api'}`,
        importing ? LIMITS.rateLimit.importRequestsPerMinute : LIMITS.rateLimit.apiRequestsPerMinute
      );
      if (!rateLimitCheck.allowed) {
        return new Response(
          JSON.stringify({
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
    }

    if (isVaultWrite(path, method)) {
      const denied = await enforceInstanceDailyLimit(env.DB, 'vaultWrites');
      if (denied) return denied;
    }
    const authenticatedResponse = await handleAuthenticatedRoute(request, env, userId, currentUser, path, method);
    if (authenticatedResponse) return authenticatedResponse;

    return errorResponse('Not found', 404);
  } catch (error) {
    if (error instanceof UserWriteConflictError) return errorResponse(error.message, 409);
    if (error instanceof Error && error.message.includes(INSTANCE_FILE_QUOTA_ERROR)) return errorResponse(INSTANCE_FILE_QUOTA_ERROR, 413);
    if (error instanceof Error && error.message.includes(STORAGE_QUOTA_ERROR)) return errorResponse(STORAGE_QUOTA_ERROR, 413);
    console.error('Request error:', error);
    return errorResponse('Internal server error', 500);
  }
}
