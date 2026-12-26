import { AuthService } from '../services/auth';
import type { Env, JWTPayload } from '../types';
import { errorResponse, jsonResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import {
  createWebSocketConnectionToken,
  verifyWebSocketConnectionToken,
} from '../utils/websocket-connection-token';
import { hashNotificationStamp } from '../utils/notification-stamp';

const WEBSOCKET_CONNECTION_TOKEN_TTL_MS = 60 * 1000;

function extractAccessToken(request: Request): string | null {
  const authHeader = String(request.headers.get('Authorization') || '').trim();
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || null;
}

// The Durable Object trusts the nw_* routing parameters, so client-supplied
// copies must never be forwarded. Only the values derived from verified
// credentials are added back by the callers below.
// deep2640: also strip credential params (ticket id, access_token)
  // — the DO never reads them and URLs get retained in logs/history.
const INTERNAL_HUB_PARAMS = ['nw_uid', 'nw_did', 'nw_sstamp', 'nw_dstamp', 'nw_auth_request_id', 'id', 'access_token'];

function buildForwardedHubUrl(request: Request): URL {
  const forwardedUrl = new URL(request.url);
  for (const name of INTERNAL_HUB_PARAMS) {
    forwardedUrl.searchParams.delete(name);
  }
  return forwardedUrl;
}

async function authenticateAccessToken(request: Request, env: Env): Promise<JWTPayload | null> {
  const accessToken = extractAccessToken(request);
  if (!accessToken) return null;

  const auth = new AuthService(env);
  return auth.verifyAccessToken(`Bearer ${accessToken}`);
}

async function issueWebSocketConnectionToken(payload: JWTPayload, env: Env): Promise<string> {
  const expiresAt = Date.now() + WEBSOCKET_CONNECTION_TOKEN_TTL_MS;
  const token = await createWebSocketConnectionToken(payload.sub, expiresAt, env.JWT_SECRET);
  const id = env.NOTIFICATIONS_HUB.idFromName(payload.sub);
  const stub = env.NOTIFICATIONS_HUB.get(id);
  const response = await stub.fetch('https://notifications/internal/ws-token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      token,
      userId: payload.sub,
      deviceIdentifier: payload.did || null,
      // Bind the ticket to the session that negotiated it; the hub
      // re-verifies these hashes against D1 at upgrade and periodically.
      securityStampHash: await hashNotificationStamp(payload.sstamp),
      deviceSessionStampHash: payload.dstamp ? await hashNotificationStamp(payload.dstamp) : null,
      expiresAt,
    }),
  });
  if (!response.ok) throw new Error('Failed to issue websocket connection token');
  return token;
}

async function consumeWebSocketConnectionToken(request: Request, env: Env): Promise<JWTPayload | null> {
  const token = String(new URL(request.url).searchParams.get('id') || '').trim();
  const claims = await verifyWebSocketConnectionToken(token, env.JWT_SECRET);
  if (!claims) return null;

  // Verify the signed routing claim before selecting a Durable Object. Otherwise an
  // attacker could activate arbitrary object names with forged token prefixes.
  const id = env.NOTIFICATIONS_HUB.idFromName(claims.userId);
  const stub = env.NOTIFICATIONS_HUB.get(id);
  const response = await stub.fetch('https://notifications/internal/ws-token/consume', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  });
  if (!response.ok) return null;

  const connection = (await response.json().catch(() => null)) as {
    userId?: string;
    deviceIdentifier?: string | null;
    securityStampHash?: string;
    deviceSessionStampHash?: string | null;
  } | null;
  if (connection?.userId !== claims.userId) return null;
  const securityStampHash = String(connection.securityStampHash || '').trim();
  if (!securityStampHash) return null;

  return {
    sub: claims.userId,
    did: String(connection.deviceIdentifier || '').trim() || undefined,
    // Hashes, not raw stamps; forwarded to the hub as nw_sstamp/nw_dstamp.
    sstamp: securityStampHash,
    dstamp: String(connection.deviceSessionStampHash || '').trim() || undefined,
  } as JWTPayload;
}

// Returns a payload whose sstamp/dstamp are stamp hashes on both paths:
// the ticket record stores hashes, and the Authorization path hashes the
// verified JWT claims here so raw stamps never reach the hub.
async function authenticateNotificationsHub(request: Request, env: Env): Promise<JWTPayload | null> {
  // Never accept an access JWT from the URL: URLs are routinely retained by logs,
  // browser history, proxies, monitoring, and error tracking systems.
  if (!request.headers.has('Authorization')) {
    return consumeWebSocketConnectionToken(request, env);
  }
  const payload = await authenticateAccessToken(request, env);
  if (!payload?.sub || !payload.sstamp) return null;
  return {
    ...payload,
    sstamp: await hashNotificationStamp(payload.sstamp),
    dstamp: payload.dstamp ? await hashNotificationStamp(payload.dstamp) : undefined,
  };
}

export async function handleNotificationsNegotiate(request: Request, env: Env): Promise<Response> {
  const payload = await authenticateAccessToken(request, env);
  if (!payload?.sub) return errorResponse('Unauthorized', 401);

  const connectionToken = await issueWebSocketConnectionToken(payload, env);
  return jsonResponse(
    {
      connectionId: generateUUID(),
      connectionToken,
      negotiateVersion: 1,
      availableTransports: [
        {
          transport: 'WebSockets',
          transferFormats: ['Text', 'Binary'],
        },
      ],
    },
    200,
    { 'Cache-Control': 'no-store' }
  );
}

export async function handleNotificationsHub(request: Request, env: Env): Promise<Response> {
  if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
    return errorResponse('Expected websocket', 426);
  }
  const payload = await authenticateNotificationsHub(request, env);
  if (!payload?.sub || !payload.sstamp) return errorResponse('Unauthorized', 401);

  const userId = payload.sub;
  const id = env.NOTIFICATIONS_HUB.idFromName(userId);
  const stub = env.NOTIFICATIONS_HUB.get(id);
  const forwardedUrl = buildForwardedHubUrl(request);
  forwardedUrl.searchParams.set('nw_uid', userId);
  forwardedUrl.searchParams.set('nw_sstamp', payload.sstamp);
  if (payload.did) {
    forwardedUrl.searchParams.set('nw_did', payload.did);
    if (payload.dstamp) {
      forwardedUrl.searchParams.set('nw_dstamp', payload.dstamp);
    }
  }
  // deep31440: credentials never enter the Durable Object — the
  // hub trusts only the nw_* routing params derived above, so
  // Authorization/Cookie are stripped from the forwarded upgrade.
  const forwardedHeaders = new Headers(request.headers);
  forwardedHeaders.delete('Authorization');
  forwardedHeaders.delete('Cookie');
  forwardedHeaders.delete('Proxy-Authorization');
  return stub.fetch(new Request(forwardedUrl.toString(), {
    method: request.method,
    headers: forwardedHeaders,
  }));
}

