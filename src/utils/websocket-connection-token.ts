import { generateUUID } from './uuid';
import { isCanonicalBase64UrlSegment } from './canonical-base64';

const WEBSOCKET_NOTIFICATION_SCOPE = 'notifications.websocket';

export interface WebSocketConnectionTokenClaims {
  userId: string;
  expiresAt: number;
  nonce: string;
  scope: typeof WEBSOCKET_NOTIFICATION_SCOPE;
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

function base64UrlEncode(data: Uint8Array): string {
  return stripTrailingEquals(btoa(String.fromCharCode(...data))
    .replace(/\+/g, '-')
    .replace(/\//g, '_'));
}

function base64UrlDecode(value: string): Uint8Array {
  let normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  while (normalized.length % 4) normalized += '=';
  const binary = atob(normalized);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function getSigningKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(secret || '').trim()),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function createWebSocketConnectionToken(
  userId: string,
  expiresAt: number,
  secret: string
): Promise<string> {
  const claims: WebSocketConnectionTokenClaims = {
    userId,
    expiresAt,
    nonce: generateUUID(),
    scope: WEBSOCKET_NOTIFICATION_SCOPE,
  };
  const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  const signature = await crypto.subtle.sign(
    'HMAC',
    await getSigningKey(secret),
    new TextEncoder().encode(`bitkey:websocket-connection-token:v1:${payload}`)
  );
  return `${payload}.${base64UrlEncode(new Uint8Array(signature))}`;
}

export async function verifyWebSocketConnectionToken(
  token: string,
  secret: string
): Promise<WebSocketConnectionTokenClaims | null> {
  try {
    if (!token || token.length > 1024) return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [payload, encodedSignature] = parts;
    // deep55440 H3: canonical unpadded base64url in both segments,
    // and the HMAC-SHA256 signature is exactly 43 chars (32 bytes);
    // padded/standard-alphabet/nonzero-trailing-bit spellings of the
    // same signed bytes are refused, not normalized.
    if (encodedSignature.length !== 43
      || !isCanonicalBase64UrlSegment(payload)
      || !isCanonicalBase64UrlSegment(encodedSignature)) return null;
    const valid = await crypto.subtle.verify(
      'HMAC',
      await getSigningKey(secret),
      base64UrlDecode(encodedSignature),
      new TextEncoder().encode(`bitkey:websocket-connection-token:v1:${payload}`)
    );
    if (!valid) return null;

    const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(payload))) as Partial<WebSocketConnectionTokenClaims>;
    if (
      !claims || typeof claims !== 'object' || Array.isArray(claims)
      || Object.keys(claims).sort().join(',') !== 'expiresAt,nonce,scope,userId'
      || claims.scope !== WEBSOCKET_NOTIFICATION_SCOPE
      || typeof claims.userId !== 'string' || !claims.userId.trim()
      || typeof claims.nonce !== 'string' || !claims.nonce.trim()
      || !Number.isFinite(claims.expiresAt)
      || Number(claims.expiresAt) <= Date.now()
    ) {
      return null;
    }
    return claims as WebSocketConnectionTokenClaims;
  } catch {
    return null;
  }
}
