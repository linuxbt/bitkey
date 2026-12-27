import { DurableObject, waitUntil } from 'cloudflare:workers';
import type { Env } from '../types';
import { notifyMobilePush } from '../services/push-relay';
import { primaryConsistentDb } from '../services/primary-db';
import { hashNotificationStamp } from '../utils/notification-stamp';

const SIGNALR_RECORD_SEPARATOR = 0x1e;
const SIGNALR_HANDSHAKE_ACK = new Uint8Array([0x7b, 0x7d, SIGNALR_RECORD_SEPARATOR]);
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_UPDATE = 0;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_CREATE = 1;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_DELETE = 3;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHERS = 4;
const SIGNALR_UPDATE_TYPE_SYNC_VAULT = 5;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_CREATE = 7;
const SIGNALR_UPDATE_TYPE_SYNC_FOLDER_UPDATE = 8;
const SIGNALR_UPDATE_TYPE_SYNC_CIPHER_DELETE = 9;
const SIGNALR_UPDATE_TYPE_LOG_OUT = 11;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_CREATE = 12;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_UPDATE = 13;
const SIGNALR_UPDATE_TYPE_SYNC_SEND_DELETE = 14;
const SIGNALR_UPDATE_TYPE_BACKUP_RESTORE_PROGRESS = 102;
const WEBSOCKET_CONNECTION_TOKEN_PREFIX = 'ws-token:';
const WEBSOCKET_CONNECTION_TOKEN_TTL_MS = 60 * 1000;
// deep2280: storage keys hold only the ticket hash, never the bearer.
async function wsTokenKey(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return WEBSOCKET_CONNECTION_TOKEN_PREFIX + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
// A socket is bound to the security stamp (and device session stamp) that
// authenticated it. Logout notifications close sockets immediately, but a
// missed notification must not leave a revoked session receiving sync
// traffic forever: re-verify the binding against D1 on this cadence and
// force a reconnect (fresh negotiate + access-token check) at max lifetime,
// aligned with the 2h access-token TTL.
const WEBSOCKET_RECHECK_INTERVAL_MS = 5 * 60 * 1000;
const WEBSOCKET_MAX_LIFETIME_MS = 2 * 60 * 60 * 1000;
// deep2760: per-user caps, same magnitude for live sockets and for
// negotiated-but-unconsumed tickets (a negotiate loop must not grow
// DO storage without bound inside the ticket TTL).
const WEBSOCKET_MAX_SOCKETS = 32;
const WEBSOCKET_MAX_PENDING_TICKETS_PER_USER = 32;

type HubProtocol = 'json' | 'messagepack';
interface WsAttachment {
  userId: string | null;
  handshakeComplete: boolean;
  protocol: HubProtocol;
  deviceIdentifier: string | null;
  // Hashes only: the raw stamps never enter DO storage or internal URLs.
  securityStampHash: string | null;
  deviceSessionStampHash: string | null;
  connectedAt: number;
  lastCheckedAt: number;
}

interface WebSocketConnectionToken {
  userId: string;
  deviceIdentifier: string | null;
  securityStampHash: string;
  deviceSessionStampHash: string | null;
  expiresAt: number;
}


function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function encodeUtf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function decodeIncomingMessage(data: string | ArrayBuffer | ArrayBufferView): string {
  if (typeof data === 'string') return data;
  if (data instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(data));
  return new TextDecoder().decode(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
}

function encodeMsgPackInteger(value: number): Uint8Array {
  const normalized = Math.trunc(value);
  if (normalized >= 0 && normalized <= 0x7f) {
    return new Uint8Array([normalized]);
  }
  if (normalized >= 0 && normalized <= 0xff) {
    return new Uint8Array([0xcc, normalized]);
  }
  if (normalized >= 0 && normalized <= 0xffff) {
    return new Uint8Array([0xcd, normalized >> 8, normalized & 0xff]);
  }
  const safe = normalized >>> 0;
  return new Uint8Array([
    0xce,
    (safe >>> 24) & 0xff,
    (safe >>> 16) & 0xff,
    (safe >>> 8) & 0xff,
    safe & 0xff,
  ]);
}

function encodeMsgPackString(value: string): Uint8Array {
  const bytes = encodeUtf8(value);
  const len = bytes.length;
  if (len < 32) {
    return concatBytes([new Uint8Array([0xa0 | len]), bytes]);
  }
  if (len <= 0xff) {
    return concatBytes([new Uint8Array([0xd9, len]), bytes]);
  }
  if (len <= 0xffff) {
    return concatBytes([new Uint8Array([0xda, (len >> 8) & 0xff, len & 0xff]), bytes]);
  }
  // deep2880: str32 — a >64KiB string used to wrap the str16 length
  // header while emitting all bytes, corrupting the whole frame.
  return concatBytes([new Uint8Array([
    0xdb, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff,
  ]), bytes]);
}

function encodeMsgPackTimestamp(date: Date): Uint8Array {
  const seconds = BigInt(Math.floor(date.getTime() / 1000));
  const nanos = BigInt(date.getMilliseconds()) * 1000000n;
  const timestamp = (nanos << 34n) | seconds;
  const payload = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    payload[i] = Number((timestamp >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return concatBytes([new Uint8Array([0xc7, 0x08, 0xff]), payload]);
}

function encodeMsgPackArray(values: unknown[]): Uint8Array {
  const items = values.map(encodeMsgPack);
  const len = items.length;
  // deep4800: array32 — >64k entries wrapped the array16 header.
  const header =
    len < 16
      ? new Uint8Array([0x90 | len])
      : len <= 0xffff
        ? new Uint8Array([0xdc, (len >> 8) & 0xff, len & 0xff])
        : new Uint8Array([0xdd, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff]);
  return concatBytes([header, ...items]);
}

function encodeMsgPackMap(value: Record<string, unknown>): Uint8Array {
  const entries = Object.entries(value);
  const len = entries.length;
  const header =
    len < 16
      ? new Uint8Array([0x80 | len])
      : len <= 0xffff
        ? new Uint8Array([0xde, (len >> 8) & 0xff, len & 0xff])
        : new Uint8Array([0xdf, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff]);
  const chunks: Uint8Array[] = [header];
  for (const [key, entryValue] of entries) {
    chunks.push(encodeMsgPackString(key), encodeMsgPack(entryValue));
  }
  return concatBytes(chunks);
}

function encodeMsgPack(value: unknown): Uint8Array {
  if (value === null || value === undefined) return new Uint8Array([0xc0]);
  if (value instanceof Date) return encodeMsgPackTimestamp(value);
  if (typeof value === 'string') return encodeMsgPackString(value);
  if (typeof value === 'number') return encodeMsgPackInteger(value);
  if (typeof value === 'boolean') return new Uint8Array([value ? 0xc3 : 0xc2]);
  if (Array.isArray(value)) return encodeMsgPackArray(value);
  if (value instanceof Uint8Array) {
    const len = value.length;
    if (len <= 0xff) return concatBytes([new Uint8Array([0xc4, len]), value]);
    if (len <= 0xffff) return concatBytes([new Uint8Array([0xc5, (len >> 8) & 0xff, len & 0xff]), value]);
    return concatBytes([new Uint8Array([0xc6, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff]), value]);
  }
  return encodeMsgPackMap(value as Record<string, unknown>);
}

function frameSignalRBinary(payload: Uint8Array): Uint8Array {
  const len = payload.length;
  const prefix: number[] = [];
  let value = len;
  do {
    let current = value & 0x7f;
    value >>>= 7;
    if (value > 0) current |= 0x80;
    prefix.push(current);
  } while (value > 0);
  return concatBytes([new Uint8Array(prefix), payload]);
}

function buildSignalRJsonInvocation(
  updateType: number,
  payload: Record<string, unknown>,
  contextId: string | null,
  target: string = 'ReceiveMessage'
): string {
  return JSON.stringify({
    type: 1,
    target,
    arguments: [
        {
          ContextId: contextId,
          Type: updateType,
          Payload: payload,
        },
      ],
    }) + String.fromCharCode(SIGNALR_RECORD_SEPARATOR);
}

function buildSignalRMessagePackInvocation(
  updateType: number,
  messagePayload: Record<string, unknown>,
  contextId: string | null,
  target: string = 'ReceiveMessage'
): Uint8Array {
  // SignalR MessagePack hub protocol uses an array-based invocation shape:
  // [type, headers, invocationId, target, arguments, streamIds]
  const encodedPayload = encodeMsgPack([
    1,
    {},
    null,
    target,
    [
      {
        ContextId: contextId,
        Type: updateType,
        Payload: messagePayload,
      },
    ],
    [],
  ]);
  return frameSignalRBinary(encodedPayload);
}

export class NotificationsHub extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair(
        JSON.stringify({ type: 6 }) + String.fromCharCode(SIGNALR_RECORD_SEPARATOR),
        JSON.stringify({ type: 6 }) + String.fromCharCode(SIGNALR_RECORD_SEPARATOR)
      )
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/internal/ws-token' && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as {
        token?: string;
        userId?: string;
        deviceIdentifier?: string | null;
        securityStampHash?: string;
        deviceSessionStampHash?: string | null;
        expiresAt?: number;
      } | null;
      const token = String(body?.token || '').trim();
      const userId = String(body?.userId || '').trim();
      const securityStampHash = String(body?.securityStampHash || '').trim();
      const expiresAt = Number(body?.expiresAt || 0);
      if (!token || !userId || !securityStampHash || expiresAt <= Date.now() || expiresAt > Date.now() + WEBSOCKET_CONNECTION_TOKEN_TTL_MS) {
        return new Response('Invalid websocket connection token', { status: 400 });
      }
      const ticketKey = await wsTokenKey(token);
      // deep2760: cap unconsumed tickets per user; evict the oldest
      // (earliest expiry = earliest issued, fixed TTL) to make room.
      // Normal reconnects hold 1-2 tickets and never hit this.
      await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.list<WebSocketConnectionToken>({
          prefix: WEBSOCKET_CONNECTION_TOKEN_PREFIX,
        });
        const nowMs = Date.now();
        const mine = [...existing.entries()]
          .filter(([key, ticket]) => key !== ticketKey && ticket.userId === userId && ticket.expiresAt > nowMs)
          .sort((a, b) => a[1].expiresAt - b[1].expiresAt);
        const excess = mine.length - (WEBSOCKET_MAX_PENDING_TICKETS_PER_USER - 1);
        if (excess > 0) await txn.delete(mine.slice(0, excess).map(([key]) => key));
        await txn.put(ticketKey, {
          userId,
          deviceIdentifier: String(body?.deviceIdentifier || '').trim() || null,
          securityStampHash,
          deviceSessionStampHash: String(body?.deviceSessionStampHash || '').trim() || null,
          expiresAt,
        } satisfies WebSocketConnectionToken);
      });
      await this.scheduleAlarm();
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/internal/ws-token/consume' && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as { token?: string } | null;
      const token = String(body?.token || '').trim();
      if (!token) return new Response('Invalid websocket connection token', { status: 400 });

      // Delete inside a transaction so a connection ticket cannot win two concurrent upgrades.
      const connection = await this.ctx.storage.transaction(async (txn) => {
        const key = await wsTokenKey(token);
        const stored = await txn.get<WebSocketConnectionToken>(key);
        if (stored) await txn.delete(key);
        return stored || null;
      });
      if (!connection || connection.expiresAt <= Date.now()) {
        return new Response('Unauthorized', { status: 401 });
      }
      return new Response(JSON.stringify(connection), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.pathname === '/internal/notify' && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as {
        revisionDate?: string;
        userId?: string;
        contextId?: string | null;
        updateType?: number;
        targetDeviceIdentifier?: string | null;
        payload?: Record<string, unknown> | null;
      } | null;
      const revisionDate = String(body?.revisionDate || '').trim() || new Date().toISOString();
      const userId = String(request.headers.get('X-NodeWarden-UserId') || body?.userId || '').trim();
      const contextId = String(body?.contextId || '').trim() || null;
      const rawUpdateType = body?.updateType;
      const parsedUpdateType = typeof rawUpdateType === 'number' ? rawUpdateType : Number(rawUpdateType);
      const updateType = Number.isFinite(parsedUpdateType) ? parsedUpdateType : SIGNALR_UPDATE_TYPE_SYNC_VAULT;
      const targetDeviceIdentifier = String(body?.targetDeviceIdentifier || '').trim() || null;
      const payload = body?.payload && typeof body.payload === 'object'
        ? body.payload
        : {
          UserId: userId,
          Date: revisionDate,
        };
      this.broadcastMessage(updateType, payload, contextId, targetDeviceIdentifier);
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/internal/online' && request.method === 'GET') {
      return new Response(JSON.stringify({ deviceIdentifiers: this.getOnlineDeviceIdentifiers() }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    }

    if (url.pathname !== '/notifications/hub') {
      return new Response('Not found', { status: 404 });
    }

    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected websocket', { status: 426 });
    }

    const requestUserId = String(url.searchParams.get('nw_uid') || '').trim();
    const requestDeviceIdentifier = String(url.searchParams.get('nw_did') || '').trim() || null;
    const requestSecurityStampHash = String(url.searchParams.get('nw_sstamp') || '').trim();
    const requestDeviceSessionStampHash = String(url.searchParams.get('nw_dstamp') || '').trim() || null;
    if (!requestUserId) {
      return new Response('Unauthorized', { status: 401 });
    }
    if (this.ctx.getWebSockets().length >= WEBSOCKET_MAX_SOCKETS) {
      return new Response('Too many notification connections', {
        status: 429,
        // deep55440 J3: conservative Retry-After — a slot frees when
        // a socket closes or hits its recheck/lifetime, and clients
        // must not hot-loop negotiate against a full hub.
        headers: { 'Retry-After': '60' },
      });
    }
    if (!requestSecurityStampHash) {
      return new Response('Unauthorized', { status: 401 });
    }
    // Re-verify the binding at accept time, not just at negotiate: a ticket
    // issued before a revocation must not open a socket after it.
    if (!await this.isStampBindingCurrent(requestUserId, requestSecurityStampHash, requestDeviceIdentifier, requestDeviceSessionStampHash)) {
      return new Response('Unauthorized', { status: 401 });
    }
    // deep2640: re-check the cap after the D1 await — concurrent
    // upgrades all passed the first check before any accepted.
    // No await between here and acceptWebSocket, so this is atomic
    // within the DO.
    if (this.ctx.getWebSockets().length >= WEBSOCKET_MAX_SOCKETS) {
      return new Response('Too many notification connections', {
        status: 429,
        // deep55440 J3: conservative Retry-After — a slot frees when
        // a socket closes or hits its recheck/lifetime, and clients
        // must not hot-loop negotiate against a full hub.
        headers: { 'Retry-After': '60' },
      });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const tags: string[] = [];
    if (requestDeviceIdentifier) {
      tags.push(`device:${requestDeviceIdentifier}`);
    }
    this.ctx.acceptWebSocket(server, tags);

    const now = Date.now();
    server.serializeAttachment({
      userId: requestUserId,
      handshakeComplete: false,
      protocol: 'messagepack',
      deviceIdentifier: requestDeviceIdentifier,
      securityStampHash: requestSecurityStampHash,
      deviceSessionStampHash: requestDeviceSessionStampHash,
      connectedAt: now,
      lastCheckedAt: now,
    } satisfies WsAttachment);
    await this.scheduleAlarm();

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const tokens = await this.ctx.storage.list<WebSocketConnectionToken>({
      prefix: WEBSOCKET_CONNECTION_TOKEN_PREFIX,
    });
    const expiredKeys: string[] = [];
    for (const [key, token] of tokens) {
      if (token.expiresAt <= now) expiredKeys.push(key);
    }
    // Negotiated tickets that never reach an upgrade must not remain in DO storage indefinitely.
    if (expiredKeys.length > 0) await this.ctx.storage.delete(expiredKeys);

    await this.recheckSockets(now);
    await this.scheduleAlarm();
  }

  // True only while the account is active and still carries the exact
  // security stamp (and device session stamp, when bound) the socket
  // authenticated with. Any doubt — missing row, banned, deleted device,
  // D1 error — fails closed.
  private async isStampBindingCurrent(
    userId: string,
    securityStampHash: string,
    deviceIdentifier: string | null,
    deviceSessionStampHash: string | null
  ): Promise<boolean> {
    try {
      // deep49440 G4: revocation reads anchor to the primary — a
      // lagging replica kept a revoked/banned session's socket
      // receiving sync traffic until replication caught up.
      const db = primaryConsistentDb(this.env.DB);
      const user = await db
        .prepare('SELECT security_stamp, status FROM users WHERE id = ?')
        .bind(userId)
        .first<{ security_stamp: string; status: string }>();
      if (!user || user.status !== 'active') return false;
      if (await hashNotificationStamp(user.security_stamp) !== securityStampHash) return false;
      if (deviceIdentifier) {
        if (!deviceSessionStampHash) return false;
        const device = await db
          .prepare('SELECT session_stamp, banned FROM devices WHERE user_id = ? AND device_identifier = ?')
          .bind(userId, deviceIdentifier)
          .first<{ session_stamp: string | null; banned: number }>();
        if (!device || device.banned || !device.session_stamp) return false;
        if (await hashNotificationStamp(device.session_stamp) !== deviceSessionStampHash) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  private async recheckSockets(now: number): Promise<void> {
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WsAttachment | null;
      // Sockets accepted before stamp binding existed have no binding to
      // verify; close them and let the client renegotiate.
      const expired = !attachment?.userId || !attachment.securityStampHash
        || !Number.isFinite(attachment.connectedAt)
        || now - attachment.connectedAt >= WEBSOCKET_MAX_LIFETIME_MS;
      const current = !expired && await this.isStampBindingCurrent(
        attachment.userId as string,
        attachment.securityStampHash as string,
        attachment.deviceIdentifier,
        attachment.deviceSessionStampHash
      );
      if (!current) {
        try { ws.close(1008, 'Session revoked'); } catch { /* socket already closed */ }
        continue;
      }
      attachment.lastCheckedAt = now;
      try { ws.serializeAttachment(attachment); } catch { /* socket already closed */ }
    }
  }

  // One alarm serves both ticket cleanup and socket rechecks: wake at the
  // earliest pending ticket expiry, socket recheck, or socket max lifetime.
  private async scheduleAlarm(): Promise<void> {
    const now = Date.now();
    let next: number | null = null;
    const consider = (at: number) => {
      if (Number.isFinite(at) && (next === null || at < next)) next = at;
    };
    const tokens = await this.ctx.storage.list<WebSocketConnectionToken>({
      prefix: WEBSOCKET_CONNECTION_TOKEN_PREFIX,
    });
    for (const token of tokens.values()) consider(token.expiresAt);
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WsAttachment | null;
      if (!attachment || !Number.isFinite(attachment.connectedAt)) {
        consider(now + WEBSOCKET_RECHECK_INTERVAL_MS);
        continue;
      }
      consider(attachment.connectedAt + WEBSOCKET_MAX_LIFETIME_MS);
      consider((attachment.lastCheckedAt || attachment.connectedAt) + WEBSOCKET_RECHECK_INTERVAL_MS);
    }
    // deep3840: never deleteAlarm. Concurrent scheduleAlarm calls
    // interleave at the storage awaits above, so a caller that saw
    // nothing pending could delete an alarm another caller had
    // just set for a live socket/ticket, silently losing rechecks
    // and ticket cleanup. With nothing pending, arm a 5-minute
    // fallback instead: the wake-up finds nothing, re-arms, and a
    // racing setAlarm for real work simply overwrites it.
    await this.ctx.storage.setAlarm(next === null ? now + 5 * 60_000 : Math.max(next, now + 1000));
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer | ArrayBufferView): Promise<void> {
    const size = typeof message === 'string' ? new TextEncoder().encode(message).byteLength : message.byteLength;
    if (size > 64 * 1024) {
      ws.close(1009, 'Notification message too large');
      return;
    }
    const attachment = ws.deserializeAttachment() as WsAttachment | null;
    if (!attachment) return;
    if (!attachment.securityStampHash || !Number.isFinite(attachment.connectedAt)
      || Date.now() - attachment.connectedAt >= WEBSOCKET_MAX_LIFETIME_MS) {
      ws.close(1008, 'Session revoked');
      return;
    }

    if (!attachment.handshakeComplete) {
      const text = decodeIncomingMessage(message);
      const frames = text.split(String.fromCharCode(SIGNALR_RECORD_SEPARATOR)).filter(Boolean);
      for (const frame of frames) {
        try {
          const handshake = JSON.parse(frame) as { protocol?: string };
          // deep2760: only a recognized SignalR protocol completes
          // the handshake; any other frame keeps waiting instead of
          // silently defaulting to messagepack.
          if (handshake.protocol !== 'json' && handshake.protocol !== 'messagepack') continue;
          attachment.protocol = handshake.protocol;
          attachment.handshakeComplete = true;
          ws.serializeAttachment(attachment);
          ws.send(SIGNALR_HANDSHAKE_ACK);
          return;
        } catch {
          // Ignore malformed pre-handshake payloads.
        }
      }
      return;
    }

    if (typeof message !== 'string') {
      try {
        ws.send(message);
      } catch {
        // ignore send errors on echo
      }
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void> {
    void ws;
    void code;
    void reason;
    void wasClean;
  }

  async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    void ws;
    void error;
  }

  private getOnlineDeviceIdentifiers(): string[] {
    const out = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WsAttachment | null;
      if (!attachment?.handshakeComplete || !attachment.deviceIdentifier) continue;
      if (!attachment.securityStampHash || !Number.isFinite(attachment.connectedAt)
        || Date.now() - attachment.connectedAt >= WEBSOCKET_MAX_LIFETIME_MS) continue;
      out.add(attachment.deviceIdentifier);
    }
    return Array.from(out);
  }

  private broadcastMessage(
    updateType: number,
    payload: Record<string, unknown>,
    contextId: string | null,
    targetDeviceIdentifier: string | null
  ): void {
    const sockets = targetDeviceIdentifier
      ? this.ctx.getWebSockets(`device:${targetDeviceIdentifier}`)
      : this.ctx.getWebSockets();

    if (sockets.length === 0) return;

    for (const ws of sockets) {
      const attachment = ws.deserializeAttachment() as WsAttachment | null;
      // Pre-binding or over-lifetime sockets get no further sync traffic;
      // closing here also bounds sockets that survived a deploy with no
      // alarm scheduled.
      if (attachment && (!attachment.securityStampHash || !Number.isFinite(attachment.connectedAt)
        || Date.now() - attachment.connectedAt >= WEBSOCKET_MAX_LIFETIME_MS)) {
        try { ws.close(1008, 'Session revoked'); } catch { /* socket already closed */ }
        continue;
      }
      if (!attachment?.handshakeComplete) {
        if (updateType === SIGNALR_UPDATE_TYPE_LOG_OUT) {
          try { ws.close(1008, 'Session revoked'); } catch { /* socket already closed */ }
        }
        continue;
      }
      try {
        if (attachment.protocol === 'json') {
          ws.send(buildSignalRJsonInvocation(updateType, payload, contextId));
        } else {
          ws.send(buildSignalRMessagePackInvocation(updateType, payload, contextId));
        }
      } catch {
        try {
          ws.close(1011, 'Notification send failed');
        } catch {
          // ignore close races
        }
      }
      if (updateType === SIGNALR_UPDATE_TYPE_LOG_OUT) {
        try { ws.close(1008, 'Session revoked'); } catch { /* socket already closed */ }
      }
    }
  }

}

export function notifyUserVaultSync(
  env: Env,
  userId: string,
  revisionDate: string,
  contextId?: string | null
): void {
  waitUntil(notifyUserUpdate(env, userId, SIGNALR_UPDATE_TYPE_SYNC_VAULT, revisionDate, contextId ?? null, null));
}

export function notifyUserCiphersSync(
  env: Env,
  userId: string,
  revisionDate: string,
  contextId?: string | null
): void {
  waitUntil(notifyUserUpdate(env, userId, SIGNALR_UPDATE_TYPE_SYNC_CIPHERS, revisionDate, contextId ?? null, null));
}

export function notifyUserCipherCreate(
  env: Env,
  payload: {
    userId: string;
    cipherId: string;
    revisionDate: string;
    organizationId?: string | null;
    collectionIds?: string[] | null;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_CIPHER_CREATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.cipherId,
      OrganizationId: payload.organizationId ?? null,
      CollectionIds: Array.isArray(payload.collectionIds) ? payload.collectionIds : null,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserCipherUpdate(
  env: Env,
  payload: {
    userId: string;
    cipherId: string;
    revisionDate: string;
    organizationId?: string | null;
    collectionIds?: string[] | null;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_CIPHER_UPDATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.cipherId,
      OrganizationId: payload.organizationId ?? null,
      CollectionIds: Array.isArray(payload.collectionIds) ? payload.collectionIds : null,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserCipherDelete(
  env: Env,
  payload: {
    userId: string;
    cipherId: string;
    revisionDate: string;
    organizationId?: string | null;
    collectionIds?: string[] | null;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_CIPHER_DELETE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.cipherId,
      OrganizationId: payload.organizationId ?? null,
      CollectionIds: Array.isArray(payload.collectionIds) ? payload.collectionIds : null,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserFolderCreate(
  env: Env,
  payload: {
    userId: string;
    folderId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_FOLDER_CREATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.folderId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserFolderUpdate(
  env: Env,
  payload: {
    userId: string;
    folderId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_FOLDER_UPDATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.folderId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserFolderDelete(
  env: Env,
  payload: {
    userId: string;
    folderId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_FOLDER_DELETE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.folderId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserSendCreate(
  env: Env,
  payload: {
    userId: string;
    sendId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_SEND_CREATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.sendId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserSendUpdate(
  env: Env,
  payload: {
    userId: string;
    sendId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_SEND_UPDATE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.sendId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserSendDelete(
  env: Env,
  payload: {
    userId: string;
    sendId: string;
    revisionDate: string;
    contextId?: string | null;
  }
): void {
  waitUntil(notifyUserUpdate(
    env,
    payload.userId,
    SIGNALR_UPDATE_TYPE_SYNC_SEND_DELETE,
    payload.revisionDate,
    payload.contextId ?? null,
    null,
    {
      UserId: payload.userId,
      Id: payload.sendId,
      RevisionDate: payload.revisionDate,
    }
  ));
}

export function notifyUserLogout(
  env: Env,
  userId: string,
  targetDeviceIdentifier?: string | null
): void {
  waitUntil(notifyUserUpdate(env, userId, SIGNALR_UPDATE_TYPE_LOG_OUT, new Date().toISOString(), null, targetDeviceIdentifier ?? null));
}

export async function getOnlineUserDevices(env: Env, userId: string): Promise<string[]> {
  try {
    const id = env.NOTIFICATIONS_HUB.idFromName(userId);
    const stub = env.NOTIFICATIONS_HUB.get(id);
    const response = await stub.fetch('https://notifications/internal/online');
    if (!response.ok) return [];
    const body = (await response.json().catch(() => null)) as { deviceIdentifiers?: string[] } | null;
    return Array.isArray(body?.deviceIdentifiers) ? body.deviceIdentifiers.filter((value) => !!String(value || '').trim()) : [];
  } catch {
    return [];
  }
}

async function notifyUserUpdate(
  env: Env,
  userId: string,
  updateType: number,
  revisionDate: string,
  contextId: string | null,
  targetDeviceIdentifier: string | null,
  payloadOverride?: Record<string, unknown> | null
): Promise<void> {
  try {
    const id = env.NOTIFICATIONS_HUB.idFromName(userId);
    const stub = env.NOTIFICATIONS_HUB.get(id);
    await stub.fetch('https://notifications/internal/notify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-NodeWarden-UserId': userId,
      },
      body: JSON.stringify({
        revisionDate,
        contextId: contextId || null,
        updateType,
        targetDeviceIdentifier: targetDeviceIdentifier || null,
        payload: payloadOverride || {
          UserId: userId,
          Date: revisionDate,
        },
      }),
    });
    // deep2520: a device-targeted update (targeted logout) must not
    // fan out over mobile push — the relay addresses the whole
    // account, so every phone got logged out, not just the target.
    // The targeted device still gets the SignalR message above;
    // mobile push has no per-device addressing here, so skip it.
    // deep2640: entity-level updates always ride alongside a
    // SyncVault/SyncCiphers notification, which already pushes.
    // Pushing for both doubles relay traffic (public Send access
    // and bulk purges amplified this to 100+ pushes per action).
    const entityUpdate = [
      SIGNALR_UPDATE_TYPE_SYNC_CIPHER_UPDATE,
      SIGNALR_UPDATE_TYPE_SYNC_CIPHER_CREATE,
      SIGNALR_UPDATE_TYPE_SYNC_FOLDER_DELETE,
      SIGNALR_UPDATE_TYPE_SYNC_FOLDER_CREATE,
      SIGNALR_UPDATE_TYPE_SYNC_FOLDER_UPDATE,
      SIGNALR_UPDATE_TYPE_SYNC_CIPHER_DELETE,
      SIGNALR_UPDATE_TYPE_SYNC_SEND_CREATE,
      SIGNALR_UPDATE_TYPE_SYNC_SEND_UPDATE,
      SIGNALR_UPDATE_TYPE_SYNC_SEND_DELETE,
    ].includes(updateType);
    if (!targetDeviceIdentifier && !entityUpdate) {
      await notifyMobilePush(env, {
        userId,
        updateType,
        revisionDate,
        contextId,
        targetDeviceIdentifier,
        payload: payloadOverride || {
          UserId: userId,
          Date: revisionDate,
        },
      });
    }
  } catch (error) {
    console.error('Failed to broadcast realtime notification:', error);
  }
}

export async function notifyUserBackupProgress(
  env: Env,
  userId: string,
  progress: {
    operation: 'backup-restore' | 'backup-export' | 'backup-remote-run';
    source?: 'local' | 'remote';
    step: string;
    fileName: string;
    stageTitle?: string;
    stageDetail?: string;
    replaceExisting?: boolean;
    done?: boolean;
    ok?: boolean;
    error?: string | null;
    timestamp?: string;
  },
  targetDeviceIdentifier?: string | null
): Promise<void> {
  const revisionDate = progress.timestamp || new Date().toISOString();
  try {
    const id = env.NOTIFICATIONS_HUB.idFromName(userId);
    const stub = env.NOTIFICATIONS_HUB.get(id);
    await stub.fetch('https://notifications/internal/notify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-NodeWarden-UserId': userId,
      },
      body: JSON.stringify({
        revisionDate,
        contextId: null,
        updateType: SIGNALR_UPDATE_TYPE_BACKUP_RESTORE_PROGRESS,
        targetDeviceIdentifier: targetDeviceIdentifier || null,
        payload: {
          UserId: userId,
          Date: revisionDate,
          ...progress,
        },
      }),
    });
  } catch (error) {
    console.error('Failed to broadcast backup progress:', error);
  }
}

export async function notifyUserBackupRestoreProgress(
  env: Env,
  userId: string,
  progress: {
    operation: 'backup-restore';
    source: 'local' | 'remote';
    step: string;
    fileName: string;
    stageTitle?: string;
    stageDetail?: string;
    replaceExisting?: boolean;
    done?: boolean;
    ok?: boolean;
    error?: string | null;
    timestamp?: string;
  },
  targetDeviceIdentifier?: string | null
): Promise<void> {
  return notifyUserBackupProgress(env, userId, progress, targetDeviceIdentifier);
}
