import type { RefreshTokenRecord } from '../types';

type RefreshTokenKeyFn = (token: string) => Promise<string>;
type CleanupExpiredFn = (nowMs: number) => Promise<void>;

export async function saveRefreshToken(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  maybeCleanupExpiredRefreshTokens: CleanupExpiredFn,
  token: string,
  userId: string,
  expiresAtMs: number,
  deviceIdentifier?: string | null,
  deviceSessionStamp?: string | null,
  securityStamp?: string | null,
  clientType?: string | null,
  absoluteExpiresAtMs?: number | null
): Promise<void> {
  await maybeCleanupExpiredRefreshTokens(Date.now());
  const tokenKey = await refreshTokenKey(token);
  await buildSaveRefreshTokenStatement(
    db, tokenKey, userId, expiresAtMs, deviceIdentifier, deviceSessionStamp,
    securityStamp, clientType, absoluteExpiresAtMs
  ).run();
}

// Statement form so login can ride the refresh-token insert in its
// final D1 batch instead of paying a separate round trip.
export function buildSaveRefreshTokenStatement(
  db: D1Database,
  tokenKey: string,
  userId: string,
  expiresAtMs: number,
  deviceIdentifier?: string | null,
  deviceSessionStamp?: string | null,
  securityStamp?: string | null,
  clientType?: string | null,
  absoluteExpiresAtMs?: number | null
): D1PreparedStatement {
  const now = Date.now();
  return db
    .prepare(
      'INSERT INTO refresh_tokens(token, user_id, expires_at, device_identifier, device_session_stamp, security_stamp, created_at, last_used_at, absolute_expires_at, client_type) ' +
        'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
        'ON CONFLICT(token) DO UPDATE SET user_id=excluded.user_id, expires_at=excluded.expires_at, device_identifier=excluded.device_identifier, ' +
        'device_session_stamp=excluded.device_session_stamp, security_stamp=excluded.security_stamp, last_used_at=excluded.last_used_at, ' +
        'absolute_expires_at=excluded.absolute_expires_at, client_type=excluded.client_type'
    )
    .bind(
      tokenKey,
      userId,
      expiresAtMs,
      deviceIdentifier ?? null,
      deviceSessionStamp ?? null,
      securityStamp ?? null,
      now,
      now,
      absoluteExpiresAtMs ?? null,
      clientType ?? null
    );
}

export async function getRefreshTokenRecord(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  maybeCleanupExpiredRefreshTokens: CleanupExpiredFn,
  deleteRefreshTokenRecord: (token: string) => Promise<void>,
  token: string
): Promise<RefreshTokenRecord | null> {
  const now = Date.now();
  await maybeCleanupExpiredRefreshTokens(now);
  const tokenKey = await refreshTokenKey(token);

  const row = await db
    .prepare(
      'SELECT user_id, expires_at, device_identifier, device_session_stamp, security_stamp, created_at, last_used_at, absolute_expires_at, client_type ' +
        'FROM refresh_tokens WHERE token = ?'
    )
    .bind(tokenKey)
    .first<{
      user_id: string;
      expires_at: number;
      device_identifier: string | null;
      device_session_stamp: string | null;
      security_stamp: string | null;
      created_at: number | null;
      last_used_at: number | null;
      absolute_expires_at: number | null;
      client_type: string | null;
    }>();

  if (!row) return null;
  if (!row.expires_at || row.expires_at < now || !row.absolute_expires_at || row.absolute_expires_at < now) {
    await deleteRefreshTokenRecord(token);
    return null;
  }
  return {
    userId: row.user_id,
    expiresAt: row.expires_at,
    deviceIdentifier: row.device_identifier ?? null,
    deviceSessionStamp: row.device_session_stamp ?? null,
    securityStamp: row.security_stamp ?? null,
    createdAt: row.created_at ?? null,
    lastUsedAt: row.last_used_at ?? null,
    absoluteExpiresAt: row.absolute_expires_at ?? null,
    clientType: row.client_type ?? null,
  };
}

export async function rotateRefreshToken(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  token: string,
  next: string,
  requestedExpiresAtMs: number,
  nowMs: number
): Promise<boolean> {
  const [tokenKey, nextKey] = await Promise.all([refreshTokenKey(token), refreshTokenKey(next)]);
  // The original digest identifies the login across rotations. The trigger archives
  // the spent digest in the same statement, including for pre-upgrade sessions.
  // deep3840: rotation itself re-checks revocation state atomically —
  // a ban, stamp rotation or device ban/delete/stamp rotation that
  // landed after the caller's reads must not mint the next token.
  // Legacy rows without a security stamp (or a device binding
  // without its session stamp) already fail closed in
  // AuthService.refreshAccessTokenDetailed before reaching here.
  const result = await db
    .prepare(
      'UPDATE refresh_tokens SET family_id = COALESCE(family_id, token), token = ?, ' +
        'expires_at = MIN(absolute_expires_at, ?), last_used_at = ? ' +
        'WHERE token = ? AND expires_at > ? AND absolute_expires_at > ? ' +
        'AND EXISTS (SELECT 1 FROM users WHERE id = refresh_tokens.user_id ' +
        "AND status = 'active' AND security_stamp = refresh_tokens.security_stamp) " +
        'AND (device_identifier IS NULL OR EXISTS (SELECT 1 FROM devices ' +
        'WHERE user_id = refresh_tokens.user_id AND device_identifier = refresh_tokens.device_identifier ' +
        'AND banned = 0 AND session_stamp = refresh_tokens.device_session_stamp))'
    )
    .bind(nextKey, requestedExpiresAtMs, nowMs, tokenKey, nowMs, nowMs)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function rejectSpentRefreshToken(db: D1Database, tokenKey: string) {
  return (await rejectSpentRefreshTokenDetailed(db, tokenKey)).reason;
}

// deep840 A2: reuse also reports whose session family died, so the
// caller can rotate the device stamp and push a logout.
export async function rejectSpentRefreshTokenDetailed(db: D1Database, tokenKey: string): Promise<{
  reason: 'token_not_found_or_expired' | 'refresh_in_progress' | 'token_reused';
  userId: string | null;
  deviceIdentifier: string | null;
}> {
  const spent = await db.prepare('SELECT family_id, used_at FROM used_refresh_tokens WHERE token = ?')
    .bind(tokenKey).first<{ family_id: string; used_at: number }>();
  if (!spent) return { reason: 'token_not_found_or_expired', userId: null, deviceIdentifier: null };
  if (Date.now() - spent.used_at < 10_000) {
    return { reason: 'refresh_in_progress', userId: null, deviceIdentifier: null };
  }
  const family = await db.prepare(
    'SELECT user_id, device_identifier FROM refresh_tokens WHERE family_id = ? LIMIT 1'
  ).bind(spent.family_id).first<{ user_id: string; device_identifier: string | null }>();
  await db.prepare('DELETE FROM refresh_tokens WHERE family_id = ?').bind(spent.family_id).run();
  return {
    reason: 'token_reused',
    userId: family?.user_id ?? null,
    deviceIdentifier: family?.device_identifier ?? null,
  };
}

export async function bindRefreshTokenSecurityStamp(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  token: string,
  securityStamp: string
): Promise<void> {
  const tokenKey = await refreshTokenKey(token);
  await db
    .prepare('UPDATE refresh_tokens SET security_stamp = ? WHERE token = ? AND (security_stamp IS NULL OR security_stamp = ?)')
    .bind(securityStamp, tokenKey, '')
    .run();
}

export async function bindRefreshTokenDeviceStamp(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  token: string,
  deviceSessionStamp: string
): Promise<void> {
  const tokenKey = await refreshTokenKey(token);
  await db
    .prepare('UPDATE refresh_tokens SET device_session_stamp = ? WHERE token = ? AND (device_session_stamp IS NULL OR device_session_stamp = ?)')
    .bind(deviceSessionStamp, tokenKey, '')
    .run();
}

// deep2520: rebind a just-issued refresh token from the predicted
// device session stamp to the one actually stored, when a
// concurrent first login of the same device won the upsert and its
// stamp was preserved over this login's candidate.
export async function rebindRefreshTokenDeviceStamp(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  token: string,
  expectedDeviceSessionStamp: string,
  deviceSessionStamp: string
): Promise<boolean> {
  const tokenKey = await refreshTokenKey(token);
  const result = await db
    .prepare('UPDATE refresh_tokens SET device_session_stamp = ? WHERE token = ? AND device_session_stamp = ?')
    .bind(deviceSessionStamp, tokenKey, expectedDeviceSessionStamp)
    .run();
  // deep5760: 0 rows = token gone / stamp moved; caller must refuse
  // instead of issuing a session bound to the wrong stamp.
  return Number(result.meta.changes ?? 0) > 0;
}

// deep4320: owner of the live family a spent (already rotated)
// token belonged to, so revoking with the spent token can still
// rotate the device stamp and push logout like revoking with the
// current one. Same used_refresh_tokens family lookup the delete
// below uses; null once the family itself is gone.
export async function getSpentRefreshTokenRecord(
  db: D1Database,
  refreshTokenKey: RefreshTokenKeyFn,
  token: string
): Promise<{ userId: string; deviceIdentifier: string | null } | null> {
  const tokenKey = await refreshTokenKey(token);
  const row = await db
    .prepare(
      'SELECT refresh_tokens.user_id, refresh_tokens.device_identifier FROM refresh_tokens ' +
      'WHERE family_id = (SELECT family_id FROM used_refresh_tokens WHERE token = ?) LIMIT 1'
    )
    .bind(tokenKey)
    .first<{ user_id: string; device_identifier: string | null }>();
  return row ? { userId: row.user_id, deviceIdentifier: row.device_identifier ?? null } : null;
}

export async function deleteRefreshToken(db: D1Database, refreshTokenKey: RefreshTokenKeyFn, token: string): Promise<void> {
  const tokenKey = await refreshTokenKey(token);
  await db.prepare('DELETE FROM refresh_tokens WHERE token = ? OR family_id = (SELECT family_id FROM used_refresh_tokens WHERE token = ?)')
    .bind(tokenKey, tokenKey).run();
}

export async function deleteRefreshTokensByUserId(db: D1Database, userId: string): Promise<number> {
  const result = await db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').bind(userId).run();
  return Number(result.meta.changes ?? 0);
}

export async function deleteRefreshTokensByDevice(db: D1Database, userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<number> {
  const result = await db
    .prepare("DELETE FROM refresh_tokens WHERE user_id = ? AND device_identifier = ? AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))")
    .bind(userId, deviceIdentifier, expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  return Number(result.meta.changes ?? 0);
}
