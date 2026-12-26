import type { Device, TrustedDeviceTokenSummary } from '../types';
import { generateUUID } from '../utils/uuid';
import { LIMITS } from '../config/limits';

export function mapDeviceRow(row: any): Device {
  return {
    userId: row.user_id,
    deviceIdentifier: row.device_identifier,
    name: row.name,
    deviceNote: row.device_note ?? null,
    type: row.type,
    sessionStamp: row.session_stamp || '',
    encryptedUserKey: row.encrypted_user_key ?? null,
    encryptedPublicKey: row.encrypted_public_key ?? null,
    encryptedPrivateKey: row.encrypted_private_key ?? null,
    pushUuid: row.push_uuid ?? null,
    pushToken: row.push_token ?? null,
    banned: !!row.banned,
    lastSeenAt: row.last_seen_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// Snapshot of the device row the caller based its authorization decision
// on (register handler: trust-material / rename gates read the row first,
// then upsert). When supplied, the upsert is a CAS against that snapshot:
// a concurrent untrust (keys cleared), delete (row gone), delete+recreate
// (created_at moved) or rename/re-type makes the statement a no-op
// (returns false) instead of letting a stale echo resurrect cleared trust
// material or the whole deleted row. `exists: false` means the caller
// saw no row: the insert then only lands while the row is still absent,
// so a concurrent registration is never overwritten sight-unseen.
export const DEVICE_SELECT_COLUMNS =
  'user_id, device_identifier, name, type, session_stamp, encrypted_user_key, encrypted_public_key, encrypted_private_key, push_uuid, push_token, banned, banned_at, device_note, last_seen_at, created_at, updated_at';

export interface DeviceUpsertExpectation {
  exists: boolean;
  name?: string;
  type?: number;
  createdAt?: string;
  encryptedUserKey?: string | null;
  encryptedPublicKey?: string | null;
  encryptedPrivateKey?: string | null;
  // deep6240: security stamp the trust-material proof verified
  // against; the write only lands while it is still current.
  securityStamp?: string;
}

export type DeviceUpsertKeys = {
  encryptedUserKey?: string | null;
  encryptedPublicKey?: string | null;
  encryptedPrivateKey?: string | null;
  // Rides the keys object so the StorageService wrapper forwards it
  // unchanged; callers that pass no expectation (identity login, which
  // never writes trust material) keep the plain upsert.
  expected?: DeviceUpsertExpectation | null;
  // Caller already read the row (identity login): reuse it instead
  // of paying another remote-D1 round trip inside the upsert.
  knownExisting?: Device | null;
};

// Statement form of the device upsert so login can ride it in the
// final D1 batch with the budget clears (one round trip total).
export function buildUpsertDeviceStatement(
  db: D1Database,
  existingDevice: Device | null,
  userId: string,
  deviceIdentifier: string,
  name: string,
  type: number,
  sessionStamp?: string,
  keys?: DeviceUpsertKeys
): D1PreparedStatement {
  const now = new Date().toISOString();
  const effectiveSessionStamp = String(sessionStamp || '').trim() || existingDevice?.sessionStamp || '';
  const effectiveName = String(name || '').trim() || String(existingDevice?.name || '').trim();
  const effectivePushUuid = String(existingDevice?.pushUuid || '').trim() || generateUUID();
  const expected = keys?.expected ?? null;
  // The per-user cap is enforced inside the INSERT itself: a new row is
  // only minted while the user is below the cap, while re-registering an
  // existing identifier always updates. Checking the count in a separate
  // query first would let concurrent registrations race past the cap.
  const casPredicate = 'name = ? AND type = ? AND created_at = ? ' +
    'AND encrypted_user_key IS ? AND encrypted_public_key IS ? AND encrypted_private_key IS ?';
  const casBinds = expected?.exists
    ? [
        expected.name ?? '',
        expected.type ?? 0,
        expected.createdAt ?? '',
        expected.encryptedUserKey ?? null,
        expected.encryptedPublicKey ?? null,
        expected.encryptedPrivateKey ?? null,
      ]
    : [];
  let selectWhere: string;
  let selectBinds: unknown[];
  let conflictClause: string;
  let conflictBinds: unknown[];
  if (!expected) {
    if (existingDevice) {
      // deep2640: caller saw this row (login lookup). If it was
      // deleted (or deleted+recreated) mid-login, the upsert must
      // not resurrect it — device delete/deactivate is a
      // revocation. Same created_at only; rename/re-type
      // concurrent edits still land.
      // deep3600: banned or session-stamp-rotated mid-login is a
      // revocation too — the upsert must not land (and thereby
      // bless the candidate stamp) on a row that no longer
      // matches the lookup. An empty stored stamp still fills.
      selectWhere = 'WHERE EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ? AND created_at = ? ' +
        'AND banned = 0 AND (session_stamp IS NULL OR session_stamp = ? OR session_stamp = ?)) ';
      selectBinds = [userId, deviceIdentifier, existingDevice.createdAt ?? '', '', effectiveSessionStamp];
    } else {
      selectWhere = 'WHERE EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ?) ' +
        'OR (SELECT COUNT(*) FROM devices WHERE user_id = ?) < ? ';
      selectBinds = [userId, deviceIdentifier, userId, LIMITS.device.maxDevicesPerUser];
    }
    conflictClause = 'ON CONFLICT(user_id, device_identifier) DO UPDATE SET name=excluded.name, type=excluded.type, ' +
      'session_stamp=CASE WHEN devices.session_stamp IS NULL OR devices.session_stamp = ? THEN excluded.session_stamp ELSE devices.session_stamp END, ' +
      'encrypted_user_key=COALESCE(excluded.encrypted_user_key, encrypted_user_key), ' +
      'encrypted_public_key=COALESCE(excluded.encrypted_public_key, encrypted_public_key), ' +
      'encrypted_private_key=COALESCE(excluded.encrypted_private_key, encrypted_private_key), ' +
      'push_uuid=COALESCE(push_uuid, excluded.push_uuid), ' +
      'last_seen_at=excluded.last_seen_at, ' +
      'updated_at=excluded.updated_at';
    conflictBinds = [''];
  } else if (!expected.exists) {
    selectWhere = 'WHERE NOT EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ?) ' +
      'AND (SELECT COUNT(*) FROM devices WHERE user_id = ?) < ? ';
    selectBinds = [userId, deviceIdentifier, userId, LIMITS.device.maxDevicesPerUser];
    conflictClause = 'ON CONFLICT(user_id, device_identifier) DO NOTHING';
    conflictBinds = [];
  } else {
    selectWhere = 'WHERE EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ? AND ' +
      casPredicate + ') ';
    selectBinds = [userId, deviceIdentifier, ...casBinds];
    conflictClause = 'ON CONFLICT(user_id, device_identifier) DO UPDATE SET name=excluded.name, type=excluded.type, ' +
      'session_stamp=CASE WHEN devices.session_stamp IS NULL OR devices.session_stamp = ? THEN excluded.session_stamp ELSE devices.session_stamp END, ' +
      'encrypted_user_key=COALESCE(excluded.encrypted_user_key, encrypted_user_key), ' +
      'encrypted_public_key=COALESCE(excluded.encrypted_public_key, encrypted_public_key), ' +
      'encrypted_private_key=COALESCE(excluded.encrypted_private_key, encrypted_private_key), ' +
      'push_uuid=COALESCE(push_uuid, excluded.push_uuid), ' +
      'last_seen_at=excluded.last_seen_at, ' +
      'updated_at=excluded.updated_at ' +
      'WHERE devices.name = ? AND devices.type = ? AND devices.created_at = ? ' +
      'AND devices.encrypted_user_key IS ? AND devices.encrypted_public_key IS ? ' +
      'AND devices.encrypted_private_key IS ?';
    conflictBinds = ['', ...casBinds];
  }
  if (expected?.securityStamp) {
    selectWhere += 'AND EXISTS (SELECT 1 FROM users WHERE id = ? ' +
      "AND status = 'active' AND security_stamp = ?) ";
    selectBinds = [...selectBinds, userId, expected.securityStamp];
  }
  return db
    .prepare(
      'INSERT INTO devices(user_id, device_identifier, name, type, session_stamp, encrypted_user_key, encrypted_public_key, encrypted_private_key, push_uuid, banned, banned_at, device_note, last_seen_at, created_at, updated_at) ' +
        'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ? ' +
        selectWhere +
        conflictClause
    )
    .bind(
      userId,
      deviceIdentifier,
      effectiveName,
      type,
      effectiveSessionStamp,
      keys?.encryptedUserKey ?? null,
      keys?.encryptedPublicKey ?? null,
      keys?.encryptedPrivateKey ?? null,
      effectivePushUuid,
      existingDevice?.deviceNote ?? null,
      now,
      now,
      now,
      ...selectBinds,
      ...conflictBinds
    );
}

export async function upsertDevice(
  db: D1Database,
  getDeviceById: (userId: string, deviceIdentifier: string) => Promise<Device | null>,
  userId: string,
  deviceIdentifier: string,
  name: string,
  type: number,
  sessionStamp?: string,
  keys?: DeviceUpsertKeys
): Promise<boolean> {
  const existingDevice = keys && 'knownExisting' in keys
    ? keys.knownExisting ?? null
    : await getDeviceById(userId, deviceIdentifier);
  const result = await buildUpsertDeviceStatement(
    db, existingDevice, userId, deviceIdentifier, name, type, sessionStamp, keys
  ).run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function updateDeviceName(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  name: string,
  expectedSecurityStamp?: string
): Promise<boolean> {
  // deep11040: when the rename carried a proof, bind the update to
  // the stamp that proof verified against (same predicate shape as
  // deleteDevice); a stamp rotation since proof updates 0 rows.
  const result = await db
    .prepare(
      'UPDATE devices SET device_note = ? WHERE user_id = ? AND device_identifier = ? ' +
      "AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))"
    )
    .bind(String(name || '').trim(), userId, deviceIdentifier,
      expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function touchDeviceLastSeen(
  db: D1Database,
  userId: string,
  deviceIdentifier: string
): Promise<boolean> {
  const now = new Date().toISOString();
  const result = await db
    .prepare('UPDATE devices SET last_seen_at = ? WHERE user_id = ? AND device_identifier = ?')
    .bind(now, userId, deviceIdentifier)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function rotateDeviceSessionStamp(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  sessionStamp: string
): Promise<boolean> {
  const now = new Date().toISOString();
  const result = await db
    .prepare('UPDATE devices SET session_stamp = ?, updated_at = ? WHERE user_id = ? AND device_identifier = ?')
    .bind(sessionStamp, now, userId, deviceIdentifier)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function updateDeviceKeys(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  keys: {
    encryptedUserKey?: string | null;
    encryptedPublicKey?: string | null;
    encryptedPrivateKey?: string | null;
  },
  expected?: {
    encryptedUserKey?: string | null;
    encryptedPublicKey?: string | null;
    encryptedPrivateKey?: string | null;
    // deep6240: stamp the proof verified against (rides the
    // expectation object through the StorageService wrapper).
    securityStamp?: string;
  }
): Promise<boolean> {
  const now = new Date().toISOString();
  // CAS on the previously read trust material: a concurrent clear/rotate
  // must not be overwritten (resurrected) by a stale write-back.
  const cas = (expected
    ? ' AND encrypted_user_key IS ? AND encrypted_public_key IS ? AND encrypted_private_key IS ?'
    : '')
    + (expected?.securityStamp
      ? " AND EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?)"
      : '');
  const binds: unknown[] = [
    keys.encryptedUserKey ?? null,
    keys.encryptedPublicKey ?? null,
    keys.encryptedPrivateKey ?? null,
    now,
    userId,
    deviceIdentifier,
  ];
  if (expected) {
    binds.push(expected.encryptedUserKey ?? null, expected.encryptedPublicKey ?? null, expected.encryptedPrivateKey ?? null);
    if (expected.securityStamp) binds.push(userId, expected.securityStamp);
  }
  const result = await db
    .prepare(
      'UPDATE devices SET encrypted_user_key = ?, encrypted_public_key = ?, encrypted_private_key = ?, updated_at = ? ' +
        'WHERE user_id = ? AND device_identifier = ?' + cas
    )
    .bind(...binds)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function clearDeviceKeys(
  db: D1Database,
  userId: string,
  deviceIdentifiers: string[],
  expectedSecurityStamp?: string
): Promise<number> {
  const uniqueIds = Array.from(
    new Set(deviceIdentifiers.map((id) => String(id || '').trim()).filter(Boolean))
  );
  if (!uniqueIds.length) return 0;

  // D1 caps bound variables per statement (100); chunk well below it.
  let removed = 0;
  for (let i = 0; i < uniqueIds.length; i += 90) {
    const chunk = uniqueIds.slice(i, i + 90);
    const placeholders = chunk.map(() => '?').join(',');
    const result = await db
      .prepare(
        `UPDATE devices
         SET encrypted_user_key = NULL,
             encrypted_public_key = NULL,
             encrypted_private_key = NULL,
             updated_at = ?
         WHERE user_id = ? AND device_identifier IN (${placeholders})
           AND (encrypted_user_key IS NOT NULL OR encrypted_public_key IS NOT NULL
             OR encrypted_private_key IS NOT NULL)
           AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ?
             AND status = 'active' AND security_stamp = ?))`
      )
      // deep3480: bind the clear to the stamp the proof verified, so a
      // late write cannot strip trust minted after a stamp rotation.
      .bind(new Date().toISOString(), userId, ...chunk,
        expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
      .run();
    removed += Number(result.meta.changes ?? 0);
  }
  return removed;
}

export async function getDevicesByUserId(
  db: D1Database,
  userId: string,
  limit: number = LIMITS.pagination.maxPageSize,
  offset: number = 0
): Promise<Device[]> {
  const boundedLimit = Math.max(1, Math.min(Math.floor(limit) || 1, LIMITS.pagination.maxPageSize + 1));
  const boundedOffset = Math.max(0, Math.floor(offset) || 0);
  const res = await db
    .prepare(
      'SELECT user_id, device_identifier, name, type, session_stamp, encrypted_user_key, encrypted_public_key, encrypted_private_key, push_uuid, push_token, banned, banned_at, device_note, last_seen_at, created_at, updated_at ' +
        'FROM devices WHERE user_id = ? ORDER BY COALESCE(last_seen_at, created_at) DESC, updated_at DESC, device_identifier ASC LIMIT ? OFFSET ?'
    )
    .bind(userId, boundedLimit, boundedOffset)
    .all<any>();
  return (res.results || []).map(mapDeviceRow);
}

export async function getDevice(db: D1Database, userId: string, deviceIdentifier: string): Promise<Device | null> {
  const row = await db
    .prepare(
      `SELECT ${DEVICE_SELECT_COLUMNS} FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1`
    )
    .bind(userId, deviceIdentifier)
    .first<any>();
  return row ? mapDeviceRow(row) : null;
}

export async function updateDevicePushToken(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  pushUuid: string,
  pushToken: string,
  // deep31440: bind to the row incarnation the caller read; a
  // device deleted and recreated under the same identifier must
  // not inherit the old request's push token.
  expectedCreatedAt?: string | null
): Promise<boolean> {
  const now = new Date().toISOString();
  const result = await db
    .prepare(
      'UPDATE devices SET push_uuid = ?, push_token = ?, updated_at = ? ' +
        // deep4320: a banned device must not (re)point its push token.
        'WHERE user_id = ? AND device_identifier = ? AND COALESCE(banned, 0) = 0 ' +
        'AND (? IS NULL OR created_at = ?)'
    )
    .bind(pushUuid, pushToken, now, userId, deviceIdentifier,
      expectedCreatedAt ?? null, expectedCreatedAt ?? null)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

// deep5280: CAS-restore the previous push token after a failed relay
// registration, only if the row still holds exactly the token that
// failed to register — a concurrently re-pointed newer token wins.
export async function restoreDevicePushTokenIfCurrent(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  pushUuid: string,
  failedPushToken: string,
  previousPushToken: string | null,
  expectedCreatedAt?: string | null
): Promise<boolean> {
  const result = await db
    .prepare(
      'UPDATE devices SET push_token = ?, updated_at = ? ' +
      'WHERE user_id = ? AND device_identifier = ? AND push_uuid = ? AND push_token = ? ' +
      // deep31440: same row-incarnation binding as the update.
      'AND (? IS NULL OR created_at = ?)'
    )
    .bind(previousPushToken, new Date().toISOString(), userId, deviceIdentifier,
      pushUuid, failedPushToken, expectedCreatedAt ?? null, expectedCreatedAt ?? null)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function clearDevicePushToken(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  expectedSecurityStamp?: string
): Promise<{ pushUuid: string | null; cleared: boolean } | null> {
  const existing = await db
    .prepare('SELECT push_uuid, push_token, created_at FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1')
    .bind(userId, deviceIdentifier)
    .first<{ push_uuid: string | null; push_token: string | null; created_at: string | null }>();
  if (!existing) return null;

  // CAS on the push_uuid AND push_token just read (deep3000: the uuid
  // alone survives a token re-point under the same uuid): a device
  // that re-registered a
  // fresh token concurrently must not have the new token cleared by
  // this stale clear (nor its uuid unregistered by the caller).
  const result = await db
    .prepare(
      'UPDATE devices SET push_token = NULL, updated_at = ? ' +
      // deep31440: created_at binds the clear to the row read above.
      'WHERE user_id = ? AND device_identifier = ? AND push_uuid IS ? AND push_token IS ? ' +
      'AND created_at IS ? ' +
      // deep11040: bind to the stamp the proof verified against;
      // a rotation since proof clears nothing (cleared=false path).
      "AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))"
    )
    .bind(new Date().toISOString(), userId, deviceIdentifier,
      existing.push_uuid ?? null, existing.push_token ?? null,
      existing.created_at ?? null,
      expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  if (Number(result.meta.changes ?? 0) === 0) {
    const current = await db
      .prepare('SELECT push_uuid FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1')
      .bind(userId, deviceIdentifier)
      .first<{ push_uuid: string | null }>();
    if (!current) return null;
    // Nothing was cleared; report no uuid so the caller does not
    // unregister the concurrently-registered token. deep6000:
    // cleared=false distinguishes this from a real clear whose
    // uuid happened to be null — the handler used to audit
    // cleared:true and answer 200 either way.
    return { pushUuid: null, cleared: false };
  }

  return { pushUuid: existing.push_uuid ?? null, cleared: true };
}

export async function getDevicePushUuid(
  db: D1Database,
  userId: string,
  deviceIdentifier: string
): Promise<string | null> {
  const row = await db
    .prepare('SELECT push_uuid FROM devices WHERE user_id = ? AND device_identifier = ? LIMIT 1')
    .bind(userId, deviceIdentifier)
    .first<{ push_uuid: string | null }>();
  return row?.push_uuid ?? null;
}

export async function userHasPushDevice(db: D1Database, userId: string): Promise<boolean> {
  const row = await db
    .prepare('SELECT 1 FROM devices WHERE user_id = ? AND push_token IS NOT NULL AND push_token <> ? LIMIT 1')
    .bind(userId, '')
    .first<{ '1': number }>();
  return !!row;
}

export async function deleteDevice(db: D1Database, userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<boolean> {
  const result = await db
    .prepare("DELETE FROM devices WHERE user_id = ? AND device_identifier = ? AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))")
    .bind(userId, deviceIdentifier, expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function deleteDevicesByUserId(db: D1Database, userId: string): Promise<number> {
  const result = await db.prepare('DELETE FROM devices WHERE user_id = ?').bind(userId).run();
  return Number(result.meta.changes ?? 0);
}

export async function getTrustedDeviceTokenSummariesByUserId(
  db: D1Database,
  userId: string,
  limit: number = LIMITS.pagination.maxPageSize
): Promise<TrustedDeviceTokenSummary[]> {
  const now = Date.now();
  const [, res] = await db.batch([
    db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE expires_at <= ?').bind(now),
    db
      .prepare(
        "SELECT device_identifier, MAX(expires_at) AS expires_at, COUNT(*) AS token_count, MAX(token GLOB 'client:sha256:*') AS can_extend " +
          'FROM trusted_two_factor_device_tokens WHERE user_id = ? AND expires_at > ? GROUP BY device_identifier ORDER BY expires_at DESC, device_identifier ASC LIMIT ?'
      )
      .bind(userId, now, Math.max(1, Math.min(Math.floor(limit) || 1, LIMITS.pagination.maxPageSize + 1))),
  ]);

  return ((res.results || []) as any[]).map((row) => ({
    deviceIdentifier: row.device_identifier,
    expiresAt: Number(row.expires_at || 0),
    tokenCount: Number(row.token_count || 0),
    canTrustPermanently: row.can_extend === 1,
  }));
}

// deep49440 H3: one deterministic page over the union of stored
// devices and trusted-only placeholders. The handler used to page
// the two sources separately and merge in memory: placeholders
// were sliced off full pages, reappeared on later pages, and equal
// sort keys ordered arbitrarily, so paging could skip or repeat
// devices. Stored devices keep their recency order, placeholders
// follow by trust expiry, and device_identifier is the final
// tiebreaker everywhere, making the order total.
export interface AuthorizedDevicePageRow {
  deviceIdentifier: string;
  device: Device | null;
  trusted: TrustedDeviceTokenSummary | null;
}

export async function getAuthorizedDevicePage(
  db: D1Database,
  userId: string,
  limit: number = LIMITS.pagination.maxPageSize,
  offset: number = 0
): Promise<AuthorizedDevicePageRow[]> {
  const now = Date.now();
  const boundedLimit = Math.max(1, Math.min(Math.floor(limit) || 1, LIMITS.pagination.maxPageSize + 1));
  const boundedOffset = Math.max(0, Math.floor(offset) || 0);
  const [, res] = await db.batch([
    db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE expires_at <= ?').bind(now),
    db.prepare(
      'WITH trusted AS (' +
      "SELECT device_identifier, MAX(expires_at) AS expires_at, COUNT(*) AS token_count, MAX(token GLOB 'client:sha256:*') AS can_extend " +
      'FROM trusted_two_factor_device_tokens WHERE user_id = ? AND expires_at > ? GROUP BY device_identifier' +
      '), ids AS (' +
      'SELECT device_identifier, 0 AS placeholder, COALESCE(last_seen_at, created_at) AS sort_at, updated_at AS sort_updated ' +
      'FROM devices WHERE user_id = ? ' +
      'UNION ALL ' +
      "SELECT t.device_identifier, 1, '', '' FROM trusted t " +
      'WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.user_id = ? AND d.device_identifier = t.device_identifier)' +
      ') ' +
      'SELECT ids.device_identifier AS device_identifier, ids.placeholder AS placeholder, ' +
      'd.user_id AS user_id, d.name AS name, d.type AS type, d.session_stamp AS session_stamp, ' +
      'd.encrypted_user_key AS encrypted_user_key, d.encrypted_public_key AS encrypted_public_key, ' +
      'd.encrypted_private_key AS encrypted_private_key, d.push_uuid AS push_uuid, d.push_token AS push_token, ' +
      'd.banned AS banned, d.banned_at AS banned_at, d.device_note AS device_note, ' +
      'd.last_seen_at AS last_seen_at, d.created_at AS created_at, d.updated_at AS updated_at, ' +
      't.expires_at AS trusted_expires_at, t.token_count AS trusted_token_count, t.can_extend AS trusted_can_extend ' +
      'FROM ids ' +
      'LEFT JOIN devices d ON d.user_id = ? AND d.device_identifier = ids.device_identifier ' +
      'LEFT JOIN trusted t ON t.device_identifier = ids.device_identifier ' +
      'ORDER BY ids.placeholder ASC, ids.sort_at DESC, ids.sort_updated DESC, ' +
      'CASE WHEN ids.placeholder = 1 THEN COALESCE(t.expires_at, 0) ELSE 0 END DESC, ids.device_identifier ASC LIMIT ? OFFSET ?'
    ).bind(userId, now, userId, userId, userId, boundedLimit, boundedOffset),
  ]);
  return ((res.results || []) as any[]).map((row) => ({
    deviceIdentifier: row.device_identifier,
    device: row.placeholder ? null : mapDeviceRow(row),
    trusted: row.trusted_token_count == null ? null : {
      deviceIdentifier: row.device_identifier,
      expiresAt: Number(row.trusted_expires_at || 0),
      tokenCount: Number(row.trusted_token_count || 0),
      canTrustPermanently: row.trusted_can_extend === 1,
    },
  }));
}

// deep3120: step-up pre-checks — a permanent-trust / delete request
// for a device with nothing to act on must fail before a one-time
// step-up code is burned, not after.
export async function hasExtendableTrustedTwoFactorTokenByDevice(
  db: D1Database, userId: string, deviceIdentifier: string
): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS found FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ? AND token GLOB 'client:sha256:*' AND expires_at > ? LIMIT 1")
    .bind(userId, deviceIdentifier, Date.now())
    .first<{ found: number }>();
  return !!row;
}

export async function hasDeviceDeleteTargets(
  db: D1Database, userId: string, deviceIdentifier: string
): Promise<boolean> {
  const row = await db
    .prepare(
      'SELECT (EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND device_identifier = ?) ' +
      'OR EXISTS (SELECT 1 FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ?) ' +
      'OR EXISTS (SELECT 1 FROM refresh_tokens WHERE user_id = ? AND device_identifier = ?)) AS found'
    )
    .bind(userId, deviceIdentifier, userId, deviceIdentifier, userId, deviceIdentifier)
    .first<{ found: number }>();
  return !!row?.found;
}

export async function deleteTrustedTwoFactorTokensByDevice(db: D1Database, userId: string, deviceIdentifier: string, expectedSecurityStamp?: string): Promise<number> {
  const result = await db
    .prepare("DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ? AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))")
    .bind(userId, deviceIdentifier, expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  return Number(result.meta.changes ?? 0);
}

export async function deleteTrustedTwoFactorTokensByUserId(db: D1Database, userId: string, expectedSecurityStamp?: string): Promise<number> {
  const result = await db
    .prepare("DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ? AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))")
    .bind(userId, expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  return Number(result.meta.changes ?? 0);
}

export async function updateTrustedTwoFactorTokensExpiryByDevice(
  db: D1Database,
  userId: string,
  deviceIdentifier: string,
  expiresAtMs: number,
  expectedSecurityStamp?: string
): Promise<number> {
  const now = Date.now();
  await db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE expires_at <= ?').bind(now).run();
  // deep1440: permanent trust extends only the most recently issued
  // remember token for the device and deletes the rest, so a stale or
  // copied older token does not silently become permanent too. A web
  // cookie expires after 30 days and cannot be extended by this API.
  const latest = await db
    .prepare("SELECT token, rowid AS rid FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ? AND token GLOB 'client:sha256:*' AND expires_at > ? ORDER BY expires_at DESC, rowid DESC LIMIT 1")
    .bind(userId, deviceIdentifier, now)
    .first<{ token: string; rid: number }>();
  if (!latest) return 0;
  const result = await db
    .prepare("UPDATE trusted_two_factor_device_tokens SET expires_at = ? WHERE token = ? AND user_id = ? AND device_identifier = ? AND expires_at > ? AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?))")
    .bind(expiresAtMs, latest.token, userId, deviceIdentifier, now, expectedSecurityStamp ?? null, userId, expectedSecurityStamp ?? null)
    .run();
  const updated = Number(result.meta.changes ?? 0);
  if (updated > 0) {
    await db
      // deep2640: only retire tokens that existed at select time; a
      // remember token issued concurrently (higher rowid) is the
      // client's current one and must survive.
      .prepare("DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ? AND token GLOB 'client:sha256:*' AND token <> ? AND rowid < ?")
      .bind(userId, deviceIdentifier, latest.token, latest.rid)
      .run();
  }
  return updated;
}

export async function saveTrustedTwoFactorDeviceToken(
  db: D1Database,
  tokenKey: string,
  userId: string,
  deviceIdentifier: string,
  expiresAtMs: number
): Promise<boolean> {
  // Remember tokens create trust-only placeholder devices in the list, so
  // distinct trusted identifiers are capped at the same per-user device
  // limit; refreshing an already-trusted identifier always works. The
  // check lives inside the INSERT so concurrent logins cannot race it.
  // speedfix: expired-row cleanup and the insert ride one D1 batch
  // (one remote round trip instead of two serial ones at login).
  // deep2040: issuing a new remember token retires the older ones for
  // the same user + device + category (web cookie vs client token are
  // separate categories): a copied older token must not stay valid
  // alongside its replacement. A later expiry already granted to the
  // device (permanent trust) carries over to the replacement so
  // rotation does not silently shorten trust. The delete is guarded
  // on the new row existing, so a cap-refused insert deletes nothing.
  const category = tokenKey.startsWith('web:') ? 'web' : 'client';
  const statements = [
    db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE expires_at < ?').bind(Date.now()),
    db.prepare(
      'INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at) ' +
        'SELECT ?, ?, ?, ? ' +
        'WHERE (EXISTS (SELECT 1 FROM trusted_two_factor_device_tokens WHERE token = ?) ' +
        'OR EXISTS (SELECT 1 FROM trusted_two_factor_device_tokens WHERE user_id = ? AND device_identifier = ?) ' +
        'OR (SELECT COUNT(DISTINCT device_identifier) FROM trusted_two_factor_device_tokens WHERE user_id = ?) < ?) ' +
        // deep2760: never mint trust for a banned/deleted account;
        // the caller additionally guards stamp + device session.
        "AND EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active') " +
        'ON CONFLICT(token) DO UPDATE SET user_id=excluded.user_id, device_identifier=excluded.device_identifier, expires_at=excluded.expires_at'
    ).bind(
      tokenKey, userId, deviceIdentifier, expiresAtMs,
      tokenKey, userId, deviceIdentifier, userId, LIMITS.device.maxDevicesPerUser, userId
    ),
    db.prepare(
      'UPDATE trusted_two_factor_device_tokens SET expires_at = MAX(expires_at, COALESCE((' +
        'SELECT MAX(expires_at) FROM trusted_two_factor_device_tokens ' +
        'WHERE user_id = ? AND device_identifier = ? AND token GLOB ? AND token <> ?), expires_at)) ' +
        'WHERE token = ?'
    ).bind(userId, deviceIdentifier, `${category}:sha256:*`, tokenKey, tokenKey),
    db.prepare(
      'DELETE FROM trusted_two_factor_device_tokens ' +
        'WHERE user_id = ? AND device_identifier = ? AND token GLOB ? AND token <> ? ' +
        'AND EXISTS (SELECT 1 FROM trusted_two_factor_device_tokens WHERE token = ?)'
    ).bind(userId, deviceIdentifier, `${category}:sha256:*`, tokenKey, tokenKey),
  ];
  let result: any;
  if (typeof db.batch === 'function') {
    result = (await db.batch(statements))[1];
  } else {
    await statements[0].run();
    result = await statements[1].run();
    await statements[2].run();
    await statements[3].run();
  }
  return Number(result?.meta?.changes ?? 0) > 0;
}

export async function getTrustedTwoFactorDeviceTokenUserId(
  db: D1Database,
  tokenKey: string,
  deviceIdentifier: string
): Promise<string | null> {
  const now = Date.now();
  const row = await db
    .prepare('SELECT user_id, expires_at FROM trusted_two_factor_device_tokens WHERE token = ? AND device_identifier = ?')
    .bind(tokenKey, deviceIdentifier)
    .first<{ user_id: string; expires_at: number }>();

  if (!row) return null;
  if (row.expires_at <= now) {
    await db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE token = ?').bind(tokenKey).run();
    return null;
  }
  return row.user_id;
}
