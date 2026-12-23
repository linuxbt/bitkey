import type { User } from '../types';
import { sealAccountSecret, openAccountSecret } from './account-secret-crypto';
import { createPasswordVerifier, isLegacyClientHash } from './password-verifier';

type SafeBind = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;
export const USER_SELECT_COLUMNS =
  'id, email, name, master_password_hint, master_password_hash, key, private_key, public_key, account_signatures, ' +
  'kdf_type, kdf_iterations, kdf_memory, kdf_parallelism, security_stamp, role, status, verify_devices, ' +
  'totp_secret, totp_recovery_code, yubikey_key1, yubikey_key2, yubikey_key3, yubikey_key4, yubikey_key5, yubikey_nfc, api_key, user_key_id, created_at, updated_at';
const USER_WRITE_COLUMNS = USER_SELECT_COLUMNS.split(', ').filter(column => column !== 'user_key_id');
const userSnapshots = new WeakMap<User, unknown[]>();
const secretSnapshots = new WeakMap<User, { totpSecret: string | null; totpRecoveryCode: string | null }>();

export class UserWriteConflictError extends Error {
  constructor() {
    super('Account changed; sign in again and retry');
    this.name = 'UserWriteConflictError';
  }
}

// A corrupt signatures blob must not lock login with a generic 500;
// treat it as unenrolled so the next password login re-enrolls.
function parseAccountSignatures(value: unknown): User['accountSignatures'] {
  if (value == null) return null;
  try {
    return JSON.parse(String(value));
  } catch {
    return null;
  }
}

export async function mapUserRow(row: any, secret?: string): Promise<User> {
  const user: User = {
    id: row.id,
    email: row.email,
    name: row.name,
    masterPasswordHint: row.master_password_hint ?? null,
    masterPasswordHash: row.master_password_hash,
    key: row.key,
    privateKey: row.private_key,
    publicKey: row.public_key,
    accountSignatures: parseAccountSignatures(row.account_signatures),
    kdfType: row.kdf_type,
    kdfIterations: row.kdf_iterations,
    kdfMemory: row.kdf_memory ?? undefined,
    kdfParallelism: row.kdf_parallelism ?? undefined,
    securityStamp: row.security_stamp,
    role: row.role === 'admin' ? 'admin' : 'user',
    status: row.status === 'active' ? 'active' : 'banned',
    verifyDevices: row.verify_devices == null ? false : !!row.verify_devices,
    totpSecret: await openAccountSecret(row.totp_secret, secret, row.id, 'totp_secret'),
    totpRecoveryCode: await openAccountSecret(row.totp_recovery_code, secret, row.id, 'totp_recovery_code'),
    yubikeyKey1: row.yubikey_key1 ?? null,
    yubikeyKey2: row.yubikey_key2 ?? null,
    yubikeyKey3: row.yubikey_key3 ?? null,
    yubikeyKey4: row.yubikey_key4 ?? null,
    yubikeyKey5: row.yubikey_key5 ?? null,
    yubikeyNfc: !!row.yubikey_nfc,
    apiKey: row.api_key ?? null,
    userKeyId: row.user_key_id ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
  userSnapshots.set(user, USER_WRITE_COLUMNS.map(column => row[column] ?? null));
  secretSnapshots.set(user, { totpSecret: user.totpSecret, totpRecoveryCode: user.totpRecoveryCode });
  return user;
}

export async function getUser(db: D1Database, email: string, secret?: string): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE email = ?`)
    .bind(email.trim().toLowerCase())
    .first<any>();
  if (!row) return null;
  return mapUserRow(row, secret);
}

export async function getUserById(db: D1Database, id: string, secret?: string): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE id = ?`)
    .bind(id)
    .first<any>();
  if (!row) return null;
  return mapUserRow(row, secret);
}

export async function getUserCount(db: D1Database): Promise<number> {
  const row = await db.prepare('SELECT COUNT(*) AS count FROM users').first<{ count: number }>();
  return Number(row?.count || 0);
}

export async function getAllUsers(db: D1Database, secret?: string): Promise<User[]> {
  const res = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users ORDER BY created_at ASC, id ASC`)
    .all<any>();
  return Promise.all((res.results || []).map((row) => mapUserRow(row, secret)));
}

export interface AdminUserSummary {
  id: string;
  email: string;
  name: string;
  role: string;
  status: string;
  hasTotp: boolean;
  hasYubiKey: boolean;
  hasTwoFactorPasskey: boolean;
  createdAt: string;
  updatedAt: string;
}

// deep840: admin listing must not decrypt (or even read) account
// secrets; presence flags are computed in SQL.
export async function listAdminUserSummaries(db: D1Database): Promise<AdminUserSummary[]> {
  const res = await db
    .prepare(
      'SELECT id, email, name, role, status, created_at, updated_at, ' +
      // deep1200: legacy '' is absence, not an enrolled factor.
      "(totp_secret IS NOT NULL AND totp_secret <> '') AS has_totp, " +
      "((yubikey_key1 IS NOT NULL AND yubikey_key1 <> '') OR (yubikey_key2 IS NOT NULL AND yubikey_key2 <> '') " +
      "OR (yubikey_key3 IS NOT NULL AND yubikey_key3 <> '') OR (yubikey_key4 IS NOT NULL AND yubikey_key4 <> '') " +
      "OR (yubikey_key5 IS NOT NULL AND yubikey_key5 <> '')) AS has_yubikey, " +
      // deep1320: one EXISTS instead of a per-user count query (N+1).
      "EXISTS (SELECT 1 FROM webauthn_credentials WHERE webauthn_credentials.user_id = users.id AND purpose = 'twoFactor') AS has_two_factor_passkey " +
      'FROM users ORDER BY created_at ASC, id ASC'
    )
    .all<any>();
  return (res.results || []).map((row) => ({
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role === 'admin' ? 'admin' : 'user',
    status: row.status === 'active' ? 'active' : 'banned',
    hasTotp: !!row.has_totp,
    hasYubiKey: !!row.has_yubikey,
    hasTwoFactorPasskey: !!row.has_two_factor_passkey,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }));
}

export async function saveUser(db: D1Database, safeBind: SafeBind, user: User, secret?: string): Promise<void> {
  const values = [
    user.id,
    user.email.toLowerCase(),
    user.name,
    user.masterPasswordHint,
    user.masterPasswordHash,
    user.key,
    user.privateKey,
    user.publicKey,
    user.accountSignatures ? JSON.stringify(user.accountSignatures) : null,
    user.kdfType,
    user.kdfIterations,
    user.kdfMemory,
    user.kdfParallelism,
    user.securityStamp,
    user.role,
    user.status,
    user.verifyDevices ? 1 : 0,
    user.totpSecret,
    user.totpRecoveryCode,
    user.yubikeyKey1,
    user.yubikeyKey2,
    user.yubikeyKey3,
    user.yubikeyKey4,
    user.yubikeyKey5,
    user.yubikeyNfc ? 1 : 0,
    user.apiKey,
    user.createdAt,
    user.updatedAt,
  ].map(value => value ?? null);
  const snapshot = userSnapshots.get(user);
  const previousSecrets = secretSnapshots.get(user);
  for (const [field, property] of [['totp_secret', 'totpSecret'], ['totp_recovery_code', 'totpRecoveryCode']] as const) {
    const index = USER_WRITE_COLUMNS.indexOf(field);
    values[index] = snapshot && previousSecrets?.[property] === (user[property] ?? null)
      ? snapshot[index] as string | null
      : await sealAccountSecret(user[property], secret, user.id, field);
  }
  if (snapshot) {
    // Write only changed fields, and compare the original row in the same SQL
    // statement. No stale request may undo a ban, credential change or deletion.
    const changed = USER_WRITE_COLUMNS.map((column, index) => ({ column, index }))
      .filter(({ column, index }) => column !== 'id' && column !== 'created_at' && values[index] !== snapshot[index]);
    const assignments = changed.length ? changed.map(({ column }) => `${column} = ?`).join(', ') : 'id = id';
    const predicate = USER_WRITE_COLUMNS.map(column => `${column} IS ?`).join(' AND ');
    const result = await safeBind(db.prepare(`UPDATE users SET ${assignments} WHERE ${predicate}`),
      ...changed.map(({ index }) => values[index]), ...snapshot).run();
    if (!result.meta.changes) throw new UserWriteConflictError();
  } else {
    // Objects without a read snapshot may create users, but never overwrite one.
    const result = await safeBind(db.prepare(
      `INSERT INTO users(${USER_WRITE_COLUMNS.join(', ')}) VALUES(${values.map(() => '?').join(', ')}) ON CONFLICT(id) DO NOTHING`
    ), ...values).run();
    if (!result.meta.changes) throw new UserWriteConflictError();
  }
  userSnapshots.set(user, values);
  secretSnapshots.set(user, { totpSecret: user.totpSecret ?? null, totpRecoveryCode: user.totpRecoveryCode ?? null });
}

export async function createUser(db: D1Database, safeBind: SafeBind, user: User, secret?: string): Promise<void> {
  await saveUser(db, safeBind, user, secret);
}

// Migrate from storage only, never from an unauthenticated login attempt.
export async function migrateLegacyMasterPasswords(db: D1Database): Promise<void> {
  const deadline = Date.now() + 20_000;
  let cursor = '';
  let invalid = 0;
  while (Date.now() < deadline) {
    const { results } = await db.prepare(
      "SELECT id, master_password_hash, security_stamp FROM users WHERE id > ? AND master_password_hash NOT LIKE '$%' ORDER BY id LIMIT 20"
    ).bind(cursor).all<{ id: string; master_password_hash: string; security_stamp: string }>();
    for (const row of results) {
      cursor = row.id;
      if (!isLegacyClientHash(row.master_password_hash)) {
        invalid++;
        continue;
      }
      const verifier = await createPasswordVerifier(row.master_password_hash);
      await db.prepare('UPDATE users SET master_password_hash = ? WHERE id = ? AND master_password_hash = ? AND security_stamp = ?')
        .bind(verifier, row.id, row.master_password_hash, row.security_stamp).run();
    }
    if (results.length < 20) break;
  }
  if (invalid) console.warn('Unrecognized master password formats requiring recovery:', invalid);
}

export async function upgradePasswordVerifier(
  db: D1Database,
  userId: string,
  expectedVerifier: string,
  securityStamp: string,
  newVerifier: string
): Promise<boolean> {
  // Update only the verifier, preserving vault keys, timestamps and sessions.
  // A concurrent password change, disable or delete must not be overwritten.
  const result = await db.prepare(
    "UPDATE users SET master_password_hash = ? WHERE id = ? AND master_password_hash = ? AND security_stamp = ? AND status = 'active'"
  ).bind(newVerifier, userId, expectedVerifier, securityStamp).run();
  return (result.meta.changes ?? 0) > 0;
}

export async function setUserKeyId(db: D1Database, userId: string, userKeyId: string): Promise<boolean> {
  // First write is session-only (Bitwarden-compatible). saveUser()
  // never touches this column; replacement/clearing go through the
  // dedicated functions below.
  const result = await db.prepare(
    'UPDATE users SET user_key_id = ? WHERE id = ? AND user_key_id IS NULL'
  ).bind(userKeyId, userId).run();
  return (result.meta.changes ?? 0) > 0;
}

// Overwrite an existing id, CAS-guarded on the value the caller read
// (and proof-verified against). The handler requires master-password
// + step-up proof before calling this.
export async function replaceUserKeyId(
  db: D1Database, userId: string, expectedUserKeyId: string, userKeyId: string
): Promise<boolean> {
  const result = await db.prepare(
    'UPDATE users SET user_key_id = ? WHERE id = ? AND user_key_id = ?'
  ).bind(userKeyId, userId, expectedUserKeyId).run();
  return (result.meta.changes ?? 0) > 0;
}

// Key-material rotation invalidates the recorded id: clear it so the
// next client login records the new key's id session-only.
export async function clearUserKeyId(db: D1Database, userId: string): Promise<boolean> {
  const result = await db.prepare(
    'UPDATE users SET user_key_id = NULL WHERE id = ? AND user_key_id IS NOT NULL'
  ).bind(userId).run();
  return (result.meta.changes ?? 0) > 0;
}

export async function createFirstUser(db: D1Database, safeBind: SafeBind, user: User, secret?: string): Promise<boolean> {
  const email = user.email.toLowerCase();
  const stmt = db.prepare(
    `INSERT INTO users(${USER_WRITE_COLUMNS.join(', ')}) ` +
    `SELECT ${USER_WRITE_COLUMNS.map(() => '?').join(', ')} ` +
    'WHERE NOT EXISTS (SELECT 1 FROM users LIMIT 1)'
  );
  const insert = safeBind(
    stmt,
    user.id,
    email,
    user.name,
    user.masterPasswordHint,
    user.masterPasswordHash,
    user.key,
    user.privateKey,
    user.publicKey,
    user.accountSignatures ? JSON.stringify(user.accountSignatures) : null,
    user.kdfType,
    user.kdfIterations,
    user.kdfMemory,
    user.kdfParallelism,
    user.securityStamp,
    user.role,
    user.status,
    user.verifyDevices ? 1 : 0,
    await sealAccountSecret(user.totpSecret, secret, user.id, 'totp_secret'),
    await sealAccountSecret(user.totpRecoveryCode, secret, user.id, 'totp_recovery_code'),
    user.yubikeyKey1,
    user.yubikeyKey2,
    user.yubikeyKey3,
    user.yubikeyKey4,
    user.yubikeyKey5,
    user.yubikeyNfc ? 1 : 0,
    user.apiKey,
    user.createdAt,
    user.updatedAt
  );

  // The insert is guarded by the empty-instance and unregistered checks; the
  // registration flag is written in the same D1 batch so a redeploy can never
  // reopen first-admin registration.
  const [result] = await db.batch([insert, db.prepare(
    "INSERT INTO config(key, value) SELECT 'registered', 'true' WHERE EXISTS (SELECT 1 FROM users WHERE id = ?) " +
    'ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).bind(user.id)]);
  return (result.meta.changes ?? 0) > 0;
}

// Two-factor recovery as one D1 batch (implicit transaction): rotate the
// recovery code and security stamp and clear every user-row factor first,
// then delete passkey credentials (both purposes), refresh tokens and
// trusted-device tokens. The user UPDATE is CAS-guarded on the previous
// stamp, and every DELETE is guarded on the new stamp being in place, so a
// concurrent credential change makes the whole batch a no-op instead of a
// half-recovered account. The caller mutates `user` to the recovered state
// (new recovery code/stamp included) and passes the previous stamp.
export async function applyTwoFactorRecovery(
  db: D1Database,
  user: User,
  previousSecurityStamp: string,
  secret?: string
): Promise<void> {
  const sealedRecoveryCode = await sealAccountSecret(
    user.totpRecoveryCode, secret, user.id, 'totp_recovery_code'
  );
  const guard = 'EXISTS (SELECT 1 FROM users WHERE id = ? AND security_stamp = ?)';
  const [result] = await db.batch([
    db.prepare(
      'UPDATE users SET totp_secret = NULL, totp_recovery_code = ?, ' +
      'yubikey_key1 = NULL, yubikey_key2 = NULL, yubikey_key3 = NULL, ' +
      'yubikey_key4 = NULL, yubikey_key5 = NULL, yubikey_nfc = 0, ' +
      'api_key = NULL, security_stamp = ?, updated_at = ? ' +
      "WHERE id = ? AND security_stamp = ? AND status = 'active'"
    ).bind(sealedRecoveryCode, user.securityStamp, user.updatedAt, user.id, previousSecurityStamp),
    db.prepare(`DELETE FROM webauthn_credentials WHERE user_id = ? AND ${guard}`)
      .bind(user.id, user.id, user.securityStamp),
    db.prepare(`DELETE FROM refresh_tokens WHERE user_id = ? AND ${guard}`)
      .bind(user.id, user.id, user.securityStamp),
    db.prepare(`DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ? AND ${guard}`)
      .bind(user.id, user.id, user.securityStamp),
  ]);
  if (!result.meta.changes) throw new UserWriteConflictError();
  // Keep the saveUser CAS snapshot in step with the row just written.
  const snapshot = userSnapshots.get(user);
  if (snapshot) {
    const written: Record<string, unknown> = {
      totp_secret: null,
      totp_recovery_code: sealedRecoveryCode,
      yubikey_key1: null, yubikey_key2: null, yubikey_key3: null,
      yubikey_key4: null, yubikey_key5: null, yubikey_nfc: 0,
      api_key: null, security_stamp: user.securityStamp, updated_at: user.updatedAt,
    };
    for (const [column, value] of Object.entries(written)) {
      snapshot[USER_WRITE_COLUMNS.indexOf(column)] = value;
    }
  }
  secretSnapshots.set(user, { totpSecret: null, totpRecoveryCode: user.totpRecoveryCode ?? null });
}

export async function deleteUserById(
  db: D1Database,
  id: string,
  options: { requireAdminContinuity?: boolean } = {}
): Promise<boolean> {
  // Admin self-delete guard, evaluated inside the DELETE: the row only
  // goes if the instance is left either empty (single-user wipe) or
  // with another active admin. A concurrent registration or admin
  // removal between the handler's check and this statement therefore
  // cannot orphan the instance without an administrator.
  const guard = options.requireAdminContinuity
    ? ' AND (NOT EXISTS (SELECT 1 FROM users WHERE id <> ?) ' +
      "OR EXISTS (SELECT 1 FROM users WHERE id <> ? AND role = 'admin' AND status = 'active'))"
    : '';
  // NOTE: the config 'registered' flag deliberately survives deleting
  // the last user. It is a permanent lock: an emptied instance must
  // not reopen first-admin registration to whoever holds (or leaks)
  // the setup key. Reusing the deployment means a fresh database.
  const result = options.requireAdminContinuity
    ? await db.prepare(`DELETE FROM users WHERE id = ?${guard}`).bind(id, id, id).run()
    : await db.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
  return (result.meta.changes ?? 0) > 0;
}
