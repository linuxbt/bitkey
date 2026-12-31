import type { User } from '../types';
import { sealAccountSecret, openAccountSecret } from './account-secret-crypto';
import { createPasswordVerifier, isLegacyClientHash } from './password-verifier';
import { inviteId, legacyInvitePlaintextArm } from '../utils/invite-id';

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

export async function setUserKeyId(
  db: D1Database, userId: string, userKeyId: string, expectedSecurityStamp?: string,
): Promise<boolean> {
  // First write is session-only (Bitwarden-compatible). saveUser()
  // never touches this column; replacement/clearing go through the
  // dedicated functions below. The stamp predicate stops a session
  // minted before a key rotation (which clears user_key_id) from
  // resurrecting the OLD key's id into the cleared column.
  const result = expectedSecurityStamp
    ? await db.prepare(
        'UPDATE users SET user_key_id = ? WHERE id = ? AND user_key_id IS NULL AND security_stamp = ?'
      ).bind(userKeyId, userId, expectedSecurityStamp).run()
    : await db.prepare(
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

async function userInsertValues(user: User, secret?: string): Promise<unknown[]> {
  return [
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
    user.updatedAt,
  ];
}

export async function createFirstUser(db: D1Database, safeBind: SafeBind, user: User, secret?: string): Promise<boolean> {
  const stmt = db.prepare(
    `INSERT INTO users(${USER_WRITE_COLUMNS.join(', ')}) ` +
    `SELECT ${USER_WRITE_COLUMNS.map(() => '?').join(', ')} ` +
    'WHERE NOT EXISTS (SELECT 1 FROM users LIMIT 1)'
  );
  const insert = safeBind(stmt, ...await userInsertValues(user, secret));

  // The insert is guarded by the empty-instance and unregistered checks; the
  // registration flag is written in the same D1 batch so a redeploy can never
  // reopen first-admin registration.
  const [result] = await db.batch([insert, db.prepare(
    "INSERT INTO config(key, value) SELECT 'registered', 'true' WHERE EXISTS (SELECT 1 FROM users WHERE id = ?) " +
    'ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).bind(user.id)]);
  return (result.meta.changes ?? 0) > 0;
}

// deep4320: invite registration as a conditional insert, like
// createFirstUser. The row lands only while this attempt's invite
// mark is still in place and an active admin still exists — if
// the last admin was deleted/banned between the invite mark and
// the insert, an unconditional create would strand a lone
// non-admin in an instance nobody can administer (and block
// first-admin setup). False = guard refused, nothing inserted.
export async function createInvitedUser(
  db: D1Database,
  safeBind: SafeBind,
  user: User,
  inviteCode: string,
  secret?: string
): Promise<boolean> {
  const stmt = db.prepare(
    `INSERT INTO users(${USER_WRITE_COLUMNS.join(', ')}) ` +
    `SELECT ${USER_WRITE_COLUMNS.map(() => '?').join(', ')} ` +
    "WHERE EXISTS (SELECT 1 FROM invites WHERE code IN (?, ?) AND status = 'used' AND used_by = ?) " +
    "AND EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND status = 'active')"
  );
  const result = await safeBind(
    stmt, ...await userInsertValues(user, secret), await inviteId(inviteCode), legacyInvitePlaintextArm(inviteCode), user.id
  ).run();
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
// deep4320: the UPDATE also binds the snapshot's stored recovery-code
// value — a step-up rotation replaces the code without rotating the
// stamp, so stamp-only CAS would let the just-killed code strip every
// factor if recovery verified it before the rotation landed. Objects
// without a read snapshot keep the stamp-only guard.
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
  const readSnapshot = userSnapshots.get(user);
  const recoveryCas = readSnapshot ? ' AND totp_recovery_code IS ?' : '';
  const recoveryCasBinds = readSnapshot
    ? [readSnapshot[USER_WRITE_COLUMNS.indexOf('totp_recovery_code')] ?? null]
    : [];
  const [result] = await db.batch([
    db.prepare(
      'UPDATE users SET totp_secret = NULL, totp_recovery_code = ?, ' +
      'yubikey_key1 = NULL, yubikey_key2 = NULL, yubikey_key3 = NULL, ' +
      'yubikey_key4 = NULL, yubikey_key5 = NULL, yubikey_nfc = 0, ' +
      'api_key = NULL, security_stamp = ?, updated_at = ? ' +
      "WHERE id = ? AND security_stamp = ? AND status = 'active'" + recoveryCas
    ).bind(sealedRecoveryCode, user.securityStamp, user.updatedAt, user.id, previousSecurityStamp, ...recoveryCasBinds),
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

// deep3840: child rows are deleted explicitly in the same batch
// instead of relying on FK ON DELETE CASCADE — a reused/legacy D1
// whose tables were created without the FK clauses (or with
// foreign_keys off) would otherwise keep the deleted user's vault,
// sessions and trust material behind for a future account to inherit
// by id collision. Every child statement carries the same admin
// continuity guard as the users DELETE, so a refused self-delete
// leaves the account fully intact. Tables are existence-checked
// first: the backup signer/trusted tables are created lazily and a
// DELETE against a missing table would roll back the whole batch.
const USER_CHILD_DELETES: ReadonlyArray<{ table: string; sql: string; binds: number }> = [
  // Attachments hang off ciphers, used refresh tokens off the
  // refresh-token family: both subqueries must run before their
  // parent rows go.
  { table: 'attachments', binds: 1, sql: 'DELETE FROM attachments WHERE cipher_id IN (SELECT id FROM ciphers WHERE user_id = ?)' },
  { table: 'used_refresh_tokens', binds: 1, sql: 'DELETE FROM used_refresh_tokens WHERE family_id IN (SELECT family_id FROM refresh_tokens WHERE user_id = ? AND family_id IS NOT NULL)' },
  { table: 'ciphers', binds: 1, sql: 'DELETE FROM ciphers WHERE user_id = ?' },
  { table: 'folders', binds: 1, sql: 'DELETE FROM folders WHERE user_id = ?' },
  { table: 'sends', binds: 1, sql: 'DELETE FROM sends WHERE user_id = ?' },
  { table: 'domain_settings', binds: 1, sql: 'DELETE FROM domain_settings WHERE user_id = ?' },
  { table: 'devices', binds: 1, sql: 'DELETE FROM devices WHERE user_id = ?' },
  { table: 'refresh_tokens', binds: 1, sql: 'DELETE FROM refresh_tokens WHERE user_id = ?' },
  { table: 'trusted_two_factor_device_tokens', binds: 1, sql: 'DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ?' },
  { table: 'webauthn_credentials', binds: 1, sql: 'DELETE FROM webauthn_credentials WHERE user_id = ?' },
  { table: 'webauthn_challenges', binds: 1, sql: 'DELETE FROM webauthn_challenges WHERE user_id = ?' },
  { table: 'auth_requests', binds: 1, sql: 'DELETE FROM auth_requests WHERE user_id = ?' },
  { table: 'totp_login_replays', binds: 1, sql: 'DELETE FROM totp_login_replays WHERE user_id = ?' },
  { table: 'used_user_verification_tokens', binds: 1, sql: 'DELETE FROM used_user_verification_tokens WHERE user_id = ?' },
  { table: 'backup_key_pop_challenges', binds: 1, sql: 'DELETE FROM backup_key_pop_challenges WHERE user_id = ?' },
  { table: 'invites', binds: 1, sql: 'DELETE FROM invites WHERE created_by = ?' },
  // used_by mirrors the FK's ON DELETE SET NULL: another admin's
  // invite history survives, unlinked from the deleted account.
  { table: 'invites', binds: 1, sql: 'UPDATE invites SET used_by = NULL WHERE used_by = ?' },
  // Same for audit actors while other users remain; the empty-
  // instance cleanup below removes the logs entirely.
  { table: 'audit_logs', binds: 1, sql: 'UPDATE audit_logs SET actor_user_id = NULL WHERE actor_user_id = ?' },
  { table: 'user_revisions', binds: 1, sql: 'DELETE FROM user_revisions WHERE user_id = ?' },
  // After the vault tables: their quota AFTER DELETE triggers
  // upsert a usage row for the owner, which must not survive.
  { table: 'user_vault_usage', binds: 1, sql: 'DELETE FROM user_vault_usage WHERE user_id = ?' },
];

// Instance-level residue cleared only when the delete empties the
// instance, so a new first admin (registration reopens to whoever
// holds ADMIN_SETUP_KEY) inherits neither the old backup
// destination/schedule/signer/trusted pins nor the audit trail.
// Config keeps only schema.version and registered; every other key
// (backup.settings.v1, backup runtime/job/lock, audit settings,
// yubico credentials, push installation, restore markers, ...)
// goes. Rate-limit and replay tables deliberately stay: wiping
// them would reset throttling for the reopened registration.
const INSTANCE_CLEANUP_TABLES = [
  'backup_public_keys',
  'backup_signer_key',
  // deep25440 E4: the v2 signer table is the same trust anchor;
  // leaving it would hand the signer to the next first admin.
  'backup_signer_key_v2',
  // slh-dual: the SLH-DSA leg is the same trust anchor.
  'backup_signer_slh_key',
  'backup_trusted_signer_keys',
  'backup_trust_anchor_state',
] as const;

export async function deleteUserById(
  db: D1Database,
  id: string,
  options: { requireAdminContinuity?: boolean; forbidAdminTarget?: boolean } = {}
): Promise<boolean> {
  // Admin self-delete guard, evaluated inside every statement: rows
  // only go if the instance is left either empty (single-user wipe)
  // or with another active admin. A concurrent registration or admin
  // removal between the handler's check and this batch therefore
  // cannot orphan the instance without an administrator, and a
  // refused delete cannot strip the account's child rows either.
  // deep122640 H2: forbidAdminTarget is the same shape for
  // deleting ANOTHER user — every child statement and the users
  // DELETE carry it, so a target promoted to admin after the
  // handler's fresh read keeps its account and child rows whole.
  const guard = (options.requireAdminContinuity
    ? ' AND (NOT EXISTS (SELECT 1 FROM users WHERE id <> ?) ' +
      "OR EXISTS (SELECT 1 FROM users WHERE id <> ? AND role = 'admin' AND status = 'active'))"
    : '')
    + (options.forbidAdminTarget
      ? " AND NOT EXISTS (SELECT 1 FROM users WHERE id = ? AND role = 'admin')"
      : '');
  const guardBinds = [
    ...(options.requireAdminContinuity ? [id, id] : []),
    ...(options.forbidAdminTarget ? [id] : []),
  ];

  const candidateTables = [
    ...new Set([
      ...USER_CHILD_DELETES.map((entry) => entry.table),
      'config',
      'audit_logs',
      ...INSTANCE_CLEANUP_TABLES,
    ]),
  ];
  const existing = await db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${candidateTables.map(() => '?').join(',')})`
    )
    .bind(...candidateTables)
    .all<{ name: string }>();
  const present = new Set((existing.results || []).map((row) => row.name));

  const statements: D1PreparedStatement[] = [];
  for (const entry of USER_CHILD_DELETES) {
    if (!present.has(entry.table)) continue;
    // The attachments/used-refresh subqueries read parent tables
    // that a partial legacy schema might not have.
    if (entry.table === 'attachments' && !present.has('ciphers')) continue;
    if (entry.table === 'used_refresh_tokens' && !present.has('refresh_tokens')) continue;
    statements.push(
      db.prepare(entry.sql + guard).bind(...Array(entry.binds).fill(id), ...guardBinds)
    );
  }
  const userDeleteIndex = statements.length;
  statements.push(db.prepare(`DELETE FROM users WHERE id = ?${guard}`).bind(id, ...guardBinds));

  // Empty-instance cleanup, gated on the users table actually being
  // empty after the delete above: a refused continuity guard or a
  // surviving user makes every statement here a no-op.
  const emptyGate = ' AND NOT EXISTS (SELECT 1 FROM users)';
  if (present.has('config')) {
    statements.push(db.prepare(
      "DELETE FROM config WHERE key NOT IN ('schema.version', 'registered')" + emptyGate
    ));
  }
  if (present.has('audit_logs')) {
    statements.push(db.prepare('DELETE FROM audit_logs WHERE 1 = 1' + emptyGate));
  }
  for (const table of INSTANCE_CLEANUP_TABLES) {
    if (present.has(table)) {
      statements.push(db.prepare(`DELETE FROM ${table} WHERE 1 = 1${emptyGate}`));
    }
  }

  const results = await db.batch(statements);
  return (results[userDeleteIndex]?.meta.changes ?? 0) > 0;
}
