import type { AccountPasskeyChallenge, AccountPasskeyChallengeScope, AccountPasskeyCredential } from '../types';

type SafeBindFn = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;

// Keyed by database handle: a bare boolean would skip table creation
// for a different database in the same isolate (tests, DB rebinding).
const accountPasskeySchemaReadyFor = new WeakSet<D1Database>();

// The schema bootstrap (storage-schema.ts) creates these tables and
// columns; after initializeDatabase verifies it, cold isolates must
// not re-run the CREATE/PRAGMA/index round trips on first login.
export function markAccountPasskeySchemaReady(db: D1Database): void {
  if (db && typeof db === 'object') accountPasskeySchemaReadyFor.add(db);
}

export function accountPasskeySchemaReady(db: D1Database): boolean {
  return Boolean(db && typeof db === 'object' && accountPasskeySchemaReadyFor.has(db));
}

const ACCOUNT_PASSKEY_CREDENTIAL_COLUMN_DEFS = [
  { name: 'id', sql: 'id TEXT' },
  { name: 'user_id', sql: "user_id TEXT NOT NULL DEFAULT ''" },
  { name: 'purpose', sql: "purpose TEXT NOT NULL DEFAULT 'login'" },
  { name: 'name', sql: "name TEXT NOT NULL DEFAULT 'Account passkey'" },
  { name: 'public_key', sql: "public_key TEXT NOT NULL DEFAULT ''" },
  { name: 'credential_id', sql: "credential_id TEXT NOT NULL DEFAULT ''" },
  { name: 'counter', sql: 'counter INTEGER NOT NULL DEFAULT 0' },
  { name: 'type', sql: 'type TEXT' },
  { name: 'aa_guid', sql: 'aa_guid TEXT' },
  { name: 'transports', sql: 'transports TEXT' },
  { name: 'encrypted_user_key', sql: 'encrypted_user_key TEXT' },
  { name: 'encrypted_public_key', sql: 'encrypted_public_key TEXT' },
  { name: 'encrypted_private_key', sql: 'encrypted_private_key TEXT' },
  { name: 'encrypted_direct_user_key', sql: 'encrypted_direct_user_key TEXT' },
  { name: 'mlkem_public_key', sql: 'mlkem_public_key TEXT' },
  { name: 'mlkem_encrypted_private_key', sql: 'mlkem_encrypted_private_key TEXT' },
  { name: 'mlkem_encrypted_user_key', sql: 'mlkem_encrypted_user_key TEXT' },
  { name: 'supports_prf', sql: 'supports_prf INTEGER NOT NULL DEFAULT 0' },
  { name: 'created_at', sql: "created_at TEXT NOT NULL DEFAULT ''" },
  { name: 'updated_at', sql: "updated_at TEXT NOT NULL DEFAULT ''" },
] as const;

const ACCOUNT_PASSKEY_CHALLENGE_COLUMNS = [
  'challenge_hash',
  'scope',
  'user_id',
  'expires_at',
  'used_at',
  'created_at',
  'factor_state',
] as const;

// deep1200: PRAGMA-then-ALTER races a concurrent isolate; a
// duplicate column means the postcondition already holds.
async function addColumnIfMissing(db: D1Database, alterSql: string): Promise<void> {
  try {
    await db.prepare(alterSql).run();
  } catch (error) {
    const message = error instanceof Error ? error.message.toLowerCase() : String(error);
    if (!message.includes('duplicate column')) throw error;
  }
}

async function tableColumns(db: D1Database, tableName: 'webauthn_credentials' | 'webauthn_challenges'): Promise<Set<string>> {
  const result = await db.prepare(`PRAGMA table_info(${tableName})`).all<{ name: string }>();
  return new Set((result.results || []).map((row) => String(row.name || '').trim()).filter(Boolean));
}

export async function ensureAccountPasskeySchema(db: D1Database): Promise<void> {
  if (db && typeof db === 'object' && accountPasskeySchemaReadyFor.has(db)) return;

  await db
    .prepare(
      'CREATE TABLE IF NOT EXISTS webauthn_credentials (' +
        "id TEXT PRIMARY KEY, user_id TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT 'login', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_id TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0, " +
        'type TEXT, aa_guid TEXT, transports TEXT, encrypted_user_key TEXT, encrypted_public_key TEXT, encrypted_private_key TEXT, encrypted_direct_user_key TEXT, ' +
        'mlkem_public_key TEXT, mlkem_encrypted_private_key TEXT, mlkem_encrypted_user_key TEXT, supports_prf INTEGER NOT NULL DEFAULT 0, ' +
        'created_at TEXT NOT NULL, updated_at TEXT NOT NULL, ' +
        'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)'
    )
    .run();
  let credentialColumns = await tableColumns(db, 'webauthn_credentials');
  for (const column of ACCOUNT_PASSKEY_CREDENTIAL_COLUMN_DEFS) {
    if (!credentialColumns.has(column.name)) {
      await addColumnIfMissing(db, `ALTER TABLE webauthn_credentials ADD COLUMN ${column.sql}`);
    }
  }
  credentialColumns = await tableColumns(db, 'webauthn_credentials');
  if (!credentialColumns.has('credential_id')) {
    throw new Error('webauthn_credentials schema is missing credential_id');
  }
  await db.prepare('CREATE UNIQUE INDEX IF NOT EXISTS idx_webauthn_credentials_id ON webauthn_credentials(id)').run();
  await db.prepare('CREATE UNIQUE INDEX IF NOT EXISTS idx_webauthn_credentials_credential_id ON webauthn_credentials(credential_id)').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id)').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_updated ON webauthn_credentials(user_id, updated_at)').run();

  await db
    .prepare(
      'CREATE TABLE IF NOT EXISTS webauthn_challenges (' +
        'challenge_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, user_id TEXT, expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, factor_state TEXT)'
    )
    .run();
  let challengeColumns = await tableColumns(db, 'webauthn_challenges');
  if (!challengeColumns.has('factor_state')) {
    await addColumnIfMissing(db, 'ALTER TABLE webauthn_challenges ADD COLUMN factor_state TEXT');
    challengeColumns = await tableColumns(db, 'webauthn_challenges');
  }
  const challengeSchemaComplete = ACCOUNT_PASSKEY_CHALLENGE_COLUMNS.every((column) => challengeColumns.has(column));
  if (!challengeSchemaComplete) {
    await db.prepare('DROP TABLE IF EXISTS webauthn_challenges').run();
    await db
      .prepare(
        'CREATE TABLE webauthn_challenges (' +
          'challenge_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, user_id TEXT, expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, factor_state TEXT)'
      )
      .run();
  }
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_user_scope ON webauthn_challenges(user_id, scope)').run();

  if (db && typeof db === 'object') accountPasskeySchemaReadyFor.add(db);
}

function parseTransports(value: string | null): string[] | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value);
    if (!Array.isArray(parsed)) return null;
    const allowed = new Set(['usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card', 'cable']);
    const transports = [...new Set(parsed
      .map((item) => String(item || '').trim().toLowerCase())
      .filter((item) => allowed.has(item)))];
    return transports.length ? transports : null;
  } catch {
    return null;
  }
}

export function mapCredentialRow(row: {
  id: string;
  user_id: string;
  purpose?: string | null;
  name: string;
  public_key: string;
  credential_id: string;
  counter: number;
  type: string | null;
  aa_guid: string | null;
  transports: string | null;
  encrypted_user_key: string | null;
  encrypted_public_key: string | null;
  encrypted_private_key: string | null;
  encrypted_direct_user_key: string | null;
  mlkem_public_key?: string | null;
  mlkem_encrypted_private_key?: string | null;
  mlkem_encrypted_user_key?: string | null;
  supports_prf: number;
  created_at: string;
  updated_at: string;
}): AccountPasskeyCredential {
  return {
    id: row.id,
    userId: row.user_id,
    purpose: row.purpose === 'twoFactor' ? 'twoFactor' : 'login',
    name: row.name,
    publicKey: row.public_key,
    credentialId: row.credential_id,
    counter: Number(row.counter || 0),
    type: row.type ?? null,
    aaGuid: row.aa_guid ?? null,
    transports: parseTransports(row.transports),
    encryptedUserKey: row.encrypted_user_key ?? null,
    encryptedPublicKey: row.encrypted_public_key ?? null,
    encryptedPrivateKey: row.encrypted_private_key ?? null,
    encryptedDirectUserKey: row.encrypted_direct_user_key ?? null,
    mlkemPublicKey: row.mlkem_public_key ?? null,
    mlkemEncryptedPrivateKey: row.mlkem_encrypted_private_key ?? null,
    mlkemEncryptedUserKey: row.mlkem_encrypted_user_key ?? null,
    supportsPrf: !!row.supports_prf,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapChallengeRow(row: {
  challenge_hash: string;
  scope: AccountPasskeyChallengeScope;
  user_id: string | null;
  expires_at: number;
  used_at: number | null;
  created_at: number;
  factor_state?: string | null;
}): AccountPasskeyChallenge {
  return {
    challengeHash: row.challenge_hash,
    scope: row.scope,
    userId: row.user_id ?? null,
    expiresAt: Number(row.expires_at || 0),
    usedAt: row.used_at == null ? null : Number(row.used_at),
    createdAt: Number(row.created_at || 0),
    factorState: row.factor_state ?? null,
  };
}

// deep2160: per-purpose credential cap, enforced atomically in
// the INSERT below (the handlers' count check alone races: two
// concurrent registrations at cap-1 both passed it).
export const MAX_ACCOUNT_PASSKEY_CREDENTIALS_PER_PURPOSE = 5;

export async function saveAccountPasskeyCredential(
  db: D1Database,
  safeBind: SafeBindFn,
  // deep2760: login-passkey registration passes the security stamp
  // it verified against; the INSERT then only lands while the user
  // is still active with that stamp (a ban / password or factor
  // change mid-registration must not leave a planted login factor).
  credential: AccountPasskeyCredential & { expectedSecurityStamp?: string }
): Promise<boolean> {
  await ensureAccountPasskeySchema(db);
  const result = await safeBind(
    db.prepare(
      'INSERT INTO webauthn_credentials(' +
        'id, user_id, purpose, name, public_key, credential_id, counter, type, aa_guid, transports, ' +
        'encrypted_user_key, encrypted_public_key, encrypted_private_key, encrypted_direct_user_key, ' +
        'mlkem_public_key, mlkem_encrypted_private_key, mlkem_encrypted_user_key, supports_prf, created_at, updated_at' +
        ') SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
        'WHERE (EXISTS (SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ? AND purpose = ?) ' +
        'OR (SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ? AND purpose = ?) < ?) ' +
        "AND (? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active' AND security_stamp = ?)) " +
        'ON CONFLICT(id) DO UPDATE SET ' +
        'name=excluded.name, public_key=excluded.public_key, credential_id=excluded.credential_id, counter=MAX(webauthn_credentials.counter, excluded.counter), ' +
        'type=excluded.type, aa_guid=excluded.aa_guid, transports=excluded.transports, encrypted_user_key=excluded.encrypted_user_key, ' +
        'encrypted_public_key=excluded.encrypted_public_key, encrypted_private_key=excluded.encrypted_private_key, encrypted_direct_user_key=excluded.encrypted_direct_user_key, ' +
        'mlkem_public_key=excluded.mlkem_public_key, mlkem_encrypted_private_key=excluded.mlkem_encrypted_private_key, mlkem_encrypted_user_key=excluded.mlkem_encrypted_user_key, supports_prf=excluded.supports_prf, updated_at=excluded.updated_at ' +
        'WHERE webauthn_credentials.user_id = excluded.user_id AND webauthn_credentials.purpose = excluded.purpose'
    ),
    credential.id,
    credential.userId,
    credential.purpose,
    credential.name,
    credential.publicKey,
    credential.credentialId,
    credential.counter,
    credential.type,
    credential.aaGuid,
    credential.transports ? JSON.stringify(credential.transports) : null,
    credential.encryptedUserKey,
    credential.encryptedPublicKey,
    credential.encryptedPrivateKey,
    credential.encryptedDirectUserKey,
    credential.mlkemPublicKey ?? null,
    credential.mlkemEncryptedPrivateKey ?? null,
    credential.mlkemEncryptedUserKey ?? null,
    credential.supportsPrf ? 1 : 0,
    credential.createdAt,
    credential.updatedAt,
    credential.id,
    credential.userId,
    credential.purpose,
    credential.userId,
    credential.purpose,
    MAX_ACCOUNT_PASSKEY_CREDENTIALS_PER_PURPOSE,
    credential.expectedSecurityStamp ?? null,
    credential.userId,
    credential.expectedSecurityStamp ?? null
  ).run();
  // D1 meta.changes counts trigger writes too; success is >= 1.
  return Number(result.meta?.changes ?? 0) >= 1;
}

export async function listAccountPasskeyCredentialsByUserId(
  db: D1Database,
  userId: string,
  purpose: AccountPasskeyCredential['purpose'] = 'login'
): Promise<AccountPasskeyCredential[]> {
  await ensureAccountPasskeySchema(db);
  const rows = await db
    .prepare('SELECT * FROM webauthn_credentials WHERE user_id = ? AND purpose = ? ORDER BY created_at ASC, id ASC')
    .bind(userId, purpose)
    .all<any>();
  return (rows.results || []).map(mapCredentialRow);
}

export async function listAllAccountPasskeyCredentialsByUserId(
  db: D1Database,
  userId: string
): Promise<AccountPasskeyCredential[]> {
  await ensureAccountPasskeySchema(db);
  const rows = await db
    .prepare('SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC, id ASC')
    .bind(userId)
    .all<any>();
  return (rows.results || []).map(mapCredentialRow);
}

export async function getAccountPasskeyCredentialById(
  db: D1Database,
  userId: string,
  id: string
): Promise<AccountPasskeyCredential | null> {
  await ensureAccountPasskeySchema(db);
  const row = await db
    .prepare('SELECT * FROM webauthn_credentials WHERE user_id = ? AND id = ? LIMIT 1')
    .bind(userId, id)
    .first<any>();
  return row ? mapCredentialRow(row) : null;
}

export async function getAccountPasskeyCredentialByCredentialId(
  db: D1Database,
  credentialId: string
): Promise<AccountPasskeyCredential | null> {
  await ensureAccountPasskeySchema(db);
  const row = await db
    .prepare('SELECT * FROM webauthn_credentials WHERE credential_id = ? LIMIT 1')
    .bind(credentialId)
    .first<any>();
  return row ? mapCredentialRow(row) : null;
}

export async function countAccountPasskeyCredentialsByUserId(
  db: D1Database,
  userId: string,
  purpose: AccountPasskeyCredential['purpose'] = 'login'
): Promise<number> {
  await ensureAccountPasskeySchema(db);
  const row = await db
    .prepare('SELECT COUNT(*) AS count FROM webauthn_credentials WHERE user_id = ? AND purpose = ?')
    .bind(userId, purpose)
    .first<{ count: number }>();
  return Number(row?.count || 0);
}

export async function updateAccountPasskeyCounter(
  db: D1Database,
  userId: string,
  credentialId: string,
  counter: number,
  updatedAt: string
): Promise<void> {
  await ensureAccountPasskeySchema(db);
  // Monotonic guard: a replayed/older assertion (or a racing request
  // that verified first) must never roll the stored counter back.
  // Counter 0 means the authenticator does not support counters;
  // 0 -> 0 still refreshes updated_at, 0 never overwrites a real value.
  await db
    .prepare(
      'UPDATE webauthn_credentials SET counter = MAX(counter, ?), updated_at = ? ' +
      'WHERE user_id = ? AND credential_id = ? AND (? > counter OR (? = 0 AND counter = 0))'
    )
    .bind(counter, updatedAt, userId, credentialId, counter, counter)
    .run();
}

export async function updateAccountPasskeyEncryption(
  db: D1Database,
  userId: string,
  credentialId: string,
  encryptedUserKey: string | null,
  encryptedPublicKey: string | null,
  encryptedPrivateKey: string | null,
  encryptedDirectUserKey: string | null,
  mlkemPublicKey: string | null,
  mlkemEncryptedPrivateKey: string | null,
  mlkemEncryptedUserKey: string | null,
  updatedAt: string,
  expectedUpdatedAt?: string | null
): Promise<boolean> {
  await ensureAccountPasskeySchema(db);
  // deep2520: optional CAS on the version the caller re-read after
  // the assertion, so a concurrent key-set update (or delete +
  // re-register) is not silently overwritten by a stale one.
  // deep6000: clearing every wrapping (key rotation) must not
  // keep reporting supports_prf = 1 with no material behind it.
  const supportsPrf = [encryptedUserKey, encryptedPublicKey, encryptedPrivateKey,
    encryptedDirectUserKey, mlkemPublicKey, mlkemEncryptedPrivateKey, mlkemEncryptedUserKey]
    .some((value) => value != null) ? 1 : 0;
  const result = await db
    .prepare(
      'UPDATE webauthn_credentials SET encrypted_user_key = ?, encrypted_public_key = ?, encrypted_private_key = ?, encrypted_direct_user_key = ?, ' +
        'mlkem_public_key = ?, mlkem_encrypted_private_key = ?, mlkem_encrypted_user_key = ?, supports_prf = ?, updated_at = ? ' +
        "WHERE user_id = ? AND credential_id = ? AND purpose = 'login' AND (? IS NULL OR updated_at = ?)"
    )
    .bind(encryptedUserKey, encryptedPublicKey, encryptedPrivateKey, encryptedDirectUserKey, mlkemPublicKey, mlkemEncryptedPrivateKey, mlkemEncryptedUserKey, supportsPrf, updatedAt, userId, credentialId, expectedUpdatedAt ?? null, expectedUpdatedAt ?? null)
    .run();
  return Number(result.meta.changes || 0) > 0;
}

export async function deleteAccountPasskeyCredential(
  db: D1Database,
  userId: string,
  id: string,
  purpose: AccountPasskeyCredential['purpose'] = 'login'
): Promise<boolean> {
  await ensureAccountPasskeySchema(db);
  const result = await db
    .prepare('DELETE FROM webauthn_credentials WHERE user_id = ? AND id = ? AND purpose = ?')
    .bind(userId, id, purpose)
    .run();
  return Number(result.meta.changes || 0) > 0;
}

// deep840 A3: total live-challenge cap. The unauthenticated assertion
// options endpoint mints a row per call; without a cap it is an
// unbounded D1 write amplifier. Callers surface false as 429.
export const MAX_LIVE_PASSKEY_CHALLENGES = 1024;
// deep1320: per-scope sub-caps inside the global cap, so the
// unauthenticated Authentication scope cannot fill the whole table
// and starve authenticated registration/step-up scopes (and vice
// versa). A per-user sub-cap bounds one account's live rows.
export const MAX_LIVE_PASSKEY_CHALLENGES_UNAUTHENTICATED = 256;
export const MAX_LIVE_PASSKEY_CHALLENGES_PER_SCOPE = 512;
export const MAX_LIVE_PASSKEY_CHALLENGES_PER_USER = 64;

export async function saveAccountPasskeyChallenge(
  db: D1Database,
  challenge: AccountPasskeyChallenge
): Promise<boolean> {
  await ensureAccountPasskeySchema(db);
  const now = Date.now();
  await db.prepare('DELETE FROM webauthn_challenges WHERE expires_at < ? OR used_at IS NOT NULL').bind(now).run();
  // Atomic cap (deep1200): the count check rides inside the INSERT
  // as a single statement, so concurrent issuances cannot each
  // pass a separate COUNT(*) and overshoot the cap together. The
  // count only includes live rows, so expired/used rows a racing
  // cleanup has not swept yet do not block issuance. A colliding
  // challenge hash still never overwrites an existing (possibly
  // other-user/scope) row (deep1080), and changes === 0 — cap
  // reached or collision — now reports false instead of claiming
  // a challenge was stored when none was.
  // deep2400: when a scope/per-user cap is full, evict the oldest
  // live challenges instead of refusing the new one — otherwise two
  // IPs can fill the unauthenticated scope and lock out Passkey
  // login for everyone until expiry.
  await db.prepare(
    'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
    'SELECT challenge_hash FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND scope = ? ' +
    'ORDER BY created_at ASC LIMIT MAX(0, (SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND scope = ?) - ? + 1))'
  ).bind(now, challenge.scope, now, challenge.scope,
    challenge.scope === 'Authentication' ? MAX_LIVE_PASSKEY_CHALLENGES_UNAUTHENTICATED : MAX_LIVE_PASSKEY_CHALLENGES_PER_SCOPE).run();
  if (challenge.userId) {
    await db.prepare(
      'DELETE FROM webauthn_challenges WHERE challenge_hash IN (' +
      'SELECT challenge_hash FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND user_id = ? ' +
      // deep6000: evict same-scope rows first — repeated login
      // challenges (minted on correct password alone) must not
      // squeeze out the owner's in-flight registration/update
      // challenge of another scope.
      'ORDER BY CASE WHEN scope = ? THEN 0 ELSE 1 END, created_at ASC LIMIT MAX(0, (SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND user_id = ?) - ? + 1))'
    ).bind(now, challenge.userId, challenge.scope, now, challenge.userId, MAX_LIVE_PASSKEY_CHALLENGES_PER_USER).run();
  }
  const scopeCap = challenge.scope === 'Authentication'
    ? MAX_LIVE_PASSKEY_CHALLENGES_UNAUTHENTICATED
    : MAX_LIVE_PASSKEY_CHALLENGES_PER_SCOPE;
  const result = await db
    .prepare(
      'INSERT INTO webauthn_challenges(challenge_hash, scope, user_id, expires_at, used_at, created_at, factor_state) ' +
        'SELECT ?, ?, ?, ?, ?, ?, ? ' +
        'WHERE (SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL) < ? ' +
        'AND (SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND scope = ?) < ? ' +
        'AND (? IS NULL OR (SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at >= ? AND used_at IS NULL AND user_id = ?) < ?) ' +
        'ON CONFLICT(challenge_hash) DO NOTHING'
    )
    .bind(
      challenge.challengeHash,
      challenge.scope,
      challenge.userId,
      challenge.expiresAt,
      challenge.usedAt,
      challenge.createdAt,
      challenge.factorState ?? null,
      now,
      MAX_LIVE_PASSKEY_CHALLENGES,
      now,
      challenge.scope,
      scopeCap,
      challenge.userId,
      now,
      challenge.userId,
      MAX_LIVE_PASSKEY_CHALLENGES_PER_USER
    )
    .run();
  return Number(result.meta.changes || 0) > 0;
}

// deep840 A10: read a live challenge without consuming it, so the
// assertion/registration can be verified first and the challenge
// consumed only on success (a failed attempt must not burn it).
export async function peekAccountPasskeyChallenge(
  db: D1Database,
  challengeHash: string,
  scope: AccountPasskeyChallengeScope,
  userId: string | null,
  nowMs: number
): Promise<AccountPasskeyChallenge | null> {
  await ensureAccountPasskeySchema(db);
  const row = await db
    .prepare('SELECT * FROM webauthn_challenges WHERE challenge_hash = ? AND scope = ? LIMIT 1')
    .bind(challengeHash, scope)
    .first<any>();
  if (!row) return null;
  const challenge = mapChallengeRow(row);
  if (challenge.usedAt != null || challenge.expiresAt < nowMs) return null;
  if (userId !== null && challenge.userId !== userId) return null;
  if (userId === null && challenge.userId !== null) return null;
  return challenge;
}

export async function consumeAccountPasskeyChallenge(
  db: D1Database,
  challengeHash: string,
  scope: AccountPasskeyChallengeScope,
  userId: string | null,
  nowMs: number
): Promise<AccountPasskeyChallenge | null> {
  await ensureAccountPasskeySchema(db);
  const row = await db
    .prepare('SELECT * FROM webauthn_challenges WHERE challenge_hash = ? AND scope = ? LIMIT 1')
    .bind(challengeHash, scope)
    .first<any>();
  if (!row) return null;
  const challenge = mapChallengeRow(row);
  if (challenge.usedAt != null || challenge.expiresAt < nowMs) return null;
  if (userId !== null && challenge.userId !== userId) return null;
  if (userId === null && challenge.userId !== null) return null;

  const result = await db
    .prepare('UPDATE webauthn_challenges SET used_at = ? WHERE challenge_hash = ? AND used_at IS NULL')
    .bind(nowMs, challengeHash)
    .run();
  if (Number(result.meta.changes || 0) <= 0) return null;
  return { ...challenge, usedAt: nowMs };
}
