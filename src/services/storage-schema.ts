// IMPORTANT:
// This is the runtime D1 schema bootstrap. Keep it in sync with
// migrations/0001_init.sql. Any new table/column/index must be added to both
// places together.
//
// WHEN CHANGING THIS:
// - Bump STORAGE_SCHEMA_VERSION in src/services/storage.ts so existing installs
//   rerun these idempotent statements.
// - If the new table stores persistent data, update the backup export/import
//   contract in src/services/backup-archive.ts and backup-import.ts.
// - Keep statements idempotent; D1 may execute them again on later requests.
import { STORAGE_QUOTA_TRIGGERS, VAULT_DATA_QUOTA_TRIGGERS } from './storage-quota';

const SCHEMA_STATEMENTS: readonly string[] = [
  'CREATE TABLE IF NOT EXISTS users (' +
  'id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, master_password_hint TEXT, master_password_hash TEXT NOT NULL, ' +
  'key TEXT NOT NULL, private_key TEXT, public_key TEXT, account_signatures TEXT, kdf_type INTEGER NOT NULL, ' +
  'kdf_iterations INTEGER NOT NULL, kdf_memory INTEGER, kdf_parallelism INTEGER, ' +
  'security_stamp TEXT NOT NULL, role TEXT NOT NULL DEFAULT \'user\', status TEXT NOT NULL DEFAULT \'active\', verify_devices INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, totp_recovery_code TEXT, yubikey_key1 TEXT, yubikey_key2 TEXT, yubikey_key3 TEXT, yubikey_key4 TEXT, yubikey_key5 TEXT, yubikey_nfc INTEGER NOT NULL DEFAULT 0, api_key TEXT, user_key_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)',
  'ALTER TABLE users ADD COLUMN master_password_hint TEXT',
  'ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT \'user\'',
  'ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT \'active\'',
  'ALTER TABLE users ADD COLUMN verify_devices INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN totp_secret TEXT',
  'ALTER TABLE users ADD COLUMN totp_recovery_code TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_key1 TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_key2 TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_key3 TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_key4 TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_key5 TEXT',
  'ALTER TABLE users ADD COLUMN yubikey_nfc INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN api_key TEXT',
  'ALTER TABLE users ADD COLUMN user_key_id TEXT',
  'ALTER TABLE users ADD COLUMN account_signatures TEXT',
  'ALTER TABLE users ADD COLUMN private_key TEXT',
  'ALTER TABLE users ADD COLUMN public_key TEXT',
  'ALTER TABLE users ADD COLUMN kdf_memory INTEGER',
  'ALTER TABLE users ADD COLUMN kdf_parallelism INTEGER',

  'CREATE TABLE IF NOT EXISTS domain_settings (' +
  'user_id TEXT PRIMARY KEY, equivalent_domains TEXT NOT NULL DEFAULT \'[]\', custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT NOT NULL DEFAULT \'[]\', updated_at TEXT NOT NULL, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  // deep115440 batch10: nullable, no default (CREATE above matches
  // since closeout3, so a NULL row restored into a fresh instance
  // is accepted exactly as on a legacy one). A legacy equivalent-only row must read
  // back NULL so the mapper synthesizes custom rules from
  // equivalent_domains; a materialized '[]' is a valid "owner
  // deleted every rule" value and would shadow that fallback.
  'ALTER TABLE domain_settings ADD COLUMN custom_equivalent_domains TEXT',
  'ALTER TABLE domain_settings ADD COLUMN excluded_global_equivalent_domains TEXT NOT NULL DEFAULT \'[]\'',

  'CREATE TABLE IF NOT EXISTS user_revisions (' +
  'user_id TEXT PRIMARY KEY, revision_date TEXT NOT NULL, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',

  'CREATE TABLE IF NOT EXISTS ciphers (' +
  'id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL, folder_id TEXT, name TEXT, notes TEXT, ' +
  'favorite INTEGER, data TEXT NOT NULL, reprompt INTEGER, key TEXT, ' +
  'created_at TEXT NOT NULL, updated_at TEXT NOT NULL, archived_at TEXT, deleted_at TEXT, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'ALTER TABLE ciphers ADD COLUMN archived_at TEXT',
  'ALTER TABLE ciphers ADD COLUMN folder_id TEXT',
  'ALTER TABLE ciphers ADD COLUMN notes TEXT',
  // deep115440 batch10: nullable, no default (CREATE above matches
  // since closeout3). A legacy row's favorite lives in the data
  // JSON and the mapper falls back to it only when the column is
  // NULL; a materialized 0 would shadow it and unfavorite the item.
  'ALTER TABLE ciphers ADD COLUMN favorite INTEGER',
  'ALTER TABLE ciphers ADD COLUMN reprompt INTEGER',
  'ALTER TABLE ciphers ADD COLUMN key TEXT',
  'ALTER TABLE ciphers ADD COLUMN deleted_at TEXT',
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_updated ON ciphers(user_id, updated_at)',
  // deep3840: create-dedupe scans user_id + created_at >= ? (and
  // orders by created_at); without this index it walks every cipher
  // the user owns on each create.
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_created ON ciphers(user_id, created_at)',
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_archived ON ciphers(user_id, archived_at)',
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_deleted ON ciphers(user_id, deleted_at)',
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_deleted_updated ON ciphers(user_id, deleted_at, updated_at)',
  'CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder ON ciphers(user_id, folder_id)',

  'CREATE TABLE IF NOT EXISTS folders (' +
  'id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'CREATE INDEX IF NOT EXISTS idx_folders_user_updated ON folders(user_id, updated_at)',

  'CREATE TABLE IF NOT EXISTS attachments (' +
  'id TEXT PRIMARY KEY, cipher_id TEXT NOT NULL, file_name TEXT NOT NULL, size INTEGER NOT NULL, ' +
  'size_name TEXT NOT NULL, key TEXT, upload_pending INTEGER NOT NULL DEFAULT 0, upload_pending_since INTEGER, ' +
  'FOREIGN KEY (cipher_id) REFERENCES ciphers(id) ON DELETE CASCADE)',
  // Only newly issued uploads are writable. Existing and restored files stay closed.
  'ALTER TABLE attachments ADD COLUMN upload_pending INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE attachments ADD COLUMN upload_pending_since INTEGER',
  'ALTER TABLE attachments ADD COLUMN key TEXT',
  // Pending rows that predate the timestamp start their TTL at upgrade
  // time instead of being treated as infinitely old (or never expiring).
  // deep31440: claimed rows (2) with a NULL timestamp could never
  // be reclaimed either; backfill both states.
  "UPDATE attachments SET upload_pending_since = CAST(strftime('%s','now') AS INTEGER) * 1000 WHERE upload_pending IN (1, 2) AND upload_pending_since IS NULL",
  'CREATE INDEX IF NOT EXISTS idx_attachments_cipher ON attachments(cipher_id)',

  'CREATE TABLE IF NOT EXISTS sends (' +
  'id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL, name TEXT NOT NULL, notes TEXT, data TEXT NOT NULL, ' +
  'key TEXT NOT NULL, password_hash TEXT, password_salt TEXT, password_iterations INTEGER, auth_type INTEGER NOT NULL DEFAULT 2, emails TEXT, ' +
  'max_access_count INTEGER, access_count INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, hide_email INTEGER, ' +
  'created_at TEXT NOT NULL, updated_at TEXT NOT NULL, expiration_date TEXT, deletion_date TEXT NOT NULL, ' +
  'file_upload_pending INTEGER NOT NULL DEFAULT 0, file_upload_pending_since INTEGER, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'ALTER TABLE sends ADD COLUMN auth_type INTEGER NOT NULL DEFAULT 2',
  'ALTER TABLE sends ADD COLUMN emails TEXT',
  // Only newly issued file Sends are writable. Existing rows default
  // to completed/closed, so their stored blob can never be overwritten
  // through the upload routes after the upgrade.
  'ALTER TABLE sends ADD COLUMN file_upload_pending INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE sends ADD COLUMN file_upload_pending_since INTEGER',
  'ALTER TABLE sends ADD COLUMN key TEXT NOT NULL DEFAULT \'\'',
  'ALTER TABLE sends ADD COLUMN password_hash TEXT',
  'ALTER TABLE sends ADD COLUMN password_salt TEXT',
  'ALTER TABLE sends ADD COLUMN password_iterations INTEGER',
  'ALTER TABLE sends ADD COLUMN max_access_count INTEGER',
  'ALTER TABLE sends ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE sends ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE sends ADD COLUMN hide_email INTEGER',
  'ALTER TABLE sends ADD COLUMN expiration_date TEXT',
  'ALTER TABLE sends ADD COLUMN deletion_date TEXT NOT NULL DEFAULT \'\'',
  'ALTER TABLE sends ADD COLUMN notes TEXT',
  'CREATE INDEX IF NOT EXISTS idx_sends_user_updated ON sends(user_id, updated_at)',
  'CREATE INDEX IF NOT EXISTS idx_sends_user_deletion ON sends(user_id, deletion_date)',
  'CREATE INDEX IF NOT EXISTS idx_sends_user_updated_id ON sends(user_id, updated_at, id)',

  'CREATE TABLE IF NOT EXISTS refresh_tokens (' +
  'token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, device_identifier TEXT, device_session_stamp TEXT, security_stamp TEXT, created_at INTEGER, last_used_at INTEGER, absolute_expires_at INTEGER, client_type TEXT, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id)',
  'ALTER TABLE refresh_tokens ADD COLUMN device_identifier TEXT',
  'ALTER TABLE refresh_tokens ADD COLUMN device_session_stamp TEXT',
  'ALTER TABLE refresh_tokens ADD COLUMN security_stamp TEXT',
  'ALTER TABLE refresh_tokens ADD COLUMN created_at INTEGER',
  'ALTER TABLE refresh_tokens ADD COLUMN last_used_at INTEGER',
  'ALTER TABLE refresh_tokens ADD COLUMN absolute_expires_at INTEGER',
  'ALTER TABLE refresh_tokens ADD COLUMN client_type TEXT',
  'ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT',
  'CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id)',
  'CREATE TABLE IF NOT EXISTS used_refresh_tokens (' +
  'token TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES refresh_tokens(family_id) ON DELETE CASCADE, used_at INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS idx_used_refresh_tokens_family ON used_refresh_tokens(family_id)',
  'CREATE TRIGGER IF NOT EXISTS record_refresh_rotation AFTER UPDATE OF token ON refresh_tokens ' +
  'WHEN OLD.token <> NEW.token BEGIN ' +
  'INSERT INTO used_refresh_tokens(token, family_id, used_at) VALUES(OLD.token, NEW.family_id, NEW.last_used_at); END',
  "DELETE FROM refresh_tokens WHERE security_stamp IS NULL OR security_stamp = '' OR absolute_expires_at IS NULL",
  "UPDATE refresh_tokens SET created_at = CAST(strftime('%s','now') AS INTEGER) * 1000 WHERE created_at IS NULL",
  "UPDATE refresh_tokens SET last_used_at = created_at WHERE last_used_at IS NULL",
  'UPDATE refresh_tokens SET absolute_expires_at = expires_at WHERE absolute_expires_at IS NULL',

  'CREATE TABLE IF NOT EXISTS invites (' +
  'code TEXT PRIMARY KEY, created_by TEXT NOT NULL, used_by TEXT, expires_at TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, ' +
  'FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE, ' +
  'FOREIGN KEY (used_by) REFERENCES users(id) ON DELETE SET NULL)',
  'ALTER TABLE invites ADD COLUMN used_by TEXT',
  'CREATE INDEX IF NOT EXISTS idx_invites_status_expires ON invites(status, expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_invites_created_by ON invites(created_by, created_at)',

  'CREATE TABLE IF NOT EXISTS audit_logs (' +
  'id TEXT PRIMARY KEY, actor_user_id TEXT, action TEXT NOT NULL, category TEXT NOT NULL DEFAULT \'system\', level TEXT NOT NULL DEFAULT \'info\', target_type TEXT, target_id TEXT, metadata TEXT, created_at TEXT NOT NULL, ' +
  'FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL)',
  'ALTER TABLE audit_logs ADD COLUMN category TEXT NOT NULL DEFAULT \'system\'',
  'ALTER TABLE audit_logs ADD COLUMN level TEXT NOT NULL DEFAULT \'info\'',
  'ALTER TABLE audit_logs ADD COLUMN actor_user_id TEXT',
  'ALTER TABLE audit_logs ADD COLUMN target_type TEXT',
  'ALTER TABLE audit_logs ADD COLUMN target_id TEXT',
  'ALTER TABLE audit_logs ADD COLUMN metadata TEXT',
  'UPDATE audit_logs SET category = json_extract(metadata, \'$.category\') WHERE json_valid(metadata) AND json_extract(metadata, \'$.category\') IN (\'auth\', \'security\', \'device\', \'data\', \'system\')',
  'UPDATE audit_logs SET level = json_extract(metadata, \'$.level\') WHERE json_valid(metadata) AND json_extract(metadata, \'$.level\') IN (\'info\', \'warn\', \'error\', \'security\')',
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at)',
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs(actor_user_id, created_at)',
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_category_created ON audit_logs(category, created_at)',
  'CREATE INDEX IF NOT EXISTS idx_audit_logs_level_created ON audit_logs(level, created_at)',

  // Rate-limit temp tables live in the schema bootstrap so a cold
  // isolate does not re-run their DDL + PRAGMA + counter seeding on
  // the first login/API request (each statement is a remote D1
  // round trip). RateLimitService still creates them lazily when
  // used without initializeDatabase (tests, cron-only paths).
  'CREATE TABLE IF NOT EXISTS login_attempts_ip (ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL, locked_until INTEGER, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0)',
  'ALTER TABLE login_attempts_ip ADD COLUMN version INTEGER NOT NULL DEFAULT 0',
  'CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_updated ON login_attempts_ip(updated_at)',
  'CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_locked ON login_attempts_ip(locked_until)',
  'CREATE TABLE IF NOT EXISTS rate_limit_buckets (bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0)',
  'ALTER TABLE rate_limit_buckets ADD COLUMN version INTEGER NOT NULL DEFAULT 0',
  'CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires ON rate_limit_buckets(expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires_updated ON rate_limit_buckets(expires_at, updated_at)',
  'CREATE TABLE IF NOT EXISTS rate_limit_counters (name TEXT PRIMARY KEY, row_count INTEGER NOT NULL)',
  "INSERT INTO rate_limit_counters(name, row_count) SELECT 'login', (SELECT COUNT(*) FROM login_attempts_ip WHERE NOT (substr(ip, 1, 2) = '__')) ON CONFLICT(name) DO NOTHING",
  "INSERT INTO rate_limit_counters(name, row_count) SELECT 'strict', (SELECT COUNT(*) FROM rate_limit_buckets WHERE NOT (substr(bucket_key, 1, 2) = '__') AND NOT (substr(bucket_key, 1, 9) = 'instance:')) ON CONFLICT(name) DO NOTHING",

  'CREATE TABLE IF NOT EXISTS devices (' +
  'user_id TEXT NOT NULL, device_identifier TEXT NOT NULL, name TEXT NOT NULL, type INTEGER NOT NULL, session_stamp TEXT, encrypted_user_key TEXT, encrypted_public_key TEXT, encrypted_private_key TEXT, push_uuid TEXT, push_token TEXT, banned INTEGER NOT NULL DEFAULT 0, banned_at TEXT, device_note TEXT, last_seen_at TEXT, ' +
  'created_at TEXT NOT NULL, updated_at TEXT NOT NULL, ' +
  'PRIMARY KEY (user_id, device_identifier), ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'CREATE INDEX IF NOT EXISTS idx_devices_user_updated ON devices(user_id, updated_at)',
  'ALTER TABLE devices ADD COLUMN session_stamp TEXT',
  'ALTER TABLE devices ADD COLUMN encrypted_user_key TEXT',
  'ALTER TABLE devices ADD COLUMN encrypted_public_key TEXT',
  'ALTER TABLE devices ADD COLUMN encrypted_private_key TEXT',
  'ALTER TABLE devices ADD COLUMN push_uuid TEXT',
  'ALTER TABLE devices ADD COLUMN push_token TEXT',
  'ALTER TABLE devices ADD COLUMN banned INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE devices ADD COLUMN banned_at TEXT',
  'ALTER TABLE devices ADD COLUMN device_note TEXT',
  'ALTER TABLE devices ADD COLUMN last_seen_at TEXT',
  'CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen ON devices(user_id, last_seen_at)',
  'CREATE INDEX IF NOT EXISTS idx_devices_user_push ON devices(user_id, push_token)',
  "DELETE FROM refresh_tokens WHERE device_identifier IS NOT NULL AND (device_session_stamp IS NULL OR device_session_stamp = '')",
  "UPDATE refresh_tokens SET client_type = CASE WHEN EXISTS (SELECT 1 FROM devices WHERE devices.user_id = refresh_tokens.user_id AND devices.device_identifier = refresh_tokens.device_identifier AND devices.type IN (0, 1)) THEN 'mobile' WHEN EXISTS (SELECT 1 FROM devices WHERE devices.user_id = refresh_tokens.user_id AND devices.device_identifier = refresh_tokens.device_identifier AND devices.type = 14) THEN 'web' ELSE 'other' END WHERE client_type IS NULL OR client_type = ''",

  'CREATE TABLE IF NOT EXISTS auth_requests (' +
  'id TEXT PRIMARY KEY, user_id TEXT NOT NULL, organization_id TEXT, type INTEGER NOT NULL, request_device_identifier TEXT NOT NULL, request_device_type INTEGER NOT NULL, ' +
  'request_ip_address TEXT, request_country_name TEXT, response_device_identifier TEXT, access_code TEXT NOT NULL, public_key TEXT NOT NULL, key TEXT, master_password_hash TEXT, ' +
  'approved INTEGER, creation_date TEXT NOT NULL, response_date TEXT, authentication_date TEXT, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'ALTER TABLE auth_requests ADD COLUMN organization_id TEXT',
  'ALTER TABLE auth_requests ADD COLUMN request_country_name TEXT',
  'ALTER TABLE auth_requests ADD COLUMN response_device_identifier TEXT',
  'ALTER TABLE auth_requests ADD COLUMN key TEXT',
  'ALTER TABLE auth_requests ADD COLUMN master_password_hash TEXT',
  'ALTER TABLE auth_requests ADD COLUMN approved INTEGER',
  'ALTER TABLE auth_requests ADD COLUMN response_date TEXT',
  'ALTER TABLE auth_requests ADD COLUMN authentication_date TEXT',
  'CREATE INDEX IF NOT EXISTS idx_auth_requests_user_created ON auth_requests(user_id, creation_date)',
  'CREATE INDEX IF NOT EXISTS idx_auth_requests_user_pending ON auth_requests(user_id, approved, response_date, authentication_date, creation_date)',
  'CREATE INDEX IF NOT EXISTS idx_auth_requests_device_pending ON auth_requests(user_id, request_device_identifier, creation_date)',

  'CREATE TABLE IF NOT EXISTS trusted_two_factor_device_tokens (' +
  'token TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_identifier TEXT NOT NULL, expires_at INTEGER NOT NULL, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'CREATE INDEX IF NOT EXISTS idx_trusted_two_factor_device_tokens_user_device ON trusted_two_factor_device_tokens(user_id, device_identifier)',
  // Legacy digests did not distinguish browser storage from native client trust.
  "DELETE FROM trusted_two_factor_device_tokens WHERE token GLOB 'sha256:*'",

  'CREATE TABLE IF NOT EXISTS totp_login_replays (' +
  'user_id TEXT NOT NULL, time_counter INTEGER NOT NULL, consumed_at INTEGER NOT NULL, ' +
  'PRIMARY KEY (user_id, time_counter), ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'CREATE INDEX IF NOT EXISTS idx_totp_login_replays_consumed_at ON totp_login_replays(consumed_at)',

  'CREATE TABLE IF NOT EXISTS webauthn_credentials (' +
  'id TEXT PRIMARY KEY, user_id TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT \'login\', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_id TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0, ' +
  'type TEXT, aa_guid TEXT, transports TEXT, encrypted_user_key TEXT, encrypted_public_key TEXT, encrypted_private_key TEXT, encrypted_direct_user_key TEXT, ' +
  'mlkem_public_key TEXT, mlkem_encrypted_private_key TEXT, mlkem_encrypted_user_key TEXT, supports_prf INTEGER NOT NULL DEFAULT 0, ' +
  'created_at TEXT NOT NULL, updated_at TEXT NOT NULL, ' +
  'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)',
  'ALTER TABLE webauthn_credentials ADD COLUMN purpose TEXT NOT NULL DEFAULT \'login\'',
  'ALTER TABLE webauthn_credentials ADD COLUMN encrypted_direct_user_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN mlkem_public_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN mlkem_encrypted_private_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN mlkem_encrypted_user_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN type TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN aa_guid TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN transports TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN encrypted_user_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN encrypted_public_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN encrypted_private_key TEXT',
  'ALTER TABLE webauthn_credentials ADD COLUMN counter INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE webauthn_credentials ADD COLUMN supports_prf INTEGER NOT NULL DEFAULT 0',
  'CREATE UNIQUE INDEX IF NOT EXISTS idx_webauthn_credentials_credential_id ON webauthn_credentials(credential_id)',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id)',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_updated ON webauthn_credentials(user_id, updated_at)',

  'CREATE TABLE IF NOT EXISTS webauthn_challenges (' +
  'challenge_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, user_id TEXT, expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, factor_state TEXT)',
  'ALTER TABLE webauthn_challenges ADD COLUMN factor_state TEXT',
  'ALTER TABLE webauthn_challenges ADD COLUMN used_at INTEGER',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)',
  'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_user_scope ON webauthn_challenges(user_id, scope)',

  'CREATE TABLE IF NOT EXISTS login_attempts_ip (' +
  'ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL, locked_until INTEGER, updated_at INTEGER NOT NULL)',

  'CREATE TABLE IF NOT EXISTS used_attachment_download_tokens (' +
  'jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS idx_used_attachment_download_tokens_expires ON used_attachment_download_tokens(expires_at)',

  'CREATE TABLE IF NOT EXISTS used_user_verification_tokens (' +
  'jti TEXT PRIMARY KEY, user_id TEXT NOT NULL, consumed_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS idx_used_user_verification_tokens_expires ON used_user_verification_tokens(expires_at)',
];

async function executeSchemaStatement(db: D1Database, statement: string): Promise<boolean> {
  try {
    await db.prepare(statement).run();
    return true;
  } catch (error) {
    const msg = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
    if (msg.includes('already exists') || msg.includes('duplicate column name')) {
      return true;
    }
    // A reused legacy D1 can make one index/trigger unbuildable
    // (missing column, duplicate values for a unique index). That
    // must never brick initialization for the whole vault: log and
    // continue; tables/columns above still self-heal. The caller
    // decides whether the failure is critical (unique index /
    // trigger) and must block the schema.version write.
    if (/^create (unique )?index|^create trigger/i.test(statement.trim())) {
      console.error('Schema index/trigger skipped:', statement.slice(0, 80), error);
      return false;
    }
    throw error;
  }
}

// Unique indexes and triggers carry integrity/quota guarantees;
// silently skipping one and stamping schema.version would never
// retry it. Plain indexes are performance-only.
function isCriticalSchemaStatement(statement: string): boolean {
  return /^create unique index|^create trigger/i.test(statement.trim());
}

// True when `statement` is the CREATE TRIGGER for `triggerName`
// (the name captured from its DROP TRIGGER counterpart). Parsed
// with a fixed pattern and an exact name comparison instead of
// interpolating the name into a RegExp: the greedy \w+ capture
// gives the same word-boundary semantics (a longer trigger name
// that merely starts with triggerName does not match), and the
// comparison is case-insensitive like the SQL keywords.
function isCreateTriggerFor(statement: string, triggerName: string): boolean {
  const match = /^CREATE TRIGGER (?:IF NOT EXISTS )?(\w+)/i.exec(statement.trim());
  return match !== null && match[1].toLowerCase() === triggerName.toLowerCase();
}

async function ensureAdminUserExists(db: D1Database): Promise<void> {
  const admin = await db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").first<{ id: string }>();
  if (admin?.id) return;

  // deep1800: only an active user is promoted — auto-promoting a
  // banned first user would silently undo the ban's effect the next
  // time the schema bootstrap runs with no admin row present.
  const firstUser = await db
    .prepare("SELECT id, role FROM users WHERE status = 'active' ORDER BY created_at ASC LIMIT 1")
    .first<{ id: string; role: string | null }>();
  if (!firstUser?.id) return;

  const now = new Date().toISOString();
  const promoted = await db
    .prepare("UPDATE users SET role = 'admin', updated_at = ? WHERE id = ? AND status = 'active' RETURNING id")
    .bind(now, firstUser.id)
    .first<{ id: string }>();
  if (!promoted) return;
  // Security audit: an automatic privilege grant must leave a trace.
  // Best-effort — the promotion already landed, and failing schema
  // init over the audit row would brick the vault.
  await db
    .prepare(
      'INSERT INTO audit_logs(id, actor_user_id, action, category, level, target_type, target_id, metadata, created_at) ' +
      'VALUES(?, NULL, ?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(
      crypto.randomUUID(),
      'system.admin.auto_promote',
      'security',
      'security',
      'user',
      firstUser.id,
      JSON.stringify({ previousRole: firstUser.role || 'user' }),
      now
    )
    .run()
    .catch((error) => console.error('Admin auto-promotion audit write failed', error));
}

const ALTER_ADD_COLUMN = /^ALTER TABLE (\w+) ADD COLUMN (\w+)/i;
const CREATE_TABLE = /^CREATE TABLE IF NOT EXISTS /i;
const CREATE_INDEX_OR_TRIGGER = /^CREATE (UNIQUE )?INDEX|^CREATE TRIGGER/i;

// deep115440 batch10: the cold-isolate probe in storage.ts verifies
// the full schema shape before trusting schema.version. Both lists
// are derived from the statements above (plus the quota tables and
// the config table ensureStorageSchema creates inline) so a new
// table/ALTER column is probed automatically instead of drifting
// out of a hand-maintained copy.
const CREATE_TABLE_NAME = /^CREATE TABLE IF NOT EXISTS (\w+)/i;
export const STORAGE_SCHEMA_TABLES: readonly string[] = [...new Set([
  'config',
  ...[...SCHEMA_STATEMENTS, ...STORAGE_QUOTA_TRIGGERS, ...VAULT_DATA_QUOTA_TRIGGERS]
    .flatMap((stmt) => {
      const match = CREATE_TABLE_NAME.exec(stmt.trim());
      return match ? [match[1]] : [];
    }),
])];
export const STORAGE_SCHEMA_ALTER_COLUMNS: Readonly<Record<string, readonly string[]>> =
  Object.fromEntries(
    [...new Set(SCHEMA_STATEMENTS.flatMap((stmt) => {
      const match = ALTER_ADD_COLUMN.exec(stmt.trim());
      return match ? [match[1]] : [];
    }))].map((table) => [
      table,
      SCHEMA_STATEMENTS.flatMap((stmt) => {
        const match = ALTER_ADD_COLUMN.exec(stmt.trim());
        return match && match[1] === table ? [match[2]] : [];
      }),
    ])
  );

export interface EnsureStorageSchemaResult {
  /** Critical statements (unique indexes / triggers) that failed. */
  criticalFailures: string[];
}

export async function ensureStorageSchema(db: D1Database): Promise<EnsureStorageSchemaResult> {
  // ~200 idempotent statements run sequentially cost one D1 round
  // trip each: on a remote D1 that made the first request after a
  // schema-version bump take >10s (login appeared hung). Batch
  // instead: (1) create tables, (2) read existing columns in
  // parallel so already-present ALTERs are dropped (a duplicate
  // column would roll back the whole batch), (3) batch the rest,
  // (4) indexes/triggers best-effort in parallel.
  // used_refresh_tokens references refresh_tokens(family_id), a
  // column added by ALTER below; creating it first fails FK checks.
  const creates = SCHEMA_STATEMENTS.filter(
    (stmt) => CREATE_TABLE.test(stmt.trim()) && !stmt.includes('used_refresh_tokens')
  );
  const alters = SCHEMA_STATEMENTS.filter((stmt) => ALTER_ADD_COLUMN.test(stmt.trim()));
  const indexesAndTriggers = SCHEMA_STATEMENTS.filter((stmt) => CREATE_INDEX_OR_TRIGGER.test(stmt.trim()));
  const rest = SCHEMA_STATEMENTS.filter(
    (stmt) => (!CREATE_TABLE.test(stmt.trim()) || stmt.includes('used_refresh_tokens'))
      && !ALTER_ADD_COLUMN.test(stmt.trim()) && !CREATE_INDEX_OR_TRIGGER.test(stmt.trim())
  );

  await db.batch([
    db.prepare('PRAGMA foreign_keys = ON'),
    db.prepare('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)'),
    ...creates.map((stmt) => db.prepare(stmt)),
  ]);

  const alterTables = [...new Set(alters.map((stmt) => ALTER_ADD_COLUMN.exec(stmt.trim())![1]))];
  const existingColumns = new Map<string, Set<string>>();
  await Promise.all(alterTables.map(async (table) => {
    const columns = await db.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
    existingColumns.set(table, new Set((columns.results || []).map((row) => row.name)));
  }));
  const neededAlters = alters.filter((stmt) => {
    const [, table, column] = ALTER_ADD_COLUMN.exec(stmt.trim())!;
    return !existingColumns.get(table)?.has(column);
  });

  if (neededAlters.length) {
    try {
      await db.batch(neededAlters.map((stmt) => db.prepare(stmt)));
    } catch {
      // deep1200: a concurrent isolate may have added some columns
      // between the PRAGMA reads and this batch; the duplicate
      // column rolls the whole batch back. Retry individually —
      // executeSchemaStatement treats "duplicate column" as the
      // postcondition already met, and genuine failures still throw.
      for (const stmt of neededAlters) {
        await executeSchemaStatement(db, stmt);
      }
    }
  }
  // The family_id unique index must exist before used_refresh_tokens
  // (in rest) can reference it; keep it best-effort like other
  // indexes so duplicate legacy values cannot roll back the batch.
  // deep1440: a failed family unique index is critical (refresh-token
  // family reuse detection depends on it), not best-effort.
  const criticalFailures: string[] = [];
  for (const stmt of indexesAndTriggers.filter((s) => s.includes('idx_refresh_tokens_family'))) {
    if (!await executeSchemaStatement(db, stmt)) criticalFailures.push(stmt);
  }
  for (let i = 0; i < rest.length; i += 100) {
    await db.batch(rest.slice(i, i + 100).map((stmt) => db.prepare(stmt)));
  }

  const indexStatements = [
    ...indexesAndTriggers,
    ...STORAGE_QUOTA_TRIGGERS,
    ...VAULT_DATA_QUOTA_TRIGGERS,
  ];
  try {
    await db.batch(indexStatements.map((stmt) => db.prepare(stmt)));
  } catch {
    // One unbuildable index/trigger (legacy duplicates) must not
    // brick init. deep31440: the fallback keeps atomic groups —
    // CREATE TABLEs first (triggers reference them), each DROP
    // TRIGGER batched with its CREATE TRIGGER (a lone DROP left an
    // unguarded window when the CREATE then failed), reconcile DML
    // in one batch, plain/unique indexes individually. A failed
    // group rolls back whole; critical members are recorded.
    const groups: string[][] = [];
    const used = new Set<number>();
    indexStatements.forEach((stmt, index) => {
      if (/^CREATE TABLE/i.test(stmt.trim())) {
        groups.push([stmt]);
        used.add(index);
      }
    });
    const reconcile: string[] = [];
    indexStatements.forEach((stmt, index) => {
      if (used.has(index)) return;
      const trimmed = stmt.trim();
      const dropMatch = /^DROP TRIGGER IF EXISTS (\w+)/i.exec(trimmed);
      if (dropMatch) {
        const createIndex = indexStatements.findIndex((candidate, candidateIndex) =>
          !used.has(candidateIndex) && candidateIndex !== index
          && isCreateTriggerFor(candidate, dropMatch[1]));
        used.add(index);
        if (createIndex >= 0) {
          used.add(createIndex);
          groups.push([stmt, indexStatements[createIndex]]);
        } else {
          groups.push([stmt]);
        }
        return;
      }
      if (/^(INSERT|DELETE|UPDATE)\b/i.test(trimmed)) {
        used.add(index);
        reconcile.push(stmt);
        return;
      }
      used.add(index);
      groups.push([stmt]);
    });
    if (reconcile.length) groups.push(reconcile);
    for (const group of groups) {
      try {
        await db.batch(group.map((stmt) => db.prepare(stmt)));
      } catch (error) {
        const critical = group.filter(isCriticalSchemaStatement);
        if (critical.length) {
          console.error('Schema trigger group skipped:', group[0].slice(0, 80), error);
          criticalFailures.push(...critical);
          continue;
        }
        if (group.length === 1
          && /^create (unique )?index/i.test(group[0].trim())) {
          const ok = await executeSchemaStatement(db, group[0]);
          if (!ok && isCriticalSchemaStatement(group[0])) {
            criticalFailures.push(group[0]);
          }
          continue;
        }
        throw error;
      }
    }
  }
  await ensureAdminUserExists(db);
  return { criticalFailures };
}
