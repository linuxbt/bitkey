PRAGMA foreign_keys = ON;

-- IMPORTANT:
-- This is the initial D1 schema. Keep it in sync with
-- src/services/storage-schema.ts (SCHEMA_STATEMENTS).
-- Any new table/column/index must be added to both places together.
--
-- WHEN CHANGING THIS:
-- - Also bump STORAGE_SCHEMA_VERSION in src/services/storage.ts.
-- - If the new table stores persistent data, update backup export/import.
-- - Keep src/services/storage-schema.ts idempotent for existing installs.

CREATE TABLE IF NOT EXISTS config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT,
  master_password_hint TEXT,
  master_password_hash TEXT NOT NULL,
  key TEXT NOT NULL,
  private_key TEXT,
  public_key TEXT,
  kdf_type INTEGER NOT NULL,
  kdf_iterations INTEGER NOT NULL,
  kdf_memory INTEGER,
  kdf_parallelism INTEGER,
  security_stamp TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  status TEXT NOT NULL DEFAULT 'active',
  verify_devices INTEGER NOT NULL DEFAULT 0,
  totp_secret TEXT,
  totp_recovery_code TEXT,
  yubikey_key1 TEXT,
  yubikey_key2 TEXT,
  yubikey_key3 TEXT,
  yubikey_key4 TEXT,
  yubikey_key5 TEXT,
  yubikey_nfc INTEGER NOT NULL DEFAULT 0,
  api_key TEXT,
  user_key_id TEXT,
  account_signatures TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_settings (
  user_id TEXT PRIMARY KEY,
  equivalent_domains TEXT NOT NULL DEFAULT '[]',
  custom_equivalent_domains TEXT NOT NULL DEFAULT '[]',
  excluded_global_equivalent_domains TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Per-user sync revision date
CREATE TABLE IF NOT EXISTS user_revisions (
  user_id TEXT PRIMARY KEY,
  revision_date TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ciphers (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  type INTEGER NOT NULL,
  folder_id TEXT,
  name TEXT,
  notes TEXT,
  favorite INTEGER NOT NULL DEFAULT 0,
  data TEXT NOT NULL,
  reprompt INTEGER,
  key TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  archived_at TEXT,
  deleted_at TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_updated ON ciphers(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_created ON ciphers(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_archived ON ciphers(user_id, archived_at);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_deleted ON ciphers(user_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_deleted_updated ON ciphers(user_id, deleted_at, updated_at);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder ON ciphers(user_id, folder_id);

CREATE TABLE IF NOT EXISTS folders (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_folders_user_updated ON folders(user_id, updated_at);

CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  cipher_id TEXT NOT NULL,
  file_name TEXT NOT NULL,
  size INTEGER NOT NULL,
  size_name TEXT NOT NULL,
  key TEXT,
  upload_pending INTEGER NOT NULL DEFAULT 0,
  upload_pending_since INTEGER,
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_attachments_cipher ON attachments(cipher_id);
UPDATE attachments SET upload_pending_since = CAST(strftime('%s','now') AS INTEGER) * 1000 WHERE upload_pending IN (1, 2) AND upload_pending_since IS NULL;

CREATE TABLE IF NOT EXISTS sends (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  type INTEGER NOT NULL,
  name TEXT NOT NULL,
  notes TEXT,
  data TEXT NOT NULL,
  key TEXT NOT NULL,
  password_hash TEXT,
  password_salt TEXT,
  password_iterations INTEGER,
  auth_type INTEGER NOT NULL DEFAULT 2,
  emails TEXT,
  max_access_count INTEGER,
  access_count INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  hide_email INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  expiration_date TEXT,
  deletion_date TEXT NOT NULL,
  file_upload_pending INTEGER NOT NULL DEFAULT 0,
  file_upload_pending_since INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sends_user_updated ON sends(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_sends_user_deletion ON sends(user_id, deletion_date);
CREATE INDEX IF NOT EXISTS idx_sends_user_updated_id ON sends(user_id, updated_at, id);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  device_identifier TEXT,
  device_session_stamp TEXT,
  security_stamp TEXT,
  created_at INTEGER,
  last_used_at INTEGER,
  absolute_expires_at INTEGER,
  client_type TEXT,
  family_id TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
CREATE TABLE IF NOT EXISTS used_refresh_tokens (
  token TEXT PRIMARY KEY,
  family_id TEXT NOT NULL REFERENCES refresh_tokens(family_id) ON DELETE CASCADE,
  used_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_refresh_tokens_family ON used_refresh_tokens(family_id);
CREATE TRIGGER IF NOT EXISTS record_refresh_rotation AFTER UPDATE OF token ON refresh_tokens
WHEN OLD.token <> NEW.token BEGIN
  INSERT INTO used_refresh_tokens(token, family_id, used_at) VALUES(OLD.token, NEW.family_id, NEW.last_used_at);
END;

CREATE TABLE IF NOT EXISTS invites (
  code TEXT PRIMARY KEY,
  created_by TEXT NOT NULL,
  used_by TEXT,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (used_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_invites_status_expires ON invites(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_invites_created_by ON invites(created_by, created_at);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT,
  action TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'system',
  level TEXT NOT NULL DEFAULT 'info',
  target_type TEXT,
  target_id TEXT,
  metadata TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs(actor_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_category_created ON audit_logs(category, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_level_created ON audit_logs(level, created_at);

CREATE TABLE IF NOT EXISTS devices (
  user_id TEXT NOT NULL,
  device_identifier TEXT NOT NULL,
  name TEXT NOT NULL,
  type INTEGER NOT NULL,
  session_stamp TEXT,
  encrypted_user_key TEXT,
  encrypted_public_key TEXT,
  encrypted_private_key TEXT,
  push_uuid TEXT,
  push_token TEXT,
  banned INTEGER NOT NULL DEFAULT 0,
  banned_at TEXT,
  device_note TEXT,
  last_seen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (user_id, device_identifier),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_devices_user_updated ON devices(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen ON devices(user_id, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_devices_user_push ON devices(user_id, push_token);

CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  organization_id TEXT,
  type INTEGER NOT NULL,
  request_device_identifier TEXT NOT NULL,
  request_device_type INTEGER NOT NULL,
  request_ip_address TEXT,
  request_country_name TEXT,
  response_device_identifier TEXT,
  access_code TEXT NOT NULL,
  public_key TEXT NOT NULL,
  key TEXT,
  master_password_hash TEXT,
  approved INTEGER,
  creation_date TEXT NOT NULL,
  response_date TEXT,
  authentication_date TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_requests_user_created
  ON auth_requests(user_id, creation_date);
CREATE INDEX IF NOT EXISTS idx_auth_requests_user_pending
  ON auth_requests(user_id, approved, response_date, authentication_date, creation_date);
CREATE INDEX IF NOT EXISTS idx_auth_requests_device_pending
  ON auth_requests(user_id, request_device_identifier, creation_date);

CREATE TABLE IF NOT EXISTS trusted_two_factor_device_tokens (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device_identifier TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_trusted_two_factor_device_tokens_user_device
  ON trusted_two_factor_device_tokens(user_id, device_identifier);

CREATE TABLE IF NOT EXISTS totp_login_replays (
  user_id TEXT NOT NULL,
  time_counter INTEGER NOT NULL,
  consumed_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, time_counter),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_totp_login_replays_consumed_at
  ON totp_login_replays(consumed_at);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  purpose TEXT NOT NULL DEFAULT 'login',
  name TEXT NOT NULL,
  public_key TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  type TEXT,
  aa_guid TEXT,
  transports TEXT,
  encrypted_user_key TEXT,
  encrypted_public_key TEXT,
  encrypted_private_key TEXT,
  encrypted_direct_user_key TEXT,
  mlkem_public_key TEXT,
  mlkem_encrypted_private_key TEXT,
  mlkem_encrypted_user_key TEXT,
  supports_prf INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_webauthn_credentials_credential_id
  ON webauthn_credentials(credential_id);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user
  ON webauthn_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_updated
  ON webauthn_credentials(user_id, updated_at);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge_hash TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  user_id TEXT,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  factor_state TEXT
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires
  ON webauthn_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_user_scope
  ON webauthn_challenges(user_id, scope);

-- Rate limiting
CREATE TABLE IF NOT EXISTS login_attempts_ip (
  ip TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL,
  locked_until INTEGER,
  updated_at INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_locked
  ON login_attempts_ip(locked_until);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_updated
  ON login_attempts_ip(updated_at);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires
  ON rate_limit_buckets(expires_at);
CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires_updated
  ON rate_limit_buckets(expires_at, updated_at);

CREATE TABLE IF NOT EXISTS rate_limit_counters (
  name TEXT PRIMARY KEY,
  row_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS used_attachment_download_tokens (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_attachment_download_tokens_expires
  ON used_attachment_download_tokens(expires_at);

CREATE TABLE IF NOT EXISTS used_user_verification_tokens (
  jti TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  consumed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_user_verification_tokens_expires
  ON used_user_verification_tokens(expires_at);

-- File/instance quota triggers (STORAGE_QUOTA_TRIGGERS in
-- src/services/storage-quota.ts): DROP+CREATE so existing installs
-- pick up current definitions instead of keeping stale ones.
-- deep2760: typeof guards synced with the runtime definitions
-- (the deep1800 guards had not landed in this file).
DROP TRIGGER IF EXISTS quota_attachments_insert;
DROP TRIGGER IF EXISTS quota_attachments_update;
DROP TRIGGER IF EXISTS quota_sends_insert;
DROP TRIGGER IF EXISTS quota_sends_update;
DROP TRIGGER IF EXISTS quota_cipher_owner;
DROP TRIGGER IF EXISTS instance_users_insert;
DROP TRIGGER IF EXISTS instance_files_limit;
DROP TRIGGER IF EXISTS instance_attachments_insert;
DROP TRIGGER IF EXISTS instance_attachments_delete;
DROP TRIGGER IF EXISTS instance_attachments_update;
DROP TRIGGER IF EXISTS instance_sends_insert;
DROP TRIGGER IF EXISTS instance_sends_delete;
DROP TRIGGER IF EXISTS instance_sends_update;
CREATE TRIGGER quota_attachments_insert BEFORE INSERT ON attachments BEGIN SELECT CASE WHEN (typeof(NEW.size) <> 'integer' OR NEW.size < 0) AND NOT (EXISTS (SELECT 1 FROM attachments existing JOIN ciphers existing_cipher ON existing_cipher.id = existing.cipher_id WHERE existing.id = NEW.id AND existing_cipher.user_id IS (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND (NEW.size IS existing.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0 AND NEW.size <= CASE WHEN typeof(existing.size) IN ('integer', 'real') AND existing.size > 0 THEN existing.size ELSE 0 END)))) OR (NOT EXISTS (SELECT 1 FROM attachments existing JOIN ciphers existing_cipher ON existing_cipher.id = existing.cipher_id WHERE existing.id = NEW.id AND existing_cipher.user_id IS (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND NEW.size <= CASE WHEN typeof(existing.size) IN ('integer', 'real') AND existing.size > 0 THEN existing.size ELSE 0 END)) AND NOT (EXISTS (SELECT 1 FROM attachments existing JOIN ciphers existing_cipher ON existing_cipher.id = existing.cipher_id WHERE existing.id = NEW.id AND existing_cipher.user_id IS (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND (NEW.size IS existing.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0 AND NEW.size <= CASE WHEN typeof(existing.size) IN ('integer', 'real') AND existing.size > 0 THEN existing.size ELSE 0 END)))) AND ((SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND a.id <> NEW.id) + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) FROM sends s WHERE s.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND s.type = 1 AND s.id <> '') + NEW.size > 268435456 OR (SELECT COUNT(*) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND a.id <> NEW.id) + (SELECT COUNT(*) FROM sends s WHERE s.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND s.type = 1 AND s.id <> '') + 1 > 1000) THEN RAISE(ABORT, 'User file storage quota exceeded or invalid file size') END; END;
CREATE TRIGGER quota_attachments_update BEFORE UPDATE ON attachments BEGIN SELECT CASE WHEN (typeof(NEW.size) <> 'integer' OR NEW.size < 0) AND NOT (((SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) IS (SELECT user_id FROM ciphers WHERE id = OLD.cipher_id) AND (NEW.size IS OLD.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0 AND NEW.size <= CASE WHEN typeof(OLD.size) IN ('integer', 'real') AND OLD.size > 0 THEN OLD.size ELSE 0 END)))) OR ((NEW.size > CASE WHEN typeof(OLD.size) IN ('integer', 'real') AND OLD.size > 0 THEN OLD.size ELSE 0 END OR (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) IS NOT (SELECT user_id FROM ciphers WHERE id = OLD.cipher_id))) AND NOT (((SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) IS (SELECT user_id FROM ciphers WHERE id = OLD.cipher_id) AND (NEW.size IS OLD.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0 AND NEW.size <= CASE WHEN typeof(OLD.size) IN ('integer', 'real') AND OLD.size > 0 THEN OLD.size ELSE 0 END)))) AND ((SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND a.id <> NEW.id) + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) FROM sends s WHERE s.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND s.type = 1 AND s.id <> '') + NEW.size > 268435456 OR (SELECT COUNT(*) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND a.id <> NEW.id) + (SELECT COUNT(*) FROM sends s WHERE s.user_id = (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) AND s.type = 1 AND s.id <> '') + 1 > 1000) THEN RAISE(ABORT, 'User file storage quota exceeded or invalid file size') END; END;
CREATE TRIGGER quota_sends_insert BEFORE INSERT ON sends WHEN NEW.type = 1 BEGIN SELECT CASE WHEN (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) <> 'integer' OR (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) < 0) AND NOT (EXISTS (SELECT 1 FROM sends existing WHERE existing.id = NEW.id AND existing.user_id IS NEW.user_id AND existing.type = 1 AND ((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) IS (CASE WHEN existing.type = 1 AND json_valid(existing.data) THEN json_extract(existing.data, '$.size') END) OR (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) = 'real' AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) >= 0 AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) <= CASE WHEN existing.type = 1 AND json_valid(existing.data) AND typeof(json_extract(existing.data, '$.size')) IN ('integer', 'real') AND json_extract(existing.data, '$.size') > 0 THEN json_extract(existing.data, '$.size') ELSE 0 END)))) OR (NOT EXISTS (SELECT 1 FROM sends existing WHERE existing.id = NEW.id AND existing.user_id IS NEW.user_id AND existing.type = 1 AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) <= CASE WHEN existing.type = 1 AND json_valid(existing.data) AND typeof(json_extract(existing.data, '$.size')) IN ('integer', 'real') AND json_extract(existing.data, '$.size') > 0 THEN json_extract(existing.data, '$.size') ELSE 0 END)) AND NOT (EXISTS (SELECT 1 FROM sends existing WHERE existing.id = NEW.id AND existing.user_id IS NEW.user_id AND existing.type = 1 AND ((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) IS (CASE WHEN existing.type = 1 AND json_valid(existing.data) THEN json_extract(existing.data, '$.size') END) OR (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) = 'real' AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) >= 0 AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) <= CASE WHEN existing.type = 1 AND json_valid(existing.data) AND typeof(json_extract(existing.data, '$.size')) IN ('integer', 'real') AND json_extract(existing.data, '$.size') > 0 THEN json_extract(existing.data, '$.size') ELSE 0 END)))) AND ((SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> NEW.id) + (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) > 268435456 OR (SELECT COUNT(*) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COUNT(*) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> NEW.id) + 1 > 1000) THEN RAISE(ABORT, 'User file storage quota exceeded or invalid file size') END; END;
CREATE TRIGGER quota_sends_update BEFORE UPDATE ON sends WHEN NEW.type = 1 BEGIN SELECT CASE WHEN (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) <> 'integer' OR (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) < 0) AND NOT ((NEW.user_id IS OLD.user_id AND OLD.type = 1 AND ((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) IS (CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN json_extract(OLD.data, '$.size') END) OR (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) = 'real' AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) >= 0 AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) <= CASE WHEN OLD.type = 1 AND json_valid(OLD.data) AND typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') AND json_extract(OLD.data, '$.size') > 0 THEN json_extract(OLD.data, '$.size') ELSE 0 END)))) OR (((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) > CASE WHEN OLD.type = 1 AND json_valid(OLD.data) AND typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') AND json_extract(OLD.data, '$.size') > 0 THEN json_extract(OLD.data, '$.size') ELSE 0 END OR NEW.user_id IS NOT OLD.user_id OR OLD.type <> 1)) AND NOT ((NEW.user_id IS OLD.user_id AND OLD.type = 1 AND ((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) IS (CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN json_extract(OLD.data, '$.size') END) OR (typeof((CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)) = 'real' AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) >= 0 AND (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) <= CASE WHEN OLD.type = 1 AND json_valid(OLD.data) AND typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') AND json_extract(OLD.data, '$.size') > 0 THEN json_extract(OLD.data, '$.size') ELSE 0 END)))) AND ((SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> NEW.id) + (CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END) > 268435456 OR (SELECT COUNT(*) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COUNT(*) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> NEW.id) + 1 > 1000) THEN RAISE(ABORT, 'User file storage quota exceeded or invalid file size') END; END;
CREATE TRIGGER quota_cipher_owner BEFORE UPDATE OF user_id ON ciphers WHEN NEW.user_id <> OLD.user_id BEGIN SELECT CASE WHEN (SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> '') + (SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(size) IN ('integer', 'real') THEN size ELSE 0 END)), 0) FROM attachments WHERE cipher_id = OLD.id) > 268435456 OR (SELECT COUNT(*) FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = NEW.user_id AND a.id <> '') + (SELECT COUNT(*) FROM sends s WHERE s.user_id = NEW.user_id AND s.type = 1 AND s.id <> '') + (SELECT COUNT(*) FROM attachments WHERE cipher_id = OLD.id) > 1000 THEN RAISE(ABORT, 'User file storage quota exceeded or invalid file size') END; END;
CREATE TRIGGER instance_users_insert BEFORE INSERT ON users WHEN (SELECT COUNT(*) FROM users) >= 50 AND NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, 'Instance account quota exceeded'); END;
CREATE TABLE IF NOT EXISTS instance_file_usage (id INTEGER PRIMARY KEY CHECK(id = 1), bytes INTEGER NOT NULL, objects INTEGER NOT NULL);
CREATE TRIGGER instance_files_limit BEFORE UPDATE ON instance_file_usage WHEN (NEW.bytes > OLD.bytes AND NEW.bytes > 805306368) OR (NEW.objects > OLD.objects AND NEW.objects > 3000) BEGIN SELECT RAISE(ABORT, 'Instance file storage quota exceeded'); END;
CREATE TRIGGER instance_attachments_insert AFTER INSERT ON attachments BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + MAX(0, CASE WHEN typeof(NEW.size) IN ('integer', 'real') THEN NEW.size ELSE 0 END)), objects = objects + 1; END;
CREATE TRIGGER instance_attachments_delete AFTER DELETE ON attachments BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes - MAX(0, CASE WHEN typeof(OLD.size) IN ('integer', 'real') THEN OLD.size ELSE 0 END)), objects = MAX(0, objects - 1); END;
CREATE TRIGGER instance_attachments_update AFTER UPDATE OF size ON attachments WHEN NEW.size <> OLD.size BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + MAX(0, CASE WHEN typeof(NEW.size) IN ('integer', 'real') THEN NEW.size ELSE 0 END) - MAX(0, CASE WHEN typeof(OLD.size) IN ('integer', 'real') THEN OLD.size ELSE 0 END)); END;
CREATE TRIGGER instance_sends_insert AFTER INSERT ON sends WHEN NEW.type = 1 BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + CASE WHEN NEW.type = 1 AND json_valid(NEW.data) THEN MAX(0, CASE WHEN typeof(json_extract(NEW.data, '$.size')) IN ('integer', 'real') THEN json_extract(NEW.data, '$.size') ELSE 0 END) ELSE 0 END), objects = objects + 1; END;
CREATE TRIGGER instance_sends_delete AFTER DELETE ON sends WHEN OLD.type = 1 BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes - CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN MAX(0, CASE WHEN typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') THEN json_extract(OLD.data, '$.size') ELSE 0 END) ELSE 0 END), objects = MAX(0, objects - 1); END;
CREATE TRIGGER instance_sends_update AFTER UPDATE OF type, data ON sends WHEN CASE WHEN NEW.type = 1 AND json_valid(NEW.data) THEN MAX(0, CASE WHEN typeof(json_extract(NEW.data, '$.size')) IN ('integer', 'real') THEN json_extract(NEW.data, '$.size') ELSE 0 END) ELSE 0 END <> CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN MAX(0, CASE WHEN typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') THEN json_extract(OLD.data, '$.size') ELSE 0 END) ELSE 0 END OR NEW.type <> OLD.type BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + CASE WHEN NEW.type = 1 AND json_valid(NEW.data) THEN MAX(0, CASE WHEN typeof(json_extract(NEW.data, '$.size')) IN ('integer', 'real') THEN json_extract(NEW.data, '$.size') ELSE 0 END) ELSE 0 END - CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN MAX(0, CASE WHEN typeof(json_extract(OLD.data, '$.size')) IN ('integer', 'real') THEN json_extract(OLD.data, '$.size') ELSE 0 END) ELSE 0 END), objects = MAX(0, objects + (NEW.type = 1) - (OLD.type = 1)); END;
INSERT OR REPLACE INTO instance_file_usage(id, bytes, objects) SELECT 1, (SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(size) IN ('integer', 'real') THEN size ELSE 0 END)), 0) FROM attachments) + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(data) AND typeof(json_extract(data, '$.size')) IN ('integer', 'real') THEN json_extract(data, '$.size') ELSE 0 END)), 0) FROM sends WHERE type = 1), (SELECT COUNT(*) FROM attachments) + (SELECT COUNT(*) FROM sends WHERE type = 1);
UPDATE rate_limit_counters SET row_count = (SELECT COUNT(*) FROM login_attempts_ip WHERE NOT (substr(ip, 1, 2) = '__')) WHERE name = 'login' AND (typeof(row_count) <> 'integer' OR row_count < 0);
UPDATE rate_limit_counters SET row_count = (SELECT COUNT(*) FROM rate_limit_buckets WHERE NOT (substr(bucket_key, 1, 2) = '__') AND NOT (substr(bucket_key, 1, 9) = 'instance:')) WHERE name = 'strict' AND (typeof(row_count) <> 'integer' OR row_count < 0);

-- Vault row-data quota (deep360 #23/#25/#28): derived per-user usage
-- counter maintained by AFTER triggers, BEFORE triggers enforcing the
-- single-row / per-user byte caps and per-table row-count caps, and
-- expression indexes for legacy folderId JSON predicates. Kept in
-- sync with VAULT_DATA_QUOTA_TRIGGERS in src/services/storage-quota.ts
-- (runtime bootstrap); the final DELETE/INSERT reconciles the derived
-- counter from the real tables. Derived state, never imported.
CREATE TABLE IF NOT EXISTS user_vault_usage (user_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0, cipher_rows INTEGER NOT NULL DEFAULT 0, folder_rows INTEGER NOT NULL DEFAULT 0, send_rows INTEGER NOT NULL DEFAULT 0, domain_rows INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.folderId') END));
CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json_snake ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.folder_id') END));
CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json_pascal ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.FolderId') END));
DROP TRIGGER IF EXISTS quota_vault_ciphers_insert;
DROP TRIGGER IF EXISTS quota_vault_ciphers_update;
DROP TRIGGER IF EXISTS quota_vault_usage_ciphers_insert;
DROP TRIGGER IF EXISTS quota_vault_usage_ciphers_delete;
DROP TRIGGER IF EXISTS quota_vault_usage_ciphers_update;
DROP TRIGGER IF EXISTS quota_vault_folders_insert;
DROP TRIGGER IF EXISTS quota_vault_folders_update;
DROP TRIGGER IF EXISTS quota_vault_usage_folders_insert;
DROP TRIGGER IF EXISTS quota_vault_usage_folders_delete;
DROP TRIGGER IF EXISTS quota_vault_usage_folders_update;
DROP TRIGGER IF EXISTS quota_vault_sends_insert;
DROP TRIGGER IF EXISTS quota_vault_sends_update;
DROP TRIGGER IF EXISTS quota_vault_usage_sends_insert;
DROP TRIGGER IF EXISTS quota_vault_usage_sends_delete;
DROP TRIGGER IF EXISTS quota_vault_usage_sends_update;
DROP TRIGGER IF EXISTS quota_vault_domain_settings_insert;
DROP TRIGGER IF EXISTS quota_vault_domain_settings_update;
DROP TRIGGER IF EXISTS quota_vault_usage_domain_settings_insert;
DROP TRIGGER IF EXISTS quota_vault_usage_domain_settings_delete;
DROP TRIGGER IF EXISTS quota_vault_usage_domain_settings_update;
CREATE TRIGGER quota_vault_ciphers_insert BEFORE INSERT ON ciphers BEGIN SELECT CASE WHEN NOT ((SELECT COUNT(*) FROM ciphers WHERE id = NEW.id AND user_id = NEW.user_id) = 1 AND (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) <= COALESCE((SELECT (length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))) FROM ciphers WHERE id = NEW.id AND user_id = NEW.user_id), 0)) AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - COALESCE((SELECT (length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))) FROM ciphers WHERE id = NEW.id AND user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824 OR COALESCE((SELECT cipher_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 - (SELECT COUNT(*) FROM ciphers WHERE id = NEW.id AND user_id = NEW.user_id) > 20000) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_ciphers_update BEFORE UPDATE ON ciphers BEGIN SELECT CASE WHEN (NEW.user_id = OLD.user_id AND (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824)) OR (NEW.user_id <> OLD.user_id AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824 OR COALESCE((SELECT cipher_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 > 20000)) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_usage_ciphers_insert AFTER INSERT ON ciphers BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB)))), 1, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))))), cipher_rows = MAX(0, cipher_rows + (1)); END;
CREATE TRIGGER quota_vault_usage_ciphers_delete AFTER DELETE ON ciphers BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(OLD.user_id, MAX(0, -((length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))))), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (-((length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB)))))), cipher_rows = MAX(0, cipher_rows + (-1)); END;
CREATE TRIGGER quota_vault_usage_ciphers_update AFTER UPDATE ON ciphers WHEN NEW.user_id <> OLD.user_id OR (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) <> (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) BEGIN UPDATE user_vault_usage SET bytes = MAX(0, bytes - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB)))), cipher_rows = MAX(0, cipher_rows - 1) WHERE user_id = OLD.user_id AND NEW.user_id <> OLD.user_id; INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) END), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) END)), cipher_rows = MAX(0, cipher_rows + (CASE WHEN NEW.user_id = OLD.user_id THEN 0 ELSE 1 END)); END;
CREATE TRIGGER quota_vault_folders_insert BEFORE INSERT ON folders BEGIN SELECT CASE WHEN NOT ((SELECT COUNT(*) FROM folders WHERE id = NEW.id AND user_id = NEW.user_id) = 1 AND (length(CAST(COALESCE(NEW.name, '') AS BLOB))) <= COALESCE((SELECT (length(CAST(COALESCE(name, '') AS BLOB))) FROM folders WHERE id = NEW.id AND user_id = NEW.user_id), 0)) AND ((length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - COALESCE((SELECT (length(CAST(COALESCE(name, '') AS BLOB))) FROM folders WHERE id = NEW.id AND user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 25165824 OR COALESCE((SELECT folder_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 - (SELECT COUNT(*) FROM folders WHERE id = NEW.id AND user_id = NEW.user_id) > 2000) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_folders_update BEFORE UPDATE ON folders BEGIN SELECT CASE WHEN (NEW.user_id = OLD.user_id AND (length(CAST(COALESCE(NEW.name, '') AS BLOB))) > (length(CAST(COALESCE(OLD.name, '') AS BLOB))) AND ((length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - (length(CAST(COALESCE(OLD.name, '') AS BLOB))) + (length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 25165824)) OR (NEW.user_id <> OLD.user_id AND ((length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.name, '') AS BLOB))) > 25165824 OR COALESCE((SELECT folder_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 > 2000)) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_usage_folders_insert AFTER INSERT ON folders BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, (length(CAST(COALESCE(NEW.name, '') AS BLOB)))), 0, 1, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + ((length(CAST(COALESCE(NEW.name, '') AS BLOB))))), folder_rows = MAX(0, folder_rows + (1)); END;
CREATE TRIGGER quota_vault_usage_folders_delete AFTER DELETE ON folders BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(OLD.user_id, MAX(0, -((length(CAST(COALESCE(OLD.name, '') AS BLOB))))), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (-((length(CAST(COALESCE(OLD.name, '') AS BLOB)))))), folder_rows = MAX(0, folder_rows + (-1)); END;
CREATE TRIGGER quota_vault_usage_folders_update AFTER UPDATE ON folders WHEN NEW.user_id <> OLD.user_id OR (length(CAST(COALESCE(NEW.name, '') AS BLOB))) <> (length(CAST(COALESCE(OLD.name, '') AS BLOB))) BEGIN UPDATE user_vault_usage SET bytes = MAX(0, bytes - (length(CAST(COALESCE(OLD.name, '') AS BLOB)))), folder_rows = MAX(0, folder_rows - 1) WHERE user_id = OLD.user_id AND NEW.user_id <> OLD.user_id; INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.name, '') AS BLOB))) - (length(CAST(COALESCE(OLD.name, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.name, '') AS BLOB))) END), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.name, '') AS BLOB))) - (length(CAST(COALESCE(OLD.name, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.name, '') AS BLOB))) END)), folder_rows = MAX(0, folder_rows + (CASE WHEN NEW.user_id = OLD.user_id THEN 0 ELSE 1 END)); END;
CREATE TRIGGER quota_vault_sends_insert BEFORE INSERT ON sends BEGIN SELECT CASE WHEN NOT ((SELECT COUNT(*) FROM sends WHERE id = NEW.id AND user_id = NEW.user_id) = 1 AND (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) <= COALESCE((SELECT (length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))) FROM sends WHERE id = NEW.id AND user_id = NEW.user_id), 0)) AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - COALESCE((SELECT (length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))) FROM sends WHERE id = NEW.id AND user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824 OR COALESCE((SELECT send_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 - (SELECT COUNT(*) FROM sends WHERE id = NEW.id AND user_id = NEW.user_id) > 2000) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_sends_update BEFORE UPDATE ON sends BEGIN SELECT CASE WHEN (NEW.user_id = OLD.user_id AND (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824)) OR (NEW.user_id <> OLD.user_id AND ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) > 25165824 OR COALESCE((SELECT send_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 > 2000)) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_usage_sends_insert AFTER INSERT ON sends BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB)))), 0, 0, 1, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + ((length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))))), send_rows = MAX(0, send_rows + (1)); END;
CREATE TRIGGER quota_vault_usage_sends_delete AFTER DELETE ON sends BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(OLD.user_id, MAX(0, -((length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))))), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (-((length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB)))))), send_rows = MAX(0, send_rows + (-1)); END;
CREATE TRIGGER quota_vault_usage_sends_update AFTER UPDATE ON sends WHEN NEW.user_id <> OLD.user_id OR (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) <> (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) BEGIN UPDATE user_vault_usage SET bytes = MAX(0, bytes - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB)))), send_rows = MAX(0, send_rows - 1) WHERE user_id = OLD.user_id AND NEW.user_id <> OLD.user_id; INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) END), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) - (length(CAST(COALESCE(OLD.data, '') AS BLOB))+length(CAST(COALESCE(OLD.name, '') AS BLOB))+length(CAST(COALESCE(OLD.notes, '') AS BLOB))+length(CAST(COALESCE(OLD.key, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.data, '') AS BLOB))+length(CAST(COALESCE(NEW.name, '') AS BLOB))+length(CAST(COALESCE(NEW.notes, '') AS BLOB))+length(CAST(COALESCE(NEW.key, '') AS BLOB))) END)), send_rows = MAX(0, send_rows + (CASE WHEN NEW.user_id = OLD.user_id THEN 0 ELSE 1 END)); END;
CREATE TRIGGER quota_vault_domain_settings_insert BEFORE INSERT ON domain_settings BEGIN SELECT CASE WHEN NOT ((SELECT COUNT(*) FROM domain_settings WHERE user_id = NEW.user_id) = 1 AND (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) <= COALESCE((SELECT (length(CAST(COALESCE(equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(excluded_global_equivalent_domains, '') AS BLOB))) FROM domain_settings WHERE user_id = NEW.user_id), 0)) AND ((length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - COALESCE((SELECT (length(CAST(COALESCE(equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(excluded_global_equivalent_domains, '') AS BLOB))) FROM domain_settings WHERE user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 25165824 OR COALESCE((SELECT domain_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 - (SELECT COUNT(*) FROM domain_settings WHERE user_id = NEW.user_id) > 1) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_domain_settings_update BEFORE UPDATE ON domain_settings BEGIN SELECT CASE WHEN (NEW.user_id = OLD.user_id AND (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))) AND ((length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) - (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))) + (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 25165824)) OR (NEW.user_id <> OLD.user_id AND ((length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 1048576 OR COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) > 25165824 OR COALESCE((SELECT domain_rows FROM user_vault_usage WHERE user_id = NEW.user_id), 0) + 1 > 1)) THEN RAISE(ABORT, 'Vault data quota exceeded') END; END;
CREATE TRIGGER quota_vault_usage_domain_settings_insert AFTER INSERT ON domain_settings BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB)))), 0, 0, 0, 1) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + ((length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))))), domain_rows = MAX(0, domain_rows + (1)); END;
CREATE TRIGGER quota_vault_usage_domain_settings_delete AFTER DELETE ON domain_settings BEGIN INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(OLD.user_id, MAX(0, -((length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))))), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (-((length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB)))))), domain_rows = MAX(0, domain_rows + (-1)); END;
CREATE TRIGGER quota_vault_usage_domain_settings_update AFTER UPDATE ON domain_settings WHEN NEW.user_id <> OLD.user_id OR (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) <> (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))) BEGIN UPDATE user_vault_usage SET bytes = MAX(0, bytes - (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB)))), domain_rows = MAX(0, domain_rows - 1) WHERE user_id = OLD.user_id AND NEW.user_id <> OLD.user_id; INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(NEW.user_id, MAX(0, CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) - (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) END), 0, 0, 0, 0) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (CASE WHEN NEW.user_id = OLD.user_id THEN (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) - (length(CAST(COALESCE(OLD.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(OLD.excluded_global_equivalent_domains, '') AS BLOB))) ELSE (length(CAST(COALESCE(NEW.equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(NEW.excluded_global_equivalent_domains, '') AS BLOB))) END)), domain_rows = MAX(0, domain_rows + (CASE WHEN NEW.user_id = OLD.user_id THEN 0 ELSE 1 END)); END;
INSERT OR REPLACE INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) SELECT user_id, SUM(bytes), SUM(cipher_rows), SUM(folder_rows), SUM(send_rows), SUM(domain_rows) FROM (SELECT user_id, SUM(length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))) AS bytes, COUNT(*) AS cipher_rows, 0 AS folder_rows, 0 AS send_rows, 0 AS domain_rows FROM ciphers GROUP BY user_id UNION ALL SELECT user_id, SUM(length(CAST(COALESCE(name, '') AS BLOB))), 0, COUNT(*), 0, 0 FROM folders GROUP BY user_id UNION ALL SELECT user_id, SUM(length(CAST(COALESCE(data, '') AS BLOB))+length(CAST(COALESCE(name, '') AS BLOB))+length(CAST(COALESCE(notes, '') AS BLOB))+length(CAST(COALESCE(key, '') AS BLOB))), 0, 0, COUNT(*), 0 FROM sends GROUP BY user_id UNION ALL SELECT user_id, SUM(length(CAST(COALESCE(equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(custom_equivalent_domains, '') AS BLOB))+length(CAST(COALESCE(excluded_global_equivalent_domains, '') AS BLOB))), 0, 0, 0, COUNT(*) FROM domain_settings GROUP BY user_id) GROUP BY user_id;
DELETE FROM user_vault_usage WHERE user_id NOT IN (SELECT user_id FROM ciphers UNION SELECT user_id FROM folders UNION SELECT user_id FROM sends UNION SELECT user_id FROM domain_settings);
