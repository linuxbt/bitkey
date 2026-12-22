/*
 * Bitkey Backup V4 service.
 *
 * The Worker only ever holds the hybrid recipient public keys
 * (ML-KEM-1024 + P-384). New backup payloads are encrypted to both legs
 * (hybrid KEM-DEM), so a stolen backup object or a read-only copy of
 * D1/KV/R2 cannot be decrypted without the user's recovery file. Pure
 * ML-KEM backup keys/containers are not accepted.
 */
import type { Env } from '../types';
import { StorageService } from './storage';
import {
  generateBackupSignerKey,
  buildAttachmentsDigestInput,
  signBackupDigest,
  verifyBackupSignature,
  normalizeBackupDsa,
  resolveSignatureDsa,
  BACKUP_DSA_PARAMS,
  BACKUP_SIGNATURE_SCHEME,
  type BackupDsaAlg,
  type BackupSignature,
  type BackupSignerKey,
} from '../crypto/backup-signing.js';
import {
  BACKUP_V4,
  encryptBackup,
  decryptBackup,
  generateRecoveryKey,
  verifyRecoveryFile,
  importPublicKey,
  exportPublicKey,
  decryptRecoveryPrivateKeys,
  parseRecoveryFile,
  type V4Manifest,
  type GenerateRecoveryResult,
  type VerifyRecoveryResult,
  type ImportPublicKeyResult,
  type ExportPublicKeyResult,
} from '../crypto/backup-v4/index.js';
import { base64UrlToBytes, bytesToBase64Url } from '../crypto/backup-v4/base64.js';
import { writeAuditEvent } from './audit-events';

const BACKUP_PUBLIC_KEY_TABLE = 'backup_public_keys';
const MAX_MANIFEST_JSON_BYTES = 16 * 1024 * 1024;

/**
 * Single source of truth for the backup database size caps, shared by the
 * server export/restore path (backup-archive.ts) and the offline recovery
 * CLI (scripts/bitkey-recovery.ts). The CLI imports these from here rather
 * than restating its own numbers: its previous private cap
 * (db.json limit + 28 B) rejected near-limit db.enc archives this same
 * code had just exported, because a V4 container is not db.json plus a
 * token tag.
 *
 * db.enc overhead: fixed header 1889 B (magic/suite/keyId slots,
 * ML-KEM-1024 ciphertext 1568 B, P-384 ephemeral SPKI 120 B) + manifest
 * block (8 B framing + 16 B tag + 24 B nonce + manifest JSON with one
 * SHA-256 per chunk) + per-chunk framing (8 + 16 + 24 B). Measured
 * overhead is ~3.5 KiB. The allowance is a formula over the chunk count
 * at the db.json limit plus a generous manifest budget, and the export
 * path checks the produced db.enc against the same cap, so export,
 * server restore and CLI decrypt can never disagree.
 */
export const MAX_BACKUP_DB_JSON_BYTES = 32 * 1024 * 1024;
const BACKUP_V4_HEADER_BYTES = 1889;
const BACKUP_V4_BLOCK_FRAMING_BYTES = 8 + 16 + 24;
const BACKUP_V4_MANIFEST_ALLOWANCE_BYTES = 8192;
const BACKUP_V4_CHUNK_BYTES = 4 * 1024 * 1024;
export function backupV4ContainerOverheadBytes(dbJsonBytes: number): number {
  const chunkCount = Math.max(1, Math.ceil(dbJsonBytes / BACKUP_V4_CHUNK_BYTES));
  return BACKUP_V4_HEADER_BYTES + BACKUP_V4_MANIFEST_ALLOWANCE_BYTES
    + BACKUP_V4_BLOCK_FRAMING_BYTES * (chunkCount + 1);
}
export const MAX_BACKUP_DB_ENC_BYTES =
  MAX_BACKUP_DB_JSON_BYTES + backupV4ContainerOverheadBytes(MAX_BACKUP_DB_JSON_BYTES);

export interface BackupPublicKeyRecord {
  keyId: string;
  kem: string;
  publicKey: string; // base64url ML-KEM public key
  ecdhPublicKey: string; // base64url P-384 SPKI
  formatVersion: number;
  status: 'active' | 'retired';
  createdAt: string;
  updatedAt: string;
}

/**
 * Create the backup public key table when the deployment has none yet.
 */
export async function ensureBackupPublicKeysTable(env: Env): Promise<void> {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS ${BACKUP_PUBLIC_KEY_TABLE} (
      key_id TEXT PRIMARY KEY,
      kem TEXT NOT NULL,
      public_key TEXT NOT NULL,
      format_version INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      ecdh_public_key TEXT NOT NULL DEFAULT ''
    )
  `).run();
  // Additive migration for deployments created before the hybrid backup KEM.
  const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_PUBLIC_KEY_TABLE})`)
    .all<{ name: string }>();
  if (!(columns.results || []).some((column) => column.name === 'ecdh_public_key')) {
    await env.DB.prepare(
      `ALTER TABLE ${BACKUP_PUBLIC_KEY_TABLE} ADD COLUMN ecdh_public_key TEXT NOT NULL DEFAULT ''`
    ).run();
  }
  await env.DB.prepare(
    `CREATE INDEX IF NOT EXISTS idx_backup_public_keys_status ON ${BACKUP_PUBLIC_KEY_TABLE}(status)`
  ).run();
  // Enforce "at most one active key" at the database level. The check-then-insert
  // in registerBackupPublicKey covers the common case; this partial unique index
  // makes a concurrent second insert fail atomically instead of leaving two
  // active keys (which would strand backups the user cannot restore).
  await env.DB.prepare(
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_public_keys_single_active ON ${BACKUP_PUBLIC_KEY_TABLE}(status) WHERE status = 'active'`
  ).run();
}

/**
 * Get the active backup public key, if any.
 */
export async function getActiveBackupPublicKey(env: Env): Promise<BackupPublicKeyRecord | null> {
  await ensureBackupPublicKeysTable(env);
  const row = await env.DB.prepare(
    `SELECT key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`
  ).first<{
    key_id: string;
    kem: string;
    public_key: string;
    ecdh_public_key: string;
    format_version: number;
    status: 'active' | 'retired';
    created_at: string;
    updated_at: string;
  }>();
  if (!row) return null;
  return {
    keyId: row.key_id,
    kem: row.kem,
    publicKey: row.public_key,
    ecdhPublicKey: row.ecdh_public_key || '',
    formatVersion: row.format_version,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Read-only eligibility precheck: throws the same errors registration
 * would, before any step-up/PoP is consumed. Registration re-checks. */
export async function assertBackupKeyRegistrationEligible(env: Env, publicKeyJson: string): Promise<void> {
  await ensureBackupPublicKeysTable(env);
  const { publicKey, ecdhPublicKey, keyId } = await importPublicKey(publicKeyJson);
  const existing = await env.DB.prepare(
    `SELECT key_id, public_key, ecdh_public_key, status, updated_at FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ?`
  ).bind(keyId).first<{public_key:string;ecdh_public_key:string;status:string;updated_at:string}>();
  if (existing?.status === 'active') throw new Error('Backup public key already registered');
  if (await getActiveBackupPublicKey(env)) throw new Error('An active backup key already exists: retire or reset it first');
  if (existing) {
    if (existing.public_key !== bytesToBase64Url(publicKey) || (existing.ecdh_public_key || '') !== bytesToBase64Url(ecdhPublicKey)) {
      throw new Error('Backup public key already registered with different key material');
    }
    const successor = await env.DB.prepare(
      `SELECT key_id FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id != ? AND created_at >= ? LIMIT 1`
    ).bind(keyId, existing.updated_at).first();
    if (successor) throw new Error('This backup key was retired and superseded by a newer key; it cannot be reactivated');
  }
}

export interface RegisterBackupPublicKeyResult extends ImportPublicKeyResult {
  /** True when a previously retired key was reactivated instead of inserted. */
  reactivated: boolean;
}

/**
 * Register a new backup public key, or reactivate a retired one.
 * The caller must have already completed re-authentication and consumed a
 * proof-of-possession challenge for this exact key
 * (issueBackupKeyPopChallenge / verifyAndConsumeBackupKeyPopChallenge);
 * the HTTP handler enforces both. Direct service callers are trusted
 * in-process code (tests, fixtures).
 *
 * Retirement is reversible: re-registering the exact public key of a
 * retired row reactivates it (the Web Vault does this by importing the
 * existing recovery file and answering the PoP challenge), provided no
 * other key is active and no newer key has superseded it since it was
 * retired. Once a successor has been registered, the old key stays
 * retired for good: silently resurrecting a superseded recipient would
 * redirect future backups to a key the rotation meant to replace.
 */
export async function registerBackupPublicKey(
  env: Env,
  publicKeyJson: string,
  userId: string
): Promise<RegisterBackupPublicKeyResult> {
  await ensureBackupPublicKeysTable(env);
  const { publicKey, ecdhPublicKey, formatVersion, keyId, kem } = await importPublicKey(publicKeyJson);

  const existing = await env.DB.prepare(
    `SELECT key_id, public_key, ecdh_public_key, status, updated_at
     FROM ${BACKUP_PUBLIC_KEY_TABLE} WHERE key_id = ?`
  ).bind(keyId).first<{
    key_id: string;
    public_key: string;
    ecdh_public_key: string;
    status: 'active' | 'retired';
    updated_at: string;
  }>();
  if (existing?.status === 'active') throw new Error('Backup public key already registered');

  // Only one active key at a time: a new key must follow the explicit
  // rotation/reset flow, never a silent overwrite.
  const active = await getActiveBackupPublicKey(env);
  if (active) {
    throw new Error('An active backup key already exists: retire or reset it first');
  }

  const now = new Date().toISOString();
  let reactivated = false;
  if (existing) {
    if (existing.public_key !== bytesToBase64Url(publicKey)
      || (existing.ecdh_public_key || '') !== bytesToBase64Url(ecdhPublicKey)) {
      throw new Error('Backup public key already registered with different key material');
    }
    const successor = await env.DB.prepare(
      `SELECT key_id FROM ${BACKUP_PUBLIC_KEY_TABLE}
       WHERE key_id != ? AND created_at >= ? LIMIT 1`
    ).bind(keyId, existing.updated_at).first<{ key_id: string }>();
    if (successor) {
      throw new Error(
        'This backup key was retired and superseded by a newer key; it cannot be reactivated'
      );
    }
    try {
      const result = await env.DB.prepare(
        `UPDATE ${BACKUP_PUBLIC_KEY_TABLE} SET status = 'active', updated_at = ?
         WHERE key_id = ? AND status = 'retired'`
      ).bind(now, keyId).run();
      if (!result.meta.changes) {
        throw new Error('Backup public key already registered');
      }
    } catch (error) {
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new Error('An active backup key already exists: retire or reset it first');
      }
      throw error;
    }
    reactivated = true;
  } else {
    try {
      await env.DB.prepare(
        `INSERT INTO ${BACKUP_PUBLIC_KEY_TABLE} (key_id, kem, public_key, ecdh_public_key, format_version, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`
      ).bind(keyId, kem, bytesToBase64Url(publicKey), bytesToBase64Url(ecdhPublicKey), formatVersion, now, now).run();
    } catch (error) {
      // The partial unique index rejects a concurrent second active insert. Surface
      // it with the same clean error the pre-check above produces.
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new Error('An active backup key already exists: retire or reset it first');
      }
      throw error;
    }
  }

  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: reactivated ? 'backup_public_key_reactivated' : 'backup_public_key_registered',
    category: 'security',
    level: 'security',
    targetType: 'backup_public_key',
    targetId: keyId,
    metadata: { keyId, kem, publicKeyBytes: publicKey.length },
  });

  return { publicKey, ecdhPublicKey, formatVersion, keyId, kem, reactivated };
}

/**
 * Retire the active backup public key (key rotation / reset).
 */
export async function retireBackupPublicKey(env: Env, keyId: string, userId: string): Promise<void> {
  await ensureBackupPublicKeysTable(env);
  const result = await env.DB.prepare(
    `UPDATE ${BACKUP_PUBLIC_KEY_TABLE} SET status = 'retired', updated_at = ? WHERE key_id = ? AND status = 'active'`
  ).bind(new Date().toISOString(), keyId).run();
  if (!result.meta.changes) {
    throw new Error('No active backup public key found to retire');
  }
  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: 'backup_public_key_retired',
    category: 'security',
    level: 'security',
    targetType: 'backup_public_key',
    targetId: keyId,
    metadata: { keyId },
  });
}

/**
 * Generate a recovery key pair and passphrase-protected recovery file.
 * Used by the browser and CLI; the private key never leaves the local device.
 */
export async function generateBackupRecoveryKey(passphrase: string): Promise<GenerateRecoveryResult> {
  return generateRecoveryKey({ passphrase });
}

/**
 * Verify a recovery file and passphrase, returning the private key for local
 * decryption only. Never call this with data uploaded by a client.
 */
export async function verifyBackupRecoveryFile(
  recoveryFile: string,
  passphrase: string
): Promise<VerifyRecoveryResult> {
  const parsed = parseRecoveryFile(recoveryFile);
  return verifyRecoveryFile({ recoveryFile: parsed, passphrase });
}

/**
 * Export the active backup public key as backup-public.json.
 */
export async function getBackupPublicKeyExport(env: Env): Promise<ExportPublicKeyResult> {
  const record = await getActiveBackupPublicKey(env);
  if (!record) throw new Error('No active backup public key registered');
  if (!record.ecdhPublicKey) {
    throw new Error('Active backup key is not a hybrid ML-KEM-1024+P-384 key');
  }
  return exportPublicKey({
    publicKey: base64UrlToBytes(record.publicKey),
    ecdhPublicKey: base64UrlToBytes(record.ecdhPublicKey),
  });
}

/**
 * Worker-held backup source-authentication signer (Option A). Generated on the
 * first backup and stored server-side so unattended automatic backups keep
 * working. Storing the private key here means a full Cloudflare compromise can
 * forge signatures; it does stop an attacker with only remote-storage write
 * access.
 */
const BACKUP_SIGNER_KEY_TABLE = 'backup_signer_key';
const SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX = 'aesgcm:v2:';
const SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX = 'aesgcm:v1:';

async function deriveSignerKeyEncryptionKey(rootSecret: string | undefined, salt: string): Promise<CryptoKey> {
  if (!rootSecret) throw new Error('A root secret is required to protect the backup signer key');
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(rootSecret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode(salt),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// The signer key is sealed with the stable ACCOUNT_ENCRYPTION_KEY, not
// JWT_SECRET: the README allows rotating JWT_SECRET after migration, and a
// rotation must not make the stored signer key unreadable.
async function sealSignerPrivateKey(env: Env, privateKey: Uint8Array): Promise<string> {
  const key = await deriveSignerKeyEncryptionKey(env.ACCOUNT_ENCRYPTION_KEY, 'bitkey.backup-signer.private-key.v2');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    privateKey
  );
  return SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX + bytesToBase64Url(iv) + '.' + bytesToBase64Url(new Uint8Array(ciphertext));
}

/** Test-only helper: let audit fixtures seed a signer row that unseals with the real code path. */
// Test-only helper, gated on a test flag so it is inert in production builds.
export async function sealSignerPrivateKeyForTest(env: Env, privateKey: Uint8Array): Promise<string> {
  if (!(env as Env & { BACKUP_SIGNER_TEST_HOOKS?: string }).BACKUP_SIGNER_TEST_HOOKS) {
    throw new Error('sealSignerPrivateKeyForTest is only available in tests');
  }
  return sealSignerPrivateKey(env, privateKey);
}

async function openSignerPrivateKey(
  env: Env,
  stored: string,
): Promise<{ privateKey: Uint8Array; needsRewrap: boolean }> {
  const legacy = stored.startsWith(SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX);
  const prefix = legacy ? SIGNER_PRIVATE_KEY_LEGACY_ENVELOPE_PREFIX : SIGNER_PRIVATE_KEY_ENVELOPE_PREFIX;
  if (!stored.startsWith(prefix)) throw new Error('Backup signer key envelope is malformed');
  const [ivPart, ciphertextPart] = stored.slice(prefix.length).split('.');
  if (!ivPart || !ciphertextPart) throw new Error('Backup signer key envelope is malformed');
  const key = legacy
    ? await deriveSignerKeyEncryptionKey(env.JWT_SECRET, 'bitkey.backup-signer.private-key.v1')
    : await deriveSignerKeyEncryptionKey(env.ACCOUNT_ENCRYPTION_KEY, 'bitkey.backup-signer.private-key.v2');
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64UrlToBytes(ivPart) },
      key,
      base64UrlToBytes(ciphertextPart)
    );
  } catch {
    // Deterministic authentication failure: the sealing secret changed
    // (ACCOUNT_ENCRYPTION_KEY rotated for v2 envelopes, JWT_SECRET for
    // legacy v1). Name the recovery path instead of surfacing a raw
    // WebCrypto error that leaves backups deadlocked with no remedy.
    throw new Error(
      'Backup signer private key cannot be unsealed: the sealing secret ' +
      '(ACCOUNT_ENCRYPTION_KEY, or JWT_SECRET for a legacy envelope) has changed. ' +
      'Restore the previous secret, or reset the signer key via ' +
      'POST /api/admin/backup/signer-key/reset (master password + step-up) ' +
      'and pin the previous signer public key if old archives must still restore.'
    );
  }
  return { privateKey: new Uint8Array(plaintext), needsRewrap: legacy };
}

const BACKUP_SIGNER_KEY_TABLE_V2 = `${BACKUP_SIGNER_KEY_TABLE}_v2`;

async function readSignerTableSql(env: Env): Promise<string | null> {
  const row = await env.DB.prepare(
    `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`
  ).bind(BACKUP_SIGNER_KEY_TABLE).first<{ sql: string | null }>();
  return row?.sql ?? null;
}

function createSignerTableSql(table: string): string {
  return `CREATE TABLE IF NOT EXISTS ${table} (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    key_id TEXT NOT NULL,
    alg TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    private_key TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`;
}

/** Infer the signer algorithm from a stored public key length. */
function dsaForPublicKeyLength(length: number): BackupDsaAlg | null {
  for (const [alg, params] of Object.entries(BACKUP_DSA_PARAMS) as Array<[BackupDsaAlg, { publicKeyBytes: number }]>) {
    if (params.publicKeyBytes === length) return alg;
  }
  return null;
}

/** Only ML-DSA-87 signers exist; a stored key of any other size/alg fails closed. */
function resolveStoredDsa(stored: unknown, publicKeyBytes: number): BackupDsaAlg {
  const alg = normalizeBackupDsa(stored) ?? dsaForPublicKeyLength(publicKeyBytes);
  if (alg !== 'ML-DSA-87') {
    throw new Error('Stored backup signer key is not ML-DSA-87; refusing to use a downgraded signer');
  }
  return alg;
}

/**
 * Migrate known older layouts to the singleton layout. Only a confirmed
 * schema is touched; any unexpected table definition fails closed so a
 * transient database error can never delete an existing signer key.
 */
async function ensureSignerTableLayout(env: Env): Promise<void> {
  const sql = await readSignerTableSql(env);
  if (!sql) {
    // A previous migration may have been interrupted between DROP and RENAME;
    // adopt the migrated table instead of silently creating an empty one.
    const leftover = await env.DB.prepare(
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`
    ).bind(BACKUP_SIGNER_KEY_TABLE_V2).first<{ sql: string | null }>();
    if (leftover?.sql) {
      await env.DB.prepare(`ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE_V2} RENAME TO ${BACKUP_SIGNER_KEY_TABLE}`).run();
      return;
    }
    await env.DB.prepare(createSignerTableSql(BACKUP_SIGNER_KEY_TABLE)).run();
    return;
  }
  const normalized = sql.replace(/\s+/g, ' ').toLowerCase();
  if (normalized.includes('singleton')) {
    // Additive migration for deployments created before algorithm agility.
    if (!normalized.includes('alg')) {
      await env.DB.prepare(`ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE} ADD COLUMN alg TEXT NOT NULL DEFAULT ''`).run();
    }
    return;
  }

  const isLegacyEcdsa = normalized.includes('public_jwk') || normalized.includes('private_jwk');
  const isMlDsaUnsigned = normalized.includes('public_key') && normalized.includes('private_key');
  if (!isLegacyEcdsa && !isMlDsaUnsigned) {
    throw new Error('Unrecognized backup signer key table layout; refusing to migrate');
  }

  await env.DB.prepare(createSignerTableSql(BACKUP_SIGNER_KEY_TABLE_V2)).run();
  if (isMlDsaUnsigned) {
    // Copy ML-DSA rows as the singleton. Legacy ECDSA rows are intentionally
    // not copied: they cannot verify ML-DSA-87 signatures.
    await env.DB.prepare(`
      INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE_V2} (singleton, key_id, alg, public_key, private_key, created_at)
      SELECT 1, key_id, '', public_key, private_key, created_at FROM ${BACKUP_SIGNER_KEY_TABLE} LIMIT 1
    `).run();
  }
  await env.DB.prepare(`DROP TABLE ${BACKUP_SIGNER_KEY_TABLE}`).run();
  await env.DB.prepare(`ALTER TABLE ${BACKUP_SIGNER_KEY_TABLE_V2} RENAME TO ${BACKUP_SIGNER_KEY_TABLE}`).run();
}

export async function ensureBackupSignerKey(env: Env): Promise<BackupSignerKey> {
  await ensureSignerTableLayout(env);
  // Reserve the singleton row first so concurrent first backups converge on
  // one key: only the request that wins the conditional UPDATE keeps its key.
  await env.DB.prepare(
    `INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at) VALUES (1, '', '', '', '', ?)`
  ).bind(new Date().toISOString()).run();
  const existing = await env.DB.prepare(
    `SELECT key_id, alg, public_key, private_key FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<{ key_id: string; alg: string; public_key: string; private_key: string }>();
  if (!existing) throw new Error('Backup signer key row is missing after initialization');
  if (existing.key_id) {
    const opened = await openSignerPrivateKey(env, existing.private_key);
    if (opened.needsRewrap) {
      await env.DB.prepare(
        `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET private_key = ? WHERE singleton = 1 AND key_id = ?`
      ).bind(await sealSignerPrivateKey(env, opened.privateKey), existing.key_id).run();
    }
    const publicKey = base64UrlToBytes(existing.public_key);
    const alg = resolveStoredDsa(existing.alg, publicKey.byteLength);
    return {
      keyId: existing.key_id,
      alg,
      publicKey,
      privateKey: opened.privateKey,
    };
  }
  const signer = await generateBackupSignerKey();
  const update = await env.DB.prepare(
    `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ? WHERE singleton = 1 AND key_id = ''`
  ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), await sealSignerPrivateKey(env, signer.privateKey), new Date().toISOString()).run();
  if (Number(update.meta?.changes ?? 0) === 0) {
    // A concurrent request initialized the key first; use the winner.
    const winner = await env.DB.prepare(
      `SELECT key_id, alg, public_key, private_key FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
    ).first<{ key_id: string; alg: string; public_key: string; private_key: string }>();
    if (!winner?.key_id) throw new Error('Backup signer key initialization did not converge');
    const winnerPublicKey = base64UrlToBytes(winner.public_key);
    return {
      keyId: winner.key_id,
      alg: resolveStoredDsa(winner.alg, winnerPublicKey.byteLength),
      publicKey: winnerPublicKey,
      privateKey: (await openSignerPrivateKey(env, winner.private_key)).privateKey,
    };
  }
  return signer;
}

/**
 * Public export only, for the admin to pin locally before restores.
 * Read-only: returns null when no signer exists yet instead of creating
 * one — signer creation happens on the explicit backup path
 * (ensureBackupSignerKey during archive creation), never as a side effect
 * of a GET.
 */
export interface BackupSignerResetResult {
  keyId: string;
  publicKey: string;
  alg: BackupDsaAlg;
  previousKeyId: string | null;
  previousPublicKey: string | null;
  pinnedPreviousSigner: boolean;
}

/**
 * Reset (replace) the Worker-held signer key. This is the escape hatch for
 * the sealing-key deadlock: after ACCOUNT_ENCRYPTION_KEY (or, for a legacy
 * envelope, JWT_SECRET) rotation the stored private key can no longer be
 * unsealed and every backup fails. The caller must already have verified
 * master password + step-up. A fresh ML-DSA-87 signer is generated and
 * sealed under the current secret; the previous public key is returned so
 * the admin can pin it (pinPreviousSigner) and keep restoring archives the
 * old signer produced. Pinning is explicit and off by default: if the reset
 * is because the old signer may be compromised, its signatures must stop
 * being trusted. The replacement is CAS-guarded on the previous keyId so a
 * concurrent reset cannot silently interleave.
 */
export async function resetBackupSignerKey(
  env: Env,
  userId: string,
  options: { pinPreviousSigner?: boolean } = {}
): Promise<BackupSignerResetResult> {
  await ensureSignerTableLayout(env);
  const existing = await env.DB.prepare(
    `SELECT key_id, public_key FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<{ key_id: string; public_key: string }>();
  const previousKeyId = String(existing?.key_id || '').trim() || null;
  const previousPublicKey = String(existing?.public_key || '').trim() || null;

  const signer = await generateBackupSignerKey();
  const sealed = await sealSignerPrivateKey(env, signer.privateKey);
  const now = new Date().toISOString();
  let changes: number;
  if (existing) {
    const update = await env.DB.prepare(
      `UPDATE ${BACKUP_SIGNER_KEY_TABLE} SET key_id = ?, alg = ?, public_key = ?, private_key = ?, created_at = ?
       WHERE singleton = 1 AND key_id = ?`
    ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now,
      String(existing.key_id || '')).run();
    changes = Number(update.meta?.changes ?? 0);
  } else {
    const insert = await env.DB.prepare(
      `INSERT OR IGNORE INTO ${BACKUP_SIGNER_KEY_TABLE} (singleton, key_id, alg, public_key, private_key, created_at)
       VALUES (1, ?, ?, ?, ?, ?)`
    ).bind(signer.keyId, signer.alg, bytesToBase64Url(signer.publicKey), sealed, now).run();
    changes = Number(insert.meta?.changes ?? 0);
  }
  if (changes !== 1) {
    throw new Error('Backup signer key changed concurrently; retry the reset');
  }

  let pinnedPreviousSigner = false;
  if (options.pinPreviousSigner && previousKeyId && previousPublicKey
      && previousKeyId !== signer.keyId) {
    try {
      await addTrustedBackupSignerKey(env, previousKeyId, previousPublicKey);
      pinnedPreviousSigner = true;
    } catch (error) {
      // Already pinned is fine; anything else must not hide that the reset
      // itself succeeded, so surface it in the audit trail below.
      if (!(error instanceof Error && /UNIQUE constraint failed/i.test(error.message))) {
        throw new Error(
          `Signer key was reset to ${signer.keyId}, but pinning the previous signer failed: ${
            error instanceof Error ? error.message : String(error)}`
        );
      }
      pinnedPreviousSigner = true;
    }
  }

  await writeAuditEvent(new StorageService(env.DB, env.ACCOUNT_ENCRYPTION_KEY), {
    actorUserId: userId,
    action: 'backup_signer_key_reset',
    category: 'security',
    level: 'security',
    targetType: 'backup_signer_key',
    targetId: signer.keyId,
    metadata: { keyId: signer.keyId, previousKeyId, pinnedPreviousSigner },
  });
  return {
    keyId: signer.keyId,
    publicKey: bytesToBase64Url(signer.publicKey),
    alg: signer.alg,
    previousKeyId,
    previousPublicKey,
    pinnedPreviousSigner,
  };
}

export async function getBackupSignerPublicKeyExport(
  env: Env
): Promise<{ keyId: string; publicKey: string; alg: BackupDsaAlg } | null> {
  const existing = await readExistingSignerPublicKey(env);
  if (!existing) return null;
  const alg = resolveStoredDsa(null, base64UrlToBytes(existing.publicKey).byteLength);
  return { keyId: existing.keyId, publicKey: existing.publicKey, alg };
}

// Locally pinned signer public keys. When pins exist, matching ANY pinned
// key is sufficient (OR logic): a fresh instance that generated its own
// signer before the old archive is restored must not be locked out when the
// admin correctly pinned the archive's signer offline. With no pins, the
// instance signer itself must verify.
const BACKUP_TRUSTED_SIGNER_KEYS_TABLE = 'backup_trusted_signer_keys';

/**
 * Pin authentication (deep360 #34): the pin table lives in the same D1
 * database an attacker with a D1 write primitive can reach, so a bare
 * (key_id, public_key) row is not a trust anchor — it can be injected
 * wholesale and then "verify" a forged archive signed by the injected
 * key. Every pin therefore carries an HMAC keyed by a Worker secret
 * (ACCOUNT_ENCRYPTION_KEY, falling back to JWT_SECRET) over the pin
 * contents. Rows without a valid MAC — including every pin registered
 * before this change — are NOT trusted and are excluded from listing
 * and verification; the admin re-registers (re-pins) the signer public
 * key, which rewrites the row with a MAC. There is deliberately no
 * silent migration of legacy rows: a legacy row is indistinguishable
 * from an injected one.
 */
async function trustedSignerPinMac(env: Env, keyId: string, publicKey: string, createdAt: string): Promise<string | null> {
  const secret = String(env.ACCOUNT_ENCRYPTION_KEY || env.JWT_SECRET || '');
  if (!secret) return null;
  const keyMaterial = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(`bitkey.trusted-signer-pin.v1\0${secret}`));
  const key = await crypto.subtle.importKey('raw', keyMaterial, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign(
    'HMAC', key, new TextEncoder().encode(`${keyId}\n${publicKey}\n${createdAt}`));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function ensureTrustedSignerKeysTable(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} (
      key_id TEXT PRIMARY KEY,
      public_key TEXT NOT NULL,
      created_at TEXT NOT NULL,
      mac TEXT NOT NULL DEFAULT ''
    )`
  ).run();
  const columns = await env.DB.prepare(`PRAGMA table_info(${BACKUP_TRUSTED_SIGNER_KEYS_TABLE})`)
    .all<{ name: string }>();
  if (!(columns.results || []).some((column) => column.name === 'mac')) {
    await env.DB.prepare(
      `ALTER TABLE ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} ADD COLUMN mac TEXT NOT NULL DEFAULT ''`
    ).run();
  }
}

export async function listTrustedBackupSignerKeys(
  env: Env
): Promise<Array<{ keyId: string; publicKey: string; createdAt: string }>> {
  await ensureTrustedSignerKeysTable(env);
  const rows = await env.DB.prepare(
    `SELECT key_id, public_key, created_at, mac FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} ORDER BY created_at ASC`
  ).all<{ key_id: string; public_key: string; created_at: string; mac: string }>();
  const authenticated: Array<{ keyId: string; publicKey: string; createdAt: string }> = [];
  for (const row of rows.results || []) {
    const keyId = String(row.key_id || '');
    const publicKey = String(row.public_key || '');
    const createdAt = String(row.created_at || '');
    const expected = await trustedSignerPinMac(env, keyId, publicKey, createdAt);
    if (!expected || !timingSafeEqualHex(String(row.mac || ''), expected)) {
      // Legacy (pre-MAC) or injected/tampered pin: never trusted. The
      // admin must re-pin the signer key explicitly to restore trust.
      console.warn('Ignoring unauthenticated trusted signer pin (missing/invalid MAC); re-pin the signer key', { keyId });
      continue;
    }
    authenticated.push({ keyId, publicKey, createdAt });
  }
  return authenticated;
}

export async function addTrustedBackupSignerKey(
  env: Env,
  keyId: string,
  publicKey: string
): Promise<void> {
  const normalizedKeyId = String(keyId || '').trim();
  const normalizedPublicKey = String(publicKey || '').trim();
  if (!normalizedKeyId || !normalizedPublicKey) {
    throw new Error('Signer key id and public key are required');
  }
  if (!/^[0-9a-f]{64}$/i.test(normalizedKeyId)) {
    throw new Error('Signer key id must be a 64-character hex fingerprint');
  }
  let publicKeyBytes: Uint8Array;
  try {
    publicKeyBytes = base64UrlToBytes(normalizedPublicKey);
  } catch {
    throw new Error('Signer public key is not valid base64url');
  }
  const dsa = dsaForPublicKeyLength(publicKeyBytes.byteLength);
  if (!dsa) {
    const allowed = Object.entries(BACKUP_DSA_PARAMS).map(([alg, p]) => `${alg}=${p.publicKeyBytes}`).join(', ');
    throw new Error(`Signer public key must be one of: ${allowed} bytes`);
  }
  // The keyId is defined as the SHA-256 fingerprint of the public key and
  // is recomputed server-side: a pin whose keyId does not bind to its key
  // could never verify (verification matches on keyId first) and would
  // silently lock restores out, so reject it at registration time.
  const fingerprint = await sha256Hex(publicKeyBytes);
  if (fingerprint !== normalizedKeyId.toLowerCase()) {
    throw new Error('Signer key id does not match the SHA-256 fingerprint of the public key');
  }
  await ensureTrustedSignerKeysTable(env);
  const createdAt = new Date().toISOString();
  const mac = await trustedSignerPinMac(env, fingerprint, normalizedPublicKey, createdAt);
  if (!mac) {
    throw new Error('A root secret (ACCOUNT_ENCRYPTION_KEY) is required to authenticate signer pins');
  }
  // Upsert: re-pinning the same key rewrites a legacy/unauthenticated
  // row with a MAC instead of failing on the primary key.
  await env.DB.prepare(
    `INSERT INTO ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} (key_id, public_key, created_at, mac) VALUES (?, ?, ?, ?)
     ON CONFLICT(key_id) DO UPDATE SET public_key = excluded.public_key,
       created_at = excluded.created_at, mac = excluded.mac`
  ).bind(fingerprint, normalizedPublicKey, createdAt, mac).run();
}

export async function removeTrustedBackupSignerKey(env: Env, keyId: string): Promise<number> {
  await ensureTrustedSignerKeysTable(env);
  const result = await env.DB.prepare(
    `DELETE FROM ${BACKUP_TRUSTED_SIGNER_KEYS_TABLE} WHERE key_id = ?`
  ).bind(String(keyId || '').trim()).run();
  return Number(result.meta?.changes ?? 0);
}

/**
 * Read the existing signer public key without creating a signer. Verification
 * only needs the public half, so it also works when the private key cannot be
 * unsealed (for example after a deliberate ACCOUNT_ENCRYPTION_KEY change).
 */
export async function readExistingSignerPublicKey(env: Env): Promise<{ keyId: string; publicKey: string } | null> {
  const sql = await readSignerTableSql(env);
  if (!sql) return null;
  // Older layouts (pre-singleton) must be migrated first: this read is also
  // reached on a restore before any export has initialized the signer.
  await ensureSignerTableLayout(env);
  const row = await env.DB.prepare(
    `SELECT key_id, public_key FROM ${BACKUP_SIGNER_KEY_TABLE} WHERE singleton = 1`
  ).first<{ key_id: string; public_key: string }>();
  const keyId = String(row?.key_id || '').trim();
  const publicKey = String(row?.public_key || '').trim();
  return keyId && publicKey ? { keyId, publicKey } : null;
}

/**
 * Verify signature.json for an already decrypted plaintext restore archive.
 *
 * Trust is OR across the two sources, with pins taking precedence when
 * configured: if the admin pinned signer keys offline, verifying against
 * any one pinned key is sufficient — even when this instance has since
 * generated a different signer (the fresh-instance restore trap). If no
 * pins exist, the archive must verify against this instance's Worker-held
 * signer, so a forged archive written directly to remote storage is
 * rejected. A replaced Cloudflare-side signer cannot re-authorize forged
 * archives while pins are configured, because pins are then the only
 * accepted source. Fails closed.
 */
export async function assertPlaintextRestoreSignature(
  env: Env,
  files: Record<string, Uint8Array>
): Promise<void> {
  const signatureBytes = files['signature.json'];
  if (!signatureBytes) {
    throw new Error('Backup archive is not signed; signed archives are required');
  }
  const manifestBytes = files['manifest.json'];
  const dbBytes = files['db.json'];
  if (!manifestBytes || !dbBytes) {
    throw new Error('Plaintext restore archive is missing manifest.json or db.json');
  }
  let signature: BackupSignature;
  try {
    signature = JSON.parse(new TextDecoder().decode(signatureBytes)) as BackupSignature;
  } catch {
    throw new Error('Backup signature is malformed');
  }
  if (signature?.scheme !== BACKUP_SIGNATURE_SCHEME) {
    throw new Error('Unsupported backup signature scheme');
  }
  const sha256Hex = async (bytes: Uint8Array): Promise<string> => {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
  };
  const attachmentEntries: Array<{ name: string; sha256Hex: string }> = [];
  for (const [name, bytes] of Object.entries(files)) {
    if (!name.startsWith('attachments/')) continue;
    attachmentEntries.push({ name, sha256Hex: await sha256Hex(bytes) });
  }
  // External-attachment archives (deep360 MH2): the signed manifest
  // carries each external blob's SHA-256, and new exports bind
  // attachmentsHash to those manifest entries (not to whatever happens
  // to be inline), so a CLI-merged archive — manifest and signature
  // untouched, blobs added under attachments/ — still verifies, and a
  // remote-fetch restore verifies before any blob is downloaded.
  // Legacy external archives were signed over an empty inline set;
  // that form is accepted only when every inline blob present matches
  // the signed manifest hash/size exactly, so the binding still holds
  // through the manifest. Extra inline files not in the manifest fail.
  let manifestAttachmentStorage: string | null = null;
  const manifestBlobEntries: Array<{ name: string; sha256Hex: string }> = [];
  const manifestBlobByName = new Map<string, { sizeBytes: number; sha256Hex?: string }>();
  try {
    const manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as {
      attachmentStorage?: unknown;
      attachmentBlobs?: Array<{ blobName?: unknown; sizeBytes?: unknown; sha256Hex?: unknown }>;
    };
    manifestAttachmentStorage = typeof manifest.attachmentStorage === 'string'
      ? manifest.attachmentStorage : null;
    for (const blob of manifest.attachmentBlobs || []) {
      const blobName = String(blob?.blobName || '').trim();
      if (!blobName) continue;
      const entryName = `attachments/${blobName}.bin`;
      const blobSha = typeof blob.sha256Hex === 'string' ? blob.sha256Hex.trim().toLowerCase() : undefined;
      manifestBlobByName.set(entryName, {
        sizeBytes: Number(blob.sizeBytes) || 0,
        ...(blobSha ? { sha256Hex: blobSha } : {}),
      });
      if (blobSha) manifestBlobEntries.push({ name: entryName, sha256Hex: blobSha });
    }
  } catch {
    throw new Error('Backup archive manifest is malformed');
  }
  const isExternal = manifestAttachmentStorage === 'external';
  if (isExternal) {
    for (const entry of attachmentEntries) {
      const declared = manifestBlobByName.get(entry.name);
      if (!declared) {
        throw new Error(`Backup archive contains an attachment not declared in the signed manifest: ${entry.name}`);
      }
      if (files[entry.name].byteLength !== declared.sizeBytes) {
        throw new Error(`Backup attachment size does not match the signed manifest: ${entry.name}`);
      }
      if (declared.sha256Hex && entry.sha256Hex !== declared.sha256Hex) {
        throw new Error(`Backup attachment content does not match the signed manifest: ${entry.name}`);
      }
    }
  }
  const signatureKeyId = String(signature.signerKeyId || '').trim();
  const signatureBytesValue = String(signature.signature || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signatureKeyId)) {
    throw new Error('Backup signature has an invalid signer key id');
  }
  if (!signatureBytesValue) {
    throw new Error('Backup signature is missing the signature value');
  }
  if (String(signature.signedFields?.signerKeyId ?? '') !== signatureKeyId) {
    throw new Error('Backup signature signer key id does not match the signed fields');
  }
  const attachmentsHashCandidates: string[] = [];
  if (isExternal && manifestBlobEntries.length) {
    attachmentsHashCandidates.push(
      await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(manifestBlobEntries))));
  }
  attachmentsHashCandidates.push(
    await sha256Hex(new TextEncoder().encode(buildAttachmentsDigestInput(
      isExternal ? [] : attachmentEntries))));
  const dbJsonHash = await sha256Hex(dbBytes);
  const archiveManifestHash = await sha256Hex(manifestBytes);
  const signedFieldsCandidates = attachmentsHashCandidates.map((attachmentsHash) => ({
    keyId: signature.signedFields?.keyId ?? '',
    signerKeyId: signature.signedFields?.signerKeyId ?? '',
    exportedAt: signature.signedFields?.exportedAt ?? '',
    dbJsonHash,
    archiveManifestHash,
    attachmentsHash,
  }));
  const verifyAgainst = async (key: { keyId: string; publicKey: string }): Promise<boolean> => {
    if (key.keyId.toLowerCase() !== signatureKeyId.toLowerCase()) return false;
    let publicKeyBytes: Uint8Array;
    try {
      publicKeyBytes = base64UrlToBytes(String(key.publicKey || ''));
    } catch {
      return false;
    }
    // keyId must be the fingerprint of the key it names, including for
    // rows pinned before registration enforced the binding.
    if (await sha256Hex(publicKeyBytes) !== key.keyId.toLowerCase()) return false;
    return signedFieldsCandidates.some((signedFields) =>
      verifyBackupSignature(publicKeyBytes, signatureBytesValue, signedFields, resolveSignatureDsa(signature.alg)));
  };

  const ownSigner = await readExistingSignerPublicKey(env);
  const pinnedKeys = (await listTrustedBackupSignerKeys(env)).map((row) => ({
    keyId: row.keyId,
    publicKey: row.publicKey,
  }));
  if (!ownSigner && !pinnedKeys.length) {
    throw new Error('No trusted backup signer key is configured; pin the signer public key before restoring');
  }
  if (pinnedKeys.length) {
    // Pinned keys are the admin-held offline trust anchor: any one match is
    // sufficient, regardless of this instance's own signer.
    let pinnedVerified = false;
    for (const pinnedKey of pinnedKeys) {
      if (await verifyAgainst(pinnedKey)) { pinnedVerified = true; break; }
    }
    if (!pinnedVerified) {
      throw new Error('Backup signature does not match any pinned signer key; the archive may be forged or tampered with');
    }
    return;
  }
  if (!ownSigner || !await verifyAgainst(ownSigner)) {
    throw new Error('Backup signature does not match this instance signer key; the archive may be forged or tampered with');
  }
}

/**
 * Remote attachment index authentication. The index lives on the backup
 * destination, where a write-only storage attacker could otherwise
 * tamper with it to make attachment sync skip blobs that are not really
 * there, or to drop archive->blob references so retention pruning
 * deletes blobs a retained archive still needs. The index payload is
 * therefore signed with the Worker-held backup signer (domain-separated
 * from archive signatures via the keyId field, which is never a real
 * recovery key id) and verified against this instance's signer or any
 * pinned signer before its contents are trusted for skipping/pruning.
 */
export interface RemoteAttachmentIndexSignature {
  signerKeyId: string;
  signedAt: string;
  signature: string;
}

const REMOTE_ATTACHMENT_INDEX_DOMAIN = 'remote-attachment-index-v1';

function remoteAttachmentIndexSignedFields(
  signerKeyId: string,
  signedAt: string,
  payloadSha256Hex: string
): BackupSignature['signedFields'] {
  return {
    keyId: REMOTE_ATTACHMENT_INDEX_DOMAIN,
    signerKeyId,
    exportedAt: signedAt,
    dbJsonHash: payloadSha256Hex,
    archiveManifestHash: '',
    attachmentsHash: '',
  };
}

/**
 * Destination binding for the remote attachment index (deep360 #3):
 * the signed index payload carries this value so an index copied from
 * another destination (or another instance pointing at a different
 * bucket/path/credentials) never authenticates here. Keyed by a Worker
 * secret so the value stored on the destination does not leak a
 * dictionary-attackable hash of the destination credentials. Rotating
 * the secret invalidates the binding and the index is rebuilt
 * (fail-safe: pruning skipped that round).
 */
export async function remoteAttachmentIndexDestinationBinding(
  env: Env,
  destinationIdentity: string
): Promise<string> {
  const secret = String(env.ACCOUNT_ENCRYPTION_KEY || env.JWT_SECRET || '');
  return sha256Hex(new TextEncoder().encode(
    `bitkey.remote-attachment-index.destination.v1\0${secret}\0${destinationIdentity}`));
}

export async function signRemoteAttachmentIndex(
  env: Env,
  canonicalPayload: string
): Promise<RemoteAttachmentIndexSignature> {
  const signer = await ensureBackupSignerKey(env);
  const signedAt = new Date().toISOString();
  const payloadSha256Hex = await sha256Hex(new TextEncoder().encode(canonicalPayload));
  return {
    signerKeyId: signer.keyId,
    signedAt,
    signature: signBackupDigest(
      signer.privateKey,
      remoteAttachmentIndexSignedFields(signer.keyId, signedAt, payloadSha256Hex),
      signer.alg
    ),
  };
}

export async function verifyRemoteAttachmentIndexSignature(
  env: Env,
  canonicalPayload: string,
  signature: RemoteAttachmentIndexSignature | null | undefined
): Promise<boolean> {
  const signerKeyId = String(signature?.signerKeyId || '').trim();
  const signedAt = String(signature?.signedAt || '').trim();
  const signatureValue = String(signature?.signature || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(signerKeyId) || !signedAt || !signatureValue) return false;
  const payloadSha256Hex = await sha256Hex(new TextEncoder().encode(canonicalPayload));
  const signedFields = remoteAttachmentIndexSignedFields(signerKeyId, signedAt, payloadSha256Hex);
  const candidates: Array<{ keyId: string; publicKey: string }> = [];
  const ownSigner = await readExistingSignerPublicKey(env).catch(() => null);
  if (ownSigner) candidates.push(ownSigner);
  for (const pinned of await listTrustedBackupSignerKeys(env).catch(() => [])) {
    candidates.push({ keyId: pinned.keyId, publicKey: pinned.publicKey });
  }
  for (const candidate of candidates) {
    if (candidate.keyId.toLowerCase() !== signerKeyId.toLowerCase()) continue;
    let publicKeyBytes: Uint8Array;
    try {
      publicKeyBytes = base64UrlToBytes(candidate.publicKey);
    } catch {
      continue;
    }
    // keyId must be the fingerprint of the key it names.
    if (await sha256Hex(publicKeyBytes) !== candidate.keyId.toLowerCase()) continue;
    if (verifyBackupSignature(publicKeyBytes, signatureValue, signedFields)) return true;
  }
  return false;
}

/**
 * Encrypt a backup database JSON with the active backup public key.
 * The archive-level manifest.json is embedded as the V4 manifest so that the
 * encrypted payload stays bound to the archive it belongs to.
 */
export async function encryptBackupV4Database(
  dbJson: Uint8Array,
  manifestJson: Uint8Array,
  activeKey: BackupPublicKeyRecord
): Promise<Uint8Array> {
  if (!activeKey.ecdhPublicKey) {
    throw new Error(
      'Active backup key is not a hybrid ML-KEM-1024+P-384 key: ' +
      'register a hybrid recovery key first'
    );
  }
  return encryptBackupV4Payload(
    dbJson,
    manifestJson,
    base64UrlToBytes(activeKey.publicKey),
    base64UrlToBytes(activeKey.ecdhPublicKey)
  );
}

/**
 * Low-level variant that takes raw public key bytes (used by tests and by the
 * recovery CLI, which never talks to D1).
 */
export async function encryptBackupV4Payload(
  dbJson: Uint8Array,
  manifestJson: Uint8Array,
  publicKey: Uint8Array,
  ecdhPublicKey: Uint8Array
): Promise<Uint8Array> {
  if (manifestJson.length > MAX_MANIFEST_JSON_BYTES) throw new Error('Backup manifest is too large');
  let archiveManifest: Record<string, unknown>;
  try {
    archiveManifest = JSON.parse(new TextDecoder().decode(manifestJson)) as Record<string, unknown>;
  } catch {
    throw new Error('Backup manifest is not valid JSON');
  }
  const tableCounts = archiveManifest.tableCounts && typeof archiveManifest.tableCounts === 'object'
    ? archiveManifest.tableCounts as Record<string, number>
    : {};
  const includes = archiveManifest.includes && typeof archiveManifest.includes === 'object'
    ? archiveManifest.includes as { attachments?: boolean }
    : {};
  const chunkSize = BACKUP_V4.defaultChunkSize;
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < dbJson.length; offset += chunkSize) {
    chunks.push(dbJson.slice(offset, offset + chunkSize));
  }
  if (chunks.length === 0) chunks.push(new Uint8Array(0));
  const hashes = await Promise.all(chunks.map(async (chunk) => {
    const digest = await crypto.subtle.digest('SHA-256', chunk);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }));
  const manifest: Omit<V4Manifest, 'formatVersion' | 'suiteId' | 'keyId' | 'backupId'> = {
    exportedAt: String(archiveManifest.exportedAt || new Date().toISOString()),
    appVersion: String(archiveManifest.appVersion || 'unknown'),
    tableCounts,
    includes: { attachments: !!includes.attachments },
    blobSummary: archiveManifest.blobSummary as V4Manifest['blobSummary'],
    chunks: { count: chunks.length, size: chunkSize, hashes },
    archiveManifestHash: await sha256Hex(manifestJson),
  };
  return encryptBackup({ publicKey, ecdhPublicKey, manifest, chunks });
}

/**
 * Decrypt a V4 container produced by encryptBackupV4Database.
 * The Worker performs this only during a restore, with the recovery file and
 * passphrase supplied in-process; the key is never persisted or logged.
 */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface BackupRestoreRecovery {
  recoveryFile: string;
  passphrase: string;
}

export async function decryptBackupV4Container(
  container: Uint8Array,
  recovery: BackupRestoreRecovery,
  expectedArchiveManifestHash?: string
): Promise<Uint8Array> {
  if (!isBackupV4Container(container)) {
    throw new Error('Not a Bitkey Backup V4 container');
  }
  const parsed = parseRecoveryFile(recovery.recoveryFile);
  const keys = await decryptRecoveryPrivateKeys(parsed, recovery.passphrase);
  try {
    const decrypted = await decryptBackup({
      privateKey: keys.mlkemPrivateKey,
      ecdhPrivateKey: keys.ecdhPrivateKey,
      container,
    });
    if (expectedArchiveManifestHash !== undefined && decrypted.manifest.archiveManifestHash !== expectedArchiveManifestHash) {
      throw new Error('Backup manifest does not match the archive it is bundled with');
    }
    // Re-verify every chunk against the authenticated manifest hash list.
    const hashes = decrypted.manifest.chunks.hashes;
    if (hashes.length !== decrypted.chunks.length) {
      throw new Error('Backup chunk hash list is inconsistent');
    }
    for (let i = 0; i < decrypted.chunks.length; i += 1) {
      const expected = hashes[i];
      const actual = await sha256Hex(decrypted.chunks[i]);
      if (expected !== actual) throw new Error(`Backup chunk ${i} failed hash verification`);
    }
    const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const dbBytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of decrypted.chunks) {
      dbBytes.set(chunk, offset);
      offset += chunk.length;
    }
    return dbBytes;
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}

export interface BackupKeyChallengeResult {
  challenge: string;
  container: Uint8Array;
}

/**
 * Create a proof-of-possession challenge: a random 32-byte value encrypted to
 * the candidate public key with the V4 KEM-DEM pipeline. The client can only
 * return the challenge by decapsulating with the matching recovery private key.
 */
export async function createBackupKeyChallenge(publicKeyJson: string): Promise<BackupKeyChallengeResult> {
  const { publicKey, ecdhPublicKey } = await importPublicKey(publicKeyJson);
  const challengeBytes = crypto.getRandomValues(new Uint8Array(32));
  const challenge = Array.from(challengeBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const manifest = {
    exportedAt: new Date().toISOString(),
    appVersion: 'pop',
    tableCounts: {},
    includes: { attachments: false },
    chunks: { count: 1, size: BACKUP_V4.defaultChunkSize, hashes: [await sha256Hex(challengeBytes)] },
    archiveManifestHash: await sha256Hex(challengeBytes),
  };
  const container = await encryptBackup({ publicKey, ecdhPublicKey, manifest, chunks: [challengeBytes] });
  return { challenge, container };
}

/**
 * Verify a proof-of-possession response: decrypt the challenge container with
 * the recovery file and compare with the expected challenge value.
 */
export async function verifyBackupKeyChallenge(
  container: Uint8Array,
  recoveryFile: string,
  passphrase: string,
  expectedChallenge: string
): Promise<boolean> {
  const dbBytes = await decryptBackupV4Container(container, { recoveryFile, passphrase });
  const actual = Array.from(dbBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return actual === expectedChallenge;
}

/**
 * Registration proof of possession, wired: issuing a challenge encrypts a
 * random 32-byte value to the candidate public key (createBackupKeyChallenge);
 * only the holder of the matching recovery private key can decrypt and
 * return it. The server stores only the SHA-256 of the challenge, bound to
 * the admin user and the candidate keyId, for 10 minutes, single-use.
 * Registration without a consumed challenge is refused by the handler, so
 * a mistyped or attacker-supplied public key can never be silently
 * registered (backups would be encrypted to a key nobody holds).
 */
const BACKUP_KEY_POP_CHALLENGE_TABLE = 'backup_key_pop_challenges';
const BACKUP_KEY_POP_CHALLENGE_TTL_MS = 10 * 60 * 1000;

async function ensureBackupKeyPopChallengeTable(env: Env): Promise<void> {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ${BACKUP_KEY_POP_CHALLENGE_TABLE} (
      challenge_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      key_id TEXT NOT NULL,
      challenge_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    )`
  ).run();
}

export interface BackupKeyPopChallenge {
  challengeId: string;
  keyId: string;
  /** base64url V4 container encrypting the challenge to the candidate key. */
  container: string;
  expiresAt: string;
}

export async function issueBackupKeyPopChallenge(
  env: Env,
  publicKeyJson: string,
  userId: string
): Promise<BackupKeyPopChallenge> {
  const { keyId } = await importPublicKey(publicKeyJson);
  const { challenge, container } = await createBackupKeyChallenge(publicKeyJson);
  await ensureBackupKeyPopChallengeTable(env);
  const now = Date.now();
  // Prune expired challenges and supersede any earlier challenge for the
  // same user+key so at most one live challenge exists per registration.
  await env.DB.prepare(
    `DELETE FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE} WHERE expires_at <= ? OR (user_id = ? AND key_id = ?)`
  ).bind(now, userId, keyId).run();
  const challengeId = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (b) => b.toString(16).padStart(2, '0')).join('');
  const challengeBytes = new Uint8Array(challenge.length / 2);
  for (let i = 0; i < challengeBytes.length; i += 1) {
    challengeBytes[i] = Number.parseInt(challenge.slice(i * 2, i * 2 + 2), 16);
  }
  await env.DB.prepare(
    `INSERT INTO ${BACKUP_KEY_POP_CHALLENGE_TABLE} (challenge_id, user_id, key_id, challenge_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(challengeId, userId, keyId, await sha256Hex(challengeBytes),
    now + BACKUP_KEY_POP_CHALLENGE_TTL_MS, new Date(now).toISOString()).run();
  return {
    challengeId,
    keyId,
    container: bytesToBase64Url(container),
    expiresAt: new Date(now + BACKUP_KEY_POP_CHALLENGE_TTL_MS).toISOString(),
  };
}

/**
 * Verify and atomically consume a PoP response. The response is the hex
 * challenge value the client recovered by decrypting the container with
 * the recovery private key. Consumption is a single conditional DELETE,
 * so a response can never be replayed for a second registration.
 */
export async function verifyAndConsumeBackupKeyPopChallenge(
  env: Env,
  input: { challengeId: string; userId: string; publicKeyJson: string; response: string }
): Promise<boolean> {
  const challengeId = String(input.challengeId || '').trim();
  const response = String(input.response || '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(challengeId) || !/^[0-9a-f]{64}$/.test(response)) return false;
  let keyId: string;
  try {
    keyId = (await importPublicKey(input.publicKeyJson)).keyId;
  } catch {
    return false;
  }
  const responseBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    responseBytes[i] = Number.parseInt(response.slice(i * 2, i * 2 + 2), 16);
  }
  await ensureBackupKeyPopChallengeTable(env);
  const result = await env.DB.prepare(
    `DELETE FROM ${BACKUP_KEY_POP_CHALLENGE_TABLE}
     WHERE challenge_id = ? AND user_id = ? AND key_id = ? AND challenge_hash = ? AND expires_at > ?`
  ).bind(challengeId, input.userId, keyId, await sha256Hex(responseBytes), Date.now()).run();
  return Number(result.meta?.changes ?? 0) === 1;
}

/**
 * Changed-format guard used by the restore path: V4 containers only.
 */
export function isBackupV4Container(bytes: Uint8Array): boolean {
  const magic = new TextEncoder().encode('BITKEYBKUP');
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i += 1) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}

export async function fingerprintActiveBackupKey(env: Env): Promise<string | null> {
  const record = await getActiveBackupPublicKey(env);
  if (!record) return null;
  // The stored keyId is the hybrid fingerprint over both legs.
  return record.keyId;
}
