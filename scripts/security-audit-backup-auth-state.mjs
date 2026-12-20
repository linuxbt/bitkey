import { unzipSync, zipSync } from 'fflate';
import { createHash } from 'node:crypto';
import {
  buildBackupArchive,
  parseBackupArchive,
  validateBackupPayloadContents,
} from '../src/services/backup-archive.ts';
import { importBackupArchiveBytes } from '../src/services/backup-import.ts';
import { generateKeyPair, exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import {
  generateBackupSignerKey,
  signBackupDigest,
  buildAttachmentsDigestInput,
  BACKUP_SIGNATURE_SCHEME,
  BACKUP_SIGNATURE_ALG,
} from '../src/crypto/backup-signing.js';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import { sealSignerPrivateKeyForTest } from '../src/services/backup-v4.ts';

const signer = await generateBackupSignerKey();
const accountEncryptionKey = Buffer.alloc(32, 9).toString('base64');
const signerRow = {
  key_id: signer.keyId,
  public_key: bytesToBase64Url(signer.publicKey),
  private_key: await sealSignerPrivateKeyForTest({ ACCOUNT_ENCRYPTION_KEY: accountEncryptionKey, BACKUP_SIGNER_TEST_HOOKS: '1' }, signer.privateKey),
};
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

const { publicKey, privateKey } = await generateKeyPair('ML-KEM-1024');
const exportedPublicKey = await exportPublicKey({ publicKey });
const activeKeyRow = {
  key_id: exportedPublicKey.keyId,
  kem: 'ML-KEM-1024',
  public_key: exportedPublicKey.json ? JSON.parse(exportedPublicKey.json).publicKey : '',
  format_version: 1,
  status: 'active',
  created_at: '2026-01-01T00:00:00.000Z',
  updated_at: '2026-01-01T00:00:00.000Z',
};

const forbiddenRuntimeTables = [
  'devices',
  'refresh_tokens',
  'auth_requests',
  'trusted_two_factor_device_tokens',
  'account_passkey_challenges',
  'used_attachment_download_tokens',
];

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function assertRejects(work, pattern, message) {
  try {
    await work();
  } catch (error) {
    if (pattern.test(error instanceof Error ? error.message : String(error))) return;
    throw new Error(`${message}: unexpected error ${error instanceof Error ? error.message : String(error)}`);
  }
  throw new Error(message);
}

function sqlTouchesTable(sql, table) {
  // Token scan instead of a dynamic RegExp: `table` comes from a fixed list in
  // this audit script, but keeping the SQL check literal-based avoids ReDoS
  // scanner noise.
  const tokens = String(sql).toLowerCase().match(/[a-z_][a-z0-9_]*/g) || [];
  const target = String(table).toLowerCase();
  return tokens.some((token, index) =>
    (token === 'from' || token === 'into' || token === 'table') && tokens[index + 1] === target
  );
}

function emptyBackupDb(extra = {}) {
  return {
    config: [],
    users: [],
    domain_settings: [],
    user_revisions: [],
    folders: [],
    ciphers: [],
    attachments: [],
    webauthn_credentials: [],
    ...extra,
  };
}

function archiveBytes(db, tableCounts = {}, { signed = true } = {}) {
  const encoder = new TextEncoder();
  const manifestBytes = encoder.encode(JSON.stringify({
    formatVersion: 4,
    exportedAt: new Date(0).toISOString(),
    appVersion: 'test',
    storageKind: null,
    tableCounts,
    includes: { attachments: false },
    blobSummary: { attachmentFiles: 0, totalBytes: 0, largestObjectBytes: 0 },
    attachmentBlobs: [],
  }));
  const dbBytes = encoder.encode(JSON.stringify(db));
  const files = { 'manifest.json': manifestBytes, 'db.json': dbBytes };
  if (signed) {
    const signedFields = {
      keyId: 'test-backup-key',
      signerKeyId: signer.keyId,
      exportedAt: new Date(0).toISOString(),
      dbJsonHash: sha256Hex(dbBytes),
      archiveManifestHash: sha256Hex(manifestBytes),
      attachmentsHash: sha256Hex(encoder.encode(buildAttachmentsDigestInput([]))),
    };
    files['signature.json'] = encoder.encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME,
      alg: BACKUP_SIGNATURE_ALG,
      signerKeyId: signer.keyId,
      signature: signBackupDigest(signer.privateKey, signedFields, signer.alg),
      signedFields,
    }));
  }
  return zipSync(files, { level: 0 });
}

function createD1Mock({ exportMode = false } = {}) {
  const preparedSql = [];
  const db = {
    prepare(sql) {
      preparedSql.push(sql);
      let bindings = [];
      const statement = {
        sql,
        bind(...values) {
          bindings = values;
          return statement;
        },
        async all() {
          if (/PRAGMA table_info/i.test(sql)) {
            return { results: [{ name: 'id' }] };
          }
          if (exportMode) return { results: [] };
          return { results: [] };
        },
        async first() {
          if (/FROM backup_public_keys/i.test(sql)) return activeKeyRow;
          if (/FROM backup_signer_key/i.test(sql) && /SELECT key_id, public_key FROM/i.test(sql)) return signerRow;
          if (/FROM backup_signer_key/i.test(sql) && /WHERE singleton = 1/i.test(sql)) return { ...signerRow };
          if (/FROM backup_signer_key/i.test(sql)) return { key_id: '', public_key: '', private_key: '' };
          if (/SELECT sql FROM sqlite_master/i.test(sql)) {
            const table = String(bindings[0] || '').trim();
            if (table === 'backup_signer_key') {
              return { sql: 'CREATE TABLE IF NOT EXISTS backup_signer_key (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), key_id TEXT NOT NULL, public_key TEXT NOT NULL, private_key TEXT NOT NULL, created_at TEXT NOT NULL)' };
            }
            return { sql: `CREATE TABLE ${table} (id TEXT)` };
          }
          if (/SELECT COUNT\(\*\).*FROM config__restore/i.test(sql)) return { count: 1 };
          if (/SELECT COUNT\(\*\)/i.test(sql)) return { count: 0 };
          return null;
        },
        async run() {
          return { meta: { changes: /UPDATE backup_signer_key/i.test(sql) ? 1 : 0 } };
        },
      };
      return statement;
    },
    async batch(statements) {
      return statements.map(() => ({ success: true, meta: { changes: 0 } }));
    },
  };
  return { db, preparedSql };
}

const exportMock = createD1Mock({ exportMode: true });
const exported = await buildBackupArchive(
  { DB: exportMock.db, ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64') },
  new Date(0),
  { includeAttachments: false }
);
const exportedZip = unzipSync(exported.bytes);
const exportedManifest = JSON.parse(new TextDecoder().decode(exportedZip['manifest.json']));
const decrypted = await decryptBackup({ privateKey, container: exportedZip['db.enc'] });
const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
const dbPlain = new Uint8Array(total);
let offset = 0;
for (const chunk of decrypted.chunks) { dbPlain.set(chunk, offset); offset += chunk.length; }
const exportedDb = JSON.parse(new TextDecoder().decode(dbPlain));

for (const table of forbiddenRuntimeTables) {
  assert(!(table in exportedDb), `Export contains forbidden runtime table: ${table}`);
  assert(!(table in exportedManifest.tableCounts), `Manifest counts forbidden runtime table: ${table}`);
  assert(!exportMock.preparedSql.some((sql) => sqlTouchesTable(sql, table)), `Export queried forbidden runtime table: ${table}`);
}

const legacyDb = emptyBackupDb({
  devices: [{ device_identifier: 'device-secret' }],
  refresh_tokens: [{ token: 'refresh-secret' }],
  auth_requests: [{ access_code: 'approval-secret' }],
  trusted_two_factor_device_tokens: [{ token: 'remember-secret' }],
  account_passkey_challenges: [{ challenge_hash: 'challenge-secret' }],
  used_attachment_download_tokens: [{ token_hash: 'download-secret' }],
});
const legacyArchive = await archiveBytes(legacyDb, {
  devices: 1,
  refresh_tokens: 1,
  auth_requests: 1,
  trusted_two_factor_device_tokens: 1,
  account_passkey_challenges: 1,
  used_attachment_download_tokens: 1,
});
const parsedLegacy = await parseBackupArchive(legacyArchive, {});
validateBackupPayloadContents(parsedLegacy.payload, parsedLegacy.files);
for (const table of forbiddenRuntimeTables) {
  assert(!(table in parsedLegacy.payload.db), `Legacy runtime table was not ignored: ${table}`);
}

// A plaintext archive without a valid signature must never reach the shadow
// tables: otherwise anyone with write access to remote backup storage could
// inject an admin account that the restore path would happily import.
await assertRejects(
  () => importBackupArchiveBytes(archiveBytes(legacyDb, {}, { signed: false }), { DB: createD1Mock().db, ACCOUNT_ENCRYPTION_KEY: '' }, 'actor', false),
  /not signed/i,
  'unsigned plaintext archive must be rejected'
);
const tamperedArchive = unzipSync(legacyArchive);
tamperedArchive['db.json'] = new TextEncoder().encode(JSON.stringify({
  ...legacyDb,
  users: [{ id: 'attacker', email: 'attacker@example.com', role: 'admin', status: 'active' }],
}));
// Reject for any reason (payload validation or signature): the point is that
// no tampered archive ever reaches the restore writes.
await assertRejects(
  () => importBackupArchiveBytes(zipSync(tamperedArchive, { level: 0 }), { DB: createD1Mock().db, ACCOUNT_ENCRYPTION_KEY: '' }, 'actor', false),
  /KDF type must be Argon2id|signature/i,
  'tampered plaintext archive must be rejected'
);

const restoreMock = createD1Mock();
await importBackupArchiveBytes(legacyArchive, { DB: restoreMock.db, ACCOUNT_ENCRYPTION_KEY: '' }, 'actor', false);
for (const table of forbiddenRuntimeTables) {
  assert(
    !restoreMock.preparedSql.some((sql) => sqlTouchesTable(sql, table)),
    `Restore touched forbidden runtime table: ${table}`
  );
}

console.log('backup runtime authentication state exclusion: PASS');
