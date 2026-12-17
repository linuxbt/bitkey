import { unzipSync, zipSync } from 'fflate';
import {
  buildBackupArchive,
  parseBackupArchive,
  validateBackupPayloadContents,
} from '../src/services/backup-archive.ts';
import { importBackupArchiveBytes } from '../src/services/backup-import.ts';
import { encryptBackupDatabase, decryptBackupDatabase } from '../src/services/backup-crypto.ts';

const backupSecrets = { BACKUP_ENCRYPTION_KEY: Buffer.alloc(32, 19).toString('base64') };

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

async function archiveBytes(db, tableCounts = {}) {
  const encoder = new TextEncoder();
  const files = {
    'manifest.json': encoder.encode(JSON.stringify({
      formatVersion: 3,
      exportedAt: new Date(0).toISOString(),
      appVersion: 'test',
      storageKind: null,
      tableCounts,
      includes: { attachments: false },
      blobSummary: { attachmentFiles: 0, totalBytes: 0, largestObjectBytes: 0 },
      attachmentBlobs: [],
    })),
    'db.json': encoder.encode(JSON.stringify(db)),
  };
  files['db.enc'] = await encryptBackupDatabase(files['db.json'], files['manifest.json'], backupSecrets);
  delete files['db.json'];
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
          if (exportMode) return { results: [] };
          return { results: [] };
        },
        async first() {
          if (/SELECT sql FROM sqlite_master/i.test(sql)) {
            const table = String(bindings[0] || '').trim();
            return { sql: `CREATE TABLE ${table} (id TEXT)` };
          }
          if (/SELECT COUNT\(\*\).*FROM config__restore/i.test(sql)) return { count: 1 };
          if (/SELECT COUNT\(\*\)/i.test(sql)) return { count: 0 };
          return null;
        },
        async run() {
          return { meta: { changes: 0 } };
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
const exported = await buildBackupArchive({ DB: exportMock.db, ...backupSecrets }, new Date(0), { includeAttachments: false });
const exportedZip = unzipSync(exported.bytes);
const exportedManifest = JSON.parse(new TextDecoder().decode(exportedZip['manifest.json']));
const exportedDb = JSON.parse(new TextDecoder().decode(await decryptBackupDatabase(exportedZip['db.enc'], exportedZip['manifest.json'], backupSecrets)));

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
const parsedLegacy = await parseBackupArchive(legacyArchive, backupSecrets);
validateBackupPayloadContents(parsedLegacy.payload, parsedLegacy.files);
for (const table of forbiddenRuntimeTables) {
  assert(!(table in parsedLegacy.payload.db), `Legacy runtime table was not ignored: ${table}`);
}

const restoreMock = createD1Mock();
await importBackupArchiveBytes(legacyArchive, { DB: restoreMock.db, ...backupSecrets }, 'actor', false);
for (const table of forbiddenRuntimeTables) {
  assert(
    !restoreMock.preparedSql.some((sql) => sqlTouchesTable(sql, table)),
    `Restore touched forbidden runtime table: ${table}`
  );
}

console.log('backup runtime authentication state exclusion: PASS');
