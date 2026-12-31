import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { stripHiddenInputEscapes } from './bitkey-recovery';
import { handleCiphersImport } from '../src/handlers/import';
import { buildBackupArchive, validateBackupPayloadContents } from '../src/services/backup-archive';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { exportAdminBackup } from '../webapp/src/lib/api/backup';
import { bytesToBase64 } from '../webapp/src/lib/crypto';
import {
  buildBitwardenCsvString,
  buildPlainBitwardenJsonString,
} from '../webapp/src/lib/export-formats';
import { parseCsv, parseCardExpiry, validCardMonth } from '../webapp/src/lib/import-format-shared';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';
import { parseNodeWardenAttachmentArray } from '../webapp/src/lib/import-attachments';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const fieldsOf = (cipher: any) => (cipher.fields || []) as Array<Record<string, any>>;

// ---- D2/D3/D4/D6/D9/D10/D11 source-order guards ----

test('D2 recovery-key generation is sequence-guarded against close/clear', () => {
  const src = read('webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx');
  assert.match(src, /generateSeqRef/);
  assert.match(src, /if \(seq !== generateSeqRef\.current\) return;/);
  const clear = src.slice(src.indexOf('function clearSecrets()'));
  assert.match(clear.slice(0, 300), /generateSeqRef\.current \+= 1/);
});

test('D3 backup runtime updates pass no stale destination keep-list', () => {
  const src = read('src/handlers/backup.ts');
  assert.equal(/currentSettings\.destinations\.map/.test(src), false);
  assert.match(src, /deep43440 D3: no keep-list/);
});

test('D4 blob download validates shape/existence before step-up', () => {
  const src = read('src/handlers/backup.ts');
  const handler = src.slice(src.indexOf('handleDownloadAdminBackupAttachment'));
  const shapeAt = handler.indexOf('ensureBackupBlobName');
  const existsAt = handler.indexOf('blobObjectExists');
  const stepUpAt = handler.indexOf('requireStepUpProof');
  const fetchAt = handler.indexOf('getBlobObject');
  assert.ok(shapeAt > 0 && shapeAt < stepUpAt, 'shape before step-up');
  assert.ok(existsAt > shapeAt && existsAt < stepUpAt, 'existence before step-up');
  assert.ok(fetchAt > stepUpAt, 'body fetch after step-up');
  assert.match(handler.slice(0, stepUpAt), /stepUp: false/);
});

test('D6 enable-gate precheck exception refuses 409 before step-up', () => {
  const src = read('src/handlers/backup.ts');
  const handler = src.slice(src.indexOf('handleUpdateAdminBackupSettings'));
  const gateAt = handler.indexOf('remoteBackupEnableGateError(env, normalized.destinations)');
  const stepUpAt = handler.indexOf('requireStepUpProof');
  assert.ok(gateAt > 0 && gateAt < stepUpAt);
  assert.match(handler.slice(gateAt, stepUpAt), /catch \(error\) \{[^}]*409/);
  assert.equal(/\.catch\(\(\) => null\)/.test(handler.slice(gateAt, stepUpAt)), false);
});

test('D9 manifest estimate reserves sha256Hex; external warning splits reasons', () => {
  const src = read('src/services/backup-archive.ts');
  assert.match(src, /attachmentBlobs\.length \* 96/);
  assert.match(src, /tooManyInlineEntries\) \{\s*\n\s*sizeWarnings\.push\(/);
  assert.match(src, /declaredAttachmentBytes > 0 && estimatedExtractedBytes > MAX_BACKUP_EXTRACTED_BYTES\) \{\s*\n\s*sizeWarnings\.push\(/);
});

test('D10 derived secrets wipe in outer finally; signer copy wiped after signing', () => {
  const v4 = read('src/crypto/backup-v4/index.ts');
  assert.equal((v4.match(/prk\?\.fill\(0\)/g) || []).length, 2);
  assert.equal((v4.match(/manifestKey\?\.fill\(0\)/g) || []).length, 2);
  assert.match(v4, /pair\.mlkemSecretKey\.fill\(0\);\s*\n\s*pair\.ecdhPrivateKey\.fill\(0\);/);
  const archive = read('src/services/backup-v4.ts');
  assert.match(archive, /signature: signBackupDualDigestMlDsa\(signer\.privateKey/);
  assert.match(archive, /signature: signBackupDualDigestSlh\(slhSigner\.privateKey/);
  assert.match(archive, /slhSigner\.privateKey\.fill\(0\);/);
  assert.match(archive, /signer\.privateKey\.fill\(0\);/);
});

test('D11 hidden-input escape split across chunks is carried, not folded in', () => {
  const first = stripHiddenInputEscapes('abc\u001b[', '');
  assert.equal(first.cleaned, 'abc');
  assert.equal(first.pending, '\u001b[');
  const second = stripHiddenInputEscapes('Adef', first.pending);
  assert.equal(second.cleaned, 'def');
  assert.equal(second.pending, '');
  const escOnly = stripHiddenInputEscapes('x\u001b', '');
  assert.equal(stripHiddenInputEscapes('OB y', escOnly.pending).cleaned, ' y');
  const whole = stripHiddenInputEscapes('a\u001b[200~b\u001b[201~c', '');
  assert.equal(whole.cleaned, 'abc');
});

// ---- D5 ----

test('D5 local export parses invalid-attachments header', async () => {
  const payload = await exportAdminBackup(async () => new Response(new Uint8Array([1, 2]), {
    status: 200,
    headers: {
      'Content-Type': 'application/zip',
      'X-Backup-Skipped-Pending-Attachments': '2',
      'X-Backup-Skipped-Invalid-Attachments': '3',
    },
  }) as any, 'hash', true);
  assert.equal(payload.skippedPendingAttachments, 2);
  assert.equal(payload.skippedInvalidAttachments, 3);
  const page = read('webapp/src/components/BackupCenterPage.tsx');
  assert.match(page, /txt_backup_export_skipped_invalid_warning/);
});

// ---- D7/D8 ----

test('D7 malformed account_signatures JSON is the unified invalid-archive error', () => {
  const payload: any = {
    manifest: { tableCounts: {}, attachmentBlobs: [] },
    db: {
      config: [],
      users: [{
        id: 'u1', email: 'a@example.test', private_key: '7.AA==',
        master_password_hash: 'hash', key: '7.AA==',
        account_signatures: '{not json',
        kdf_type: 1, kdf_iterations: 6, kdf_memory: 256, kdf_parallelism: 4,
        role: 'admin', status: 'active',
        created_at: '2026-12-21T03:00:00.000Z', updated_at: '2026-12-21T03:00:00.000Z',
      }],
      user_revisions: [], domain_settings: [], folders: [], ciphers: [],
      attachments: [], webauthn_credentials: [],
    },
  };
  assert.throws(
    () => validateBackupPayloadContents(payload, {}),
    /Backup archive contains invalid account signatures/);
});

async function backupFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values); return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    batch: async (stmts: any[]) => {
      const nestedTx = (sqlite as any).isTransaction; if (!nestedTx) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const stmt of stmts) results.push(await stmt.run());
        if (!nestedTx) sqlite.exec('COMMIT');
        return results;
      } catch (error) { if (!nestedTx) sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join(''),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    ATTACHMENTS_KV: {
      getWithMetadata: async () => ({ value: null, metadata: null }),
      put: async () => undefined,
      delete: async () => undefined,
    },
  } as unknown as Env;
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(env,
    (await exportPublicKey({
      publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
    })).json, 'admin');
  return { sqlite, env };
}

test('D8 completed attachments with invalid size skip into invalid count', async (ctx) => {
  const { sqlite, env } = await backupFixture(ctx);
  const now = new Date().toISOString();
  // Legacy/corrupt rows predate the quota trigger; drop it to seed them.
  sqlite.exec('DROP TRIGGER quota_attachments_insert');
  sqlite.exec(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','active','${now}','${now}');
    INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
    VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
    INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
    VALUES ('a1','c1','neg.bin',-5,'-5 B',NULL,0),
           ('a2','c1','frac.bin',1.5,'1 B',NULL,0);`);
  const archive = await buildBackupArchive(env, new Date(), { includeAttachments: true });
  assert.equal(archive.manifest.skippedInvalidAttachments, 2);
  assert.equal((archive.manifest.attachmentBlobs || []).length, 0);
});

// ---- E1/E2 ----

test('E1 object/array scalar field aborts plaintext export; number keeps compat', async () => {
  const base = {
    folders: [],
    userEncB64: bytesToBase64(new Uint8Array(32).fill(7)),
    userMacB64: bytesToBase64(new Uint8Array(16).fill(9)),
  };
  const cipher = (name: unknown) => ({
    id: 'c1', type: 1, name, notes: null, favorite: false, reprompt: 0,
    folderId: null, login: null, fields: [], passwordHistory: [],
  }) as any;
  await assert.rejects(
    buildPlainBitwardenJsonString({ ...base, ciphers: [cipher({ nested: true })] }),
    /could not be decrypted/);
  await assert.rejects(
    buildPlainBitwardenJsonString({ ...base, ciphers: [cipher(['x'])] }),
    /could not be decrypted/);
  const ok = await buildPlainBitwardenJsonString({ ...base, ciphers: [cipher(123)] });
  assert.match(ok, /"name": "123"/);
});

test('E2 own CSV round-trips fido2Credentials and passwordHistory', () => {
  const doc = {
    folders: [],
    items: [{
      id: 'i1', type: 1, name: 'login', notes: null, favorite: false,
      reprompt: 0, folderId: null, fields: [],
      login: {
        username: 'u', password: 'p', totp: null,
        uris: [{ uri: 'https://example.test', match: null }],
        fido2Credentials: [{
          credentialId: 'cred-1', keyValue: 'key-material', rpId: 'example.test',
          keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256',
          counter: '0', discoverable: 'true', userHandle: 'uh', userName: 'u',
          rpName: 'Example', userDisplayName: 'U', creationDate: '2026-01-01T00:00:00.000Z',
        }],
      },
      passwordHistory: [
        { password: 'old-pass', lastUsedDate: '2025-01-01T00:00:00.000Z' },
      ],
    }, {
      id: 'i2', type: 2, name: 'note', notes: 'n', favorite: false,
      reprompt: 0, folderId: null, fields: [], secureNote: { type: 0 },
      passwordHistory: [{ password: 'note-old', lastUsedDate: null }],
    }],
  };
  const csv = buildBitwardenCsvString(doc as any);
  assert.match(csv, /fido2Credentials/);
  assert.match(csv, /passwordHistory/);
  const reimported = parseImportPayloadBySource('bitwarden_csv', csv);
  assert.equal(reimported.ciphers.length, 2);
  const login = reimported.ciphers[0].login as any;
  assert.equal(login.fido2Credentials.length, 1);
  assert.equal(login.fido2Credentials[0].credentialId, 'cred-1');
  assert.equal(login.fido2Credentials[0].keyValue, 'key-material');
  assert.deepEqual(reimported.ciphers[0].passwordHistory,
    [{ password: 'old-pass', lastUsedDate: '2025-01-01T00:00:00.000Z' }]);
  assert.deepEqual(reimported.ciphers[1].passwordHistory,
    [{ password: 'note-old', lastUsedDate: null }]);
});

// ---- E3/E11 server import ----

async function importEnv(ctx: test.TestContext, userId = 'u1') {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare, batch: async (stmts: any[]) => Promise.all(stmts.map((s) => s.run())) };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'u@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(userId);
  return { DB: db, ACCOUNT_ENCRYPTION_KEY: ['xPJzDgHTI0xOmkPP0bXtDM', 'uHotCw3HeKTu00cu8a9QY='].join('') } as Env;
}

const importRequest = (body: unknown) => new Request(
  'https://example.test/api/ciphers/import?returnCipherMap=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

test('E3 unknown top-level collection refuses; empty/scalar compat keys pass', async (ctx) => {
  const env = await importEnv(ctx);
  const refused = await handleCiphersImport(importRequest({
    folders: [], ciphers: [], folderRelationships: [],
    sends: [{ name: 'x' }],
  }), env, 'u1');
  assert.equal(refused.status, 400);
  assert.match(await refused.text(), /Import field sends is not supported/);
  const scalarRefused = await handleCiphersImport(importRequest({
    folders: [], ciphers: [], folderRelationships: [],
    clientVersion: '1.0',
  }), env, 'u1');
  assert.equal(scalarRefused.status, 400);
  assert.match(await scalarRefused.text(), /Import field clientVersion is not supported/);
  const ok = await handleCiphersImport(importRequest({
    folders: [], ciphers: [], folderRelationships: [],
    collections: [],
  }), env, 'u1');
  assert.equal(ok.status, 200, await ok.clone().text());
});

test('E3 unknown item/nested keys report via skippedNested, item still imports', async (ctx) => {
  const env = await importEnv(ctx, 'u2');
  const response = await handleCiphersImport(importRequest({
    folders: [],
    ciphers: [{
      type: 1, name: enc(1), mysteryField: 'keep-me-not',
      login: { username: enc(2), customLoginThing: 'x' },
      revisionDate: '2026-01-01T00:00:00.000Z',
    }],
    folderRelationships: [],
  }), env, 'u2');
  assert.equal(response.status, 200);
  const body = await response.json() as any;
  assert.equal(body.cipherMap.length, 1);
  assert.equal(body.skippedNested.length, 1);
  assert.match(body.skippedNested[0].reason, /mysteryField/);
  assert.match(body.skippedNested[0].reason, /login\.customLoginThing/);
});

test('E11 two-stage budget reservation refunds charged stage on throw', () => {
  const src = read('src/handlers/import.ts');
  const block = src.slice(src.indexOf('deep43440 E11'));
  assert.match(block.slice(0, 1200), /catch \(error\) \{/);
  assert.match(block.slice(0, 1200), /refundInstanceDailyLimit\(\s*\n?\s*env\.DB, 'imports', 1/);
  assert.match(block.slice(0, 1200), /throw error;/);
});

// ---- E4/E5/E8 ----

test('E4 account-encrypted import filters empty shells before truncation', () => {
  const fields = [
    ...Array.from({ length: 50 }, () => ({ name: null, value: null, type: 0, linkedId: null })),
    ...Array.from({ length: 200 }, () => ({ name: enc(1), value: enc(6), type: 0, linkedId: null })),
  ];
  const payload = normalizeBitwardenEncryptedAccountImport({
    encrypted: true,
    folders: [],
    items: [{
      type: 1, name: enc(2), fields,
      login: {
        uris: [{ uri: null }, { uri: enc(3) }],
        fido2Credentials: [{}, { credentialId: enc(4), keyValue: enc(7), rpId: enc(8) }],
      },
      passwordHistory: [{ password: null }, { password: enc(5) }],
    }],
  } as any);
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.fields.length, 200, 'real fields survive past leading blanks');
  assert.equal(cipher.login.uris.length, 1);
  assert.equal(cipher.login.fido2Credentials.length, 1);
  assert.equal(cipher.passwordHistory.length, 1);
  assert.equal(payload.unsupportedSectionCount ?? 0, 0);
});

test('E5 duplicate folder/collection ids keep first and count', () => {
  const payload = normalizeBitwardenImport({
    folders: [
      { id: 'f1', name: 'First' },
      { id: 'f1', name: 'Second' },
    ],
    collections: [
      { id: 'col1', name: 'ColFirst' },
      { id: 'col1', name: 'ColSecond' },
    ],
    items: [{ type: 1, name: 'x', folderId: 'f1', collectionIds: ['col1'] }],
  } as any);
  assert.deepEqual(payload.folders.map((f) => f.name), ['First', 'ColFirst']);
  assert.equal(payload.skippedCount, 2);
});

test('E8 attachment metadata non-array/string entries count as dropped', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [
      { type: 1, name: 'a', attachments: 'not-an-array' },
      { type: 1, name: 'b', attachments: ['file1.txt', { fileName: 'f2' }, null, ''] },
    ],
  } as any);
  assert.equal(payload.droppedAttachmentCount, 3);
});

// ---- E6 ----

test('E6 Keeper duplicate SSH/TOTP slots become custom fields', () => {
  const payload = parseImportPayloadBySource('keeper_json', JSON.stringify({
    records: [{
      title: 'ssh', type: 'sshKeys',
      fields: [
        { type: 'privateKey', label: 'Private Key', value: ['first-private'] },
        { type: 'privateKey', label: 'Private Key 2', value: ['second-private'] },
        { type: 'publicKey', label: 'Public Key', value: ['first-public'] },
        { type: 'publicKey', label: 'Public Key 2', value: ['second-public'] },
      ],
    }],
  }));
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.sshKey.privateKey, 'first-private');
  assert.equal(cipher.sshKey.publicKey, 'first-public');
  const second = fieldsOf(cipher).find((f) => f.value === 'second-private');
  assert.ok(second, 'second private key preserved');
  assert.equal(second.type, 1, 'private key field is hidden');
  assert.ok(fieldsOf(cipher).some((f) => f.value === 'second-public'));

  const csv = parseImportPayloadBySource('keeper_csv',
    'Folder,Title,login,pass,https://example.test,notes,,TFC:Keeper,totp-one,TFC:Keeper,totp-two\n');
  // keeper_csv is positional (no header row): the row above IS the item.
  const login = csv.ciphers[0].login as any;
  assert.equal(login.totp, 'totp-one');
  const dup = fieldsOf(csv.ciphers[0]).find((f) => f.value === 'totp-two');
  assert.ok(dup && dup.type === 1, 'duplicate TOTP hidden custom field');
});

test('E6 1Password duplicate native slots become custom fields (secrets hidden)', () => {
  const payload = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{
      vaults: [{
        attrs: { name: 'Vault' },
        items: [{
          categoryUuid: '002',
          overview: { title: 'Card' },
          details: {
            sections: [{
              fields: [
                { id: 'creditCardNumber', title: 'number', value: { creditCardNumber: '4111111111111111' } },
                { id: 'creditCardNumber', title: 'number2', value: { creditCardNumber: '5500005555555559' } },
                { id: 'creditCardVerificationNumber', title: 'cvv', value: { concealed: '123' } },
                { id: 'creditCardVerificationNumber', title: 'cvv2', value: { concealed: '456' } },
              ],
            }],
          },
        }, {
          categoryUuid: '114',
          overview: { title: 'SSH' },
          details: {
            sections: [{
              fields: [
                { id: 'privateKey', title: 'key', value: { sshKey: { metadata: { privateKey: 'first-priv', publicKey: 'first-pub' } } } },
                { id: 'privateKey', title: 'key2', value: { sshKey: { metadata: { privateKey: 'second-priv', publicKey: 'second-pub' } } } },
              ],
            }],
          },
        }],
      }],
    }],
  }));
  const card = payload.ciphers[0] as any;
  assert.equal(card.card.number, '4111111111111111');
  const dupNumber = fieldsOf(card).find((f) => f.value === '5500005555555559');
  assert.ok(dupNumber && dupNumber.type === 1, 'duplicate card number hidden');
  const dupCvv = fieldsOf(card).find((f) => f.value === '456');
  assert.ok(dupCvv && dupCvv.type === 1, 'duplicate cvv hidden');
  const ssh = payload.ciphers[1] as any;
  assert.equal(ssh.sshKey.privateKey, 'first-priv');
  const dupPriv = fieldsOf(ssh).find((f) => f.value === 'second-priv');
  assert.ok(dupPriv && dupPriv.type === 1, 'second SSH private hidden');
});

// ---- E7/E12/E13 ----

test('E7 CSV headers dedupe case-insensitively; empty-header values refuse', () => {
  assert.throws(() => parseCsv('Name,name\nx,y\n'), /duplicate column header/);
  assert.throws(() => parseCsv('name,,url\nx,orphan,https://example.test\n'),
    /empty header/);
  assert.equal(parseCsv('name,\nx,\n').length, 1, 'trailing empty column stays harmless');
});

test('E12 card month validates 1-12 across parsers', () => {
  assert.equal(validCardMonth('13'), null);
  assert.equal(validCardMonth('00'), null);
  assert.equal(validCardMonth('12'), '12');
  assert.deepEqual(parseCardExpiry('13/2030'), { month: null, year: null });
  assert.deepEqual(parseCardExpiry('203013'), { month: null, year: null });
  assert.deepEqual(parseCardExpiry('12/2030'), { month: '12', year: '2030' });
  const nord = parseImportPayloadBySource('nordpass_csv',
    'name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,type\n' +
    'Card,,,,,,Holder,4111,123,,13/2030,,,credit_card\n');
  const cipher = nord.ciphers[0] as any;
  assert.equal(cipher.card.expMonth, null);
  assert.ok(fieldsOf(cipher).some((f) => f.value === '13/2030'),
    'invalid expiry preserved as field');
});

test('E13 KeePassX recycle/trash segment anywhere skips and counts', () => {
  const payload = parseImportPayloadBySource('keepassx_csv', [
    'Group,Title,Username,Password,URL,Notes',
    'Root/Recycle Bin/Old,Deleted,u,p,,',
    'Trash/Sub,Gone,u,p,,',
    'Root/Work,Kept,u,p,,',
    'My Trash Notes,AlsoKept,u,p,,',
  ].join('\n'));
  assert.deepEqual(payload.ciphers.map((c: any) => c.name), ['Kept', 'AlsoKept']);
  assert.equal(payload.skippedCount, 2);
});

// ---- E9/E10 ----

test('E9 NodeWarden attachments estimate before decode; oversized/total skip counted', async () => {
  const bigBase64 = 'A'.repeat(Math.ceil((101 * 1024 * 1024) * 4 / 3));
  const result = await parseNodeWardenAttachmentArray([
    { fileName: 'big.bin', data: bigBase64, cipherIndex: 0 },
    { fileName: 'small.bin', data: Buffer.from('hi').toString('base64'), cipherIndex: 0 },
    'string-entry',
  ]);
  assert.equal(result.attachments.length, 1);
  assert.equal(result.skippedCount, 2);
  const nonArray = await parseNodeWardenAttachmentArray('nope');
  assert.equal(nonArray.skippedCount, 1);
});

test('E10 declared oversized skips before download; cumulative skips with warning', () => {
  const src = read('webapp/src/hooks/useVaultSendActions.ts');
  const zip = src.slice(src.indexOf('const zipAttachments'));
  const declaredAt = zip.indexOf('declaredSizeEarly > 100 * 1024 * 1024');
  const infoAt = zip.indexOf('getAttachmentDownloadInfo');
  assert.ok(declaredAt > 0 && declaredAt < infoAt, 'declared-size skip before download info');
  assert.match(zip, /skippedTotalLimitAttachments \+= 1/);
  assert.equal(/throw new Error\('Attachment export exceeds/.test(zip), false);
  assert.match(src, /txt_export_attachments_skipped_total_limit/);
});

// ---- E14 ----

test('E14 Keeper row[6], Dashlane/Zoho/Myki secondary values preserved', () => {
  const keeper = parseImportPayloadBySource('keeper_csv',
    'Folder,Title,login,pass,https://example.test,notes,orphan-value,Custom,custom-value\n');
  // positional format: row[6] is the orphan column under test
  assert.ok(fieldsOf(keeper.ciphers[0]).some((f) => f.value === 'orphan-value'));
  assert.ok(fieldsOf(keeper.ciphers[0]).some((f) => f.value === 'custom-value'));

  const dashlane = parseImportPayloadBySource('dashlane_csv',
    'username,username2,username3,title,password,note,url,category,collections,otpSecret,extraCol\n' +
    'u,,,Title,pass,note,https://example.test,CatA,ColB,totp,extra-value\n');
  assert.deepEqual(dashlane.folders.map((f) => f.name), ['CatA']);
  assert.ok(fieldsOf(dashlane.ciphers[0]).some((f) => String(f.value).match(/ColB/)),
    'secondary grouping preserved');
  assert.ok(fieldsOf(dashlane.ciphers[0]).some((f) => f.value === 'extra-value'),
    'unmapped column preserved');

  const zoho = parseImportPayloadBySource('zohovault_csv',
    'Password Name,Password URL,Secret URL,Notes,Folder Name,Extra\n' +
    'Zoho,https://one.example.test,https://two.example.test,note,Folder,extra-value\n');
  assert.ok(fieldsOf(zoho.ciphers[0]).some((f) => f.value === 'https://two.example.test'),
    'secondary URL preserved');
  assert.ok(fieldsOf(zoho.ciphers[0]).some((f) => f.value === 'extra-value'));

  const myki = parseImportPayloadBySource('myki_csv',
    'nickname,additionalInfo,content\nNote,extra-info,main-content\n');
  assert.equal(myki.ciphers[0].notes, 'main-content');
  assert.ok(fieldsOf(myki.ciphers[0]).some((f) => f.value === 'extra-info'),
    'additionalInfo preserved when content takes notes');
});

test('E14 central 200-field truncation counts excess instead of losing item', () => {
  const header = ['Group', 'Title', 'Username', 'Password', 'URL', 'Notes',
    ...Array.from({ length: 210 }, (_, i) => `Extra${i}`)].join(',');
  const row = ['G', 'T', 'u', 'p', '', '',
    ...Array.from({ length: 210 }, (_, i) => `v${i}`)].join(',');
  const payload = parseImportPayloadBySource('keepassx_csv', `${header}\n${row}\n`);
  assert.equal(payload.ciphers.length, 1);
  assert.equal(fieldsOf(payload.ciphers[0]).length, 200);
  assert.equal(payload.unsupportedSectionCount, 10);
});
