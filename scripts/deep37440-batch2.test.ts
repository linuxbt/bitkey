import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { zipSync, strToU8 } from 'fflate';
import { handleUpdateDomains } from '../src/handlers/domains';
import { handleCreateFileSendV2, handleCreateSend } from '../src/handlers/sends-private';
import { handleDownloadSendFile } from '../src/handlers/sends-public';
import { sanitizeSendData } from '../src/handlers/sends-shared';
import { AuthService } from '../src/services/auth';
import {
  hasCustomEquivalentDomainExcludedConflict,
  normalizeCustomEquivalentDomains,
} from '../src/services/domain-rules';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createSendFileDownloadToken } from '../src/utils/jwt';
import { sendPasswordVersion } from '../src/services/send-password';
import { countMountableBundledAttachments, readBitwardenZipPayload, readZipText } from '../webapp/src/components/ImportPage';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import {
  buildAccountEncryptedBitwardenJsonString,
  buildBitwardenZipBytes,
  buildNodeWardenAttachmentRecords,
} from '../webapp/src/lib/export-formats';
import {
  consumeExistingAttachmentByContent,
  parseNodeWardenAttachmentArray,
} from '../webapp/src/lib/import-attachments';
import {
  countDroppedAttachmentsInValue,
  normalizeUri,
  parseCsv,
  parseCsvRows,
  parseSerializedUris,
} from '../webapp/src/lib/import-format-shared';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';
import {
  parseBitwardenCsv,
  parseChromeCsv,
  parseFirefoxCsv,
  parseSafariCsv,
} from '../webapp/src/lib/import-formats-browser';
import { chunkImportPayload, findOversizedImportFields } from '../webapp/src/lib/import-formats';
import type { Env } from '../src/types';

// deep37440 batch 2 (Send / equivalent domains / import-export):
// B1-B5, D-M2/D-M3/D-M5 and the D lows. No URL substring checks.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const JWT_SECRET = 'test-secret-that-is-long-enough-for-jwt-signing-0123456789';

function sqliteDb(sqlite: DatabaseSync): any {
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/^\s*SELECT\b/i.test(sql) || /RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return {
        success: true,
        meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
      };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  return db;
}

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'warn', () => undefined);
  ctx.mock.method(console, 'error', () => undefined);
  const db = sqliteDb(sqlite);
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin','active',?,?)`
  ).run(now, now);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET,
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS_KV: {
      getWithMetadata: async (key: string) => {
        const value = blobs.get(key);
        return value
          ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
          : { value: null, metadata: null };
      },
      put: async (key: string, value: any) => {
        blobs.set(key, value instanceof Uint8Array ? value : new Uint8Array(value));
      },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...blobs.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
        cursor: '',
      }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const seedFileSend = (id: string, fileId: string, data: Record<string, unknown>) => {
    const deletion = new Date(Date.now() + 7 * 86400000).toISOString();
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,auth_type,access_count,disabled,created_at,updated_at,deletion_date,file_upload_pending) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)'
    ).run(id, 'u1', 1, enc(1), null, JSON.stringify(data), enc(3), 2, 0, 0, now, now, deletion);
    void fileId;
  };
  return { sqlite, db, env, blobs, seedFileSend };
}

test('B1: send file download validates body+size before consuming the token', async (ctx) => {
  const f = await fixture(ctx);
  const sendId = '11111111-1111-4111-8111-111111111111';
  const fileId = '22222222-2222-4222-8222-222222222222';
  f.seedFileSend(sendId, fileId, { fileName: enc(4), id: fileId, size: 5, sizeName: '5 Bytes' });
  const passwordVersion = await sendPasswordVersion(
    { passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 2 } as any);
  const token = await createSendFileDownloadToken(sendId, fileId, JWT_SECRET, passwordVersion);
  const download = () => handleDownloadSendFile(
    new Request(`https://vault.test/api/sends/${sendId}/${fileId}?t=${token}`),
    f.env, sendId, fileId);

  // Truncated/swapped blob: 404 and the token stays unspent.
  f.blobs.set(`sends/${sendId}/${fileId}`, new Uint8Array([1, 2, 3]));
  assert.equal((await download()).status, 404);
  const used = f.sqlite.prepare('SELECT COUNT(*) AS n FROM used_attachment_download_tokens').get() as any;
  assert.equal(used.n, 0, 'token not consumed on size mismatch');

  // Correct blob now downloads with the same token, exactly once.
  f.blobs.set(`sends/${sendId}/${fileId}`, new Uint8Array([1, 2, 3, 4, 5]));
  const ok = await download();
  assert.equal(ok.status, 200);
  assert.deepEqual([...new Uint8Array(await ok.arrayBuffer())], [1, 2, 3, 4, 5]);
  assert.equal((await download()).status, 401, 'second use refused');

  // Legacy row without a stored size: body check only.
  const legacyId = '33333333-3333-4333-8333-333333333333';
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
  f.seedFileSend(legacyId, fileId, { fileName: enc(4), id: fileId });
  f.blobs.set(`sends/${legacyId}/${fileId}`, new Uint8Array([9, 9]));
  const legacyToken = await createSendFileDownloadToken(legacyId, fileId, JWT_SECRET, passwordVersion);
  const legacy = await handleDownloadSendFile(
    new Request(`https://vault.test/api/sends/${legacyId}/${fileId}?t=${legacyToken}`),
    f.env, legacyId, fileId);
  assert.equal(legacy.status, 200);

  // Body-less object (R2 shape): 404, token unspent.
  const bodylessEnv = {
    ...f.env,
    ATTACHMENTS: {
      get: async () => ({ body: null, size: 5, httpMetadata: {} }),
      put: async () => {},
      delete: async () => {},
    },
  } as unknown as Env;
  const bodylessId = '44444444-4444-4444-8444-444444444444';
  f.sqlite.prepare('DELETE FROM sends WHERE id IN (?, ?)').run(sendId, legacyId);
  f.seedFileSend(bodylessId, fileId, { fileName: enc(4), id: fileId, size: 5 });
  const token2 = await createSendFileDownloadToken(bodylessId, fileId, JWT_SECRET, passwordVersion);
  const bodyless = await handleDownloadSendFile(
    new Request(`https://vault.test/api/sends/${bodylessId}/${fileId}?t=${token2}`),
    bodylessEnv, bodylessId, fileId);
  assert.equal(bodyless.status, 404);
});

test('B2: send create post-bump failure is housekeeping; file token pre-signed', async (ctx) => {
  const f = await fixture(ctx);
  // Rotation-race pre-bump (before the INSERT) must succeed or
  // the create refuses; only the post-create bump is housekeeping.
  // Fail every second call: pre-bump lands, post-bump throws.
  let bumpCalls = 0;
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => {
    bumpCalls += 1;
    if (bumpCalls % 2 === 0) throw new Error('D1 unavailable');
    return new Date().toISOString();
  });
  const deletionDate = new Date(Date.now() + 86400000).toISOString();
  const post = (body: unknown) => new Request('https://vault.test/api/sends', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await handleCreateSend(post({
    type: 0, name: enc(1), key: enc(2), deletionDate,
    text: { text: enc(3), hidden: false },
  }), f.env, 'u1');
  assert.equal(text.status, 200, await text.clone().text());
  const file = await handleCreateFileSendV2(post({
    type: 1, name: enc(1), key: enc(2), deletionDate, fileLength: 3,
    file: { fileName: enc(4) },
  }), f.env, 'u1');
  assert.equal(file.status, 200, await file.clone().text());
  const fileBody: any = await file.json();
  assert.equal(typeof fileBody.url, 'string');
  const count = f.sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any;
  assert.equal(count.n, 2, 'each create landed exactly once despite the post-bump failure');

  // A failing PRE-bump refuses the create before anything lands
  // (fail-closed: landing without it reopens the rotation race).
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => {
    throw new Error('D1 unavailable');
  });
  await assert.rejects(handleCreateSend(post({
    type: 0, name: enc(1), key: enc(2), deletionDate,
    text: { text: enc(3), hidden: false },
  }), f.env, 'u1'), /D1 unavailable/);
  const after = f.sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get() as any;
  assert.equal(after.n, 2, 'pre-bump failure landed nothing');

  const src = read('src/handlers/sends-private.ts');
  const createFile = src.slice(src.indexOf('export async function handleCreateFileSendV2'));
  assert.ok(
    createFile.indexOf('const uploadToken = await createSendFileUploadToken')
      < createFile.indexOf('storage.saveSend(send'),
    'upload token is signed before the row is saved');
});

test('B3: sanitizeSendData folds inner PascalCase aliases', () => {
  assert.deepEqual(
    sanitizeSendData({ Text: enc(1), Hidden: true }, 'text'),
    { text: enc(1), hidden: true });
  assert.deepEqual(
    sanitizeSendData({ FileName: enc(1), Id: 'f1', Size: 3, SizeName: '3 Bytes' }, 'file'),
    { fileName: enc(1), id: 'f1', size: 3, sizeName: '3 Bytes' });
  // CamelCase present wins; the alias does not ride along.
  assert.deepEqual(
    sanitizeSendData({ text: enc(1), Text: enc(2) }, 'text'),
    { text: enc(1) });
});

test('B4/B5: domain alias conflicts are semantic; duplicate excluded refused', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const put = (body: unknown) => handleUpdateDomains(new Request(
    'https://vault.test/api/settings/domains', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'proof', ...body as object }),
    }), f.env, 'u1');

  // Normalized-equal aliases (order/casing/www noise) pass.
  const equal = await put({
    customEquivalentDomains: [{ id: 'r1', domains: ['Alpha-One.com', 'beta-two.com'], excluded: false }],
    CustomEquivalentDomains: [{ id: 'r1', domains: ['www.beta-two.com', 'alpha-one.com'], excluded: false }],
    excludedGlobalEquivalentDomains: [0],
    globalEquivalentDomains: [{ type: 0, domains: ['a.com', 'b.com'], excluded: true }],
  });
  assert.equal(equal.status, 200, await equal.clone().text());

  // Genuinely different second spelling: 400.
  const conflict = await put({
    customEquivalentDomains: [{ id: 'r1', domains: ['alpha-one.com', 'beta-two.com'], excluded: false }],
    CustomEquivalentDomains: [{ id: 'r1', domains: ['alpha-one.com', 'evil-three.com'], excluded: false }],
  });
  assert.equal(conflict.status, 400);
  const innerConflict = await put({
    customEquivalentDomains: [{
      id: 'r1', domains: ['alpha-one.com', 'beta-two.com'],
      Domains: ['alpha-one.com', 'evil-three.com'], excluded: false,
    }],
  });
  assert.equal(innerConflict.status, 400);
  const excludedConflict = await put({
    excludedGlobalEquivalentDomains: [0],
    globalEquivalentDomains: [{ type: 1, domains: ['a.com', 'b.com'], excluded: true }],
  });
  assert.equal(excludedConflict.status, 400);

  // B5: duplicate group, conflicting excluded -> handler 400,
  // normalizer excluded-wins in either order.
  const dup = await put({
    customEquivalentDomains: [
      { id: 'r1', domains: ['alpha-one.com', 'beta-two.com'], excluded: false },
      { id: 'r2', domains: ['beta-two.com', 'alpha-one.com'], excluded: true },
    ],
  });
  assert.equal(dup.status, 400);
  assert.equal(hasCustomEquivalentDomainExcludedConflict([
    { domains: ['a-one.com', 'b-two.com'], excluded: false },
    { domains: ['b-two.com', 'a-one.com'], excluded: true },
  ]), true);
  for (const input of [
    [{ domains: ['a-one.com', 'b-two.com'], excluded: false },
     { domains: ['b-two.com', 'a-one.com'], excluded: true }],
    [{ domains: ['a-one.com', 'b-two.com'], excluded: true },
     { domains: ['b-two.com', 'a-one.com'], excluded: false }],
  ]) {
    const rules = normalizeCustomEquivalentDomains(input);
    assert.equal(rules.length, 1);
    assert.equal(rules[0].excluded, true, 'excluded wins regardless of order');
  }
});

test('D-M2/D lows: NodeWarden zero-byte round-trip and size validation', async () => {
  const records = await buildNodeWardenAttachmentRecords([{
    cipherId: 'c1', attachmentId: 'a1', fileName: 'empty.bin', bytes: new Uint8Array(0),
  }]);
  assert.equal(records[0].size, 0);
  assert.equal(records[0].sha256, EMPTY_SHA256);
  assert.equal(records[0].data, '');
  const parsed = await parseNodeWardenAttachmentArray(records);
  assert.equal(parsed.skippedCount, 0);
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0].bytes.byteLength, 0);

  // Empty data in any other shape stays skipped; size mismatch too.
  const bad = await parseNodeWardenAttachmentArray([
    { cipherId: 'c1', fileName: 'x', data: '', size: 0, sha256: 'abcd' },
    { cipherId: 'c1', fileName: 'x', data: '', size: 3, sha256: EMPTY_SHA256 },
    { cipherId: 'c1', fileName: 'x', data: Buffer.from('abc').toString('base64'), size: 2 },
    { cipherId: 'c1', fileName: 'x', data: Buffer.from('abc').toString('base64'), size: '3' },
    { cipherId: 'c1', fileName: 'x', data: Buffer.from('abc').toString('base64'), size: 3 },
  ]);
  assert.equal(bad.attachments.length, 1);
  assert.equal(bad.skippedCount, 4);
});

test('D-M3: export refuses a single attachment over the 100 MiB import limit', async () => {
  const oversized = {
    cipherId: 'c1', fileName: 'big.bin',
    bytes: new Uint8Array(100 * 1024 * 1024 + 1),
  };
  assert.throws(() => buildBitwardenZipBytes('{}', [oversized]), /100 MiB/);
  await assert.rejects(buildNodeWardenAttachmentRecords([oversized]), /100 MiB/);
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(hook.indexOf('skippedOversizedAttachments += 1') >= 0,
    'export flow skips-and-warns instead of shipping an unrestorable package');
});

test('D-M5: account-encrypted export whitelists typed payloads', async () => {
  const cipher: any = {
    id: 'c1', type: 1, name: enc(1), notes: null, key: null,
    favorite: false, reprompt: 0, folderId: null,
    login: {
      username: enc(2), password: enc(3), totp: null, uri: enc(4),
      autofillOnPageLoad: true, httpAuthenticationEnabled: false,
      passwordRevisionDate: '2026-01-01T00:00:00.000Z',
      uris: [{ uri: enc(5), uriChecksum: enc(6), match: 1, evil: 'x', decUri: 'plain' }],
      fido2Credentials: [{
        credentialId: enc(7), keyValue: enc(8), rpId: enc(9),
        creationDate: '2026-01-01T00:00:00.000Z', evil: 'x',
      }],
      evil: 'x', decUsername: 'plain',
    },
    sshKey: {
      privateKey: enc(10), publicKey: enc(11), keyFingerprint: enc(12),
      evil: 'x', decPrivateKey: 'plain',
    },
    bankAccount: { bankName: enc(13), iban: enc(14), evil: 'x', decIban: 'plain' },
    driversLicense: { firstName: enc(15), licenseNumber: enc(16), evil: 'x' },
    passport: { surname: enc(17), passportNumber: enc(18), evil: 'x' },
    fields: [], passwordHistory: [],
  };
  const doc = JSON.parse(await buildAccountEncryptedBitwardenJsonString({
    folders: [], ciphers: [cipher],
    userEncB64: Buffer.alloc(32, 1).toString('base64'),
    userMacB64: Buffer.alloc(16, 2).toString('base64'),
  }));
  const item = doc.items[0];
  assert.equal(item.login.uri, enc(4), 'official legacy uri kept');
  assert.equal(item.login.autofillOnPageLoad, true);
  assert.equal('evil' in item.login, false);
  assert.equal('decUsername' in item.login, false);
  assert.deepEqual(Object.keys(item.login.uris[0]).sort(), ['match', 'uri', 'uriChecksum']);
  assert.equal('evil' in item.login.fido2Credentials[0], false);
  assert.equal(item.login.fido2Credentials[0].credentialId, enc(7));
  assert.equal('evil' in item.sshKey, false);
  assert.equal(item.sshKey.privateKey, enc(10));
  assert.equal('evil' in item.bankAccount, false);
  assert.equal(item.bankAccount.iban, enc(14));
  assert.equal(item.bankAccount.bankName, enc(13));
  assert.equal('evil' in item.driversLicense, false);
  assert.equal(item.driversLicense.licenseNumber, enc(16));
  assert.equal('evil' in item.passport, false);
  assert.equal(item.passport.passportNumber, enc(18));
});

test('D lows: CSV duplicate header / wide row / CR-only rows', () => {
  assert.throws(() => parseCsv('name,name,password\na,b,c\n'), /duplicate column header/);
  assert.throws(() => parseCsv('name,password\na,b,extra\n'), /more columns/);
  // Trailing empty cells stay harmless.
  assert.equal(parseCsv('name,password\na,b,\n')[0].name, 'a');
  const cr = parseCsv('name,password\ralpha,secret\rbeta,hunter2\r');
  assert.deepEqual(cr.map((row) => row.name), ['alpha', 'beta']);
  assert.deepEqual(parseCsvRows('a,b\rc,d\r'), [['a', 'b'], ['c', 'd']]);
});

test('D lows: non-HTTP scheme URIs are not rewritten', () => {
  assert.equal(normalizeUri('mailto:user@example.com'), 'mailto:user@example.com');
  assert.equal(normalizeUri('tel:+1-555-0100'), 'tel:+1-555-0100');
  assert.equal(normalizeUri('example.com:8080/path'), 'http://example.com:8080/path');
  assert.equal(normalizeUri('example.com/path'), 'http://example.com/path');
  assert.deepEqual(
    parseSerializedUris('https://a.example.com,mailto:user@example.com'),
    ['https://a.example.com', 'mailto:user@example.com']);
});

test('D lows: oversized precheck covers legacy uri/FIDO2/history/secureNote', () => {
  const long = 'x'.repeat(9000);
  const rows = findOversizedImportFields({
    ciphers: [{
      name: 'Item',
      login: {
        uri: long,
        uris: [{ uri: 'https://a.example.com', uriChecksum: long }],
        fido2Credentials: [{ credentialId: long, creationDate: long }],
      },
      passwordHistory: [{ password: long }],
      secureNote: { type: 0, note: long },
    }],
    folders: [], folderRelationships: [],
  } as any);
  const fields = rows.map((row) => row.field).sort();
  assert.deepEqual(fields, [
    'login.fido2Credentials[0].credentialId',
    'login.uri',
    'login.uris[0].uriChecksum',
    'passwordHistory[0].password',
    'secureNote.note',
  ]);
});

test('D lows: chunking counts invalid/duplicate relationships', () => {
  const chunks = chunkImportPayload({
    ciphers: [{ name: 'A' }, { name: 'B' }],
    folders: [{ name: 'F' }],
    folderRelationships: [
      { key: 0, value: 0 },
      { key: 0, value: 0 },
      { key: 5, value: 0 },
      { key: 1, value: 9 },
      { key: 1.5, value: 0 },
    ],
  } as any);
  assert.equal(chunks[0].payload.skippedRelationshipCount, 4);
  assert.equal(chunks[0].payload.folderRelationships.length, 1);
});

test('D lows: unmountable bundled attachments do not offset dropped count', () => {
  const bytes = new Uint8Array([1]);
  const ciphers = [{ id: 'c1' }, { id: 'c1' }, { id: 'c2' }];
  const attachments: any[] = [
    { sourceCipherId: 'c2', sourceCipherIndex: null, fileName: 'ok', bytes },
    { sourceCipherId: 'c1', sourceCipherIndex: null, fileName: 'ambiguous', bytes },
    { sourceCipherId: 'nope', sourceCipherIndex: null, fileName: 'unknown', bytes },
    { sourceCipherId: 'c2', sourceCipherIndex: 0, fileName: 'mismatch', bytes },
    { sourceCipherId: null, sourceCipherIndex: 9, fileName: 'range', bytes },
  ];
  assert.equal(countMountableBundledAttachments(attachments, 3, ciphers), 1);
});

test('D lows: Bitwarden import empty-filter, unknown refs, attachments2, top array', () => {
  assert.throws(() => normalizeBitwardenImport([{ name: 'x' }]), /top-level array/);
  const payload = normalizeBitwardenImport({
    folders: [{ id: 'f1', name: '' }, { id: 'f2', name: 'Keep' }],
    collections: [{ id: 'col1', name: 'Grouped' }],
    items: [{
      id: 'i1', type: 1, name: 'Item', folderId: 'missing-folder',
      collectionIds: ['col1', 'missing-collection', 'missing-collection'],
      login: {
        username: 'u',
        uris: [{ uri: '' }, { uri: 'https://a.example.com' }],
        fido2Credentials: [{}, { credentialId: 'cred' }],
      },
      fields: [{ name: '', value: '' }, { name: 'k', value: 'v' }],
      attachments: [{ id: 'a1' }],
      attachments2: [{ id: 'a2' }, { id: 'a3' }],
    }],
  });
  assert.equal(payload.droppedAttachmentCount, 3, 'attachments2 counts as dropped');
  assert.equal(payload.skippedRelationshipCount, 2,
    'unknown folder + unknown collection counted once each');
  const cipher: any = payload.ciphers[0];
  assert.equal(cipher.fields.length, 1, 'empty field filtered');
  assert.equal(cipher.login.uris.length, 1, 'empty uri filtered');
  assert.equal(cipher.login.fido2Credentials.length, 0, 'empty/incomplete fido2 filtered (deep115440 batch5)');
  assert.equal(payload.droppedPasskeyCount, 1, 'incomplete fido2 counted');
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 1 }],
    'collection folder relationship kept');

  // Empty entries do not consume the cap.
  const many = normalizeBitwardenImport({
    folders: [],
    items: [{
      id: 'i2', type: 1, name: 'Many',
      fields: [
        ...Array.from({ length: 50 }, () => ({ name: '', value: '' })),
        ...Array.from({ length: 200 }, (_, i) => ({ name: `f${i}`, value: 'v' })),
      ],
    }],
  });
  assert.equal((many.ciphers[0] as any).fields.length, 200);
  assert.equal(many.unsupportedSectionCount || 0, 0, 'nothing truncated after filtering');
});

test('D lows: encrypted import unnamed folder leaves relationships', () => {
  const payload = normalizeBitwardenEncryptedAccountImport({
    folders: [{ id: 'f1', name: '' }, { id: 'f2', name: enc(1) }],
    items: [
      { id: 'i1', type: 1, name: enc(2), folderId: 'f1' },
      { id: 'i2', type: 1, name: enc(3), folderId: 'f2' },
      { id: 'i3', type: 1, name: enc(4), folderId: 'ghost' },
    ],
  } as any);
  assert.equal(payload.folders.length, 1, 'unnamed folder not in payload');
  assert.deepEqual(payload.folderRelationships, [{ key: 1, value: 0 }]);
  assert.equal(payload.skippedRelationshipCount, 2,
    'unnamed-folder and unknown references counted');
  assert.equal(payload.skippedCount, 1, 'unnamed folder itself counted');
});

test('D lows: plaintext draft keeps legacy login.uri and secureNote.type', () => {
  const loginDraft = importCipherToDraft({
    type: 1, name: 'Item',
    login: { username: 'u', uri: 'https://legacy.example.com', uris: [] },
  }, null);
  assert.equal(loginDraft.loginLegacyUri, 'https://legacy.example.com');
  assert.equal(loginDraft.loginUris[0].uri, 'https://legacy.example.com');
  const noteDraft = importCipherToDraft({
    type: 2, name: 'Note', notes: 'body', secureNote: { type: 3 },
  }, null);
  assert.equal(noteDraft.secureNoteType, 3);
  const vault = read('webapp/src/lib/api/vault.ts');
  assert.ok(vault.indexOf('draft.loginLegacyUri') >= 0);
  assert.ok(vault.indexOf('draft.secureNoteType') >= 0);
});

test('D lows: CSV duplicate URI keeps uriMatches aligned', () => {
  const header = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,archived_date,deleted_date,nodewarden_type,nodewarden_data_json';
  const dataJson = JSON.stringify({
    v: 1, fields: [], object: null,
    login: {
      autofillOnPageLoad: null, passwordRevisionDate: null,
      httpAuthenticationEnabled: null, uriMatches: [1, 2, 3],
    },
  }).replace(/"/g, '""');
  const row = `,0,login,Item,,,0,"https://a.example.com,https://a.example.com,https://b.example.com",u,p,,,,1,"${dataJson}"`;
  const payload = parseBitwardenCsv(`${header}\n${row}\n`);
  const login: any = payload.ciphers[0].login;
  assert.deepEqual(login.uris, [
    { uri: 'https://a.example.com', match: 1 },
    { uri: 'https://a.example.com', match: 2 },
    { uri: 'https://b.example.com', match: 3 },
  ], 'match variants kept aligned (deep115440 batch5 dedupe key includes match)');
});

test('D lows: CSV typed/note rows preserve login columns', () => {
  const header = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp';
  const note = parseBitwardenCsv(
    `${header}\n,0,note,Note,body,,0,https://a.example.com,user1,secret1,totp1\n`);
  const noteFields: any[] = note.ciphers[0].fields as any[];
  assert.deepEqual(
    noteFields.map((field) => [field.name, field.value]),
    [
      ['login_uri', 'https://a.example.com'],
      ['login_username', 'user1'],
      ['login_password', 'secret1'],
      ['login_totp', 'totp1'],
    ]);
  assert.equal(noteFields[2].type, 1, 'preserved password is a hidden field');

  const header2 = `${header},archived_date,deleted_date,nodewarden_type,nodewarden_data_json`;
  const dataJson = JSON.stringify({
    v: 1, fields: [],
    object: { cardholderName: 'Holder', brand: null, number: '4111', expMonth: null, expYear: null, code: null },
    login: null,
  }).replace(/"/g, '""');
  const card = parseBitwardenCsv(
    `${header2}\n,0,note,Card,,,0,https://a.example.com,user1,secret1,,,,3,"${dataJson}"\n`);
  assert.equal(card.ciphers[0].type, 3);
  const cardFields: any[] = card.ciphers[0].fields as any[];
  assert.deepEqual(
    cardFields.map((field) => field.name),
    ['login_uri', 'login_username', 'login_password']);
});

test('D lows: Chrome/Firefox/Safari empty-shell rows skipped and counted', () => {
  const chrome = parseChromeCsv(
    'name,url,username,password,note\n' +
    ',,,,\n' +
    'OnlyName,,,,\n' +
    'Site,https://a.example.com,,,\n' +
    'Real,https://b.example.com,user,secret,\n');
  assert.equal(chrome.ciphers.length, 2, 'name+url shell and real row kept');
  assert.equal(chrome.skippedCount, 1, 'name-only shell counted (blank row is not a row)');

  const firefox = parseFirefoxCsv(
    'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n' +
    ',,,{},\n' +
    'https://a.example.com,user,secret,{},\n');
  assert.equal(firefox.ciphers.length, 1);
  assert.equal(firefox.skippedCount, 1);

  const safari = parseSafariCsv(
    'Title,Url,Username,Password,Notes,OTPAuth\n' +
    ',,,,,\n' +
    'OnlyTitle,,,,,\n' +
    'Real,https://a.example.com,user,secret,,\n');
  assert.equal(safari.ciphers.length, 1);
  assert.equal(safari.skippedCount, 1, 'title-only shell counted');
});

test('D lows: attachment download failure is not cached as absent', async () => {
  const cache = new Map<string, string | null>();
  let attempts = 0;
  const download = async () => {
    attempts += 1;
    if (attempts === 1) throw new Error('transient');
    return new Uint8Array([1, 2, 3]);
  };
  const args = {
    existing: [{ id: 'a1', fileName: 'f.bin', size: 3 }],
    incomingFileName: 'f.bin',
    incomingBytes: new Uint8Array([1, 2, 3]),
    consumedIds: new Set<string>(),
    hashCache: cache,
    download,
  };
  assert.equal(await consumeExistingAttachmentByContent(args), null,
    'failed download does not match');
  assert.equal(cache.has('a1'), false, 'failure not cached');
  assert.equal(await consumeExistingAttachmentByContent(args), 'a1',
    'retry re-downloads and matches');
  assert.equal(attempts, 2);
});

test('D lows: ZIP non-data/attachments entries counted', async () => {
  const archive = zipSync({
    'data.json': strToU8(JSON.stringify({ encrypted: false, folders: [], items: [] })),
    'attachments/c1/file.txt': strToU8('hello'),
    'README.txt': strToU8('readme'),
    'extra/nested.json': strToU8('{}'),
  });
  const bundle = await readBitwardenZipPayload(
    new File([archive as BlobPart], 'export.zip'), '');
  assert.equal(bundle.attachments.length, 1);
  assert.equal(bundle.ignoredEntryCount, 2);
});

test('D lows: 1Password/Proton ZIP multiple JSON refused, canonical chosen', () => {
  const multi = zipSync({
    'a/one.json': strToU8('{"one":1}'),
    'b/two.json': strToU8('{"two":2}'),
  });
  assert.throws(() => readZipText(multi, 'protonpass_json'), /more than one/);
  assert.throws(() => readZipText(multi, 'onepassword_1pux'), /more than one/);

  const bothCanonical = zipSync({
    'export.data': strToU8('{"data":1}'),
    'export.json': strToU8('{"json":1}'),
  });
  assert.throws(() => readZipText(bothCanonical, 'onepassword_1pux'), /more than one/);

  const canonical = zipSync({
    'vault/export.data': strToU8('{"good":1}'),
    'other.json': strToU8('{"other":1}'),
  });
  assert.equal(readZipText(canonical, 'onepassword_1pux').text, '{"good":1}');

  const single = zipSync({ 'whatever.json': strToU8('{"only":1}') });
  assert.equal(readZipText(single, 'protonpass_json').text, '{"only":1}');
});

test('D lows: NodeWarden dual attachment arrays both parsed', () => {
  const page = read('webapp/src/components/ImportPage.tsx');
  const extract = page.slice(page.indexOf('async function extractNodeWardenAttachments'));
  assert.equal(extract.indexOf('if (direct.attachments.length || direct.skippedCount) return direct;'), -1,
    'plain array no longer short-circuits the encrypted array');
  assert.ok(extract.indexOf('direct.skippedCount + encrypted.skippedCount') >= 0);
  assert.equal(countDroppedAttachmentsInValue({ attachments2: [{ id: 1 }, { id: 2 }] }), 2);
});
