import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';
import { parseDashlaneCsv, parseDashlaneJson } from '../webapp/src/lib/import-formats-csv-misc';
import { parseNordpassCsv } from '../webapp/src/lib/import-formats-advanced';
import {
  chunkImportPayload,
  countImportDuplicates,
  dedupeImportPayload,
  estimateEncStringLength,
  findOversizedImportFields,
} from '../webapp/src/lib/import-formats';
import {
  buildAccountEncryptedBitwardenJsonString,
  buildPlainBitwardenJsonDocument,
  encryptZipBytesWithPassword,
  ENCRYPTED_ZIP_KDF_WARNING,
} from '../webapp/src/lib/export-formats';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';
import { LIMITS } from '../src/config/limits';

// deep120 import-fidelity regressions (items 9-17).

test('9: single folder does not capture unfiled items', () => {
  const payload = normalizeBitwardenImport({
    folders: [{ id: 'f1', name: 'Empty' }],
    items: [
      { type: 1, name: 'Unfiled', folderId: null, login: { username: 'a' } },
      { type: 1, name: 'Filed', folderId: 'f1', login: { username: 'b' } },
    ],
  });
  assert.deepEqual(payload.folderRelationships, [{ key: 1, value: 0 }]);
});

test('10: Dashlane CSV keeps username2/username3 and promotes when username blank', () => {
  const csv = [
    'username,username2,username3,title,password,note,url,category,otpSecret',
    'alice,alice2,alice3,Site,pw,note,https://example.com,Cat,TOTPSECRET',
    ',bob2,,Site2,pw2,,https://example.org,,',
  ].join('\n');
  const payload = parseDashlaneCsv(csv);
  const first = payload.ciphers[0] as any;
  assert.equal(first.login.username, 'alice');
  assert.equal(first.login.totp, 'TOTPSECRET');
  const fieldValues = (first.fields || []).map((f: any) => `${f.name}=${f.value}`);
  assert.ok(fieldValues.includes('username2=alice2'), fieldValues.join(','));
  assert.ok(fieldValues.includes('username3=alice3'), fieldValues.join(','));
  assert.deepEqual(payload.folders, [{ name: 'Cat' }]);
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }]);
  const second = payload.ciphers[1] as any;
  assert.equal(second.login.username, 'bob2');
});

test('10: Dashlane JSON keeps TOTP and category', () => {
  const payload = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: [{
      title: 'Site', login: 'alice', password: 'pw', domain: 'example.com',
      note: 'n', otpSecret: 'JBSWY3DPEHPK3PXP', category: 'Banking',
    }],
  }));
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.login.totp, 'JBSWY3DPEHPK3PXP');
  assert.deepEqual(payload.folders, [{ name: 'Banking' }]);
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }]);
});

test('11: NordPass real export shape: identity, card expiry/PIN, folder rows', () => {
  const header = 'name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields';
  const row = (cells: Record<string, string>) => header.split(',').map((h) => {
    const v = cells[h] || '';
    return v.includes(',') || v.includes('"') ? `"${v.replace(/"/g, '""')}"` : v;
  }).join(',');
  const csv = [
    header,
    row({ name: 'Card', cardholdername: 'Alice L', cardnumber: '4111111111111111', cvc: '123', pin: '9876', expirydate: '12/28', zipcode: '10001', folder: 'Finance', type: 'credit_card' }),
    row({ name: 'Me', full_name: 'Alice B Liddell', phone_number: '555', email: 'a@example.com', address1: '1 Main St', city: 'Town', country: 'US', state: 'CA', zipcode: '90210', type: 'identity' }),
    row({ name: 'EmptyFolder', type: 'folder' }),
    row({ name: 'Login', url: 'https://example.com', username: 'alice', password: 'pw', type: 'password', custom_fields: '[{"label":"k","type":"hidden","value":"v"}]' }),
  ].join('\n');
  const payload = parseNordpassCsv(csv);
  assert.equal(payload.ciphers.length, 3, 'identity row is imported, folder row makes no cipher');
  const card = payload.ciphers[0] as any;
  assert.equal(card.type, 3);
  assert.equal(card.card.expMonth, '12');
  assert.equal(card.card.expYear, '2028');
  const cardFields = (card.fields || []).map((f: any) => `${f.name}=${f.value}:${f.type}`);
  assert.ok(cardFields.includes('PIN=9876:1'), cardFields.join(','));
  assert.ok(cardFields.includes('zipcode=10001:0'), cardFields.join(','));
  const identity = payload.ciphers[1] as any;
  assert.equal(identity.type, 4);
  assert.equal(identity.identity.firstName, 'Alice');
  assert.equal(identity.identity.middleName, 'B');
  assert.equal(identity.identity.lastName, 'Liddell');
  assert.equal(identity.identity.postalCode, '90210');
  assert.ok(payload.folders.some((f) => f.name === 'EmptyFolder'));
  assert.ok(payload.folders.some((f) => f.name === 'Finance'));
  const login = payload.ciphers[2] as any;
  assert.ok((login.fields || []).some((f: any) => f.name === 'k' && f.value === 'v' && f.type === 1));
});

test('12: organization collections become folders, org markers stripped (plain)', () => {
  const payload = normalizeBitwardenImport({
    collections: [
      { id: 'c1', name: 'Team A' },
      { id: 'c2', name: 'Team B' },
    ],
    items: [{
      type: 1, name: 'Shared', organizationId: 'org1', collectionIds: ['c1', 'c2'],
      login: { username: 'alice' },
    }],
  });
  assert.deepEqual(payload.folders, [{ name: 'Team A' }, { name: 'Team B' }]);
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }]);
  const cipher = payload.ciphers[0] as any;
  assert.equal(cipher.organizationId, null);
  assert.equal(cipher.collectionIds, null);
  assert.ok((cipher.fields || []).some((f: any) => f.name === 'Additional collections' && f.value === 'Team B'));
});

test('12: encrypted collections-only export imports instead of throwing', () => {
  const payload = normalizeBitwardenEncryptedAccountImport({
    encrypted: true,
    collections: [{ id: 'c1', name: '2.enc|name|mac' }, { id: 'c2', name: '2.enc|other|mac' }],
    items: [{
      type: 1, name: '2.enc|item|mac', organizationId: 'org1', collectionIds: ['c1', 'c2'],
    } as any],
  } as any);
  assert.equal(payload.folders.length, 2);
  assert.deepEqual(payload.folderRelationships, [{ key: 0, value: 0 }]);
  assert.equal((payload.ciphers[0] as any).organizationId, null);
  assert.equal(payload.unsupportedSectionCount, 1, 'extra collection counted, not silently dropped');
});

test('12: export does not silently exclude organization-marked items', async () => {
  const enc = new Uint8Array(32).fill(7);
  const mac = new Uint8Array(16).fill(9);
  const cipher: any = {
    id: 'item-1', type: 1, organizationId: 'org1', folderId: null,
    name: await encryptStr('Shared', enc, mac),
    notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: await encryptStr('alice', enc, mac), password: null, totp: null, uris: [], fido2Credentials: [] },
    card: null, identity: null, secureNote: null, fields: [], passwordHistory: [],
  };
  const doc = await buildPlainBitwardenJsonDocument({
    folders: [], ciphers: [cipher],
    userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
  });
  assert.equal((doc.items as any[]).length, 1);
  assert.equal((doc.items as any[])[0].name, 'Shared');
  const encrypted = JSON.parse(await buildAccountEncryptedBitwardenJsonString({
    folders: [], ciphers: [cipher],
    userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
  }));
  assert.equal(encrypted.items.length, 1);
});

test('13: attachment dedupe marks handled only after confirmed presence', () => {
  const source = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  const start = source.indexOf('const uploadImportedAttachments');
  const block = source.slice(start, source.indexOf('await refetchCiphers();', start));
  // Key includes content identity, and is recorded after upload /
  // already-present confirmation, never before the upload attempt.
  assert.match(block, /attachmentContentKey\(attachment\)/);
  const uploadAt = block.indexOf('await uploadCipherAttachment');
  const markAfterUpload = block.indexOf('handledAttachmentKeys.add(handledKey)', uploadAt);
  assert.ok(uploadAt > 0 && markAfterUpload > uploadAt, 'handled mark must follow successful upload');
  assert.ok(!block.slice(0, uploadAt).includes('handledAttachmentKeys.add(handledKey);\n          imported') ||
    block.indexOf('alreadyPresentId') < uploadAt);
  const adds = [...block.matchAll(/handledAttachmentKeys\.add/g)].length;
  assert.equal(adds, 2, 'only already-present and post-upload paths mark handled');
});

test('14: exact duplicates inside a file are detected and skippable', () => {
  const cipher = { type: 1, name: 'Site', notes: null, login: { username: 'a', password: 'p' }, fields: [] };
  const payload: any = {
    ciphers: [
      { ...cipher, id: 'one' },
      { ...cipher, id: 'two' },
      { type: 1, name: 'Other', notes: null, login: { username: 'b', password: 'p' }, fields: [] },
    ],
    folders: [{ name: 'F' }],
    folderRelationships: [{ key: 1, value: 0 }, { key: 2, value: 0 }],
  };
  assert.equal(countImportDuplicates(payload), 1);
  const deduped = dedupeImportPayload(payload);
  assert.equal(deduped.duplicateCount, 1);
  assert.equal(deduped.payload.ciphers.length, 2);
  assert.equal(deduped.indexMap.get(1), 0, 'attachments for the duplicate remap to the kept copy');
  assert.deepEqual(deduped.payload.folderRelationships, [
    { key: 0, value: 0 },
    { key: 1, value: 0 },
  ]);
});

test('15: payload over the per-request limit is chunked, folder rides every chunk', () => {
  const ciphers = Array.from({ length: 12 }, (_, i) => ({ type: 1, name: `Item ${i}` }));
  const payload: any = {
    ciphers,
    folders: [{ name: 'A' }, { name: 'Empty' }],
    folderRelationships: ciphers.map((_, i) => ({ key: i, value: 0 })),
    skippedCount: 3,
  };
  const chunks = chunkImportPayload(payload, 5);
  assert.ok(chunks.length >= 3);
  for (const chunk of chunks) {
    assert.ok(chunk.payload.ciphers.length + chunk.payload.folders.length <= 5,
      `chunk has ${chunk.payload.ciphers.length}+${chunk.payload.folders.length}`);
  }
  assert.equal(chunks.reduce((sum, c) => sum + c.cipherCount, 0), 12);
  // deep480: a referenced folder rides in every chunk containing its
  // ciphers (relationships are chunk-local; first-chunk-only placement
  // silently stripped the folder from later items). The unreferenced
  // folder still appears exactly once.
  const folderNames = chunks.flatMap((c) => c.payload.folders.map((f) => f.name));
  assert.equal(folderNames.filter((name) => name === 'Empty').length, 1, 'empty folder exactly once');
  assert.ok(folderNames.filter((name) => name === 'A').length >= 2, 'folder A repeated per chunk');
  assert.equal(chunks[0].payload.skippedCount, 3);
  assert.equal(chunks[1].payload.skippedCount, undefined, 'warning counts not multiplied');
  // Every cipher keeps its folder relationship in its own chunk.
  for (const chunk of chunks) {
    assert.equal(
      chunk.payload.folderRelationships.length,
      chunk.cipherCount,
      'no cipher loses its folder to chunking'
    );
    for (const rel of chunk.payload.folderRelationships) {
      assert.equal(chunk.payload.folders[rel.value].name, 'A');
    }
  }
  // Real limit: 5001 ciphers split into 6 chunks (1000/chunk).
  const big: any = {
    ciphers: Array.from({ length: 5001 }, (_, i) => ({ type: 1, name: `I${i}` })),
    folders: [], folderRelationships: [],
  };
  const bigChunks = chunkImportPayload(big);
  assert.equal(bigChunks.length, 6);
  assert.ok(bigChunks.every((c) => c.payload.ciphers.length <= LIMITS.performance.importItemLimit));
});

test('16: oversized-field precheck estimates EncString length from plaintext', () => {
  const longNote = 'x'.repeat(8000); // under the raised 100000 server cap (deep240 #9)
  const payload: any = {
    ciphers: [
      { type: 2, name: 'Long note', notes: longNote, fields: [] },
      { type: 2, name: 'Short', notes: 'hello', fields: [] },
      { type: 1, name: 'Login', notes: null, login: { username: 'a', password: 'p'.repeat(4000) }, fields: [] },
    ],
    folders: [], folderRelationships: [],
  };
  const oversized = findOversizedImportFields(payload);
  assert.ok(!oversized.some((r) => r.index === 0), '8KB note imports; precheck must not warn it as skipped');
  assert.ok(oversized.some((r) => r.index === 2 && r.field === 'login.password' && r.limit === 5000));
  assert.ok(!oversized.some((r) => r.index === 1));
  assert.ok(estimateEncStringLength(longNote) > 10000);
  assert.ok(estimateEncStringLength('hello') < 200);
  // Raised, plaintext-sized caps live in limits for the server to adopt.
  assert.ok(LIMITS.request.cipherNotesMaxEncLength >= 100000);
  assert.ok(LIMITS.request.cipherFieldValueMaxEncLength >= 100000);
});

test('17: encrypted ZIP surfaces the weak-KDF / plaintext-names warning', async () => {
  assert.match(ENCRYPTED_ZIP_KDF_WARNING, /PBKDF2-HMAC-SHA1/);
  assert.match(ENCRYPTED_ZIP_KDF_WARNING, /1000 iterations/);
  assert.match(ENCRYPTED_ZIP_KDF_WARNING, /file names/i);
  const { zipSync, strToU8 } = await import('fflate');
  const zipBytes = zipSync({ 'data.json': strToU8('{}') });
  const encrypted = await encryptZipBytesWithPassword(zipBytes, 'a long unique zip password');
  assert.equal(encrypted.encrypted, true);
  assert.equal(encrypted.warning, ENCRYPTED_ZIP_KDF_WARNING);
  const plain = await encryptZipBytesWithPassword(zipBytes, '');
  assert.equal(plain.encrypted, false);
  assert.equal(plain.warning, null);
});
