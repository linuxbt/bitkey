import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { partitionAmbiguousIdOnlyAttachments } from '../webapp/src/lib/import-attachments';
import {
  decodeImportTextBytes,
  normalizeUri,
  normalizeUriList,
  parseSerializedUris,
} from '../webapp/src/lib/import-format-shared';
import {
  chunkImportPayload,
  countImportDuplicates,
  dedupeImportPayload,
  parseImportPayloadBySource,
} from '../webapp/src/lib/import-formats';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import { parseBitwardenCsv } from '../webapp/src/lib/import-formats-browser';
import { parseDashlaneJson } from '../webapp/src/lib/import-formats-csv-misc';
import { parseOnePassword1PuxJson } from '../webapp/src/lib/import-formats-onepassword';
import { parseEnpassJson, parseProtonPassJson } from '../webapp/src/lib/import-formats-password-managers';
import { buildBitwardenCsvString, buildPlainBitwardenJsonDocument } from '../webapp/src/lib/export-formats';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { buildCipherImportPayload } from '../webapp/src/lib/api/vault';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';

// deep360 group 2: import fidelity regressions (items 11-17).

const fieldsOf = (cipher: any): Array<{ name: string; value: string; type: number }> =>
  Array.isArray(cipher?.fields) ? cipher.fields : [];

test('11: chunked import cannot mount an ambiguous id-only ZIP attachment on a guess', () => {
  // Same source id in two different chunks: routing by first match
  // used to send the attachment with chunk 1 only, where the resolver
  // saw a unique id and mounted it on whichever copy came first.
  const ciphers: any[] = Array.from({ length: 5002 }, (_, i) => ({
    id: i === 0 || i === 5001 ? 'dup-id' : `id-${i}`,
    type: 2,
    name: `Item ${i}`,
  }));
  const payload: any = { ciphers, folders: [], folderRelationships: [] };
  assert.equal(chunkImportPayload(payload).length, 6); // 1000/chunk (closeout P2)
  const bytes = new Uint8Array([1, 2, 3]);
  const attachments = [
    { sourceCipherId: 'dup-id', sourceCipherIndex: null, fileName: 'ambiguous.txt', bytes },
    { sourceCipherId: 'dup-id', sourceCipherIndex: 5001, fileName: 'precise.txt', bytes },
    { sourceCipherId: 'id-7', sourceCipherIndex: null, fileName: 'unique.txt', bytes },
    { sourceCipherId: 'missing', sourceCipherIndex: null, fileName: 'missing.txt', bytes },
  ];
  const { mountable, ambiguous } = partitionAmbiguousIdOnlyAttachments(attachments, ciphers);
  assert.deepEqual(ambiguous.map((a) => a.fileName), ['ambiguous.txt']);
  assert.deepEqual(
    mountable.map((a) => a.fileName),
    ['precise.txt', 'unique.txt', 'missing.txt'],
    'index-carrying and unique/missing id attachments keep their existing loud paths'
  );
  // The import page must hold ambiguous attachments back from chunks
  // and report them as failed, not route them to the first match.
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /partitionAmbiguousIdOnlyAttachments\(workingAttachments, working\.ciphers\)/);
  assert.match(page, /heldBackAttachments = \[\.\.\.ambiguousAttachments, \.\.\.outOfRangeAttachments\]/);
});

test('12: URI dedupe is case-sensitive past scheme/host and never truncates', () => {
  assert.deepEqual(
    normalizeUriList([
      'https://example.com/TokenA?Key=AbC#Frag',
      'https://example.com/tokena?Key=AbC#Frag',
      'https://example.com/TokenA?key=AbC#Frag',
      'HTTPS://EXAMPLE.COM/TokenA?Key=AbC#Frag',
      'https://User@example.com/',
      'https://user@example.com/',
    ]),
    [
      'https://example.com/TokenA?Key=AbC#Frag',
      'https://example.com/tokena?Key=AbC#Frag',
      'https://example.com/TokenA?key=AbC#Frag',
      'https://User@example.com/',
      'https://user@example.com/',
    ],
    'only the scheme/host-case repeat dedupes'
  );
  const longUri = `https://example.com/callback?token=${'A'.repeat(2000)}`;
  assert.equal(normalizeUri(longUri), longUri, 'no 1000-char truncation');
  assert.deepEqual(parseSerializedUris(longUri), [longUri]);
  const longBare = `example.com/${'b'.repeat(1500)}`;
  assert.equal(normalizeUri(longBare), `http://${longBare}`);
});

function encodeUtf16(text: string, littleEndian: boolean, bom: boolean): Uint8Array {
  const bytes: number[] = [];
  if (bom) bytes.push(...(littleEndian ? [0xff, 0xfe] : [0xfe, 0xff]));
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (littleEndian) bytes.push(code & 0xff, code >> 8);
    else bytes.push(code >> 8, code & 0xff);
  }
  return new Uint8Array(bytes);
}

test('13: UTF-16 CSV decodes correctly (BOM or not); invalid text fails loudly', () => {
  const csv = 'name,url,username,password\nSite,https://example.com,alice,s3cret-pw\n';
  for (const [le, bom] of [[true, true], [false, true], [true, false], [false, false]] as const) {
    const decoded = decodeImportTextBytes(encodeUtf16(csv, le, bom));
    assert.equal(decoded, csv, `utf16${le ? 'le' : 'be'} bom=${bom}`);
    const payload = parseImportPayloadBySource('chrome', decoded);
    assert.equal(payload.ciphers.length, 1);
    assert.equal((payload.ciphers[0] as any).login.password, 's3cret-pw', 'password survives');
    assert.equal((payload.ciphers[0] as any).name, 'Site');
  }
  assert.equal(decodeImportTextBytes(new TextEncoder().encode(csv)), csv, 'plain UTF-8 unchanged');
  const chineseCsv = 'name,url,username,password\n银行账户,https://example.com,张三,密码abc123\n'.repeat(20);
  assert.equal(
    decodeImportTextBytes(encodeUtf16(chineseCsv, true, false)),
    chineseCsv,
    'mostly-non-ASCII UTF-16LE without BOM is still detected'
  );
  assert.throws(
    () => decodeImportTextBytes(new Uint8Array([0x6e, 0x61, 0x6d, 0x65, 0x2c, 0xff, 0xfe, 0x41])),
    /not valid UTF-8 or UTF-16/
  );
  assert.throws(
    () => decodeImportTextBytes(new Uint8Array([0xff, 0xfe, 0x00, 0x00, 0x6e, 0x00, 0x00, 0x00])),
    /not valid UTF-8 or UTF-16/,
    'UTF-32 is rejected, not misread as UTF-16 garbage'
  );
  // Every import text path in the page goes through the decoder.
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.ok(!page.includes('await file.text()'), 'no UTF-8-only File.text() path remains');
  assert.ok(!page.includes('strFromU8'), 'zip text entries are decoded, not assumed UTF-8');
  assert.match(page, /decodeImportTextBytes\(new Uint8Array\(await file\.arrayBuffer\(\)\)\)/);
});

test('14: Proton Pass extraFields survive for note/card/identity, not only login', () => {
  const payload = parseProtonPassJson(JSON.stringify({
    vaults: {
      v1: {
        name: 'Personal',
        items: [
          {
            state: 1,
            data: {
              type: 'note',
              metadata: { name: 'Recovery', note: 'keep safe' },
              content: {},
              extraFields: [
                { fieldName: 'Recovery code', type: 'hidden', data: { content: 'AAAA-BBBB' } },
                { fieldName: 'Hint', type: 'text', data: { content: 'blue' } },
              ],
            },
          },
          {
            state: 1,
            data: {
              type: 'creditCard',
              metadata: { name: 'Card', note: '' },
              content: { cardholderName: 'Alice', number: '4111111111111111', verificationNumber: '123', expirationDate: '12/2030' },
              extraFields: [{ fieldName: 'Card PIN', type: 'hidden', data: { content: '9876' } }],
            },
          },
          {
            state: 1,
            data: {
              type: 'identity',
              metadata: { name: 'ID', note: '' },
              content: {
                fullName: 'Alice Example',
                extraSections: [{
                  sectionFields: [{ fieldName: 'Section secret', type: 'hidden', data: { content: 'shh' } }],
                }],
              },
              extraFields: [
                { fieldName: 'Backup TOTP', type: 'totp', data: { totpUri: 'otpauth://totp/x?secret=ABC' } },
              ],
            },
          },
        ],
      },
    },
  }));
  assert.equal(payload.ciphers.length, 3);
  const [note, card, identity] = payload.ciphers as any[];
  assert.ok(fieldsOf(note).some((f) => f.name === 'Recovery code' && f.value === 'AAAA-BBBB' && f.type === 1));
  assert.ok(fieldsOf(note).some((f) => f.name === 'Hint' && f.value === 'blue' && f.type === 0));
  assert.ok(fieldsOf(card).some((f) => f.name === 'Card PIN' && f.value === '9876' && f.type === 1));
  assert.ok(fieldsOf(identity).some((f) => f.name === 'Section secret' && f.value === 'shh' && f.type === 1));
  assert.ok(fieldsOf(identity).some((f) => f.name === 'Backup TOTP' && f.value === 'otpauth://totp/x?secret=ABC' && f.type === 1));
});

test('15: plaintext export/import round-trips login settings (JSON, CSV, draft payload)', async () => {
  const enc = new Uint8Array(32).fill(7);
  const mac = new Uint8Array(16).fill(9);
  const cipher: any = {
    id: 'item-1', type: 1, folderId: null, favorite: false, reprompt: 0, key: null,
    name: await encryptStr('Site', enc, mac),
    notes: null,
    login: {
      username: await encryptStr('alice', enc, mac),
      password: await encryptStr('pw', enc, mac),
      totp: null,
      autofillOnPageLoad: false,
      httpAuthenticationEnabled: true,
      passwordRevisionDate: '2024-03-04T05:06:07.000Z',
      uris: [{ uri: await encryptStr('https://example.com/Path', enc, mac), match: 3 }],
      fido2Credentials: [],
    },
    card: null, identity: null, secureNote: null, fields: [], passwordHistory: [],
  };
  const doc = await buildPlainBitwardenJsonDocument({
    folders: [], ciphers: [cipher],
    userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
  });
  const item = (doc.items as any[])[0];
  assert.equal(item.login.autofillOnPageLoad, false, 'false is preserved, not dropped as falsy');
  assert.equal(item.login.httpAuthenticationEnabled, true);
  assert.equal(item.login.passwordRevisionDate, '2024-03-04T05:06:07.000Z');
  assert.equal(item.login.uris[0].match, 3);

  const imported = normalizeBitwardenImport(doc);
  const login = (imported.ciphers[0] as any).login;
  assert.equal(login.autofillOnPageLoad, false);
  assert.equal(login.httpAuthenticationEnabled, true);
  assert.equal(login.passwordRevisionDate, '2024-03-04T05:06:07.000Z');
  assert.equal(login.uris[0].match, 3);

  const csvPayload = parseBitwardenCsv(buildBitwardenCsvString(doc));
  const csvLogin = (csvPayload.ciphers[0] as any).login;
  assert.equal(csvLogin.autofillOnPageLoad, false, 'CSV extension carries autofill setting');
  assert.equal(csvLogin.httpAuthenticationEnabled, true);
  assert.equal(csvLogin.passwordRevisionDate, '2024-03-04T05:06:07.000Z');
  assert.equal(csvLogin.uris[0].uri, 'https://example.com/Path');
  assert.equal(csvLogin.uris[0].match, 3, 'CSV extension carries URI match type');

  const draft = importCipherToDraft(imported.ciphers[0] as any, null);
  assert.equal(draft.loginAutofillOnPageLoad, false);
  assert.equal(draft.loginPasswordRevisionDate, '2024-03-04T05:06:07.000Z');
  const wire = await buildCipherImportPayload(
    { email: 'a@example.com', symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) } as any,
    draft
  );
  const wireLogin = wire.login as any;
  assert.equal(wireLogin.autofillOnPageLoad, false);
  assert.equal(wireLogin.httpAuthenticationEnabled, true);
  assert.equal(wireLogin.passwordRevisionDate, '2024-03-04T05:06:07.000Z', 'not restamped at import');
});

test('16: multiple tags/folders/collections are all preserved and counted', () => {
  // 1Password 1pux: 3 tags + vault name.
  const onePassword = parseOnePassword1PuxJson(JSON.stringify({
    accounts: [{
      vaults: [{
        attrs: { name: 'Private' },
        items: [{
          categoryUuid: '001',
          overview: { title: 'Site', tags: ['Work', 'Finance', 'Urgent'], urls: [{ url: 'https://example.com' }] },
          details: {
            loginFields: [
              { designation: 'username', name: 'username', value: 'alice' },
              { designation: 'password', name: 'password', value: 'pw' },
            ],
          },
        }],
      }],
    }],
  }));
  const opCipher = onePassword.ciphers[0] as any;
  assert.deepEqual(onePassword.folders, [{ name: 'Private' }, { name: 'Work' }]);
  assert.deepEqual(onePassword.folderRelationships, [{ key: 0, value: 1 }]);
  assert.ok(fieldsOf(opCipher).some((f) => f.name === 'Additional tags' && f.value === 'Finance'));
  assert.ok(fieldsOf(opCipher).some((f) => f.name === 'Additional tags' && f.value === 'Urgent'));
  assert.ok(fieldsOf(opCipher).some((f) => f.name === '1Password vault' && f.value === 'Private'));
  assert.equal(onePassword.unsupportedSectionCount, 3, 'extra groupings counted for the warning');

  // Enpass: 2 known folders + 1 unknown folder id.
  const enpass = parseEnpassJson(JSON.stringify({
    folders: [
      { uuid: 'f1', title: 'Home' },
      { uuid: 'f2', title: 'Work' },
    ],
    items: [{
      title: 'Site',
      template_type: 'login.default',
      folders: ['f1', 'f2', 'missing-id'],
      fields: [
        { type: 'username', label: 'Username', value: 'alice' },
        { type: 'password', label: 'Password', value: 'pw' },
      ],
    }],
  }));
  const enpassCipher = enpass.ciphers[0] as any;
  assert.deepEqual(enpass.folders, [{ name: 'Home' }, { name: 'Work' }]);
  assert.ok(fieldsOf(enpassCipher).some((f) => f.name === 'Additional folders' && f.value === 'Work'));
  assert.ok(fieldsOf(enpassCipher).some((f) => f.name === 'Additional folders' && f.value === 'folder id missing-id'));
  assert.equal(enpass.unsupportedSectionCount, 2);

  // Dashlane: category + 2 collections (string and object shapes).
  const dashlane = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: [{
      title: 'Site', login: 'alice', password: 'pw', domain: 'example.com',
      category: 'Social',
      collections: ['Team A', { name: 'Team B' }],
    }],
  }));
  const dashlaneCipher = dashlane.ciphers[0] as any;
  assert.deepEqual(dashlane.folders, [{ name: 'Social' }]);
  assert.ok(fieldsOf(dashlaneCipher).some((f) => f.name === 'Additional collections' && f.value === 'Team A'));
  assert.ok(fieldsOf(dashlaneCipher).some((f) => f.name === 'Additional collections' && f.value === 'Team B'));
  assert.equal(dashlane.unsupportedSectionCount, 2);
});

test('17: default dedupe keeps same content filed in different folders', () => {
  const cipher = (id: string) => ({
    id, type: 1, name: 'Site', notes: null,
    login: { username: 'alice', password: 'pw' }, fields: [],
  });
  const payload: any = {
    ciphers: [cipher('a'), cipher('b'), cipher('c')],
    folders: [{ name: 'Home' }, { name: 'Work' }],
    folderRelationships: [
      { key: 0, value: 0 },
      { key: 1, value: 1 },
      { key: 2, value: 0 },
    ],
  };
  assert.equal(countImportDuplicates(payload), 1, 'only the same-folder repeat is a duplicate');
  const deduped = dedupeImportPayload(payload);
  assert.equal(deduped.payload.ciphers.length, 2, 'both folder attributions survive');
  assert.deepEqual(deduped.payload.folderRelationships, [
    { key: 0, value: 0 },
    { key: 1, value: 1 },
  ]);
  assert.equal(deduped.indexMap.get(2), 0);

  // Folder distinction off (folders dropped/replaced): all copies
  // land in the same place, so they are duplicates again.
  assert.equal(countImportDuplicates(payload, { folderDistinction: false }), 2);

  // Unfiled + filed copies merge without losing the attribution:
  // the kept copy inherits the folder.
  const mergePayload: any = {
    ciphers: [cipher('a'), cipher('b')],
    folders: [{ name: 'Home' }],
    folderRelationships: [{ key: 1, value: 0 }],
  };
  const merged = dedupeImportPayload(mergePayload);
  assert.equal(merged.duplicateCount, 1);
  assert.equal(merged.payload.ciphers.length, 1);
  assert.deepEqual(merged.payload.folderRelationships, [{ key: 0, value: 0 }]);

  // Unfiled, then Home, then Work: Home merges into the unfiled
  // copy, Work is a distinct attribution and is kept.
  const threeWay: any = {
    ciphers: [cipher('a'), cipher('b'), cipher('c')],
    folders: [{ name: 'Home' }, { name: 'Work' }],
    folderRelationships: [
      { key: 1, value: 0 },
      { key: 2, value: 1 },
    ],
  };
  const threeWayDeduped = dedupeImportPayload(threeWay);
  assert.equal(threeWayDeduped.duplicateCount, 1);
  assert.equal(threeWayDeduped.payload.ciphers.length, 2);
  assert.deepEqual(threeWayDeduped.payload.folderRelationships, [
    { key: 0, value: 0 },
    { key: 1, value: 1 },
  ]);
});
