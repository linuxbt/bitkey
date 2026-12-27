import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import {
  hasNodeWardenAttachmentRecords,
  mergeImportAttachmentsByTargetHash,
} from '../webapp/src/components/ImportPage';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { isSecretFieldName } from '../webapp/src/lib/import-format-shared';
import {
  dedupeImportPayload,
  parseImportPayloadBySource,
} from '../webapp/src/lib/import-formats';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';

// deep55440 batch3 (import E1-E10): wrong-source NodeWarden
// attachment records mount instead of vanishing; top-level unknown
// sections counted/named; plaintext draft preserves non-matching
// payloads and unknown keys; explicit empty folders/vaults kept;
// type-mismatched mapped columns and second alias values preserved
// as custom fields; unparseable 1Password expiry keeps its value;
// Avast unknown sections and array/plain-object guards counted;
// CSV header signatures match exact official spellings; dedupe
// relationship discards, server URI match range and the KeePass
// binary double warning counted once; secret field-name masking
// widened. URL assertions use exact equality, never substrings.

type Cipher = Record<string, any>;
const fieldsOf = (cipher: Cipher) => (cipher.fields || []) as Array<Record<string, any>>;
const fieldValues = (cipher: Cipher, name: string) =>
  fieldsOf(cipher).filter((f) => f.name === name).map((f) => f.value);
const fieldTypes = (cipher: Cipher, name: string) =>
  fieldsOf(cipher).filter((f) => f.name === name).map((f) => f.type);
const folderNames = (payload: { folders: Array<{ name: string }> }) =>
  payload.folders.map((f) => f.name).sort();

// ---- E1: NodeWarden records under the wrong source ----

test('E1 NodeWarden attachment records are detected and merged by target+hash', async () => {
  const bytes = new TextEncoder().encode('hello attachment');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const doc = {
    encrypted: false,
    folders: [],
    items: [{ id: 'c1', type: 1, name: 'Site', login: { username: 'alice' } }],
    nodewardenFormat: 'nodewarden_json',
    nodewardenVersion: 1,
    nodewardenAttachments: [{
      cipherId: 'c1', cipherIndex: 0, attachmentId: 'a1',
      fileName: 'a.txt', size: bytes.byteLength, sha256,
      data: Buffer.from(bytes).toString('base64'),
    }],
  };
  assert.equal(hasNodeWardenAttachmentRecords(doc), true);
  assert.equal(hasNodeWardenAttachmentRecords({ items: [] }), false);
  assert.equal(hasNodeWardenAttachmentRecords(null), false);

  // The same file already bundled by a ZIP (id-only, no hash) must
  // not mount twice; a different file on the same cipher must.
  const zipCopy = [{
    sourceCipherId: 'c1', sourceCipherIndex: null,
    fileName: 'a.txt', bytes,
  }];
  const extracted = [{
    sourceCipherId: 'c1', sourceCipherIndex: 0, attachmentId: 'a1',
    sha256, fileName: 'a.txt', bytes,
  }, {
    sourceCipherId: 'c1', sourceCipherIndex: 0, attachmentId: 'a2',
    sha256: createHash('sha256').update('other').digest('hex'),
    fileName: 'b.txt', bytes: new TextEncoder().encode('other'),
  }];
  const merged = await mergeImportAttachmentsByTargetHash(
    zipCopy as any, extracted as any, doc.items as any);
  assert.deepEqual(merged.map((a) => a.fileName), ['a.txt', 'b.txt']);

  // runBitwardenJsonImport wires the extraction in (source guard:
  // the component flow itself needs a mounted page).
  const page = readFileSync(
    new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /hasNodeWardenAttachmentRecords\(parsed\)/);
  assert.match(page, /mergeImportAttachmentsByTargetHash\(/);
  assert.match(page, /nodeWardenAlreadyExtracted/);
});

test('E1 non-empty unknown top-level sections are counted and named', () => {
  const payload = normalizeBitwardenImport({
    encrypted: false,
    folders: [],
    items: [{ id: 'c1', type: 1, name: 'Site', login: { username: 'alice' } }],
    sends: [{ id: 's1' }, { id: 's2' }],
    policies: { type: 1 },
    emptySection: [],
    blankScalar: '  ',
    nodewardenFormat: 'nodewarden_json',
    nodewardenVersion: 1,
    nodewardenAttachments: [{ cipherId: 'c1' }],
  } as any);
  assert.equal(payload.unsupportedSectionCount, 3);
  assert.deepEqual(
    [...(payload.unsupportedSections || [])].sort(), ['policies', 'sends']);
});

// ---- E2: plaintext draft non-matching payload / unknown keys ----

test('E2 draft preserves non-matching payloads and unknown keys as fields', () => {
  const draft = importCipherToDraft({
    type: 1,
    name: 'Site',
    login: { username: 'alice', password: 's3cret', customThing: 'kept' },
    card: { number: '4111111111111111', code: '123', brand: null },
    futureSection: { nested: true },
    fields: [{ name: 'API key', value: 'k-1', type: 0, linkedId: null, extra: 'x' }],
  }, null);
  const byLabel = new Map(draft.customFields.map((f) => [f.label, f]));
  assert.equal(byLabel.get('login.customThing')?.value, 'kept');
  assert.equal(byLabel.get('card.number')?.value, '4111111111111111');
  assert.equal(byLabel.get('card.number')?.type, 1, 'card number hidden');
  assert.equal(byLabel.get('card.code')?.type, 1, 'card code hidden');
  assert.equal(byLabel.get('futureSection')?.value, '{"nested":true}');
  assert.equal(byLabel.get('API key.extra')?.value, 'x');
  assert.equal(draft.loginUsername, 'alice');
});

// ---- E3: explicit empty folders/vaults ----

test('E3 Enpass/PasswordBoss/Psono/Proton/1pux keep explicit empty folders', () => {
  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    folders: [{ uuid: 'f1', title: 'Used' }, { uuid: 'f2', title: 'Empty' }],
    items: [{
      title: 'Site', template_type: 'login.default', folders: ['f1'],
      fields: [{ type: 'username', value: 'alice' }],
    }],
  }));
  assert.deepEqual(folderNames(enpass), ['Empty', 'Used']);

  const boss = parseImportPayloadBySource('passwordboss_json', JSON.stringify({
    folders: [{ id: 'f1', name: 'Used' }, { id: 'f2', name: 'Empty' }],
    items: [{ name: 'Site', folder: 'f1', identifiers: { username: 'alice' } }],
  }));
  assert.deepEqual(folderNames(boss), ['Empty', 'Used']);

  const psono = parseImportPayloadBySource('psono_json', JSON.stringify({
    items: [],
    folders: [{
      name: 'Outer', items: [],
      folders: [{ name: 'InnerEmpty', items: [], folders: [] }],
    }, { name: 'Lonely', items: [], folders: [] }],
  }));
  assert.deepEqual(folderNames(psono), ['Lonely', 'Outer', 'Outer/InnerEmpty']);

  const proton = parseImportPayloadBySource('protonpass_json', JSON.stringify({
    vaults: {
      v1: { name: 'Used', items: [{
        state: 1,
        data: { type: 'login', metadata: { name: 'Site' }, content: { itemUsername: 'alice' } },
      }] },
      v2: { name: 'Empty', items: [] },
    },
  }));
  assert.deepEqual(folderNames(proton), ['Empty', 'Used']);

  const pux = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [
      { attrs: { name: 'EmptyVault' }, items: [] },
      { attrs: { name: 'UsedVault' }, items: [{
        categoryUuid: '001', overview: { title: 'Site' }, details: {},
      }] },
    ] }],
  }));
  assert.deepEqual(folderNames(pux), ['EmptyVault', 'UsedVault']);
});

// ---- E4: type-mismatched mapped columns ----

test('E4 1pux urls on a non-login item are preserved and counted', () => {
  const payload = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Vault' }, items: [{
      categoryUuid: '002',
      overview: {
        title: 'Card',
        urls: [{ url: 'https://bank.example.test' }, { url: 'https://bank.example.test' }],
      },
      details: { sections: [] },
    }] }] }],
  }));
  const cipher = payload.ciphers[0] as Cipher;
  assert.equal(cipher.type, 3);
  assert.deepEqual(fieldValues(cipher, 'URL'), ['https://bank.example.test']);
  assert.equal(payload.unsupportedSectionCount, 1);
});

test('E4 LastPass secure-note credential columns are preserved hidden', () => {
  const payload = parseImportPayloadBySource('lastpass',
    'url,username,password,totp,extra,name,grouping,fav\n'
    + 'http://sn,alice,s3cret,JBSWY3DPEHPK3PXP,note body,Note,,0\n');
  const cipher = payload.ciphers[0] as Cipher;
  assert.equal(cipher.type, 2);
  assert.deepEqual(fieldValues(cipher, 'username'), ['alice']);
  assert.deepEqual(fieldValues(cipher, 'password'), ['s3cret']);
  assert.deepEqual(fieldTypes(cipher, 'password'), [1]);
  assert.deepEqual(fieldValues(cipher, 'totp'), ['JBSWY3DPEHPK3PXP']);
  assert.deepEqual(fieldTypes(cipher, 'totp'), [1]);
});

test('E4 NordPass misplaced columns land in custom fields per type', () => {
  const columns = ['name', 'url', 'additional_urls', 'username', 'password',
    'note', 'cardholdername', 'cardnumber', 'cvc', 'pin', 'expirydate',
    'zipcode', 'folder', 'full_name', 'phone_number', 'email', 'address1',
    'address2', 'city', 'country', 'state', 'type', 'custom_fields'];
  const row = (values: Record<string, string>) =>
    columns.map((column) => values[column] || '').join(',');
  const rows = [
    // note row carrying login + card columns
    row({ name: 'Note', password: 's3cret', note: 'body',
      cardnumber: '4111111111111111', cvc: '123', type: 'note' }),
    // login row carrying identity columns
    row({ name: 'Site', url: 'https://example.test', username: 'alice',
      password: 'pw', full_name: 'Alice A', email: 'alice@example.test',
      type: 'password' }),
    // card row carrying a password
    row({ name: 'Card', password: 'cardpw', cardholdername: 'Alice',
      cardnumber: '4111111111111111', cvc: '123', expirydate: '12/30',
      type: 'credit_card' }),
  ];
  const payload = parseImportPayloadBySource('nordpass_csv',
    `${columns.join(',')}\n${rows.join('\n')}\n`);
  const [note, login, card] = payload.ciphers as Cipher[];
  assert.deepEqual(fieldValues(note, 'password'), ['s3cret']);
  assert.deepEqual(fieldTypes(note, 'password'), [1]);
  assert.deepEqual(fieldValues(note, 'cardnumber'), ['4111111111111111']);
  assert.deepEqual(fieldTypes(note, 'cardnumber'), [1]);
  assert.deepEqual(fieldValues(note, 'cvc'), ['123']);
  assert.deepEqual(fieldValues(login, 'full_name'), ['Alice A']);
  assert.deepEqual(fieldValues(login, 'email'), ['alice@example.test']);
  assert.equal(login.login.username, 'alice');
  assert.deepEqual(fieldValues(card, 'password'), ['cardpw']);
  assert.deepEqual(fieldTypes(card, 'password'), [1]);
  assert.equal(card.card.number, '4111111111111111');
});

// ---- E5: second distinct alias values ----

test('E5 Buttercup and PasswordBoss second alias values are preserved', () => {
  const buttercup = parseImportPayloadBySource('buttercup_csv',
    '!group_id,!group_name,!type,title,username,password,url,note,notes,'
    + 'cardholdername,nameoncard,cardnumber,number\n'
    + 'g1,Group,credit_card,Card,,,https://a.example.test,'
    + 'first note,second note,Alice A,Alice B,4111111111111111,5500005555555559\n');
  const card = buttercup.ciphers[0] as Cipher;
  assert.equal(card.card.cardholderName, 'Alice A');
  assert.deepEqual(fieldValues(card, 'nameoncard'), ['Alice B']);
  assert.equal(card.card.number, '4111111111111111');
  assert.deepEqual(fieldValues(card, 'number'), ['5500005555555559']);
  assert.deepEqual(fieldValues(card, 'notes'), ['second note']);
  assert.deepEqual(fieldValues(card, 'url'), ['https://a.example.test']);

  const boss = parseImportPayloadBySource('passwordboss_json', JSON.stringify({
    folders: [],
    items: [{
      name: 'Site', login_url: 'https://a.example.test',
      identifiers: {
        username: 'alice', email: 'alice@example.test',
        password: 's3cret', url: 'https://b.example.test',
      },
    }],
  }));
  const login = boss.ciphers[0] as Cipher;
  assert.equal(login.login.username, 'alice');
  assert.deepEqual(fieldValues(login, 'email'), ['alice@example.test']);
  assert.deepEqual(
    (login.login.uris as Array<Record<string, any>>).map((u) => u.uri),
    ['https://a.example.test']);
  assert.deepEqual(fieldValues(login, 'url'), ['https://b.example.test']);
});

// ---- E6: 1Password expiry parse failure ----

test('E6 unparseable 1Password expiry keeps its original value', () => {
  const pux = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Vault' }, items: [{
      categoryUuid: '002', overview: { title: 'Card' },
      details: { sections: [{ title: '', fields: [{
        id: 'creditCardExpiry', title: 'expiry date',
        value: { monthYear: 'next spring' },
      }] }] },
    }] }] }],
  }));
  const card = pux.ciphers[0] as Cipher;
  assert.equal(card.card.expMonth, null);
  assert.deepEqual(fieldValues(card, 'expiry date'), ['next spring']);

  const csv = parseImportPayloadBySource('onepassword_mac_csv',
    'title,type,expiry date,number\nCard,credit card,whenever,4111111111111111\n');
  const csvCard = csv.ciphers[0] as Cipher;
  assert.equal(csvCard.card.expMonth, null);
  assert.deepEqual(fieldValues(csvCard, 'expiry date'), ['whenever']);
});

// ---- E7: Avast unknown sections + guards ----

test('E7 Avast unknown sections and malformed shapes are counted', () => {
  const payload = parseImportPayloadBySource('avast_json', JSON.stringify({
    logins: [{ custName: 'Site', loginName: 'alice', pwd: 's3cret' }, 'junk', null],
    notes: 'not-a-list',
    cards: [],
    identities: [{ name: 'Alice' }, { name: 'Bob' }],
    settings: { sync: true },
  }));
  assert.equal(payload.ciphers.length, 1);
  // 2 non-object logins + 1 non-list notes section skipped.
  assert.equal(payload.skippedCount, 3);
  // identities (2) + settings (1) + notes-not-a-list (1).
  assert.equal(payload.unsupportedSectionCount, 4);
  assert.deepEqual(
    [...(payload.unsupportedSections || [])].sort(),
    ['Avast notes (not a list; entries not imported)', 'identities', 'settings']);

  const notObject = parseImportPayloadBySource('avast_json', JSON.stringify(['x']));
  assert.equal(notObject.ciphers.length, 0);
  assert.equal(notObject.skippedCount, 1);
});

test('E7 Enpass/PasswordBoss/Passman array and plain-object guards count', () => {
  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    folders: 'nope',
    items: [{ title: 'Site', template_type: 'login.default', fields: [] }, 42],
  }));
  assert.equal(enpass.ciphers.length, 1);
  assert.equal(enpass.skippedCount, 1);
  assert.equal(enpass.unsupportedSectionCount, 1);

  const enpassDoc = parseImportPayloadBySource('enpass_json', JSON.stringify([1, 2]));
  assert.equal(enpassDoc.ciphers.length, 0);
  assert.equal(enpassDoc.skippedCount, 1);

  const boss = parseImportPayloadBySource('passwordboss_json', JSON.stringify({
    folders: [{ id: 'f1', name: 'Keep' }, 'junk'],
    items: 'nope',
  }));
  assert.deepEqual(folderNames(boss), ['Keep']);
  assert.equal(boss.skippedCount, 2);
  assert.equal(boss.unsupportedSectionCount, 1);

  const passmanDoc = parseImportPayloadBySource('passman_json',
    JSON.stringify({ label: 'Site' }));
  assert.equal(passmanDoc.ciphers.length, 0);
  assert.equal(passmanDoc.skippedCount, 1);
  assert.equal(passmanDoc.unsupportedSectionCount, 1);

  const passman = parseImportPayloadBySource('passman_json', JSON.stringify([
    { label: 'Site', username: 'alice', password: 's3cret' }, null, 'junk',
  ]));
  assert.equal(passman.ciphers.length, 1);
  assert.equal(passman.skippedCount, 2);
});

// ---- E8: exact CSV header signatures ----

test('E8 official CSV headers pass and spelling variants reject loudly', () => {
  const official: Array<[string, string]> = [
    ['bitwarden_csv',
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
      + ',,login,Site,,,,https://example.test,alice,s3cret,\n'],
    ['chrome', 'name,url,username,password,note\nSite,https://example.test,alice,s3cret,\n'],
    ['firefox_csv',
      'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n'
      + 'https://example.test,alice,s3cret,,,,,,\n'],
    ['safari_csv', 'Title,URL,Username,Password,Notes,OTPAuth\nSite,https://example.test,alice,s3cret,,\n'],
    ['lastpass', 'url,username,password,totp,extra,name,grouping,fav\nhttps://example.test,alice,s3cret,,,Site,,0\n'],
    ['keepass_csv', 'Account,Login Name,Password,Web Site,Comments\nSite,alice,s3cret,https://example.test,\n'],
    ['keepassx_csv', 'Group,Title,Username,Password,URL,Notes,TOTP\nRoot,Site,alice,s3cret,https://example.test,,\n'],
    ['onepassword_mac_csv', 'title,type,username,password\nSite,login,alice,s3cret\n'],
    ['avira_csv', 'name,website,username,secondary_username,password\nSite,https://example.test,alice,,s3cret\n'],
    ['avast_csv', 'name,web,login,password\nSite,https://example.test,alice,s3cret\n'],
    ['blackberry_csv', 'name,url,username,password,extra,grouping,fav\nSite,https://example.test,alice,s3cret,,login,0\n'],
    ['blur_csv', 'label,domain,email,username,password\nSite,example.test,alice@example.test,alice,s3cret\n'],
    ['buttercup_csv', '!group_id,!group_name,!type,title,username,password,url,note,id\n'
      + 'g1,Group,login,Site,alice,s3cret,https://example.test,,\n'],
    ['codebook_csv', 'Category,Entry,Username,Password,Website\nCat,Site,alice,s3cret,https://example.test\n'],
    ['encryptr_csv', 'Label,Entry Type,Username,Password,Site URL\nSite,Password,alice,s3cret,https://example.test\n'],
    ['myki_csv', 'nickname,additionalInfo,url,username,password\nSite,,https://example.test,alice,s3cret\n'],
    ['netwrix_csv', 'Organisationseinheit,Beschreibung,Benutzername,Passwort,Internetseite\n'
      + 'Org,Site,alice,s3cret,https://example.test\n'],
    ['roboform_csv', 'Name,Url,Login,Pwd,Folder,Note\nSite,https://example.test,alice,s3cret,,\n'],
    ['zohovault_csv', 'Password Name,Password URL,SecretData\nSite,https://example.test,"Username: alice"\n'],
    ['nordpass_csv', 'name,url,username,password,type\nSite,https://example.test,alice,s3cret,password\n'],
    ['meldium_csv', 'DisplayName,UserName,Password,Url,Notes\nSite,alice,s3cret,https://example.test,\n'],
    ['dashlane_csv', 'username,title,password,url\n' + 'alice,Site,s3cret,https://example.test\n'],
    ['arc_csv', 'url,username,password\nhttps://example.test,alice,s3cret\n'],
  ];
  for (const [source, csv] of official) {
    const payload = parseImportPayloadBySource(source as any, csv);
    assert.equal(payload.ciphers.length, 1, `${source} official header imports`);
  }

  const variants: Array<[string, string]> = [
    ['bitwarden_csv', 'name,login-username,login_password\nSite,alice,s3cret\n'],
    ['bitwarden_csv', 'Name,login_username,login_password\nSite,alice,s3cret\n'],
    ['chrome', 'Name,url,username,password\nSite,https://example.test,alice,s3cret\n'],
    ['safari_csv', 'title,url,username,password\nSite,https://example.test,alice,s3cret\n'],
    ['keepass_csv', 'account,login name,password\nSite,alice,s3cret\n'],
    ['buttercup_csv', 'group_name,type,title,username,password\nGroup,login,Site,alice,s3cret\n'],
    ['netwrix_csv', 'beschreibung,benutzername,passwort\nSite,alice,s3cret\n'],
    ['dashlane_csv', 'Username,title,password\n' + 'alice,Site,s3cret\n'],
    ['nordpass_csv', 'Type,Name,Password\npassword,Site,s3cret\n'],
  ];
  for (const [source, csv] of variants) {
    assert.throws(
      () => parseImportPayloadBySource(source as any, csv),
      /does not match the selected format/,
      `${source} variant header rejects`);
  }
});

// ---- E9: counting fixes ----

test('E9 dedupe relationship discards are counted', () => {
  const cipher = {
    type: 1, name: 'Site',
    login: { username: 'alice', password: 's3cret', uris: null },
  };
  const result = dedupeImportPayload({
    ciphers: [structuredClone(cipher), structuredClone(cipher)],
    folders: [{ name: 'A' }, { name: 'B' }],
    folderRelationships: [
      { key: 0, value: 0 },
      { key: 1, value: 1 },
      { key: 9, value: 0 },
    ],
  } as any, { folderDistinction: false });
  assert.equal(result.duplicateCount, 1);
  assert.deepEqual(result.payload.folderRelationships, [{ key: 0, value: 0 }]);
  assert.equal(result.payload.skippedRelationshipCount, 2);
});

test('E9 KeePass entry binaries warn once, not twice', () => {
  // Minimal DOMParser stand-in (same shapes as deep37440-batch5).
  class XmlElement {
    children: XmlElement[] = [];
    parentNode: XmlElement | null = null;
    private text = '';
    constructor(public tagName: string, private attrs: Record<string, string> = {}) {}
    append(child: XmlElement | string): void {
      if (typeof child === 'string') { this.text += child; return; }
      child.parentNode = this;
      this.children.push(child);
    }
    get textContent(): string {
      return this.text + this.children.map((c) => c.textContent).join('');
    }
    getAttribute(name: string): string | null { return this.attrs[name] ?? null; }
    private descendants(): XmlElement[] {
      return this.children.flatMap((c) => [c, ...c.descendants()]);
    }
    querySelectorAll(selector: string): XmlElement[] {
      const parts = selector.split('>').map((p) => p.trim());
      let current: XmlElement[] = [this];
      parts.forEach((part, index) => {
        const next: XmlElement[] = [];
        for (const base of current) {
          if (part === ':scope') { next.push(base); continue; }
          const pool = index === 0 && parts.length === 1 ? base.descendants() : base.children;
          next.push(...pool.filter((el) => el.tagName === part));
        }
        current = next;
      });
      return current;
    }
    querySelector(selector: string): XmlElement | null {
      return this.querySelectorAll(selector)[0] ?? null;
    }
  }
  class ShimDOMParser {
    parseFromString(xml: string): XmlElement {
      const root = new XmlElement('#document');
      const stack: XmlElement[] = [root];
      const tokenRe = /<(\/?)([A-Za-z0-9_.-]+)((?:\s+[A-Za-z0-9_.-]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
      let m: RegExpExecArray | null;
      while ((m = tokenRe.exec(xml)) !== null) {
        if (m[5] !== undefined) { stack[stack.length - 1].append(m[5]); continue; }
        if (m[2] === undefined) continue;
        if (m[1] === '/') { stack.pop(); continue; }
        const el = new XmlElement(m[2]);
        stack[stack.length - 1].append(el);
        if (m[4] !== '/') stack.push(el);
      }
      return root;
    }
  }
  (globalThis as Record<string, unknown>).DOMParser = ShimDOMParser;

  const payload = parseImportPayloadBySource('keepass_xml',
    '<KeePassFile><Meta><RecycleBinUUID>bin</RecycleBinUUID>'
    + '<Binaries><Binary><Key>pool.txt</Key><Value>QUJD</Value></Binary></Binaries></Meta>'
    + '<Root><Group><Name>Root</Name><Entry>'
    + '<String><Key>Title</Key><Value>Site</Value></String>'
    + '<Binaries><Binary><Key>file.txt</Key><Value>QUJD</Value></Binary></Binaries>'
    + '</Entry></Group></Root></KeePassFile>');
  assert.equal(payload.ciphers.length, 1);
  assert.equal(payload.droppedAttachmentCount || 0, 0,
    'no second dropped-attachment warning');
  assert.equal(payload.unsupportedSectionCount, 1);
  assert.deepEqual(payload.unsupportedSections, ['KeePass entry binaries (not imported)']);
});

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: Buffer.alloc(32, 9).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { env };
}

test('E9 server counts out-of-range URI match as coerced', async (ctx) => {
  const { env } = await fixture(ctx);
  const login = (seed: number, match: unknown) => ({
    type: 1, name: enc(seed),
    login: {
      username: enc(seed + 1), password: enc(seed + 2),
      uris: [{ uri: enc(seed + 3), match }],
    },
  });
  const res = await handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        folders: [],
        ciphers: [login(10, 99), login(20, -1), login(30, 2)],
        folderRelationships: [],
      }),
    }), env, 'u1');
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.cipherMap.length, 3, 'every item still imports');
  const byIndex = new Map(body.skippedNested.map(
    (entry: any) => [entry.index, entry.reason]));
  assert.match(byIndex.get(0), /scalar value\(s\) coerced: login\.uris\.match/);
  assert.match(byIndex.get(1), /scalar value\(s\) coerced: login\.uris\.match/);
  assert.equal(byIndex.has(2), false, 'in-range match is not reported');
});

// ---- E10: secret field-name masking ----

test('E10 secret field names mask api/access keys, codes, seeds, Chinese', () => {
  for (const name of [
    'API key', 'apikey', 'api_key', 'Access Key', 'access-key',
    'recovery code', 'backup_code', 'seed phrase', 'mnemonic',
    'CVV', 'cvc', 'card cvv2', '密码', '密钥', '令牌', '恢复码', '私钥',
    'password', 'private key', 'PIN',
  ]) {
    assert.equal(isSecretFieldName(name), true, `${name} is secret`);
  }
  for (const name of ['author', 'shipping', 'username', 'website', 'note']) {
    assert.equal(isSecretFieldName(name), false, `${name} is not secret`);
  }
});
