import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  isCountableImportValue, preserveUnknownJsonKeys, processKvp,
} from '../webapp/src/lib/import-format-shared';
import {
  parseAvastCsv, parseAvastJson, parseBitwardenCsv,
} from '../webapp/src/lib/import-formats-browser';
import {
  parseDashlaneCsv, parseDashlaneJson, parseKeePassXml,
} from '../webapp/src/lib/import-formats-csv-misc';
import {
  parseMSecureCsv, parseNordpassCsv, parsePassmanJson,
  parsePasswordBossJson, parsePsonoJson,
} from '../webapp/src/lib/import-formats-advanced';
import {
  parseOnePassword1PuxJson, parseOnePasswordCsv,
} from '../webapp/src/lib/import-formats-onepassword';
import {
  parseEnpassJson, parseKeeperCsv, parseKeeperJson, parseProtonPassJson,
} from '../webapp/src/lib/import-formats-password-managers';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import {
  buildBitwardenCsvString, buildPlainBitwardenJsonDocument,
} from '../webapp/src/lib/export-formats';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';

// deep122640 batch2 (import/export D): silent-drop / miscount fixes.
// D-M1 Bitwarden CSV unmapped columns + alias seconds + unknown
// type; D-M2 Psono per-type mapped set; D-L passkey/history
// double-report exemptions, JSON alias metadata keys, encrypted
// original-mode folderId; plus the Low sweep (Passman, NordPass,
// 1Password, Dashlane/Avast, PasswordBoss, Keeper/Enpass, KeePass
// XML, mSecure, Proton, export CSV/JSON, counting).

type Cipher = Record<string, any>;
const fieldValues = (cipher: Cipher, name: string): string[] =>
  (cipher.fields || []).filter((f: any) => f.name === name).map((f: any) => f.value);
const fieldTypes = (cipher: Cipher, name: string): number[] =>
  (cipher.fields || []).filter((f: any) => f.name === name).map((f: any) => f.type);

test('D-M1 Bitwarden CSV: collections/unmapped preserved, alias seconds kept, unknown type named', () => {
  const csv = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,collections,username,totp,uri,custom_col',
    'F,0,login,Site,,,0,https://a.example,alice,pw,TOTP1,Team A,alice2,TOTP2,https://b.example,keepme',
    ',0,card,Cardy,,,0,,,,,,,,,',
    ',0,note,Note1,hello,,0,https://n.example,nuser,npw,NTOTP,,nuser2,NTOTP2,https://n2.example,',
  ].join('\n');
  const payload = parseBitwardenCsv(csv);
  const login = payload.ciphers[0] as Cipher;
  assert.equal(login.login.username, 'alice');
  assert.equal(login.login.totp, 'TOTP1');
  assert.deepEqual(fieldValues(login, 'collections'), ['Team A']);
  assert.deepEqual(fieldValues(login, 'username'), ['alice2']);
  assert.deepEqual(fieldValues(login, 'totp'), ['TOTP2']);
  assert.deepEqual(fieldValues(login, 'uri'), ['https://b.example']);
  assert.deepEqual(fieldValues(login, 'custom_col'), ['keepme']);

  const card = payload.ciphers[1] as Cipher;
  assert.equal(card.type, 1);
  assert.deepEqual(fieldValues(card, 'type'), ['card']);
  assert.match((payload.unsupportedSections || []).join(), /Bitwarden CSV type "card"/);

  const note = payload.ciphers[2] as Cipher;
  assert.equal(note.type, 2);
  assert.deepEqual(fieldValues(note, 'login_username'), ['nuser']);
  assert.deepEqual(fieldValues(note, 'username'), ['nuser2']);
  assert.deepEqual(fieldValues(note, 'login_totp'), ['NTOTP']);
  assert.deepEqual(fieldValues(note, 'totp'), ['NTOTP2']);
  assert.deepEqual(fieldValues(note, 'login_uri'), ['https://n.example']);
  assert.deepEqual(fieldValues(note, 'uri'), ['https://n2.example']);
});

test('D-M2 Psono: misplaced fields preserved per current type', () => {
  const payload = parsePsonoJson(JSON.stringify({
    items: [
      {
        type: 'note', note_title: 'N', note_notes: 'x',
        website_password_password: 'secretpw', totp_code: 'T1',
      },
      {
        type: 'website_password', website_password_title: 'W',
        website_password_username: 'alice', website_password_password: 'pw',
        note_notes: 'misplaced note', variables: { A: '1' },
      },
    ],
  }));
  const note = payload.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(note, 'website_password_password'), ['secretpw']);
  assert.deepEqual(fieldTypes(note, 'website_password_password'), [1]);
  assert.deepEqual(fieldValues(note, 'totp_code'), ['T1']);
  const login = payload.ciphers[1] as Cipher;
  assert.deepEqual(fieldValues(login, 'note_notes'), ['misplaced note']);
  assert.deepEqual(fieldValues(login, 'variables'), ['{"A":"1"}']);
});

test('D-L counting: preserved CSV passkey column not double-reported; JSON alias counted once', () => {
  const chrome = parseImportPayloadBySource('chrome', [
    'name,url,username,password,note,passkeys,passwordHistory',
    'Site,https://a.example,alice,pw,,pk1,hist1',
  ].join('\n'));
  assert.equal(chrome.droppedPasskeyCount || 0, 0);
  assert.equal(chrome.droppedHistoryCount || 0, 0);
  assert.deepEqual(fieldValues(chrome.ciphers[0] as Cipher, 'passkeys'), ['pk1']);
  assert.deepEqual(fieldValues(chrome.ciphers[0] as Cipher, 'passwordHistory'), ['hist1']);

  const passky = parseImportPayloadBySource('passky_json', JSON.stringify({
    passwords: [{
      website: 'https://a.example', username: 'alice', password: 'pw',
      webauthnCredentials: [{ id: 'x' }],
    }],
  }));
  assert.equal(passky.droppedPasskeyCount, 1);
  assert.deepEqual(fieldValues(passky.ciphers[0] as Cipher, 'webauthnCredentials'), []);
});

test('D-L wiring: encrypted original folderId nulled, CSV warning unconditional, attachment counts added', () => {
  const actions = readFileSync(
    new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(actions, /mode === 'none' \|\| mode === 'original'/);
  assert.doesNotMatch(actions, /hasBitwardenCsvFormulaRisk\(doc\)/);
  assert.match(actions, /onNotify\('warning', t\('txt_csv_formula_warning'\)\)/);
  const importPage = readFileSync(
    new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(importPage,
    /payload\.droppedAttachmentCount =\s*\n?\s*\(payload\.droppedAttachmentCount \|\| 0\) \+ zipDroppedAttachmentCount/);
});

test('Low Passman: custom_fields map labels, otp string, tags string/objects/(none)', () => {
  const payload = parsePassmanJson(JSON.stringify([{
    label: 'Site', username: 'alice', password: 'pw', otp: 'TOTPSTR',
    custom_fields: { 'API Key': 'k1', nested: { value: 'v2', field_type: 'text' } },
    tags: 'Work, (none)',
  }, {
    label: 'Two', username: 'bob', password: 'pw2',
    tags: [{ name: 'Home' }, { title: 'Extra' }],
  }]));
  const first = payload.ciphers[0] as Cipher;
  assert.equal(first.login.totp, 'TOTPSTR');
  assert.deepEqual(fieldValues(first, 'API Key'), ['k1']);
  assert.deepEqual(fieldValues(first, 'nested'), ['v2']);
  assert.equal(payload.skippedRelationshipCount, 1);
  assert.deepEqual(payload.folders.map((f) => f.name), ['Work', 'Home']);
  assert.deepEqual(fieldValues(payload.ciphers[1] as Cipher, 'Additional tags'), ['Extra']);
});

test('Low NordPass: additional_urls garbage, custom_fields map/object, alias seconds, totp slot', () => {
  const header = 'type,name,url,additional_urls,username,password,note,totp,custom_fields,expirydate,expiry_month,expiry_year,full_name,first_name,last_name,postal_code,zipcode,folder';
  const csv = [
    header,
    'password,Site,https://a.example,"[""https://b.example"",""not a url!!"",{""label"":""x""}]",alice,pw,,TOTP1,"{""obj"":{""a"":1},""plain"":""v""}",,,,,,,,',
    'credit_card,Card,,,,,,,,12/2030,01,2031,,,,,,',
    'identity,Me,,,,,,,,,,,John Middle Smith,John,Smith,12345,99999,',
  ].join('\n');
  const payload = parseNordpassCsv(csv);
  const login = payload.ciphers[0] as Cipher;
  assert.deepEqual(login.login.uris.map((u: any) => u.uri),
    ['https://a.example', 'https://b.example']);
  assert.equal(login.login.totp, 'TOTP1');
  assert.ok(fieldValues(login, 'additional_urls').includes('not a url!!'));
  assert.ok(fieldValues(login, 'additional_urls').some((v) => v.includes('"label"')));
  assert.deepEqual(fieldValues(login, 'obj'), ['{"a":1}']);
  assert.deepEqual(fieldValues(login, 'plain'), ['v']);
  const card = payload.ciphers[1] as Cipher;
  assert.equal(card.card.expMonth, '12');
  assert.deepEqual(fieldValues(card, 'expiry_month'), ['01']);
  assert.deepEqual(fieldValues(card, 'expiry_year'), ['2031']);
  const identity = payload.ciphers[2] as Cipher;
  assert.deepEqual(fieldValues(identity, 'full_name'), ['John Middle Smith']);
  assert.deepEqual(fieldValues(identity, 'zipcode'), ['99999']);
});

test('Low 1Password CSV: non-login TOTP and ignored columns preserved', () => {
  const csv = [
    'title,type,username,password,totp,ainfo,autosubmit,uuid,tags',
    'Card,credit card,,,CARDOTP,ainfo-val,1,uuid-1,"Work,Home"',
  ].join('\n');
  const payload = parseOnePasswordCsv(csv, true);
  const card = payload.ciphers[0] as Cipher;
  assert.equal(card.type, 3);
  assert.deepEqual(fieldValues(card, 'totp'), ['CARDOTP']);
  assert.deepEqual(fieldTypes(card, 'totp'), [1]);
  assert.deepEqual(fieldValues(card, 'ainfo'), ['ainfo-val']);
  assert.deepEqual(fieldValues(card, 'autosubmit'), ['1']);
  assert.deepEqual(payload.folders.map((f) => f.name), ['Work']);
  assert.deepEqual(fieldValues(card, 'Additional tags'), ['Home']);
});

test('Low 1pux: multi-kind values, misplaced address/ssh, url second, details password', () => {
  const payload = parseOnePassword1PuxJson(JSON.stringify({
    accounts: [{
      vaults: [{
        attrs: { name: 'V' },
        items: [{
          categoryUuid: '001',
          overview: {
            title: 'Site', url: 'https://second.example',
            urls: [{ url: 'https://a.example' }, 'https://b.example'],
          },
          details: {
            password: 'detailpw',
            loginFields: [{ designation: 'username', value: 'alice' }],
            sections: [{
              title: 'S',
              fields: [
                { id: 'f1', title: 'Multi', value: { string: 'main', concealed: 'hidden2' } },
                {
                  id: 'addr', title: 'Addr',
                  value: { address: { street: '1 Main St', city: 'Town' } },
                },
                {
                  id: 'ssh', title: 'Key',
                  value: { sshKey: { metadata: { privateKey: 'PRIV' } } },
                },
              ],
            }],
          },
        }, {
          categoryUuid: '114',
          overview: { title: 'SSH item' },
          details: {
            sections: [{
              title: 'S',
              fields: [{
                id: 'k', title: 'Key',
                value: {
                  sshKey: {
                    metadata: { privateKey: 'P1', publicKey: 'U1', comment: 'work' },
                    keyType: 'ed25519',
                  },
                },
              }],
            }],
          },
        }],
      }],
    }],
  }));
  const login = payload.ciphers[0] as Cipher;
  assert.deepEqual(login.login.uris.map((u: any) => u.uri),
    ['https://a.example', 'https://b.example', 'https://second.example']);
  assert.equal(login.login.password, 'detailpw');
  assert.deepEqual(fieldValues(login, 'Multi (concealed)'), ['hidden2']);
  assert.ok(fieldValues(login, 'Addr').some((v) => v.includes('1 Main St')));
  assert.ok(fieldValues(login, 'Key').some((v) => v.includes('PRIV')));
  assert.deepEqual(fieldTypes(login, 'Key'), [1]);
  const ssh = payload.ciphers[1] as Cipher;
  assert.equal(ssh.sshKey.privateKey, 'P1');
  assert.ok(fieldValues(ssh, 'Key (extra)').some(
    (v) => v.includes('ed25519') && v.includes('work')));
});

test('Low Dashlane/Avast: alias seconds and expiry original', () => {
  const dashCsv = parseDashlaneCsv([
    'username,username2,username3,title,password,note,url,category,otpUrl,otpSecret,totp',
    ',,third,Site,pw,,https://a.example,,OTPURL,OTPSECRET,OTPPLAIN',
  ].join('\n'));
  const dashLogin = dashCsv.ciphers[0] as Cipher;
  assert.equal(dashLogin.login.username, 'third');
  assert.equal(dashLogin.login.totp, 'OTPURL');
  assert.deepEqual(fieldValues(dashLogin, 'otpSecret'), ['OTPSECRET']);
  assert.deepEqual(fieldValues(dashLogin, 'totp'), ['OTPPLAIN']);

  const dashJson = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: [{
      title: 'Site', login: 'alice', password: 'pw',
      domain: 'https://a.example', url: 'https://b.example',
      otpSecret: 'S1', otpUrl: 'S2',
    }],
  }));
  const dj = dashJson.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(dj, 'url'), ['https://b.example']);
  assert.deepEqual(fieldValues(dj, 'otpUrl'), ['S2']);

  const avastCsv = parseAvastCsv([
    'name,web,login,password,title,url,username',
    'Site,https://a.example,alice,pw,Other Title,https://b.example,alice2',
  ].join('\n'));
  const ac = avastCsv.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(ac, 'title'), ['Other Title']);
  assert.deepEqual(fieldValues(ac, 'url'), ['https://b.example']);
  assert.deepEqual(fieldValues(ac, 'username'), ['alice2']);

  const avastJson = parseAvastJson(JSON.stringify({
    cards: [{
      custName: 'Card', holderName: 'Alice', cardNumber: '4111111111111111',
      cvv: '123', expirationDate: { month: 13, year: 2030, note: 'x' },
    }],
  }));
  const card = avastJson.ciphers[0] as Cipher;
  assert.equal(card.card.expMonth, null);
  assert.ok(fieldValues(card, 'expirationDate').some((v) => v.includes('"month":13')));
});

test('Low PasswordBoss/Keeper/Enpass: unknown folder/keys and object values', () => {
  const boss = parsePasswordBossJson(JSON.stringify({
    folders: [{ id: 'f1', name: 'Work' }],
    items: [
      { name: 'A', type: 'Login', folder: 'missing-id', identifiers: { username: 'alice', password: 'pw' } },
      { name: 'B', type: 'WeirdType', folder: 'f1', identifiers: { username: 'bob', password: 'pw2' } },
    ],
  }));
  assert.deepEqual(fieldValues(boss.ciphers[0] as Cipher, 'folder'), ['missing-id']);
  assert.equal(boss.skippedRelationshipCount, 1);
  assert.match((boss.unsupportedSections || []).join(), /unknown folder/);
  assert.deepEqual(fieldValues(boss.ciphers[1] as Cipher, 'type'), ['WeirdType']);

  const keeper = parseKeeperJson(JSON.stringify({
    records: [{
      title: 'Site', login: 'alice', password: 'pw', mysteryKey: 'keep',
      custom_fields: { obj: { a: 1 } },
    }],
    extraSection: [{ x: 1 }],
  }));
  const kc = keeper.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(kc, 'mysteryKey'), ['keep']);
  assert.deepEqual(fieldValues(kc, 'obj'), ['{"a":1}']);
  assert.match((keeper.unsupportedSections || []).join(), /Keeper extraSection/);

  const enpass = parseEnpassJson(JSON.stringify({
    items: [{
      title: 'Site', template_type: 'login.default', mystery: 'keep2',
      fields: [
        { type: 'username', label: 'Username', value: 'alice' },
        { type: 'password', label: 'Password', value: 'pw' },
        { type: 'text', label: 'Obj', value: { b: 2 } },
      ],
    }],
    extraTop: 'x',
  }));
  const ec = enpass.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(ec, 'mystery'), ['keep2']);
  assert.deepEqual(fieldValues(ec, 'Obj'), ['{"b":2}']);
  assert.match((enpass.unsupportedSections || []).join(), /Enpass extraTop/);
});

// Minimal DOMParser stand-in (same shape as deep120240-batchC).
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
function installDomParser(): void {
  const decode = (s: string) => s
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  class ShimDOMParser {
    parseFromString(xml: string): XmlElement {
      const root = new XmlElement('#document');
      const stack: XmlElement[] = [root];
      const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<(\/?)([A-Za-z0-9_.-]+)((?:\s+[A-Za-z0-9_.-]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
      let m: RegExpExecArray | null;
      while ((m = tokenRe.exec(xml)) !== null) {
        if (m[1] !== undefined) { stack[stack.length - 1].append(m[1]); continue; }
        if (m[6] !== undefined) { stack[stack.length - 1].append(decode(m[6])); continue; }
        if (m[3] === undefined) continue;
        if (m[2] === '/') { stack.pop(); continue; }
        const attrs: Record<string, string> = {};
        for (const a of (m[4] || '').matchAll(/([A-Za-z0-9_.-]+)="([^"]*)"/g)) attrs[a[1]] = decode(a[2]);
        const el = new XmlElement(m[3], attrs);
        stack[stack.length - 1].append(el);
        if (m[5] !== '/') stack.push(el);
      }
      return root;
    }
  }
  (globalThis as Record<string, unknown>).DOMParser = ShimDOMParser;
}

test('Low KeePass XML: extra top-level counted, CustomData Item + ProtectInMemory, extra Root group', () => {
  installDomParser();
  const payload = parseKeePassXml(`<?xml version="1.0"?>
<KeePassFile><Meta><Generator>KeePass</Generator></Meta>
<ExtraTop>keep-counted</ExtraTop>
<Root><Group><Name>Root</Name>
<Entry>
<String><Key>Title</Key><Value>Site</Value></String>
<CustomData>
<Item><Key>ApiKey</Key><Value ProtectInMemory="True">shh</Value></Item>
<String><Key>Plain</Key><Value>v</Value></String>
</CustomData>
</Entry>
</Group>
<Group><Name>Second</Name>
<Entry><String><Key>Title</Key><Value>Other</Value></String></Entry>
</Group>
<RootExtra>also-counted</RootExtra>
</Root></KeePassFile>`);
  assert.equal(payload.ciphers.length, 2);
  const first = payload.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(first, 'ApiKey'), ['shh']);
  assert.deepEqual(fieldTypes(first, 'ApiKey'), [1]);
  assert.deepEqual(fieldValues(first, 'Plain'), ['v']);
  const labels = (payload.unsupportedSections || []).join('\n');
  assert.match(labels, /top-level element "ExtraTop"/);
  assert.match(labels, /Root element "RootExtra"/);
  assert.ok(payload.folders.some((f) => f.name === 'Second'));
});

test('Low mSecure/Keeper CSV/Proton: name pipe, duplicate slots, empty label, object + fullName', () => {
  const msecure = parseMSecureCsv([
    'My|Card,Credit Card,Unassigned,note,Number|0|4111,Expiry|0|12/2030,x,Security Code|0|111,Security Code|0|222,Name on Card|0|Alice,Name on Card|0|Bob',
  ].join('\n'));
  const card = msecure.ciphers[0] as Cipher;
  assert.equal(card.name, 'My|Card');
  assert.equal(card.card.code, '111');
  assert.deepEqual(fieldValues(card, 'Security Code'), ['222']);
  assert.deepEqual(fieldValues(card, 'Name on Card'), ['Bob']);

  const keeperCsv = parseKeeperCsv('Folder,Site,alice,pw,https://a.example,note,,Label1,Val1,,orphan-value');
  const kc = keeperCsv.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(kc, 'Label1'), ['Val1']);
  assert.deepEqual(fieldValues(kc, 'Keeper custom field'), ['orphan-value']);

  const proton = parseProtonPassJson(JSON.stringify({
    vaults: {
      v1: {
        name: 'V',
        items: [
          {
            data: {
              type: 'login', metadata: { name: 'Site' },
              content: { itemUsername: 'alice', password: 'pw' },
              extraFields: [{ fieldName: 'Obj', type: 'hidden', data: { content: { a: 1 } } }],
            },
          },
          {
            data: {
              type: 'identity', metadata: { name: 'Me' },
              content: { fullName: 'John Middle Smith', firstName: 'John', lastName: 'Smith' },
            },
          },
        ],
      },
    },
  }));
  assert.deepEqual(fieldValues(proton.ciphers[0] as Cipher, 'Obj'), ['{"a":1}']);
  assert.deepEqual(fieldValues(proton.ciphers[1] as Cipher, 'fullName'), ['John Middle Smith']);
});

test('Low export: plaintext JSON uriChecksum, CSV legacy uri + unknown keys', async () => {
  const enc = new Uint8Array(32).fill(7);
  const mac = new Uint8Array(16).fill(9);
  const cipher: any = {
    id: 'item-1', type: 1, folderId: null,
    name: await encryptStr('Site', enc, mac),
    notes: null, favorite: false, reprompt: 0, key: null,
    login: {
      username: await encryptStr('alice', enc, mac),
      password: null, totp: null,
      uri: await encryptStr('https://legacy.example', enc, mac),
      uris: [{
        uri: await encryptStr('https://a.example', enc, mac),
        uriChecksum: await encryptStr('checksum-1', enc, mac),
        match: 1,
      }],
      fido2Credentials: [],
    },
    card: null, identity: null, secureNote: null, fields: [], passwordHistory: [],
  };
  const doc = await buildPlainBitwardenJsonDocument({
    folders: [], ciphers: [cipher],
    userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
  });
  const item = (doc.items as any[])[0];
  assert.equal(item.login.uris[0].uriChecksum, 'checksum-1');
  assert.equal(item.login.uri, 'https://legacy.example');

  const csv = buildBitwardenCsvString({
    folders: [],
    items: [{
      type: 1, name: 'Site', notes: null, favorite: false, reprompt: 0,
      fields: [], mysteryKey: 'keepme',
      login: {
        username: 'alice', password: 'pw', totp: null,
        uri: 'https://legacy.example',
        uris: [{ uri: 'https://a.example', match: 1 }],
        loginMystery: 'keep2',
      },
    }],
  });
  const roundTrip = parseBitwardenCsv(csv);
  const rt = roundTrip.ciphers[0] as Cipher;
  assert.deepEqual(rt.login.uris.map((u: any) => u.uri),
    ['https://a.example', 'https://legacy.example']);
  assert.deepEqual(rt.login.uris.map((u: any) => u.match), [1, null]);
  assert.deepEqual(fieldValues(rt, 'mysteryKey'), ['keepme']);
  assert.deepEqual(fieldValues(rt, 'login.loginMystery'), ['keep2']);
});

test('Low counting: scalar false/0 not counted, processKvp dedupe not charged', () => {
  assert.equal(isCountableImportValue(false), false);
  assert.equal(isCountableImportValue(0), false);
  assert.equal(isCountableImportValue(''), false);
  assert.equal(isCountableImportValue(true), true);
  assert.equal(isCountableImportValue(1), true);
  assert.equal(isCountableImportValue('x'), true);

  const cipher: Record<string, unknown> = { fields: [] };
  assert.equal(processKvp(cipher, 'k', 'v'), true);
  assert.equal(processKvp(cipher, 'k', 'v'), false);
  const preserved = preserveUnknownJsonKeys(cipher, { k: 'v', other: 'w' }, new Set());
  assert.equal(preserved, 1);
});
