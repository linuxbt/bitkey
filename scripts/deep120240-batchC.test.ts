import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { addFolder, ensureImportFolder } from '../webapp/src/lib/import-format-shared';
import {
  parseAvastCsv, parseAviraCsv, parseBitwardenCsv, parseChromeCsv,
  parseFirefoxCsv, parseSafariCsv,
} from '../webapp/src/lib/import-formats-browser';
import {
  parseDashlaneJson, parseKeePassXml, parseLastPassCsv,
} from '../webapp/src/lib/import-formats-csv-misc';
import {
  parseMSecureCsv, parsePasskyJson, parsePassmanJson,
  parsePasswordBossJson, parsePsonoJson, parseZohoVaultCsv,
} from '../webapp/src/lib/import-formats-advanced';
import {
  parseEnpassCsv, parseEnpassJson, parseProtonPassJson,
} from '../webapp/src/lib/import-formats-password-managers';
import {
  parseOnePassword1Pif, parseOnePassword1PuxJson,
} from '../webapp/src/lib/import-formats-onepassword';
import { buildBitwardenCsvString } from '../webapp/src/lib/export-formats';

// deep120240 batch C (import/export Lows): malformed Proton/1Password
// sections counted+named; unmapped CSV columns and unknown JSON keys
// preserved; '(none)'/backslash folder merges counted; oversized-folder
// relationships and same-name folder counts; mSecure/Zoho/Enpass/
// KeePass leftovers; CSV extension-JSON exact name/notes; export
// attachment budget charged only for kept files.

type Cipher = Record<string, any>;
const fieldValues = (cipher: Cipher, name: string): string[] =>
  (cipher.fields || []).filter((f: any) => f.name === name).map((f: any) => f.value);

test('L1 Proton malformed sections skipped, counted and named', () => {
  const doc = parseProtonPassJson('[]');
  assert.equal(doc.ciphers.length, 0);
  assert.equal(doc.skippedCount, 1);
  assert.match((doc.unsupportedSections || []).join(), /Proton Pass document/);

  const vaults = parseProtonPassJson(JSON.stringify({ vaults: [1] }));
  assert.equal(vaults.skippedCount, 1);
  assert.match((vaults.unsupportedSections || []).join(), /vaults \(not an object/);

  const mixed = parseProtonPassJson(JSON.stringify({
    vaults: {
      a: 'nope',
      b: { name: 'V', items: 'nope' },
      c: {
        name: 'W',
        items: [
          42,
          { data: { type: 'alias', metadata: { name: 'X' }, content: {} } },
          {
            data: {
              type: 'login',
              metadata: { name: 'Site' },
              content: { urls: 'https://example.com', itemUsername: 'alice', password: 'pw', customKey: 'keep' },
              extraFields: 'nope',
            },
          },
        ],
      },
    },
    extraSection: [{ x: 1 }],
  }));
  assert.equal(mixed.ciphers.length, 1);
  const site = mixed.ciphers[0] as Cipher;
  assert.equal(site.login.uris[0].uri, 'https://example.com');
  assert.deepEqual(fieldValues(site, 'customKey'), ['keep']);
  const labels = (mixed.unsupportedSections || []).join('\n');
  assert.match(labels, /vault \(not an object/);
  assert.match(labels, /vault items \(not a list/);
  assert.match(labels, /items \(not an object/);
  assert.match(labels, /item type "alias"/);
  assert.match(labels, /extraFields \(not a list/);
  assert.match(labels, /extraSection/);
  assert.ok((mixed.skippedCount || 0) >= 4);
});

test('L1 1Password malformed sections skipped, counted and named', () => {
  const doc = parseOnePassword1PuxJson('"nope"');
  assert.equal(doc.skippedCount, 1);
  assert.match((doc.unsupportedSections || []).join(), /1Password document/);

  const mixed = parseOnePassword1PuxJson(JSON.stringify({
    accounts: [
      7,
      { vaults: 'nope' },
      {
        vaults: [
          'nope',
          { attrs: { name: 'V' }, items: 'nope' },
          {
            attrs: { name: 'W' },
            items: [
              9,
              {
                categoryUuid: '001',
                overview: { title: 'Site', urls: 'nope', tags: 'nope' },
                details: {
                  loginFields: [5, { designation: 'username', value: 'alice' }],
                  sections: [6, { title: 'S', fields: 'nope' }],
                  passwordHistory: [8],
                },
              },
            ],
          },
        ],
      },
    ],
  }));
  assert.equal(mixed.ciphers.length, 1);
  assert.equal((mixed.ciphers[0] as Cipher).login.username, 'alice');
  const labels = (mixed.unsupportedSections || []).join('\n');
  for (const re of [/accounts \(not an object/, /vaults \(not a list/,
    /vault \(not an object/, /vault items \(not a list/,
    /items \(not an object/, /overview URLs \(not a list/,
    /login fields \(not an object/, /sections \(not an object/,
    /section fields \(not a list/, /password history \(not an object/]) {
    assert.match(labels, re);
  }

  const pif = parseOnePassword1Pif([
    JSON.stringify({
      title: 'Site', typeName: 'webforms.WebForm',
      details: { fields: 'nope', sections: [3], passwordHistory: 'nope' },
    }),
  ].join('\n'));
  assert.equal(pif.ciphers.length, 1);
  assert.match((pif.unsupportedSections || []).join('\n'), /details fields \(not a list/);
  assert.match((pif.unsupportedSections || []).join('\n'), /sections \(not an object/);
});

test('L2 browser/Avira/Avast/LastPass unmapped columns preserved', () => {
  const chrome = parseChromeCsv(
    'name,url,username,password,note,extraCol\nSite,https://example.com,alice,pw,n,keep');
  assert.deepEqual(fieldValues(chrome.ciphers[0] as Cipher, 'extraCol'), ['keep']);

  const firefox = parseFirefoxCsv(
    'url,username,password,httpRealm,custom\nhttps://example.com,alice,pw,realm,keep');
  assert.deepEqual(fieldValues(firefox.ciphers[0] as Cipher, 'httpRealm'), ['realm']);
  assert.deepEqual(fieldValues(firefox.ciphers[0] as Cipher, 'custom'), ['keep']);

  const safari = parseSafariCsv(
    'Title,URL,Username,Password,Notes,OTPAuth,custom\nSite,https://example.com,alice,pw,,,keep');
  assert.deepEqual(fieldValues(safari.ciphers[0] as Cipher, 'custom'), ['keep']);

  const avira = parseAviraCsv(
    'name,website,username,secondary_username,password,custom\nSite,example.com,alice,,pw,keep');
  assert.deepEqual(fieldValues(avira.ciphers[0] as Cipher, 'custom'), ['keep']);

  const avast = parseAvastCsv(
    'name,web,login,password,custom\nSite,example.com,alice,pw,keep');
  assert.deepEqual(fieldValues(avast.ciphers[0] as Cipher, 'custom'), ['keep']);

  const lastpass = parseLastPassCsv([
    'url,username,password,extra,name,grouping,fav,totp,custom',
    'https://example.com,alice,pw,,Site,,0,,keep',
    'http://sn,,,note body,Note,,0,,keep2',
  ].join('\n'));
  assert.deepEqual(fieldValues(lastpass.ciphers[0] as Cipher, 'custom'), ['keep']);
  assert.deepEqual(fieldValues(lastpass.ciphers[1] as Cipher, 'custom'), ['keep2']);
});

test('L2 JSON unknown keys preserved (Dashlane/Passman/Passky/Psono/PasswordBoss)', () => {
  const dashlane = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: [{ title: 'Site', login: 'alice', password: 'pw', domain: 'example.com', customKey: 'keep', id: 'x1' }],
  }));
  assert.deepEqual(fieldValues(dashlane.ciphers[0] as Cipher, 'customKey'), ['keep']);
  assert.deepEqual(fieldValues(dashlane.ciphers[0] as Cipher, 'id'), []);

  const passman = parsePassmanJson(JSON.stringify([
    { label: 'Site', username: 'alice', password: 'pw', url: 'example.com', otp: { secret: 'S', algo: 'SHA1' }, customKey: 'keep' },
  ]));
  assert.deepEqual(fieldValues(passman.ciphers[0] as Cipher, 'customKey'), ['keep']);
  assert.deepEqual(fieldValues(passman.ciphers[0] as Cipher, 'otp.algo'), ['SHA1']);

  const passky = parsePasskyJson(JSON.stringify({
    passwords: [{ website: 'example.com', username: 'alice', password: 'pw', message: '', customKey: 'keep' }],
    otherSection: [{ x: 1 }],
  }));
  assert.deepEqual(fieldValues(passky.ciphers[0] as Cipher, 'customKey'), ['keep']);
  assert.match((passky.unsupportedSections || []).join(), /Passky otherSection/);

  const psono = parsePsonoJson(JSON.stringify({
    items: [{
      type: 'website_password', website_password_title: 'Site',
      website_password_username: 'alice', website_password_password: 'pw',
      website_password_url: 'example.com', customKey: 'keep',
    }],
    folders: [{ name: 'F', items: [], customFolderKey: 'x' }],
    otherSection: [{ x: 1 }],
  }));
  assert.deepEqual(fieldValues(psono.ciphers[0] as Cipher, 'customKey'), ['keep']);
  assert.match((psono.unsupportedSections || []).join('\n'), /Psono otherSection/);
  assert.match((psono.unsupportedSections || []).join('\n'), /folder field "customFolderKey"/);

  const boss = parsePasswordBossJson(JSON.stringify({
    folders: [],
    items: [{
      name: 'Site', type: 'Login', customKey: 'keep',
      identifiers: { username: 'alice', password: 'pw', customIdKey: 'keep2' },
    }],
    otherSection: [{ x: 1 }],
  }));
  assert.deepEqual(fieldValues(boss.ciphers[0] as Cipher, 'customKey'), ['keep']);
  assert.deepEqual(fieldValues(boss.ciphers[0] as Cipher, 'customIdKey'), ['keep2']);
  assert.match((boss.unsupportedSections || []).join(), /PasswordBoss otherSection/);
});

test('L3 (none) folder counted; backslash collision merge counted once', () => {
  const result: any = { ciphers: [{}, {}, {}, {}], folders: [], folderRelationships: [] };
  addFolder(result, '(none)', 0);
  addFolder(result, 'a\\b', 1);
  addFolder(result, 'a/b', 2);
  addFolder(result, 'a/b', 3);
  ensureImportFolder(result, '(none)');
  assert.equal(result.skippedRelationshipCount, 2); // 1 item + 1 declaration
  assert.equal(result.additionalGroupingCount, 1);
  assert.deepEqual(result.folders, [{ name: 'a/b' }]);
  assert.equal(result.folderRelationships.length, 3);
  assert.match((result.unsupportedSections || []).join(), /backslash\/slash/);
});

test('L6 mSecure extra columns, Zoho no-colon lines, Enpass type', () => {
  const msecure = parseMSecureCsv([
    'Site,Login,Folder,note text,URL|0|https://example.com,Username|0|alice,Password|0|pw,Custom|0|keep,barevalue',
  ].join('\n'));
  const login = msecure.ciphers[0] as Cipher;
  assert.equal(login.login.username, 'alice');
  assert.deepEqual(fieldValues(login, 'Custom'), ['keep']);
  assert.deepEqual(fieldValues(login, 'column 9'), ['barevalue']);

  const zoho = parseZohoVaultCsv([
    'Password Name,SecretData,CustomData',
    'Site,"username: alice\npassword: pw\norphan line","note without colon"',
  ].join('\n'));
  const z = zoho.ciphers[0] as Cipher;
  assert.equal(z.login.username, 'alice');
  assert.deepEqual(fieldValues(z, 'SecretData line'), ['orphan line']);
  assert.deepEqual(fieldValues(z, 'CustomData line'), ['note without colon']);
  assert.ok((zoho.unsupportedSectionCount || 0) >= 2);

  const enpassCsv = parseEnpassCsv([
    'Card,cardholder,Alice,number,4111111111111111,expiry date,12/2030,type,Visa,note',
  ].join('\n'));
  assert.equal((enpassCsv.ciphers[0] as Cipher).type, 3);
  assert.deepEqual(fieldValues(enpassCsv.ciphers[0] as Cipher, 'type'), ['Visa']);

  const enpassJson = parseEnpassJson(JSON.stringify({
    folders: [],
    items: [
      {
        title: 'Card', template_type: 'creditcard.default',
        fields: [
          { type: 'ccType', label: 'Type', value: 'Mastercard' },
          { type: 'ccNumber', label: 'Number', value: '4111111111111111' },
        ],
      },
      {
        title: 'Odd', template_type: 'computer.default',
        fields: [{ type: 'text', label: 'Host', value: 'box' }],
      },
    ],
  }));
  assert.deepEqual(fieldValues(enpassJson.ciphers[0] as Cipher, 'Type'), ['Mastercard']);
  assert.deepEqual(fieldValues(enpassJson.ciphers[1] as Cipher, 'template_type'), ['computer.default']);
  assert.match((enpassJson.unsupportedSections || []).join(), /Enpass template type/);
});

// Minimal DOMParser stand-in (same shape as deep37440-batch5).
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

test('L6 KeePass group CustomData and expiry counted/preserved', () => {
  installDomParser();
  const payload = parseKeePassXml(`<?xml version="1.0"?>
<KeePassFile><Meta><RecycleBinUUID>bin</RecycleBinUUID></Meta><Root><Group>
<Name>Root</Name>
<CustomData><String><Key>GroupKey</Key><Value>gv</Value></String></CustomData>
<Group><Name>Sub</Name>
<Times><Expires>True</Expires><ExpiryTime>2030-01-01T00:00:00Z</ExpiryTime></Times>
<CustomData><String><Key>SubKey</Key><Value>sv</Value></String></CustomData>
<Entry>
<String><Key>Title</Key><Value>Site</Value></String>
<String><Key>UserName</Key><Value>alice</Value></String>
<Times><Expires>True</Expires><ExpiryTime>2031-02-03T00:00:00Z</ExpiryTime></Times>
</Entry>
</Group>
</Group></Root></KeePassFile>`);
  assert.equal(payload.ciphers.length, 1);
  assert.deepEqual(
    fieldValues(payload.ciphers[0] as Cipher, 'ExpiryTime'),
    ['2031-02-03T00:00:00Z']);
  const labels = (payload.unsupportedSections || []).join('\n');
  assert.match(labels, /group CustomData/);
  assert.match(labels, /group expiry/);
  assert.match(labels, /entry expiry/);
  // 2 group CustomData values + group expiry + entry expiry.
  assert.equal(payload.unsupportedSectionCount, 4);
});

test('L7 CSV extension JSON carries exact name/notes, old files fall back', () => {
  const csv = buildBitwardenCsvString({
    folders: [],
    items: [{
      type: 1, name: '=formula name', notes: '  padded notes  ',
      favorite: false, reprompt: 0, fields: [],
      login: { username: 'alice', password: 'pw', totp: null, uris: [] },
    }, {
      type: 2, name: '  spaced  ', notes: '=note',
      favorite: false, reprompt: 0, fields: [], secureNote: { type: 0 },
    }],
  });
  const payload = parseBitwardenCsv(csv);
  assert.equal(payload.ciphers[0].name, '=formula name');
  assert.equal(payload.ciphers[0].notes, '  padded notes  ');
  assert.equal(payload.ciphers[1].name, '  spaced  ');
  assert.equal(payload.ciphers[1].notes, '=note');

  // Older export shape: extension JSON without name/notes keys.
  const legacy = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,archived_date,deleted_date,nodewarden_type,nodewarden_data_json',
    ',0,login,Legacy,old notes,,0,,alice,pw,,,,1,"{""v"":1,""fields"":[]}"',
  ].join('\n');
  const old = parseBitwardenCsv(legacy);
  assert.equal(old.ciphers[0].name, 'Legacy');
  assert.equal(old.ciphers[0].notes, 'old notes');
});

test('L4/L5/L8 wiring: distinct-name count, discarded relationships, budget', () => {
  const importPage = readFileSync(
    new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  // L5: oversized-folder relationships counted into the summary count.
  assert.match(importPage, /discardedRelationships/);
  assert.match(importPage, /skippedRelationshipCount:\s*\n?\s*\(working\.skippedRelationshipCount \|\| 0\) \+ discardedRelationships/);
  // L4: plaintext route counts distinct folder names.
  assert.match(importPage, /plaintextDraftConversion\s*\n?\s*\? distinctFolderNames\.size/);

  const actions = readFileSync(
    new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  // L8: budget charged after the oversized skip, not before decrypt.
  const oversizedAt = actions.indexOf('skippedOversizedAttachments += 1;\n                continue;');
  const chargeAt = actions.indexOf('totalAttachmentBytes += encryptedBytes.length;');
  assert.ok(oversizedAt > 0 && chargeAt > oversizedAt);
  assert.equal(actions.split('totalAttachmentBytes += encryptedBytes.length;').length - 1, 1);
});
