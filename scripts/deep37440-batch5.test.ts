import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseAscendoCsv,
  parseBlackberryCsv,
  parseButtercupCsv,
  parseDashlaneJson,
  parseEncryptrCsv,
  parseKeePassXml,
} from '../webapp/src/lib/import-formats-csv-misc';
import {
  parseMSecureCsv,
  parseMykiCsv,
  parseNordpassCsv,
  parsePassmanJson,
  parsePsonoJson,
} from '../webapp/src/lib/import-formats-advanced';
import {
  parseOnePassword1Pif,
  parseOnePassword1PuxJson,
  parseOnePasswordCsv,
} from '../webapp/src/lib/import-formats-onepassword';
import {
  parseEnpassCsv,
  parseKeeperJson,
} from '../webapp/src/lib/import-formats-password-managers';

// deep37440 batch 5 (third-party import fidelity / counting).
// Proton Pass identity address mapping is list-only this round (no
// sample export to verify against) and deliberately not asserted.

type Cipher = Record<string, any>;
const fieldsOf = (cipher: Cipher): Array<Record<string, any>> =>
  (cipher.fields || []) as Array<Record<string, any>>;
const fieldValues = (cipher: Cipher, name: string): unknown[] =>
  fieldsOf(cipher).filter((f) => f.name === name).map((f) => f.value);
const urisOf = (cipher: Cipher): unknown[] =>
  ((cipher.login?.uris || []) as Array<Record<string, any>>).map((u) => u.uri);

test('Ascendo/Enpass odd column rows keep their field pairs and are counted', () => {
  const ascendo = parseAscendoCsv([
    'Site A,username,alice,password,s3cret,note text',
    'Site B,username,bob,password,hunter2',
  ].join('\n'));
  assert.equal(ascendo.ciphers.length, 2);
  assert.equal((ascendo.ciphers[0] as Cipher).login.username, 'alice');
  assert.equal((ascendo.ciphers[0] as Cipher).notes, 'note text');
  assert.equal((ascendo.ciphers[1] as Cipher).login.username, 'bob');
  assert.equal((ascendo.ciphers[1] as Cipher).login.password, 'hunter2');
  assert.equal(ascendo.unsupportedSectionCount, 1);

  const enpass = parseEnpassCsv([
    'Site A,username,alice,password,s3cret,note text',
    'Site B,username,bob,password,hunter2',
  ].join('\n'));
  assert.equal(enpass.ciphers.length, 2);
  assert.equal((enpass.ciphers[1] as Cipher).login.username, 'bob');
  assert.equal((enpass.ciphers[1] as Cipher).login.password, 'hunter2');
  assert.equal(enpass.unsupportedSectionCount, 1);
});

test('BlackBerry grouping=list rows are counted as skipped', () => {
  const payload = parseBlackberryCsv([
    'name,username,password,url,grouping,fav,extra',
    'My List,,,,list,0,',
    'Site,alice,s3cret,https://example.com,login,0,',
  ].join('\n'));
  assert.equal(payload.ciphers.length, 1);
  assert.equal(payload.skippedCount, 1);
});

test('Buttercup !type maps note/card/identity, unknown type preserved + counted', () => {
  const header = ['!group_id', '!group_name', '!type', 'title', 'username', 'password', 'url', 'note', 'cardnumber', 'expiry', 'cvc', 'firstname', 'lastname', 'email', 'pin'];
  const row = (values: Record<string, string>) => header.map((h) => values[h] || '').join(',');
  const payload = parseButtercupCsv([
    header.join(','),
    row({ '!group_id': '1', '!group_name': 'Grp', '!type': 'login', title: 'Site', username: 'alice', password: 's3cret', url: 'https://example.com' }),
    row({ '!group_id': '1', '!group_name': 'Grp', '!type': 'note', title: 'Memo', username: 'alice', password: 's3cret', url: 'https://example.com', note: 'body text' }),
    row({ '!group_id': '1', '!group_name': 'Grp', '!type': 'credit_card', title: 'Card', cardnumber: '4111111111111111', expiry: '12/2030', cvc: '123', pin: '9876' }),
    row({ '!group_id': '1', '!group_name': 'Grp', '!type': 'identity', title: 'Me', username: 'alice', firstname: 'Alice', lastname: 'Example', email: 'alice@example.com' }),
    row({ '!group_id': '1', '!group_name': 'Grp', '!type': 'ssh_key', title: 'Key', username: 'alice', password: 's3cret' }),
  ].join('\n'));
  const [login, note, card, identity, unknown] = payload.ciphers as Cipher[];
  assert.equal(login.type, 1);
  assert.equal(login.login.username, 'alice');
  assert.equal(note.type, 2);
  assert.equal(note.notes, 'body text');
  assert.deepEqual(fieldValues(note, 'username'), ['alice']);
  assert.deepEqual(fieldValues(note, 'password'), ['s3cret']);
  assert.equal(card.type, 3);
  assert.equal(card.card.number, '4111111111111111');
  assert.equal(card.card.expMonth, '12');
  assert.equal(card.card.expYear, '2030');
  assert.equal(card.card.code, '123');
  assert.deepEqual(fieldValues(card, 'pin'), ['9876']);
  assert.equal(identity.type, 4);
  assert.equal(identity.identity.firstName, 'Alice');
  assert.equal(identity.identity.lastName, 'Example');
  assert.equal(identity.identity.email, 'alice@example.com');
  assert.deepEqual(fieldValues(unknown, '!type'), ['ssh_key']);
  assert.equal(payload.unsupportedSectionCount, 1);
});

test('Encryptr unknown type keeps login fields and is counted', () => {
  const payload = parseEncryptrCsv([
    'Label,Entry Type,Username,Password,Site URL,Notes,Text,Name on card,Card Number,Expiry,CVV',
    'Site,Password,alice,s3cret,https://example.com,,,,,,',
    'Odd,General,bob,hunter2,https://example.org,note,,,,,',
    'Card,Credit Card,carol,pw,https://example.net,,,Carol,4111111111111111,12/30,123',
  ].join('\n'));
  const [login, odd, card] = payload.ciphers as Cipher[];
  assert.equal(login.type, 1);
  assert.equal(odd.type, 1);
  assert.equal(odd.login.username, 'bob');
  assert.equal(odd.login.password, 'hunter2');
  assert.deepEqual(urisOf(odd), ['https://example.org']);
  assert.deepEqual(fieldValues(odd, 'Entry Type'), ['General']);
  assert.equal(card.type, 3);
  assert.equal(card.card.number, '4111111111111111');
  assert.deepEqual(fieldValues(card, 'Username'), ['carol']);
  assert.deepEqual(fieldValues(card, 'Password'), ['pw']);
  assert.equal(payload.unsupportedSectionCount, 1);
});

test('Dashlane non-array sections are counted, array sections still import', () => {
  const payload = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: { title: 'not a list' },
    SECURENOTE: 'garbage',
    CREDITCARD: [{ number: '4111' }],
    version: '1',
  }));
  assert.equal(payload.ciphers.length, 0);
  assert.equal(payload.skippedCount, 1);
  assert.equal(payload.unsupportedSectionCount, 3);
  assert.deepEqual(
    [...(payload.unsupportedSections || [])].sort(),
    ['AUTHENTIFIANT (not a list; entries not imported)', 'CREDITCARD', 'SECURENOTE'],
  );

  const ok = parseDashlaneJson(JSON.stringify({
    AUTHENTIFIANT: [{ title: 'Site', login: 'alice', password: 's3cret', domain: 'example.com' }],
  }));
  assert.equal(ok.ciphers.length, 1);
  assert.equal(ok.skippedCount, undefined);
});

// Minimal DOMParser stand-in: the KeePass parser only needs element
// trees with tagName/parentNode/textContent/getAttribute and the
// querySelector(All) shapes used in import-formats-csv-misc.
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
  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }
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

test('KeePass XML duplicate standard fields preserved, Tags/CustomData/AutoType/Binaries counted', () => {
  installDomParser();
  const payload = parseKeePassXml(`<?xml version="1.0"?>
<KeePassFile><Meta><RecycleBinUUID>bin-uuid</RecycleBinUUID></Meta>
<Root><Group><UUID>root-uuid</UUID><Name>Root</Name>
<Entry><UUID>e1</UUID>
<String><Key>Title</Key><Value>Site</Value></String>
<String><Key>Title</Key><Value>Site Alt</Value></String>
<String><Key>UserName</Key><Value>alice</Value></String>
<String><Key>UserName</Key><Value>alice2</Value></String>
<String><Key>Password</Key><Value ProtectInMemory="True">s3cret</Value></String>
<String><Key>URL</Key><Value>https://example.com</Value></String>
<String><Key>URL</Key><Value>https://example.org</Value></String>
<String><Key>otp</Key><Value>key=JBSWY3DPEHPK3PXP</Value></String>
<String><Key>otp</Key><Value>key=JBSWY3DPEHPK3PXQ</Value></String>
<Tags>work; important</Tags>
<CustomData><String><Key>Env</Key><Value>prod</Value></String></CustomData>
<AutoType><Enabled>True</Enabled></AutoType>
<Binaries><Binary><Key>file.txt</Key><Value>QUJD</Value></Binary></Binaries>
</Entry>
</Group></Root></KeePassFile>`);
  assert.equal(payload.ciphers.length, 1);
  const cipher = payload.ciphers[0] as Cipher;
  assert.equal(cipher.name, 'Site');
  assert.equal(cipher.login.username, 'alice');
  assert.equal(cipher.login.password, 's3cret');
  assert.deepEqual(urisOf(cipher), ['https://example.com']);
  assert.equal(cipher.login.totp, 'JBSWY3DPEHPK3PXP');
  assert.deepEqual(fieldValues(cipher, 'Title'), ['Site Alt']);
  assert.deepEqual(fieldValues(cipher, 'UserName'), ['alice2']);
  assert.deepEqual(fieldValues(cipher, 'URL'), ['https://example.org']);
  assert.deepEqual(fieldValues(cipher, 'otp'), ['key=JBSWY3DPEHPK3PXQ']);
  assert.deepEqual(fieldValues(cipher, 'Tags'), ['work; important']);
  assert.deepEqual(fieldValues(cipher, 'Env'), ['prod']);
  // Tags + CustomData + AutoType + 1 binary.
  assert.equal(payload.unsupportedSectionCount, 4);
});

test('mSecure unknown type fields are structured custom fields, counted', () => {
  const payload = parseMSecureCsv([
    'Bank,Bank Account,Finance,Account Number|0|123456,Password|1|s3cret,plain note line',
    'Memo,Secure Note,Unassigned,hello world',
  ].join('\n'));
  const [bank, memo] = payload.ciphers as Cipher[];
  assert.equal(bank.type, 2);
  assert.equal(bank.name, 'Bank Account: Bank');
  assert.deepEqual(fieldValues(bank, 'Account Number'), ['123456']);
  assert.deepEqual(fieldValues(bank, 'Password'), ['s3cret']);
  assert.equal(fieldsOf(bank).find((f) => f.name === 'Password')?.type, 1);
  assert.equal(bank.notes, 'plain note line');
  assert.equal(memo.notes, 'hello world');
  assert.equal(payload.unsupportedSectionCount, 1);
});

test('Myki type is decided per row from values, not from the header', () => {
  const payload = parseMykiCsv([
    'nickname,additionalInfo,url,username,password,twofaSecret,cardNumber,cardName,cvv,content,firstName,lastName,email',
    'Site,,https://example.com,alice,s3cret,,,,,,,',
    'Card,,,,,,4111111111111111,Alice,123,,,,',
    'Memo,,,,,,,,,note body,,,',
    'Person,,,,,,,,,,Alice,Example,alice@example.com',
    'Empty,just info,,,,,,,,,,,',
  ].join('\n'));
  const [login, card, memo, person, empty] = payload.ciphers as Cipher[];
  assert.equal(login.type, 1);
  assert.equal(login.login.username, 'alice');
  assert.equal(card.type, 3);
  assert.equal(card.card.number, '4111111111111111');
  assert.equal(memo.type, 2);
  assert.equal(memo.notes, 'note body');
  assert.equal(person.type, 4);
  assert.equal(person.identity.firstName, 'Alice');
  assert.equal(empty.type, 2);
  assert.equal(empty.notes, 'just info');
});

test('NordPass additional_urls parsed in all shapes and deduped', () => {
  const header = 'name,url,additional_urls,username,password,note,type,folder,custom_fields';
  const payload = parseNordpassCsv([
    header,
    'A,https://example.com,"[""https://example.com"",""https://example.org"",""https://example.org""]",alice,s3cret,,password,,',
    'B,https://example.com,"[{""url"":""https://example.net""}]",bob,hunter2,,password,,',
    'C,https://example.com,"https://example.io; https://example.com",carol,pw,,password,,',
  ].join('\n'));
  const [a, b, c] = payload.ciphers as Cipher[];
  assert.deepEqual(urisOf(a), ['https://example.com', 'https://example.org']);
  assert.deepEqual(urisOf(b), ['https://example.com', 'https://example.net']);
  assert.deepEqual(urisOf(c), ['https://example.com', 'https://example.io']);
});

test('Passman non-text/password custom fields preserved and counted', () => {
  const payload = parsePassmanJson(JSON.stringify([{
    label: 'Site', username: 'alice', password: 's3cret', url: 'https://example.com',
    custom_fields: [
      { label: 'Recovery email', field_type: 'email', value: 'alice@example.org' },
      { label: 'Expires', field_type: 'date', value: '2030-01-01' },
      { label: 'Plain', field_type: 'text', value: 'kept' },
      { label: 'Secret', field_type: 'password', value: 'hidden-value' },
    ],
  }]));
  const cipher = payload.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(cipher, 'Recovery email'), ['alice@example.org']);
  assert.deepEqual(fieldValues(cipher, 'Expires'), ['2030-01-01']);
  assert.deepEqual(fieldValues(cipher, 'Plain'), ['kept']);
  assert.deepEqual(fieldValues(cipher, 'Secret'), ['hidden-value']);
  assert.equal(payload.unsupportedSectionCount, 2);
});

test('Psono environment_variables variables preserved as hidden fields', () => {
  const payload = parsePsonoJson(JSON.stringify({
    items: [
      {
        type: 'environment_variables',
        environment_variables_title: 'Prod env',
        environment_variables_notes: 'deploy',
        environment_variables_variables: [
          { key: 'API_KEY', value: 'key-value' },
          { key: 'REGION', value: 'eu' },
        ],
      },
      {
        type: 'environment_variables',
        environment_variables_title: 'Map env',
        environment_variables_variables: { TOKEN: 'token-value' },
      },
    ],
    folders: [],
  }));
  const [list, map] = payload.ciphers as Cipher[];
  assert.equal(list.type, 2);
  assert.deepEqual(fieldValues(list, 'API_KEY'), ['key-value']);
  assert.equal(fieldsOf(list).find((f) => f.name === 'API_KEY')?.type, 1);
  assert.deepEqual(fieldValues(list, 'REGION'), ['eu']);
  assert.deepEqual(fieldValues(map, 'TOKEN'), ['token-value']);
});

test('1Password CSV section columns land in custom fields', () => {
  const payload = parseOnePasswordCsv([
    'title,type,username,password,section: Recovery,section: PIN',
    'Site,login,alice,s3cret,recovery-code,1234',
  ].join('\n'), true);
  const cipher = payload.ciphers[0] as Cipher;
  assert.equal(cipher.login.username, 'alice');
  assert.deepEqual(fieldValues(cipher, 'section: Recovery'), ['recovery-code']);
  assert.deepEqual(fieldValues(cipher, 'section: PIN'), ['1234']);
});

test('1pif non-JSON lines counted (separators are not), non-login URLs preserved', () => {
  const item = (extra: Record<string, unknown>) => JSON.stringify({
    title: 'Item', typeName: 'webforms.WebForm',
    location: 'https://example.com',
    details: { fields: [{ designation: 'username', value: 'alice' }, { designation: 'password', value: 's3cret' }] },
    ...extra,
  });
  const card = JSON.stringify({
    title: 'Card', typeName: 'wallet.financial.CreditCard',
    location: 'https://example.org',
    URLs: [{ url: 'https://example.net' }],
    details: { sections: [{ fields: [{ n: 'ccnum', t: 'number', v: '4111111111111111' }] }] },
  });
  const payload = parseOnePassword1Pif([
    item({}),
    '***56425579-0000-4000-8000-000000000000***',
    'this is not json',
    card,
  ].join('\n'));
  assert.equal(payload.ciphers.length, 2);
  assert.equal(payload.skippedCount, 1);
  const cardCipher = payload.ciphers[1] as Cipher;
  assert.deepEqual(fieldValues(cardCipher, 'URL'), ['https://example.org', 'https://example.net']);
  assert.equal(payload.unsupportedSectionCount, 2);
});

test('1pux ssh top-level publicKey and identity address2 are mapped', () => {
  const payload = parseOnePassword1PuxJson(JSON.stringify({
    accounts: [{
      vaults: [{
        attrs: { name: 'Private' },
        items: [
          {
            categoryUuid: '114',
            overview: { title: 'Key' },
            details: {
              sections: [{
                title: '',
                fields: [{
                  id: 'private_key', title: 'private key',
                  value: { sshKey: { privateKey: 'PRIVATE', publicKey: 'PUBLIC', fingerprint: 'FP' } },
                }],
              }],
            },
          },
          {
            categoryUuid: '004',
            overview: { title: 'Me' },
            details: {
              sections: [{
                title: '',
                fields: [
                  { id: 'firstName', title: 'first name', value: { string: 'Alice' } },
                  {
                    id: 'address', title: 'address',
                    value: { address: { street: '1 Main St\nApt 4', city: 'Town', zip: '12345', country: 'us' } },
                  },
                ],
              }],
            },
          },
        ],
      }],
    }],
  }));
  const [ssh, identity] = payload.ciphers as Cipher[];
  assert.equal(ssh.type, 5);
  assert.equal(ssh.sshKey.privateKey, 'PRIVATE');
  assert.equal(ssh.sshKey.publicKey, 'PUBLIC');
  assert.equal(ssh.sshKey.keyFingerprint, 'FP');
  assert.equal(identity.identity.address1, '1 Main St');
  assert.equal(identity.identity.address2, 'Apt 4');
  assert.equal(identity.identity.city, 'Town');
});

test('Keeper typed records restore type and native fields; legacy still works', () => {
  const payload = parseKeeperJson(JSON.stringify({
    records: [
      {
        title: 'Site', type: 'login',
        fields: [
          { type: 'login', label: '', value: ['alice'] },
          { type: 'password', label: '', value: ['s3cret'] },
          { type: 'url', label: '', value: ['https://example.com', 'https://example.org'] },
          { type: 'oneTimeCode', label: '', value: ['JBSWY3DPEHPK3PXP'] },
        ],
        custom: [{ type: 'text', label: 'Recovery', value: ['code'] }],
      },
      {
        title: 'Card', type: 'bankCard',
        fields: [
          { type: 'name', label: '', value: [{ first: 'Alice', last: 'Example' }] },
          { type: 'cardNumber', label: '', value: ['4111111111111111'] },
          { type: 'cardExpirationDate', label: '', value: ['12/2030'] },
          { type: 'cardSecurityCode', label: '', value: ['123'] },
        ],
      },
      {
        title: 'Home', type: 'address',
        fields: [
          { type: 'name', label: '', value: [{ first: 'Alice', middle: 'B', last: 'Example' }] },
          { type: 'address', label: '', value: [{ street1: '1 Main St', street2: 'Apt 4', city: 'Town', zip: '12345', country: 'us' }] },
          { type: 'email', label: '', value: ['alice@example.com'] },
        ],
      },
      { title: 'Legacy', login: 'bob', password: 'hunter2', login_url: 'https://example.net' },
    ],
  }));
  const [login, card, identity, legacy] = payload.ciphers as Cipher[];
  assert.equal(login.type, 1);
  assert.equal(login.login.username, 'alice');
  assert.equal(login.login.password, 's3cret');
  assert.deepEqual(urisOf(login), ['https://example.com', 'https://example.org']);
  assert.equal(login.login.totp, 'JBSWY3DPEHPK3PXP');
  assert.deepEqual(fieldValues(login, 'Recovery'), ['code']);
  assert.equal(card.type, 3);
  assert.equal(card.card.cardholderName, 'Alice Example');
  assert.equal(card.card.number, '4111111111111111');
  assert.equal(card.card.expMonth, '12');
  assert.equal(card.card.expYear, '2030');
  assert.equal(card.card.code, '123');
  assert.equal(identity.type, 4);
  assert.equal(identity.identity.firstName, 'Alice');
  assert.equal(identity.identity.address1, '1 Main St');
  assert.equal(identity.identity.address2, 'Apt 4');
  assert.equal(identity.identity.email, 'alice@example.com');
  assert.equal(legacy.login.username, 'bob');
  assert.deepEqual(urisOf(legacy), ['https://example.net']);
});
