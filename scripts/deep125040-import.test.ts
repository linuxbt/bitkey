import assert from 'node:assert/strict';
import test from 'node:test';
import {
  extractTotpValue, isCountableImportValue, normalizeUri,
  preserveUnknownJsonKeys, processKvp, txt,
} from '../webapp/src/lib/import-format-shared';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import {
  parsePassmanJson, parsePasswordBossJson, parsePsonoJson,
} from '../webapp/src/lib/import-formats-advanced';
import {
  parseFirefoxCsv, parseSafariCsv,
} from '../webapp/src/lib/import-formats-browser';
import { parseOnePassword1PuxJson } from '../webapp/src/lib/import-formats-onepassword';
import { parseKeeperJson } from '../webapp/src/lib/import-formats-password-managers';

// deep125040 batch D (import formats): deep-nesting stack safety,
// Bitwarden numeric-epoch dates, alias-shadow preservation,
// non-object entry counting, host:port / non-string URLs, and
// processKvp secret upgrade on dedupe.

type Cipher = Record<string, any>;
const fieldValues = (cipher: Cipher, name: string): string[] =>
  (cipher.fields || []).filter((f: any) => f.name === name).map((f: any) => f.value);
const fieldTypes = (cipher: Cipher, name: string): number[] =>
  (cipher.fields || []).filter((f: any) => f.name === name).map((f: any) => f.type);
const allFieldValues = (cipher: Cipher): string[] =>
  (cipher.fields || []).map((f: any) => String(f.value));

test('D1 deep nesting: Psono folder cap, iterative extract/countable, preserveUnknown counts', () => {
  // Psono folders nested past 100 levels refuse like KeePass XML.
  let folder: any = { name: 'leaf', items: [] };
  for (let i = 0; i < 150; i++) folder = { name: `f${i}`, folders: [folder] };
  assert.throws(
    () => parsePsonoJson(JSON.stringify({ folders: [folder] })),
    /nested too deeply \(over 100 levels\)/);

  // A normal shallow Psono tree still imports.
  const shallow = parsePsonoJson(JSON.stringify({
    folders: [{ name: 'A', folders: [{ name: 'B', items: [
      { type: 'note', note_title: 'N', note_notes: 'x' }] }] }],
  }));
  assert.equal(shallow.ciphers.length, 1);

  // extractTotpValue / isCountableImportValue survive 20k nesting.
  let nested: any = 'JBSWY3DPEHPK3PXP';
  for (let i = 0; i < 20000; i++) nested = [nested];
  assert.equal(extractTotpValue(nested), 'JBSWY3DPEHPK3PXP');
  let nestedObj: any = { secret: 'S3CR3T' };
  for (let i = 0; i < 20000; i++) nestedObj = { totp: nestedObj };
  assert.equal(extractTotpValue(nestedObj), 'S3CR3T');
  let deepEmpty: any = false;
  for (let i = 0; i < 20000; i++) deepEmpty = [deepEmpty];
  assert.equal(isCountableImportValue(deepEmpty), false);
  let deepFull: any = 'x';
  for (let i = 0; i < 20000; i++) deepFull = [deepFull];
  assert.equal(isCountableImportValue(deepFull), true);

  // preserveUnknownJsonKeys: unencodable deep value counts as
  // unsupported instead of throwing.
  let deep: any = 1;
  for (let i = 0; i < 20000; i++) deep = { a: deep };
  const cipher: Cipher = { fields: [] };
  const result: any = { ciphers: [], folders: [], folderRelationships: [] };
  const preserved = preserveUnknownJsonKeys(cipher, { deep, plain: 'kept' }, new Set(), '', result);
  assert.equal(preserved, 1);
  assert.deepEqual(fieldValues(cipher, 'plain'), ['kept']);
  assert.equal(result.unsupportedSectionCount, 1);
  assert.match(result.unsupportedSections.join(' '), /deeply nested "deep"/);

  // Same through a real parser (Passman unknown key).
  let deepJson = '1';
  for (let i = 0; i < 20000; i++) deepJson = `{"a":${deepJson}}`;
  const payload = parsePassmanJson(
    `[{"label":"L","username":"u","password":"p","url":"https://a.example","deep":${deepJson}}]`);
  assert.equal(payload.ciphers.length, 1);
  assert.equal(payload.unsupportedSectionCount, 1);
});

test('D2 Bitwarden numeric epoch dates convert to ISO', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1, name: 'A',
      deletedDate: 1700000000,
      archivedDate: 1700000001000,
      creationDate: '1690000000',
      login: { username: 'u', password: 'p' },
    }, {
      type: 1, name: 'B',
      deletedDate: 0, archivedDate: null,
      creationDate: '2023-01-02T03:04:05.000Z',
      login: { username: 'u2' },
    }],
  } as any);
  const [a, b] = payload.ciphers as Cipher[];
  assert.equal(a.deletedDate, new Date(1700000000 * 1000).toISOString());
  assert.equal(a.archivedDate, new Date(1700000001000).toISOString());
  assert.equal(a.creationDate, new Date(1690000000 * 1000).toISOString());
  assert.equal(b.deletedDate, null);
  assert.equal(b.creationDate, '2023-01-02T03:04:05.000Z');
});

test('D3 alias shadows preserved: Psono env, Safari, Firefox, PasswordBoss expiry, Keeper folder', () => {
  const psono = parsePsonoJson(JSON.stringify({
    items: [{
      type: 'environment_variables',
      environment_variables_title: 'Env',
      environment_variables_variables: [{ key: 'A', name: 'A2', value: '1', val: '2' }],
      environment_variables: { B: '3' },
      variables: 'C=4',
    }],
  }));
  const env = psono.ciphers[0] as Cipher;
  assert.deepEqual(fieldValues(env, 'A').sort(), ['1', '2']);
  assert.deepEqual(fieldValues(env, 'A2'), ['1']);
  assert.deepEqual(fieldValues(env, 'B'), ['3']);
  assert.deepEqual(fieldValues(env, 'C'), ['4']);
  assert.ok((env.fields || []).every((f: any) => f.type === 1), 'env vars stay hidden');

  const safari = parseSafariCsv([
    'Title,Url,URL,Username,Password',
    'Site,https://a.example,https://b.example,alice,pw',
    'Same,https://c.example,https://c.example,bob,pw2',
  ].join('\n'));
  assert.deepEqual(fieldValues(safari.ciphers[0] as Cipher, 'URL'), ['https://b.example']);
  assert.deepEqual(fieldValues(safari.ciphers[1] as Cipher, 'URL'), []);

  const firefox = parseFirefoxCsv([
    'url,hostname,username,password',
    'https://a.example/login,other.example,alice,pw',
  ].join('\n'));
  assert.deepEqual(fieldValues(firefox.ciphers[0] as Cipher, 'hostname'), ['other.example']);

  const boss = parsePasswordBossJson(JSON.stringify({
    items: [{
      name: 'Card', type: 'CreditCard',
      identifiers: {
        cardNumber: '4111111111111111',
        expiry: '12/2030', expirationDate: '01/2031',
        expMonth: '12', expiryMonth: '06',
        expYear: '2030', expiryYear: '2032',
      },
    }],
  }));
  const card = boss.ciphers[0] as Cipher;
  assert.equal(card.card.expMonth, '12');
  assert.equal(card.card.expYear, '2030');
  assert.deepEqual(fieldValues(card, 'expirationDate'), ['01/2031']);
  assert.deepEqual(fieldValues(card, 'expiryMonth'), ['06']);
  assert.deepEqual(fieldValues(card, 'expiryYear'), ['2032']);

  const keeper = parseKeeperJson(JSON.stringify({
    records: [{
      title: 'K', login: 'u', password: 'p',
      folders: [{ folder: 'Team', shared_folder: 'Shared' }],
    }],
  }));
  assert.deepEqual(keeper.folders.map((f) => f.name), ['Team']);
  assert.deepEqual(
    fieldValues(keeper.ciphers[0] as Cipher, 'Additional folders'), ['Shared']);
});

test('D3 alias shadows preserved: 1PUX SSH and address', () => {
  const payload = parseOnePassword1PuxJson(JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'V' }, items: [
      {
        categoryUuid: '114',
        overview: { title: 'Key' },
        details: { sections: [{ fields: [{
          id: 'sshKey', title: 'sshKey',
          value: { sshKey: {
            metadata: { privateKey: 'PRIV1', publicKey: 'PUB1', fingerprint: 'FP1' },
            privateKey: 'PRIV2', publicKey: 'PUB2', keyFingerprint: 'FP2',
          } },
        }] }] },
      },
      {
        categoryUuid: '004',
        overview: { title: 'Me' },
        details: { sections: [{ fields: [{
          id: 'address', title: 'address',
          value: { address: {
            street: '1 Main St', address1: '2 Other St',
            address2: 'Apt 1', street2: 'Apt 2',
            city: 'Town', zip: '11111', postalCode: '22222',
          } },
        }] }] },
      },
    ] }] }],
  }));
  const ssh = payload.ciphers[0] as Cipher;
  assert.equal(ssh.sshKey.privateKey, 'PRIV1');
  assert.deepEqual(fieldValues(ssh, 'Additional SSH private key'), ['PRIV2']);
  assert.deepEqual(fieldTypes(ssh, 'Additional SSH private key'), [1]);
  assert.deepEqual(fieldValues(ssh, 'Additional SSH public key'), ['PUB2']);
  assert.deepEqual(fieldValues(ssh, 'Additional SSH key fingerprint'), ['FP2']);

  const identity = payload.ciphers[1] as Cipher;
  assert.equal(identity.identity.address1, '1 Main St');
  assert.equal(identity.identity.postalCode, '11111');
  assert.deepEqual(fieldValues(identity, 'address1'), ['2 Other St']);
  assert.deepEqual(fieldValues(identity, 'street2'), ['Apt 2']);
  assert.deepEqual(fieldValues(identity, 'postalCode'), ['22222']);
});

test('D4 Bitwarden non-object entries counted, string URI adopted, attachment shapes counted', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1, name: 'A',
      fields: ['loose', { name: 'n', value: 'v', type: 0 }],
      passwordHistory: ['oldpw', { password: 'older', lastUsedDate: '2023-01-01T00:00:00.000Z' }],
      attachments: 'file.pdf',
      attachments2: { a: { fileName: 'a.txt' }, b: { fileName: 'b.txt' } },
      login: {
        username: 'u', password: 'p',
        uris: ['https://a.example', { uri: 'https://b.example' }, 123, { uri: { href: 'x' } }],
        fido2Credentials: ['not-a-credential'],
      },
    }],
  } as any);
  const cipher = payload.ciphers[0] as Cipher;
  assert.deepEqual(
    cipher.login.uris.map((u: any) => u.uri),
    ['https://a.example', 'https://b.example']);
  assert.equal(cipher.fields.length, 1);
  assert.equal(cipher.passwordHistory.length, 1);
  assert.equal(payload.droppedAttachmentCount, 3);
  const sections = (payload.unsupportedSections || []).join(' | ');
  assert.match(sections, /fields entries \(not an object/);
  assert.match(sections, /fido2Credentials entries \(not an object/);
  assert.match(sections, /passwordHistory entries \(not an object/);
  assert.match(sections, /login\.uris entries/);
  assert.ok((payload.unsupportedSectionCount || 0) >= 5);
  assert.ok(!JSON.stringify(payload).includes('[object Object]'));
});

test('D5 normalizeUri host:port and non-string URL preservation', () => {
  assert.equal(normalizeUri('localhost:8080'), 'http://localhost:8080');
  assert.equal(normalizeUri('localhost:8080/login'), 'http://localhost:8080/login');
  assert.equal(normalizeUri('[::1]:8080'), 'http://[::1]:8080');
  assert.equal(normalizeUri('[::1]:8080/path'), 'http://[::1]:8080/path');
  assert.equal(normalizeUri('myhost:8080/path'), 'http://myhost:8080/path');
  assert.equal(normalizeUri('example.com:8080/path'), 'http://example.com:8080/path');
  assert.equal(normalizeUri('tel:123'), 'tel:123');
  assert.equal(normalizeUri('mailto:user@example.com'), 'mailto:user@example.com');
  assert.equal(normalizeUri({ href: 'https://a.example' } as any), null);
  assert.equal(normalizeUri(123 as any), null);
  assert.equal(txt({ a: 1 }), '');
  assert.equal(txt(['a', 'b']), '');

  const psono = parsePsonoJson(JSON.stringify({
    items: [{
      type: 'website_password', website_password_title: 'W',
      website_password_username: 'u', website_password_password: 'p',
      website_password_url: { href: 'https://a.example' },
    }],
  }));
  const cipher = psono.ciphers[0] as Cipher;
  assert.equal(cipher.login.uris, null);
  assert.deepEqual(fieldValues(cipher, 'website_password_url'),
    ['{"href":"https://a.example"}']);
  assert.ok(!JSON.stringify(psono).includes('[object Object]'));

  // A non-string primary URL does not shadow a string fallback.
  const boss = parsePasswordBossJson(JSON.stringify({
    items: [{
      name: 'L', type: 'login', login_url: { href: 'https://x.example' },
      identifiers: { username: 'u', password: 'p', url: 'https://a.example' },
    }],
  }));
  const login = boss.ciphers[0] as Cipher;
  assert.deepEqual(login.login.uris.map((u: any) => u.uri), ['https://a.example']);
  assert.ok(allFieldValues(login).some((v) => v.includes('x.example')));
  assert.ok(!JSON.stringify(boss).includes('[object Object]'));
});

test('D6 processKvp dedupe upgrades existing field to hidden', () => {
  const cipher: Cipher = { fields: [] };
  assert.equal(processKvp(cipher, 'api key', 's3cr3t', false), true);
  // isSecretFieldName('api key') already hides it; use a neutral name.
  const cipher2: Cipher = { fields: [{ type: 0, name: 'note', value: 'v', linkedId: null }] };
  assert.equal(processKvp(cipher2, 'note', 'v', true), false);
  assert.equal(cipher2.fields[0].type, 1);
  assert.equal(cipher2.fields.length, 1);
  // A plain repeat does not downgrade a hidden field.
  assert.equal(processKvp(cipher2, 'note', 'v', false), false);
  assert.equal(cipher2.fields[0].type, 1);
});
