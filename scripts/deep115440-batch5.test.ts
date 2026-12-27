import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { strToU8, zipSync } from 'fflate';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { parseNodeWardenAttachmentArray } from '../webapp/src/lib/import-attachments';
import {
  exportExceedsImportLimit,
  exportImportLimitBytes,
  readZipText,
} from '../webapp/src/components/ImportPage';
import { handleCiphersImport } from '../src/handlers/import';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep115440 batch 5: import/export tightening. Incomplete
// Passkeys are counted and skipped (never stored as shells),
// non-array nested collections and organization-without-collection
// are counted, folder-only imports pass, unknown top-level
// scalars refuse server-side, unmapped CSV columns are preserved,
// caps are rechecked after preservation, and malformed shapes are
// counted and named.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const fieldsOf = (cipher: any) => (cipher.fields || []) as Array<any>;
const fieldValue = (cipher: any, name: string) =>
  fieldsOf(cipher).find((field) => field.name === name)?.value;
const completeCred = {
  credentialId: 'cred-1', keyValue: 'key-1', rpId: 'rp-1',
  creationDate: '2026-01-01T00:00:00.000Z',
};

test('batch5-1/2/12: Bitwarden normalize counts incomplete Passkeys, non-arrays, org, unknown keys, bad dates', () => {
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [
      {
        type: 1, name: 'a', organizationId: 'org-1',
        login: {
          username: 'u',
          fido2Credentials: [
            completeCred,
            { credentialId: '', keyValue: 'k', rpId: 'r' },
            { credentialId: 'c2', keyValue: 'k2', rpId: ' ', mysteryKey: 'x', creationDate: 'not-a-date' },
            { ...completeCred, credentialId: 'cred-2', mysteryKey: 'y', creationDate: 'also-bad' },
          ],
          uris: 'not-a-list',
        },
        fields: 'not-a-list',
        passwordHistory: [{ password: 'old', lastUsedDate: 'garbage' }],
      },
      {
        type: 1, name: 'b',
        login: { fido2Credentials: { credentialId: 'x' } },
        passwordHistory: 'not-a-list',
      },
    ],
  } as any);
  const kept = (payload.ciphers[0].login as any).fido2Credentials;
  assert.equal(kept.length, 2, 'only complete Passkeys survive');
  assert.equal(payload.droppedPasskeyCount, 2, 'incomplete Passkeys counted');
  const sections = payload.unsupportedSections || [];
  for (const label of [
    'login.uris (not a list; URIs not imported)',
    'fields (not a list; custom fields not imported)',
    'login.fido2Credentials (not a list; Passkeys not imported)',
    'passwordHistory (not a list; history not imported)',
    'organization assignment without collections (item imported as personal)',
    'unknown Passkey credential fields (not imported)',
    'malformed Passkey/password-history dates (ignored)',
  ]) {
    assert.ok(sections.indexOf(label) >= 0, label);
  }
  // 4 non-array + 1 org + 1 unknown key (kept cred only) + 2 bad
  // dates (kept cred + history) = 8.
  assert.equal(payload.unsupportedSectionCount, 8);

  const encrypted = normalizeBitwardenEncryptedAccountImport({
    folders: [],
    items: [{
      type: 1, name: '2.aaaa|bbbb|cccc', organizationId: 'org-1',
      login: { uris: 'x', fido2Credentials: [{ credentialId: '2.a|b|c' }] },
      fields: 'x', passwordHistory: 'x',
    }],
  } as any);
  assert.equal(encrypted.droppedPasskeyCount, 1);
  assert.equal((encrypted.ciphers[0].login as any).fido2Credentials.length, 0);
  assert.equal(encrypted.ciphers[0].fields, null);
  assert.equal(encrypted.ciphers[0].passwordHistory, null);
  assert.equal((encrypted.ciphers[0].login as any).uris, null);
  assert.equal(encrypted.unsupportedSectionCount, 4, '3 non-array sections + org');
});

test('batch5-1/8/12: draft conversion skips incomplete Passkeys and caps preserved fields/URIs', () => {
  const cipher: any = {
    type: 1, name: 'a',
    login: {
      username: 'u',
      fido2Credentials: [completeCred, { credentialId: 'c', keyValue: '', rpId: 'r' }],
      uris: Array.from({ length: 101 }, (_, i) => ({ uri: `https://example.test/${i}`, match: null })),
    },
    fields: Array.from({ length: 199 }, (_, i) => ({ name: `f${i}`, value: 'v', type: 0 })),
    mysteryTop: 'preserve-me',
    anotherTop: 'preserve-too',
  };
  const draft = importCipherToDraft(cipher, null) as any;
  assert.equal(draft.loginFido2Credentials.length, 1);
  assert.equal(draft.customFields.length, 200);
  assert.equal(draft.droppedFieldCount, 1, 'preserved excess counted');
  assert.equal(draft.loginUris.length, 100);
  assert.equal(draft.droppedUriCount, 1);

  // Vault payload builder: incomplete skipped, malformed date not
  // turned into now (source anchors; no session fixture here).
  const vault = read('webapp/src/lib/api/vault.ts');
  assert.ok(vault.indexOf('toIsoDateOrNullIfMalformed(credential.creationDate)') >= 0);
  assert.ok(vault.indexOf('toIsoDateOrNullIfMalformed(entry?.lastUsedDate)') >= 0);
  assert.equal(vault.indexOf('toIsoDateOrNow'), -1);
});

test('batch5-3: export over the corresponding import limit warns', () => {
  assert.equal(exportImportLimitBytes('bitwarden_json'), 32 * 1024 * 1024);
  assert.equal(exportImportLimitBytes('bitwarden_csv'), 32 * 1024 * 1024);
  assert.equal(exportImportLimitBytes('bitwarden_json_zip'), 256 * 1024 * 1024);
  assert.equal(exportImportLimitBytes('nodewarden_json'), 256 * 1024 * 1024);
  assert.equal(exportExceedsImportLimit('bitwarden_json', 32 * 1024 * 1024), false);
  assert.equal(exportExceedsImportLimit('bitwarden_json', 32 * 1024 * 1024 + 1), true);
  assert.equal(exportExceedsImportLimit('nodewarden_json', 33 * 1024 * 1024), false);
  const page = read('webapp/src/components/ImportPage.tsx');
  assert.ok(page.indexOf('exportExceedsImportLimit(exportFormat, exportedBytes)') >= 0);
  assert.ok(page.indexOf('cannot be re-imported as-is') >= 0);
});

test('batch5-4: folder-only import payload is not empty', () => {
  const payload = normalizeBitwardenImport({
    folders: [{ id: 'f1', name: 'Empty' }],
    items: [],
  } as any);
  assert.equal(payload.ciphers.length, 0);
  assert.equal(payload.folders.length, 1);
  const page = read('webapp/src/components/ImportPage.tsx');
  assert.ok(page.indexOf(
    'if (!payload.ciphers.length && !(payload.folders || []).length)') >= 0);
});

test('batch5-6: BlackBerry note login columns and unmapped columns preserved', () => {
  const blackberry = parseImportPayloadBySource('blackberry_csv',
    'name,username,password,url,grouping,fav,extra,customcol\n'
    + 'Note1,alice,secret1,https://example.test,note,0,hello,keepme\n');
  const bb = blackberry.ciphers[0];
  assert.equal(fieldValue(bb, 'username'), 'alice');
  assert.equal(fieldValue(bb, 'password'), 'secret1');
  assert.equal(fieldValue(bb, 'url'), 'https://example.test');
  assert.equal(fieldValue(bb, 'customcol'), 'keepme');
  assert.equal(fieldsOf(bb).find((f) => f.name === 'password')?.type, 1);

  const arc = parseImportPayloadBySource('arc_csv',
    'url,username,password,note,extracol\nhttps://example.test,u,p,n,keep-arc\n');
  assert.equal(fieldValue(arc.ciphers[0], 'extracol'), 'keep-arc');

  const blur = parseImportPayloadBySource('blur_csv',
    'label,domain,password,email,username,extracol\nL,example.test,p,e@x.test,u,keep-blur\n');
  assert.equal(fieldValue(blur.ciphers[0], 'extracol'), 'keep-blur');

  const codebook = parseImportPayloadBySource('codebook_csv',
    'Entry,Username,Password,Category,Website,extracol\nE,u,p,C,https://example.test,keep-codebook\n');
  assert.equal(fieldValue(codebook.ciphers[0], 'extracol'), 'keep-codebook');

  const encryptr = parseImportPayloadBySource('encryptr_csv',
    'Label,Entry Type,Username,Password,Site URL,extracol\nL,Password,u,p,https://example.test,keep-encryptr\n');
  assert.equal(fieldValue(encryptr.ciphers[0], 'extracol'), 'keep-encryptr');

  const keepass = parseImportPayloadBySource('keepass_csv',
    'Account,Login Name,Password,Web Site,Comments,extracol\nA,u,p,https://example.test,c,keep-keepass\n');
  assert.equal(fieldValue(keepass.ciphers[0], 'extracol'), 'keep-keepass');

  const logmeonce = parseImportPayloadBySource('logmeonce_csv',
    'Name1,https://example.test,u,p,keep-lmo,also-keep\n');
  assert.equal(fieldValue(logmeonce.ciphers[0], 'column 5'), 'keep-lmo');
  assert.equal(fieldValue(logmeonce.ciphers[0], 'column 6'), 'also-keep');

  const meldium = parseImportPayloadBySource('meldium_csv',
    'DisplayName,UserName,Password,Url,Notes,extracol\nD,u,p,https://example.test,n,keep-meldium\n');
  assert.equal(fieldValue(meldium.ciphers[0], 'extracol'), 'keep-meldium');

  const roboform = parseImportPayloadBySource('roboform_csv',
    'Name,Login,Pwd,Url,Folder,Note,extracol\nR,u,p,https://example.test,,n,keep-roboform\n');
  assert.equal(fieldValue(roboform.ciphers[0], 'extracol'), 'keep-roboform');
});

test('batch5-7/8: Bitwarden CSV dedupe keeps match variants; central URI cap truncates and counts', () => {
  const dataJson = JSON.stringify({
    v: 1, fields: [],
    login: { uriMatches: [0, 1, 0] },
    fido2Credentials: [
      completeCred,
      { credentialId: 'c', keyValue: '', rpId: 'r' },
      { ...completeCred, credentialId: 'c3', mystery: 'x', creationDate: 'bad' },
    ],
    passwordHistory: [{ password: 'old', lastUsedDate: 'bad' }],
  }).replace(/"/g, '""');
  const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,nodewarden_type,nodewarden_data_json\n'
    + `,,login,Item,, ,0,"https://example.test,https://example.test,https://example.test",u,p,,1,"${dataJson}"\n`;
  const payload = parseImportPayloadBySource('bitwarden_csv', csv);
  const uris = (payload.ciphers[0].login as any).uris;
  assert.deepEqual(uris.map((u: any) => u.match), [0, 1],
    'same URI with different match kept, exact repeat dropped');
  assert.equal(payload.droppedPasskeyCount, 1, 'incomplete CSV Passkey counted');
  const sections = payload.unsupportedSections || [];
  assert.ok(sections.indexOf('unknown Passkey credential fields (not imported)') >= 0);
  assert.ok(sections.indexOf('malformed Passkey/password-history dates (ignored)') >= 0);

  // 101 URIs through a parser that carries them all: central
  // recheck drops only the excess and counts it.
  const many = parseImportPayloadBySource('nordpass_csv',
    'name,url,additional_urls,username,password,note,type\n'
    + `N,https://example.test/0,"${JSON.stringify(
      Array.from({ length: 105 }, (_, i) => `https://example.test/${i + 1}`),
    ).replace(/"/g, '""')}",u,p,,password\n`);
  assert.equal((many.ciphers[0].login as any).uris.length, 100);
  assert.ok((many.unsupportedSections || [])
    .indexOf('login URIs over the 100 limit (truncated)') >= 0);
  assert.ok((many.unsupportedSectionCount || 0) >= 6);
});

test('batch5-9: NodeWarden attachment budget charged only after validation', async () => {
  const good = Buffer.from('hello').toString('base64');
  const result = await parseNodeWardenAttachmentArray([
    { fileName: 'bad.bin', data: good, size: 999, cipherIndex: 0 },
    { fileName: 'good.bin', data: good, size: 5, cipherIndex: 0 },
  ]);
  assert.equal(result.attachments.length, 1);
  assert.equal(result.skippedCount, 1);
  const source = read('webapp/src/lib/import-attachments.ts');
  const hashAt = source.indexOf('expectedHash !== actualHash');
  const chargeAt = source.indexOf('totalDecodedBytes += bytes.byteLength');
  assert.ok(hashAt >= 0 && chargeAt > hashAt,
    'budget charged after size/hash validation');
  assert.equal(source.indexOf('totalDecodedBytes += estimatedBytes'), -1);
});

test('batch5-10: ZIP text bundle ignored files are counted', () => {
  const zip = zipSync({
    'export.json': strToU8('{"vaults":{}}'),
    'readme.txt': strToU8('hi'),
    'notes/extra.json': strToU8('{}'),
    'files/attachment.bin': strToU8('bytes'),
  });
  const out = readZipText(zip, 'protonpass_json');
  assert.equal(out.text, '{"vaults":{}}');
  assert.equal(out.droppedAttachmentCount, 1);
  assert.equal(out.ignoredEntryCount, 2, 'readme + extra json counted');
});

test('batch5-11: PasswordBoss/Proton expiry and malformed shapes counted and named', () => {
  const boss = parseImportPayloadBySource('passwordboss_json', JSON.stringify({
    folders: [],
    items: [
      { type: 'CreditCard', name: 'Card', identifiers: {
        cardNumber: '4111111111111111', nameOnCard: 'A', security_code: '123',
        expiry: '12/2028',
      } },
      { type: 'CreditCard', name: 'Card2', identifiers: {
        cardNumber: '4111111111111111', expiry: 'whenever',
      } },
    ],
  }));
  assert.equal((boss.ciphers[0].card as any).expMonth, '12');
  assert.equal((boss.ciphers[0].card as any).expYear, '2028');
  assert.equal(fieldValue(boss.ciphers[1], 'expiry'), 'whenever');

  const proton = parseImportPayloadBySource('protonpass_json', JSON.stringify({
    vaults: { v1: { name: 'V', items: [{
      state: 1,
      data: {
        type: 'creditCard',
        metadata: { name: 'Card', note: '' },
        content: {
          cardholderName: 'A', number: '4111111111111111',
          verificationNumber: '123', expirationDate: 'someday',
        },
      },
    }] } },
  }));
  assert.equal(fieldValue(proton.ciphers[0], 'expirationDate'), 'someday');

  const dashlane = parseImportPayloadBySource('dashlane_json',
    JSON.stringify({ AUTHENTIFIANT: [null, { title: 'ok', login: 'u', password: 'p' }] }));
  assert.equal(dashlane.ciphers.length, 1);
  assert.equal(dashlane.skippedCount, 1);
  assert.ok((dashlane.unsupportedSections || [])
    .indexOf('Dashlane AUTHENTIFIANT entries (not an object; not imported)') >= 0);
  const dashlaneDoc = parseImportPayloadBySource('dashlane_json', '[]');
  assert.ok((dashlaneDoc.unsupportedSections || [])
    .indexOf('Dashlane document (not an object; nothing imported)') >= 0);

  const keeper = parseImportPayloadBySource('keeper_json',
    JSON.stringify({ records: [null, { title: 'ok', login: 'u', password: 'p', fields: 'x' }] }));
  assert.equal(keeper.ciphers.length, 1);
  assert.ok((keeper.unsupportedSections || [])
    .indexOf('Keeper records (not an object; not imported)') >= 0);
  assert.ok((keeper.unsupportedSections || [])
    .indexOf('Keeper record fields (not a list; fields not imported)') >= 0);
  const keeperDoc = parseImportPayloadBySource('keeper_json',
    JSON.stringify({ records: 'x' }));
  assert.ok((keeperDoc.unsupportedSections || [])
    .indexOf('Keeper records (not a list; entries not imported)') >= 0);

  const passky = parseImportPayloadBySource('passky_json',
    JSON.stringify({ passwords: [null, { website: 'example.test', username: 'u', password: 'p' }] }));
  assert.equal(passky.ciphers.length, 1);
  assert.ok((passky.unsupportedSections || [])
    .indexOf('Passky password entries (not an object; not imported)') >= 0);

  const psono = parseImportPayloadBySource('psono_json', JSON.stringify({
    items: [null, { type: 'mystery' }],
    folders: 'x',
  }));
  assert.equal(psono.skippedCount, 2);
  const psonoSections = psono.unsupportedSections || [];
  assert.ok(psonoSections.indexOf('Psono entries (not an object; not imported)') >= 0);
  assert.ok(psonoSections.indexOf('Psono entry type "mystery" (not imported)') >= 0);
  assert.ok(psonoSections.indexOf('Psono folders (not a list; folders not imported)') >= 0);
});

async function serverFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        return { success: true, meta: { changes: 1 }, results: sqlite.prepare(sql).all(...values) };
      }
      const info = sqlite.prepare(sql).run(...values);
      return { success: true, meta: { changes: Number(info.changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner','owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request('https://vault.test/api/ciphers/import?returnCipherMap=1', {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { env, req };
}

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

test('batch5-5/12: server refuses unknown top-level scalars, exempts metadata, counts bad dates/unknown cred keys', async (ctx) => {
  const { env, req } = await serverFixture(ctx);
  const cipher = {
    type: 1, name: enc(1),
    login: {
      username: enc(2), password: enc(3),
      fido2Credentials: [{
        credentialId: enc(4), keyValue: enc(5), rpId: enc(6),
        creationDate: 'not-a-date', mysteryKey: 'x',
      }],
    },
    passwordHistory: [{ password: enc(7), lastUsedDate: 'also-bad' }],
  };
  const refused = await handleCiphersImport(
    req({ folders: [], ciphers: [cipher], folderRelationships: [], sendsCount: 3 }),
    env, 'owner');
  assert.equal(refused.status, 400, 'unknown non-empty scalar refused');
  const refusedText = await refused.text();
  assert.ok(refusedText.indexOf('sendsCount') >= 0);

  const emptyScalar = await handleCiphersImport(
    req({ folders: [], ciphers: [], folderRelationships: [], note: '', flag: false, count: 0 }),
    env, 'owner');
  assert.equal(emptyScalar.status, 200, 'empty markers carry nothing to lose');

  const ok = await handleCiphersImport(
    req({ object: 'import', folders: [], ciphers: [cipher], folderRelationships: [] }),
    env, 'owner');
  assert.equal(ok.status, 200, 'known metadata exempt');
  const body = await ok.json() as any;
  assert.equal(body.cipherMap.length, 1);
  assert.equal(body.skippedNested.length, 1);
  const reason = String(body.skippedNested[0].reason);
  assert.ok(reason.indexOf('login.fido2Credentials[]') >= 0, reason);
  assert.ok(reason.indexOf('malformed') >= 0, reason);
});
