import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { StorageService } from '../src/services/storage';
import { summarizeImportResult } from '../webapp/src/lib/app-support';
import { importCiphers } from '../webapp/src/lib/api/vault';
import { encryptStr } from '../webapp/src/lib/crypto';
import { buildBitwardenCsvString, hasBitwardenCsvFormulaRisk } from '../webapp/src/lib/export-formats';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';

// Regression tests for the deep60c import fixes (group E):
// 1. CSV formula neutralization never rewrites passwords/TOTP secrets;
//    passkeys / password history / attachments that cannot be carried
//    are counted and warned, with consistent wording.
// 2. Deleted/archived source items are never resurrected as normal
//    items: Bitwarden state is preserved, third-party entries are
//    skipped and counted.
// 3. A second password field is preserved (hidden field), and history
//    truncation past the vault cap is counted.
// 4. Long/multiline hidden fields stay hidden custom fields instead of
//    being downgraded into plaintext notes.

const enc = new Uint8Array(32).fill(7);
const mac = new Uint8Array(16).fill(9);
const encrypt = (value: string) => encryptStr(value, enc, mac);

function loginOf(cipher: Record<string, unknown>): Record<string, any> {
  return cipher.login as Record<string, any>;
}
function fieldsOf(cipher: Record<string, unknown>): Array<Record<string, any>> {
  return (cipher.fields as Array<Record<string, any>>) || [];
}

test('CSV export keeps password/TOTP exact, tab-prefixes other formula cells, and re-imports the password unchanged', () => {
  const doc = {
    folders: [{ id: 'f1', name: '=Folder' }],
    items: [{
      type: 1, name: '=HYPERLINK("https://evil.test")', folderId: 'f1', notes: '@note',
      login: {
        username: '+alice', password: '=p@ss word', totp: '@totp-secret',
        uris: [{ uri: 'https://x.test' }],
      },
      fields: [{ name: 'Recovery', value: '=hidden-value', type: 1 }],
    }],
  };
  assert.equal(hasBitwardenCsvFormulaRisk(doc), true, 'risk warning still fires for secret cells');
  const csv = buildBitwardenCsvString(doc);
  assert.ok(csv.includes(',=p@ss word,'), 'password cell is exact, no tab prefix');
  assert.ok(csv.includes(',@totp-secret'), 'TOTP cell is exact, no tab prefix');
  assert.ok(csv.includes('\t=HYPERLINK'), 'name cell is tab-prefixed');
  assert.ok(csv.includes('\t+alice'), 'username cell is tab-prefixed');
  assert.ok(!csv.includes('\t=p@ss'), 'password is not formula-escaped');

  const reimported = parseImportPayloadBySource('bitwarden_csv', csv);
  assert.equal(reimported.ciphers.length, 1);
  assert.equal(loginOf(reimported.ciphers[0]).password, '=p@ss word', 'round-trip password fidelity');
  assert.equal(loginOf(reimported.ciphers[0]).totp, '@totp-secret');

  // A password that genuinely starts with a tab + formula char also
  // survives import untouched (import never strips formula prefixes).
  const tabbed = parseImportPayloadBySource('chrome',
    'name,url,username,password,note\nSite,https://x.test,alice,"\t=1+1",hi\n');
  assert.equal(loginOf(tabbed.ciphers[0]).password, '\t=1+1');
});

test('passkeys, history and attachments that cannot be carried are counted, not silently dropped', () => {
  const proton = parseImportPayloadBySource('protonpass_json', JSON.stringify({
    vaults: {
      v1: {
        name: 'Personal',
        items: [{
          state: 1,
          data: {
            type: 'login',
            metadata: { name: 'Site', note: '' },
            content: {
              itemUsername: 'alice', password: 'pw', urls: ['https://x.test'],
              passkeys: [{ credentialId: 'a' }, { credentialId: 'b' }],
              passwordHistory: [{ password: 'old1' }, { password: 'old2' }, { password: 'old3' }],
            },
            extraFields: [],
          },
        }],
      },
    },
  }));
  assert.equal(proton.ciphers.length, 1);
  assert.equal(proton.droppedPasskeyCount, 2);
  assert.equal(proton.droppedHistoryCount, 3);

  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [{
      title: 'Site', template_type: 'login.default',
      fields: [{ type: 'username', value: 'alice' }, { type: 'password', value: 'pw' }],
      attachments: [{ name: 'a.txt' }],
      passkey: { credentialId: 'x' },
    }],
  }));
  assert.equal(enpass.droppedAttachmentCount, 1);
  assert.equal(enpass.droppedPasskeyCount, 1);

  const chrome = parseImportPayloadBySource('chrome',
    'name,url,username,password,passkey,password_history\nSite,https://x.test,alice,pw,cred,oldpw\n');
  // deep122640 batch2: Chrome CSV preserves unmapped columns as
  // custom fields, so these values are kept, not dropped; counting
  // them as dropped double-reported the same data.
  assert.equal(chrome.droppedPasskeyCount ?? 0, 0);
  assert.equal(chrome.droppedHistoryCount ?? 0, 0);
  assert.ok(fieldsOf(chrome.ciphers[0]).some((f) => f.name === 'passkey' && f.value === 'cred'));
  assert.ok(fieldsOf(chrome.ciphers[0]).some((f) => f.name === 'password_history' && f.value === 'oldpw'));

  const clean = parseImportPayloadBySource('chrome',
    'name,url,username,password,note\nSite,https://x.test,alice,pw,hi\n');
  assert.equal(clean.droppedPasskeyCount ?? 0, 0, 'no false positive on plain CSV');
  assert.equal(clean.droppedHistoryCount ?? 0, 0);

  // Counts reach the summary and never reach the server body.
  const summary = summarizeImportResult(proton.ciphers, 0, undefined, 0, 0,
    proton.droppedPasskeyCount, proton.droppedHistoryCount);
  assert.equal(summary.droppedPasskeyCount, 2);
  assert.equal(summary.droppedHistoryCount, 3);
});

test('importCiphers strips passkey/history counts from the wire body', async () => {
  let seenBody: any = null;
  const authedFetch = async (_path: string, init?: RequestInit) => {
    seenBody = JSON.parse(String(init?.body));
    return new Response(null, { status: 200 });
  };
  await importCiphers(authedFetch as any, {
    ciphers: [{ type: 1, name: 'x' }],
    folders: [],
    folderRelationships: [],
    droppedPasskeyCount: 2,
    droppedHistoryCount: 3,
  });
  assert.equal(seenBody.droppedPasskeyCount, undefined);
  assert.equal(seenBody.droppedHistoryCount, undefined);
});

test('import page warns about dropped passkeys/history and CSV wording matches behavior', () => {
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /txt_import_dropped_passkeys_warning/);
  assert.match(page, /txt_import_dropped_history_warning/);
  assert.ok(!page.includes('allowCsvFormulas'), 'dead formula opt-in is gone');
  const en = readFileSync(new URL('../webapp/src/lib/i18n/locales/en.ts', import.meta.url), 'utf8');
  assert.ok(!en.includes('txt_csv_formula_ack'), 'dead ack wording is gone');
  assert.match(en, /keeps passwords and TOTP secrets exact/);
  // CSV carries passkeys/history only in Bitkey's extension column
  // (other managers will not import them); attachments and empty
  // folders are not exported at all.
  assert.match(en, /Passkeys and password history are carried only in Bitkey's extension column/);
  assert.match(en, /attachments and empty folders are not exported/);
});

test('Bitwarden deleted/archived state is preserved through normalization', () => {
  const plain = normalizeBitwardenImport({
    folders: [],
    items: [
      { type: 1, name: 'Live', login: { username: 'a', password: 'pw' } },
      { type: 1, name: 'Gone', login: { username: 'b', password: 'pw' }, deletedDate: '2026-01-01T00:00:00.000Z' },
      { type: 1, name: 'Old', login: { username: 'c', password: 'pw' }, archivedDate: '2026-02-01T00:00:00.000Z' },
    ],
  });
  assert.equal(plain.ciphers.length, 3, 'state is preserved, items are not dropped');
  assert.equal(plain.ciphers[0].deletedDate, null);
  assert.equal(plain.ciphers[1].deletedDate, '2026-01-01T00:00:00.000Z');
  assert.equal(plain.ciphers[2].archivedDate, '2026-02-01T00:00:00.000Z');

  const encrypted = normalizeBitwardenEncryptedAccountImport({
    encrypted: true,
    folders: [],
    items: [{ type: 1, name: '2.AAAA|BBBB|CCCC', archivedDate: '2026-02-01T00:00:00.000Z' }],
  } as any);
  assert.equal(encrypted.ciphers[0].archivedDate, '2026-02-01T00:00:00.000Z');
});

test('third-party deleted/archived entries are skipped and counted across formats', () => {
  const onePassword = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [
      { categoryUuid: '001', state: 'archived', overview: { title: 'Archived' }, details: { loginFields: [{ designation: 'password', value: 'pw' }] } },
      { categoryUuid: '001', state: 'trashed', overview: { title: 'Trashed' }, details: { loginFields: [{ designation: 'password', value: 'pw' }] } },
      { categoryUuid: '001', overview: { title: 'Live' }, details: { loginFields: [{ designation: 'password', value: 'pw' }] } },
    ] }] }],
  }));
  assert.equal(onePassword.ciphers.length, 1);
  assert.equal(onePassword.skippedCount, 2);

  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [
      { title: 'Gone', template_type: 'login.default', trashed: true, fields: [{ type: 'password', value: 'pw' }] },
      { title: 'Live', template_type: 'login.default', fields: [{ type: 'password', value: 'pw' }] },
    ],
  }));
  assert.equal(enpass.ciphers.length, 1);
  assert.equal(enpass.skippedCount, 1);

  const dashlane = parseImportPayloadBySource('dashlane_json', JSON.stringify({
    AUTHENTIFIANT: [
      { title: 'Gone', login: 'a', password: 'pw', archivedDate: '2026-01-01T00:00:00.000Z' },
      { title: 'Live', login: 'b', password: 'pw' },
    ],
  }));
  assert.equal(dashlane.ciphers.length, 1);
  assert.equal(dashlane.skippedCount, 1);

  const chrome = parseImportPayloadBySource('chrome',
    'name,url,username,password,deleted\nGone,https://x.test,a,pw,true\nLive,https://y.test,b,pw,false\n');
  assert.equal(chrome.ciphers.length, 1);
  assert.equal(chrome.skippedCount, 1);

  const bitwardenCsv = parseImportPayloadBySource('bitwarden_csv',
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,archivedDate\n' +
    ',0,login,Gone,,,,https://x.test,a,pw,,2026-01-01T00:00:00.000Z\n' +
    ',0,login,Live,,,,https://y.test,b,pw,,\n');
  assert.equal(bitwardenCsv.ciphers.length, 1);
  assert.equal(bitwardenCsv.skippedCount, 1);

  const keepassx = parseImportPayloadBySource('keepassx_csv',
    'Group,Title,Username,Password,URL,Notes,TOTP\n' +
    'Root/Recycle Bin,Gone,a,pw,https://x.test,,\n' +
    'Root,Live,b,pw,https://y.test,,\n');
  assert.equal(keepassx.ciphers.length, 1);
  assert.equal(keepassx.skippedCount, 1);

  // KeePass XML recycle-bin / DeletedObjects / history handling needs a
  // DOM (browser-only parser); assert the guards exist in source.
  const csvMisc = readFileSync(new URL('../webapp/src/lib/import-formats-csv-misc.ts', import.meta.url), 'utf8');
  assert.match(csvMisc, /RecycleBinUUID/);
  assert.match(csvMisc, /isRecycleBin\) \{ skipImportItem\(result\); continue; \}/);
  const dispatcher = readFileSync(new URL('../webapp/src/lib/import-formats.ts', import.meta.url), 'utf8');
  // History versions and DeletedObjects tombstones are counted on
  // the parsed DOM (regex counting missed self-closing/attributed
  // elements and counted tag-shaped text inside notes).
  assert.match(dispatcher, /querySelectorAll\('DeletedObject'\)/);
  assert.match(dispatcher, /querySelectorAll\('History > Entry'\)/);
});

test('a second password field is preserved as a hidden field, never silently dropped', () => {
  const onePassword = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [{
      categoryUuid: '001',
      overview: { title: 'Site', urls: [{ url: 'https://x.test' }] },
      details: {
        loginFields: [
          { designation: 'username', value: 'alice' },
          { designation: 'password', name: 'password', value: 'first' },
          { designation: 'password', name: 'passphrase', value: 'second secret' },
        ],
      },
    }] }] }],
  }));
  const opCipher = onePassword.ciphers[0];
  assert.equal(loginOf(opCipher).password, 'first');
  assert.ok(fieldsOf(opCipher).some((f) => f.type === 1 && f.value === 'second secret'),
    'second 1Password password kept hidden');

  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [{
      title: 'Site', template_type: 'login.default',
      fields: [
        { type: 'username', label: 'Username', value: 'alice' },
        { type: 'password', label: 'Password', value: 'first' },
        { type: 'password', label: 'PIN password', value: 'second' },
      ],
    }],
  }));
  assert.equal(loginOf(enpass.ciphers[0]).password, 'first');
  assert.ok(fieldsOf(enpass.ciphers[0]).some((f) => f.type === 1 && f.value === 'second'));

  const zoho = parseImportPayloadBySource('zohovault_csv',
    'Password Name,Password URL,SecretData,CustomData,Notes,Favorite,Folder Name\n' +
    'Site,https://x.test,"Username: alice\nPassword: first","Password: second",,0,\n');
  assert.equal(loginOf(zoho.ciphers[0]).password, 'first');
  assert.ok(fieldsOf(zoho.ciphers[0]).some((f) => f.type === 1 && f.value === 'second'));

  const bitwardenCsv = parseImportPayloadBySource('bitwarden_csv',
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,password\n' +
    ',0,login,Site,,,,https://x.test,alice,first,,second\n');
  assert.equal(loginOf(bitwardenCsv.ciphers[0]).password, 'first');
  assert.ok(fieldsOf(bitwardenCsv.ciphers[0]).some((f) => f.type === 1 && f.value === 'second'));

  // Identical repeat is deduplicated, not duplicated.
  const dupe = parseImportPayloadBySource('bitwarden_csv',
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,password\n' +
    ',0,login,Site,,,,https://x.test,alice,same,,same\n');
  assert.equal(fieldsOf(dupe.ciphers[0]).length, 0);
});

test('history truncation past the vault cap is counted; undated 1Password history is kept', () => {
  const history = Array.from({ length: 105 }, (_, i) => ({
    value: `old-${i}`,
    time: 1735689600 + i,
  }));
  history.push({ value: 'undated', time: 0 });
  const onePassword = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [{
      categoryUuid: '001',
      overview: { title: 'Site', urls: [] },
      details: {
        loginFields: [{ designation: 'password', value: 'current' }],
        passwordHistory: history,
      },
    }] }] }],
  }));
  const kept = onePassword.ciphers[0].passwordHistory as Array<Record<string, unknown>>;
  assert.equal(kept.length, 100, 'kept up to the vault cap, not the old 5');
  assert.equal(onePassword.droppedHistoryCount, 6, '106 source entries - 100 kept, truncation is explicit');

  const small = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [{
      categoryUuid: '001',
      overview: { title: 'Site', urls: [] },
      details: {
        loginFields: [{ designation: 'password', value: 'current' }],
        passwordHistory: [{ value: 'undated-old', time: 0 }],
      },
    }] }] }],
  }));
  const smallKept = small.ciphers[0].passwordHistory as Array<Record<string, unknown>>;
  assert.equal(smallKept.length, 1, 'undated history password is kept');
  assert.equal(smallKept[0].password, 'undated-old');
  assert.equal(small.droppedHistoryCount ?? 0, 0);

  const bitwarden = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1, name: 'Site', login: { username: 'a', password: 'pw' },
      passwordHistory: Array.from({ length: 101 }, (_, i) => ({ password: `old-${i}`, lastUsedDate: '2025-01-01T00:00:00.000Z' })),
    }],
  });
  assert.equal((bitwarden.ciphers[0].passwordHistory as unknown[]).length, 100);
  assert.equal(bitwarden.droppedHistoryCount, 1);

  const fido = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1, name: 'Site',
      login: { username: 'a', password: 'pw', fido2Credentials: Array.from({ length: 51 }, (_, i) => ({ credentialId: `c${i}`, keyValue: `k${i}`, rpId: 'x.test' })) },
    }],
  });
  assert.equal(loginOf(fido.ciphers[0]).fido2Credentials.length, 50);
  assert.equal(fido.droppedPasskeyCount, 1);
});

test('long/multiline hidden fields stay hidden custom fields, not plaintext notes', () => {
  const secret = `-----BEGIN KEY-----\n${'A'.repeat(300)}\n-----END KEY-----`;
  const nordpass = parseImportPayloadBySource('nordpass_csv',
    'type,name,username,password,url,note,custom_fields,folder\n' +
    `password,Site,alice,pw,https://x.test,original note,"${JSON.stringify([{ label: 'Private key', value: secret, type: 'hidden' }]).replace(/"/g, '""')}",\n`);
  const cipher = nordpass.ciphers[0];
  const field = fieldsOf(cipher).find((f) => f.name === 'Private key');
  assert.ok(field, 'hidden field is present');
  assert.equal(field.type, 1, 'hidden type preserved for long/multiline value');
  assert.equal(field.value, secret);
  assert.equal(cipher.notes, 'original note', 'secret is not downgraded into notes');

  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [{
      title: 'Site', template_type: 'login.default', note: 'keep me',
      fields: [
        { type: 'password', label: 'Password', value: 'pw' },
        { type: 'text', label: 'Recovery codes', value: `code1\n${'x'.repeat(250)}`, sensitive: 1 },
      ],
    }],
  }));
  const recovery = fieldsOf(enpass.ciphers[0]).find((f) => f.name === 'Recovery codes');
  assert.ok(recovery);
  assert.equal(recovery.type, 1);
  assert.equal(enpass.ciphers[0].notes, 'keep me');
});

async function importFixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER, data TEXT,
      reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE sends(id TEXT PRIMARY KEY, user_id TEXT, name TEXT, notes TEXT, data TEXT, key TEXT);
    CREATE TABLE domain_settings(user_id TEXT PRIMARY KEY, equivalent_domains TEXT, custom_equivalent_domains TEXT, excluded_global_equivalent_domains TEXT);
    CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY, revision_date TEXT NOT NULL);
    CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  `);
  const db: any = {
    batch: async (statements: { run(): Promise<unknown> }[]) => {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() {
          // D1 run() returns rows for SELECT / RETURNING statements.
          if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            const results = sqlite.prepare(sql).all(...values);
            const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            return { success: true, results, meta: { changes: after - before } };
          }
          const result = sqlite.prepare(sql).run(...values);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
  };
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => '2026-01-01T00:00:00.000Z');
  const env: any = {
    DB: db,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  };
  const owner = '00000000-0000-4000-8000-000000000001';
  const runImport = async (body: unknown) => {
    const request = new Request('https://vault.example.test/api/ciphers/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return handleCiphersImport(request, env, owner);
  };
  return { sqlite, runImport };
}

test('server import stores deleted/archived state in columns instead of resurrecting items', async (ctx) => {
  const f = await importFixture(ctx);
  const cipher = async (name: string, extra: Record<string, unknown>) => ({
    type: 1, name: await encrypt(name), notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: await encrypt('alice'), password: await encrypt('pw'), uris: null, totp: null },
    fields: null, passwordHistory: null, ...extra,
  });
  // Recent state dates: import clamps deletedDate into the trash
  // retention window, so a fixed old date would be rewritten.
  const deletedDate = new Date(Date.now() - 86_400_000).toISOString();
  const archivedDate = new Date(Date.now() - 2 * 86_400_000).toISOString();
  const response = await f.runImport({
    folders: [],
    folderRelationships: [],
    ciphers: [
      await cipher('Live', {}),
      await cipher('Gone', { deletedDate }),
      await cipher('Old', { archivedDate }),
      await cipher('BadDate', { deletedDate: 'not-a-date' }),
    ],
  });
  assert.equal(response.status, 200, await response.clone().text());
  const rows = f.sqlite
    .prepare('SELECT archived_at, deleted_at, data FROM ciphers ORDER BY rowid')
    .all() as any[];
  assert.equal(rows.length, 4);
  assert.equal(rows[0].deleted_at, null);
  assert.equal(rows[0].archived_at, null);
  assert.equal(rows[1].deleted_at, deletedDate, 'deleted item lands in trash');
  assert.equal(rows[1].archived_at, null);
  assert.equal(JSON.parse(rows[1].data).deletedDate, undefined,
    'state lives in the column, not duplicated into the data blob');
  assert.equal(rows[2].archived_at, archivedDate, 'archived item stays archived');
  assert.equal(rows[2].deleted_at, null);
  assert.equal(rows[3].deleted_at, null, 'unparseable date does not trash the item');
});
