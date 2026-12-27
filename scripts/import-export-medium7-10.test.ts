import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { StorageService } from '../src/services/storage';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { importCiphers } from '../webapp/src/lib/api/vault';
import { encryptStr } from '../webapp/src/lib/crypto';
import {
  buildBitwardenCsvString,
  buildNodeWardenAttachmentRecords,
} from '../webapp/src/lib/export-formats';
import {
  consumeExistingAttachmentByContent,
  parseNodeWardenAttachmentArray,
  resolveImportAttachmentTarget,
  sha256HexOfBytes,
} from '../webapp/src/lib/import-attachments';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';

// Regression tests for import/export Medium 7-10:
// 7. Own CSV export resurrects archived items and downgrades types
//    6/7/8 to notes.
// 8. CSV `fields` column round-trip injection/cross-talk: values with
//    ': ' or newlines split wrong, metadata lines hijack the type.
// 9. Attachments mount on the wrong cipher / same-name different
//    content is treated as already imported and skipped.
// 10. One oversized item fails the whole import batch with no
//    precheck, skip count, or warning.

const enc = new Uint8Array(32).fill(7);
const mac = new Uint8Array(16).fill(9);
const encrypt = (value: string) => encryptStr(value, enc, mac);

function fieldsOf(cipher: Record<string, unknown>): Array<Record<string, any>> {
  return (cipher.fields as Array<Record<string, any>>) || [];
}

test('7: CSV round-trip preserves archived state and types 6/7/8', () => {
  const doc = {
    folders: [],
    items: [
      {
        type: 1, name: 'Archived login', archivedDate: '2026-02-01T00:00:00.000Z',
        login: { username: 'alice', password: 'pw', totp: null, uris: [{ uri: 'https://x.test' }] },
        fields: [],
      },
      {
        type: 6, name: 'Bank', archivedDate: '2026-03-01T00:00:00.000Z', notes: 'main',
        bankAccount: {
          bankName: 'Bank: Central', nameOnAccount: 'Alice', accountType: 'checking',
          accountNumber: '123: 456', routingNumber: '021', branchNumber: null,
          pin: '9876', swiftCode: null, iban: 'DE00', bankContactPhone: null,
        },
        fields: [{ name: 'Hint', value: 'blue', type: 0, linkedId: null }],
      },
      {
        type: 7, name: 'License',
        driversLicense: {
          firstName: 'Alice', middleName: null, lastName: 'Liddell', dateOfBirth: '2000-01-01',
          licenseNumber: 'DL-1', issuingCountry: 'US', issuingState: 'CA',
          issueDate: '2020-01-01', expirationDate: '2030-01-01', issuingAuthority: 'DMV', licenseClass: 'C',
        },
        fields: [],
      },
      {
        type: 8, name: 'Passport',
        passport: {
          surname: 'Liddell', givenName: 'Alice', dateOfBirth: '2000-01-01', sex: 'F',
          birthPlace: 'Oxford', nationality: 'GB', issuingCountry: 'GB',
          passportNumber: 'P-1', passportType: 'P', nationalIdentificationNumber: null,
          issuingAuthority: 'HMPO', issueDate: '2020-01-01', expirationDate: '2030-01-01',
        },
        fields: [],
      },
    ],
  };
  const csv = buildBitwardenCsvString(doc as any);
  assert.match(csv, /archived_date,deleted_date,nodewarden_type,nodewarden_data_json/);
  const reimported = parseImportPayloadBySource('bitwarden_csv', csv);
  assert.equal(reimported.skippedCount ?? 0, 0);
  assert.equal(reimported.ciphers.length, 4);

  const [login, bank, license, passport] = reimported.ciphers;
  assert.equal(login.type, 1);
  assert.equal(login.archivedDate, '2026-02-01T00:00:00.000Z', 'archived login is not resurrected');
  assert.equal(bank.type, 6, 'bank account keeps its type, not downgraded to note');
  assert.equal(bank.archivedDate, '2026-03-01T00:00:00.000Z');
  assert.equal((bank.bankAccount as any).bankName, 'Bank: Central');
  assert.equal((bank.bankAccount as any).accountNumber, '123: 456');
  assert.equal((bank.bankAccount as any).pin, '9876');
  assert.equal(license.type, 7);
  assert.equal((license.driversLicense as any).licenseNumber, 'DL-1');
  assert.equal(passport.type, 8);
  assert.equal((passport.passport as any).passportNumber, 'P-1');

  // The restored types survive the draft conversion used by import.
  const draft = importCipherToDraft(bank, null);
  assert.equal(draft.type, 6);
  assert.equal(draft.bankAccountNumber, '123: 456');
  assert.equal(draft.bankPin, '9876');
});

test('8: CSV fields JSON encoding round-trips hostile names/values without type hijack', () => {
  const hostileFields = [
    { name: 'nodewardenType', value: 'card', type: 0, linkedId: null },
    { name: 'card.number', value: '4111', type: 1, linkedId: null },
    { name: 'Ratio', value: 'a: b: c', type: 0, linkedId: null },
    { name: 'Multiline', value: 'line1\nkey: value\nline3: x', type: 1, linkedId: null },
    { name: 'Empty', value: '', type: 0, linkedId: null },
    { name: 'Bool', value: 'true', type: 2, linkedId: null },
    { name: 'Linked', value: null, type: 3, linkedId: 101 },
    { name: 'weird: name', value: 'v: 1', type: 0, linkedId: null },
  ];
  const doc = {
    folders: [],
    items: [
      {
        type: 2, name: 'Note with hostile fields', notes: 'n',
        secureNote: { type: 0 }, fields: hostileFields,
      },
      {
        type: 1, name: 'Login', login: { username: 'a', password: 'pw', uris: [] },
        fields: [{ name: 'bankAccount.iban', value: 'DE99', type: 0, linkedId: null }],
      },
    ],
  };
  const csv = buildBitwardenCsvString(doc as any);
  const reimported = parseImportPayloadBySource('bitwarden_csv', csv);
  assert.equal(reimported.ciphers.length, 2);
  const [note, login] = reimported.ciphers;
  assert.equal(note.type, 2, 'nodewardenType custom field does not hijack the note into a card');
  assert.deepEqual(fieldsOf(note), hostileFields, 'fields round-trip exactly, incl. empty/linked/typed');
  assert.equal(login.type, 1);
  assert.deepEqual(fieldsOf(login), [
    { name: 'bankAccount.iban', value: 'DE99', type: 0, linkedId: null },
  ]);
});

test('7/8: legacy CSV restores 6/7/8 trailing metadata but custom fields cannot hijack', () => {
  const header = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp';
  const legacyBank = [
    header,
    ',0,note,Old Bank,,"nodewardenType: bankAccount\nbankAccount.bankName: Legacy Bank\nbankAccount.accountNumber: 42",0,,,,',
  ].join('\n');
  const bank = parseImportPayloadBySource('bitwarden_csv', legacyBank);
  assert.equal(bank.ciphers.length, 1);
  assert.equal(bank.ciphers[0].type, 6, 'legacy 6/7/8 exports restore instead of staying notes');
  assert.equal((bank.ciphers[0].bankAccount as any).bankName, 'Legacy Bank');

  // Custom fields named like metadata, not in trailing-block shape:
  // the item stays a note and every line is preserved as a field.
  const hijack = [
    header,
    ',0,note,Just a note,,"nodewardenType: card\ncard.number: 4111\nordinary: field",0,,,,',
  ].join('\n');
  const note = parseImportPayloadBySource('bitwarden_csv', hijack);
  assert.equal(note.ciphers[0].type, 2, 'metadata-like custom fields do not hijack the type');
  const names = fieldsOf(note.ciphers[0]).map((f) => f.name);
  assert.ok(names.includes('nodewardenType') && names.includes('card.number') && names.includes('ordinary'));

  // Metadata-like custom field before a genuine trailing block makes
  // it ambiguous: no restore, nothing dropped.
  const ambiguous = [
    header,
    ',0,note,Card? ,,"card.number: mine\nnodewardenType: card\ncard.number: 4111",0,,,,',
  ].join('\n');
  const amb = parseImportPayloadBySource('bitwarden_csv', ambiguous);
  assert.equal(amb.ciphers[0].type, 2);
  assert.ok(fieldsOf(amb.ciphers[0]).some((f) => f.name === 'card.number' && f.value === 'mine'));

  // Legacy value containing ': ' splits on the first delimiter.
  const colon = [
    header,
    ',0,login,Site,,"Ratio: a: b: c",0,https://x.test,alice,pw,',
  ].join('\n');
  const login = parseImportPayloadBySource('bitwarden_csv', colon);
  assert.deepEqual(
    fieldsOf(login.ciphers[0]).map((f) => [f.name, f.value]),
    [['Ratio', 'a: b: c']],
    'value with ": " is not split wrong'
  );
});

test('7: archived rows without extension columns are skipped/counted; corrupt extension rows too', () => {
  const thirdParty = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,archived_date',
    ',0,login,Old,,,0,,alice,pw,,2026-01-01T00:00:00.000Z',
    ',0,login,Live,,,0,,bob,pw,,',
  ].join('\n');
  const parsed = parseImportPayloadBySource('bitwarden_csv', thirdParty);
  assert.equal(parsed.ciphers.length, 1);
  assert.equal(parsed.ciphers[0].name, 'Live');
  assert.equal(parsed.skippedCount, 1, 'archived third-party row counted, not resurrected');

  const corrupt = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,archived_date,deleted_date,nodewarden_type,nodewarden_data_json',
    ',0,login,Bad date,,,0,,alice,pw,,not-a-date,,1,"{""v"":1,""fields"":[],""object"":null}"',
    ',0,login,Bad json,,,0,,alice,pw,,,,1,not-json',
    ',0,note,Future type,,,0,,,,,,,99,"{""v"":1,""fields"":[],""object"":null}"',
    ',0,login,Good,,,0,,bob,pw,,,,1,"{""v"":1,""fields"":[],""object"":null}"',
  ].join('\n');
  const parsedCorrupt = parseImportPayloadBySource('bitwarden_csv', corrupt);
  assert.equal(parsedCorrupt.ciphers.length, 1);
  assert.equal(parsedCorrupt.ciphers[0].name, 'Good');
  assert.equal(parsedCorrupt.skippedCount, 3, 'invalid state date / JSON / unknown type are skipped and counted');
});

test('9: attachment target resolution never guesses (null index, duplicates, mismatch)', () => {
  const cipherMap = [
    { index: 0, sourceId: 'dup', id: 'new-0' },
    { index: 1, sourceId: 'dup', id: 'new-1' },
    { index: 2, sourceId: 'solo', id: 'new-2' },
  ];
  // Missing index + unknown id: previously Number(null) === 0 mounted
  // the file on the first cipher.
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'missing', sourceCipherIndex: null }, cipherMap),
    { targetCipherId: null, reason: 'not-found' }
  );
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: null, sourceCipherIndex: null }, cipherMap),
    { targetCipherId: null, reason: 'not-found' }
  );
  // Duplicate source id without an index is ambiguous, not last-wins.
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'dup', sourceCipherIndex: null }, cipherMap),
    { targetCipherId: null, reason: 'ambiguous' }
  );
  // Index distinguishes duplicates precisely.
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'dup', sourceCipherIndex: 1 }, cipherMap),
    { targetCipherId: 'new-1' }
  );
  // Index/id disagreement fails instead of mounting on either.
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'solo', sourceCipherIndex: 0 }, cipherMap),
    { targetCipherId: null, reason: 'mismatch' }
  );
  // Index of a skipped cipher (absent from the map) fails; no
  // fallback to a same-id sibling.
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'dup', sourceCipherIndex: 7 }, cipherMap),
    { targetCipherId: null, reason: 'not-found' }
  );
  assert.deepEqual(
    resolveImportAttachmentTarget({ sourceCipherId: 'solo', sourceCipherIndex: null }, cipherMap),
    { targetCipherId: 'new-2' }
  );
});

test('9: already-imported detection is by content hash, not file name', async () => {
  const existingBytes = new Map<string, Uint8Array>([
    ['a1', new TextEncoder().encode('original content')],
    ['a2', new TextEncoder().encode('other content')],
  ]);
  const downloads: string[] = [];
  const download = async (id: string) => {
    downloads.push(id);
    const bytes = existingBytes.get(id);
    if (!bytes) throw new Error('gone');
    return bytes;
  };
  const existing = [
    { id: 'a1', fileName: 'report.pdf', size: 100 },
    { id: 'a2', fileName: 'notes.txt', size: 100 },
  ];

  // Same name, different content: not already imported.
  const consumed = new Set<string>();
  const cache = new Map<string, string | null>();
  const different = await consumeExistingAttachmentByContent({
    existing,
    incomingFileName: 'report.pdf',
    incomingBytes: new TextEncoder().encode('CHANGED content'),
    consumedIds: consumed,
    hashCache: cache,
    download,
  });
  assert.equal(different, null, 'same-name different-content file must be uploaded');
  assert.equal(consumed.size, 0);

  // Same content under a uniquified name: already imported, consumed once.
  const same = await consumeExistingAttachmentByContent({
    existing,
    incomingFileName: 'report (1).pdf',
    incomingBytes: new TextEncoder().encode('original content'),
    consumedIds: consumed,
    hashCache: cache,
    download,
  });
  assert.equal(same, 'a1');
  const secondCopy = await consumeExistingAttachmentByContent({
    existing,
    incomingFileName: 'report.pdf',
    incomingBytes: new TextEncoder().encode('original content'),
    consumedIds: consumed,
    hashCache: cache,
    download,
  });
  assert.equal(secondCopy, null, 'one existing copy cannot cover two incoming files');

  // Size pre-filter: far-off sizes are not downloaded at all.
  downloads.length = 0;
  const big = await consumeExistingAttachmentByContent({
    existing: [{ id: 'a1', fileName: 'big.bin', size: 50 * 1024 * 1024 }],
    incomingFileName: 'big.bin',
    incomingBytes: new TextEncoder().encode('small'),
    consumedIds: new Set(),
    hashCache: new Map(),
    download,
  });
  assert.equal(big, null);
  assert.deepEqual(downloads, []);
});

test('9: NodeWarden attachment records carry identity+hash; import verifies and keeps null index null', async () => {
  const bytes = new TextEncoder().encode('file-body');
  const records = await buildNodeWardenAttachmentRecords(
    [{ cipherId: 'c1', attachmentId: 'att-1', fileName: 'a.txt', bytes }],
    new Map([['c1', 3]])
  );
  assert.equal(records[0].attachmentId, 'att-1');
  assert.equal(records[0].cipherIndex, 3);
  assert.equal(records[0].size, bytes.byteLength);
  assert.equal(records[0].sha256, await sha256HexOfBytes(bytes));

  const parsed = await parseNodeWardenAttachmentArray([
    { cipherId: 'c1', cipherIndex: null, attachmentId: 'att-1', fileName: 'a.txt', sha256: records[0].sha256, data: records[0].data },
    { cipherId: 'c2', fileName: 'b.txt', sha256: '0'.repeat(64), data: records[0].data },
    { cipherId: 'c3', cipherIndex: 2, fileName: 'c.txt', data: records[0].data },
  ]);
  assert.equal(parsed.attachments.length, 2);
  assert.equal(parsed.skippedCount, 1, 'hash-mismatched record is skipped and counted');
  assert.equal(parsed.attachments[0].sourceCipherIndex, null, 'null index stays null, never 0');
  assert.equal(parsed.attachments[0].attachmentId, 'att-1');
  assert.equal(parsed.attachments[1].sourceCipherIndex, 2);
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
  const runImport = async (body: unknown, headers: Record<string, string> = {}) => {
    const request = new Request('https://vault.example.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
    return handleCiphersImport(request, env, owner);
  };
  const cipherCount = () => (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n as number;
  return { sqlite, runImport, cipherCount };
}

test('10: oversized/unimportable items are precheck-skipped and counted; qualified items import', async (ctx) => {
  const f = await importFixture(ctx);
  const good = {
    id: 'src-good', type: 1, name: await encrypt('Good'), notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: await encrypt('alice'), password: await encrypt('pw'), uris: null, totp: null },
    fields: null, passwordHistory: null,
  };
  const oversizedNotes = {
    id: 'src-big', type: 2, name: await encrypt('Big note'),
    notes: await encrypt('x'.repeat(80000)), favorite: false, reprompt: 0, key: null,
    secureNote: { type: 0 }, fields: null, passwordHistory: null,
  };
  const plaintextName = {
    id: 'src-plain', type: 1, name: 'not-encrypted', notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: null, password: null, uris: null, totp: null }, fields: null, passwordHistory: null,
  };
  const unknownType = { ...good, id: 'src-type', type: 99, name: await encrypt('Future') };
  const archivedGood = {
    ...good, id: 'src-archived', name: await encrypt('Archived good'),
    archivedDate: '2026-02-01T00:00:00.000Z',
  };

  const body = {
    folders: [],
    folderRelationships: [],
    ciphers: [good, oversizedNotes, plaintextName, unknownType, archivedGood],
  };
  const response = await f.runImport(body, { 'Idempotency-Key': 'medium10-1' });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(response.headers.get('X-Import-Skipped-Items'), '3');
  assert.equal(response.headers.get('X-Import-Inserted-Items'), '2');
  const result = await response.json() as any;
  assert.deepEqual(result.cipherMap.map((row: any) => row.index), [0, 4], 'only qualified items are mapped');
  assert.deepEqual(result.skipped.map((row: any) => row.index), [1, 2, 3]);
  assert.ok(result.skipped.every((row: any) => typeof row.reason === 'string' && row.reason.length > 0));
  assert.equal(f.cipherCount(), 2);
  const archivedRow = f.sqlite.prepare('SELECT archived_at FROM ciphers WHERE archived_at IS NOT NULL').get() as any;
  assert.equal(archivedRow.archived_at, '2026-02-01T00:00:00.000Z');

  // Retry with the same key: qualified items replay, skipped items
  // are counted again, nothing doubles.
  const retry = await f.runImport(body, { 'Idempotency-Key': 'medium10-1' });
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('X-Import-Skipped-Items'), '3');
  assert.equal(retry.headers.get('X-Import-Inserted-Items'), '0');
  assert.equal(f.cipherCount(), 2);

  // A batch where nothing qualifies fails loudly and writes nothing,
  // folders included.
  const allBad = await f.runImport({
    folders: [{ name: await encrypt('Group') }],
    folderRelationships: [{ key: 0, value: 0 }],
    ciphers: [oversizedNotes],
  }, { 'Idempotency-Key': 'medium10-2' });
  assert.equal(allBad.status, 400);
  assert.match(await allBad.text(), /all 1 item\(s\) were skipped/);
  assert.equal((f.sqlite.prepare('SELECT COUNT(*) AS n FROM folders').get() as any).n, 0);
  assert.equal(f.cipherCount(), 2);
});

test('10: client importCiphers surfaces server skip count and indexes for the summary', async () => {
  const authedFetch = async () => new Response(JSON.stringify({
    object: 'import-result',
    cipherMap: [{ index: 0, sourceId: 'a', id: 'new-a' }],
    skipped: [{ index: 1, sourceId: 'b', reason: 'too big' }],
  }), { status: 200, headers: { 'Content-Type': 'application/json', 'X-Import-Skipped-Items': '1' } });
  const result = await importCiphers(authedFetch as any, {
    ciphers: [{ type: 1 }, { type: 2 }],
    folders: [],
    folderRelationships: [],
  }, { returnCipherMap: true });
  assert.equal(result.skippedCount, 1);
  assert.deepEqual(result.skippedIndexes, [1]);
  assert.deepEqual(result.skippedItems, [{ index: 1, reason: 'too big' }]);
  assert.equal(result.cipherMap?.length, 1);

  // The import action excludes server-skipped items from the
  // imported total and surfaces them (index + reason) in the
  // summary alongside the client-side skip count.
  const hook = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(hook, /const serverSkipped = new Set\(importResult\.skippedIndexes\);/);
  assert.match(hook, /payload\.ciphers\.filter\(\(_, index\) => !serverSkipped\.has\(index\)\)/);
  assert.match(hook, /payload\.skippedCount \|\| 0/);
  assert.match(hook, /importResult\.skippedItems/);
  assert.match(hook, /resolveImportAttachmentTarget\(attachment, cipherMap \|\| \[\]\)/);
  assert.match(hook, /consumeExistingAttachmentByContent/);
  assert.ok(!hook.includes('existingAttachmentNames'), 'name-only already-imported skip is gone');
  assert.ok(!hook.includes('Number(attachment.sourceCipherIndex)'), 'null index can no longer become 0');
});
