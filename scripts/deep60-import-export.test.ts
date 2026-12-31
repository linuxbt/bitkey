import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { StorageService } from '../src/services/storage';
import { importCipherToDraft, summarizeImportResult } from '../webapp/src/lib/app-support';
import { buildCipherImportPayload, importCiphers } from '../webapp/src/lib/api/vault';
import { bytesToBase64, decryptStr, encryptStr } from '../webapp/src/lib/crypto';
import {
  buildPlainBitwardenJsonDocument,
  PlainExportDecryptError,
} from '../webapp/src/lib/export-formats';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';

// Regression tests for the deep60 import/export fixes:
// 7. Plaintext import keeps passwordHistory (encrypted on the way in).
// 8. Third-party / metadata-only attachments are counted and warned,
//    never silently dropped.
// 9. Plaintext export aborts with a failure count when a field cannot
//    be decrypted; ciphertext is never mixed into the output.
// 10. Import is idempotent: retrying after a partial failure inserts
//    only the missing rows instead of doubling folders and ciphers.

const enc = new Uint8Array(32).fill(7);
const mac = new Uint8Array(16).fill(9);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (value: string) => encryptStr(value, enc, mac);

test('plaintext Bitwarden import carries passwordHistory through draft into the encrypted payload', async () => {
  const cipherStringLike = '2.AAAA|BBBB|CCCC';
  const payload = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1,
      name: 'Site',
      login: { username: 'alice', password: 'current' },
      passwordHistory: [
        { password: '  old pass  ', lastUsedDate: '2025-01-02T03:04:05.000Z' },
        { password: cipherStringLike, lastUsedDate: '2024-01-02T03:04:05.000Z' },
        { password: '', lastUsedDate: '2023-01-02T03:04:05.000Z' },
      ],
    }],
  });
  const draft = importCipherToDraft(payload.ciphers[0], null);
  assert.equal(draft.passwordHistory?.length, 2, 'empty history entries are dropped, real ones kept');

  const wire = await buildCipherImportPayload(session, draft);
  const history = wire.passwordHistory as Array<{ password: string; lastUsedDate: string }>;
  assert.equal(history.length, 2);
  assert.equal(await decryptStr(history[0].password, enc, mac), '  old pass  ', 'exact whitespace kept');
  assert.equal(history[0].lastUsedDate, '2025-01-02T03:04:05.000Z');
  assert.notEqual(history[1].password, cipherStringLike, 'cipher-string-looking plaintext is encrypted, not passed through');
  assert.equal(await decryptStr(history[1].password, enc, mac), cipherStringLike);
});

test('1Password import passwordHistory also survives the draft', async () => {
  const payload = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [{
      categoryUuid: '001',
      overview: { title: 'Site', urls: [{ url: 'https://x.test' }] },
      details: {
        loginFields: [
          { designation: 'username', value: 'alice' },
          { designation: 'password', value: 'current' },
        ],
        passwordHistory: [{ value: 'previous', time: 1735689600 }],
      },
    }] }] }],
  }));
  const draft = importCipherToDraft(payload.ciphers[0], null);
  const wire = await buildCipherImportPayload(session, draft);
  const history = wire.passwordHistory as Array<{ password: string }>;
  assert.equal(history.length, 1);
  assert.equal(await decryptStr(history[0].password, enc, mac), 'previous');
});

test('third-party attachment references are counted as dropped, not silently discarded', () => {
  const enpass = parseImportPayloadBySource('enpass_json', JSON.stringify({
    items: [{
      title: 'Site', template_type: 'login.default',
      fields: [{ type: 'username', value: 'alice' }, { type: 'password', value: 'pw' }],
      attachments: [{ name: 'a.txt' }, { name: 'b.pdf' }],
    }],
  }));
  assert.equal(enpass.droppedAttachmentCount, 2);

  const keeper = parseImportPayloadBySource('keeper_json', JSON.stringify({
    records: [{
      title: 'Site', login: 'alice', password: 'pw', login_url: 'https://x.test',
      attachments: [{ name: 'scan.png' }],
    }],
  }));
  assert.equal(keeper.droppedAttachmentCount, 1);

  const onePassword = parseImportPayloadBySource('onepassword_1pux', JSON.stringify({
    accounts: [{ vaults: [{ attrs: { name: 'Private' }, items: [
      {
        categoryUuid: '006',
        overview: { title: 'Document' },
        details: { documentAttributes: { fileName: 'passport.pdf' } },
      },
      {
        categoryUuid: '001',
        overview: { title: 'Site', urls: [] },
        details: {
          loginFields: [{ designation: 'password', value: 'pw' }],
          sections: [{ title: '', fields: [{ id: 'f1', title: 'File', value: { file: { fileName: 'key.txt' } } }] }],
        },
      },
    ] }] }],
  }));
  assert.equal(onePassword.droppedAttachmentCount, 2, 'document item + file field are counted');

  const clean = parseImportPayloadBySource('chrome',
    'name,url,username,password,note\nSite,https://x.test,alice,pw,hi\n');
  assert.equal(clean.droppedAttachmentCount ?? 0, 0, 'no false positive on plain CSV');
});

test('Bitwarden JSON attachment metadata without bundled bytes is counted as dropped', () => {
  const plain = normalizeBitwardenImport({
    folders: [],
    items: [{
      type: 1, name: 'Site', login: { username: 'alice', password: 'pw' },
      attachments: [{ id: 'a1', fileName: 'a.txt', size: '3' }, { id: 'a2', fileName: 'b.txt', size: '4' }],
    }],
  });
  assert.equal(plain.droppedAttachmentCount, 2);

  const encrypted = normalizeBitwardenEncryptedAccountImport({
    encrypted: true,
    folders: [],
    items: [{ type: 1, name: '2.AAAA|BBBB|CCCC', attachments: [{ id: 'a1', fileName: '2.AAAA|BBBB|CCCC' }] }],
  } as any);
  assert.equal(encrypted.droppedAttachmentCount, 1);

  const summary = summarizeImportResult(plain.ciphers, 0, undefined, 0, plain.droppedAttachmentCount);
  assert.equal(summary.droppedAttachmentCount, 2, 'count reaches the import summary warning');
});

test('import page warns about dropped attachments and reuses one idempotency key per attempt', () => {
  const page = readFileSync(new URL('../webapp/src/components/ImportPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /txt_import_dropped_attachments_warning/);
  assert.match(page, /importAttemptRef/);
  assert.match(page, /currentImportIdempotencyKey\(options\)/);
  // Bundled ZIP/NodeWarden bytes offset the metadata count, but only
  // when they can mount (deep480: out-of-range cipherIndex bytes must
  // not cancel the dropped-attachment warning).
  assert.match(page, /countMountableBundledAttachments\(attachments,/);
  assert.doesNotMatch(page, /droppedAttachmentCount \|\| 0\) - attachments\.length/);
});

test('importCiphers sends the idempotency key as a header and keeps client-only counts out of the body', async () => {
  let seenHeaders: Record<string, string> = {};
  let seenBody: any = null;
  const authedFetch = async (_path: string, init?: RequestInit) => {
    seenHeaders = init?.headers as Record<string, string>;
    seenBody = JSON.parse(String(init?.body));
    return new Response(null, { status: 200 });
  };
  await importCiphers(authedFetch as any, {
    ciphers: [{ type: 1, name: 'x' }],
    folders: [],
    folderRelationships: [],
    skippedCount: 3,
    droppedAttachmentCount: 2,
    idempotencyKey: 'attempt-123',
  });
  assert.equal(seenHeaders['Idempotency-Key'], 'attempt-123');
  assert.equal(seenBody.skippedCount, undefined);
  assert.equal(seenBody.droppedAttachmentCount, undefined);
  assert.equal(seenBody.idempotencyKey, undefined);
});

test('plaintext export aborts with a failure count instead of mixing ciphertext into the output', async () => {
  const goodName = await encrypt('Good');
  const goodPassword = await encrypt('secret');
  const damaged = (await encrypt('secret')).replace(/.$/, (c) => (c === 'A' ? 'B' : 'A'));
  const ciphers: any[] = [{
    id: 'cipher-1', type: 1, name: goodName, notes: null, favorite: false, reprompt: 0, key: null,
    login: { username: await encrypt('alice'), password: damaged, totp: null, uris: [] },
    fields: [], card: null, identity: null, secureNote: null, sshKey: null,
    bankAccount: null, driversLicense: null, passport: null,
    passwordHistory: [{ password: damaged, lastUsedDate: '2025-01-01T00:00:00.000Z' }],
  }];
  const folders: any[] = [{ id: 'folder-1', name: damaged }];

  await assert.rejects(
    buildPlainBitwardenJsonDocument({
      folders, ciphers, userEncB64: session.symEncKey, userMacB64: session.symMacKey,
    }),
    (error: unknown) => {
      assert.ok(error instanceof PlainExportDecryptError);
      assert.equal(error.failureCount, 2, 'login password + history password (damaged folder is unreferenced, deep6240)');
      assert.match(error.message, /aborted/);
      assert.match(error.message, /No export file was produced/);
      assert.ok(!error.message.includes(damaged), 'ciphertext is not echoed');
      return true;
    }
  );

  // The same vault without damage exports plaintext normally.
  ciphers[0].login.password = goodPassword;
  ciphers[0].passwordHistory = [{ password: await encrypt('old'), lastUsedDate: '2025-01-01T00:00:00.000Z' }];
  folders[0].name = await encrypt('Folder');
  const doc = await buildPlainBitwardenJsonDocument({
    folders, ciphers, userEncB64: session.symEncKey, userMacB64: session.symMacKey,
  });
  const item = (doc.items as any[])[0];
  assert.equal(item.login.password, 'secret');
  assert.equal(item.passwordHistory[0].password, 'old');
  assert.equal((doc.folders as any[])[0].name, 'Folder');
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
    batch: (statements: { run(): Promise<unknown> }[]) => Promise.all(statements.map((statement) => statement.run())),
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) { const results = sqlite.prepare(sql).all(...values); return { success: true, results, meta: { changes: /RETURNING/i.test(sql) ? results.length : 0 } }; } const result = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(result.changes) } }; },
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
  const counts = () => ({
    folders: (sqlite.prepare('SELECT COUNT(*) AS n FROM folders').get() as any).n as number,
    ciphers: (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n as number,
  });
  return { sqlite, runImport, counts, owner };
}

async function importBody() {
  return {
    folders: [{ name: await encrypt('Group') }],
    folderRelationships: [{ key: 0, value: 0 }, { key: 1, value: 0 }],
    ciphers: [
      {
        type: 1, name: await encrypt('One'), notes: null, favorite: false, reprompt: 0, key: null,
        login: { username: await encrypt('alice'), password: await encrypt('pw1'), uris: null, totp: null },
        fields: null, passwordHistory: [{ password: await encrypt('old1'), lastUsedDate: '2025-01-01T00:00:00.000Z' }],
      },
      {
        type: 1, name: await encrypt('Two'), notes: null, favorite: false, reprompt: 0, key: null,
        login: { username: await encrypt('bob'), password: await encrypt('pw2'), uris: null, totp: null },
        fields: null, passwordHistory: null,
      },
    ],
  };
}

test('retrying an import with the same idempotency key does not double folders or ciphers', async (ctx) => {
  const f = await importFixture(ctx);
  const body = await importBody();
  const first = await f.runImport(body, { 'Idempotency-Key': 'attempt-1' });
  assert.equal(first.status, 200, await first.clone().text());
  assert.equal(first.headers.get('X-Import-Inserted-Items'), '3');
  assert.equal(first.headers.get('X-Import-Replayed-Items'), '0');
  const firstMap = (await first.json() as any).cipherMap;
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 });

  // closeout P1-7: the seed binds key + body hash, so an identical
  // body retry deduplicates; a different payload under the same key
  // imports instead of silently skipping (see next test).
  const retry = await f.runImport(body, { 'Idempotency-Key': 'attempt-1' });
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('X-Import-Inserted-Items'), '0');
  assert.equal(retry.headers.get('X-Import-Replayed-Items'), '3');
  assert.deepEqual((await retry.json() as any).cipherMap, firstMap, 'same cipher ids on retry');
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 }, 'no duplicates');

  // A fresh key is an intentional re-import and creates a second copy.
  const again = await f.runImport(await importBody(), { 'Idempotency-Key': 'attempt-2' });
  assert.equal(again.status, 200);
  assert.deepEqual(f.counts(), { folders: 2, ciphers: 4 });
});

test('partial import failure retry inserts only the missing rows and preserves edits', async (ctx) => {
  const f = await importFixture(ctx);
  const body = await importBody();
  assert.equal((await f.runImport(body, { 'Idempotency-Key': 'attempt-partial' })).status, 200);

  // Simulate a chunk that never committed plus a user edit afterwards.
  const rows = f.sqlite.prepare('SELECT id FROM ciphers ORDER BY name').all() as any[];
  f.sqlite.prepare('DELETE FROM ciphers WHERE id = ?').run(rows[0].id);
  f.sqlite.prepare("UPDATE ciphers SET name = 'edited-name' WHERE id = ?").run(rows[1].id);
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 1 });

  const retry = await f.runImport(body, { 'Idempotency-Key': 'attempt-partial' });
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('X-Import-Inserted-Items'), '1', 'only the missing cipher is inserted');
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 });
  const edited = f.sqlite.prepare('SELECT name FROM ciphers WHERE id = ?').get(rows[1].id) as any;
  assert.equal(edited.name, 'edited-name', 'retry never overwrites an edited row');
});

test('official-client import without a key deduplicates an identical body and rejects a bad key', async (ctx) => {
  const f = await importFixture(ctx);
  const body = await importBody();
  assert.equal((await f.runImport(body)).status, 200);
  const retry = await f.runImport(body);
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('X-Import-Replayed-Items'), '3');
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 });

  const badKey = await f.runImport(body, { 'Idempotency-Key': 'x'.repeat(201) });
  assert.equal(badKey.status, 400);
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 });
});

test('same idempotency key with a different payload imports instead of skipping', async (ctx) => {
  const f = await importFixture(ctx);
  const first = await f.runImport(await importBody(), { 'Idempotency-Key': 'attempt-1' });
  assert.equal(first.status, 200);
  assert.deepEqual(f.counts(), { folders: 1, ciphers: 2 });
  // A re-encrypted (or genuinely different) payload under the same
  // key is a new import, never a silent replay of the old rows.
  const second = await f.runImport(await importBody(), { 'Idempotency-Key': 'attempt-1' });
  assert.equal(second.status, 200);
  assert.equal(second.headers.get('X-Import-Inserted-Items'), '3');
  assert.deepEqual(f.counts(), { folders: 2, ciphers: 4 });
});
