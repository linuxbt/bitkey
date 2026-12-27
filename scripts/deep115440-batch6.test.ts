import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  exportExceedsImportLimit,
  exportImportLimitBytes,
} from '../webapp/src/components/ImportPage';
import { handleCiphersImport } from '../src/handlers/import';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep115440 batch 6 (closure):
// 1) The export caller returns the downloaded file size, so the
//    ImportPage over-import-limit warning fires on the production
//    path instead of always seeing zero bytes.
// 2) Sealed import stores the canonical blob spelling via
//    canonicalizeSealedCipherBlob; malformed sealed shapes keep
//    the original skip / damaged-count semantics.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const wrapped = `7.${Buffer.alloc(72, 9).toString('base64')}`;
const envelope = Buffer.alloc(48, 4).toString('base64');
const canonicalSealed = JSON.stringify({
  format_version: 1, wrapped_cek: wrapped, envelope,
});

test('batch6-1: export caller returns byteLength through to ImportPage', () => {
  // Production chain: useVaultSendActions.exportVault builds
  // result.bytes and downloads it; it must hand the size back,
  // AppMainRoutes must type the pass-through, and ImportPage
  // already turns an over-limit size into the warning.
  const hook = read('webapp/src/hooks/useVaultSendActions.ts');
  const downloadAt = hook.indexOf(
    'downloadBytesAsFile(result.bytes, result.fileName, result.mimeType)');
  const returnAt = hook.indexOf(
    'return { byteLength: result.bytes.byteLength };');
  assert.ok(downloadAt >= 0, 'export downloads the built bytes');
  assert.ok(returnAt > downloadAt,
    'exportVault returns the downloaded byteLength');

  const routes = read('webapp/src/components/AppMainRoutes.tsx');
  assert.ok(routes.indexOf(
    'onExport: (request: ExportRequest) => Promise<{ byteLength?: number } | void>;') >= 0,
    'route props pass byteLength through');
  assert.ok(routes.indexOf('onExport={props.onExport}') >= 0);

  const app = read('webapp/src/App.tsx');
  assert.ok(app.indexOf('onExport: vaultSendActions.exportVault') >= 0,
    'app wires the real exporter, not a size-less stub');

  const page = read('webapp/src/components/ImportPage.tsx');
  assert.ok(page.indexOf('exportExceedsImportLimit(exportFormat, exportedBytes)') >= 0);
  assert.ok(page.indexOf('cannot be re-imported as-is') >= 0);

  // The size the caller now returns actually trips the warning
  // at each format boundary, and only past it.
  for (const format of [
    'bitwarden_json', 'bitwarden_csv', 'bitwarden_encrypted_json',
    'bitwarden_json_zip', 'bitwarden_encrypted_json_zip',
    'nodewarden_json', 'nodewarden_encrypted_json',
  ] as const) {
    const limit = exportImportLimitBytes(format);
    assert.equal(exportExceedsImportLimit(format, limit), false, format);
    assert.equal(exportExceedsImportLimit(format, limit + 1), true, format);
  }
});

async function serverFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  ctx.mock.method(console, 'error', () => undefined);
  ctx.mock.method(console, 'warn', () => undefined);
  const prepare = (sql: string, values: any[] = []): any => ({
    __sql: sql,
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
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
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) {
          results.push(/^\s*(SELECT|PRAGMA)\b/i.test(statement.__sql || '')
            ? await statement.all()
            : await statement.run());
        }
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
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
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown) => new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const storedData = (id: string) => {
    const row = sqlite.prepare('SELECT data FROM ciphers WHERE id = ?')
      .get(id) as any;
    return row ? JSON.parse(row.data).data : undefined;
  };
  return { env, req, storedData };
}

test('batch6-2: sealed import stores canonical spelling; malformed keeps skip/count', async (ctx) => {
  const f = await serverFixture(ctx);
  const prettyReordered = JSON.stringify(
    { envelope, format_version: 1, wrapped_cek: wrapped }, null, 2);
  const escaped =
    ` { "envelope" : "${envelope}" , "format\\u005fversion" : 1.0 , ` +
    `"wrapped_cek" : "${wrapped}" } `;
  const duplicate =
    `{"format_version":1,"wrapped_cek":"${wrapped}",` +
    `"envelope":"plaintext","envelope":"${envelope}"}`;
  const extraKey = JSON.stringify({
    format_version: 1, wrapped_cek: wrapped, envelope, note: 'plaintext',
  });
  const damaged = JSON.stringify({
    format_version: 1, wrapped_cek: 'damaged', envelope: 'damaged',
  });

  const res = await handleCiphersImport(f.req({
    folders: [],
    folderRelationships: [],
    ciphers: [
      // 0: sealed-only, pretty/reordered spelling.
      { type: 1, name: null, key: wrapped, data: prettyReordered },
      // 1: named, escaped-key / 1.0 / whitespace spelling.
      {
        type: 1, name: enc(1), login: { username: enc(2) },
        key: wrapped, data: escaped,
      },
      // 2: named, duplicate-key sealed: outer item imports,
      // sealed payload dropped and counted as damaged.
      {
        type: 1, name: enc(3), login: { username: enc(4) },
        key: wrapped, data: duplicate,
      },
      // 3: sealed-only, extra key: skipped whole.
      { type: 1, name: null, key: wrapped, data: extraKey },
      // 4: sealed-only, damaged shape: skipped whole.
      { type: 1, name: null, key: wrapped, data: damaged },
      // 5: named, damaged sealed: outer imports, counted.
      {
        type: 1, name: enc(5), login: { username: enc(6) },
        key: wrapped, data: damaged,
      },
    ],
  }), f.env, 'owner');
  assert.equal(res.status, 200, await res.clone().text());
  const body = await res.json() as any;

  const importedIndexes = body.cipherMap.map((row: any) => row.index);
  assert.deepEqual(importedIndexes, [0, 1, 2, 5],
    'valid sealed and named-outer items import; sealed-only malformed skip');
  const idByIndex = new Map(
    body.cipherMap.map((row: any) => [row.index, row.id]));

  // Both respellings land as the one canonical string.
  assert.equal(f.storedData(idByIndex.get(0)), canonicalSealed);
  assert.equal(f.storedData(idByIndex.get(1)), canonicalSealed);
  // Damaged sealed payloads are not stored beside the outer item.
  assert.equal(f.storedData(idByIndex.get(2)) ?? null, null);
  assert.equal(f.storedData(idByIndex.get(5)) ?? null, null);

  // Original rejection semantics: sealed-only malformed items
  // skip with the sealed reason, in index order.
  assert.deepEqual(body.skipped.map((row: any) => row.index), [3, 4]);
  for (const row of body.skipped) {
    assert.ok(String(row.reason).indexOf('Sealed cipher data is invalid') >= 0,
      row.reason);
  }
  assert.equal(res.headers.get('X-Import-Skipped-Items'), '2');

  // Original counting semantics: named items whose sealed
  // payload was dropped are reported via skippedNested, and
  // the clean sealed imports add no such entry.
  const nestedIndexes = body.skippedNested.map((row: any) => row.index);
  assert.deepEqual(nestedIndexes, [2, 5]);
  for (const row of body.skippedNested) {
    assert.ok(String(row.reason).indexOf(
      'Damaged sealed cipher data dropped') >= 0, row.reason);
  }
  assert.equal(res.headers.get('X-Import-Skipped-Nested-Entries'), '2');
});
