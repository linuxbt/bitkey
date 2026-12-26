import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { cipherToResponse, topLevelCipherAliasConflict } from '../src/handlers/ciphers';
import { handleCiphersImport } from '../src/handlers/import';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { looksLikeCipherString } from '../webapp/src/lib/app-support';
import { createSend, SEND_FILE_MAX_PLAIN_BYTES } from '../webapp/src/lib/api/send';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';
import type { SendDraft, SessionState } from '../webapp/src/lib/types';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

test('collapsed sidebar subnav is inert and hidden from keyboard/AT', () => {
  const shell = read('webapp/src/components/AppAuthenticatedShell.tsx');
  assert.match(shell, /side-subnav \$\{open \? 'open' : ''\}`\} aria-hidden=\{!open\} \{\.\.\.\(!open \? \{ inert: true \}/);
});

test('standalone aria-modal dialogs trap focus', () => {
  const confirm = read('webapp/src/components/ConfirmDialog.tsx');
  assert.match(confirm, /export function useDialogFocusTrap/);
  for (const path of [
    'webapp/src/components/ImportPage.tsx',
    'webapp/src/components/vault/VaultDetailView.tsx',
    'webapp/src/components/vault/VaultEditor.tsx',
  ]) {
    const source = read(path);
    assert.match(source, /useDialogFocusTrap<HTMLElement>/, path);
    assert.match(source, /onKeyDown=\{\w+\.onKeyDown\}/, path);
  }
});

test('language help copy mentions the reload in every locale', () => {
  const dir = new URL('../webapp/src/lib/i18n/locales/', import.meta.url);
  for (const file of readdirSync(dir).filter((name) => name.endsWith('.ts'))) {
    const source = readFileSync(new URL(file, dir), 'utf8');
    const help = source.match(/"txt_display_language_help":\s*"([^"]*)"/)?.[1] || '';
    assert.ok(help.length > 20, `${file}: help should mention reload, got "${help}"`);
  }
});

test('plaintext resembling an EncString is not judged ciphertext', async () => {
  assert.equal(looksLikeCipherString('2.hello|world|again'), false);
  assert.equal(looksLikeCipherString('7.notes'), false);
  assert.equal(looksLikeCipherString('2.aaaa|bbbb|cccc'), false);
  assert.equal(looksLikeCipherString(enc(3)), true);
  const real = await encryptStr('hello', new Uint8Array(32).fill(7), new Uint8Array(16).fill(9));
  assert.equal(looksLikeCipherString(real), true);
});

test('whitespace-only Send text creates; oversized file prechecks', async () => {
  const session = {
    symEncKey: bytesToBase64(new Uint8Array(32).fill(11)),
    symMacKey: bytesToBase64(new Uint8Array(16).fill(12)),
  } as SessionState;
  const draft = {
    type: 'text', name: 'n', notes: '', text: '   ', file: null,
    deletionDays: '7', expirationDays: '0', maxAccessCount: '',
    password: '', hasPassword: false, disabled: false,
  } as SendDraft;
  let payload: any = null;
  await createSend(async (_input, init) => {
    payload = JSON.parse(String(init?.body));
    return Response.json({ id: 's1' });
  }, session, draft);
  assert.ok(payload.text.text, 'whitespace text encrypts instead of reading as empty');

  const bigDraft = {
    ...draft, type: 'file', text: '',
    file: {
      name: 'big.bin', size: SEND_FILE_MAX_PLAIN_BYTES + 1,
      arrayBuffer: async () => { throw new Error('must not buffer'); },
    },
  } as unknown as SendDraft;
  await assert.rejects(
    createSend(async () => Response.json({ id: 's2' }), session, bigDraft),
    /too large/);
});

test('corrupt marker never reaches response or stored data', () => {
  const cipher: any = {
    id: 'c1', userId: 'u1', type: 1, folderId: null, name: enc(1),
    notes: null, favorite: false, login: null, reprompt: 0, key: null,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null, __corruptCipherData: true,
  };
  assert.equal('__corruptCipherData' in cipherToResponse(cipher), false);
  assert.equal(buildCipherData(cipher, null).includes('__corruptCipherData'), false);
});

test('top-level camel/Pascal conflicts are detected, identical pass', () => {
  assert.equal(topLevelCipherAliasConflict({ name: enc(1), Name: enc(2) }), 'name');
  assert.equal(topLevelCipherAliasConflict({ name: enc(1), Name: enc(1) }), null);
  assert.equal(topLevelCipherAliasConflict({ login: { username: enc(1) }, Login: { username: enc(2) } }), 'login');
  assert.equal(topLevelCipherAliasConflict({ archivedAt: null, ArchivedDate: '2026-01-01' }), 'archivedAt');
});

async function importEnv(ctx: any) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({ success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare, batch: async (stmts: any[]) => Promise.all(stmts.map((s) => s.run())) };
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run();
  return { DB: db, ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') } as Env;
}

test('folder-only import with every folder skipped fails loudly', async (ctx) => {
  const env = await importEnv(ctx);
  const response = await handleCiphersImport(new Request('https://example.test/api/ciphers/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ folders: [{ name: 'plaintext' }], ciphers: [], folderRelationships: [] }),
  }), env, 'u1');
  assert.equal(response.status, 400);
  assert.match(await response.text(), /all 1 folder\(s\) were skipped/);
});

test('import skips a cipher with top-level alias conflict', async (ctx) => {
  const env = await importEnv(ctx);
  const response = await handleCiphersImport(new Request('https://example.test/api/ciphers/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      folders: [],
      ciphers: [{ type: 1, name: enc(1), Name: enc(2), login: {} }],
      folderRelationships: [],
    }),
  }), env, 'u1');
  assert.equal(response.status, 400);
  assert.match(await response.text(), /Conflicting values for name/);
});
