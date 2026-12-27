import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  cipherToResponse,
  handleBulkMoveCiphers,
  handlePartialUpdateCipher,
  normalizeCipherForStorage,
  stripDecAndProofFieldsDeep,
  stripSensitiveProofFields,
} from '../src/handlers/ciphers';
import {
  handleCreateFileSendV2,
  handleCreateSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep117840 batch 1 (server cipher/Send), three Lows:
// B1 dec/proof variant spellings (DecPassword, dec_password,
//    dec-password, master-password-hash, ...) bypassed the deep
//    strip into storage and back out in responses. Matching is now
//    normalized, with a boundary rule so decrypted-style unknown
//    fields keep their passthrough.
// B2 buildCipherData mirrors the same deep strip, so
//    archive/unarchive/restore/partial rewrites clean a legacy row
//    instead of re-persisting its variant-spelled plaintext/proof.
// B3 snake_case Send protection fields (and folder_id on bulk
//    move/partial) were silently ignored — fail-open. Presence is
//    now a 400, never folded into effect. disabled is the canonical
//    spelling itself and stays honored.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) =>
  new Date(Date.now() + days * 86_400_000).toISOString();

const DEC_VARIANTS = [
  'decPassword', 'DecPassword', 'DECPassword', 'dEcPassword',
  'dec_password', 'dec-password', 'Dec_Password', 'dec--notes',
  'dec_Name',
];
const PROOF_VARIANTS = [
  'masterPasswordHash', 'MasterPasswordHash', 'master_password_hash',
  'master-password-hash', 'Master_Password_Hash', 'MASTERPASSWORDHASH',
  'current-totp-token', 'Current_Totp_Token', 'totp-token',
  'recovery-code', 'Recovery_Code',
];
const KEPT_KEYS = [
  'decrypted', 'decryptNote', 'decpassword', 'dec', 'dec_',
  'decision', 'customField',
];

test('B1 deep strip removes dec/proof variants, keeps decrypted-style keys', () => {
  const node: Record<string, unknown> = { keep: 1 };
  for (const key of [...DEC_VARIANTS, ...PROOF_VARIANTS]) node[key] = 'x';
  for (const key of KEPT_KEYS) node[key] = 'y';
  node.nested = [{ DecPassword: 'x', 'master-password-hash': 'x', decrypted: 'y' }];
  stripDecAndProofFieldsDeep(node);
  for (const key of [...DEC_VARIANTS, ...PROOF_VARIANTS]) {
    assert.equal(node[key], undefined, key);
  }
  for (const key of KEPT_KEYS) assert.equal(node[key], 'y', key);
  const nested = (node.nested as any[])[0];
  assert.equal(nested.DecPassword, undefined);
  assert.equal(nested['master-password-hash'], undefined);
  assert.equal(nested.decrypted, 'y');
  assert.equal(node.keep, 1);
});

test('B1 stripSensitiveProofFields removes variant spellings', () => {
  const cipher: any = { name: enc(1), decrypted: 'y' };
  for (const key of PROOF_VARIANTS) cipher[key] = 'x';
  stripSensitiveProofFields(cipher);
  for (const key of PROOF_VARIANTS) assert.equal(cipher[key], undefined, key);
  assert.equal(cipher.decrypted, 'y');
});

test('B1 storage normalization and response strip variants, keep passthrough', () => {
  const base = () => ({
    id: 'c1', userId: OWNER, type: 1, name: enc(1), favorite: false,
    reprompt: 0, createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    login: { username: enc(2), password: enc(3), uris: null, dec_password: 'x' },
    DecPassword: 'x', 'dec-notes': 'x', 'master-password-hash': 'x',
    decrypted: 'y', customField: 'y',
  }) as any;

  const stored = normalizeCipherForStorage(base()) as any;
  assert.equal(stored.DecPassword, undefined);
  assert.equal(stored['dec-notes'], undefined);
  assert.equal(stored['master-password-hash'], undefined);
  assert.equal(stored.login.dec_password, undefined);
  assert.equal(stored.decrypted, 'y');
  assert.equal(stored.customField, 'y');

  const response: any = cipherToResponse(base());
  assert.equal(response.DecPassword, undefined);
  assert.equal(response['dec-notes'], undefined);
  assert.equal(response['master-password-hash'], undefined);
  assert.equal(response.login.dec_password, undefined);
  assert.equal(response.decrypted, 'y');
  assert.equal(response.customField, 'y');
});

test('B2 buildCipherData mirrors the deep strip without full normalization', () => {
  const cipher: any = {
    id: 'c1', userId: OWNER, type: 1, name: enc(1), favorite: false,
    reprompt: 0, createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    login: {
      username: enc(2), password: enc(3), uris: null,
      DecPassword: 'x', user_name: 'x', decrypted: 'y',
    },
    fields: [{ name: enc(4), value: enc(5), type: 0, 'dec-value': 'x' }],
    'master-password-hash': 'x', recovery_code: 'x',
    decrypted: 'y', customField: { DecNotes: 'x', keep: 'y' },
  };
  const data = JSON.parse(buildCipherData(cipher, null));
  assert.equal(data['master-password-hash'], undefined);
  assert.equal(data.recovery_code, undefined);
  assert.equal(data.login.DecPassword, undefined);
  assert.equal(data.login.user_name, undefined);
  assert.equal(data.fields[0]['dec-value'], undefined);
  assert.equal(data.customField.DecNotes, undefined);
  // Passthrough and ordinary payload survive untouched.
  assert.equal(data.decrypted, 'y');
  assert.equal(data.login.decrypted, 'y');
  assert.equal(data.customField.keep, 'y');
  assert.equal(data.login.username, enc(2));
  assert.equal(data.fields[0].value, enc(5));
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({
      success: true,
      meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
    }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
    'VALUES(?,?,0,?,NULL,?,?,NULL,NULL,NULL,0,NULL,3,0,1,NULL,?,?,?,?)'
  ).run(
    's1', OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', inDays(2), inDays(30)
  );
  sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
  ).run(
    'c1', OWNER, 1, null, enc(1), null, 0,
    JSON.stringify({ login: { username: enc(2), password: enc(3), uris: null } }),
    0, null, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', null, null
  );
  return { sqlite, env, req };
}

const SEND_SNAKE_FIELDS: Array<[string, unknown]> = [
  ['max_access_count', 1],
  ['expiration_date', inDays(1)],
  ['deletion_date', inDays(1)],
  ['hide_email', true],
  ['auth_type', 1],
];

test('B3 Send create/file-v2 reject snake_case protection fields', async (ctx) => {
  const { env } = await fixture(ctx);
  const req = (body: unknown) => new Request('https://vault.test/api/sends', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  for (const [field, value] of SEND_SNAKE_FIELDS) {
    // Even beside the correct camelCase field: reject, never fold.
    const create = await handleCreateSend(req({
      type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
      deletionDate: inDays(7), maxAccessCount: 5, [field]: value,
    }), env, OWNER);
    assert.equal(create.status, 400, `create ${field}`);
    assert.match((await create.json() as any).message, new RegExp(field));

    const file = await handleCreateFileSendV2(req({
      type: 1, name: enc(1), key: enc(3), fileLength: 10,
      file: { fileName: enc(4) }, deletionDate: inDays(7), [field]: value,
    }), env, OWNER);
    assert.equal(file.status, 400, `file-v2 ${field}`);
    assert.match((await file.json() as any).message, new RegExp(field));
  }
  // Null counts as present.
  const nullSnake = await handleCreateSend(req({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    deletionDate: inDays(7), max_access_count: null,
  }), env, OWNER);
  assert.equal(nullSnake.status, 400);
  // disabled is the canonical spelling: validated/honored, not rejected
  // as an unsupported snake_case field.
  const disabled = await handleCreateSend(req({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    deletionDate: inDays(7), disabled: 'yes',
  }), env, OWNER);
  assert.equal(disabled.status, 400);
  assert.match((await disabled.json() as any).message, /Invalid disabled/);
});

test('B3 Send update rejects snake_case protection fields, row untouched', async (ctx) => {
  const f = await fixture(ctx);
  for (const [field, value] of SEND_SNAKE_FIELDS) {
    const res = await handleUpdateSend(
      f.req({ [field]: value }, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 400, field);
    assert.match((await res.json() as any).message, new RegExp(field));
  }
  const row = f.sqlite.prepare(
    'SELECT max_access_count, disabled, auth_type FROM sends WHERE id = ?'
  ).get('s1') as any;
  assert.equal(row.max_access_count, 3);
  assert.equal(row.disabled, 1);
  assert.equal(row.auth_type, 0);
});

test('B3 bulk move and partial reject folder_id, item unmoved', async (ctx) => {
  const f = await fixture(ctx);
  const bulk = await handleBulkMoveCiphers(
    f.req({ ids: ['c1'], folder_id: '11111111-2222-4333-8444-555555555555' }, 'PUT'),
    f.env, OWNER);
  assert.equal(bulk.status, 400);
  assert.match((await bulk.json() as any).message, /folder_id/);

  const partial = await handlePartialUpdateCipher(
    f.req({ folder_id: null }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(partial.status, 400);
  assert.match((await partial.json() as any).message, /folder_id/);

  const row = f.sqlite.prepare(
    'SELECT folder_id FROM ciphers WHERE id = ?').get('c1') as any;
  assert.equal(row.folder_id, null);
});
