import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  cipherToResponse,
  handleCreateCipher,
  handleUpdateCipher,
  normalizeCipherForStorage,
  normalizeCipherLoginForStorage,
  normalizeCipherSshKeyForCompatibility,
} from '../src/handlers/ciphers';
import { handleCiphersImport } from '../src/handlers/import';
import {
  deleteAllAttachmentsForCiphers,
  handleBulkDeleteAttachments,
  reclaimExpiredPendingAttachments,
} from '../src/handlers/attachments';
import { validatePublicSendAccess } from '../src/handlers/sends-shared';
import { buildCipherData } from '../src/services/storage-cipher-repo';
import { getSend, incrementSendAccessCount } from '../src/services/storage-send-repo';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { sealedCipherBlobHasDuplicateTopLevelKeys } from '../shared/cipher-blob';
import type { Env } from '../src/types';

// deep25440 batch 2 (ciphers / Sends / attachments):
// B1 typed payloads that are not plain objects normalize to null.
// B2 cipher response data only rides out as a validated sealed blob.
// B3 write paths reject sealed blobs with duplicate top-level keys
//    (stored echo exempt; parse itself unchanged).
// B4 attachment reclaim/bulk-delete/deleteAll skip an illegal blob
//    key segment, still delete the row, per-row isolation.
// B6 Send row scalars normalize on read; unknown authType stays
//    fail-closed; access-count increment COALESCEs NULL.
// B7 snake_case typed payload names are deleted in storage
//    normalization, the response layer, and buildCipherData.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const wrapped = `7.${Buffer.alloc(72, 9).toString('base64')}`;
const envelope = Buffer.alloc(48, 4).toString('base64');
const sealedData = JSON.stringify({
  format_version: 1, wrapped_cek: wrapped, envelope,
});
const duplicateSealedData =
  `{"format_version":1,"wrapped_cek":"${wrapped}",` +
  `"envelope":"plaintext-secret","envelope":"${envelope}"}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();

async function fixture(ctx: test.TestContext) {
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
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  const blobs = new Map<string, Uint8Array>();
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    ATTACHMENTS_KV: {
      get: async (key: string) => blobs.get(key) ?? null,
      getWithMetadata: async (key: string) => ({
        value: blobs.get(key)?.buffer ?? null,
        metadata: null,
      }),
      put: async (key: string, value: Uint8Array) => { blobs.set(key, value); },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...blobs.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
        cursor: '',
      }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body?: unknown) => new Request('https://vault.test/api/x', {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedCipher = (id: string, payload: Record<string, unknown> = {}, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,?,NULL,?,NULL,0,?,0,?,?,?,NULL,NULL)'
    ).run(
      id, OWNER,
      (over.type as number) ?? 1,
      (over.name as string | null) ?? enc(1),
      JSON.stringify(payload),
      (over.key as string | null) ?? null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
    );
  };
  const seedAttachment = (
    id: string, cipherId: string, pending: number, since: number | null, size = 3
  ) => {
    sqlite.prepare(
      'INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES(?,?,?,?,?,?,?,?)'
    ).run(id, cipherId, enc(5), size, '3 Bytes', null, pending, since);
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const all = (sql: string, ...args: any[]) => sqlite.prepare(sql).all(...args) as any[];
  return { sqlite, db, env, req, seedCipher, seedAttachment, one, all, blobs };
}

function baseCipher(over: Record<string, unknown> = {}): any {
  return {
    id: 'cipher-1', userId: OWNER, type: 1, folderId: null,
    name: enc(1), notes: null, favorite: false, reprompt: 0,
    login: null, card: null, identity: null, secureNote: null,
    sshKey: null, bankAccount: null, driversLicense: null, passport: null,
    fields: null, passwordHistory: null, key: null, data: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    ...over,
  };
}

test('deep25440 B1: non-plain-object typed payloads normalize to null', () => {
  const typed: Array<[number, string]> = [
    [1, 'login'], [2, 'secureNote'], [3, 'card'], [4, 'identity'],
    [5, 'sshKey'], [6, 'bankAccount'], [7, 'driversLicense'], [8, 'passport'],
  ];
  for (const [type, key] of typed) {
    for (const bad of ['plaintext', 42, true, ['x'], [enc(2)]]) {
      const cipher = baseCipher({ type, [key]: bad });
      normalizeCipherForStorage(cipher);
      assert.equal(cipher[key], null, `${key} ${JSON.stringify(bad)}`);
    }
  }
  // The normalize functions import reuses directly.
  assert.equal(normalizeCipherLoginForStorage('plaintext'), null);
  assert.equal(normalizeCipherLoginForStorage([enc(2)]), null);
  assert.equal(normalizeCipherLoginForStorage(42), null);
  assert.equal(normalizeCipherSshKeyForCompatibility('plaintext'), null);
  assert.equal(normalizeCipherSshKeyForCompatibility([enc(2)]), null);
  // Response layer: scalar/array payloads never echo.
  for (const [type, key] of typed) {
    const response: any = cipherToResponse(baseCipher({ type, [key]: 'plaintext' }));
    if (key === 'secureNote') {
      // The type-2 shell default is separate from normalization.
      assert.deepEqual(response.secureNote, { type: 0 });
    } else if (key === 'sshKey') {
      // The strict-client placeholder shell (encrypted name), never
      // the stored scalar.
      assert.equal(response.sshKey.privateKey, enc(1));
    } else {
      assert.equal(response[key], null, `response ${key}`);
    }
    const arrayResponse: any = cipherToResponse(baseCipher({ type, [key]: ['x'] }));
    if (key === 'sshKey') {
      assert.equal(arrayResponse.sshKey.privateKey, enc(1));
    } else if (key !== 'secureNote') {
      assert.equal(arrayResponse[key], null, `response array ${key}`);
    }
  }
  // Valid plain-object payloads still normalize through.
  const login = normalizeCipherLoginForStorage({ username: enc(2), password: enc(3) });
  assert.equal(login.username, enc(2));
  const ssh = normalizeCipherSshKeyForCompatibility({
    privateKey: enc(2), publicKey: enc(3), keyFingerprint: enc(4),
  });
  assert.equal(ssh.privateKey, enc(2));
  const cardCipher = baseCipher({ type: 3, card: { number: enc(2) } });
  normalizeCipherForStorage(cardCipher);
  assert.equal(cardCipher.card.number, enc(2));
});

test('deep25440 B2: response data only as a validated sealed blob', () => {
  const ok: any = cipherToResponse(baseCipher({ key: wrapped, data: sealedData }));
  assert.equal(ok.data, sealedData);
  for (const bad of [
    'plaintext-secret',
    '{"format_version":1}',
    42,
    { format_version: 1, wrapped_cek: wrapped, envelope },
    ['x'],
  ]) {
    const response: any = cipherToResponse(baseCipher({ key: wrapped, data: bad }));
    assert.equal(response.data, null, JSON.stringify(bad));
  }
  // Sealed shape without the key it validates against stays home.
  const noKey: any = cipherToResponse(baseCipher({ key: null, data: sealedData }));
  assert.equal(noKey.data, null);
  const wrongKey: any = cipherToResponse(baseCipher({ key: enc(3), data: sealedData }));
  assert.equal(wrongKey.data, null);
});

test('deep25440 B3: duplicate top-level sealed keys rejected on write, echo exempt', async (ctx) => {
  assert.equal(sealedCipherBlobHasDuplicateTopLevelKeys(sealedData), false);
  assert.equal(sealedCipherBlobHasDuplicateTopLevelKeys(duplicateSealedData), true);
  assert.equal(sealedCipherBlobHasDuplicateTopLevelKeys(
    `{"format\\u005fversion":1,"format_version":1,"wrapped_cek":"${wrapped}","envelope":"${envelope}"}`
  ), true, 'escaped spelling is the same key');
  // A key-shaped string inside a value is not a duplicate.
  assert.equal(sealedCipherBlobHasDuplicateTopLevelKeys(JSON.stringify({
    format_version: 1, wrapped_cek: wrapped, envelope: 'a","envelope":"b',
  })), false);

  const f = await fixture(ctx);
  const createBody = {
    type: 1, name: enc(1), login: { username: enc(2) },
    key: wrapped, data: duplicateSealedData,
  };
  let res = await handleCreateCipher(f.req(createBody), f.env, OWNER);
  assert.equal(res.status, 400, await res.clone().text());
  assert.equal(f.one('SELECT COUNT(*) AS n FROM ciphers').n, 0);

  res = await handleCreateCipher(
    f.req({ ...createBody, data: sealedData }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const created: any = await res.json();
  assert.equal(created.data, sealedData);

  // Stored duplicate row: echoing it verbatim stays editable,
  // writing a different duplicate is refused.
  const legacyId = 'legacy-cipher';
  f.seedCipher(legacyId,
    { login: { username: enc(2) }, data: duplicateSealedData },
    { key: wrapped });
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(1), notes: enc(9), login: { username: enc(2) },
    key: wrapped, data: duplicateSealedData,
  }), f.env, OWNER, legacyId);
  assert.equal(res.status, 200, await res.clone().text());

  const changedDuplicate =
    `{"format_version":1,"wrapped_cek":"${wrapped}",` +
    `"envelope":"other-plaintext","envelope":"${envelope}"}`;
  res = await handleUpdateCipher(f.req({
    type: 1, name: enc(1), notes: enc(10), login: { username: enc(2) },
    key: wrapped, data: changedDuplicate,
  }), f.env, OWNER, legacyId);
  assert.equal(res.status, 400, await res.clone().text());
});

test('deep25440 B3: import rejects duplicate sealed keys', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleCiphersImport(f.req({
    folders: [],
    folderRelationships: [],
    ciphers: [
      {
        type: 1, name: enc(1), login: { username: enc(2) },
        key: wrapped, data: duplicateSealedData,
      },
      {
        type: 1, name: null, login: null,
        key: wrapped, data: duplicateSealedData,
      },
    ],
  }), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  const rows = f.all('SELECT name, data FROM ciphers');
  assert.equal(rows.length, 1, 'sealed-only duplicate item skipped');
  assert.equal(rows[0].name, enc(1));
  assert.equal(JSON.parse(rows[0].data).data, null,
    'named item imports without the duplicate-key payload');
});

test('deep25440 B4: reclaim skips illegal blob segment, deletes row, siblings proceed', async (ctx) => {
  const f = await fixture(ctx);
  const now = Date.now();
  const old = now - 3 * 60 * 60 * 1000;
  f.seedCipher('cipher-valid', { login: null });
  // Illegal pending first (oldest), then valid pending, illegal
  // claimed, and a claimed row whose blob promotes it.
  f.seedAttachment('att-bad', 'bad/cipher', 1, old - 4000);
  f.seedAttachment('att-pending', 'cipher-valid', 1, old - 3000);
  f.blobs.set('cipher-valid/att-pending', new Uint8Array([1, 2, 3]));
  f.seedAttachment('bad/att', 'cipher-valid', 2, old - 2000);
  f.seedAttachment('att-claimed', 'cipher-valid', 2, old - 1000);
  f.blobs.set('cipher-valid/att-claimed', new Uint8Array([1, 2, 3]));

  const reclaimed = await reclaimExpiredPendingAttachments(f.env, now);
  assert.equal(reclaimed, 4);
  const remaining = f.all('SELECT id, upload_pending FROM attachments ORDER BY id');
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0].id, 'att-claimed');
  assert.equal(remaining[0].upload_pending, 0);
  assert.equal(f.blobs.has('cipher-valid/att-pending'), false);
  assert.equal(f.blobs.has('cipher-valid/att-claimed'), true);
});

test('deep25440 B4: bulk delete and deleteAll survive illegal blob segments', async (ctx) => {
  const f = await fixture(ctx);
  f.seedCipher('cipher-valid', { login: { username: enc(2) } });
  // Bulk pending rollback: illegal id first, valid second.
  f.seedAttachment('bad/att', 'cipher-valid', 1, Date.now());
  f.seedAttachment('att-pending', 'cipher-valid', 1, Date.now());
  f.blobs.set('cipher-valid/att-pending', new Uint8Array([1]));
  const res = await handleBulkDeleteAttachments(
    f.req({ ids: ['bad/att', 'att-pending'] }), f.env, OWNER, 'cipher-valid');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT COUNT(*) AS n FROM attachments').n, 0);
  assert.equal(f.blobs.has('cipher-valid/att-pending'), false);

  // deleteAll: completed rows, one illegal id, valid blob removed.
  f.seedAttachment('bad/att2', 'cipher-valid', 0, null);
  f.seedAttachment('att-done', 'cipher-valid', 0, null);
  f.blobs.set('cipher-valid/att-done', new Uint8Array([1]));
  await deleteAllAttachmentsForCiphers(f.env, ['cipher-valid']);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM attachments').n, 0);
  assert.equal(f.blobs.has('cipher-valid/att-done'), false);
});

test('deep25440 B6: Send scalars normalize, unknown authType fail-closed', async (ctx) => {
  const f = await fixture(ctx);
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    f.sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER,
      over.type ?? 0, enc(1), null,
      JSON.stringify(over.type === 1
        ? { fileName: enc(2), id: 'file-1', size: 3, sizeName: '3 Bytes' }
        : { text: enc(2), hidden: false }), enc(3),
      over.passwordHash ?? null, over.passwordSalt ?? null,
      over.passwordIterations ?? null, over.authType ?? 2, null,
      over.maxAccessCount ?? null, over.accessCount ?? 0,
      over.disabled ?? 0, over.hideEmail ?? null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      null, inDays(7), 0, null
    );
  };

  seedSend('send-garbage', {
    type: 'abc', authType: 99, disabled: 'false', hideEmail: 'false',
    maxAccessCount: 'abc', accessCount: 2.7, passwordIterations: 1000.9,
    passwordSalt: 'c2FsdA==', passwordHash: '$verifier',
  });
  const garbage = await getSend(f.db, 'send-garbage');
  assert.ok(garbage);
  assert.equal(garbage.type, 0);
  assert.equal(garbage.authType, 99, 'unknown authType kept verbatim');
  assert.equal(garbage.disabled, false);
  assert.equal(garbage.hideEmail, false);
  assert.equal(garbage.maxAccessCount, 0, 'garbage cap is inaccessible, not unlimited');
  assert.equal(garbage.accessCount, 2);
  assert.equal(garbage.passwordIterations, 1000);
  const denied = await validatePublicSendAccess(garbage, {});
  assert.equal(denied.ok, false, 'unknown authType fails closed');

  seedSend('send-bad-auth', { authType: 'abc' });
  const badAuth = await getSend(f.db, 'send-bad-auth');
  assert.ok(badAuth);
  assert.equal(badAuth.authType, -1, 'non-integer authType is the unknown sentinel');
  assert.equal((await validatePublicSendAccess(badAuth, {})).ok, false);

  seedSend('send-file', {
    type: 1, authType: 1, disabled: 'true', hideEmail: 1,
    maxAccessCount: 5, accessCount: -3, passwordHash: '$verifier',
  });
  const file = await getSend(f.db, 'send-file');
  assert.ok(file);
  assert.equal(file.type, 1);
  assert.equal(file.authType, 1);
  assert.equal(file.disabled, true);
  assert.equal(file.hideEmail, true);
  assert.equal(file.maxAccessCount, 5);
  assert.equal(file.accessCount, 0);
});

test('deep25440 B6: increment COALESCEs a NULL access_count', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(
    'CREATE TABLE sends(id TEXT PRIMARY KEY, access_count INTEGER, ' +
    'max_access_count INTEGER, disabled INTEGER, expiration_date TEXT, ' +
    'deletion_date TEXT, updated_at TEXT)'
  );
  sqlite.prepare('INSERT INTO sends VALUES(?,NULL,1,0,NULL,?,?)')
    .run('send-null-count', inDays(7), '2026-01-01T00:00:00.000Z');
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => ({
      success: true,
      meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
    }),
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = { prepare };
  assert.equal(await incrementSendAccessCount(db, 'send-null-count'), true);
  const row = sqlite.prepare(
    'SELECT access_count AS n FROM sends WHERE id=?').get('send-null-count') as any;
  assert.equal(row.n, 1);
  assert.equal(await incrementSendAccessCount(db, 'send-null-count'), false,
    'cap of 1 now reached');
});

test('deep25440 B7: snake_case typed names deleted in all three places', () => {
  const snake = {
    secure_note: { type: 0 },
    ssh_key: { privateKey: 'plaintext' },
    bank_account: { accountNumber: 'plaintext' },
    drivers_license: { licenseNumber: 'plaintext' },
    password_history: [{ password: 'plaintext' }],
  };
  const cipher = baseCipher({ ...snake, login: { username: enc(2) } });
  normalizeCipherForStorage(cipher);
  for (const key of Object.keys(snake)) {
    assert.equal(key in cipher, false, `storage ${key}`);
  }
  assert.equal(cipher.login.username, enc(2));

  const response: any = cipherToResponse(baseCipher({ ...snake }));
  for (const key of Object.keys(snake)) {
    assert.equal(key in response, false, `response ${key}`);
  }

  const stored = JSON.parse(buildCipherData(baseCipher({ ...snake }), null));
  for (const key of Object.keys(snake)) {
    assert.equal(key in stored, false, `buildCipherData ${key}`);
  }
});
