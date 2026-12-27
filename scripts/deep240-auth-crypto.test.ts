import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleDisableTwoFactorProvider,
  TWO_FACTOR_PROVIDER_AUTHENTICATOR,
  TWO_FACTOR_PROVIDER_YUBIKEY,
} from '../src/handlers/accounts';
import {
  handleBulkArchiveCiphers,
  handleBulkDeleteCiphers,
  handleBulkMoveCiphers,
} from '../src/handlers/ciphers';
import {
  handleCreateFileSendV2,
  handleUpdateSend,
  handleUploadSendFile,
} from '../src/handlers/sends-private';
import { decryptRecoveryPrivateKeys, encryptHybridPrivateKeyFile } from '../src/crypto/backup-v4/private-key-file';
import { decrypt as xaesDecrypt, encrypt as xaesEncrypt } from '../src/crypto/backup-v4/xaes';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import { generateHybridKeyPair, hybridDecapsulate, hybridEncapsulate } from '../src/utils/hybrid-kem';

// Deep240 shard D regressions:
// 19: DELETE /two-factor/yubikey disables only YubiKey (was: defaulted to
//     the authenticator and disabled TOTP, leaving YubiKey enabled); the
//     per-provider routes pin the provider, body type cannot redirect.
// 20: bulk move/archive/soft-delete share a 20-affected-items/hour budget;
//     past it the batch needs master-password + step-up proof, one proof
//     covers and resets; no-ops neither burn nor demand proof.
// 21: text-Send content overwrite / deletion-date extension share the
//     same 20/hour budget; identical round-trips are free. A file-Send
//     upload racing a delete reconciles the blob instead of orphaning it.
// 22: XAES CMAC cache is keyed by a domain-separated hash with TTL (never
//     the raw key); recovery bundle and combiner/component secrets are
//     zeroed on success and failure paths (source-level where the buffers
//     are not observable, functional round-trips alongside).
// 23: t() falls back to English for a key missing in the active locale.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed % 251).toString('base64')}|${Buffer.alloc(32, seed % 251).toString('base64')}|${Buffer.alloc(32, (seed + 1) % 251).toString('base64')}`;
const proofWith = (recoveryCode: string) => ({ masterPasswordHash: 'proof-hash', recoveryCode });
const DAY = 86400000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    withSession() { return db; },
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
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  const accountKey = createHash('sha256').update('240auth-account-key').digest().toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,yubikey_key1,yubikey_nfc,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'cccccccccccc',1,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const blobDeletes: string[] = [];
  let putImpl: (key: string, body: ReadableStream) => Promise<void> = async (_key, body) => {
    await new Response(body).text();
  };
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret-test-secret-test-secret-1234',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: {
      get: async () => null,
      put: (key: string, body: ReadableStream) => putImpl(key, body),
      delete: async (key: string) => { blobDeletes.push(key); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const seedCipher = (id: string, over: Record<string, unknown> = {}) => {
    const deletedAt = (over.deletedAt as string) ?? null;
    const archivedAt = (over.archivedAt as string) ?? null;
    const data = JSON.stringify({
      id, userId: OWNER, type: 1, name: enc(1), notes: null, favorite: false,
      folderId: (over.folderId as string) ?? null,
      reprompt: 0, key: null, login: { username: enc(2) },
      createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
      deletedAt, deletedDate: deletedAt, archivedAt, archivedDate: archivedAt,
    });
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) VALUES(?,?,1,?,?,NULL,0,?,0,NULL,?,?,?,?)'
    ).run(id, OWNER, (over.folderId as string) ?? null, enc(1), data,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', archivedAt, deletedAt);
  };
  const seedFolder = (id: string) => {
    sqlite.prepare(
      "INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,'2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')"
    ).run(id, OWNER, enc(5));
  };
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,0,?,NULL,?,?,NULL,NULL,NULL,0,NULL,NULL,0,0,NULL,?,?,NULL,?,0,NULL)'
    ).run(
      id, OWNER, enc(1),
      JSON.stringify(over.data ?? { text: enc(2), hidden: false }),
      enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      (over.deletionDate as string) ?? inDays(30)
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const count = (sql: string, ...args: any[]) => Number(one(sql, ...args).n);
  return {
    sqlite, env, req, seedCipher, seedFolder, seedSend, one, count, blobDeletes,
    setPut: (fn: typeof putImpl) => { putImpl = fn; },
  };
}

test('19: DELETE yubikey disables only YubiKey; body type cannot redirect per-provider routes', async (ctx) => {
  const f = await fixture(ctx);
  // Official-client shape: no type in the body.
  let res = await handleDisableTwoFactorProvider(
    f.req(proofWith(RECOVERY), 'DELETE'), f.env, OWNER, TWO_FACTOR_PROVIDER_YUBIKEY);
  assert.equal(res.status, 200, await res.clone().text());
  let row = f.one('SELECT totp_secret, yubikey_key1, yubikey_nfc FROM users WHERE id=?', OWNER);
  assert.equal(row.yubikey_key1, null, 'YubiKey disabled');
  assert.equal(row.yubikey_nfc, 0);
  assert.ok(row.totp_secret, 'TOTP stays enabled');
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY, 'step-up recovery code rotated, TOTP remains');

  // Re-arm YubiKey, then hit the authenticator route with a body type
  // pointing at YubiKey: the pinned provider wins.
  f.sqlite.prepare("UPDATE users SET yubikey_key1='cccccccccccc', yubikey_nfc=1 WHERE id=?").run(OWNER);
  res = await handleDisableTwoFactorProvider(
    f.req({ type: TWO_FACTOR_PROVIDER_YUBIKEY, ...proofWith(rotated!) }, 'DELETE'),
    f.env, OWNER, TWO_FACTOR_PROVIDER_AUTHENTICATOR);
  assert.equal(res.status, 200);
  row = f.one('SELECT totp_secret, yubikey_key1 FROM users WHERE id=?', OWNER);
  assert.equal(row.totp_secret, null, 'authenticator route disables TOTP');
  assert.equal(row.yubikey_key1, 'cccccccccccc', 'YubiKey untouched by body type');

  // Router pins both per-provider DELETE routes (source-level).
  const router = readFileSync(new URL('../src/router-authenticated.ts', import.meta.url), 'utf8');
  assert.match(router, /handleDisableTwoFactorProvider\(request, env, userId, TWO_FACTOR_PROVIDER_AUTHENTICATOR\)/);
  assert.match(router, /handleDisableTwoFactorProvider\(request, env, userId, TWO_FACTOR_PROVIDER_YUBIKEY\)/);
});

test('20: bulk soft-delete budget — 21 refused proof-less, one proof covers and resets', async (ctx) => {
  const f = await fixture(ctx);
  const ids = Array.from({ length: 21 }, (_, i) => `c${i}`);
  for (const id of ids) f.seedCipher(id);

  let res = await handleBulkDeleteCiphers(f.req({ ids }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Bulk-deleting vault items/);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers WHERE deleted_at IS NOT NULL'), 0,
    'refused batch changes nothing');

  res = await handleBulkDeleteCiphers(f.req({ ids, ...proofWith(RECOVERY) }), f.env, OWNER);
  assert.equal(res.status, 204);
  assert.equal(f.count('SELECT COUNT(*) AS n FROM ciphers WHERE deleted_at IS NOT NULL'), 21);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);

  // Allowance reset by the proof: exactly 20 more go proof-less, the
  // 21st in the window is refused again. Already-trashed ids are no-ops
  // and stay free even with the budget exhausted.
  const more = Array.from({ length: 21 }, (_, i) => `d${i}`);
  for (const id of more) f.seedCipher(id);
  res = await handleBulkDeleteCiphers(f.req({ ids: more.slice(0, 20) }), f.env, OWNER);
  assert.equal(res.status, 204, '20 within allowance');
  res = await handleBulkDeleteCiphers(f.req({ ids: [more[20]] }), f.env, OWNER);
  assert.equal(res.status, 400, '21st in window needs proof');
  res = await handleBulkDeleteCiphers(f.req({ ids }), f.env, OWNER);
  assert.equal(res.status, 204, 'already-trashed batch is a free no-op');
  assert.equal(f.one('SELECT deleted_at FROM ciphers WHERE id=?', more[20]).deleted_at, null);
});

test('20: bulk move/archive share the budget; no-ops are free', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('11111111-1111-4111-8111-111111111111');
  const archiveIds = Array.from({ length: 15 }, (_, i) => `a${i}`);
  const moveIds = Array.from({ length: 6 }, (_, i) => `m${i}`);
  for (const id of [...archiveIds, ...moveIds]) f.seedCipher(id);

  let res = await handleBulkArchiveCiphers(f.req({ ids: archiveIds }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 200, '15 archived within allowance');
  // 15 + 6 crosses the shared 20 budget even though each op alone is small.
  res = await handleBulkMoveCiphers(f.req({ ids: moveIds, folderId: '11111111-1111-4111-8111-111111111111' }), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Bulk-moving vault items/);
  assert.equal(f.count("SELECT COUNT(*) AS n FROM ciphers WHERE folder_id='11111111-1111-4111-8111-111111111111'"), 0);
  res = await handleBulkMoveCiphers(f.req({ ids: moveIds.slice(0, 5), folderId: '11111111-1111-4111-8111-111111111111' }), f.env, OWNER);
  assert.equal(res.status, 204, '15 + 5 = 20 exactly fits');
  // Budget exhausted: one more archive is refused, but re-archiving the
  // already-archived set and re-moving into the same folder are no-ops.
  f.seedCipher('extra');
  res = await handleBulkArchiveCiphers(f.req({ ids: ['extra'] }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /Bulk-archiving vault items/);
  res = await handleBulkArchiveCiphers(f.req({ ids: archiveIds }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 200, 'already-archived batch is a free no-op');
  res = await handleBulkMoveCiphers(
    f.req({ ids: moveIds.slice(0, 5), folderId: '11111111-1111-4111-8111-111111111111' }), f.env, OWNER);
  assert.equal(res.status, 204, 'already-in-folder batch is a free no-op');
  // Proof covers the refused archive and rotates the recovery code.
  res = await handleBulkArchiveCiphers(
    f.req({ ids: ['extra'], ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER);
  assert.equal(res.status, 200);
  assert.ok(f.one('SELECT archived_at FROM ciphers WHERE id=?', 'extra').archived_at);
});

test('21: text-Send overwrite budget — round-trips free, 21st rewrite needs proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1');
  const update = (body: Record<string, unknown>) =>
    handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');

  // Identical text round-trips never burn allowance.
  for (let i = 0; i < 25; i += 1) {
    const res = await update({ type: 0, text: { text: enc(2), hidden: false } });
    assert.equal(res.status, 200, `round-trip ${i}`);
  }
  for (let i = 0; i < 20; i += 1) {
    const res = await update({ type: 0, text: { text: enc(10 + i), hidden: false } });
    assert.equal(res.status, 200, `rewrite ${i + 1} within allowance`);
  }
  let res = await update({ type: 0, text: { text: enc(99), hidden: false } });
  assert.equal(res.status, 400, '21st rewrite in window needs proof');
  assert.match((await res.json() as any).message, /bulk-overwriting Send content/i);
  assert.equal(JSON.parse(f.one('SELECT data FROM sends WHERE id=?', 's1').data).text, enc(29),
    'refused rewrite changes nothing');

  res = await update({ type: 0, text: { text: enc(99), hidden: false }, ...proofWith(RECOVERY) });
  assert.equal(res.status, 200, 'proof covers the rewrite');
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
  res = await update({ type: 0, text: { text: enc(100), hidden: false } });
  assert.equal(res.status, 200, 'allowance reset by proof');
});

test('21: deletion-date extension budget — equal date free, 21st extension needs proof', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1', { deletionDate: inDays(1) });
  let stored = f.one('SELECT deletion_date FROM sends WHERE id=?', 's1').deletion_date as string;
  const update = (body: Record<string, unknown>) =>
    handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');

  // Echoing the stored date is free and unlimited.
  for (let i = 0; i < 25; i += 1) {
    const res = await update({ type: 0, deletionDate: stored });
    assert.equal(res.status, 200, `equal-date echo ${i}`);
  }
  for (let i = 0; i < 20; i += 1) {
    const next = new Date(Date.parse(stored) + DAY).toISOString();
    const res = await update({ type: 0, deletionDate: next });
    assert.equal(res.status, 200, `extension ${i + 1} within allowance`);
    stored = next;
  }
  const next = new Date(Date.parse(stored) + DAY).toISOString();
  let res = await update({ type: 0, deletionDate: next });
  assert.equal(res.status, 400, '21st extension in window needs proof');
  assert.match((await res.json() as any).message, /bulk-extending Send deletion dates/i);
  assert.equal(f.one('SELECT deletion_date FROM sends WHERE id=?', 's1').deletion_date, stored);
  res = await update({ type: 0, deletionDate: next, ...proofWith(RECOVERY) });
  assert.equal(res.status, 200, 'proof covers the extension');
});

test('21: file-Send upload racing a delete reconciles the orphan blob', async (ctx) => {
  const f = await fixture(ctx);
  const makeFileSend = async () => {
    const created = await handleCreateFileSendV2(f.req({
      type: 1, name: enc(1), key: enc(3), file: { fileName: enc(2) },
      fileLength: 7, deletionDate: inDays(7),
    }), f.env, OWNER);
    assert.equal(created.status, 200);
    const info = await created.json() as any;
    return { sendId: info.sendResponse.id as string, fileId: info.sendResponse.file.id as string };
  };
  const uploadReq = () => new Request('https://vault.test/api/x', {
    method: 'PUT', headers: { 'Content-Length': '7' }, body: 'payload',
  });

  // Normal upload still lands and deletes nothing.
  const a = await makeFileSend();
  let res = await handleUploadSendFile(uploadReq(), f.env, OWNER, a.sendId, a.fileId);
  assert.equal(res.status, 201);
  assert.deepEqual(f.blobDeletes, []);

  // Row deleted while the blob write is in flight: the upload must
  // remove the just-written blob instead of orphaning it.
  const b = await makeFileSend();
  let writtenKey = '';
  f.setPut(async (key, body) => {
    writtenKey = key;
    await new Response(body).text();
    f.sqlite.prepare('DELETE FROM sends WHERE id=?').run(b.sendId);
  });
  res = await handleUploadSendFile(uploadReq(), f.env, OWNER, b.sendId, b.fileId);
  assert.equal(res.status, 404, 'Send gone mid-upload');
  assert.deepEqual(f.blobDeletes, [writtenKey], 'orphan blob reconciled');
});

test('22: XAES round-trips across keys; cache key is a hash with TTL, never the raw key', async () => {
  const aad = new TextEncoder().encode('aad');
  for (let i = 0; i < 40; i += 1) {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await xaesEncrypt(key, new TextEncoder().encode(`msg-${i}`), aad);
    const opened = await xaesDecrypt(key, sealed, aad);
    assert.equal(new TextDecoder().decode(opened), `msg-${i}`);
    // Second use hits the cache and still derives correctly.
    const sealed2 = await xaesEncrypt(key, new TextEncoder().encode('again'), aad);
    assert.equal(new TextDecoder().decode(await xaesDecrypt(key, sealed2, aad)), 'again');
  }
  const source = readFileSync(new URL('../src/crypto/backup-v4/xaes.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /hexOf\(key\)/, 'raw key hex is not a cache key');
  assert.match(source, /bitkey-xaes-cmac-subkey-cache:v1/);
  assert.match(source, /XAES_CMAC_SUBKEY_TTL_MS/);
  assert.match(source, /expiresAt <= now/);
});

test('22: recovery decrypt returns intact keys; bundle and failure slices are zeroed', async () => {
  const pair = await generateHybridKeyPair();
  const passphrase = 'Correct horse battery staple 1!';
  const file = await encryptHybridPrivateKeyFile(
    {
      mlkemPrivateKey: pair.mlkemSecretKey,
      ecdhPrivateKey: pair.ecdhPrivateKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    },
    passphrase
  );
  const keys = await decryptRecoveryPrivateKeys(file, passphrase);
  assert.deepEqual(keys.mlkemPrivateKey, pair.mlkemSecretKey, 'returned ML-KEM key intact');
  assert.deepEqual(keys.ecdhPrivateKey, pair.ecdhPrivateKey, 'returned P-384 key intact');
  await assert.rejects(decryptRecoveryPrivateKeys(file, 'Wrong passphrase 123!'), /authentication failed/);

  const source = readFileSync(new URL('../src/crypto/backup-v4/private-key-file.ts', import.meta.url), 'utf8');
  assert.match(source, /finally \{\s*plaintext\.fill\(0\);/, 'bundle zeroed on every path');
  assert.match(source, /mlkemPrivateKey\?\.fill\(0\)/);
  assert.match(source, /ecdhPrivateKey\?\.fill\(0\)/);
});

test('22: hybrid combiner round-trips; component/combiner secrets are zeroed', async () => {
  const pair = await generateHybridKeyPair();
  const sealed = await hybridEncapsulate(pair.mlkemPublicKey, pair.ecdhPublicKey, 'backup');
  const opened = await hybridDecapsulate(
    {
      mlkemCiphertext: sealed.mlkemCiphertext,
      ecdhCiphertext: sealed.ecdhCiphertext,
      mlkemPublicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    },
    pair.mlkemSecretKey,
    pair.ecdhPrivateKey,
    'backup'
  );
  assert.deepEqual(opened, sealed.sharedSecret);
  assert.ok(pair.mlkemSecretKey.some((b) => b !== 0), "caller's long-term key not wiped");

  const source = readFileSync(new URL('../src/utils/hybrid-kem.ts', import.meta.url), 'utf8');
  assert.match(source, /ikm\.fill\(0\)/);
  assert.match(source, /prk\?\.fill\(0\)/);
  assert.equal((source.match(/mlkemSecret\.fill\(0\)/g) || []).length, 2, 'encaps+decaps wipe');
  assert.equal((source.match(/ecdhSecret\?\.fill\(0\)/g) || []).length, 2, 'encaps+decaps wipe');
  assert.match(source, /mlkemSeed\.fill\(0\)/);
});

test('23: t() falls back to English when the active locale lacks a key', async () => {
  const i18n = await import('../webapp/src/lib/i18n');
  const zh = (await import('../webapp/src/lib/i18n/locales/zh-CN')).default as Record<string, string>;
  const en = (await import('../webapp/src/lib/i18n/locales/en')).default as Record<string, string>;
  const key = 'txt_bulk_overwrite_proof_title';
  const saved = zh[key];
  try {
    delete zh[key];
    await i18n.setLocale('zh-CN');
    assert.equal(i18n.t(key), en[key], 'missing zh key renders English, not txt_*');
    assert.equal(i18n.t('txt_no_such_key_anywhere'), 'txt_no_such_key_anywhere',
      'unknown everywhere still returns the key');
  } finally {
    zh[key] = saved;
    await i18n.setLocale('en');
  }
});
