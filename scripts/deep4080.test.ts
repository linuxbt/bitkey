import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { handleUpdateProfile } from '../src/handlers/accounts';
import { bulkDeleteCiphers, buildCipherData } from '../src/services/storage-cipher-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep4080: only true leaks, no new mechanisms. DB-init late failure
// must not poison a healthy isolate; cross-site floods must not burn
// the shared login bucket; profile updates preserve an omitted hint
// and actually save name; bulk permanent delete pins the trashed
// stamp; import payload is scalar-stripped and old trash stamps are
// floored; spent download tokens / completed uploads are refused
// before buffering; TOTP enrollment guesses draw on the step-up
// budget; the web editor asks before discarding unsaved changes.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => /RETURNING/i.test(sql)
      ? { success: true, meta: { changes: 1 }, results: sqlite.prepare(sql).all(...values) }
      : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } },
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
  const env = {
    DB: db,
    JWT_SECRET: 'deep4080-test-jwt-secret-0123456789abcdef',
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, db, env };
}

test('profile update preserves omitted hint and saves name', async (ctx) => {
  const { sqlite, env } = fixture(ctx);
  await ensureStorageSchema(env.DB);
  sqlite.prepare(
    "INSERT INTO users(id,email,name,master_password_hint,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','Old','my hint','hash','key',1,6,32,4,'stamp','user','active','now','now')"
  ).run();
  const put = (body: unknown) => handleUpdateProfile(new Request('https://vault.test/api/accounts/profile', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }), env, 'u1');

  let res = await put({});
  assert.equal(res.status, 200);
  let row: any = sqlite.prepare('SELECT name, master_password_hint FROM users WHERE id=?').get('u1');
  assert.equal(row.master_password_hint, 'my hint');
  assert.equal(row.name, 'Old');

  res = await put({ name: 'New Name' });
  assert.equal(res.status, 200);
  row = sqlite.prepare('SELECT name, master_password_hint FROM users WHERE id=?').get('u1');
  assert.equal(row.name, 'New Name');
  assert.equal(row.master_password_hint, 'my hint');

  res = await put({ MasterPasswordHint: 'pascal hint' });
  assert.equal(res.status, 200);
  row = sqlite.prepare('SELECT name, master_password_hint FROM users WHERE id=?').get('u1');
  assert.equal(row.master_password_hint, 'pascal hint');
  assert.equal(row.name, 'New Name');

  res = await put({ masterPasswordHint: null });
  assert.equal(res.status, 200);
  row = sqlite.prepare('SELECT master_password_hint FROM users WHERE id=?').get('u1');
  assert.equal(row.master_password_hint, null);
});

test('bulk permanent delete pins the exact trashed stamp', async (ctx) => {
  const { sqlite, db } = fixture(ctx);
  await ensureStorageSchema(db);
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,'stamp','now','now')"
  ).run();
  const seed = (id: string, deletedAt: string) => sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,favorite,reprompt,created_at,updated_at,deleted_at) VALUES(?,'u1',1,'n','{}',0,0,'now','now',?)"
  ).run(id, deletedAt);
  seed('c1', '2026-12-20T00:00:00.000Z');
  seed('c2', '2026-12-20T00:00:00.000Z');
  const chunk = (fixed: number) => Math.max(1, 90 - fixed);
  const bump = async () => '2026-12-24T00:00:00.000Z';

  // Restored and re-trashed after the read: fresh stamp survives.
  let result = await bulkDeleteCiphers(db, chunk, bump, ['c1'], 'u1', {
    expectedDeletedAtById: new Map([['c1', '2026-12-01T00:00:00.000Z']]),
  });
  assert.deepEqual(result.deletedIds, []);
  assert.ok(sqlite.prepare('SELECT id FROM ciphers WHERE id=?').get('c1'));

  result = await bulkDeleteCiphers(db, chunk, bump, ['c1', 'c2'], 'u1', {
    expectedDeletedAtById: new Map([
      ['c1', '2026-12-20T00:00:00.000Z'],
      ['c2', '2026-12-20T00:00:00.000Z'],
    ]),
  });
  assert.deepEqual(result.deletedIds.sort(), ['c1', 'c2']);
});

test('import cipher payload strips scalar columns', () => {
  const data = JSON.parse(buildCipherData({
    id: 'c1', userId: 'u1', type: 1, folderId: 'f1', name: 'enc-name',
    notes: 'enc-notes', favorite: true, reprompt: 1, key: 'enc-key',
    login: { username: 'enc-user' },
    createdAt: 'now', updatedAt: 'now', deletedAt: 'then', deletedDate: 'then',
  } as any, 'f1'));
  assert.equal(data.name, undefined);
  assert.equal(data.notes, undefined);
  assert.equal(data.key, undefined);
  assert.equal(data.deletedAt, undefined);
  assert.equal(data.deletedDate, undefined);
  assert.equal(data.folderId, undefined);
  assert.equal(data.login.username, 'enc-user');
});

test('deep4080 static guards stay wired', () => {
  const index = read('src/index.ts');
  assert.match(index, /if \(!dbInitialized\) \{\s*\n\s*dbInitError =/);
  assert.match(index, /dbInitError && !dbInitialized/);

  const pub = read('src/router-public.ts');
  assert.match(pub, /enforcePublicRateLimit\('public-bootstrap'/);
  assert.match(pub, /enforcePublicRateLimit\('public-webauthn-options'/);
  // Disabled stubs must not deduct the shared bucket.
  const authReq = pub.slice(pub.indexOf("path === '/api/auth-requests'"), pub.indexOf("path === '/identity/connect/token'"));
  assert.doesNotMatch(authReq, /'public-sensitive'/);
  const mail = pub.slice(pub.indexOf('publicMailBackedPaths.has(path)'), pub.indexOf("path === '/api/accounts/password-hint'"));
  assert.doesNotMatch(mail, /'public-sensitive'/);
  // Origin check precedes bucket deduction for hint/register.
  const hint = pub.slice(pub.indexOf("path === '/api/accounts/password-hint'"), pub.indexOf("path === '/config'"));
  assert.ok(hint.indexOf('isSameOriginWriteRequest') < hint.indexOf('enforcePublicRateLimit'));
  const register = pub.slice(pub.indexOf("path === '/api/accounts/register' && method === 'POST'"), pub.indexOf("path === '/notifications/hub/negotiate'"));
  assert.ok(register.indexOf('isSameOriginWriteRequest') < register.indexOf('enforcePublicRateLimit'));

  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /const enrollBudget = await reserveStepUpProofBudget/);
  assert.match(accounts, /sameSecretExempt \|\| verifiedViaToken/);

  const attachments = read('src/handlers/attachments.ts');
  assert.ok(attachments.indexOf('isAttachmentDownloadTokenUsed(claims.jti)')
    < attachments.indexOf('const object = await getBlobObject(env, path)'));
  assert.ok(attachments.indexOf('SELECT upload_pending FROM attachments')
    < attachments.indexOf('const upload = await parseDirectUploadPayload'));
  const sendsPublic = read('src/handlers/sends-public.ts');
  assert.ok(sendsPublic.indexOf('isAttachmentDownloadTokenUsed(`send:${claims.jti}`)')
    < sendsPublic.indexOf('await getBlobObject(env, downloadObjectKey)'));
  const sendsPrivate = read('src/handlers/sends-private.ts');
  assert.ok(sendsPrivate.indexOf('SELECT file_upload_pending FROM sends')
    < sendsPrivate.indexOf('const upload = await parseDirectUploadPayload'));

  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /checksumOnlyRepair && attachmentMetadataChanged/);
  assert.match(ciphers, /const aKeys = Object\.keys\(a as Record<string, unknown>\);/);
  assert.match(ciphers, /expectedDeletedAtById/);

  const imp = read('src/handlers/import.ts');
  assert.match(imp, /deletedFloor/);
  assert.match(imp, /buildCipherData\(cipher, cipher\.folderId \?\? null\)/);
  assert.match(read('shared/cipher-blob.ts'), /Object\.keys\(JSON\.parse\(data as string\)\)\.length !== 3/);

  const vaultPage = read('webapp/src/components/VaultPage.tsx');
  assert.match(vaultPage, /txt_discard_unsaved_changes/);
  assert.match(vaultPage, /beforeunload/);
  assert.match(vaultPage, /requestDiscardDraft/);

  for (const guide of ['Bitkey-新手部署教程.md', 'Bitkey-Beginners-Guide.md']) {
    const text = read(guide);
    assert.ok((text.match(/--lockfile-registry/g) ?? []).length >= 3, guide);
  }
});
