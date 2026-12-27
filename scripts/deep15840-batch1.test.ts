import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleGetApiKey,
  handleGetTwoFactorAuthenticator,
  handleGetTwoFactorYubiKey,
  handleRegister,
  handleRotateApiKey,
  handleSetKeys,
} from '../src/handlers/accounts';
import { handlePublicDownloadAttachment } from '../src/handlers/attachments';
import { cipherToResponse } from '../src/handlers/ciphers';
import { handleUpdateDeviceToken } from '../src/handlers/devices';
import { handleDeleteSend } from '../src/handlers/sends-private';
import { resetAuditSamplingForTests } from '../src/services/audit-events';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import {
  claimSendFileUpload,
  completeClaimedSendFileUpload,
  deleteSend,
  retrySendFileUpload,
} from '../src/services/storage-send-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';
import { createFileDownloadToken } from '../src/utils/jwt';

// deep25440 G4: registration probes the RSA SPKI for real; fixture
// must be a genuine RSA-2048 public key, not shape-only filler.
const RSA2048_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8mE313D3ObmAjyJR1i3WIPTuDWc0Ue/RkK5Y54r/wRG+m8PCYq+bBurDUAL4vaPcOxSsAIwpK6jOXO8YQIuKYo8LEPSqsX8tUetC8RdQdQd/j2EIYHATCI3J3SN2UJp1kO7LnMiZlYVw2U6pP6xN56lTrTLYePhK1UDqdkwvsS0PVAidV6SXrHaIUKHjMP40CusTl7QeVgJemhuf5fu4JfWXtKZDE2jKxvHs3nt1JeV1z41I4XmE/rncTm7l7dCoVqLEwPZ7CQKfh0WbVo5P+BCzdd+/jeIkblm/DMMDvHyiaPvHOTfBECTQxquyRThJ2Bh/S18BmXHbxsi8QBUCQIDAQAB';

// deep15840 batch 1 (server): setup-key/invite registration failures
// leave sampled audit (reason only, config errors stay explicit);
// api-key view / keys no-op / no-factor disclose audits are sampled
// while real changes/disclosures stay unsampled; push-token changes
// leave sampled audit; public attachment download refuses pending
// uploads before blob fetch / token consumption; Send single delete
// honors the RETURNING result; send-repo json_extract is
// json_valid-guarded; cipherToResponse strips snake_case aliases.

const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const diverseKey = (step: number, offset: number) =>
  createHash('sha256').update(`diverse-${step}-${offset}`).digest().toString('base64'); // arithmetic progression is low-entropy now
const wrappedKey = (a: string, b: string, c: string) =>
  `2.${Buffer.alloc(16, a.charCodeAt(0)).toString('base64')}|${Buffer.alloc(80, b.charCodeAt(0)).toString('base64')}|${Buffer.alloc(32, c.charCodeAt(0)).toString('base64')}`; // canonical segments

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  let kvGets = 0;
  const env = {
    DB: db,
    JWT_SECRET: 'deep15840-test-jwt-secret-with-32-plus-chars',
    ACCOUNT_ENCRYPTION_KEY: diverseKey(7, 1),
    ATTACHMENTS_KV: {
      put: async () => {},
      getWithMetadata: async () => {
        kvGets += 1;
        return { value: new TextEncoder().encode('blob-bytes').buffer, metadata: { contentType: 'application/octet-stream' } };
      },
      delete: async () => {},
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/x', method = 'POST', headers: Record<string, string> = {}) =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const rows = (table: string) => sqlite.prepare(`SELECT * FROM ${table}`).all() as any[];
  const audits = (action: string) => rows('audit_logs').filter((row) => row.action === action);
  return { sqlite, db, env, req, rows, audits, kvGets: () => kvGets };
}

const registerBody = (extra: Record<string, unknown> = {}) => ({
  email: 'new@example.test',
  masterPasswordHash: `${'A'.repeat(43)}=`,
  key: wrappedKey('A', 'B', 'C'),
  keys: { publicKey: RSA2048_SPKI, encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}` },
  ...extra,
});

test('deep15840 1: setup-key/invite failures sampled (reason only); config errors explicit', async (ctx) => {
  const f = await fixture(ctx);
  const setupKey = randomBytes(32).toString('hex');
  const setupEnv = {
    ...f.env,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ADMIN_SETUP_KEY: setupKey,
  } as Env;
  f.sqlite.exec('DELETE FROM users');

  // Wrong setup key twice: one sampled audit row, reason only.
  resetAuditSamplingForTests();
  for (let i = 0; i < 2; i += 1) {
    const res = await handleRegister(
      f.req(registerBody({ adminSetupKey: 'wrong-submitted-value' }), '/api/accounts/register'),
      setupEnv);
    assert.equal(res.status, 403);
  }
  let audit = f.audits('user.register.setup_key.failed');
  assert.equal(audit.length, 1, 'repeats coalesce in the sample window');
  assert.equal(JSON.parse(audit[0].metadata).reason, 'setup_key_invalid');
  assert.ok(!audit[0].metadata.includes('wrong-submitted-value'),
    'submitted value never lands in the audit log');
  assert.ok(!audit[0].metadata.includes('new@example.test'),
    'submitted email is not recorded either');

  // Missing setup key: distinct reason after a fresh window.
  resetAuditSamplingForTests();
  assert.equal((await handleRegister(
    f.req(registerBody(), '/api/accounts/register'), setupEnv)).status, 403);
  audit = f.audits('user.register.setup_key.failed');
  assert.equal(audit.length, 2);
  assert.equal(JSON.parse(audit[1].metadata).reason, 'setup_key_missing');

  // Configuration errors stay explicit for owner troubleshooting
  // and write no failure audit.
  resetAuditSamplingForTests();
  const unset = await handleRegister(
    f.req(registerBody({ adminSetupKey: setupKey }), '/api/accounts/register'),
    { ...setupEnv, ADMIN_SETUP_KEY: undefined } as Env);
  assert.equal(unset.status, 403);
  assert.match(await unset.text(), /disabled until the deployer sets ADMIN_SETUP_KEY/);
  const short = await handleRegister(
    f.req(registerBody({ adminSetupKey: setupKey }), '/api/accounts/register'),
    { ...setupEnv, ADMIN_SETUP_KEY: 'short' } as Env);
  assert.equal(short.status, 403);
  assert.match(await short.text(), /ADMIN_SETUP_KEY must be at least/);
  assert.equal(f.audits('user.register.setup_key.failed').length, 2,
    'config errors are not audited as key failures');

  // Invite failures: same sampled treatment.
  f.sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active','now','now')"
  ).run(OWNER);
  (globalThis as any).__BITKEY_ENABLE_INVITES__ = true;
  ctx.after(() => { delete (globalThis as any).__BITKEY_ENABLE_INVITES__; });
  resetAuditSamplingForTests();
  for (let i = 0; i < 2; i += 1) {
    const res = await handleRegister(
      f.req(registerBody({ inviteCode: 'bogus-invite-code' }), '/api/accounts/register'),
      f.env);
    assert.equal(res.status, 403);
  }
  audit = f.audits('user.register.invite.failed');
  assert.equal(audit.length, 1);
  assert.equal(JSON.parse(audit[0].metadata).reason, 'invite_invalid_or_expired');
  assert.ok(!audit[0].metadata.includes('bogus-invite-code'));
  resetAuditSamplingForTests();
  assert.equal((await handleRegister(
    f.req(registerBody(), '/api/accounts/register'), f.env)).status, 403);
  audit = f.audits('user.register.invite.failed');
  assert.equal(audit.length, 2);
  assert.equal(JSON.parse(audit[1].metadata).reason, 'invite_missing');
});

function totpToken(secret: string, counterOffset = 0): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0; let value = 0; const secretBytes: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char); bits += 5;
    if (bits >= 8) { secretBytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000) + counterOffset;
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', Buffer.from(secretBytes)).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  return String(((digest[offset] & 0x7f) << 24 | digest[offset + 1] << 16
    | digest[offset + 2] << 8 | digest[offset + 3]) % 1000000).padStart(6, '0');
}

test('deep15840 2: api-key view / keys no-op / no-factor disclose sampled, real changes not', async (ctx) => {
  const f = await fixture(ctx);
  const user = {
    id: OWNER, email: 'owner@example.test', masterPasswordHash: 'hash',
    key: wrappedKey('A', 'B', 'C'), privateKey: `7.${Buffer.alloc(80, 4).toString('base64')}`, publicKey: RSA2048_SPKI,
    accountSignatures: null, apiKey: 'stored-hash',
    totpSecret: null, totpRecoveryCode: null,
    yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null,
    yubikeyKey4: null, yubikeyKey5: null, yubikeyNfc: false,
    securityStamp: 'stamp', role: 'user', status: 'active', updatedAt: 'now',
  } as unknown as User;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => {});
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => 'now');
  ctx.mock.method(StorageService.prototype, 'clearUserKeyId', async () => {});

  // api-key view: sampled.
  resetAuditSamplingForTests();
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await handleGetApiKey(
      f.req({ masterPasswordHash: 'hash' }, '/api/accounts/api-key'), f.env, OWNER)).status, 200);
  }
  assert.equal(f.audits('account.api_key.view').length, 1);
  // create + rotate: unsampled even inside the window.
  user.apiKey = null;
  assert.equal((await handleGetApiKey(
    f.req({ masterPasswordHash: 'hash' }, '/api/accounts/api-key'), f.env, OWNER)).status, 200);
  assert.equal((await handleRotateApiKey(
    f.req({ masterPasswordHash: 'hash' }, '/api/accounts/rotate-api-key'), f.env, OWNER)).status, 200);
  assert.equal((await handleRotateApiKey(
    f.req({ masterPasswordHash: 'hash' }, '/api/accounts/rotate-api-key'), f.env, OWNER)).status, 200);
  assert.equal(f.audits('account.api_key.create').length, 1);
  assert.equal(f.audits('account.api_key.rotate').length, 2, 'rotates are never sampled away');

  // keys no-op: sampled; real rotation: unsampled.
  resetAuditSamplingForTests();
  const sameKeys = {
    masterPasswordHash: 'hash',
    key: wrappedKey('A', 'B', 'C'),
    encryptedPrivateKey: `7.${Buffer.alloc(80, 4).toString('base64')}`,
    publicKey: RSA2048_SPKI,
  };
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await handleSetKeys(
      f.req(sameKeys, '/api/accounts/keys'), f.env, OWNER)).status, 200);
  }
  assert.equal(f.audits('account.keys.update').length, 1, 'no-op repeats coalesce');
  assert.equal((await handleSetKeys(
    f.req({ ...sameKeys, key: wrappedKey('D', 'E', 'F') }, '/api/accounts/keys'),
    f.env, OWNER)).status, 200);
  assert.equal(f.audits('account.keys.update').length, 2,
    'a real key change is audited immediately');

  // No-factor authenticator disclose: sampled.
  resetAuditSamplingForTests();
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await handleGetTwoFactorAuthenticator(
      f.req({ masterPasswordHash: 'hash' }, '/api/two-factor/get-authenticator'),
      f.env, OWNER)).status, 200);
  }
  assert.equal(f.audits('two_factor.authenticator.disclose').length, 1);
  // Enrolled-secret disclose: unsampled (fresh TOTP proof each time).
  user.totpSecret = 'JBSWY3DPEHPK3PXP';
  for (const offset of [-1, 0]) {
    const res = await handleGetTwoFactorAuthenticator(
      f.req({ masterPasswordHash: 'hash', currentTotpToken: totpToken(user.totpSecret, offset) },
        '/api/two-factor/get-authenticator'), f.env, OWNER);
    assert.equal(res.status, 200, await res.clone().text());
  }
  assert.equal(f.audits('two_factor.authenticator.disclose').length, 3,
    'enrolled discloses are never sampled away');
  user.totpSecret = null;

  // No-factor, non-admin yubikey disclose: sampled. Admin (Yubico
  // credentials in the response): unsampled.
  resetAuditSamplingForTests();
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await handleGetTwoFactorYubiKey(
      f.req({ masterPasswordHash: 'hash' }, '/api/two-factor/get-yubikey'),
      f.env, OWNER)).status, 200);
  }
  assert.equal(f.audits('two_factor.yubikey.disclose').length, 1);
  user.role = 'admin';
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await handleGetTwoFactorYubiKey(
      f.req({ masterPasswordHash: 'hash' }, '/api/two-factor/get-yubikey'),
      f.env, OWNER)).status, 200);
  }
  assert.equal(f.audits('two_factor.yubikey.disclose').length, 3,
    'admin credential disclose is never sampled away');
});

test('deep15840 3: push-token change leaves sampled audit, unchanged does not', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO devices(user_id,device_identifier,name,type,push_uuid,push_token,banned,created_at,updated_at) VALUES(?,'device-1','phone',0,'uuid-1','token-old',0,'now','now')"
  ).run(OWNER);
  const update = (pushToken: string) => handleUpdateDeviceToken(
    f.req({ pushToken }, '/api/devices/identifier/device-1/token', 'PUT',
      { 'X-NodeWarden-Acting-Device-Id': 'device-1' }),
    f.env, OWNER, 'device-1');

  resetAuditSamplingForTests();
  assert.equal((await update('token-old')).status, 200);
  assert.equal(f.audits('device.push_token.update').length, 0, 'unchanged token is not an event');
  assert.equal((await update('token-new-a')).status, 200);
  assert.equal(f.audits('device.push_token.update').length, 1);
  assert.ok(!f.audits('device.push_token.update')[0].metadata.includes('token-new-a'),
    'token value never lands in the audit log');
  // Flip-flopping inside the window coalesces.
  assert.equal((await update('token-new-b')).status, 200);
  assert.equal((await update('token-new-a')).status, 200);
  assert.equal(f.audits('device.push_token.update').length, 1);

  // The identity-login path carries the same sampled audit.
  const identity = readFileSync(new URL('../src/handlers/identity.ts', import.meta.url), 'utf8');
  assert.match(identity, /action: 'device\.push_token\.update'/);
  assert.match(identity, /if \(tokenChanged && registered\)/);
});

test('deep15840 4: public download refuses pending upload before blob/token use', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES('a1','c1','a.bin',10,'10','7.AA==',1,?)"
  ).run(Date.now());
  const token = await createFileDownloadToken('c1', 'a1', f.env.JWT_SECRET, 'stamp');
  const download = () => handlePublicDownloadAttachment(
    new Request(`https://vault.test/api/attachments/c1/a1?token=${encodeURIComponent(token)}`),
    f.env, 'c1', 'a1');

  for (const state of [1, 2]) {
    f.sqlite.prepare('UPDATE attachments SET upload_pending = ? WHERE id = ?').run(state, 'a1');
    const res = await download();
    assert.equal(res.status, 404, `upload_pending=${state}`);
  }
  assert.equal(f.kvGets(), 0, 'blob is not fetched while the upload is pending');

  // The single-use token was not burned: once the upload completes
  // the same ticket downloads, and only once.
  f.sqlite.prepare('UPDATE attachments SET upload_pending = 0 WHERE id = ?').run('a1');
  const ok = await download();
  assert.equal(ok.status, 200);
  assert.equal(await ok.text(), 'blob-bytes');
  assert.equal((await download()).status, 401, 'token is single-use after a real download');
});

test('deep15840 5/6: deleteSend RETURNING result; json_valid guards', async (ctx) => {
  const f = await fixture(ctx);
  const seedSend = (id: string, data: string, pending = 0) => f.sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date,file_upload_pending) VALUES(?,?,1,?,?,?,? ,?,?,?)'
  ).run(id, OWNER, enc(1), data, enc(2),
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
    new Date(Date.now() + 86400000).toISOString(), pending);

  seedSend('s1', JSON.stringify({ id: 'file-1', size: 3 }));
  assert.equal(await deleteSend(f.db, 's1', OWNER), true, 'row deleted');
  assert.equal(await deleteSend(f.db, 's1', OWNER), false, 'already gone');
  assert.equal(await deleteSend(f.db, 's1', 'someone-else'), false);

  // Handler: concurrent delete (deleteSend false) answers 200 with
  // no revision bump and no send.delete audit.
  seedSend('s2', JSON.stringify({ id: 'file-2', size: 3 }));
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'deleteSend', async () => false);
  let revisionBumps = 0;
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate',
    async () => { revisionBumps += 1; return 'now'; });
  const res = await handleDeleteSend(
    f.req({ masterPasswordHash: 'hash' }, '/api/sends/s2', 'DELETE'), f.env, OWNER, 's2');
  assert.equal(res.status, 200);
  assert.equal(revisionBumps, 0, 'no revision bump for a deletion this call did not do');
  assert.equal(f.audits('send.delete').length, 0, 'no audit for a deletion this call did not do');

  // Corrupt stored data: claim/retry/complete read as no-match,
  // never throw. (Quota triggers dropped to seed the legacy row.)
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_insert');
  f.sqlite.exec('DROP TRIGGER IF EXISTS quota_sends_update');
  f.sqlite.exec('DROP TRIGGER IF EXISTS instance_sends_insert');
  f.sqlite.exec('DROP TRIGGER IF EXISTS instance_sends_update');
  seedSend('bad', 'not-json{', 1);
  assert.equal(await claimSendFileUpload(f.db, 'bad', OWNER, 'file-x'), false);
  f.sqlite.prepare("UPDATE sends SET file_upload_pending = 2 WHERE id = 'bad'").run();
  await retrySendFileUpload(f.db, 'bad', OWNER, 'file-x');
  assert.equal(
    (f.sqlite.prepare("SELECT file_upload_pending AS p FROM sends WHERE id = 'bad'").get() as any).p,
    2, 'retry on corrupt data changes nothing');
  assert.equal(await completeClaimedSendFileUpload(f.db, 'bad', OWNER, 'file-x'), false);

  // Valid data still claims/completes exactly as before.
  seedSend('good', JSON.stringify({ id: 'file-3', size: 3 }), 1);
  assert.equal(await claimSendFileUpload(f.db, 'good', OWNER, 'file-3'), true);
  assert.equal(await completeClaimedSendFileUpload(f.db, 'good', OWNER, 'file-3'), true);
});

test('deep15840 7: cipherToResponse strips snake_case server aliases', () => {
  const response: any = cipherToResponse({
    id: 'c1', userId: OWNER, type: 1, name: enc(1), notes: null, key: null,
    folderId: null, favorite: false, reprompt: 0,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-02T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    login: { username: enc(2), password: enc(3), uris: [] },
    user_id: 'attacker', folder_id: 'attacker', organization_id: 'attacker',
    collection_ids: ['attacker'], view_password: false,
    organization_use_totp: true, encrypted_for: 'attacker',
    creation_date: '1999-01-01', revision_date: '1999-01-01',
    last_known_revision_date: '1999-01-01', created_at: '1999-01-01',
    updated_at: '1999-01-01', archived_at: '1999-01-01',
    archived_date: '1999-01-01', deleted_at: '1999-01-01',
    deleted_date: '1999-01-01',
  } as any, []);
  for (const alias of [
    'user_id', 'folder_id', 'organization_id', 'collection_ids',
    'view_password', 'organization_use_totp', 'encrypted_for',
    'creation_date', 'revision_date', 'last_known_revision_date',
    'created_at', 'updated_at', 'archived_at', 'archived_date',
    'deleted_at', 'deleted_date',
  ]) {
    assert.equal(alias in response, false, `${alias} must not reach the wire`);
  }
  assert.equal(response.organizationId, null);
  assert.equal(response.creationDate, '2026-01-01T00:00:00.000Z');
  assert.equal(response.deletedDate, null);
});
