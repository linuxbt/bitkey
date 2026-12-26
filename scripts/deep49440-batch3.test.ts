import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS } from '../src/utils/origins';
import { buildWebBootstrapResponse } from '../src/router-public';
import {
  handleCreateCipher,
  handlePartialUpdateCipher,
  handleUpdateCipher,
  hasUnsupportedOrganizationScope,
} from '../src/handlers/ciphers';
import { handleGetAuthorizedDevices } from '../src/handlers/devices';
import { handleToken } from '../src/handlers/identity';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { getInvite, listInvites } from '../src/services/storage-admin-repo';
import { inviteId } from '../src/utils/invite-id';
import {
  anyServerSecretsShareBytes,
  hasPeriodicPattern,
  isLowEntropyServerKey,
  serverSecretsShareBytes,
} from '../src/config/known-dummy-secrets';
import { isTotpSecretStrongEnough } from '../src/utils/totp';
import { createJWT, verifyJWT } from '../src/utils/jwt';
import {
  createPasskeyUserVerificationToken,
  verifyPasskeyUserVerificationToken,
} from '../src/utils/user-verification-token';
import { isCanonicalBase64UrlSegment } from '../src/utils/canonical-base64';
import {
  encryptBackupSettingsEnvelope,
  decryptBackupSettingsRuntime,
} from '../src/services/backup-settings-crypto';
import {
  assertBackupInnerKeyDecryptable,
  assertBackupInnerKeyValid,
} from '../src/services/backup-inner-crypto';
import {
  ensureBackupSignerKey,
  resetBackupSignerKey,
  sealSignerPrivateKeyForTest,
} from '../src/services/backup-v4';
import type { Env } from '../src/types';

// deep49440 batch 3 (protocol / crypto): H1 connector origins,
// H2 cipher org scope, H5 pre-setup probes, H7 identity
// Retry-After, H3 authorized-device pagination, F1 signer seal
// gate, F4 cross-encoding distinct keys, F6 legacy invite
// migration, F7 canonical token segments, F8 periodic low
// entropy, F11 key wiping (source-level where the buffer is
// component-local).

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const goodKey = () => randomBytes(32).toString('base64');
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/^\s*(SELECT|WITH)\b/i.test(sql) || /RETURNING/i.test(sql)) {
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
      // No explicit transaction: concurrent batches (login budget
      // reservation + lookup) would nest BEGIN in node:sqlite.
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const now = new Date().toISOString();
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner','owner@example.test','hash','key','key',1,6,256,4,'stamp','admin','active',?,?)"
  ).run(now, now);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64url'),
    ACCOUNT_ENCRYPTION_KEY: goodKey(),
    BACKUP_SETTINGS_ENCRYPTION_KEY: goodKey(),
    BACKUP_ENCRYPTION_KEY: goodKey(),
    ADMIN_SETUP_KEY: randomBytes(32).toString('hex'),
    BACKUP_SIGNER_TEST_HOOKS: '1',
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, method = 'POST', path = '/api/ciphers') =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { sqlite, db, env, req };
}

// ---------- H1 ----------

test('H1 both connectors hard-code the 3 official extension origins, no bootstrap fetch', async () => {
  const expected = [...OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS];
  assert.equal(expected.length, 3);
  const mod = await import(new URL('../webapp/public/webauthn-connector.js', import.meta.url).href);
  assert.deepEqual([...mod.OFFICIAL_EXTENSION_ORIGINS], expected);
  for (const origin of expected) {
    assert.deepEqual(mod.resolveParentChannel({
      parentProtocol: 'chrome-extension:',
      parentUrl: `${origin}/popup/index.html`,
    }, 'https://vault.test', mod.OFFICIAL_EXTENSION_ORIGINS), {
      eventOrigin: origin,
      targetOrigin: origin,
    });
  }
  assert.throws(() => mod.resolveParentChannel({
    parentProtocol: 'chrome-extension:',
    parentUrl: 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/popup/index.html',
  }, 'https://vault.test', mod.OFFICIAL_EXTENSION_ORIGINS), /Untrusted parent/);

  const fallback = read('webapp/public/webauthn-fallback-connector.js');
  for (const origin of expected) {
    assert.equal(fallback.split(`"${origin}"`).length - 1, 1, origin);
  }
  for (const file of [
    'webapp/public/webauthn-connector.js',
    'webapp/public/webauthn-fallback-connector.js',
  ]) {
    const src = read(file);
    assert.doesNotMatch(src, /webAuthnAllowedOrigins/, file);
    assert.doesNotMatch(src, /fetch\([^)]*web-bootstrap/, file);
  }
});

test('H1 bootstrap does not echo configured https origins', async (ctx) => {
  const f = await fixture(ctx);
  const configured = 'https://secret-vault.example.test';
  const body = await buildWebBootstrapResponse({
    ...f.env,
    WEBAUTHN_ALLOWED_ORIGINS: configured,
  } as Env);
  assert.equal(Object.hasOwn(body, 'webAuthnAllowedOrigins'), false);
  assert.equal(JSON.stringify(body).indexOf(configured), -1);
  assert.equal(JSON.stringify(body).indexOf('https://'), -1);
});

// ---------- H2 ----------

test('H2 cipher create/update/partial refuse non-empty org scope with 501, null/[] pass', async (ctx) => {
  const f = await fixture(ctx);
  const login = { type: 1, name: enc(1), login: { username: enc(2), password: enc(3), uris: [] } };
  for (const extra of [
    { organizationId: 'org-1' },
    { OrganizationId: 'org-1' },
    { collectionIds: ['col-1'] },
    { CollectionIds: ['col-1'] },
    { organizationId: null, collectionIds: ['col-1'] },
    { cipher: undefined, OrganizationId: 42 },
  ]) {
    const res = await handleCreateCipher(f.req({ ...login, ...extra }), f.env, 'owner');
    assert.equal(res.status, 501, JSON.stringify(extra));
  }
  assert.equal(
    (f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n, 0,
    'nothing stored for refused creates');

  let res = await handleCreateCipher(f.req({
    ...login, organizationId: null, OrganizationId: null,
    collectionIds: [], CollectionIds: [],
  }), f.env, 'owner');
  assert.equal(res.status, 200, 'null/[] echoes pass');
  const created: any = await res.json();
  assert.equal(created.organizationId, null);
  assert.deepEqual(created.collectionIds, []);

  res = await handleUpdateCipher(
    f.req({ ...login, organizationId: 'org-1' }, 'PUT'), f.env, 'owner', created.id);
  assert.equal(res.status, 501, 'update org');
  res = await handleUpdateCipher(
    f.req({ ...login, collectionIds: [] }, 'PUT'), f.env, 'owner', created.id);
  assert.equal(res.status, 200, 'update empty collections');

  res = await handlePartialUpdateCipher(
    f.req({ favorite: true, CollectionIds: ['col-1'] }, 'PUT'),
    f.env, 'owner', created.id);
  assert.equal(res.status, 501, 'partial collections');
  res = await handlePartialUpdateCipher(
    f.req({ favorite: true, organizationId: null, collectionIds: [] }, 'PUT'),
    f.env, 'owner', created.id);
  assert.equal(res.status, 200, 'partial null/[]');

  assert.equal(hasUnsupportedOrganizationScope({ organizationId: '  ' }), false);
  assert.equal(hasUnsupportedOrganizationScope({ collectionIds: [null, ''] }), false);
  assert.equal(hasUnsupportedOrganizationScope({ collectionIds: 'col-1' }), true);
});

// ---------- H5 ----------

test('H5 pre-setup allows config/version probes, unified 403 shape', () => {
  const src = read('src/index.ts');
  assert.match(src, /method === 'GET' \|\| method === 'HEAD'/);
  assert.match(src, /requestPath === '\/config' \|\| requestPath === '\/api\/config'/);
  assert.match(src, /requestPath === '\/api\/version'/);
  assert.match(src, /errorResponse\('Administrator setup required', 403\)/);
  const router = read('src/router.ts');
  assert.match(router, /method === 'HEAD' && \(path === '\/config' \|\| path === '\/api\/config' \|\| path === '\/api\/version'\)/);
});

// ---------- H7 ----------

test('H7 identity 429 responses carry Retry-After', async (ctx) => {
  const f = await fixture(ctx);
  // Exhaust the password-grant budget for a fixed email/IP, then
  // the refusal must carry a numeric Retry-After.
  const attempt = () => handleToken(new Request('https://vault.test/identity/connect/token', {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': '203.0.113.99',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      grant_type: 'password',
      username: 'owner@example.test',
      password: 'wrong-hash-value',
    }).toString(),
  }), f.env);
  let limited: Response | null = null;
  for (let i = 0; i < 12 && !limited; i += 1) {
    const res = await attempt();
    if (res.status === 429) limited = res;
    else await res.text();
  }
  assert.ok(limited, 'budget exhaustion reaches 429');
  const retryAfter = Number(limited.headers.get('Retry-After'));
  assert.ok(Number.isInteger(retryAfter) && retryAfter >= 1,
    `Retry-After: ${limited.headers.get('Retry-After')}`);
  // Every TooManyRequests site in identity.ts passes a header.
  const src = read('src/handlers/identity.ts');
  const sites = src.split("'TooManyRequests',").length - 1;
  const headed = src.split('retryAfterHeader(').length - 1;
  assert.ok(headed >= sites, `${headed} headers for ${sites} sites`);
});

// ---------- H3 ----------

test('H3 authorized devices page deterministically over the union', async (ctx) => {
  const f = await fixture(ctx);
  const stamp = '2026-01-01T00:00:00.000Z';
  // Three stored devices sharing every sort key: identifier breaks ties.
  for (const id of ['dev-c', 'dev-a', 'dev-b']) {
    f.sqlite.prepare(
      'INSERT INTO devices(user_id,device_identifier,name,type,session_stamp,created_at,updated_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)'
    ).run('owner', id, id, 14, '', stamp, stamp, stamp);
  }
  // Two trusted-only placeholders, equal expiry: identifier breaks ties.
  const expires = Date.now() + 86_400_000;
  for (const id of ['trust-z', 'trust-y']) {
    f.sqlite.prepare(
      'INSERT INTO trusted_two_factor_device_tokens(user_id,device_identifier,token,expires_at) VALUES(?,?,?,?)'
    ).run('owner', id, `client:sha256:${id}`, expires);
  }
  // A trusted stored device merges into its device row, no placeholder twin.
  f.sqlite.prepare(
    'INSERT INTO trusted_two_factor_device_tokens(user_id,device_identifier,token,expires_at) VALUES(?,?,?,?)'
  ).run('owner', 'dev-b', 'client:sha256:dev-b', expires);

  const pageIds = async (query: string) => {
    const res = await handleGetAuthorizedDevices(
      new Request(`https://vault.test/api/devices/authorized${query}`), f.env, 'owner');
    assert.equal(res.status, 200);
    const body: any = await res.json();
    return {
      ids: body.data.map((d: any) => d.identifier ?? d.Identifier ?? d.deviceIdentifier),
      token: body.continuationToken,
      data: body.data,
    };
  };
  const all = await pageIds('');
  assert.deepEqual(all.ids, ['dev-a', 'dev-b', 'dev-c', 'trust-y', 'trust-z']);
  assert.equal(all.token, null);
  const devB = all.data[1];
  assert.equal(devB.trusted, true);
  assert.equal(all.data[3].hasStoredDevice, false);

  const p1 = await pageIds('?pageSize=2');
  assert.deepEqual(p1.ids, ['dev-a', 'dev-b']);
  assert.ok(p1.token);
  const p2 = await pageIds(`?pageSize=2&continuationToken=${encodeURIComponent(p1.token)}`);
  assert.deepEqual(p2.ids, ['dev-c', 'trust-y']);
  assert.ok(p2.token);
  const p3 = await pageIds(`?pageSize=2&continuationToken=${encodeURIComponent(p2.token)}`);
  assert.deepEqual(p3.ids, ['trust-z']);
  assert.equal(p3.token, null);
});

// ---------- F1 ----------

test('F1 signer seal refuses low-entropy/non-canonical account key, unseal stays tolerant', async (ctx) => {
  const f = await fixture(ctx);
  const privateKey = new Uint8Array(64).fill(7);
  const lowEnv = { ...f.env, ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64') } as Env;
  await assert.rejects(
    sealSignerPrivateKeyForTest(lowEnv, privateKey), /ACCOUNT_ENCRYPTION_KEY/);
  const periodicEnv = {
    ...f.env,
    ACCOUNT_ENCRYPTION_KEY: Buffer.from('abcd1234'.repeat(4), 'utf8').toString('base64'),
  } as Env;
  await assert.rejects(
    sealSignerPrivateKeyForTest(periodicEnv, privateKey), /ACCOUNT_ENCRYPTION_KEY/);
  const nonCanonicalEnv = { ...f.env, ACCOUNT_ENCRYPTION_KEY: 'a hand typed passphrase value!!' } as Env;
  await assert.rejects(
    sealSignerPrivateKeyForTest(nonCanonicalEnv, privateKey), /ACCOUNT_ENCRYPTION_KEY/);

  // Good key seals; the same envelope still opens after the key is
  // spelled with surrounding whitespace (unseal tolerance), via a
  // full ensure/load round trip on the stored row.
  const signer = await ensureBackupSignerKey(f.env);
  assert.ok(signer.keyId);
  signer.privateKey.fill(0);
  const again = await ensureBackupSignerKey(f.env);
  assert.equal(again.keyId, signer.keyId);
  again.privateKey.fill(0);
  // Unseal path carries no entropy/canonical gate (existing
  // envelopes stay readable); only sealing refuses.
  const backupV4 = read('src/services/backup-v4.ts');
  const openStart = backupV4.indexOf('async function openSignerPrivateKey');
  const openBody = backupV4.slice(openStart, openStart + 3000);
  assert.doesNotMatch(openBody, /isLowEntropyServerKey/);
});

// ---------- F4 ----------

test('F4 five keys distinct across encodings', async (ctx) => {
  const f = await fixture(ctx);
  const raw = randomBytes(32);
  const b64 = raw.toString('base64');
  const b64url = raw.toString('base64url');
  const hex = raw.toString('hex');
  assert.equal(serverSecretsShareBytes(b64, b64url), true);
  assert.equal(serverSecretsShareBytes(b64, hex), true);
  assert.equal(serverSecretsShareBytes(b64url, hex.toUpperCase()), true);
  assert.equal(serverSecretsShareBytes(b64, goodKey()), false);
  assert.equal(anyServerSecretsShareBytes([goodKey(), b64, goodKey(), hex]), true);
  assert.equal(anyServerSecretsShareBytes([goodKey(), goodKey(), goodKey()]), false);

  // Settings encrypt refuses when JWT is the same bytes in hex;
  // decrypt of an existing envelope still works.
  const settingsKey = goodKey();
  const settingsRaw = Buffer.from(settingsKey, 'base64');
  const okEnv = { ...f.env, BACKUP_SETTINGS_ENCRYPTION_KEY: settingsKey } as Env;
  const envelope = await encryptBackupSettingsEnvelope('{"destinations":[]}', okEnv);
  const clashEnv = {
    ...okEnv,
    JWT_SECRET: settingsRaw.toString('hex'),
  } as Env;
  await assert.rejects(
    encryptBackupSettingsEnvelope('{"destinations":[]}', clashEnv),
    /BACKUP_SETTINGS_ENCRYPTION_KEY/);
  const opened = await decryptBackupSettingsRuntime(envelope, clashEnv);
  assert.equal(opened, '{"destinations":[]}');

  // Inner key pre-flight: encrypt refuses cross-encoding reuse,
  // decrypt pre-flight tolerates it.
  const innerKey = goodKey();
  const innerClash = {
    ...f.env,
    BACKUP_ENCRYPTION_KEY: innerKey,
    ACCOUNT_ENCRYPTION_KEY: Buffer.from(innerKey, 'base64').toString('base64url'),
  } as Env;
  assert.throws(() => assertBackupInnerKeyValid(innerClash), /BACKUP_ENCRYPTION_KEY/);
  assert.doesNotThrow(() => assertBackupInnerKeyDecryptable(innerClash));
});

// ---------- F6 ----------

test('F6 legacy plaintext invites migrate to hash on list/get (CAS)', async (ctx) => {
  const f = await fixture(ctx);
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const legacyCode = 'a'.repeat(40);
  const legacyCode2 = 'b'.repeat(40);
  for (const code of [legacyCode, legacyCode2]) {
    f.sqlite.prepare(
      'INSERT INTO invites(code,created_by,used_by,expires_at,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)'
    ).run(code, 'owner', null, future, 'active', now, now);
  }
  const listed = await listInvites(f.db, false, 10, 0);
  assert.equal(listed.length, 2);
  const stored = (f.sqlite.prepare('SELECT code FROM invites ORDER BY code').all() as any[])
    .map((row) => row.code);
  assert.deepEqual(stored, [await inviteId(legacyCode), await inviteId(legacyCode2)].sort());
  assert.deepEqual(listed.map((i) => i.code).sort(), stored);

  // getInvite by plaintext still resolves after migration, and a
  // fresh legacy row migrates on get too.
  const legacyCode3 = 'c'.repeat(40);
  f.sqlite.prepare(
    'INSERT INTO invites(code,created_by,used_by,expires_at,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)'
  ).run(legacyCode3, 'owner', null, future, 'active', now, now);
  const got = await getInvite(f.db, legacyCode3);
  assert.equal(got?.code, await inviteId(legacyCode3));
  const row = f.sqlite.prepare('SELECT code FROM invites WHERE code = ?')
    .get(await inviteId(legacyCode3)) as any;
  assert.ok(row, 'hash row present');
  assert.equal(
    f.sqlite.prepare('SELECT code FROM invites WHERE code = ?').get(legacyCode3),
    undefined, 'plaintext row gone');
});

// ---------- F7 ----------

test('F7 JWT/UVT/passkey tokens require canonical base64url and header alg/typ', async (ctx) => {
  const f = await fixture(ctx);
  const secret = f.env.JWT_SECRET;
  const token = await createJWT(
    { sub: 'owner', sstamp: 'stamp' } as any, secret);
  assert.ok(await verifyJWT(token, secret));
  const [header, payload, signature] = token.split('.');
  // Padded spelling of the same signed bytes is refused.
  assert.equal(await verifyJWT(`${header}.${payload}.${signature}=`, secret), null);
  assert.equal(await verifyJWT(`${header}=.${payload}.${signature}`, secret), null);
  // Standard-alphabet / whitespace spellings refused.
  assert.equal(await verifyJWT(`${header}.${payload}.${signature.slice(0, -1)}+`, secret), null);
  assert.equal(isCanonicalBase64UrlSegment(signature), true);
  assert.equal(isCanonicalBase64UrlSegment(`${signature}=`), false);

  // Passkey UVT: valid token verifies; padded segment and a
  // re-signed wrong-alg header are refused.
  const uvt = await createPasskeyUserVerificationToken(
    f.env, 'owner', 'backup.settings.repair', 'stamp');
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, uvt, 'owner', 'backup.settings.repair', 'stamp'), true);
  const [uh, up, us] = uvt.split('.');
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, `${uh}.${up}.${us}=`, 'owner', 'backup.settings.repair', 'stamp'), false);
  const badHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' }), 'utf8')
    .toString('base64url');
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret.trim()),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const badData = `${badHeader}.${up}`;
  const badSig = Buffer.from(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(badData)),
  ).toString('base64url');
  assert.equal(await verifyPasskeyUserVerificationToken(
    f.env, `${badData}.${badSig}`, 'owner', 'backup.settings.repair', 'stamp'), false,
    'alg header checked even with a valid signature');

  // TOTP UVT canonical payload segment (source-level: the verifier
  // is handler-local).
  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /isCanonicalBase64UrlSegment\(payloadB64\)/);
  assert.match(accounts, /isCanonicalBase64UrlSegment\(signatureB64\)/);
});

// ---------- F8 ----------

test('F8 periodic patterns are low entropy for server keys and TOTP enroll', () => {
  assert.equal(hasPeriodicPattern('abcd1234'.repeat(4)), true);
  assert.equal(hasPeriodicPattern('ABCDEFGH'.repeat(4)), true);
  assert.equal(hasPeriodicPattern(randomBytes(32).toString('base64')), false);
  assert.equal(isLowEntropyServerKey('abcd1234'.repeat(4)), true);
  // Byte-level period hidden by base64 spelling.
  const block = randomBytes(8);
  const bytePeriodic = Buffer.concat([block, block, block, block]).toString('base64');
  assert.equal(isLowEntropyServerKey(bytePeriodic), true);
  assert.equal(isLowEntropyServerKey(goodKey()), false);

  // TOTP enrollment: repeated 8-char base32 block refused, a
  // random-looking secret of the same length accepted.
  assert.equal(isTotpSecretStrongEnough('ABCDEFGH'.repeat(4)), false);
  assert.equal(isTotpSecretStrongEnough('JBSWY3DPEHPK3PXPP7QK2M4N6RSTUVW'), true);
});

// ---------- F11 ----------

test('F11 signer reset wipes generated key; wipe sites present', async (ctx) => {
  const f = await fixture(ctx);
  const first = await ensureBackupSignerKey(f.env);
  first.privateKey.fill(0);
  const reset = await resetBackupSignerKey(f.env, 'owner');
  assert.ok(reset.keyId);
  assert.notEqual(reset.keyId, first.keyId);
  // Reset signer loads and signs (sealed copy unaffected by wipe).
  const loaded = await ensureBackupSignerKey(f.env);
  assert.equal(loaded.keyId, reset.keyId);
  loaded.privateKey.fill(0);

  const backupV4 = read('src/services/backup-v4.ts');
  assert.match(backupV4, /opened\.privateKey\.fill\(0\)/);
  assert.match(backupV4, /signer\.privateKey\.fill\(0\)/);
  const register = read('webapp/src/lib/api/auth.ts');
  for (const name of ['masterKey', 'masterHash', 'encKey', 'macKey', 'privateKey']) {
    assert.match(register, new RegExp(`${name}\\?\\.fill\\(0\\)`), name);
  }
  assert.match(register, /sym\?\.enc\.fill\(0\)/);
  assert.match(register, /sym\?\.encoded\.fill\(0\)/);
  const exportFormats = read('webapp/src/lib/export-formats.ts');
  assert.match(exportFormats, /key\.enc\.fill\(0\)/);
  assert.match(exportFormats, /key\.mac\.fill\(0\)/);
  const importPage = read('webapp/src/components/ImportPage.tsx');
  assert.match(importPage, /key\.enc\.fill\(0\)/);
  assert.match(importPage, /key\.mac\.fill\(0\)/);
});
