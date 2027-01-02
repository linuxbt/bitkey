import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';
import { LIMITS } from '../src/config/limits';
import { handleGetTwoFactorYubiKey, handlePutTwoFactorYubiKey } from '../src/handlers/accounts';
import { handleGetAttachment } from '../src/handlers/attachments';
import {
  handleCreateCipher,
  handleRestoreCipher,
  normalizeCipherForStorage,
  purgeExpiredTrash,
} from '../src/handlers/ciphers';
import { handleToken } from '../src/handlers/identity';
import { normalizeIconHost } from '../src/router-public';
import { handleRequest } from '../src/router';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { normalizeCustomEquivalentDomains } from '../src/services/domain-rules';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import { markAccountPasskeySchemaReady } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Cipher, Env } from '../src/types';

// deep43440 batch 1 (server auth / items / Send / domains):
// A1 YubiKey identical-resubmit short-circuit omits Key1..Key5.
// B1 cipher + attachment handlers anchor to the D1 primary at entry.
// B4 FIDO2 creationDate falls back to the cipher creation stamp.
// C1 more DDNS suffixes never reach icon services.
// C2 bolt.host / mintlify tenant suffixes are public suffixes.
// C3 sync drops non-UUID Sends (source shape; isSyncUuid shared).
// C5 generated custom domain ids obey the 512 cap (short form).
// C6 send_access alias conflicts refuse before budget consumption.
// C7 icon upstream cache TTL is per-status.
// C8 HEAD /config + /api/version serve with an unsafe JWT secret.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const calls = {
    sessions: [] as string[],
    prepares: [] as string[],
  };
  const makePrepare = (handle: string) => (sql: string, values: any[] = []): any => {
    calls.prepares.push(handle);
    return {
      __handle: handle,
      __sql: sql,
      bind: (...args: any[]) => makePrepare(handle)(sql, args),
      run: async () => {
        if (/RETURNING/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          return { success: true, meta: { changes: results.length }, results };
        }
        return {
          success: true,
          meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) },
        };
      },
      first: async () => sqlite.prepare(sql).get(...values) ?? null,
      all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
    };
  };
  const makeBatch = (handle: string) => async (statements: any[]) => {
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
  };
  const db: any = {
    prepare: makePrepare('base'),
    batch: makeBatch('base'),
    withSession(constraint: string) {
      calls.sessions.push(constraint);
      return {
        prepare: makePrepare('session'),
        batch: makeBatch('session'),
        getBookmark: () => null,
      };
    },
  };
  await ensureStorageSchema(db);
  markAccountPasskeySchemaReady(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  // deep43440 H1: sealing refuses low-entropy ACCOUNT keys, so the
  // fixture key needs real character diversity.
  const accountKey = 'xPJzDgHTI0xOmkPP0bXtDMuHotCw3HeKTu00cu8a9QY=';
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_recovery_code,yubikey_key1,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp','admin','active',?,'cccccccccccc','now','now')"
  ).run(OWNER, await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code'));
  const env = {
    DB: db,
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body?: unknown, method = 'POST') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const resetCalls = () => { calls.sessions.length = 0; calls.prepares.length = 0; };
  return { sqlite, calls, env, req, resetCalls };
}

test('deep43440 A1: YubiKey identical resubmit omits key slots, proven read keeps them', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare('INSERT INTO config(key,value) VALUES(?,?),(?,?)').run(
    'globalSettings__yubico__clientId', 'client-123',
    'globalSettings__yubico__key', 'secret-456'
  );
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const resubmit = await handlePutTwoFactorYubiKey(
    f.req({ masterPasswordHash: 'proof', key1: 'cccccccccccc' }, 'PUT'), f.env, OWNER);
  assert.equal(resubmit.status, 200, await resubmit.clone().text());
  const body: any = await resubmit.json();
  assert.equal(body.Enabled, true);
  assert.equal(body.Nfc, false);
  assert.equal(body.Object, 'twoFactorYubiKey');
  assert.equal(body.YubicoConfigured, true);
  assert.equal(body.YubicoCanManage, true);
  for (const slot of ['Key1', 'Key2', 'Key3', 'Key4', 'Key5', 'YubicoClientId', 'YubicoSecretKey']) {
    assert.equal(slot in body, false, slot);
  }

  const proven = await handleGetTwoFactorYubiKey(
    f.req({ masterPasswordHash: 'proof', recoveryCode: RECOVERY }), f.env, OWNER);
  assert.equal(proven.status, 200, await proven.clone().text());
  const provenBody: any = await proven.json();
  assert.equal(provenBody.Key1, 'cccccccccccc');
  assert.equal(provenBody.YubicoClientId, 'client-123');
});

test('deep43440 B1: cipher/attachment handlers anchor to primary at entry', async (ctx) => {
  const f = await fixture(ctx);

  f.resetCalls();
  const created = await handleCreateCipher(
    new Request('https://vault.test/api/ciphers', { method: 'POST', body: 'not json' }),
    f.env, OWNER);
  assert.equal(created.status, 400);
  assert.deepEqual(f.calls.sessions, ['first-primary']);

  f.resetCalls();
  const restored = await handleRestoreCipher(f.req(undefined, 'PUT'), f.env, OWNER, 'missing');
  assert.equal(restored.status, 404);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.ok(f.calls.prepares.length > 0);
  assert.ok(f.calls.prepares.every((handle) => handle === 'session'));

  f.resetCalls();
  const attachment = await handleGetAttachment(f.req(undefined, 'GET'), f.env, OWNER, 'missing', 'missing');
  assert.equal(attachment.status, 404);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.ok(f.calls.prepares.every((handle) => handle === 'session'));

  f.resetCalls();
  assert.equal(await purgeExpiredTrash(f.env), 0);
  assert.deepEqual(f.calls.sessions, ['first-primary']);
  assert.ok(f.calls.prepares.every((handle) => handle === 'session'));

  // Every listed entry carries the anchor exactly once.
  const anchor = /env = \{ \.\.\.env, DB: primaryConsistentDb\(env\.DB\) \};/g;
  assert.equal((read('src/handlers/ciphers.ts').match(anchor) || []).length, 16);
  assert.equal((read('src/handlers/attachments.ts').match(anchor) || []).length, 13);
});

test('deep43440 B4: FIDO2 creationDate falls back to cipher createdAt', () => {
  const cipher = {
    id: 'c1', userId: OWNER, type: 1, name: '2.a|b|c', favorite: false,
    reprompt: 0, key: null,
    login: {
      username: null,
      fido2Credentials: [
        { credentialId: '2.a|b|c', creationDate: 'garbage' },
        { credentialId: '2.a|b|c', creationDate: '2025-06-01T00:00:00.000Z' },
        { credentialId: '2.a|b|c' },
      ],
    },
    createdAt: '2024-03-02T01:02:03.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
  } as unknown as Cipher;
  normalizeCipherForStorage(cipher);
  const dates = (cipher.login as any).fido2Credentials.map((c: any) => c.creationDate);
  assert.deepEqual(dates, [
    '2024-03-02T01:02:03.000Z',
    '2025-06-01T00:00:00.000Z',
    '2024-03-02T01:02:03.000Z',
  ]);
});

test('deep43440 C1: DDNS suffixes never reach icon services', () => {
  for (const suffix of [
    'ddns.net', 'zapto.org', 'hopto.org', 'sytes.net', 'myftp.org',
    'servegame.com', 'dynu.com', 'afraid.org', 'dynv6.net', 'dedyn.io',
  ]) {
    assert.equal(normalizeIconHost(`home.${suffix}`), null, suffix);
    assert.equal(normalizeIconHost(suffix), null, suffix);
  }
  assert.equal(normalizeIconHost('example.com'), 'example.com');
  // A registrable lookalike is not the suffix.
  assert.equal(normalizeIconHost('notddns.net'), 'notddns.net');
});

test('deep43440 C2: bolt/mintlify tenant suffixes are public suffixes', () => {
  assert.equal(normalizeEquivalentDomain('app.tenant.bolt.host'), 'tenant.bolt.host');
  assert.equal(normalizeEquivalentDomain('docs.tenant.mintlify.app'), 'tenant.mintlify.app');
  assert.equal(normalizeEquivalentDomain('docs.tenant.mintlify.site'), 'tenant.mintlify.site');
  assert.equal(normalizeEquivalentDomain('bolt.host'), '');
  assert.equal(normalizeEquivalentDomain('mintlify.app'), '');
  assert.equal(normalizeEquivalentDomain('mintlify.site'), '');
});

test('deep43440 C3/C7: sync Send UUID filter and per-status icon TTL wiring', () => {
  assert.match(
    read('src/handlers/sync.ts'),
    /\.filter\(\(send\) => isSyncUuid\(send\.id\)\s*\n\s*&& !isSendDeletionDue\(send\) && isSendSyncCompatible\(send\)\)/
  );
  const routerPublic = read('src/router-public.ts');
  assert.match(routerPublic, /cacheTtlByStatus: \{\s*\n\s*'200-299': LIMITS\.cache\.iconTtlSeconds,\s*\n\s*'404': 300,\s*\n\s*'500-599': 60,\s*\n\s*\}/);
  assert.equal(LIMITS.cache.iconTtlSeconds, 604800);
});

test('deep43440 C5: generated custom domain id over 512 uses short form, dup stays unique', () => {
  const huge = Array.from({ length: 20 }, (_, i) => `${'a'.repeat(40)}${i}.com`);
  const rules = normalizeCustomEquivalentDomains([{ domains: huge, excluded: false }]);
  assert.equal(rules.length, 1);
  assert.equal(rules[0].id, 'custom:0:20');

  // A supplied id colliding with the generated short form forces :dup.
  const collided = normalizeCustomEquivalentDomains([
    { id: 'custom:1:20', domains: ['alpha.com', 'beta.com'], excluded: false },
    { domains: huge, excluded: false },
  ]);
  assert.equal(collided.length, 2);
  assert.equal(collided[1].id, 'custom:1:20:dup');

  // Small groups keep the content-derived form exactly.
  const small = normalizeCustomEquivalentDomains([
    { domains: ['beta.com', 'alpha.com'], excluded: false },
  ]);
  assert.equal(small[0].id, 'custom:alpha.com|beta.com:0');
});

test('deep43440 C6: send_access alias conflicts refuse before budget', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
  let budgetCalls = 0;
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => {
    budgetCalls += 1;
    return { allowed: true, remaining: 1, retryAfterSeconds: 0 } as never;
  });
  const flags = globalThis as Record<string, unknown>;
  flags.__BITKEY_ENABLE_SEND__ = true;
  ctx.after(() => { delete flags.__BITKEY_ENABLE_SEND__; });
  const env = {
    DB: {},
    JWT_SECRET: ['UpZURyXMAc6Joqaap3w4u7', 'B6X9mViJ6LvWeOJv0iZ0E='].join(''),
  } as unknown as Env;
  const grant = (fields: Record<string, string>) => handleToken(new Request(
    'https://vault.test/identity/connect/token',
    { method: 'POST', headers: { 'CF-Connecting-IP': '203.0.113.10' }, body: new URLSearchParams({ grant_type: 'send_access', ...fields }) }
  ), env);

  for (const fields of [
    { send_id: 'send-a', sendId: 'send-b' },
    { send_id: 'send-a', password_hash_b64: 'hash-a', passwordHash: 'hash-b' },
    { send_id: 'send-a', passwordHashB64: 'hash-a', password_hash: 'hash-b' },
  ]) {
    const before = budgetCalls;
    const response = await grant(fields);
    assert.equal(response.status, 400, JSON.stringify(fields));
    assert.equal(budgetCalls, before, 'budget untouched on alias conflict');
  }

  // Identical values (and an empty spelling) pass the conflict gate:
  // budget is consumed and the missing send_id check answers instead.
  const before = budgetCalls;
  const same = await grant({
    send_id: '', sendId: '',
    password_hash_b64: 'hash-a', passwordHashB64: 'hash-a',
    passwordHash: 'hash-a', password_hash: 'hash-a',
  });
  assert.equal(same.status, 400);
  assert.equal(budgetCalls, before + 1);
  const sameBody: any = await same.json();
  assert.equal(sameBody.send_access_error_type, 'invalid_send_id');
});

test('deep43440 C8: HEAD /config and /api/version serve with unsafe JWT secret', async () => {
  const env = { DB: {}, JWT_SECRET: '' } as unknown as Env;
  for (const path of ['/config', '/api/version']) {
    const head = await handleRequest(
      new Request(`https://vault.test${path}`, { method: 'HEAD' }), env);
    assert.equal(head.status, 200, path);
    assert.equal(await head.text(), '');
  }
  const get = await handleRequest(
    new Request('https://vault.test/config', { method: 'GET' }), env);
  assert.equal(get.status, 200);
  // deep49440 H5: HEAD /api/config joined the probe exemption.
  const apiConfigHead = await handleRequest(
    new Request('https://vault.test/api/config', { method: 'HEAD' }), env);
  assert.equal(apiConfigHead.status, 200);
});
