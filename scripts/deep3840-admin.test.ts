import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { globalDomains, normalizeExcludedGlobalTypes } from '../src/services/domain-rules';
import { handleAdminCreateInvite } from '../src/handlers/admin';
import {
  handleDeactivateDevice,
  handleDeleteDevice,
  handleGetAuthorizedDevices,
  handleReportLostTrust,
  handleRevokeTrustedDevice,
  handleUntrustDevices,
} from '../src/handlers/devices';
import type { Env, User } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const NOW = '2026-12-24T00:00:00.000Z';

async function fixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // Swap hook: run once, just before the first statement whose SQL
  // starts with the armed prefix executes — simulates the target
  // device row being deleted and its identifier reused mid-proof.
  let swap: { prefix: string; run: () => void } | null = null;
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (swap && sql.startsWith(swap.prefix)) {
            const { run } = swap;
            swap = null;
            run();
          }
          if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const results = sqlite.prepare(sql).all(...values);
            return { success: true, results, meta: { changes: /^\s*(SELECT|PRAGMA|WITH)\b/i.test(sql) ? 0 : results.length } };
          }
          const result = sqlite.prepare(sql).run(...values);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
      };
      return statement;
    },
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
  // Prove explicit child deletes, not FK cascade.
  sqlite.exec('PRAGMA foreign_keys = OFF');
  const env = {
    DB: db,
    JWT_SECRET: 'deep3840-admin-test-secret-longer-than-32-chars',
    ACCOUNT_ENCRYPTION_KEY: ['BP+3H39Tx197LLf0UdwgJX', 'Z/uwmUbW5YDMXMQJ9wuw8='].join(''),
    NOTIFICATIONS_HUB: {
      idFromName: (id: string) => id,
      get: () => ({ fetch: async () => new Response(JSON.stringify({ deviceIdentifiers: [] })) }),
    },
  } as unknown as Env;
  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  await storage.initializeDatabase();
  const auth = new AuthService(env);
  const clientHash = Buffer.alloc(32, 7).toString('base64');
  const masterPasswordHash = await auth.hashPasswordServer(clientHash);

  async function makeUser(email: string, role: 'admin' | 'user' = 'user'): Promise<User> {
    const user: User = {
      id: crypto.randomUUID(), email, name: email, masterPasswordHint: null,
      masterPasswordHash, key: '2.a|b|c', privateKey: null, publicKey: null,
      kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4,
      securityStamp: crypto.randomUUID(), role, status: 'active', verifyDevices: false,
      totpSecret: null, totpRecoveryCode: null,
      yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null, yubikeyKey5: null,
      yubikeyNfc: false, apiKey: null, createdAt: NOW, updatedAt: NOW,
    };
    await storage.createUser(user);
    return user;
  }

  const count = (sql: string, ...args: any[]) =>
    Number((sqlite.prepare(sql).get(...args) as any).c);

  function seedChildren(userId: string, tag: string) {
    const cipherId = `cipher-${tag}`;
    sqlite.exec(`
      INSERT INTO ciphers(id, user_id, type, data, created_at, updated_at)
        VALUES('${cipherId}', '${userId}', 1, '{}', '${NOW}', '${NOW}');
      INSERT INTO attachments(id, cipher_id, file_name, size, size_name)
        VALUES('att-${tag}', '${cipherId}', 'f.bin', 3, '3 B');
      INSERT INTO folders(id, user_id, name, created_at, updated_at)
        VALUES('folder-${tag}', '${userId}', 'n', '${NOW}', '${NOW}');
      INSERT INTO sends(id, user_id, type, name, data, key, created_at, updated_at, deletion_date)
        VALUES('send-${tag}', '${userId}', 0, 'n', '{}', 'k', '${NOW}', '${NOW}', '${NOW}');
      INSERT INTO domain_settings(user_id, updated_at) VALUES('${userId}', '${NOW}');
      INSERT INTO user_revisions(user_id, revision_date) VALUES('${userId}', '${NOW}');
      INSERT INTO devices(user_id, device_identifier, name, type, encrypted_user_key, encrypted_public_key, created_at, updated_at)
        VALUES('${userId}', 'dev-${tag}', 'Phone', 0, 'euk', 'epk', '${NOW}', '${NOW}');
      INSERT INTO refresh_tokens(token, user_id, expires_at, device_identifier, family_id)
        VALUES('rt-${tag}', '${userId}', 9999999999999, 'dev-${tag}', 'fam-${tag}');
      INSERT INTO used_refresh_tokens(token, family_id, used_at) VALUES('urt-${tag}', 'fam-${tag}', 1);
      INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at)
        VALUES('tt-${tag}', '${userId}', 'dev-${tag}', 9999999999999);
      INSERT INTO webauthn_credentials(id, user_id, name, public_key, credential_id, created_at, updated_at)
        VALUES('wa-${tag}', '${userId}', 'n', 'pk', 'cred-${tag}', '${NOW}', '${NOW}');
      INSERT INTO webauthn_challenges(challenge_hash, scope, user_id, expires_at, created_at)
        VALUES('ch-${tag}', 'login', '${userId}', 9999999999999, 1);
      INSERT INTO auth_requests(id, user_id, type, request_device_identifier, request_device_type, access_code, public_key, creation_date)
        VALUES('ar-${tag}', '${userId}', 0, 'dev-${tag}', 0, 'ac', 'pk', '${NOW}');
      INSERT INTO totp_login_replays(user_id, time_counter, consumed_at) VALUES('${userId}', 1, 1);
      INSERT INTO used_user_verification_tokens(jti, user_id, consumed_at, expires_at)
        VALUES('uvt-${tag}', '${userId}', 1, 9999999999999);
    `);
  }

  return {
    sqlite, env, storage, makeUser, count, seedChildren, clientHash,
    armSwap(prefix: string, run: () => void) { swap = { prefix, run }; },
  };
}

const proofBody = (f: Awaited<ReturnType<typeof fixture>>) =>
  JSON.stringify({ masterPasswordHash: f.clientHash });
const proofRequest = (body: string) => new Request('https://vault.example.test/api/devices', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
});

test('deep3840: deleteUserById explicitly deletes child rows without FK cascade', async (ctx) => {
  const f = await fixture(ctx);
  const admin = await f.makeUser('admin@example.test', 'admin');
  const target = await f.makeUser('target@example.test');
  f.seedChildren(target.id, 'a');
  f.seedChildren(admin.id, 'b');
  f.sqlite.exec(`
    INSERT INTO config(key, value) VALUES('backup.settings.v1', 'sealed');
    INSERT INTO audit_logs(id, actor_user_id, action, created_at) VALUES('log-a', '${target.id}', 'x', '${NOW}');
    INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at)
      VALUES('inv-own', '${target.id}', NULL, '${NOW}', 'active', '${NOW}', '${NOW}');
    INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at)
      VALUES('inv-used', '${admin.id}', '${target.id}', '${NOW}', 'used', '${NOW}', '${NOW}');
  `);

  assert.equal(await f.storage.deleteUserById(target.id), true);

  for (const [table, where] of [
    ['ciphers', `user_id = '${target.id}'`], ['attachments', `cipher_id = 'cipher-a'`],
    ['folders', `user_id = '${target.id}'`], ['sends', `user_id = '${target.id}'`],
    ['domain_settings', `user_id = '${target.id}'`], ['user_revisions', `user_id = '${target.id}'`],
    ['devices', `user_id = '${target.id}'`], ['refresh_tokens', `user_id = '${target.id}'`],
    ['used_refresh_tokens', `family_id = 'fam-a'`],
    ['trusted_two_factor_device_tokens', `user_id = '${target.id}'`],
    ['webauthn_credentials', `user_id = '${target.id}'`],
    ['webauthn_challenges', `user_id = '${target.id}'`],
    ['auth_requests', `user_id = '${target.id}'`],
    ['totp_login_replays', `user_id = '${target.id}'`],
    ['used_user_verification_tokens', `user_id = '${target.id}'`],
    ['user_vault_usage', `user_id = '${target.id}'`],
    ['invites', `code = 'inv-own'`],
  ] as const) {
    assert.equal(f.count(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`), 0, table);
  }
  // Other user untouched; instance config kept while users remain.
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM ciphers WHERE user_id = '${admin.id}'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM config WHERE key = 'backup.settings.v1'`), 1);
  // Audit history survives with actor unlinked; used invite history too.
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM audit_logs WHERE id = 'log-a' AND actor_user_id IS NULL`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM invites WHERE code = 'inv-used' AND used_by IS NULL`), 1);
});

test('deep3840: continuity guard refusal leaves user and children intact', async (ctx) => {
  const f = await fixture(ctx);
  const admin = await f.makeUser('admin@example.test', 'admin');
  await f.makeUser('other@example.test');
  f.seedChildren(admin.id, 'a');

  assert.equal(
    await f.storage.deleteUserById(admin.id, { requireAdminContinuity: true }), false);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM users WHERE id = '${admin.id}'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM ciphers WHERE user_id = '${admin.id}'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM devices WHERE user_id = '${admin.id}'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM refresh_tokens WHERE user_id = '${admin.id}'`), 1);
});

test('deep3840: deleting the last user clears instance config, audit and backup anchors', async (ctx) => {
  const f = await fixture(ctx);
  const admin = await f.makeUser('admin@example.test', 'admin');
  f.seedChildren(admin.id, 'a');
  f.sqlite.exec(`
    INSERT INTO config(key, value) VALUES
      ('schema.version', 'v1'), ('registered', 'true'),
      ('backup.settings.v1', 'sealed'), ('backup.runtime.v1', '{}'),
      ('backup.job.state.v1', '{}'), ('backup.settings.lock.v1', 'x'),
      ('audit.logs.settings.v1', '{}'), ('push.installation.credentials', 'sealed'),
      ('globalSettings__yubico__key', 'sealed'), ('restore.quiesce.v1', 'x');
    INSERT INTO audit_logs(id, actor_user_id, action, created_at) VALUES('log-a', '${admin.id}', 'x', '${NOW}');
    CREATE TABLE backup_public_keys(key_id TEXT PRIMARY KEY);
    CREATE TABLE backup_signer_key(id TEXT PRIMARY KEY);
    CREATE TABLE backup_trusted_signer_keys(key_id TEXT PRIMARY KEY);
    CREATE TABLE backup_trust_anchor_state(state_key TEXT PRIMARY KEY);
    CREATE TABLE backup_key_pop_challenges(challenge_id TEXT PRIMARY KEY, user_id TEXT NOT NULL);
    INSERT INTO backup_public_keys VALUES('k1');
    INSERT INTO backup_signer_key VALUES('s1');
    INSERT INTO backup_trusted_signer_keys VALUES('t1');
    INSERT INTO backup_trust_anchor_state VALUES('signer');
    INSERT INTO backup_key_pop_challenges VALUES('c1', '${admin.id}');
  `);

  assert.equal(
    await f.storage.deleteUserById(admin.id, { requireAdminContinuity: true }), true);

  const keys = (f.sqlite.prepare('SELECT key FROM config ORDER BY key').all() as any[])
    .map((row) => row.key);
  assert.deepEqual(keys, ['registered', 'schema.version']);
  assert.equal(f.count('SELECT COUNT(*) AS c FROM audit_logs'), 0);
  for (const table of ['backup_public_keys', 'backup_signer_key',
    'backup_trusted_signer_keys', 'backup_trust_anchor_state', 'backup_key_pop_challenges']) {
    assert.equal(f.count(`SELECT COUNT(*) AS c FROM ${table}`), 0, table);
  }
  assert.equal(f.count('SELECT COUNT(*) AS c FROM users'), 0);
});

test('deep3840: excluded global domains accept PascalCase Type/Excluded', () => {
  const [first, second] = globalDomains;
  assert.deepEqual(
    normalizeExcludedGlobalTypes([{ Type: first.type, Excluded: true }]), [first.type]);
  assert.deepEqual(
    normalizeExcludedGlobalTypes([{ Type: first.type, Excluded: false }]), []);
  assert.deepEqual(
    normalizeExcludedGlobalTypes([{ type: first.type, Excluded: true },
      { Type: second.type, excluded: true }]),
    [first.type, second.type]);
  assert.deepEqual(normalizeExcludedGlobalTypes([{ Type: '1', Excluded: true }]), []);
});

test('deep3840: invite creation sweeps only expired active, keeps used history', async (ctx) => {
  const f = await fixture(ctx);
  const admin = await f.makeUser('admin@example.test', 'admin');
  const past = new Date(Date.now() - 60_000).toISOString();
  const future = new Date(Date.now() + 60_000).toISOString();
  f.sqlite.exec(`
    INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES
      ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '${admin.id}', '${admin.id}', '${past}', 'used', '${NOW}', '${NOW}'),
      ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '${admin.id}', NULL, '${past}', 'active', '${NOW}', '${NOW}'),
      ('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', '${admin.id}', NULL, '${future}', 'active', '${NOW}', '${NOW}');
  `);
  const response = await handleAdminCreateInvite(proofRequest(proofBody(f)), f.env, admin);
  assert.equal(response.status, 201, await response.clone().text());
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM invites WHERE code = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM invites WHERE code = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'`), 0);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM invites WHERE code = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'`), 1);
  assert.equal(f.count(`SELECT COUNT(*) AS c FROM invites WHERE status = 'active'`), 2);
});

// Replace the seeded device row with a fresh row reusing the
// identifier (new created_at, new trust token/session), as a
// re-login during proof would.
function reuseIdentifier(f: Awaited<ReturnType<typeof fixture>>, userId: string) {
  return () => {
    f.sqlite.exec(`
      DELETE FROM devices WHERE user_id = '${userId}' AND device_identifier = 'dev-a';
      INSERT INTO devices(user_id, device_identifier, name, type, encrypted_user_key, encrypted_public_key, created_at, updated_at)
        VALUES('${userId}', 'dev-a', 'Phone', 0, 'new-euk', 'new-epk', '2026-12-24T01:00:00.000Z', '${NOW}');
      INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at)
        VALUES('tt-new', '${userId}', 'dev-a', 9999999999999);
      INSERT INTO refresh_tokens(token, user_id, expires_at, device_identifier, family_id)
        VALUES('rt-new', '${userId}', 9999999999999, 'dev-a', 'fam-new');
    `);
  };
}

function assertNewRowIntact(f: Awaited<ReturnType<typeof fixture>>, userId: string) {
  assert.equal(f.count(
    `SELECT COUNT(*) AS c FROM devices WHERE user_id = '${userId}' AND device_identifier = 'dev-a' ` +
    `AND created_at = '2026-12-24T01:00:00.000Z' AND encrypted_user_key = 'new-euk'`), 1);
  assert.equal(f.count(
    `SELECT COUNT(*) AS c FROM trusted_two_factor_device_tokens WHERE token = 'tt-new'`), 1);
  assert.equal(f.count(
    `SELECT COUNT(*) AS c FROM refresh_tokens WHERE token = 'rt-new'`), 1);
}

test('deep3840: device delete/deactivate do not remove a reused identifier row', async (ctx) => {
  for (const handler of [handleDeleteDevice, handleDeactivateDevice]) {
    const f = await fixture(ctx);
    const user = await f.makeUser('user@example.test');
    f.seedChildren(user.id, 'a');
    f.armSwap('DELETE FROM trusted_two_factor_device_tokens WHERE user_id', reuseIdentifier(f, user.id));
    const response = await handler(proofRequest(proofBody(f)), f.env, user.id, 'dev-a');
    assert.equal(response.status, 200, await response.clone().text());
    assert.deepEqual(await response.json(), { success: false });
    assertNewRowIntact(f, user.id);
  }
});

test('deep3840: revoke/untrust/lost-trust do not strip a reused identifier row', async (ctx) => {
  {
    const f = await fixture(ctx);
    const user = await f.makeUser('user@example.test');
    f.seedChildren(user.id, 'a');
    f.armSwap('DELETE FROM trusted_two_factor_device_tokens WHERE user_id', reuseIdentifier(f, user.id));
    const response = await handleRevokeTrustedDevice(proofRequest(proofBody(f)), f.env, user.id, 'dev-a');
    assert.equal(response.status, 409, await response.clone().text());
    assertNewRowIntact(f, user.id);
  }
  {
    const f = await fixture(ctx);
    const user = await f.makeUser('user@example.test');
    f.seedChildren(user.id, 'a');
    f.armSwap('UPDATE devices', reuseIdentifier(f, user.id));
    const response = await handleUntrustDevices(
      proofRequest(JSON.stringify({ masterPasswordHash: f.clientHash, devices: ['dev-a'] })),
      f.env, user.id);
    assert.equal(response.status, 409, await response.clone().text());
    assertNewRowIntact(f, user.id);
  }
  {
    const f = await fixture(ctx);
    const user = await f.makeUser('user@example.test');
    f.seedChildren(user.id, 'a');
    f.armSwap('UPDATE devices', reuseIdentifier(f, user.id));
    const response = await handleReportLostTrust(
      proofRequest(JSON.stringify({ masterPasswordHash: f.clientHash, identifier: 'dev-a' })),
      f.env, user.id);
    assert.equal(response.status, 409, await response.clone().text());
    assertNewRowIntact(f, user.id);
  }
});

test('deep3840: authorized placeholder reports hasStoredDevice in both casings', async (ctx) => {
  const f = await fixture(ctx);
  const user = await f.makeUser('user@example.test');
  f.sqlite.exec(`
    INSERT INTO trusted_two_factor_device_tokens(token, user_id, device_identifier, expires_at)
      VALUES('tt-x', '${user.id}', 'ghost-dev', 9999999999999);
  `);
  const response = await handleGetAuthorizedDevices(
    new Request('https://vault.example.test/api/devices/authorized'), f.env, user.id);
  assert.equal(response.status, 200, await response.clone().text());
  const body = await response.json() as any;
  const placeholder = body.data.find((d: any) => d.identifier === 'ghost-dev');
  assert.ok(placeholder, JSON.stringify(body));
  assert.equal(placeholder.hasStoredDevice, false);
  assert.equal(placeholder.HasStoredDevice, false);
  assert.equal(placeholder.IsTrusted, true);
  assert.equal(placeholder.isTrusted, true);
});

test('deep3840: setup key length, bootstrap-unknown invite entry, self-delete warning', () => {
  const authViews = read('webapp/src/components/AuthViews.tsx');
  assert.match(authViews, /maxLength=\{1024\}/);
  assert.match(authViews, /bootstrapUnknown/);
  assert.match(authViews, /registrationInviteRequired === false/);
  for (const locale of ['en', 'zh-CN', 'zh-TW', 'de', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv']) {
    const line = read(`webapp/src/lib/i18n/locales/${locale}.ts`)
      .split('\n').find((l) => l.includes('txt_delete_own_admin_account_warning'));
    assert.ok(line?.includes('ADMIN_SETUP_KEY'), locale);
  }
  const en = read('webapp/src/lib/i18n/locales/en.ts');
  assert.doesNotMatch(en, /stays closed afterwards/);
  const zh = read('webapp/src/lib/i18n/locales/zh-CN.ts');
  assert.doesNotMatch(zh, /不能重新开放首管理员注册/);
});
