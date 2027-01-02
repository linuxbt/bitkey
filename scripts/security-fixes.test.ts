// Regression tests for the security fixes from the December 2026 audit.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import {
  handleBootstrapTwoFactorYubiKeyConfig,
  handleChangePassword,
  handleDisableTwoFactorProvider,
  handleGetTwoFactorYubiKey,
  handlePutTwoFactorYubiKeyConfig,
  handleGetPasswordHint,
  handleGetApiKey,
  handleRegister,
  handleRotateApiKey,
  handleSetKeys,
  handleSetTotpStatus,
} from '../src/handlers/accounts';
import { handleGetAccountPasskeyAttestationOptions } from '../src/handlers/account-passkeys';
import { verifyExistingTwoFactorStepUp } from '../src/services/two-factor-step-up';
import { createHash, createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { handleAdminCreateInvite, handleAdminDeleteInvite, handleAdminListInvites, handleAdminSetUserStatus, handleAdminUpdateAuditLogSettings } from '../src/handlers/admin';
import { handleRegisterBackupPublicKey } from '../src/handlers/backup';
import { handleGetAuthRequestResponse } from '../src/handlers/auth-requests';
import { checkClientCredentialsParam, handleToken } from '../src/handlers/identity';
import { handleNotificationsHub } from '../src/handlers/notifications';
import { handleRequest } from '../src/router';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Env, User } from '../src/types';
import { sanitizeDownloadContentType } from '../src/utils/content-type';
import { applyCors } from '../src/utils/response';
import { getCreatorIdentifier } from '../src/handlers/sends-shared';
import { getConfiguredWebAuthnAllowedOrigins, isAllowedWebAuthnOrigin } from '../src/utils/origins';
import type { Send } from '../src/types';
import { normalizeEquivalentDomain } from '../shared/domain-normalize';

const localeUtils = createRequire(import.meta.url)('./i18n-utils.cjs') as {
  localeFiles: Array<[string, string, string, string]>;
  readLocale: (fileName: string, variableName: string) => unknown;
  writeLocale: (fileName: string, variableName: string, table: unknown, header: string) => void;
};

const JWT_SECRET = crypto.randomUUID() + crypto.randomUUID();
const ACCOUNT_ENCRYPTION_KEY = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');

function baseUser(overrides: Partial<User> = {}): User {
  return {
    id: 'owner',
    email: 'owner@example.test',
    name: 'Owner',
    masterPasswordHint: 'my dog name + birth year',
    masterPasswordHash: 'stored-verifier',
    key: '2.aaa|bbb|ccc',
    privateKey: '2.aaa|bbb|ccc',
    publicKey: 'pub',
    kdfType: 0,
    kdfIterations: 600000,
    securityStamp: 'stamp-before',
    role: 'user',
    status: 'active',
    verifyDevices: false,
    totpSecret: 'JBSWY3DPEHPK3PXP',
    totpRecoveryCode: null,
    yubikeyKey1: null,
    yubikeyKey2: null,
    yubikeyKey3: null,
    yubikeyKey4: null,
    yubikeyKey5: null,
    yubikeyNfc: false,
    apiKey: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  } as User;
}

function mockAudit(ctx: test.TestContext): void {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));
}

test('password hint responses do not disclose account existence or hints', async (ctx) => {
  mockAudit(ctx);
  ctx.mock.method(RateLimitService.prototype, 'consumeStrictBudgetWithWindow', async () => ({ allowed: true, remaining: 1 }));
  let existing = true;
  ctx.mock.method(StorageService.prototype, 'getUser', async () => existing ? baseUser() : null);
  const makeRequest = () => new Request('https://vault.example.test/api/accounts/password-hint', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.7' },
    body: JSON.stringify({ email: 'owner@example.test' }),
  });

  const disabled = await handleGetPasswordHint(makeRequest(), { JWT_SECRET } as unknown as Env);
  assert.equal(disabled.status, 200);
  const expected = { object: 'passwordHint', hasHint: false, masterPasswordHint: null };
  assert.deepEqual(await disabled.json(), expected);
  existing = false;
  const missing = await handleGetPasswordHint(makeRequest(), { JWT_SECRET } as unknown as Env);
  assert.equal(missing.status, 200);
  assert.deepEqual(await missing.json(), expected);
});

test('changing the master password revokes remembered 2FA devices', async (ctx) => {
  mockAudit(ctx);
  const user = baseUser({ kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 2);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => '$s2$new');
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);

  const submit = (extra: Record<string, unknown>) => handleChangePassword(new Request('https://vault.example.test/api/accounts/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: Buffer.alloc(32, 5).toString('base64'), newMasterPasswordHash: Buffer.alloc(32, 6).toString('base64'), ...extra,
        key: `2.${Buffer.alloc(16, 1).toString('base64')}|${Buffer.alloc(80, 2).toString('base64')}|${Buffer.alloc(32, 3).toString('base64')}` }),
  }), { JWT_SECRET } as unknown as Env, user.id);
  // Existing TOTP factor: master password alone no longer suffices.
  assert.equal((await submit({})).status, 400);
  const response = await submit({ currentTotpToken: currentTotpCode(user.totpSecret!) });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(revoke.mock.callCount(), 1);
  assert.deepEqual(revoke.mock.calls[0].arguments, [user.id]);
});

test('disabling a 2FA provider revokes remembered 2FA devices', async (ctx) => {
  mockAudit(ctx);
  const user = baseUser();
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  user.totpRecoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

  const response = await handleDisableTwoFactorProvider(new Request('https://vault.example.test/api/two-factor/disable', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 0, masterPasswordHash: 'current', recoveryCode: user.totpRecoveryCode }),
  }), { JWT_SECRET } as unknown as Env, user.id);
  assert.equal(response.status, 200);
  assert.equal(user.totpSecret, null);
  assert.equal(revoke.mock.callCount(), 1);
});

test('banning a user rotates the security stamp and revokes remembered devices', async (ctx) => {
  mockAudit(ctx);
  const admin = baseUser({ id: 'admin', role: 'admin', email: 'admin@example.test', totpRecoveryCode: 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567' });
  const target = baseUser({ id: 'target', email: 'target@example.test' });
  ctx.mock.method(StorageService.prototype, 'getUserById', async (id: string) => id === admin.id ? admin : target);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  const revoke = ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);

  const response = await handleAdminSetUserStatus(new Request('https://vault.example.test/api/admin/users/target/status', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: 'banned', masterPasswordHash: 'admin-verifier', recoveryCode: admin.totpRecoveryCode }),
  }), { JWT_SECRET, DB: stepUpTestDb(ctx).db,
    NOTIFICATIONS_HUB: { idFromName: () => 'target', get: () => ({ fetch: async () => new Response() }) } } as unknown as Env, admin, target.id);
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(target.status, 'banned');
  assert.notEqual(target.securityStamp, 'stamp-before');
  assert.equal(revoke.mock.callCount(), 1);
});

test('malformed token requests are rejected with 400 instead of crashing', async () => {
  assert.equal(checkClientCredentialsParam(undefined, 'secret', 'api'), false);
  assert.equal(checkClientCredentialsParam('user.', 'secret', 'api'), false);
  assert.equal(checkClientCredentialsParam('user.abc', undefined, 'api'), false);
  assert.equal(checkClientCredentialsParam('user.abc', 'secret', 'api'), true);

  for (const body of ['null', '[]', '42', '"text"']) {
    const response = await handleToken(new Request('https://vault.example.test/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.7' },
      body,
    }), { JWT_SECRET, DB: {} } as unknown as Env);
    assert.equal(response.status, 400);
  }
});

test('token issuance still rejects plaintext HTTP', async () => {
  const response = await handleToken(new Request('http://vault.example.test/identity/connect/token', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username: 'owner@example.test', password: 'test' }),
  }), { JWT_SECRET } as Env);
  assert.equal(response.status, 403);
  assert.equal((await response.json() as { error: string }).error, 'https_required');
});

test('Send access never reveals the creator email even when hideEmail is false', async (ctx) => {
  const lookup = ctx.mock.method(StorageService.prototype, 'getUserById', async () => baseUser());
  for (const hideEmail of [true, false]) {
    assert.equal(await getCreatorIdentifier(new StorageService({} as D1Database), { userId: 'owner', hideEmail } as Send), null);
  }
  assert.equal(lookup.mock.callCount(), 0);
});

test('configured WebAuthn origins reject local addresses while preserving official clients', () => {
  for (const origin of ['http://vault.example.test', 'https://127.0.0.1', 'https://[::1]', 'https://10.0.0.1', 'https://vault.local', 'https://127.0.0.1.nip.io']) {
    assert.equal(isAllowedWebAuthnOrigin(origin), false, origin);
  }
  const origins = getConfiguredWebAuthnAllowedOrigins({ WEBAUTHN_ALLOWED_ORIGINS: 'https://127.0.0.1,https://vault.example.test' });
  assert.equal(origins.some((origin) => origin === 'https://127.0.0.1'), false);
  assert.equal(origins.some((origin) => origin === 'https://vault.example.test'), true);
  assert.equal(origins.includes('bw-desktop-file://bundle'), true);
  assert.equal(origins.includes('chrome-extension://nngceckbapebfimnlniiiahkandclblb'), true);
});

test('registration rejects malformed email addresses before creating an account', async () => {
  for (const email of ['@example.com', 'owner@example', 'owner name@example.com', 'owner@@example.com']) {
    const response = await handleRegister(new Request('https://vault.example.test/api/accounts/register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, masterPasswordHash: Buffer.alloc(32, 5).toString('base64'), key: 'test' }),
    }), { JWT_SECRET } as Env);
    assert.equal(response.status, 400, email);
    assert.match(await response.text(), /Invalid email address/);
  }
  const response = await handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: `${'a'.repeat(100_000)}!`, masterPasswordHash: Buffer.alloc(32, 5).toString('base64'), key: 'test' }),
  }), { JWT_SECRET } as Env);
  assert.equal(response.status, 400);
});

test('domain normalization preserves wildcard and boundary-dot behavior', () => {
  assert.equal(normalizeEquivalentDomain('***.example.com'), 'example.com');
  assert.equal(normalizeEquivalentDomain('...example.com...'), 'example.com');
  assert.equal(normalizeEquivalentDomain('...example..com...'), '');
});

test('login approval auth requests are deleted and always refused', async () => {
  const env = { JWT_SECRET } as unknown as Env;
  const response = await handleGetAuthRequestResponse(
    new Request('https://vault.example.test/api/auth-requests/11111111-1111-4111-8111-111111111111/response?code=correct-access-code'),
    env,
    '11111111-1111-4111-8111-111111111111'
  );
  assert.equal(response.status, 403);
});

test('download content types never become active documents', () => {
  assert.equal(sanitizeDownloadContentType('text/html; charset=utf-8'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('application/vnd.evil+xml'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('text/xsl'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('not a media type'), 'application/octet-stream');
  assert.equal(sanitizeDownloadContentType('image/png'), 'image/png');
  assert.equal(sanitizeDownloadContentType(null), 'application/octet-stream');
});

test('HSTS is sent on HTTPS responses only', () => {
  const env = {} as Env;
  const https = applyCors(new Request('https://vault.example.test/api/version'), new Response('{}'), env);
  assert.equal(https.headers.get('Strict-Transport-Security'), 'max-age=31536000');
  const http = applyCors(new Request('http://localhost:8787/api/version'), new Response('{}'), env);
  assert.equal(http.headers.get('Strict-Transport-Security'), null);
});

test('notification hub ignores client-supplied internal routing parameters', async (ctx) => {
  ctx.mock.method(AuthService.prototype, 'verifyAccessToken', async () => ({ sub: 'owner', sstamp: 'owner-stamp' }));
  let forwarded: URL | null = null;
  const env = {
    JWT_SECRET,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (request: Request) => {
          forwarded = new URL(request.url);
          return new Response(null, { status: 204 });
        },
      }),
    },
  } as unknown as Env;
  await handleNotificationsHub(new Request(
    'https://vault.example.test/notifications/hub?nw_uid=victim&nw_did=victim-device&nw_sstamp=victim-stamp&nw_dstamp=victim-device-stamp&nw_auth_request_id=x',
    { headers: { Upgrade: 'websocket', Authorization: 'Bearer token' } }
  ), env);
  assert.ok(forwarded);
  const url = forwarded as URL;
  assert.equal(url.searchParams.get('nw_uid'), 'owner');
  assert.equal(url.searchParams.has('nw_did'), false);
  assert.equal(url.searchParams.has('nw_dstamp'), false);
  assert.equal(url.searchParams.has('nw_auth_request_id'), false);
  // The forwarded stamp binding is the hash of the verified session stamp,
  // never the client-supplied value or the raw stamp.
  assert.match(url.searchParams.get('nw_sstamp') || '', /^[0-9a-f]{64}$/);
  assert.notEqual(url.searchParams.get('nw_sstamp'), 'owner-stamp');
});

test('auth-request routes stay refused even with a spoofed acting-device header', async (ctx) => {
  const user = baseUser();
  ctx.mock.method(AuthService.prototype, 'verifyAccessTokenWithUser', async () => ({ payload: { sub: user.id, sstamp: user.securityStamp }, user }));
  ctx.mock.method(RateLimitService.prototype, 'consumeBudget', async () => ({ allowed: true, remaining: 100 }));
  const response = await handleRequest(new Request('https://vault.example.test/api/auth-requests/22222222-2222-4222-8222-222222222222', {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token',
      'X-Bitkey-Acting-Device-Id': 'spoofed-device',
    },
    body: JSON.stringify({ requestApproved: false }),
  }), { JWT_SECRET } as unknown as Env);
  assert.equal(response.status, 403);
});

test('locale file helpers accept configured paths and reject traversal names', () => {
  for (const [, fileName, variableName] of localeUtils.localeFiles) {
    assert.ok(localeUtils.readLocale(fileName, variableName));
  }
  assert.throws(() => localeUtils.readLocale('../package.json', 'x'), /Unsupported locale file/);
  assert.throws(() => localeUtils.writeLocale('../package.json', 'x', {}, 'header'), /Unsupported locale file/);
});

// --- M-1/L-1/L-2: step-up on factor add/replace/delete entry points ---

function stepUpTestDb(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER, locked_until INTEGER, updated_at INTEGER)');
  sqlite.exec('CREATE TABLE invites(code TEXT PRIMARY KEY, created_by TEXT, used_by TEXT, expires_at TEXT, status TEXT, created_at TEXT, updated_at TEXT)');
  sqlite.exec("CREATE TABLE audit_logs(id TEXT PRIMARY KEY, actor_user_id TEXT, action TEXT, category TEXT DEFAULT 'system', level TEXT DEFAULT 'info', target_type TEXT, target_id TEXT, metadata TEXT, created_at TEXT)");
  sqlite.exec('CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT)');
  const db: any = { prepare(sql: string) {
    let values: any[] = [];
    const stmt = {
      bind(...args: any[]) { values = args; return stmt; },
      async first(column?: string) {
        const row = sqlite.prepare(sql).get(...values) as any;
        if (!row) return null;
        return column ? row[column] ?? null : row;
      },
      async run() {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
          const results = sqlite.prepare(sql).all(...values);
          const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
          return { success: true, meta: { changes: after - before }, results };
        }
        const info = sqlite.prepare(sql).run(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) }, results: [] };
      },
      async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
    };
    return stmt;
  }, async batch(stmts: any[]) {
    const nested = Boolean((sqlite as any).isTransaction);
    if (!nested) sqlite.exec('BEGIN');
    try {
      const results = [];
      for (const stmt of stmts) results.push(await stmt.run());
      if (!nested) sqlite.exec('COMMIT');
      return results;
    } catch (error) { if (!nested) sqlite.exec('ROLLBACK'); throw error; }
  }, withSession() { return db; } };
  return { sqlite, db };
}

function currentTotpCode(secretBase32: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0; let value = 0; const bytes: number[] = [];
  for (const char of secretBase32) {
    value = (value << 5) | alphabet.indexOf(char); bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', Buffer.from(bytes)).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16)
    | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}

const STEP_UP_RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

function stepUpStorage(passkeyCount = 0): StorageService {
  return {
    countAccountPasskeyCredentialsByUserId: async () => passkeyCount,
    consumeTotpLoginCounter: async () => true,
  } as unknown as StorageService;
}

test('step-up: no factor passes, YubiKey-only and passkey-only require the recovery code', async (ctx) => {
  const { db } = stepUpTestDb(ctx);
  const env = { DB: db } as Env;
  const noFactor = baseUser({ totpSecret: null, totpRecoveryCode: STEP_UP_RECOVERY });
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), noFactor, {}), true);

  const yubiKeyOnly = baseUser({ totpSecret: null, yubikeyKey1: 'cccccccccccc', totpRecoveryCode: STEP_UP_RECOVERY });
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), yubiKeyOnly, {}), false);
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), yubiKeyOnly, { recoveryCode: 'wrong' }), false);
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), yubiKeyOnly, { recoveryCode: STEP_UP_RECOVERY }), true);

  const passkeyOnly = baseUser({ totpSecret: null, totpRecoveryCode: STEP_UP_RECOVERY });
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(1), passkeyOnly, {}), false);
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(1), passkeyOnly, { recoveryCode: STEP_UP_RECOVERY }), true);
});

test('step-up: TOTP proof accepts a current code and rejects a wrong one', async (ctx) => {
  const { db } = stepUpTestDb(ctx);
  const env = { DB: db } as Env;
  const user = baseUser({ totpRecoveryCode: STEP_UP_RECOVERY });
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user,
    { currentTotpToken: currentTotpCode(user.totpSecret!) }), true);
  const wrong = currentTotpCode(user.totpSecret!) === '000000' ? '000001' : '000000';
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user,
    { currentTotpToken: wrong }), false);
});

test('step-up failures are recorded in the cross-IP account budget and the hourly cap blocks proof', async (ctx) => {
  const { sqlite, db } = stepUpTestDb(ctx);
  const env = { DB: db, JWT_SECRET, ACCOUNT_ENCRYPTION_KEY } as Env;
  const user = baseUser({ totpSecret: null, yubikeyKey1: 'cccccccccccc', totpRecoveryCode: STEP_UP_RECOVERY });
  // Authenticated budget row (deep360 #33 separation).
  const key = `account:stepup:${createHash('sha256').update(user.id).digest('hex')}:auth`;
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user, { recoveryCode: 'wrong' }), false);
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user, {}), false); // deep4320: empty proof burns no budget
  const row = sqlite.prepare('SELECT attempts FROM login_attempts_ip WHERE ip = ?').get(key) as { attempts: number };
  assert.equal(row.attempts, 1);
  // Success refunds only its own reservation; prior failures stay counted.
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user, { recoveryCode: STEP_UP_RECOVERY }), true);
  assert.equal((sqlite.prepare('SELECT attempts FROM login_attempts_ip WHERE ip = ?').get(key) as { attempts: number }).attempts, 1);
  // At the hourly cap even a correct proof is refused until the window decays.
  sqlite.prepare('UPDATE login_attempts_ip SET attempts = 30, updated_at = ? WHERE ip = ?')
    .run(Date.now(), key);
  assert.equal(await verifyExistingTwoFactorStepUp(env, stepUpStorage(0), user, { recoveryCode: STEP_UP_RECOVERY }), false);
});

test('first-enabling TOTP while YubiKey exists requires step-up proof', async (ctx) => {
  mockAudit(ctx);
  const { db } = stepUpTestDb(ctx);
  const user = baseUser({ totpSecret: null, yubikeyKey1: 'cccccccccccc', totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const secret = 'JBSWY3DPEHPK3PXQ';
  const submit = (extra: Record<string, unknown>) => handleSetTotpStatus(new Request('https://vault.example.test/api/accounts/totp', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: true, secret, token: currentTotpCode(secret), masterPasswordHash: 'proof', ...extra }),
  }), { JWT_SECRET, DB: db } as unknown as Env, user.id);
  assert.equal((await submit({})).status, 400);
  assert.equal(user.totpSecret, null);
  assert.equal((await submit({ recoveryCode: STEP_UP_RECOVERY })).status, 200);
  assert.equal(user.totpSecret, secret);
});

test('registering a login passkey while a factor exists requires step-up at attestation issuance', async (ctx) => {
  const { db } = stepUpTestDb(ctx);
  const user = baseUser({ totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  ctx.mock.method(StorageService.prototype, 'saveAccountPasskeyChallenge', async () => true);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const submit = (extra: Record<string, unknown>) => handleGetAccountPasskeyAttestationOptions(
    new Request('https://vault.example.test/api/webauthn/attestation-options', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'proof', ...extra }),
    }), { JWT_SECRET, DB: db } as unknown as Env, user.id, user);
  assert.equal((await submit({})).status, 400);
  const issued = await submit({ recoveryCode: STEP_UP_RECOVERY });
  assert.equal(issued.status, 200);
  // One-time recovery-code step-up: replacement rides the response header.
  const rotated = issued.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotated && rotated !== STEP_UP_RECOVERY);
});

test('key replacement and API-key view/rotate require step-up when a factor exists', async (ctx) => {
  mockAudit(ctx);
  const user = baseUser({ totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => new Date().toISOString());
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
  const env = { JWT_SECRET } as unknown as Env;
  const wrapped = `2.${Buffer.alloc(16).toString('base64')}|${Buffer.alloc(80).toString('base64')}|${Buffer.alloc(32).toString('base64')}`;
  const post = (handler: typeof handleSetKeys, body: Record<string, unknown>) => handler(new Request('https://vault.example.test/api/accounts/x', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: 'proof', key: wrapped, ...body }),
  }), env, user.id);
  for (const handler of [handleSetKeys, handleGetApiKey, handleRotateApiKey]) {
    assert.equal((await post(handler, {})).status, 400);
    assert.equal((await post(handler, { currentTotpToken: currentTotpCode(user.totpSecret!) })).status, 200);
  }
  // Without any factor, the master password alone still suffices.
  const noFactor = baseUser({ totpSecret: null, totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => noFactor);
  assert.equal((await post(handleRotateApiKey, {})).status, 200);
});

test('backup and admin operations require step-up beyond the master password', async (ctx) => {
  mockAudit(ctx);
  const { db } = stepUpTestDb(ctx);
  const env = { DB: db, JWT_SECRET, ACCOUNT_ENCRYPTION_KEY } as Env;
  const admin = baseUser({ role: 'admin', totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => admin);
  let invites = 0;
  ctx.mock.method(StorageService.prototype, 'createInvite', async () => { invites += 1; return true; });

  const invite = (body: Record<string, unknown>) => handleAdminCreateInvite(
    new Request('https://vault.example.test/api/admin/invites', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), env, admin);
  // Session + master password alone must not mint an invite.
  assert.equal((await invite({ masterPasswordHash: 'hash' })).status, 400);
  assert.equal(invites, 0);
  const created = await invite({ masterPasswordHash: 'hash', recoveryCode: STEP_UP_RECOVERY });
  assert.equal(created.status, 201, await created.clone().text());
  assert.equal(invites, 1);
  // Recovery-code step-up is one-time now that admin wires the sink: the
  // replacement rides the response header and is the only valid code.
  const rotatedAfterInvite = created.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotatedAfterInvite && rotatedAfterInvite !== STEP_UP_RECOVERY);

  // Backup public-key replacement (the TOTP-exfiltration chain) is gated too:
  // without step-up it is refused before the key payload is even parsed.
  const register = (body: Record<string, unknown>) => handleRegisterBackupPublicKey(
    new Request('https://vault.example.test/api/admin/backup/public-key', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), env, admin);
  const blocked = await register({ masterPasswordHash: 'hash', publicKeyJson: '{}' });
  assert.equal(blocked.status, 400);
  assert.match(await blocked.text(), /step-up/);
  const passed = await register({ masterPasswordHash: 'hash', recoveryCode: rotatedAfterInvite, publicKeyJson: '' });
  assert.equal(passed.status, 400);
  assert.match(await passed.text(), /publicKeyJson is required/);
});

test('invite list is masked, delete resolves the opaque id, audit settings and Yubico credentials require step-up', async (ctx) => {
  mockAudit(ctx);
  const { sqlite, db } = stepUpTestDb(ctx);
  const env = { DB: db, JWT_SECRET, ACCOUNT_ENCRYPTION_KEY } as Env;
  const admin = baseUser({ role: 'admin', totpRecoveryCode: STEP_UP_RECOVERY });
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'consumeTotpLoginCounter', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => admin);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'setConfigValue', async () => {});
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMax', async () => 0);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsWithStatus', async () => ({ pruned: 0, truncated: false }));
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogsToMaxWithStatus', async () => ({ pruned: 0, truncated: false }));

  const code = '0123456789abcdef0123456789abcdef01234567';
  // Stored rows carry SHA-256(code); the opaque list id is that hash.
  const storedCode = createHash('sha256').update(code).digest('hex');
  sqlite.prepare('INSERT INTO invites(code, created_by, expires_at, status, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?)').run(storedCode, admin.id, new Date(Date.now() + 3600_000).toISOString(), 'active', new Date().toISOString(), new Date().toISOString());
  const invite = { code: storedCode, status: 'active', createdBy: admin.id, usedBy: null,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3600_000).toISOString() };
  ctx.mock.method(StorageService.prototype, 'listInvites', async () => [invite]);
  let deletedCode = '';
  ctx.mock.method(StorageService.prototype, 'deleteInvite', async (value: string) => { deletedCode = value; return true; });

  const list = await handleAdminListInvites(new Request('https://vault.example.test/api/admin/invites'), env, admin);
  assert.equal(list.status, 200);
  const listed = (await list.json() as any).data[0];
  assert.equal(listed.inviteLink, null);
  assert.ok(!String(listed.code).includes(code.slice(0, 8)), 'list must not leak the invite code');
  assert.match(String(listed.id), /^[0-9a-f]{64}$/);

  const del = (body: Record<string, unknown>) => handleAdminDeleteInvite(
    new Request(`https://vault.example.test/api/admin/invites/${listed.id}`, {
      method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), env, admin, listed.id);
  assert.equal((await del({ masterPasswordHash: 'hash' })).status, 400);
  assert.equal(deletedCode, '');
  const deleted = await del({ masterPasswordHash: 'hash', recoveryCode: STEP_UP_RECOVERY });
  assert.equal(deleted.status, 204);
  assert.equal(deletedCode, storedCode);
  const rotatedAfterDelete = deleted.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotatedAfterDelete && rotatedAfterDelete !== STEP_UP_RECOVERY);

  const saveSettings = (body: Record<string, unknown>) => handleAdminUpdateAuditLogSettings(
    new Request('https://vault.example.test/api/admin/logs/settings', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), env, admin);
  assert.equal((await saveSettings({ retentionDays: 7 })).status, 400);
  assert.equal((await saveSettings({ retentionDays: 7, masterPasswordHash: 'hash' })).status, 400);
  const savedSettings = await saveSettings({ retentionDays: 7, masterPasswordHash: 'hash', recoveryCode: rotatedAfterDelete });
  assert.equal(savedSettings.status, 200);
  const rotatedAfterSettings = savedSettings.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotatedAfterSettings && rotatedAfterSettings !== rotatedAfterDelete);

  const post = (handler: any, body: Record<string, unknown>) => handler(
    new Request('https://vault.example.test/api/two-factor/x', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'hash', ...body }),
    }), env, admin.id);
  // Yubico credential read/write/bootstrap: master password alone is refused.
  assert.equal((await post(handleGetTwoFactorYubiKey, {})).status, 400);
  // Recovery-code step-up is one-time: each use rotates the code and the
  // replacement rides the response header for the next call.
  const getYubiKey = await post(handleGetTwoFactorYubiKey, { recoveryCode: rotatedAfterSettings });
  assert.equal(getYubiKey.status, 200);
  const rotated1 = getYubiKey.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotated1 && rotated1 !== rotatedAfterSettings);
  const yubicoSecret = Buffer.alloc(20, 7).toString('base64');
  assert.equal((await post(handlePutTwoFactorYubiKeyConfig, { yubicoClientId: '1', yubicoSecretKey: yubicoSecret })).status, 400);
  // Usability probe: the validation mirror recognizes the submitted
  // credentials (signed BAD_OTP for the fabricated probe OTP).
  ctx.mock.method(globalThis, 'fetch', async (input: any) =>
    signedYubicoVerifyResponse(String(input), yubicoSecret, 'BAD_OTP'));
  const deleteRefresh = ctx.mock.method(
    StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 1);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  const stampBeforeConfig = admin.securityStamp;
  const putConfig = await post(handlePutTwoFactorYubiKeyConfig,
    { yubicoClientId: '1', yubicoSecretKey: yubicoSecret, recoveryCode: rotated1 });
  assert.equal(putConfig.status, 200);
  assert.notEqual(admin.securityStamp, stampBeforeConfig, 'credential replacement rotates the stamp');
  assert.equal(deleteRefresh.mock.callCount(), 1, 'credential replacement revokes refresh tokens');
  const rotated2 = putConfig.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotated2 && rotated2 !== rotated1);
  // OTP shape is judged before proof: a malformed OTP neither reaches
  // step-up nor burns the one-time recovery code.
  const bootstrapMalformed = await post(handleBootstrapTwoFactorYubiKeyConfig, { otp: 'invalid' });
  assert.match(await bootstrapMalformed.text(), /Invalid YubiKey OTP/);
  assert.equal(admin.totpRecoveryCode, rotated2);
  const shapeValidOtp = 'c'.repeat(44);
  const bootstrapBlocked = await post(handleBootstrapTwoFactorYubiKeyConfig, { otp: shapeValidOtp });
  assert.match(await bootstrapBlocked.text(), /step-up/);
  assert.equal(admin.totpRecoveryCode, rotated2);
  ctx.mock.method(globalThis, 'fetch', async () => { throw new Error('offline'); });
  const bootstrapPassed = await post(handleBootstrapTwoFactorYubiKeyConfig,
    { otp: shapeValidOtp, recoveryCode: rotated2 });
  assert.match(await bootstrapPassed.text(), /Unable to initialize Yubico validation credentials/);
  // Step-up consumed rotated2 before the credential request failed: the replacement
  // must ride the header or the recovery path is silently destroyed.
  const rotated3 = bootstrapPassed.headers.get('X-Bitkey-New-Recovery-Code');
  assert.ok(rotated3 && rotated3 !== rotated2);
  assert.equal(admin.totpRecoveryCode, rotated3);
});

// Signed Yubico validation response, as the real mirror returns:
// every parameter except h is HMAC-SHA1-signed with the client
// secret (base64) over the sorted canonical query.
function signedYubicoVerifyResponse(url: string, secretBase64: string, status: string): Response {
  const query = new URL(url).searchParams;
  const params: Record<string, string> = {
    nonce: query.get('nonce') || '',
    otp: query.get('otp') || '',
    status,
    t: '2026-12-30T00:00:00Z0000',
  };
  const canonical = Object.entries(params).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`).join('&');
  const h = createHmac('sha1', Buffer.from(secretBase64, 'base64'))
    .update(canonical).digest('base64');
  const text = [...Object.entries(params), ['h', h]]
    .map(([key, value]) => `${key}=${value}`).join('\r\n');
  return new Response(text, { status: 200 });
}

test('Yubico credential replacement: fake credentials refused, usable ones revoke sessions', async (ctx) => {
  mockAudit(ctx);
  const { sqlite, db } = stepUpTestDb(ctx);
  const env = { DB: db, JWT_SECRET, ACCOUNT_ENCRYPTION_KEY } as Env;
  const admin = baseUser({ role: 'admin', totpSecret: null, totpRecoveryCode: null });
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => admin);
  ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  const deleteRefresh = ctx.mock.method(
    StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 1);
  const deleteTrusted = ctx.mock.method(
    StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  // Working credentials already configured.
  sqlite.prepare('INSERT INTO config(key, value) VALUES(?, ?), (?, ?)')
    .run('globalSettings__yubico__clientId', '111',
      'globalSettings__yubico__key', Buffer.alloc(20, 1).toString('base64'));
  const usableSecret = Buffer.alloc(20, 2).toString('base64');
  const realSecret = Buffer.alloc(20, 3).toString('base64');
  ctx.mock.method(globalThis, 'fetch', async (input: any) => {
    const url = String(input);
    const clientId = new URL(url).searchParams.get('id');
    if (clientId === '222') return signedYubicoVerifyResponse(url, usableSecret, 'BAD_OTP');
    // Unknown client / wrong secret: the mirror signs with the real
    // secret (or not at all), never with the submitted one.
    return signedYubicoVerifyResponse(url, realSecret, 'BAD_SIGNATURE');
  });
  const post = (body: Record<string, unknown>) => handlePutTwoFactorYubiKeyConfig(
    new Request('https://vault.example.test/api/two-factor/yubikey/config', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: 'hash', ...body }),
    }), env, admin.id);
  const configuredClientId = () => (sqlite.prepare(
    'SELECT value FROM config WHERE key = ?').get('globalSettings__yubico__clientId') as any).value;

  const stampBefore = admin.securityStamp;
  const fake = await post({ yubicoClientId: '999', yubicoSecretKey: Buffer.alloc(20, 9).toString('base64') });
  assert.equal(fake.status, 400);
  assert.match(await fake.text(), /could not be verified; previous credentials were kept/);
  assert.equal(configuredClientId(), '111', 'fake credentials do not replace working ones');
  assert.equal(admin.securityStamp, stampBefore, 'refused replacement does not rotate the stamp');
  assert.equal(deleteRefresh.mock.callCount(), 0);

  const replaced = await post({ yubicoClientId: '222', yubicoSecretKey: usableSecret });
  assert.equal(replaced.status, 200, await replaced.clone().text());
  assert.equal(configuredClientId(), '222');
  assert.notEqual(admin.securityStamp, stampBefore, 'replacement rotates the security stamp');
  assert.equal(admin.apiKey, null, 'replacement clears the API key');
  assert.equal(deleteRefresh.mock.callCount(), 1, 'old refresh tokens revoked');
  assert.equal(deleteTrusted.mock.callCount(), 1, 'trusted-device tokens revoked');
});
