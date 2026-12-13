import { handleGetApiKey, handleRotateApiKey } from '../src/handlers/accounts.ts';
import { hashApiKey, verifyApiKey } from '../src/utils/api-key.ts';
import { DatabaseSync } from 'node:sqlite';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function createUserRow(apiKey) {
  return {
    id: 'user-1',
    email: 'user@example.com',
    name: 'User',
    master_password_hint: null,
    master_password_hash: 'master-proof',
    key: 'wrapped-user-key',
    private_key: null,
    public_key: null,
    account_signatures: null,
    kdf_type: 0,
    kdf_iterations: 600000,
    kdf_memory: null,
    kdf_parallelism: null,
    security_stamp: 'security-stamp-original',
    role: 'user',
    status: 'active',
    verify_devices: 0,
    totp_secret: null,
    totp_recovery_code: null,
    yubikey_key1: null,
    yubikey_key2: null,
    yubikey_key3: null,
    yubikey_key4: null,
    yubikey_key5: null,
    yubikey_nfc: 0,
    api_key: apiKey,
    created_at: '2026-01-01T00:00:00.000Z',
    updated_at: '2026-01-01T00:00:00.000Z',
  };
}

function createDb(apiKey) {
  const budgets = new DatabaseSync(':memory:');
  budgets.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER)');
  const initialUser = createUserRow(apiKey);
  const columns = Object.keys(initialUser);
  budgets.exec(`CREATE TABLE users(${columns.map(column => `${column} ${typeof initialUser[column] === 'number' ? 'INTEGER' : 'TEXT'}${column === 'id' ? ' PRIMARY KEY' : ''}`).join(', ')}, user_key_id TEXT)`);
  budgets.prepare(`INSERT INTO users(${columns.join(', ')}) VALUES(${columns.map(() => '?').join(', ')})`).run(...Object.values(initialUser));
  const state = {
    get user() { return budgets.prepare('SELECT * FROM users').get(); },
    userWrites: 0,
    refreshDeletes: 0,
    auditActions: [],
  };
  const db = {
    prepare(sql) {
      let bindings = [];
      const statement = {
        bind(...values) {
          bindings = values;
          return statement;
        },
        async first() {
          if (sql.includes('rate_limit_buckets')) return budgets.prepare(sql).get(...bindings) ?? null;
          if (/FROM users WHERE id = \?/i.test(sql)) return budgets.prepare(sql).get(...bindings) ?? null;
          return null;
        },
        async all() {
          return { results: [] };
        },
        async run() {
          if (sql.includes('rate_limit_buckets')) return { meta: { changes: Number(budgets.prepare(sql).run(...bindings).changes) } };
          if (/^(?:INSERT INTO|UPDATE) users\b/i.test(sql)) {
            state.userWrites += 1;
            return { meta: { changes: Number(budgets.prepare(sql).run(...bindings).changes) } };
          }
          if (/DELETE FROM refresh_tokens/i.test(sql)) state.refreshDeletes += 1;
          if (/INSERT INTO audit_logs/i.test(sql)) state.auditActions.push(bindings[2]);
          return { meta: { changes: 1 } };
        },
      };
      return statement;
    },
    async batch(statements) {
      return statements.map(() => ({ success: true, meta: { changes: 1 } }));
    },
  };
  return { db, state };
}

function request() {
  return new Request('https://nodewarden.example/api/accounts/api-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: 'master-proof' }),
  });
}

function env(db) {
  return { DB: db, JWT_SECRET: 'test-secret-at-least-thirty-two-characters' };
}

const existingKey = 'ExistingApiKey1234567';
const view = createDb(await hashApiKey(existingKey));
const viewResponse = await handleGetApiKey(request(), env(view.db), 'user-1');
const viewBody = await viewResponse.json();
assert(viewResponse.status === 200, 'Checking an existing API key failed');
assert(viewBody.apiKey === null && viewBody.hasApiKey === true, 'Stored API key was disclosed');
assert(view.state.userWrites === 0, 'View unexpectedly rewrote the user');
assert(view.state.refreshDeletes === 0, 'View unexpectedly revoked refresh tokens');
assert(view.state.auditActions.includes('account.api_key.view'), 'View audit action is missing');

const rotate = createDb(await hashApiKey(existingKey));
const rotateResponse = await handleRotateApiKey(request(), env(rotate.db), 'user-1');
const rotateBody = await rotateResponse.json();
assert(rotateResponse.status === 200, 'API key rotation failed');
assert(rotateBody.apiKey && rotateBody.apiKey !== existingKey, 'Rotation returned the old API key');
assert(rotate.state.user.api_key === await hashApiKey(rotateBody.apiKey), 'Rotation did not persist only the hash');
assert(rotate.state.user.security_stamp !== 'security-stamp-original', 'Rotation did not revoke access sessions');
assert(rotate.state.refreshDeletes === 1, 'Rotation did not revoke refresh sessions');
assert(!(await verifyApiKey(existingKey, rotate.state.user.api_key)), 'Old API key still authenticates');
assert(await verifyApiKey(rotateBody.apiKey, rotate.state.user.api_key), 'Rotated API key does not authenticate');

const legacyPlain = 'LegacyHashedApiKey123456789';
const legacy = createDb(await hashApiKey(legacyPlain));
const legacyResponse = await handleGetApiKey(request(), env(legacy.db), 'user-1');
assert(legacyResponse.status === 200 && (await legacyResponse.json()).apiKey === null, 'Hashed key was disclosed');
assert(legacy.state.userWrites === 0, 'Legacy hashed key was silently rotated');
assert(await verifyApiKey(legacyPlain, legacy.state.user.api_key), 'Legacy hashed API key stopped authenticating');

const missing = createDb(null);
const missingResponse = await handleGetApiKey(request(), env(missing.db), 'user-1');
const missingBody = await missingResponse.json();
assert(missingResponse.status === 200 && !!missingBody.apiKey, 'Missing legacy API key was not initialized');
assert(missing.state.userWrites === 1, 'Missing legacy API key initialization was not persisted');
assert(missing.state.user.api_key === await hashApiKey(missingBody.apiKey), 'Initial API key persisted in plaintext');
assert(!(await verifyApiKey('readable-key', 'readable-key')), 'Plaintext storage is still accepted');

console.log('Hash-only API key creation, lookup and rotation semantics: PASS');
