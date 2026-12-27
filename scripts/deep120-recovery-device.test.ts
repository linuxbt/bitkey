import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handleUpdateCipher } from '../src/handlers/ciphers';
import {
  handleDeactivateDevice,
  handleDeleteDevice,
} from '../src/handlers/devices';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  runWithRotatedRecoveryCodeTracking,
  verifyExistingTwoFactorStepUp,
  type TwoFactorStepUpResult,
} from '../src/services/two-factor-step-up';
import type { Env, User } from '../src/types';

// Deep-120 shard B regressions:
// 24: single-device delete/deactivate take master-password + step-up,
//     same as delete-all (password alone refused, device survives).
// 25: public recovery strips every factor AND the recovery code (no
//     lingering code for the first later factor to inherit); first-factor
//     passkey enrollment always mints fresh.
// 26: public recover-2fa reserves the cross-IP account budget (5/hour)
//     before verification; success refunds it.
// 27: abnormal-volume cipher content overwrites (>20/hour) require
//     master-password + step-up; echoes and ordinary edits stay
//     session-only; one proof resets the allowance.
// 28: device registration upsert is CAS-guarded on the row the gates
//     read — a stale echo cannot resurrect untrusted/deleted trust
//     material or the whole row.
// 29: a recovery-code rotation is recorded into request-scoped tracking
//     so a handler throwing after step-up cannot lose the new code.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, results, meta: { changes: results.length } };
      }
      return { success: true, results: [], meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    _batchQueue: Promise.resolve(),
    async batch(statements: any[]) {
      const runBatch = async () => {
        sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) results.push(await statement.run());
          sqlite.exec('COMMIT');
          return results;
        } catch (error) { sqlite.exec('ROLLBACK'); throw error; }
      };
      const queued = this._batchQueue.then(runBatch, runBatch);
      this._batchQueue = queued.catch(() => undefined);
      return queued;
    },
  };
  await ensureStorageSchema(db);
  // RateLimitService caches table readiness process-wide; a fresh
  // in-memory DB per test needs the tables created explicitly.
  sqlite.exec('CREATE TABLE IF NOT EXISTS rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)');
  sqlite.exec('CREATE TABLE IF NOT EXISTS login_attempts_ip(ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL, locked_until INTEGER, updated_at INTEGER NOT NULL)');
  const accountKey = 'Wf1qcxmWemU188F71/YhS3mDUt8VG8Wc06HVlasRaY0=';
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-at-least-32-chars-long!!',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (hash: string) => hash === 'proof-hash');
  const req = (body?: unknown, method = 'POST', ip = '203.0.113.10') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': ip, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const seedDevice = (id: string, keys: [string, string, string] | null = ['uk', 'pk', 'sk']) => {
    sqlite.prepare(
      'INSERT INTO devices(user_id,device_identifier,name,type,session_stamp,encrypted_user_key,encrypted_public_key,encrypted_private_key,created_at,updated_at,last_seen_at) VALUES(?,?,?,1,?,?,?,?,?,?,?)'
    ).run(OWNER, id, 'Phone', 's1', keys?.[0] ?? null, keys?.[1] ?? null, keys?.[2] ?? null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  return { sqlite, db, env, req, one, seedDevice, accountKey };
}

test('24: single-device delete/deactivate require step-up like delete-all', async (ctx) => {
  const f = await fixture(ctx);
  f.seedDevice('dev-a');
  f.seedDevice('dev-b');

  // Password alone (leaked hash + stolen session) is refused; row stays.
  let res = await handleDeleteDevice(
    f.req({ masterPasswordHash: 'proof-hash' }, 'DELETE'), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 400);
  assert.ok(f.one('SELECT device_identifier FROM devices WHERE device_identifier=?', 'dev-a'));
  res = await handleDeactivateDevice(
    f.req({ masterPasswordHash: 'proof-hash' }), f.env, OWNER, 'dev-b');
  assert.equal(res.status, 400);
  assert.ok(f.one('SELECT device_identifier FROM devices WHERE device_identifier=?', 'dev-b'));

  // With step-up proof both succeed; the rotated code rides the header.
  res = await handleDeleteDevice(
    f.req({ masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY }, 'DELETE'), f.env, OWNER, 'dev-a');
  assert.equal(res.status, 200);
  assert.equal(f.one('SELECT device_identifier FROM devices WHERE device_identifier=?', 'dev-a'), undefined);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  res = await handleDeactivateDevice(
    f.req({ masterPasswordHash: 'proof-hash', recoveryCode: rotated }), f.env, OWNER, 'dev-b');
  assert.equal(res.status, 200);
  assert.equal(f.one('SELECT device_identifier FROM devices WHERE device_identifier=?', 'dev-b'), undefined);
});

test('25+26: recovery clears the code with the factors and refunds the account budget', async (ctx) => {
  const f = await fixture(ctx);
  const res = await handleRecoverTwoFactor(f.req({
    email: 'owner@example.test', masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }), f.env);
  assert.equal(res.status, 200);
  const body = await res.json() as any;
  assert.equal(body.newRecoveryCode, null, 'no lingering code is handed out');
  const row = f.one('SELECT totp_secret, totp_recovery_code FROM users WHERE id=?', OWNER);
  assert.equal(row.totp_secret, null);
  assert.equal(row.totp_recovery_code, null, 'code dies with the last factor');
  // The reserved account-budget slot was refunded on success.
  const bucket = f.one("SELECT attempts FROM login_attempts_ip WHERE ip LIKE 'account:recover2fa:%'");
  assert.equal(bucket.attempts, 0);
});

test('25: first-factor passkey enrollment mints fresh, never inherits', () => {
  const source = readFileSync(new URL('../src/handlers/account-passkeys.ts', import.meta.url), 'utf8');
  assert.match(source, /const hadFactorBefore = isTotpEnabled\(freshUser\.totpSecret\)/);
  assert.match(source, /if \(!hadFactorBefore \|\| !freshUser\.totpRecoveryCode\) \{\s+freshUser\.totpRecoveryCode = createRecoveryCode\(\);/);
});

test('26: recover-2fa account budget caps guesses across IPs', async (ctx) => {
  const f = await fixture(ctx);
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode('recover-2fa:owner@example.test'));
  const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
  // 5 retained failures within the hour: even the correct code from a
  // fresh IP is refused before verification.
  f.sqlite.prepare('INSERT INTO login_attempts_ip(ip,attempts,locked_until,updated_at) VALUES(?,5,NULL,?)')
    .run(`account:recover2fa:${hex}`, Date.now());
  let res = await handleRecoverTwoFactor(f.req({
    email: 'owner@example.test', masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }, 'POST', '198.51.100.99'), f.env);
  assert.equal(res.status, 429);
  assert.ok(f.one('SELECT totp_secret FROM users WHERE id=?', OWNER).totp_secret, 'factors untouched');

  // After the window decays the same correct attempt succeeds.
  f.sqlite.prepare('UPDATE login_attempts_ip SET updated_at=? WHERE ip=?')
    .run(Date.now() - 61 * 60 * 1000, `account:recover2fa:${hex}`);
  res = await handleRecoverTwoFactor(f.req({
    email: 'owner@example.test', masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }, 'POST', '198.51.100.99'), f.env);
  assert.equal(res.status, 200);
});

test('27: bulk cipher overwrites require proof; echoes stay session-only', async (ctx) => {
  const f = await fixture(ctx);
  f.sqlite.prepare(
    'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
    'VALUES(?,?,1,NULL,?,NULL,0,?,0,NULL,?,?,NULL,NULL)'
  ).run('c1', OWNER, enc(1), JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  const base = { type: 1, name: enc(1), login: { username: enc(2), password: enc(4) } };
  const changed = { ...base, name: enc(7), login: { username: enc(2), password: enc(8) } };

  // Ordinary single edit: session-only.
  let res = await handleUpdateCipher(f.req(changed, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200);

  // Exhaust the hourly allowance: the next content change is refused
  // without proof and nothing lands; a byte-identical echo still passes.
  const windowStart = Math.floor(Date.now() / 1000 / 3600) * 3600;
  for (const start of [windowStart, windowStart + 3600]) {
    f.sqlite.prepare('INSERT OR REPLACE INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?,20,?,?)')
      .run(`${OWNER}:cipher-overwrite:${start}`, (start + 3600) * 1000, Date.now());
  }
  const overwrite = { ...changed, name: enc(9) };
  res = await handleUpdateCipher(f.req(overwrite, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /bulk-overwriting/i);
  assert.equal(f.one('SELECT name FROM ciphers WHERE id=?', 'c1').name, enc(7), 'refused overwrite did not land');
  res = await handleUpdateCipher(f.req(changed, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, 'echo is not an overwrite');

  // One proof lands the overwrite and resets the allowance.
  res = await handleUpdateCipher(
    f.req({ ...overwrite, masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY }, 'PUT'),
    f.env, OWNER, 'c1');
  assert.equal(res.status, 200);
  assert.equal(f.one('SELECT name FROM ciphers WHERE id=?', 'c1').name, enc(9));
  res = await handleUpdateCipher(
    f.req({ ...overwrite, name: enc(10) }, 'PUT'), f.env, OWNER, 'c1');
  assert.equal(res.status, 200, 'allowance reset by the proof');
});

test('28: registration upsert CAS cannot resurrect untrusted or deleted trust', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.accountKey);
  f.seedDevice('dev-a');
  const snapshot = {
    exists: true, name: 'Phone', type: 1, createdAt: '2026-01-01T00:00:00.000Z',
    encryptedUserKey: 'uk', encryptedPublicKey: 'pk', encryptedPrivateKey: 'sk',
  };
  const echoKeys = { encryptedUserKey: 'uk', encryptedPublicKey: 'pk', encryptedPrivateKey: 'sk' };
  const upsertEcho = () => storage.upsertDevice(
    OWNER, 'dev-a', 'Phone', 1, undefined,
    { ...echoKeys, expected: snapshot } as typeof echoKeys & { expected: typeof snapshot });

  // Matching snapshot: plain re-register lands.
  assert.equal(await upsertEcho(), true);

  // Concurrent untrust cleared the keys after the gate read: the stale
  // echo must not resurrect them.
  f.sqlite.prepare(
    'UPDATE devices SET encrypted_user_key=NULL, encrypted_public_key=NULL, encrypted_private_key=NULL WHERE device_identifier=?'
  ).run('dev-a');
  assert.equal(await upsertEcho(), false);
  assert.equal(f.one('SELECT encrypted_user_key AS k FROM devices WHERE device_identifier=?', 'dev-a').k, null);

  // Concurrent delete: the echo must not recreate the row.
  f.sqlite.prepare('DELETE FROM devices WHERE device_identifier=?').run('dev-a');
  assert.equal(await upsertEcho(), false);
  assert.equal(f.one('SELECT device_identifier FROM devices WHERE device_identifier=?', 'dev-a'), undefined);

  // Expected-absent against a row that appeared meanwhile: no overwrite.
  f.seedDevice('dev-b');
  assert.equal(await storage.upsertDevice(
    OWNER, 'dev-b', 'Evil', 6, undefined,
    { ...echoKeys, expected: { exists: false } } as typeof echoKeys & { expected: { exists: boolean } }), false);
  assert.equal(f.one('SELECT name FROM devices WHERE device_identifier=?', 'dev-b').name, 'Phone');
});

test('29: rotation survives a handler throwing after step-up', async (ctx) => {
  const f = await fixture(ctx);
  const storage = new StorageService(f.db, f.accountKey);
  const user = await storage.getUserById(OWNER) as User;
  assert.ok(user);
  // Audit writes explode: rotation must still return the new code.
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {
    throw new Error('audit down');
  });
  const tracked: TwoFactorStepUpResult = {};
  const sink: TwoFactorStepUpResult = {};
  await assert.rejects(
    runWithRotatedRecoveryCodeTracking(tracked, async () => {
      const ok = await verifyExistingTwoFactorStepUp(
        f.env, storage, user, { recoveryCode: RECOVERY }, sink);
      assert.equal(ok, true);
      throw new Error('handler exploded after step-up');
    }),
    /handler exploded/
  );
  assert.ok(sink.newRecoveryCode && sink.newRecoveryCode !== RECOVERY);
  assert.equal(tracked.newRecoveryCode, sink.newRecoveryCode,
    'router catch can attach the tracked code to its 500');
  const reloaded = await storage.getUserById(OWNER) as User;
  assert.equal(reloaded.totpRecoveryCode, sink.newRecoveryCode, 'persisted code is the surfaced one');
});
