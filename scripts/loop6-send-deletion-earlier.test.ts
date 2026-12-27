import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleCreateFileSendV2,
  handleCreateSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// Loop-6 regression (1 Medium): moving an existing Send's deletionDate
// earlier is a delete-class operation and requires master-password +
// step-up proof, same as deleting the Send outright — otherwise a
// stolen session could schedule destruction one minute out and bypass
// the loop-5 delete proof. Extending the date, round-tripping it
// unchanged, ordinary edits, and creating a Send with a near date stay
// session-only. Invalid requests and missing Sends never burn a
// one-time code. The Web Vault editor collects the proof when the
// deletion days are shortened.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const PROOF = { masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY };
const DAY = 86400000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  // D1-faithful statement mock: batch()/run() surface RETURNING and
  // SELECT rows in `results`, and meta.changes counts trigger writes
  // too (total_changes delta), matching production D1.
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql) || /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      const info = sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return {
        success: true,
        meta: { changes: after - before, last_row_id: Number(info.lastInsertRowid) },
        results: [],
      };
    },
    first: async (column?: string) => {
      const row = sqlite.prepare(sql).get(...values) as any;
      if (!row) return null;
      return column ? row[column] ?? null : row;
    },
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const nested = Boolean((sqlite as any).isTransaction);
      if (!nested) sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        if (!nested) sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        if (!nested) sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  const accountKey = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,32,4,'stamp-1','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const env = {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS_KV: {
      get: async () => null,
      getWithMetadata: async () => ({ value: null, metadata: null }),
      put: async () => {},
      delete: async () => {},
      list: async () => ({ keys: [], list_complete: true, cursor: '' }),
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
  const seedSend = (id: string, deletionDate: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
      'VALUES(?,?,0,?,NULL,?,?,?,NULL,NULL,?,NULL,NULL,0,0,NULL,?,?,NULL,?)'
    ).run(
      id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      (over.passwordHash as string) ?? null, (over.authType as number) ?? 0,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', deletionDate
    );
  };
  const row = (id: string) =>
    sqlite.prepare('SELECT deletion_date, password_hash, auth_type FROM sends WHERE id = ?').get(id) as any;
  return { sqlite, env, req, seedSend, row };
}

test('M: moving deletionDate earlier requires master password + step-up', async (ctx) => {
  const f = await fixture(ctx);
  const stored = inDays(7);
  const earlier = new Date(Date.now() + 60000).toISOString();
  f.seedSend('s1', stored);

  // Session alone (official-client shape) is refused with Web Vault
  // guidance and the stored date is untouched.
  let res = await handleUpdateSend(f.req({ deletionDate: earlier }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /deletion date earlier/);
  assert.match((await handleUpdateSend(f.req({ DeletionDate: earlier }, 'PUT'), f.env, OWNER, 's1')
    .then((r) => r.json()) as any).message, /Web Vault/);
  assert.equal(f.row('s1').deletion_date, stored);
  // Master password without step-up (2FA enrolled) is not enough.
  res = await handleUpdateSend(
    f.req({ deletionDate: earlier, masterPasswordHash: 'proof-hash' }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(f.row('s1').deletion_date, stored);
  // Full proof moves the date and rotates the recovery code via header.
  res = await handleUpdateSend(f.req({ deletionDate: earlier, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').deletion_date, earlier);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  // The old code is dead for the next earlier move; the rotated one works.
  const evenEarlier = new Date(Date.now() + 30000).toISOString();
  res = await handleUpdateSend(f.req({ deletionDate: evenEarlier, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  res = await handleUpdateSend(
    f.req({ deletionDate: evenEarlier, masterPasswordHash: 'proof-hash', recoveryCode: rotated }, 'PUT'),
    f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').deletion_date, evenEarlier);
});

test('M: extending, round-tripping, ordinary edits and near-date creation stay session-only', async (ctx) => {
  const f = await fixture(ctx);
  const stored = inDays(7);
  f.seedSend('s1', stored);

  // Equal round-trip (official clients resend the stored date) and
  // extension need no proof.
  let res = await handleUpdateSend(f.req({ deletionDate: stored }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  const later = inDays(14);
  res = await handleUpdateSend(f.req({ deletionDate: later }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').deletion_date, later);
  // Ordinary edit without a deletionDate needs no proof.
  res = await handleUpdateSend(f.req({ name: enc(5), disabled: true }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  // Creating a new Send with a near deletion date is not destructive.
  const near = new Date(Date.now() + 60000).toISOString();
  res = await handleCreateSend(f.req({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) }, deletionDate: near,
  }), f.env, OWNER);
  assert.equal(res.status, 200);
  res = await handleCreateFileSendV2(f.req({
    type: 1, name: enc(1), key: enc(3), file: { fileName: enc(4) }, fileLength: 3,
    deletionDate: near,
  }), f.env, OWNER);
  assert.equal(res.status, 200);
});

test('M: invalid or missing targets never burn the one-time code', async (ctx) => {
  const f = await fixture(ctx);
  const stored = inDays(7);
  const earlier = inDays(1);
  f.seedSend('s1', stored);

  // Missing Send 404s before proof is checked.
  let res = await handleUpdateSend(f.req({ deletionDate: earlier, ...PROOF }, 'PUT'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);
  // Past date is refused by the future-date rule, not the proof check.
  res = await handleUpdateSend(
    f.req({ deletionDate: new Date(Date.now() - 60000).toISOString(), ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /future/);
  // Another invalid field alongside an earlier date also fails first.
  res = await handleUpdateSend(
    f.req({ name: '', deletionDate: earlier, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(f.row('s1').deletion_date, stored);
  // The same recovery code still works for the real move.
  res = await handleUpdateSend(f.req({ deletionDate: earlier, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').deletion_date, earlier);
});

test('M: one proof covers protection removal plus an earlier deletion date', async (ctx) => {
  const f = await fixture(ctx);
  const stored = inDays(7);
  const earlier = inDays(1);
  f.seedSend('s1', stored, { passwordHash: '$seeded-verifier', authType: 1 });

  // Without proof neither change lands.
  let res = await handleUpdateSend(f.req({ authType: 2, deletionDate: earlier }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(f.row('s1').password_hash, '$seeded-verifier');
  assert.equal(f.row('s1').deletion_date, stored);
  // One proof covers both in a single update.
  res = await handleUpdateSend(
    f.req({ authType: 2, deletionDate: earlier, ...PROOF }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').password_hash, null);
  assert.equal(Number(f.row('s1').auth_type), 2); // SendAuthType.None
  assert.equal(f.row('s1').deletion_date, earlier);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
});

test('Web Vault editor collects proof when deletion days are shortened', () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const sendsPage = read('../webapp/src/components/SendsPage.tsx');
  assert.ok(sendsPage.includes('sendDeletionMovedEarlier(selectedSend, draft)'),
    'editor shows proof fields when the deletion date moves earlier');
  const hook = read('../webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(hook.includes('const movingDeletionEarlier = sendDeletionMovedEarlier(send, draft);'));
  assert.ok(hook.includes('const updateNeedsProof = changingPassword || movingDeletionEarlier || wideningAccess;'),
    'proof rides the update request');
  assert.ok(hook.includes('removingPassword && (movingDeletionEarlier || wideningAccess)'),
    'removal + earlier move share one proof in a single update');
  const sendApi = read('../webapp/src/lib/api/send.ts');
  assert.ok(sendApi.includes('export function sendDeletionMovedEarlier'));
  assert.ok(sendApi.includes("password: clearPassword ? '' : passwordHash,"));
});
