import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleCreateSend,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import {
  resolveSendExpirationIso,
  sendAccessWidened,
} from '../webapp/src/lib/api/send';
import type { Send, SendDraft } from '../webapp/src/lib/types';

// Loop-8 regression (1 Medium): widening an existing Send's access
// limits — re-enabling a disabled Send, raising maxAccessCount or
// clearing it to unlimited, extending or clearing expirationDate —
// requires master-password + step-up proof, same as stripping its
// password; otherwise a stolen session could revive a Send the owner
// had fenced in. Tightening any limit, round-tripping the stored
// value, omitting the field, ordinary edits, and creating a new Send
// with wide-open limits stay session-only. Invalid requests and
// missing Sends never burn a one-time code. The Web Vault editor
// collects proof only when the draft actually widens access, and an
// untouched expiration echoes the stored date verbatim instead of
// recomputing into a false extension.

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const proofWith = (recoveryCode: string) => ({ masterPasswordHash: 'proof-hash', recoveryCode });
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
  const seedSend = (id: string, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,password_hash,password_salt,password_iterations,auth_type,emails,max_access_count,access_count,disabled,hide_email,created_at,updated_at,expiration_date,deletion_date) ' +
      'VALUES(?,?,0,?,NULL,?,?,?,NULL,NULL,?,NULL,?,0,?,NULL,?,?,?,?)'
    ).run(
      id, OWNER, enc(1), JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      (over.passwordHash as string) ?? null, (over.authType as number) ?? 0,
      (over.maxAccessCount as number) ?? null, over.disabled ? 1 : 0,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      (over.expirationDate as string) ?? null,
      (over.deletionDate as string) ?? inDays(30)
    );
  };
  const row = (id: string) =>
    sqlite.prepare(
      'SELECT disabled, max_access_count, expiration_date, deletion_date, password_hash, auth_type FROM sends WHERE id = ?'
    ).get(id) as any;
  return { sqlite, env, req, seedSend, row };
}

test('M: re-enable, maxAccessCount raise/unlimited, expiration extend/clear require proof', async (ctx) => {
  const f = await fixture(ctx);
  const expiration = inDays(2);
  f.seedSend('s1', { disabled: true, maxAccessCount: 3, expirationDate: expiration });

  // Each widening alone, session-only (official-client shape), is
  // refused with Web Vault guidance and nothing lands.
  const widenings: Array<Record<string, unknown>> = [
    { disabled: false },
    { Disabled: false },
    { maxAccessCount: 4 },
    { MaxAccessCount: 100 },
    { maxAccessCount: null },
    { maxAccessCount: '' },
    { expirationDate: inDays(5) },
    { ExpirationDate: inDays(5) },
    { expirationDate: null },
    { expirationDate: '' },
  ];
  for (const body of widenings) {
    const res = await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 400, JSON.stringify(body));
    const message = (await res.json() as any).message as string;
    assert.match(message, /widening its access limits/);
    assert.match(message, /Web Vault/);
  }
  assert.equal(f.row('s1').disabled, 1);
  assert.equal(f.row('s1').max_access_count, 3);
  assert.equal(f.row('s1').expiration_date, expiration);

  // Master password without step-up (2FA enrolled) is not enough.
  let res = await handleUpdateSend(
    f.req({ disabled: false, masterPasswordHash: 'proof-hash' }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(f.row('s1').disabled, 1);

  // Full proof re-enables and rotates the recovery code via header.
  res = await handleUpdateSend(f.req({ disabled: false, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').disabled, 0);
  const rotated = res.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== RECOVERY);
  // The old code is dead for the next widening; the rotated one works
  // and covers raising the cap and clearing the expiration together.
  res = await handleUpdateSend(f.req({ maxAccessCount: null, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.equal(f.row('s1').max_access_count, 3);
  res = await handleUpdateSend(
    f.req({ maxAccessCount: null, expirationDate: null, ...proofWith(rotated!) }, 'PUT'),
    f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').max_access_count, null);
  assert.equal(f.row('s1').expiration_date, null);
});

test('M: tightening, equality, omission and wide-open creation stay session-only', async (ctx) => {
  const f = await fixture(ctx);
  const expiration = inDays(5);
  f.seedSend('s1', { disabled: false, maxAccessCount: null, expirationDate: null });

  // Official-client round-trip of stored values, then tightening all
  // three limits, needs no proof.
  let res = await handleUpdateSend(
    f.req({ disabled: false, maxAccessCount: null, expirationDate: null }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  res = await handleUpdateSend(
    f.req({ disabled: true, maxAccessCount: 2, expirationDate: expiration }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').disabled, 1);
  assert.equal(f.row('s1').max_access_count, 2);
  assert.equal(f.row('s1').expiration_date, expiration);

  // Equal round-trip of the fenced-in values, further tightening, and
  // an ordinary edit omitting all three fields stay session-only.
  res = await handleUpdateSend(
    f.req({ disabled: true, maxAccessCount: 2, expirationDate: expiration }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  const sooner = inDays(1);
  res = await handleUpdateSend(
    f.req({ maxAccessCount: 1, expirationDate: sooner }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').max_access_count, 1);
  assert.equal(f.row('s1').expiration_date, sooner);
  res = await handleUpdateSend(f.req({ name: enc(5) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').disabled, 1);

  // Creating a new Send wide open is not widening anything existing.
  res = await handleCreateSend(f.req({
    type: 0, name: enc(1), key: enc(3), text: { text: enc(2) },
    deletionDate: inDays(7), disabled: false, maxAccessCount: null, expirationDate: null,
  }), f.env, OWNER);
  assert.equal(res.status, 200);
});

test('M: invalid or missing targets never burn the one-time code', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1', { disabled: true, maxAccessCount: 3, expirationDate: inDays(2) });

  // Missing Send 404s before proof is checked.
  let res = await handleUpdateSend(
    f.req({ disabled: false, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 'missing');
  assert.equal(res.status, 404);
  // Invalid values for the widened fields fail validation first.
  for (const body of [
    { disabled: 'no', ...proofWith(RECOVERY) },
    { maxAccessCount: -1, ...proofWith(RECOVERY) },
    { maxAccessCount: 'many', ...proofWith(RECOVERY) },
    { expirationDate: 'not-a-date', ...proofWith(RECOVERY) },
    { name: '', disabled: false, ...proofWith(RECOVERY) },
  ]) {
    res = await handleUpdateSend(f.req(body, 'PUT'), f.env, OWNER, 's1');
    assert.equal(res.status, 400, JSON.stringify(body));
  }
  assert.equal(f.row('s1').disabled, 1);
  assert.equal(f.row('s1').max_access_count, 3);
  // The same recovery code still works for the real widening.
  res = await handleUpdateSend(f.req({ disabled: false, ...proofWith(RECOVERY) }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').disabled, 0);
});

test('M: one proof covers widening plus protection removal plus earlier deletion', async (ctx) => {
  const f = await fixture(ctx);
  const deletion = inDays(14);
  const earlier = inDays(3);
  f.seedSend('s1', {
    disabled: true, maxAccessCount: 1, expirationDate: inDays(2),
    passwordHash: '$seeded-verifier', authType: 1, deletionDate: deletion,
  });

  // Without proof none of the three changes lands, and the refusal
  // names every part.
  let res = await handleUpdateSend(
    f.req({ authType: 2, deletionDate: earlier, disabled: false }, 'PUT'), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  const message = (await res.json() as any).message as string;
  assert.match(message, /password\/auth protection/);
  assert.match(message, /deletion date earlier/);
  assert.match(message, /widening its access limits/);
  assert.equal(f.row('s1').password_hash, '$seeded-verifier');
  assert.equal(f.row('s1').deletion_date, deletion);
  assert.equal(f.row('s1').disabled, 1);

  // One proof covers all three in a single update.
  res = await handleUpdateSend(
    f.req({ authType: 2, deletionDate: earlier, disabled: false, ...proofWith(RECOVERY) }, 'PUT'),
    f.env, OWNER, 's1');
  assert.equal(res.status, 200);
  assert.equal(f.row('s1').password_hash, null);
  assert.equal(f.row('s1').deletion_date, earlier);
  assert.equal(f.row('s1').disabled, 0);
  assert.ok(res.headers.get('X-NodeWarden-New-Recovery-Code'));
});

test('Web Vault: proof condition mirrors widening; untouched expiration echoes verbatim', () => {
  const storedExpiration = new Date(Date.now() + 2.1 * DAY).toISOString();
  const send = {
    id: 's1', accessId: 'a1', type: 0, disabled: true,
    maxAccessCount: 3, expirationDate: storedExpiration,
    deletionDate: inDays(30),
  } as Send;
  const draft = (over: Partial<SendDraft> = {}): SendDraft => ({
    type: 'text', name: 'n', notes: '', text: 't', file: null,
    deletionDays: '30', expirationDays: '3', originalExpirationDays: '3',
    maxAccessCount: '3', password: '', hasPassword: false, disabled: true,
    ...over,
  });

  // Untouched draft: no widening, and the expiration sent back is the
  // stored date exactly — not now + ceil(days remaining), which would
  // read as an extension.
  assert.equal(sendAccessWidened(send, draft()), false);
  assert.equal(resolveSendExpirationIso(send, draft()), storedExpiration);
  // Same whole days spelled differently is still untouched.
  assert.equal(resolveSendExpirationIso(send, draft({ expirationDays: '03' })), storedExpiration);
  assert.equal(sendAccessWidened(send, draft({ expirationDays: '3.5' })), false);

  // Each widening trips the proof condition.
  assert.equal(sendAccessWidened(send, draft({ disabled: false })), true);
  assert.equal(sendAccessWidened(send, draft({ maxAccessCount: '4' })), true);
  assert.equal(sendAccessWidened(send, draft({ maxAccessCount: '' })), true);
  assert.equal(sendAccessWidened(send, draft({ expirationDays: '4' })), true);
  assert.equal(sendAccessWidened(send, draft({ expirationDays: '0' })), true);
  assert.ok(Date.parse(resolveSendExpirationIso(send, draft({ expirationDays: '4' }))!)
    > Date.parse(storedExpiration));
  assert.equal(resolveSendExpirationIso(send, draft({ expirationDays: '0' })), null);

  // Tightening does not.
  assert.equal(sendAccessWidened(send, draft({ maxAccessCount: '1' })), false);
  assert.equal(sendAccessWidened(send, draft({ expirationDays: '2' })), false);
  assert.equal(sendAccessWidened({ ...send, disabled: false }, draft({ disabled: true })), false);
  // Unlimited / no-expiration stored values cannot be widened.
  const open = { ...send, disabled: false, maxAccessCount: null, expirationDate: null };
  assert.equal(sendAccessWidened(open, draft({
    disabled: false, maxAccessCount: '', expirationDays: '0', originalExpirationDays: '0',
  })), false);
  assert.equal(resolveSendExpirationIso(open, draft({
    expirationDays: '0', originalExpirationDays: '0',
  })), null);
  // An already-past expiration echoed untouched does not widen;
  // clearing or replacing it does.
  const past = new Date(Date.now() - DAY).toISOString();
  const expired = { ...send, expirationDate: past };
  assert.equal(sendAccessWidened(expired, draft({
    expirationDays: '0', originalExpirationDays: '0',
  })), false);
  assert.equal(resolveSendExpirationIso(expired, draft({
    expirationDays: '0', originalExpirationDays: '0',
  })), past);
  assert.equal(sendAccessWidened(expired, draft({
    expirationDays: '1', originalExpirationDays: '0',
  })), true);

  // Wiring: editor seeds the original days and shows proof fields on
  // widening; the action layer derives and rides one proof, sharing it
  // with a password removal instead of burning it on the first request.
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
  const sendsPage = read('../webapp/src/components/SendsPage.tsx');
  assert.ok(sendsPage.includes('originalExpirationDays: expirationDays,'),
    'editor records the seeded expiration days');
  assert.ok(sendsPage.includes('sendAccessWidened(selectedSend, draft)'),
    'editor shows proof fields when access widens');
  const hook = read('../webapp/src/hooks/useVaultSendActions.ts');
  assert.ok(hook.includes('const wideningAccess = sendAccessWidened(send, draft);'));
  assert.ok(hook.includes('const updateNeedsProof = changingPassword || movingDeletionEarlier || wideningAccess;'));
  assert.ok(hook.includes('removingPassword && (movingDeletionEarlier || wideningAccess)'),
    'removal + widening share one proof in a single update');
  const sendApi = read('../webapp/src/lib/api/send.ts');
  assert.ok(sendApi.includes('export function sendAccessWidened'));
  assert.ok(sendApi.includes('const expirationIso = resolveSendExpirationIso(send, draft);'),
    'update echoes an untouched expiration verbatim');
});
