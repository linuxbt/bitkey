import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handlePartialUpdateCipher,
  purgeExpiredTrash,
} from '../src/handlers/ciphers';
import { handleUpdateFolder } from '../src/handlers/folders';
import {
  handleBulkDeleteSends,
  handleUpdateSend,
} from '../src/handlers/sends-private';
import {
  purgeAllExpiredSends,
  purgeExpiredSendsForUser,
} from '../src/handlers/sends-shared';
import { sealAccountSecret } from '../src/services/account-secret-crypto';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// deep20640 batch 2 (Send/folder/cipher):
// M1: actual Send name/notes changes draw on the send-overwrite
//     budget; actual folder renames draw on the cipher-overwrite
//     budget. Echoes burn nothing; over-allowance takes step-up
//     proof and a successful proof resets the allowance.
// L1: trash/Send purge date comparisons compare instants via
//     unixepoch (offset stamps), GLOB/date guards retained.
// L2: bulk-delete/purge Send delete notifications capped at 100.
// L3: partial update reaches corrupt-data ciphers (folder/favorite
//     column-only writes, stored data untouched).

const OWNER = 'owner';
const RECOVERY = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString();
// Render an instant with a fixed UTC offset, e.g. offsetIso(t, 14)
// is lexically ~14h ahead of the Z form of the same instant.
const offsetIso = (ms: number, offsetHours: number) => {
  const shifted = new Date(ms + offsetHours * 3600000).toISOString().slice(0, -1);
  const sign = offsetHours >= 0 ? '+' : '-';
  return `${shifted}${sign}${String(Math.abs(offsetHours)).padStart(2, '0')}:00`;
};

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        return { success: true, meta: { changes: results.length }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
  const accountKey = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * i * 73 + i * 19 + 41) % 256)).toString('base64');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,'hash','key',1,6,256,4,'stamp','admin','active',?,?,'now','now')"
  ).run(
    OWNER, 'owner@example.test',
    await sealAccountSecret('JBSWY3DPEHPK3PXP', accountKey, OWNER, 'totp_secret'),
    await sealAccountSecret(RECOVERY, accountKey, OWNER, 'totp_recovery_code')
  );
  const hubBodies: any[] = [];
  const env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-test-jwt-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: {
      get: async () => null,
      put: async () => {},
      delete: async () => {},
      list: async () => ({ objects: [], truncated: false, cursor: undefined }),
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (_url: string, init: any) => {
          if (init?.body) hubBodies.push(JSON.parse(init.body));
          return new Response(null, { status: 204 });
        },
      }),
    },
  } as unknown as Env;
  ctx.mock.method(AuthService.prototype, 'verifyPassword',
    async (hash: string) => hash === 'proof-hash');
  const req = (body: unknown, method = 'PUT') => new Request('https://vault.test/api/x', {
    method,
    headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const seedSend = (id: string, deletionDate: string | null, over: Record<string, unknown> = {}) => {
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,notes,data,key,auth_type,access_count,disabled,created_at,updated_at,deletion_date,file_upload_pending,file_upload_pending_since) ' +
      'VALUES(?,?,?,?,?,?,?,0,0,0,?,?,?,0,NULL)'
    ).run(
      id, OWNER, 0, (over.name as string) ?? enc(1),
      over.notes === undefined ? enc(5) : over.notes,
      JSON.stringify({ text: enc(2), hidden: false }), enc(3),
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', deletionDate
    );
  };
  const seedFolder = (id: string, name = enc(40)) => {
    sqlite.prepare('INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES(?,?,?,?,?)')
      .run(id, OWNER, name, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
  };
  const seedCipher = (id: string, over: Record<string, any> = {}) => {
    sqlite.prepare(
      'INSERT INTO ciphers(id,user_id,type,folder_id,name,notes,favorite,data,reprompt,key,created_at,updated_at,archived_at,deleted_at) ' +
      'VALUES(?,?,?,?,?,NULL,?,?,?,?,?,?,?,?)'
    ).run(
      id, OWNER, 1, over.folderId ?? null, enc(1), over.favorite ?? 0,
      over.data ?? JSON.stringify({ login: { username: enc(2), password: enc(4) } }),
      0, null,
      '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      null, over.deletedAt ?? null
    );
  };
  const one = (sql: string, ...args: any[]) => sqlite.prepare(sql).get(...args) as any;
  const budgetCount = (key: string) => Number(one(
    'SELECT COALESCE(SUM(count),0) AS c FROM rate_limit_buckets WHERE bucket_key LIKE ?',
    `${OWNER}:${key}:%`).c);
  const exhaustBudget = (key: string) => {
    const windowStart = Math.floor(Date.now() / 1000 / 3600) * 3600;
    for (const start of [windowStart, windowStart + 3600]) {
      sqlite.prepare(
        'INSERT OR REPLACE INTO rate_limit_buckets(bucket_key, count, expires_at, updated_at) VALUES(?,20,?,?)'
      ).run(`${OWNER}:${key}:${start}`, (start + 3600) * 1000, Date.now());
    }
  };
  const sendDeleteEvents = async () => {
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    return hubBodies.filter((b) => b.updateType === 14).length;
  };
  return {
    sqlite, env, req, seedSend, seedFolder, seedCipher, one,
    budgetCount, exhaustBudget, sendDeleteEvents,
  };
}

test('deep20640 M1: Send name/notes changes burn send-overwrite budget, echoes do not', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1', inDays(7));

  // Echoing stored name/notes (whitespace-trimmed) is free.
  let res = await handleUpdateSend(
    f.req({ name: ` ${enc(1)} `, notes: enc(5) }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('send-overwrite'), 0, 'echo burns nothing');

  res = await handleUpdateSend(f.req({ name: enc(11) }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('send-overwrite'), 1, 'name change charged');

  res = await handleUpdateSend(f.req({ notes: enc(12) }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('send-overwrite'), 2, 'notes change charged');

  // Name + notes + text in one edit: one charge, not three.
  res = await handleUpdateSend(f.req({
    name: enc(13), notes: null, text: { text: enc(14), hidden: false },
  }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('send-overwrite'), 3, 'combined edit charged once');
  assert.equal(f.one('SELECT notes FROM sends WHERE id=?', 's1').notes, null);
});

test('deep20640 M1: over-allowance Send rename takes proof, proof resets', async (ctx) => {
  const f = await fixture(ctx);
  f.seedSend('s1', inDays(7));
  f.exhaustBudget('send-overwrite');

  let res = await handleUpdateSend(f.req({ name: enc(11) }), f.env, OWNER, 's1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /bulk-overwriting Send names\/notes/i);
  assert.equal(f.one('SELECT name FROM sends WHERE id=?', 's1').name, enc(1),
    'refused rename did not land');

  // Echo stays session-only even over allowance.
  res = await handleUpdateSend(f.req({ name: enc(1), notes: enc(5) }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, 'echo over allowance still allowed');

  res = await handleUpdateSend(f.req({
    name: enc(11), masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT name FROM sends WHERE id=?', 's1').name, enc(11));

  res = await handleUpdateSend(f.req({ notes: enc(12) }), f.env, OWNER, 's1');
  assert.equal(res.status, 200, 'allowance reset by the proof');
});

test('deep20640 M1: folder rename draws on cipher-overwrite budget, echo free', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('f1');

  let res = await handleUpdateFolder(f.req({ name: enc(40) }), f.env, OWNER, 'f1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('cipher-overwrite'), 0, 'echo burns nothing');

  res = await handleUpdateFolder(f.req({ name: enc(41) }), f.env, OWNER, 'f1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.budgetCount('cipher-overwrite'), 1, 'rename charged to existing budget');

  f.exhaustBudget('cipher-overwrite');
  res = await handleUpdateFolder(f.req({ name: 'plaintext' }), f.env, OWNER, 'f1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /encrypted string/i,
    'validation still precedes the budget/proof gate');

  res = await handleUpdateFolder(f.req({ name: enc(42) }), f.env, OWNER, 'f1');
  assert.equal(res.status, 400);
  assert.match((await res.json() as any).message, /bulk-renaming folders/i);
  assert.equal(f.one('SELECT name FROM folders WHERE id=?', 'f1').name, enc(41),
    'refused rename did not land');

  res = await handleUpdateFolder(f.req({ name: enc(41) }), f.env, OWNER, 'f1');
  assert.equal(res.status, 200, 'echo over allowance still allowed');

  res = await handleUpdateFolder(f.req({
    name: enc(42), masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }), f.env, OWNER, 'f1');
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT name FROM folders WHERE id=?', 'f1').name, enc(42));

  res = await handleUpdateFolder(f.req({ name: enc(43) }), f.env, OWNER, 'f1');
  assert.equal(res.status, 200, 'allowance reset by the proof');
});

test('deep20640 L1: trash purge compares instants (offset stamps)', async (ctx) => {
  const f = await fixture(ctx);
  const now = new Date('2026-06-01T00:00:00.000Z');
  const cutoff = '2026-05-02T00:00:00.000Z';
  // 2026-05-01T23:00Z: past cutoff, but lexically after it.
  f.seedCipher('due-offset', { deletedAt: '2026-05-02T04:00:00.000+05:00' });
  // 2026-05-02T01:00Z: before cutoff instant-wise, lexically before it.
  f.seedCipher('live-offset', { deletedAt: '2026-05-01T20:00:00.000-05:00' });
  f.seedCipher('bad-calendar', { deletedAt: '2026-02-99T00:00:00.000Z' });
  f.seedCipher('due-z', { deletedAt: '2026-05-01T00:00:00.000Z' });
  assert.ok('2026-05-02T04:00:00.000+05:00' > cutoff, 'fixture is lexically after cutoff');
  assert.ok('2026-05-01T20:00:00.000-05:00' < cutoff, 'fixture is lexically before cutoff');

  assert.equal(await purgeExpiredTrash(f.env, now), 2, 'due-offset and due-z purge');
  const left = f.sqlite.prepare('SELECT id FROM ciphers ORDER BY id').all()
    .map((r: any) => r.id);
  assert.deepEqual(left, ['bad-calendar', 'live-offset']);
});

test('deep20640 L1: bulkDeleteCiphers trashedBefore compares instants, both branches', async (ctx) => {
  const f = await fixture(ctx);
  const cutoff = '2026-05-02T00:00:00.000Z';
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  for (const prefix of ['plain', 'pinned']) {
    f.seedCipher(`${prefix}-due`, { deletedAt: '2026-05-02T04:00:00.000+05:00' });
    f.seedCipher(`${prefix}-live`, { deletedAt: '2026-05-01T20:00:00.000-05:00' });
  }
  let result = await storage.bulkDeleteCiphers(
    ['plain-due', 'plain-live'], OWNER, { trashedBefore: cutoff });
  assert.deepEqual(result.deletedIds, ['plain-due']);

  result = await storage.bulkDeleteCiphers(
    ['pinned-due', 'pinned-live'], OWNER, {
      trashedBefore: cutoff,
      expectedDeletedAtById: new Map([
        ['pinned-due', '2026-05-02T04:00:00.000+05:00'],
        ['pinned-live', '2026-05-01T20:00:00.000-05:00'],
      ]),
    });
  assert.deepEqual(result.deletedIds, ['pinned-due']);
});

test('deep20640 L1: Send purge selects/tiers by instant, not lexical order', async (ctx) => {
  const f = await fixture(ctx);
  const nowMs = Date.now();
  // Due an hour ago, rendered +14:00 so it lexically sorts in the future.
  f.seedSend('due-offset', offsetIso(nowMs - 3600000, 14));
  // Due in an hour, rendered -12:00 so it lexically sorts in the past.
  f.seedSend('live-offset', offsetIso(nowMs + 3600000, -12));
  f.seedSend('bad-calendar', '2999-13-01T00:00:00.000Z');
  // 100 garbage rows (tier 1) must not starve the due row (tier 0)
  // out of a 100-row batch.
  for (let i = 0; i < 100; i++) f.seedSend(`garbage-${i}`, `0garbage-${i}`);

  assert.equal(await purgeAllExpiredSends(f.env, 100), 100,
    'due-offset plus 99 garbage purge in the first batch');
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends WHERE id=?', 'due-offset').n, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends WHERE id=?', 'live-offset').n, 1,
    'not-due offset row survives');
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends WHERE id=?', 'bad-calendar').n, 1,
    'invalid-calendar row survives');

  // Per-user sweep: same instant comparison.
  f.seedSend('due-offset-2', offsetIso(nowMs - 3600000, 14));
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  await purgeExpiredSendsForUser(f.env, storage, OWNER);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends WHERE id=?', 'due-offset-2').n, 0);
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends WHERE id=?', 'live-offset').n, 1);
});

test('deep20640 L2: bulk Send delete notifications capped at 100', async (ctx) => {
  const f = await fixture(ctx);
  const ids: string[] = [];
  for (let i = 0; i < 105; i++) {
    f.seedSend(`s-${i}`, inDays(7));
    ids.push(`s-${i}`);
  }
  const res = await handleBulkDeleteSends(f.req({
    ids, masterPasswordHash: 'proof-hash', recoveryCode: RECOVERY,
  }, 'POST'), f.env, OWNER);
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(f.one('SELECT COUNT(*) AS n FROM sends').n, 0, 'all 105 deleted');
  assert.equal(await f.sendDeleteEvents(), 100, 'delete events capped at 100');
});

test('deep20640 L2: purge-all Send delete notifications capped at 100 per user', async (ctx) => {
  const f = await fixture(ctx);
  for (let i = 0; i < 150; i++) f.seedSend(`due-${i}`, inDays(-1));
  assert.equal(await purgeAllExpiredSends(f.env, 500), 150, 'all 150 purged');
  assert.equal(await f.sendDeleteEvents(), 100, 'delete events capped at 100');
});

test('deep20640 L3: partial update files/favorites corrupt cipher, data untouched', async (ctx) => {
  const f = await fixture(ctx);
  f.seedFolder('11111111-2222-4333-8444-555555555555');
  f.seedCipher('bad', { data: '{corrupt-json' });

  // Folder direction.
  let res = await handlePartialUpdateCipher(
    f.req({ folderId: '11111111-2222-4333-8444-555555555555' }), f.env, OWNER, 'bad');
  assert.equal(res.status, 200, await res.clone().text());
  let row = f.one('SELECT folder_id, favorite, data FROM ciphers WHERE id=?', 'bad');
  assert.equal(row.folder_id, '11111111-2222-4333-8444-555555555555');
  assert.equal(row.data, '{corrupt-json', 'stored data untouched');

  // Favorite direction.
  res = await handlePartialUpdateCipher(
    f.req({ favorite: true }), f.env, OWNER, 'bad');
  assert.equal(res.status, 200, await res.clone().text());
  row = f.one('SELECT folder_id, favorite, data FROM ciphers WHERE id=?', 'bad');
  assert.equal(row.favorite, 1);
  assert.equal(row.folder_id, '11111111-2222-4333-8444-555555555555', 'folder kept');
  assert.equal(row.data, '{corrupt-json');

  // Both back in one call.
  res = await handlePartialUpdateCipher(
    f.req({ folderId: null, favorite: false }), f.env, OWNER, 'bad');
  assert.equal(res.status, 200, await res.clone().text());
  row = f.one('SELECT folder_id, favorite, data FROM ciphers WHERE id=?', 'bad');
  assert.equal(row.folder_id, null);
  assert.equal(row.favorite, 0);
  assert.equal(row.data, '{corrupt-json');

  // Trashed corrupt row stays read-only for moves, like a normal row.
  f.seedCipher('bad-trashed', {
    data: '{corrupt-json', deletedAt: '2026-05-01T00:00:00.000Z',
  });
  res = await handlePartialUpdateCipher(
    f.req({ folderId: '11111111-2222-4333-8444-555555555555' }), f.env, OWNER, 'bad-trashed');
  assert.equal(res.status, 400);

  // Normal row still goes through the full save, payload intact.
  f.seedCipher('good');
  res = await handlePartialUpdateCipher(
    f.req({ folderId: '11111111-2222-4333-8444-555555555555', favorite: true }), f.env, OWNER, 'good');
  assert.equal(res.status, 200, await res.clone().text());
  row = f.one('SELECT folder_id, favorite, data FROM ciphers WHERE id=?', 'good');
  assert.equal(row.folder_id, '11111111-2222-4333-8444-555555555555');
  assert.equal(row.favorite, 1);
  assert.equal(JSON.parse(row.data).login.username, enc(2));
});
