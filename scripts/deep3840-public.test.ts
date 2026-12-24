import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { LIMITS } from '../src/config/limits';
import { NotificationsHub } from '../src/durable/notifications-hub';
import { handlePublicRoute } from '../src/router-public';
import { getCiphersPageCursor } from '../src/services/storage-cipher-repo';
import { STORAGE_QUOTA_TRIGGERS } from '../src/services/storage-quota';
import type { Env } from '../src/types';

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// --- (1) Send access / file-mint Origin-if-present -----------------------

const SEND_ACCESS_PATHS = [
  '/api/sends/access/abc123',
  '/api/sends/access',
  '/api/sends/access/file/abc123',
  '/api/sends/abc123/access/file/file456',
];

async function probeSendAccess(path: string, origin: string | null) {
  let limiterCalls = 0;
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (origin !== null) headers.Origin = origin;
  const request = new Request(`https://vault.test${path}`, {
    method: 'POST',
    headers,
    body: '{}',
  });
  const env = { WEBAUTHN_ALLOWED_ORIGINS: 'https://configured.example' } as unknown as Env;
  // The rate limiter is the first thing past the origin check: a 429
  // sentinel proves the origin passed without needing a DB handler,
  // and limiterCalls === 0 proves a refusal happened before the gate
  // (hence before maxAccess / password budget could be consumed).
  const response = await handlePublicRoute(request, env, path, 'POST', async () => {
    limiterCalls += 1;
    return new Response('rate limited', { status: 429 });
  });
  return { status: response?.status, limiterCalls };
}

test('deep3840: send access refuses foreign Origin before the gate', async () => {
  for (const path of SEND_ACCESS_PATHS) {
    for (const origin of [
      'https://evil.example',
      'http://vault.test',
      'null',
      'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'moz-extension://some-random-id',
    ]) {
      const { status, limiterCalls } = await probeSendAccess(path, origin);
      assert.equal(status, 403, `${path} origin=${origin}`);
      assert.equal(limiterCalls, 0, `${path} origin=${origin} must not reach the gate`);
    }
  }
});

test('deep3840: send access allows no Origin, same origin, official clients', async () => {
  for (const path of SEND_ACCESS_PATHS) {
    for (const origin of [
      null, // native clients
      'https://vault.test', // web vault, same origin
      'chrome-extension://nngceckbapebfimnlniiiahkandclblb', // official extension
      'bw-desktop-file://bundle', // official desktop
      'https://configured.example', // operator-configured origin
    ]) {
      const { status, limiterCalls } = await probeSendAccess(path, origin);
      assert.equal(status, 429, `${path} origin=${origin} should pass to the gate`);
      assert.equal(limiterCalls, 1, `${path} origin=${origin}`);
    }
  }
});

// --- (2) quota_sends non-growth gate -------------------------------------

function quotaFixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(`
    CREATE TABLE ciphers (id TEXT PRIMARY KEY, user_id TEXT NOT NULL);
    CREATE TABLE attachments (id TEXT PRIMARY KEY, cipher_id TEXT NOT NULL, size INTEGER NOT NULL);
    CREATE TABLE sends (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL,
      name TEXT NOT NULL, data TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0,
      password_hash TEXT, expiration_date TEXT
    );
    INSERT INTO ciphers VALUES ('owner-cipher', 'owner'), ('other-cipher', 'other');
  `);
  for (const sql of STORAGE_QUOTA_TRIGGERS) {
    if (sql.startsWith('CREATE TRIGGER quota_sends_')) sqlite.exec(sql);
  }
  const max = LIMITS.storage.maxUserFileBytes;
  const fileData = (size: number) => JSON.stringify({ id: 'file', size });
  // Owner at the byte cap via one file Send, then pushed over it by an
  // attachment (no attachment trigger in this fixture = legacy/lowered
  // limit state). Other is at the cap too, for the owner-move check.
  sqlite.prepare("INSERT INTO sends(id,user_id,type,name,data) VALUES('s1','owner',1,'n',?)")
    .run(fileData(max));
  sqlite.prepare("INSERT INTO attachments VALUES('a1','owner-cipher',1)").run();
  sqlite.prepare("INSERT INTO attachments VALUES('a2','other-cipher',?)").run(max);
  return { sqlite, max, fileData };
}

test('deep3840: over-quota file Send can be disabled/renamed/re-passworded/re-expired', (ctx) => {
  const { sqlite } = quotaFixture(ctx);
  sqlite.prepare(
    "UPDATE sends SET disabled=1, name='renamed', password_hash='h', expiration_date='2030-01-01' WHERE id='s1'"
  ).run();
  const row = sqlite.prepare("SELECT disabled, name, password_hash, expiration_date FROM sends WHERE id='s1'")
    .get() as any;
  assert.deepEqual(
    [row.disabled, row.name, row.password_hash, row.expiration_date],
    [1, 'renamed', 'h', '2030-01-01']
  );
});

test('deep3840: send quota gate still checks growth, owner move, text->file', (ctx) => {
  const { sqlite, max, fileData } = quotaFixture(ctx);
  // Same-size rewrite and shrink stay free even while over the cap
  // (owner total is max + 1 from the attachment).
  sqlite.prepare("UPDATE sends SET data=? WHERE id='s1'").run(fileData(max));
  sqlite.prepare("UPDATE sends SET data=? WHERE id='s1'").run(fileData(max - 1));
  // Growth re-checks totals: back to max puts the owner over again.
  assert.throws(
    () => sqlite.prepare("UPDATE sends SET data=? WHERE id='s1'").run(fileData(max)),
    /quota exceeded/
  );
  // Owner move re-checks against the destination (at cap).
  assert.throws(
    () => sqlite.prepare("UPDATE sends SET user_id='other' WHERE id='s1'").run(),
    /quota exceeded/
  );
  // Text -> file re-checks totals.
  sqlite.prepare("INSERT INTO sends(id,user_id,type,name,data) VALUES('t1','owner',0,'n','{}')").run();
  assert.throws(
    () => sqlite.prepare("UPDATE sends SET type=1, data=? WHERE id='t1'").run(fileData(1)),
    /quota exceeded/
  );
  // Invalid size is rejected even on a non-growth update.
  assert.throws(
    () => sqlite.prepare("UPDATE sends SET data=? WHERE id='s1'").run(JSON.stringify({ size: 'x' })),
    /quota exceeded/
  );
});

test('deep3840: send upsert rename over quota works, upsert growth/new does not', (ctx) => {
  const { sqlite, max, fileData } = quotaFixture(ctx);
  const upsert = (id: string, size: number, name: string) =>
    sqlite.prepare(
      'INSERT INTO sends(id,user_id,type,name,data) VALUES(?,?,?,?,?) ' +
      'ON CONFLICT(id) DO UPDATE SET name=excluded.name, data=excluded.data'
    ).run(id, 'owner', 1, name, fileData(size));
  upsert('s1', max, 'renamed-via-upsert'); // same size, same owner
  assert.equal(
    (sqlite.prepare("SELECT name FROM sends WHERE id='s1'").get() as any).name,
    'renamed-via-upsert'
  );
  assert.throws(() => upsert('s1', max + 1, 'grow'), /quota exceeded/);
  assert.throws(() => upsert('s-new', 1, 'new'), /quota exceeded/);
});

test('deep3840: quota triggers and cipher created index synced to migration', () => {
  const migration = read('migrations/0001_init.sql');
  for (const sql of STORAGE_QUOTA_TRIGGERS) {
    assert.ok(migration.includes(sql + ';'), sql.slice(0, 60));
  }
  const index = 'CREATE INDEX IF NOT EXISTS idx_ciphers_user_created ON ciphers(user_id, created_at)';
  assert.ok(read('src/services/storage-schema.ts').includes(index), 'runtime schema index');
  assert.ok(migration.includes(index + ';'), 'migration index');
});

// --- (3) cipher page batch width ------------------------------------------

function cipherRow(id: string, corrupt = false): any {
  return {
    id, user_id: 'u1', type: 1, folder_id: null, name: null, notes: null,
    favorite: 0, data: corrupt ? '{corrupt' : '{}', reprompt: 0, key: null,
    created_at: '2026-01-01T00:00:00.000Z', updated_at: '2026-01-01T00:00:00.000Z',
    archived_at: null, deleted_at: null,
  };
}

function pageDb(rows: any[]) {
  let queries = 0;
  const db = {
    prepare: (_sql: string) => ({
      bind: (_userId: string, batchSize: number, offset: number) => ({
        all: async () => {
          queries += 1;
          return { results: rows.slice(offset, offset + batchSize) };
        },
      }),
    }),
  } as unknown as D1Database;
  return { db, queries: () => queries };
}

test('deep3840: corrupt-row page scan uses wide batches, cursor unchanged', async () => {
  const rows = [
    ...Array.from({ length: 260 }, (_, i) => cipherRow(`bad-${i}`, true)),
    cipherRow('c3'), cipherRow('c2'), cipherRow('c1'),
  ];
  const { db, queries } = pageDb(rows);
  const page1 = await getCiphersPageCursor(db, 'u1', false, 2, 0);
  assert.deepEqual(page1.ciphers.map((c) => c.id), ['c3', 'c2']);
  assert.equal(page1.nextOffset, 262); // sentinel c1 re-read next page
  assert.ok(queries() <= 2, `expected <=2 queries, got ${queries()}`);
  const page2 = await getCiphersPageCursor(db, 'u1', false, 2, page1.nextOffset!);
  assert.deepEqual(page2.ciphers.map((c) => c.id), ['c1']);
  assert.equal(page2.nextOffset, null);
});

test('deep3840: normal cipher page semantics unchanged', async () => {
  const rows = ['c5', 'c4', 'c3', 'c2', 'c1'].map((id) => cipherRow(id));
  const { db, queries } = pageDb(rows);
  const page1 = await getCiphersPageCursor(db, 'u1', false, 2, 0);
  assert.deepEqual(page1.ciphers.map((c) => c.id), ['c5', 'c4']);
  assert.equal(page1.nextOffset, 2);
  assert.equal(queries(), 1);
  const last = await getCiphersPageCursor(db, 'u1', false, 2, 4);
  assert.deepEqual(last.ciphers.map((c) => c.id), ['c1']);
  assert.equal(last.nextOffset, null);
});

// --- (4) dedupe scan uses the new index -----------------------------------

test('deep3840: dedupe created_at range scan uses idx_ciphers_user_created', (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(`
    CREATE TABLE ciphers (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type INTEGER NOT NULL,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER NOT NULL DEFAULT 0,
      data TEXT NOT NULL, reprompt INTEGER, key TEXT,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      archived_at TEXT, deleted_at TEXT
    );
    CREATE INDEX idx_ciphers_user_created ON ciphers(user_id, created_at);
  `);
  const insert = sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES(?,'u1',1,'{}',?,'now')"
  );
  for (let i = 0; i < 50; i++) {
    insert.run(`c${i}`, `2026-01-${String((i % 28) + 1).padStart(2, '0')}T00:00:00.000Z`);
  }
  const plan = sqlite.prepare(
    'EXPLAIN QUERY PLAN SELECT id FROM ciphers WHERE user_id=? AND type=? AND data=? ' +
    'AND deleted_at IS NULL AND created_at >= ? ORDER BY created_at ASC LIMIT 1'
  ).all('u1', 1, '{}', '2026-01-20T00:00:00.000Z') as any[];
  assert.ok(
    plan.some((row) => String(row.detail).includes('idx_ciphers_user_created')),
    JSON.stringify(plan)
  );
});

// --- (5) Notifications DO alarm never deleted ------------------------------

test('deep3840: scheduleAlarm arms 5-minute fallback instead of deleting', async () => {
  const alarms: number[] = [];
  let deletes = 0;
  const ctx: any = {
    setWebSocketAutoResponse: () => undefined,
    getWebSockets: () => [],
    storage: {
      list: async () => new Map(),
      setAlarm: async (at: number) => { alarms.push(at); },
      deleteAlarm: async () => { deletes += 1; },
    },
  };
  // Offline DurableObject stub does not retain ctx, so build the
  // instance without the constructor and inject ctx/env directly.
  const hub: any = Object.create(NotificationsHub.prototype);
  hub.ctx = ctx;
  hub.env = {};
  const before = Date.now();
  await hub.scheduleAlarm();
  assert.equal(deletes, 0);
  assert.equal(alarms.length, 1);
  assert.ok(alarms[0] >= before + 5 * 60_000 && alarms[0] <= Date.now() + 5 * 60_000,
    `fallback alarm ${alarms[0]}`);
  assert.doesNotMatch(read('src/durable/notifications-hub.ts'), /deleteAlarm\(\)/);
});
