import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleRequest } from '../src/router';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';

// Regression: AsyncLocalStorage.enterWith() is not implemented in workerd
// and threw on EVERY API request in production (Node tests passed), so
// /api/web-bootstrap returned 500 and first-visit users never reached the
// administrator registration page. Enter request context via .run() only.
test('no enterWith anywhere in src (workerd does not implement it)', () => {
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
      entry.isDirectory() ? walk(`${dir}/${entry.name}`) : [`${dir}/${entry.name}`]);
  for (const file of walk('src')) {
    if (!file.endsWith('.ts')) continue;
    assert.ok(!readFileSync(file, 'utf8').includes('.enterWith('), `${file} uses enterWith`);
  }
});

test('first-visit bootstrap on empty DB reports registration open', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    batch: async (stmts: any[]) => Promise.all(stmts.map((s) => s.run())),
  };
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: 'a'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: 'b'.repeat(40),
  } as unknown as Env;
  const resp = await handleRequest(
    new Request('https://vault.example.com/api/web-bootstrap', {
      headers: { 'CF-Connecting-IP': '203.0.113.7' },
    }),
    env
  );
  assert.equal(resp.status, 200);
  const body = await resp.json() as any;
  assert.equal(body.registrationInviteRequired, false);
  assert.equal(body.registrationEnabled, true);
});

test('stale registered flag with zero users still opens admin setup', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    batch: async (stmts: any[]) => Promise.all(stmts.map((s) => s.run())),
  };
  await ensureStorageSchema(db);
  sqlite.prepare("INSERT INTO config(key,value) VALUES('registered','true')").run();
  const env = {
    DB: db,
    JWT_SECRET: 'a'.repeat(40),
    ACCOUNT_ENCRYPTION_KEY: 'b'.repeat(40),
  } as unknown as Env;
  const resp = await handleRequest(
    new Request('https://vault.example.com/api/web-bootstrap', {
      headers: { 'CF-Connecting-IP': '203.0.113.8' },
    }),
    env
  );
  assert.equal(resp.status, 200);
  const body = await resp.json() as any;
  assert.equal(body.registrationInviteRequired, false);
});
