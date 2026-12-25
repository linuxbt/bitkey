import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleCiphersImport } from '../src/handlers/import';
import { cipherToResponse, isCipherResponseSyncCompatible } from '../src/handlers/ciphers';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { StorageService } from '../src/services/storage';
import type { Env } from '../src/types';

const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed % 250 + 1).toString('base64')}|${Buffer.alloc(32, seed % 250 + 1).toString('base64')}|${Buffer.alloc(32, seed % 250 + 2).toString('base64')}`;

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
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
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('u1','u@example.test','hash','key',1,6,32,4,'stamp','admin','active','now','now')"
  ).run();
  const env = {
    DB: db,
    JWT_SECRET: 'test-secret',
    ACCOUNT_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  return { sqlite, env, db };
}

// Official-client-shaped payload: every sensitive field is an EncString
// or null, exactly as CipherRequest serializes after the client
// decrypts an export, converts via toView, and re-encrypts.
function clientCiphers(): any[] {
  const ciphers: any[] = [];
  let s = 1;
  // Real composition from the user's vault: 13 login + 9 notes + 7 SSH.
  for (let i = 0; i < 13; i++) {
    ciphers.push({
      type: 1, name: enc(s++), notes: null, favorite: false, reprompt: 0,
      login: { username: enc(s++), password: enc(s++), uris: [{ uri: enc(s++), uriChecksum: enc(s++), match: null }], totp: null },
      fields: null, passwordHistory: null,
    });
  }
  for (let i = 0; i < 9; i++) {
    ciphers.push({ type: 2, name: enc(s++), notes: enc(s++), secureNote: { type: 0 } });
  }
  // 7 SSH in every shape official client import can produce:
  const longEnc = `2.${Buffer.alloc(16, 9).toString('base64')}|${Buffer.alloc(9000, 9).toString('base64')}|${Buffer.alloc(32, 9).toString('base64')}`;
  ciphers.push({ type: 5, name: enc(s++), sshKey: { privateKey: enc(s++), publicKey: enc(s++), keyFingerprint: enc(s++) } });
  ciphers.push({ type: 5, name: enc(s++), sshKey: { privateKey: enc(s++), publicKey: enc(s++), keyFingerprint: null } });
  ciphers.push({ type: 5, name: enc(s++), sshKey: { privateKey: enc(s++), publicKey: null, keyFingerprint: null } });
  ciphers.push({ type: 5, name: enc(s++), sshKey: { privateKey: enc(s++) } });
  ciphers.push({ type: 5, name: enc(s++), sshKey: null });
  ciphers.push({ type: 5, name: enc(s++) });
  ciphers.push({ type: 5, name: enc(s++), sshKey: { privateKey: longEnc, publicKey: enc(s++), fingerprint: enc(s++) } });
  return ciphers; // 13+9+7 = 29
}

test('full chain: client-shaped import 29 -> stored 29 -> sync displayable 29', async (ctx) => {
  const { sqlite, env, db } = await fixture(ctx);
  const ciphers = clientCiphers();
  assert.equal(ciphers.length, 29);
  const res = await handleCiphersImport(new Request(
    'https://vault.test/api/ciphers/import?returnCipherMap=1', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folders: [], ciphers, folderRelationships: [] }),
    }), env, 'u1');
  const body: any = await res.json().catch(() => null);
  assert.equal(res.status, 200, JSON.stringify(body));
  const stored = (sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get() as any).n;
  assert.equal(stored, 29, `skipped=${JSON.stringify(body?.skipped)}`);

  const storage = new StorageService(db, env.ACCOUNT_ENCRYPTION_KEY);
  const rows = await storage.getAllCiphers('u1');
  assert.equal(rows.length, 29);
  const syncResponses = rows
    .map((cipher: any) => cipherToResponse(cipher, [], { dropIncompleteFido2Credentials: true }))
    .filter((response: any) => isCipherResponseSyncCompatible(response));
  assert.equal(syncResponses.length, 29,
    `sync dropped: ${JSON.stringify(rows.map((c: any) => c.type))}`);
  // Every sync item must carry a valid encrypted name and a type the
  // official client enum knows (1-8), or strict clients hide it.
  for (const response of syncResponses as any[]) {
    assert.ok(response.name, 'sync item without name');
    assert.ok(response.type >= 1 && response.type <= 8);
    if (response.type === 5) {
      // Strict SDK clients hide SSH items unless all three fields
      // are non-empty EncString values.
      for (const key of ['privateKey', 'publicKey', 'keyFingerprint']) {
        assert.ok(typeof response.sshKey?.[key] === 'string'
          && response.sshKey[key].startsWith('2.'), `ssh ${key} not an EncString`);
      }
    }
  }
  assert.equal(syncResponses.filter((r: any) => r.type === 5).length, 7);
});
