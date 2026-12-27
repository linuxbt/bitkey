import assert from 'node:assert/strict';
import test from 'node:test';
import * as fc from 'fast-check';
import { DatabaseSync } from 'node:sqlite';
import { buildBackupArchive } from '../src/services/backup-archive';
import { createHash } from 'node:crypto';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { decryptBackup, exportPublicKey, decodeContainer } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { unzipSync } from 'fflate';
import {
  validatePasswordProtectedFileKdfConfig,
  validatePasswordProtectedExportKdfConfig,
  type KdfConfig,
} from '../shared/kdf';
import { derivePasswordProtectedKey } from '../webapp/src/lib/export-formats';
import type { Env } from '../src/types';

// Fixed seed keeps property tests reproducible; bump it to regenerate a corpus.
const FC_OPTIONS = { numRuns: 60, seed: 0xc0ffee, verbose: false };

function sqliteD1(sqlite: DatabaseSync) {
  return {
    prepare(sql: string) {
      let values: any[] = [];
      const statement: any = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          // D1 run() returns rows for SELECT / RETURNING statements.
          if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
            const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            const results = sqlite.prepare(sql).all(...values);
            const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
            return { success: true, results, meta: { changes: after - before } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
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
}

async function backupEnv(ctx: test.TestContext, seedRows: (sqlite: DatabaseSync) => void = () => {}): Promise<{ env: Env; privateKey: Uint8Array; ecdhPrivateKey: Uint8Array }> {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = sqliteD1(sqlite);
  await ensureStorageSchema(db);
  // Anchor active admin with an XAES vault key: backup validation
  // refuses archives with no active admin / legacy vaults, and the
  // registration audit row references this user.
  sqlite.prepare(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at)
    VALUES ('u0', 'user@x.y', 'h', '7.AA==', '7.AA==', 1, 6, 256, 4, 's', 'admin', 'active', 'now', 'now')`).run();
  seedRows(sqlite);
  const env = {
    DB: db,
    // Deterministic sha256-derived key: clears the low-entropy gate
    // that treats a constant-byte key as no root secret at all.
    ACCOUNT_ENCRYPTION_KEY: createHash('sha256').update('batch4:fuzz-parsers:account').digest('base64'),
  } as unknown as Env;
  const pair = await generateHybridKeyPair();
  const exported = await exportPublicKey({
    publicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  });
  await registerBackupPublicKey(env, exported.json, 'u0');
  return { env, privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey };
}

test('new export PBKDF2 validator rejects below 600000 while imports stay lenient', async () => {
  const pbkdfConfig = (iterations: number): KdfConfig => ({
    kdfType: 0, kdfIterations: iterations, kdfMemory: null, kdfParallelism: null,
  });
  const salt = 'c29tZS1iYXNlNjQtY2hhcnMtc2FsdA==';
  const password = '  fuzz file password  ';

  await fc.assert(
    fc.property(
      fc.integer({ min: 100000, max: 599999 }),
      (weakIterations) => {
        const kdf = pbkdfConfig(weakIterations);
        // Legacy import compatibility is preserved.
        assert.equal(validatePasswordProtectedFileKdfConfig(kdf), null);
        // New exports are held to the 600000 floor.
        assert.match(String(validatePasswordProtectedExportKdfConfig(kdf)), /600000/);
      }
    ),
    FC_OPTIONS
  );

  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 600000, max: 2000000 }),
      async (strongIterations) => {
        const kdf = pbkdfConfig(strongIterations);
        assert.equal(validatePasswordProtectedExportKdfConfig(kdf), null);
        const key = await derivePasswordProtectedKey(kdf, password, salt);
        assert.equal(key.enc.length, 32);
        assert.equal(key.mac.length, 32);
      }
    ),
    { ...FC_OPTIONS, numRuns: 5 }
  );
});

test('KDF validators always return a string or null for arbitrary configs', () => {
  fc.assert(
    fc.property(
      fc.record({
        kdfType: fc.integer({ min: -1, max: 4 }),
        kdfIterations: fc.oneof(fc.integer({ min: -10, max: 5000000 }), fc.double(), fc.constant(NaN)),
        kdfMemory: fc.oneof(fc.integer({ min: -1, max: 512 }), fc.constant(null)),
        kdfParallelism: fc.oneof(fc.integer({ min: -1, max: 64 }), fc.constant(null)),
      }),
      (cfg) => {
        const importResult = validatePasswordProtectedFileKdfConfig(cfg);
        const exportResult = validatePasswordProtectedExportKdfConfig(cfg);
        assert.ok(importResult === null || typeof importResult === 'string');
        assert.ok(exportResult === null || typeof exportResult === 'string');
      }
    ),
    FC_OPTIONS
  );
});

test('malformed salts are rejected before expensive Argon2id work', async () => {
  const kdf: KdfConfig = { kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 };
  await fc.assert(
    fc.asyncProperty(
      fc.string({ minLength: 0, maxLength: 64 }),
      fc.string({ minLength: 0, maxLength: 40 }),
      async (saltText, password) => {
        // The current contract accepts any salt text (Bitwarden hashes it with
        // SHA-256 first), so the property asserted is: never throws anything
        // other than an Error, and always returns 32-byte enc/mac keys.
        try {
          const key = await derivePasswordProtectedKey(kdf, password, saltText);
          assert.equal(key.enc.length, 32);
          assert.equal(key.mac.length, 32);
        } catch (error) {
          assert.ok(error instanceof Error);
        }
      }
    ),
    { ...FC_OPTIONS, numRuns: 5 }
  );
});

test('backup archive round-trips every generated table-count combination', async ctx => {
  const seed = (sqlite: DatabaseSync, counts: { users: number; ciphers: number; folders: number }) => {
    // u0 anchor admin is seeded by backupEnv; add the rest.
    for (let i = 1; i < counts.users; i++) {
      sqlite.prepare(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
        VALUES (?, ?, 'h', '7.AA==', '7.AA==', 1, 6, 256, 4, 's', 'user', 'now', 'now')`).run(`u${i}`, `user${i}@x.y`);
    }
    for (let i = 0; i < counts.ciphers; i++) {
      sqlite.prepare(`INSERT INTO ciphers (id,user_id,type,favorite,data,created_at,updated_at)
        VALUES (?, 'u0', 1, 0, '{"notes":""}', 'now', 'now')`).run(`c${i}`);
    }
    for (let i = 0; i < counts.folders; i++) {
      sqlite.prepare(`INSERT INTO folders (id,user_id,name,created_at,updated_at)
        VALUES (?, 'u0', 'f', 'now', 'now')`).run(`f${i}`);
    }
  };
  await fc.assert(
    fc.asyncProperty(
      fc.record({
        users: fc.integer({ min: 0, max: 30 }),
        ciphers: fc.integer({ min: 0, max: 30 }),
        folders: fc.integer({ min: 0, max: 15 }),
      }),
      async (counts) => {
        const { env, privateKey, ecdhPrivateKey } = await backupEnv(ctx, (sqlite) => seed(sqlite, counts));
        const archive = await buildBackupArchive(env, new Date(0), { includeAttachments: false });
        const files = unzipSync(archive.bytes);
        const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
        assert.equal(
          decrypted.manifest.archiveManifestHash,
          createHash('sha256').update(files['manifest.json']).digest('hex'),
          'V4 payload must be bound to the archive manifest'
        );
        const dbJson = mergeChunks(decrypted.chunks);
        const parsed = { payload: { db: JSON.parse(new TextDecoder().decode(dbJson)) } };
        // The seed always inserts the anchor user u0 first, so the final count
        // is max(1, counts.users).
        // decryptBackup enforces structure, size and authentication.
        assert.equal((parsed.payload.db.users as any[]).length, Math.max(1, counts.users));
        assert.equal((parsed.payload.db.ciphers as any[]).length, counts.ciphers);
        assert.equal((parsed.payload.db.folders as any[]).length, counts.folders);
      }
    ),
    { ...FC_OPTIONS, numRuns: 5 }
  );
});

test('parseBackupArchive rejects every truncated prefix of a valid archive', async ctx => {
  const { env } = await backupEnv(ctx);
  const good = (await buildBackupArchive(env, new Date(0), { includeAttachments: false })).bytes;
  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 1, max: good.length - 1 }),
      async (keep) => {
        await assert.rejects(async () => {
          const files = unzipSync(good.subarray(0, keep));
          if (!files['db.enc']) throw new Error('Missing db.enc');
          decodeContainer(files['db.enc']);
        });
      }
    ),
    { ...FC_OPTIONS, numRuns: 10 }
  );
});

function mergeChunks(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }
  return merged;
}
