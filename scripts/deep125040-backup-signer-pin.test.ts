import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { backupRunPrecheckError } from '../src/handlers/backup';
import {
  backupSignerPinGateError,
  backupSignerPinPrecheckError,
  buildBackupArchive,
} from '../src/services/backup-archive';
import {
  addTrustedBackupSignerKey,
  getBackupSignerPublicKeyExport,
  registerBackupPublicKey,
  resetBackupSignerKey,
} from '../src/services/backup-v4';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

// deep125040 batch B (backup signer pin):
// Restore verification is pins-only once any trusted signer pin
// exists, but the backup side never checked the current signer
// against the pins. A signer reset that pinned the previous signer
// (not the new one) left every new backup unrestorable while runs
// reported success and pruned older restorable archives.
// Fix: buildBackupArchive aborts after ensureBackupSignerKey when
// pins exist and the signer is not among them; backupRunPrecheckError
// refuses read-only before step-up; local export revalidates the
// active recovery key / signer / pins before delivering bytes.

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) {
            return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
          }
          return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() {
          return { success: true, results: sqlite.prepare(sql).all(...values) };
        },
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
  await ensureStorageSchema(db);
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('base64'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(
    env,
    (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json,
    'u1'
  );
  return { sqlite, env };
}

async function pinCurrentSigner(env: Env) {
  const exported = await getBackupSignerPublicKeyExport(env);
  assert.ok(exported, 'current signer export exists');
  // slh-dual: pin both legs; a dual archive needs both pinned.
  await addTrustedBackupSignerKey(env, exported.keyId, exported.publicKey);
  assert.ok(exported.slhKeyId && exported.slhPublicKey, 'SLH leg exported');
  await addTrustedBackupSignerKey(env, exported.slhKeyId, exported.slhPublicKey);
  return exported.keyId;
}

test('no pins and pinned current signer: precheck passes, backup builds', async (ctx) => {
  const { env } = await fixture(ctx);

  // No signer yet, no pins: normal first backup must proceed, and
  // the read-only precheck must not create the signer.
  assert.equal(await backupSignerPinPrecheckError(env), null);
  assert.equal(await backupRunPrecheckError(env, null), null);
  assert.equal(await getBackupSignerPublicKeyExport(env), null);

  const first = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.ok(first.signerKeyId);

  // Pinning the current signer keeps backups working (pins-only
  // restore can verify them).
  const pinnedId = await pinCurrentSigner(env);
  assert.equal(pinnedId, first.signerKeyId);
  assert.equal(await backupSignerPinGateError(env, first.signerKeyId, first.slhSignerKeyId), null);
  assert.equal(await backupRunPrecheckError(env, null), null);
  const second = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(second.signerKeyId, first.signerKeyId);
});

test('signer reset pinning only the previous signer: precheck and build refuse', async (ctx) => {
  const { env } = await fixture(ctx);
  const first = await buildBackupArchive(env, new Date(), { includeAttachments: false });

  // The trap: reset pins the old signer, the new signer is unpinned.
  const reset = await resetBackupSignerKey(env, 'u1', { pinPreviousSigner: true });
  assert.equal(reset.pinnedPreviousSigner, true);
  assert.equal(reset.previousKeyId, first.signerKeyId);
  assert.notEqual(reset.keyId, first.signerKeyId);

  // Read-only precheck refuses before step-up, naming the remedy.
  const precheck = await backupRunPrecheckError(env, null);
  assert.match(precheck || '', /not pinned/);
  assert.match(precheck || '', /Export the current signer public keys and pin both signer legs/);
  assert.ok((precheck || '').includes(reset.keyId));

  // The build itself aborts (scheduled runs have no precheck), so
  // nothing is uploaded and no older archive is pruned for it.
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }),
    /Export the current signer public keys and pin both signer legs/);

  // Exporting and pinning the current signer unblocks backups.
  await pinCurrentSigner(env);
  assert.equal(await backupRunPrecheckError(env, null), null);
  const recovered = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(recovered.signerKeyId, reset.keyId);
});

test('pins exist but no signer yet: precheck passes, signing gate refuses', async (ctx) => {
  const { sqlite, env } = await fixture(ctx);
  await buildBackupArchive(env, new Date(), { includeAttachments: false });
  await pinCurrentSigner(env);
  sqlite.prepare('DELETE FROM backup_signer_key').run();

  // No deadlock: the precheck must not refuse the very backup
  // that would create the signer; the in-signing gate below is
  // the refusal, naming the key to pin / the reset escape.
  const precheck = await backupSignerPinPrecheckError(env);
  assert.equal(precheck, null);
  // Read-only: still no signer row after the precheck.
  const rows = sqlite.prepare('SELECT COUNT(*) AS n FROM backup_signer_key').get() as { n: number };
  assert.equal(Number(rows.n), 0);

  // A build would create a fresh unpinned signer; it must abort too.
  await assert.rejects(
    buildBackupArchive(env, new Date(), { includeAttachments: false }),
    /pin both signer legs/);
});

test('local export revalidates recovery key, signer and pins before delivery', () => {
  const handler = readFileSync(new URL('../src/handlers/backup.ts', import.meta.url), 'utf8');
  const localExport = handler.slice(handler.indexOf('export async function handleAdminExportBackup'));
  const delivery = localExport.indexOf('new Response(archive.bytes');
  assert.ok(delivery > 0);
  for (const marker of [
    'activeNow.keyId !== archive.keyId',
    'signerNow?.keyId !== archive.signerKeyId',
    'archive signer is not pinned; retry the export',
    'backupSignerPinGateError(',
  ]) {
    const at = localExport.indexOf(marker);
    assert.ok(at > 0 && at < delivery, `${marker} runs before bytes are delivered`);
  }
  // Precheck gate is wired into backupRunPrecheckError (before step-up
  // at both call sites, covered by deep23040 C4 ordering asserts).
  const precheck = handler.slice(handler.indexOf('export async function backupRunPrecheckError'));
  assert.ok(precheck.indexOf('backupSignerPinPrecheckError(env)') > 0);
  // Build gate sits after ensureBackupSignerKey and before signing.
  const archive = readFileSync(new URL('../src/services/backup-archive.ts', import.meta.url), 'utf8');
  const sign = archive.indexOf('signBackupArchiveDual(env,');
  assert.ok(sign > 0, 'archive signing is dual');
  // Pin gate for both legs lives inside signBackupArchiveDual
  // (backup-v4.ts) before either leg signs.
  const v4 = readFileSync(new URL('../src/services/backup-v4.ts', import.meta.url), 'utf8');
  const dual = v4.slice(v4.indexOf('export async function signBackupArchiveDual'));
  const gate = dual.indexOf('pin both signer legs');
  const signLeg = dual.indexOf('signBackupDualDigest');
  assert.ok(gate > 0 && signLeg > gate, 'pin gate runs before dual signing');
});
