import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { saveCipher, deleteCipher } from '../src/services/storage-cipher-repo';
import { saveSend, deleteSend, incrementSendAccessCount } from '../src/services/storage-send-repo';
import { saveAttachment, deleteAttachment } from '../src/services/storage-attachment-repo';
import { buildBackupArchive } from '../src/services/backup-archive';
import { registerBackupPublicKey, addTrustedBackupSignerKey, assertPlaintextRestoreSignature, sealSignerPrivateKeyForTest } from '../src/services/backup-v4';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import {
  BACKUP_SIGNATURE_SCHEME_V5,
  BACKUP_SIGNATURE_SUITE,
  buildAttachmentsDigestInput,
  generateBackupSignerKey,
  generateBackupSlhSignerKey,
  signBackupDualDigestMlDsa,
  signBackupDualDigestSlh,
} from '../src/crypto/backup-signing.js';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import { LIMITS } from '../src/config/limits';
import type { Attachment, Cipher, Env, Send } from '../src/types';

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => /^\s*SELECT\b/i.test(sql) ? { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } } : { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } },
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
  };
  await ensureStorageSchema(db);
  sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES('owner','owner@example.test','verifier','key',0,600000,'stamp','now','now')").run();
  const safeBind = (stmt: D1PreparedStatement, ...values: any[]) => stmt.bind(...values.map((v) => v === undefined ? null : v));
  const env = { DB: db, JWT_SECRET: ['6jhnKSYDAQeptmoO7QSxv2', 'Cnly2MGgjkOuqSU3amNUY='].join(''), ACCOUNT_ENCRYPTION_KEY: ['1R0HPuhHr2ritABBgTyGtH', '42ZXVGjc18CDDjFvgCpY4='].join('') } // deep49440 F1: seal refuses constant-byte keys as unknown as Env;
  return { sqlite, db, safeBind, env };
}

const cipher = (over: Partial<Cipher> = {}): Cipher => ({
  id: 'cipher-1', userId: 'owner', type: 1, folderId: null, name: 'enc', notes: null,
  favorite: false, reprompt: 0, key: null, createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z', archivedAt: null, deletedAt: null,
  login: { username: 'enc' }, ...over,
} as Cipher);

const send = (over: Partial<Send> = {}): Send => ({
  id: 'send-1', userId: 'owner', type: 0, name: 'enc', notes: null, data: '{}', key: 'key',
  passwordHash: null, passwordSalt: null, passwordIterations: null, authType: 0, emails: null,
  maxAccessCount: 2, accessCount: 0, disabled: false, hideEmail: null,
  createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
  expirationDate: null, deletionDate: '2099-01-01T00:00:00.000Z', ...over,
} as Send);

test('mustExist saves do not resurrect permanently deleted cipher/send/attachment', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await saveCipher(f.db, f.safeBind, cipher()), true);
  await deleteCipher(f.db, 'cipher-1', 'owner');
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: '2026-01-02T00:00:00.000Z' }), { mustExist: true, expectedUpdatedAt: '2026-01-01T00:00:00.000Z' }), false);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 0);

  assert.equal(await saveSend(f.db, f.safeBind, send()), true);
  await deleteSend(f.db, 'send-1', 'owner');
  assert.equal(await saveSend(f.db, f.safeBind, send({ updatedAt: '2026-01-02T00:00:00.000Z' }), { mustExist: true, expectedUpdatedAt: '2026-01-01T00:00:00.000Z' }), false);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM sends').get().n, 0);

  await saveCipher(f.db, f.safeBind, cipher());
  const attachment: Attachment = { id: 'att-1', cipherId: 'cipher-1', fileName: 'enc', size: 3, sizeName: '3 B', key: 'k' };
  assert.equal(await saveAttachment(f.db, f.safeBind, attachment), true);
  await deleteAttachment(f.db, 'att-1');
  assert.equal(await saveAttachment(f.db, f.safeBind, attachment, { mustExist: true, userId: 'owner', expected: { fileName: 'enc', sizeName: '3 B', key: 'k' } }), false);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM attachments').get().n, 0);
});

test('stale full-row saves cannot reset Send access_count or overwrite newer cipher', async (ctx) => {
  const f = await fixture(ctx);
  await saveSend(f.db, f.safeBind, send());
  assert.equal(await incrementSendAccessCount(f.db, 'send-1'), true);
  assert.equal(await incrementSendAccessCount(f.db, 'send-1'), true);
  // Snapshot with accessCount 0 on the current version (owner edit race):
  // CAS passes, but access_count only ever moves forward.
  const currentUpdatedAt = f.sqlite.prepare("SELECT updated_at FROM sends WHERE id='send-1'").get().updated_at;
  assert.equal(await saveSend(f.db, f.safeBind, send({ accessCount: 0, updatedAt: '2999-01-01T00:00:00.000Z' }), { mustExist: true, expectedUpdatedAt: currentUpdatedAt }), true);
  assert.equal(f.sqlite.prepare("SELECT access_count FROM sends WHERE id='send-1'").get().access_count, 2);
  assert.equal(await incrementSendAccessCount(f.db, 'send-1'), false);

  await saveCipher(f.db, f.safeBind, cipher({ updatedAt: '2026-02-01T00:00:00.000Z', deletedAt: '2026-02-01T00:00:00.000Z' }));
  assert.equal(await saveCipher(f.db, f.safeBind, cipher({ updatedAt: '2026-01-01T00:00:00.000Z' })), false);
  assert.ok(f.sqlite.prepare("SELECT deleted_at FROM ciphers WHERE id='cipher-1'").get().deleted_at);
});

test('cipher total serialized size is capped', async (ctx) => {
  const f = await fixture(ctx);
  const big = cipher({ login: { username: 'x'.repeat(LIMITS.request.cipherMaxTotalBytes + 10) } } as Partial<Cipher>);
  await assert.rejects(saveCipher(f.db, f.safeBind, big), /maximum total size/);
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 0);
});

test('pinned signer match is sufficient even when instance signer differs', async (ctx) => {
  const f = await fixture(ctx);
  const archiveSigner = await generateBackupSignerKey();
  const archiveSlhSigner = await generateBackupSlhSignerKey();
  const instanceSigner = await generateBackupSignerKey();
  // Instance already generated its own signer (the fresh-instance trap).
  f.sqlite.exec(`CREATE TABLE IF NOT EXISTS backup_signer_key (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1), key_id TEXT NOT NULL,
    alg TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, created_at TEXT NOT NULL)`);
  // Genuinely sealed private key: the legacy (pre-MAC, deep480 #1)
  // row proves itself via the sealed pair and is trusted as the
  // instance signer.
  (f.env as any).BACKUP_SIGNER_TEST_HOOKS = '1';
  const sealedInstanceKey = await sealSignerPrivateKeyForTest(f.env, instanceSigner.privateKey, instanceSigner.keyId);
  f.sqlite.prepare('INSERT INTO backup_signer_key(singleton,key_id,alg,public_key,private_key,created_at) VALUES(1,?,?,?,?,?)')
    .run(instanceSigner.keyId, instanceSigner.alg, bytesToBase64Url(instanceSigner.publicKey), sealedInstanceKey, 'now');

  const manifest = new TextEncoder().encode('{"formatVersion":4}');
  const dbJson = new TextEncoder().encode('{"users":[]}');
  const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
  const signedFields = {
    keyId: 'a'.repeat(64),
    signerKeyId: archiveSigner.keyId,
    exportedAt: '2026-01-01T00:00:00.000Z',
    dbJsonHash: sha(dbJson),
    archiveManifestHash: sha(manifest),
    attachmentsHash: sha(new TextEncoder().encode(buildAttachmentsDigestInput([]))),
    signatureSuite: BACKUP_SIGNATURE_SUITE,
    slhSignerKeyId: archiveSlhSigner.keyId,
  };
  const files: Record<string, Uint8Array> = {
    'manifest.json': manifest,
    'db.json': dbJson,
    'signature.json': new TextEncoder().encode(JSON.stringify({
      scheme: BACKUP_SIGNATURE_SCHEME_V5,
      alg: archiveSigner.alg,
      signerKeyId: archiveSigner.keyId,
      signature: signBackupDualDigestMlDsa(archiveSigner.privateKey, signedFields),
      secondSignature: {
        alg: archiveSlhSigner.alg,
        signerKeyId: archiveSlhSigner.keyId,
        signature: signBackupDualDigestSlh(archiveSlhSigner.privateKey, signedFields),
      },
      signedFields,
    })),
  };
  // No pin: instance signer differs -> rejected.
  await assert.rejects(assertPlaintextRestoreSignature(f.env, files), /instance signer/);
  // Pin both archive signer legs: pins accept despite different instance signer.
  await addTrustedBackupSignerKey(f.env, archiveSigner.keyId, bytesToBase64Url(archiveSigner.publicKey));
  await addTrustedBackupSignerKey(f.env, archiveSlhSigner.keyId, bytesToBase64Url(archiveSlhSigner.publicKey));
  await assertPlaintextRestoreSignature(f.env, files);
});

test('backup export enforces restore size limits and warns at 80%', async (ctx) => {
  const f = await fixture(ctx);
  const pair = await generateHybridKeyPair();
  await registerBackupPublicKey(f.env, (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json, 'owner');
  // A database near the 32 MiB restore limit, built from rows that
  // each respect the 1 MiB row cap and the 24 MiB per-user vault
  // quota (split across two users) so only the backup size limits
  // are exercised.
  f.sqlite.prepare("INSERT INTO users(id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES('owner2','owner2@example.test','verifier','key','7.AA==',1,6,256,4,'stamp2','user','active','now','now')").run();
  f.sqlite.prepare("UPDATE users SET private_key='7.AA==', kdf_type=1, kdf_iterations=6, kdf_memory=256, kdf_parallelism=4, role='admin', status='active' WHERE id='owner'").run();
  const insertBigCiphers = (totalBytes: number) => {
    f.sqlite.prepare("DELETE FROM ciphers WHERE id LIKE 'big-%'").run();
    const chunk = 900 * 1024;
    const count = Math.ceil(totalBytes / chunk);
    for (let i = 0; i < count; i += 1) {
      f.sqlite.prepare("INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES(?,?,1,?,'now','now')")
        .run(`big-${i}`, i % 2 ? 'owner2' : 'owner',
          JSON.stringify({ login: { username: 'x'.repeat(chunk) } }));
    }
  };
  insertBigCiphers(27 * 1024 * 1024);
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  assert.ok((archive.manifest.sizeWarnings || []).some((w) => /Backup database is at \d+%/.test(w)),
    'expected 80% size warning in manifest');
  insertBigCiphers(33 * 1024 * 1024);
  await assert.rejects(buildBackupArchive(f.env, new Date(), { includeAttachments: false }), /too large to restore/);
});

test('encrypted ZIP requires ZIP password; recovery register requires download; clipboard auto-clears', () => {
  const hook = readFileSync(new URL('../webapp/src/hooks/useVaultSendActions.ts', import.meta.url), 'utf8');
  assert.match(hook, /bitwarden_encrypted_json_zip' && !String\(request\.zipPassword/);
  assert.match(hook, /copyTextToClipboard\(shareUrl,/);
  const panel = readFileSync(new URL('../webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx', import.meta.url), 'utf8');
  // Registration is gated on the downloaded file verifying on read-back,
  // not on the download click alone.
  assert.match(panel, /!readBackVerified \|\| !registerPassphrase\) return/);
  assert.match(panel, /disabled=\{hasActiveKey \|\| registering \|\| props\.disableWhileBusy \|\| !masterPassword\.trim\(\) \|\| !readBackVerified \|\| !registerPassphrase\}/);
  const clipboard = readFileSync(new URL('../webapp/src/lib/clipboard.ts', import.meta.url), 'utf8');
  assert.match(clipboard, /CLIPBOARD_CLEAR_AFTER_MS = 60_000/);
  assert.match(clipboard, /current === text/);
});
