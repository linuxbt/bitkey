import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import { unzipSync, zipSync } from 'fflate';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importBackupArchiveBytes } from '../src/services/backup-import';
import { isBackupInnerContainer } from '../src/services/backup-inner-crypto';
import { registerBackupPublicKey } from '../src/services/backup-v4';
import { getDefaultBackupSettings, saveBackupSettings } from '../src/services/backup-config';
import { setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { executeConfiguredBackup } from '../src/handlers/backup';
import { StorageService } from '../src/services/storage';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { exportPublicKey, decryptBackup } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import type { Env } from '../src/types';

// Rigorous multi-round verification of the double-layer backup:
// create -> remote-upload shape -> download -> CLI decrypts outer only ->
// upload db.inner -> restore, plus tamper / wrong-key / legacy /
// external-blob / large-volume / scheduled-path cases.

async function fixture(ctx: test.TestContext, cipherCount = 5) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...args: any[]) { values = args; return statement; },
        async run() {
          if (/^\s*SELECT\b/i.test(sql)) return { success: true, results: sqlite.prepare(sql).all(...values), meta: { changes: 0 } };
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
  await ensureStorageSchema(db);
  const blobs = new Map<string, { bytes: Uint8Array; uploadedAtMs: number }>();
  const env = {
    DB: db,
    JWT_SECRET: 'inner-rigorous-test-jwt-secret-0123456789',
    ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join(''),
    BACKUP_SETTINGS_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    ATTACHMENTS: {
      get: async (key: string) => {
        const entry = blobs.get(key);
        if (!entry) return null;
        return { body: new Response(entry.bytes).body, size: entry.bytes.byteLength, httpMetadata: { contentType: 'application/octet-stream' } };
      },
      put: async (key: string, value: any) => {
        const bytes = value instanceof ReadableStream
          ? new Uint8Array(await new Response(value).arrayBuffer())
          : new Uint8Array(value);
        blobs.set(key, { bytes, uploadedAtMs: Date.now() });
      },
      delete: async (key: string) => { blobs.delete(key); },
      list: async ({ limit, cursor }: { limit: number; cursor?: string }) => {
        const keys = [...blobs.keys()].sort();
        const start = cursor ? keys.indexOf(cursor) + 1 : 0;
        const page = keys.slice(start, start + limit);
        return {
          objects: page.map((key) => ({ key, uploaded: new Date(blobs.get(key)!.uploadedAtMs) })),
          truncated: start + page.length < keys.length,
          cursor: start + page.length < keys.length ? page[page.length - 1] : undefined,
        };
      },
    },
  } as unknown as Env;
  const pair = await generateHybridKeyPair();
  const publicKeyJson = (await exportPublicKey({ publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey })).json;
  await registerBackupPublicKey(env, publicKeyJson, 'admin');
  const now = new Date().toISOString();
  sqlite.prepare(`INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
    VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`).run(now, now);
  const insert = sqlite.prepare(`INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
    VALUES (?, 'u1', ?, ?, ?, 0, ?, 0, '7.AA==', ?, ?)`);
  for (let i = 0; i < cipherCount; i += 1) {
    insert.run(`c${i}`, (i % 5) + 1, `item-${i}`, `note-${i}`, JSON.stringify({ marker: `marker-${i}` }), now, now);
  }
  return { sqlite, env, blobs, privateKey: pair.mlkemSecretKey, ecdhPrivateKey: pair.ecdhPrivateKey, publicKeyJson };
}

async function cliDecryptOuter(
  archiveBytes: Uint8Array,
  privateKey: Uint8Array,
  ecdhPrivateKey: Uint8Array
): Promise<Record<string, Uint8Array>> {
  const files = unzipSync(archiveBytes);
  const decrypted = await decryptBackup({ privateKey, ecdhPrivateKey, container: files['db.enc'] });
  const total = decrypted.chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const payload = new Uint8Array(total);
  let offset = 0;
  for (const chunk of decrypted.chunks) { payload.set(chunk, offset); offset += chunk.length; }
  const restored: Record<string, Uint8Array> = {
    'manifest.json': files['manifest.json'],
    'signature.json': files['signature.json'],
    [isBackupInnerContainer(payload) ? 'db.inner' : 'db.json']: payload,
  };
  for (const [name, bytes] of Object.entries(files)) {
    if (name.startsWith('attachments/')) restored[name] = bytes;
  }
  return restored;
}

const count = (sqlite: DatabaseSync, sql: string) => (sqlite.prepare(sql).get() as any).n as number;
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

test('full chain repeated 5 rounds: counts and content identical, no plaintext anywhere', async (ctx) => {
  const f = await fixture(ctx, 37);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  for (let round = 0; round < 5; round += 1) {
    const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
    assert.equal(archive.manifest.innerEncryption, 'xaes-256-gcm-v1');
    const remoteText = new TextDecoder('utf-8', { fatal: false }).decode(archive.bytes);
    assert.equal(remoteText.includes('owner@example.test'), false, `round ${round}: remote archive leaks email`);
    assert.equal(remoteText.includes('marker-3'), false, `round ${round}: remote archive leaks content`);

    const restored = await cliDecryptOuter(archive.bytes, f.privateKey, f.ecdhPrivateKey);
    assert.ok(restored['db.inner']);
    assert.equal(restored['db.json'], undefined);
    const uploadText = new TextDecoder('utf-8', { fatal: false }).decode(zipSync(restored));
    assert.equal(uploadText.includes('owner@example.test'), false, `round ${round}: upload leaks email`);

    f.sqlite.exec('DELETE FROM ciphers');
    await importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true);
    // Restore tombstones trust anchors by design; the operator
    // re-registers the recovery public key before the next backup.
    await registerBackupPublicKey(f.env, f.publicKeyJson, 'admin');
    assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 37, `round ${round} cipher count`);
    assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM users'), 1);
    const row = f.sqlite.prepare("SELECT name, notes, data FROM ciphers WHERE id='c36'").get() as any;
    assert.equal(row.name, 'item-36');
    assert.equal(row.notes, 'note-36');
    assert.ok(String(row.data).includes('marker-36'));
  }
});

test('tamper: inner byte, outer byte, manifest, signature, transplant all rejected', async (ctx) => {
  const f = await fixture(ctx, 5);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  const restored = await cliDecryptOuter(archive.bytes, f.privateKey, f.ecdhPrivateKey);

  // Inner ciphertext byte flip: signature verification runs BEFORE
  // inner decryption, so this is rejected as a signature mismatch.
  const innerTampered = { ...restored, 'db.inner': Uint8Array.from(restored['db.inner']) };
  innerTampered['db.inner'][innerTampered['db.inner'].length - 1] ^= 1;
  await assert.rejects(parseBackupArchive(zipSync(innerTampered), f.env), /signature does not match/);

  // Manifest tamper (strip innerEncryption marker): the marker /
  // payload consistency check refuses before signature work.
  const manifest = JSON.parse(new TextDecoder().decode(restored['manifest.json']));
  delete manifest.innerEncryption;
  const manifestTampered = { ...restored, 'manifest.json': new TextEncoder().encode(JSON.stringify(manifest)) };
  await assert.rejects(parseBackupArchive(zipSync(manifestTampered), f.env), /innerEncryption marker does not match/);

  // Transplant db.inner into a second archive (same key, different manifest).
  const archive2 = await buildBackupArchive(f.env, new Date(Date.now() + 60_000), { includeAttachments: false });
  const restored2 = await cliDecryptOuter(archive2.bytes, f.privateKey, f.ecdhPrivateKey);
  const transplanted = { ...restored2, 'db.inner': restored['db.inner'] };
  await assert.rejects(parseBackupArchive(zipSync(transplanted), f.env), /signature does not match/);

  // Outer db.enc byte flip: CLI decryption must fail.
  const outerFiles = unzipSync(archive.bytes);
  const encTampered = Uint8Array.from(outerFiles['db.enc']);
  encTampered[encTampered.length - 1] ^= 1;
  await assert.rejects(decryptBackup({ privateKey: f.privateKey, ecdhPrivateKey: f.ecdhPrivateKey, container: encTampered }));

  // Wrong recovery private key: CLI decryption must fail.
  const other = await generateHybridKeyPair();
  await assert.rejects(decryptBackup({
    privateKey: other.mlkemSecretKey, ecdhPrivateKey: other.ecdhPrivateKey, container: outerFiles['db.enc'],
  }));

  // Signature tamper: restore must refuse before writing.
  const sig = JSON.parse(new TextDecoder().decode(restored['signature.json']));
  const sigText = JSON.stringify(sig);
  const flipped = sigText.replace(/[0-9a-f]{8}/, (m: string) => (m === '00000000' ? '11111111' : '00000000'));
  assert.notEqual(flipped, sigText);
  const sigTampered = { ...restored, 'signature.json': new TextEncoder().encode(flipped) };
  f.sqlite.exec('DELETE FROM ciphers');
  await assert.rejects(importBackupArchiveBytes(zipSync(sigTampered), f.env, 'u1', true));
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 0, 'tampered signature wrote nothing');

  // Both db.json and db.inner present: refused.
  const both = { ...restored, 'db.json': new TextEncoder().encode('{}') };
  await assert.rejects(parseBackupArchive(zipSync(both), f.env), /both db\.json and db\.inner/);
});

test('legacy single-layer archive still restores after the key is set', async (ctx) => {
  const f = await fixture(ctx, 5);
  const legacy = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  assert.equal(legacy.manifest.innerEncryption, undefined);
  const restored = await cliDecryptOuter(legacy.bytes, f.privateKey, f.ecdhPrivateKey);
  assert.ok(restored['db.json']);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  f.sqlite.exec('DELETE FROM ciphers');
  await importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 5);
});

test('inline attachments survive the double layer byte-identical', async (ctx) => {
  const f = await fixture(ctx, 3);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const now = new Date().toISOString();
  const blob = randomBytes(200_000);
  f.blobs.set('c0/a1', { bytes: blob, uploadedAtMs: Date.now() });
  f.sqlite.prepare(`INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since)
    VALUES ('a1','c0','a.bin',?,?,'7.AA==',0,NULL)`).run(blob.length, String(blob.length));
  void now;
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: true });
  const restored = await cliDecryptOuter(archive.bytes, f.privateKey, f.ecdhPrivateKey);
  assert.ok(restored['db.inner']);
  assert.equal(sha(restored['attachments/c0/a1.bin']), sha(blob));
  f.sqlite.exec('DELETE FROM attachments; DELETE FROM ciphers;');
  f.blobs.clear();
  await importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 3);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM attachments'), 1);
});

test('external blobs: oversized attachment + inner layer, merged restore works, bare archive refused', async (ctx) => {
  const f = await fixture(ctx, 3);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const size = 65 * 1024 * 1024;
  const bytes = new Uint8Array(size);
  bytes[0] = 7; bytes[size - 1] = 9;
  f.blobs.set('c0/a1', { bytes, uploadedAtMs: Date.now() });
  f.sqlite.prepare(`INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since)
    VALUES ('a1','c0','a.bin',?,?,'7.AA==',0,NULL)`).run(size, String(size));

  const archive = await buildBackupArchive(f.env, new Date(), {
    includeAttachments: true,
    externalAttachmentsWhenOversized: true,
  });
  assert.equal(archive.manifest.attachmentStorage, 'external');
  assert.equal(archive.manifest.innerEncryption, 'xaes-256-gcm-v1');
  const restored = await cliDecryptOuter(archive.bytes, f.privateKey, f.ecdhPrivateKey);
  assert.ok(restored['db.inner'], 'external archive still carries inner ciphertext only');
  assert.equal(restored['db.json'], undefined);

  // Bare (blob missing) refused with guidance, inner layer notwithstanding.
  await assert.rejects(parseBackupArchive(zipSync(restored), f.env), /external/);

  // A CLI-merged 65 MiB blob exceeds the local import limit by design;
  // the server-fetch path (allowExternalAttachmentBlobs) is the way.
  const merged = { ...restored, 'attachments/c0/a1.bin': bytes };
  await assert.rejects(parseBackupArchive(zipSync(merged), f.env), /expands beyond/);
  const parsed = await parseBackupArchive(zipSync(restored), f.env, { allowExternalAttachmentBlobs: true });
  assert.equal(parsed.payload.db.ciphers.length, 3);
  assert.equal(parsed.payload.db.attachments.length, 1);
});

test('large volume: 5000 ciphers full chain', async (ctx) => {
  const f = await fixture(ctx, 5000);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const started = Date.now();
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  const restored = await cliDecryptOuter(archive.bytes, f.privateKey, f.ecdhPrivateKey);
  assert.ok(restored['db.inner']);
  f.sqlite.exec('DELETE FROM ciphers');
  await importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 5000);
  const row = f.sqlite.prepare("SELECT name FROM ciphers WHERE id='c4999'").get() as any;
  assert.equal(row.name, 'item-4999');
  ctx.diagnostic(`5000-cipher double-layer chain: ${Date.now() - started}ms, archive ${archive.bytes.byteLength} bytes`);
});

test('scheduled path uploads a double-layer archive', async (ctx) => {
  const f = await fixture(ctx, 5);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  setBackupDnsResolverForTests(async () => [{ address: '8.8.8.8', family: 4 }]);
  ctx.after(() => setBackupDnsResolverForTests(null));
  f.env.BACKUP_ALLOWED_HOSTS = 'backup.example.test';
  const storage = new StorageService(f.env.DB, f.env.ACCOUNT_ENCRYPTION_KEY);
  const settings = getDefaultBackupSettings('UTC');
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'test', remotePath: '' };
  destination.includeAttachments = false;
  destination.schedule.enabled = true;
  settings.destinations = [destination];
  await saveBackupSettings(storage, f.env, settings);

  const uploads = new Map<string, Uint8Array>();
  ctx.mock.method(globalThis, 'fetch', async (input: unknown, init: RequestInit) => {
    const url = new URL(String(input));
    if (init.method === 'PUT') {
      uploads.set(url.pathname, new Uint8Array(await new Response(init.body as any).arrayBuffer()));
      return new Response(null, { status: 201 });
    }
    if (init.method === 'PROPFIND') {
      // deep31440: listing must contain the just-uploaded archive or
      // prune aborts and the scheduled run reports the cleanup failure.
      const entries = [...uploads.entries()].map(([path, bytes]) =>
        `<response><href>${path}</href><propstat><prop><resourcetype/><getcontentlength>${bytes.byteLength}</getcontentlength></prop></propstat></response>`).join('');
      return new Response(`<?xml version="1.0"?><multistatus xmlns="DAV:">${entries}</multistatus>`, { status: 207 });
    }
    if (init.method === 'GET') {
      const stored = uploads.get(url.pathname);
      return stored ? new Response(stored) : new Response(null, { status: 404 });
    }
    if (init.method === 'HEAD') {
      const stored = uploads.get(url.pathname);
      return stored
        ? new Response(null, { status: 200, headers: { 'Content-Length': String(stored.byteLength) } })
        : new Response(null, { status: 404 });
    }
    if (init.method === 'DELETE') { uploads.delete(url.pathname); return new Response(null, { status: 204 }); }
    return new Response(null, { status: 405 });
  });

  const result = await executeConfiguredBackup(f.env, storage, 'u1', 'scheduled', destination.id);
  assert.equal(result.skipped, undefined);
  const archiveEntry = [...uploads.entries()].find(([path]) => path.endsWith('.zip'));
  assert.ok(archiveEntry, 'scheduled run uploaded an archive');
  const files = unzipSync(archiveEntry[1]);
  const manifest = JSON.parse(new TextDecoder().decode(files['manifest.json']));
  assert.equal(manifest.innerEncryption, 'xaes-256-gcm-v1', 'scheduled archive is double-layer');
  const restored = await cliDecryptOuter(archiveEntry[1], f.privateKey, f.ecdhPrivateKey);
  assert.ok(restored['db.inner']);
  f.sqlite.exec('DELETE FROM ciphers');
  await importBackupArchiveBytes(zipSync(restored), f.env, 'u1', true);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 5);
});

test('real recovery CLI: keygen -> register -> backup -> CLI decrypt outer -> restore', async (ctx) => {
  const { mkdtempSync, readFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { keygen, decryptBackupArchive } = await import('./bitkey-recovery');
  const { getActiveBackupPublicKey, getBackupSignerPublicKeyExport, retireBackupPublicKey } = await import('../src/services/backup-v4');
  const f = await fixture(ctx, 5);
  f.env.BACKUP_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const dir = mkdtempSync(join(tmpdir(), 'bitkey-cli-e2e-'));
  ctx.after(() => rmSync(dir, { recursive: true, force: true }));
  const passphrase = 'Correct Horse Battery Staple 2026!';
  const generated = await keygen({ outDir: dir, passphrase });
  const existing = await getActiveBackupPublicKey(f.env);
  if (existing) await retireBackupPublicKey(f.env, existing.keyId, 'admin');
  await registerBackupPublicKey(f.env, generated.publicKeyJson, 'admin');
  const archive = await buildBackupArchive(f.env, new Date(), { includeAttachments: false });
  // Dual-signed archive: signer file carries both legs.
  const signerKeyJson = JSON.stringify(await getBackupSignerPublicKeyExport(f.env));
  const recoveryFile = readFileSync(join(dir, 'backup-private.bitkey'), 'utf8');

  // Wrong passphrase refused.
  await assert.rejects(decryptBackupArchive({
    backupFile: archive.bytes, recoveryFile, passphrase: 'wrong passphrase wrong!', signerKeyJson,
  }));

  const output = await decryptBackupArchive({
    backupFile: archive.bytes, recoveryFile, passphrase, signerKeyJson,
  });
  const files = unzipSync(output.restoreArchive);
  assert.ok(files['db.inner'], 'CLI emits db.inner only');
  assert.equal(files['db.json'], undefined, 'CLI never emits plaintext');
  assert.equal(output.importableAlone, true);
  f.sqlite.exec('DELETE FROM ciphers');
  await importBackupArchiveBytes(output.restoreArchive, f.env, 'u1', true);
  assert.equal(count(f.sqlite, 'SELECT COUNT(*) AS n FROM ciphers'), 5);
});
