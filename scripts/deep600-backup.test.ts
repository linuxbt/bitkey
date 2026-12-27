import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { ensureStorageSchema } from '../src/services/storage-schema';
import {
  buildBackupArchive,
  inspectBackupArchiveFileNameChecksum,
  parseBackupArchive,
} from '../src/services/backup-archive';
import {
  dedupeRegisteredArchiveNames,
  rebuildRemoteArchiveRegistry,
} from '../src/handlers/backup';
import {
  addTrustedBackupSignerKey,
  ensureBackupSignerKey,
  getActiveBackupPublicKey,
  listTrustedBackupSignerKeys,
  readExistingSignerPublicKey,
  registerBackupPublicKey,
  removeTrustedBackupSignerKey,
  resetBackupSignerKey,
  retireBackupPublicKey,
} from '../src/services/backup-v4';
import { putBlobObject } from '../src/services/blob-store';
import { exportPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { generateBackupSignerKey } from '../src/crypto/backup-signing.js';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64.js';
import type { Env } from '../src/types';

// deep600 backup slice regressions:
// MH1 copies of one archive must not consume retention slots.
// 3   forged zips are negative-cached, not re-downloaded every run.
// 5   reset pinPrevious cannot launder a D1-injected signer into a pin.
// 14  replaying a pre-reset/retire/unpin row does not undo revocation.
// 15  duplicate-entry ZIPs fail closed at inspect/parse.

const enc = new TextEncoder();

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
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  } as Env;
  env.BACKUP_SETTINGS_ENCRYPTION_KEY = randomBytes(32).toString('base64');
  const blobs = new Map<string, Uint8Array>();
  env.ATTACHMENTS_KV = {
    getWithMetadata: async (key: string) => {
      const value = blobs.get(key);
      return value
        ? { value: value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength), metadata: { size: value.byteLength } }
        : { value: null, metadata: null };
    },
    put: async (key: string, value: any) => {
      const bytes = value instanceof ReadableStream
        ? new Uint8Array(await new Response(value).arrayBuffer())
        : new Uint8Array(value);
      blobs.set(key, bytes);
    },
    delete: async (key: string) => { blobs.delete(key); },
  } as unknown as KVNamespace;
  const now = new Date().toISOString();
  sqlite.prepare(
    `INSERT INTO users (id,email,master_password_hash,key,private_key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,created_at,updated_at)
     VALUES ('u1','owner@example.test','test','7.AA==','7.AA==',1,6,256,4,'stamp','admin',?,?)`
  ).run(now, now);
  const pair = await generateHybridKeyPair();
  const publicKeyJson = (await exportPublicKey({
    publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
  })).json;
  const registered = await registerBackupPublicKey(env, publicKeyJson, 'u1');
  return { sqlite, env, publicKeyJson, registered };
}

test('MH1+3: copies count once for retention; forged zips negative-cached', async (ctx) => {
  const f = await fixture(ctx);
  const attachmentBytes = enc.encode('hello-attachment');
  const now = new Date().toISOString();
  f.sqlite.exec(
    `INSERT INTO ciphers (id,user_id,type,name,notes,favorite,data,reprompt,key,created_at,updated_at)
       VALUES ('c1','u1',1,'login','',0,'{}',0,'7.AA==','${now}','${now}');
     INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,upload_pending)
       VALUES ('a1','c1','a.bin',${attachmentBytes.byteLength},'${attachmentBytes.byteLength}','7.AA==',0);`
  );
  await putBlobObject(f.env, 'c1/a1', attachmentBytes, { size: attachmentBytes.byteLength });
  const older = await buildBackupArchive(f.env, new Date('2026-12-20T03:00:00.000Z'), { includeAttachments: true });
  const latest = await buildBackupArchive(f.env, new Date('2026-12-21T03:00:00.000Z'), { includeAttachments: true });

  const stored = new Map<string, Uint8Array>();
  // 30 forged zips sorting before every genuine archive.
  for (let i = 0; i < 30; i += 1) {
    stored.set(`bitkey_backup_20260101_0000${String(i).padStart(2, '0')}.zip`, enc.encode('not a zip'));
  }
  stored.set(older.fileName, older.bytes);
  stored.set(latest.fileName, latest.bytes);
  // 29 renamed copies of the latest archive.
  for (let i = 0; i < 29; i += 1) {
    stored.set(`bitkey_backup_20261222_0100${String(i).padStart(2, '0')}.zip`, latest.bytes);
  }
  const downloads = new Map<string, number>();
  const session: any = {
    list: async () => ({
      provider: 'webdav', currentPath: '', parentPath: '',
      items: [...stored.keys()].map((name) => ({
        name, path: name, isDirectory: false, size: stored.get(name)!.byteLength, modifiedAt: null,
      })),
    }),
    download: async (path: string) => {
      downloads.set(path, (downloads.get(path) || 0) + 1);
      const bytes = stored.get(path);
      if (!bytes) throw new Error('WebDAV download failed: 404');
      return { provider: 'webdav', remotePath: path, fileName: path, contentType: 'application/zip', bytes };
    },
  };
  const index: any = {
    blobs: new Map(), archives: new Map(), archiveRegisteredAt: new Map(),
    rebuildFailures: new Map(),
    destinationBinding: '', generation: 0, present: false, authenticated: true,
  };

  // Run 1 burns its attempt cap on the forged zips and caches them.
  const first = await rebuildRemoteArchiveRegistry(session, f.env, index);
  assert.equal(first.registered.length, 0);
  assert.equal(first.skipped.length, 30);
  assert.equal(index.rebuildFailures.size, 30);

  // Run 2 skips the forged zips without downloading and reaches the
  // genuine archives behind them; copies register as duplicates.
  const second = await rebuildRemoteArchiveRegistry(session, f.env, index);
  assert.equal(second.negativeCached.length, 30, 'forged zips served from negative cache');
  assert.deepEqual(
    [...second.registered].sort(), [latest.fileName, older.fileName].sort());
  assert.ok(second.duplicates.length >= 28, `copies are duplicates, got ${second.duplicates.length}`);
  for (const name of stored.keys()) {
    if (name.startsWith('bitkey_backup_20260101')) {
      assert.equal(downloads.get(name), 1, `${name} downloaded once, then negative-cached`);
    }
  }
  // Run 3 registers the last copy; retention sees 2 generations, not 31.
  await rebuildRemoteArchiveRegistry(session, f.env, index);
  const deduped = dedupeRegisteredArchiveNames(index, latest.fileName);
  assert.equal(deduped.countable.size, 2, 'only the two real generations count');
  assert.equal(deduped.duplicates.size, 29, 'all 29 copies excluded from retention');
  assert.ok(deduped.countable.has(older.fileName), 'real older history is not pushed out');
});

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Stored (method 0) ZIP with whatever entry list, duplicates included. */
function rawZip(entries: Array<{ name: string; bytes: Uint8Array }>): Uint8Array {
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = enc.encode(entry.name);
    const crc = crc32(entry.bytes);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, entry.bytes.byteLength, true);
    local.setUint32(22, entry.bytes.byteLength, true);
    local.setUint16(26, name.byteLength, true);
    chunks.push(new Uint8Array(local.buffer), name, entry.bytes);
    const dir = new DataView(new ArrayBuffer(46));
    dir.setUint32(0, 0x02014b50, true);
    dir.setUint16(4, 20, true);
    dir.setUint16(6, 20, true);
    dir.setUint32(16, crc, true);
    dir.setUint32(20, entry.bytes.byteLength, true);
    dir.setUint32(24, entry.bytes.byteLength, true);
    dir.setUint16(28, name.byteLength, true);
    dir.setUint32(42, offset, true);
    central.push(new Uint8Array(dir.buffer), name);
    offset += 30 + name.byteLength + entry.bytes.byteLength;
  }
  const centralSize = central.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, centralSize, true);
  end.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(end.buffer)];
  const out = new Uint8Array(all.reduce((sum, chunk) => sum + chunk.byteLength, 0));
  let pos = 0;
  for (const chunk of all) { out.set(chunk, pos); pos += chunk.byteLength; }
  return out;
}

test('15: duplicate-entry ZIP fails closed at inspect and parse', async (ctx) => {
  const f = await fixture(ctx);
  const manifest = enc.encode(JSON.stringify({
    formatVersion: 4, exportedAt: new Date().toISOString(), padding: 'x'.repeat(10_000),
  }));
  const bomb = rawZip([
    ...Array.from({ length: 2_000 }, () => ({ name: 'manifest.json', bytes: manifest })),
    { name: 'db.json', bytes: enc.encode('{}') },
  ]);
  const started = Date.now();
  const inspected = await inspectBackupArchiveFileNameChecksum(bomb, 'bitkey_backup.zip');
  assert.ok(Date.now() - started < 5_000, 'inspect rejects duplicates without inflating every copy');
  assert.equal(inspected.exportedAt, null, 'duplicate manifest is untrusted');
  assert.equal(inspected.exportedAtStale, true);
  await assert.rejects(parseBackupArchive(bomb, f.env), /duplicate file/);
});

test('14+5: row replay does not undo reset/retire/unpin; injected signer cannot be pinned', async (ctx) => {
  const f = await fixture(ctx);
  const signer = await ensureBackupSignerKey(f.env);
  const signerRow = () => f.sqlite.prepare('SELECT * FROM backup_signer_key').get() as any;
  const beforeReset = signerRow();

  // Reset with pinning the proven previous signer works.
  const reset = await resetBackupSignerKey(f.env, 'u1', { pinPreviousSigner: true });
  assert.equal(reset.previousKeyId, signer.keyId);
  assert.equal(reset.pinnedPreviousSigner, true);
  assert.ok((await listTrustedBackupSignerKeys(f.env)).some((key) => key.keyId === signer.keyId));
  const afterReset = signerRow();

  // Replaying the whole pre-reset signer row (valid MAC, provable
  // sealed pair) does not resurrect the old signer.
  f.sqlite.prepare(
    `UPDATE backup_signer_key SET key_id=?, alg=?, public_key=?, private_key=?, created_at=?, mac=?, epoch=?`
  ).run(beforeReset.key_id, beforeReset.alg, beforeReset.public_key,
    beforeReset.private_key, beforeReset.created_at, beforeReset.mac, beforeReset.epoch);
  assert.equal(await readExistingSignerPublicKey(f.env), null, 'replayed signer not trusted');
  await assert.rejects(ensureBackupSignerKey(f.env), /not authenticated/);
  f.sqlite.prepare(
    `UPDATE backup_signer_key SET key_id=?, alg=?, public_key=?, private_key=?, created_at=?, mac=?, epoch=?`
  ).run(afterReset.key_id, afterReset.alg, afterReset.public_key,
    afterReset.private_key, afterReset.created_at, afterReset.mac, afterReset.epoch);
  assert.equal((await ensureBackupSignerKey(f.env)).keyId, reset.keyId);

  // Unpin, then replay the pin row: still untrusted.
  const pinRow = f.sqlite.prepare(
    'SELECT * FROM backup_trusted_signer_keys WHERE key_id = ?').get(signer.keyId) as any;
  assert.ok(pinRow);
  await removeTrustedBackupSignerKey(f.env, signer.keyId);
  assert.ok(!(await listTrustedBackupSignerKeys(f.env)).some((key) => key.keyId === signer.keyId));
  f.sqlite.prepare(
    'INSERT INTO backup_trusted_signer_keys (key_id, public_key, created_at, mac, epoch) VALUES (?, ?, ?, ?, ?)'
  ).run(pinRow.key_id, pinRow.public_key, pinRow.created_at, pinRow.mac, pinRow.epoch);
  assert.ok(!(await listTrustedBackupSignerKeys(f.env)).some((key) => key.keyId === signer.keyId),
    'replayed pin stays untrusted after unpin');
  // Explicit re-pin is the admin path back.
  await addTrustedBackupSignerKey(f.env, signer.keyId, bytesToBase64Url(signer.publicKey));
  assert.ok((await listTrustedBackupSignerKeys(f.env)).some((key) => key.keyId === signer.keyId));

  // Retire the recovery key, then replay the active row: refused.
  const activeRow = f.sqlite.prepare('SELECT * FROM backup_public_keys').get() as any;
  await retireBackupPublicKey(f.env, f.registered.keyId, 'u1');
  f.sqlite.prepare(
    `UPDATE backup_public_keys SET status=?, updated_at=?, mac=?, epoch=? WHERE key_id=?`
  ).run(activeRow.status, activeRow.updated_at, activeRow.mac, activeRow.epoch, activeRow.key_id);
  await assert.rejects(getActiveBackupPublicKey(f.env), /not authenticated/,
    'replayed active recovery row refused after retire');
  // Admin re-register with proof of possession repairs it.
  const repaired = await registerBackupPublicKey(f.env, f.publicKeyJson, 'u1');
  assert.equal(repaired.keyId, f.registered.keyId);
  assert.equal((await getActiveBackupPublicKey(f.env))?.keyId, f.registered.keyId);

  // D1-injected signer row (attacker public key, garbage envelope)
  // must not be laundered into a pin by reset pinPrevious.
  const attacker = await generateBackupSignerKey();
  f.sqlite.prepare(
    'UPDATE backup_signer_key SET key_id = ?, public_key = ?, private_key = ?'
  ).run(attacker.keyId, bytesToBase64Url(attacker.publicKey), 'aesgcm:v2:AAAA.BBBB');
  const reset2 = await resetBackupSignerKey(f.env, 'u1', { pinPreviousSigner: true });
  assert.equal(reset2.previousKeyId, null, 'injected previous signer is not presented');
  assert.equal(reset2.pinnedPreviousSigner, false, 'injected signer is not pinned');
  assert.ok(!(await listTrustedBackupSignerKeys(f.env)).some((key) => key.keyId === attacker.keyId));
  assert.equal((await ensureBackupSignerKey(f.env)).keyId, reset2.keyId);
});
