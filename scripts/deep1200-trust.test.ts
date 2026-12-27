import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { LIMITS } from '../src/config/limits';
import { generateBackupSignerKey } from '../src/crypto/backup-signing';
import { validateRecoveryPassphrase } from '../src/crypto/backup-v4/passphrase-policy';
import { decrypt as xaesDecrypt, encrypt as xaesEncrypt, generateXaesKey } from '../src/crypto/backup-v4/xaes';
import { bytesToBase64Url } from '../src/crypto/backup-v4/base64';
import { handleUpdateDeviceToken } from '../src/handlers/devices';
import {
  migrateAccountCredentials,
  openAccountSecret,
  sealAccountSecret,
} from '../src/services/account-secret-crypto';
import {
  addTrustedBackupSignerKey,
  listTrustedBackupSignerKeys,
  removeTrustedBackupSignerKey,
} from '../src/services/backup-v4';
import { enforceInstanceDailyLimit, refundInstanceDailyLimit } from '../src/services/ratelimit';
import { ensureAccountPasskeySchema } from '../src/services/storage-account-passkey-repo';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { accountPasskeyPrfStatus } from '../src/utils/account-passkeys';
import type { Env } from '../src/types';

// deep1200 A-class (trust anchor / crypto / quota group).

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

function database(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const stmt: any = {
        bind(...args: any[]) { values = args; return stmt; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
        async all() { return { results: sqlite.prepare(sql).all(...values) }; },
        async run() {
          if (/RETURNING/i.test(sql)) {
            const rows = sqlite.prepare(sql).all(...values);
            return { results: rows, meta: { changes: rows.length } };
          }
          return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
        },
        _exec: () => stmt.run(),
      };
      return stmt;
    },
    async batch(stmts: any[]) {
      const out = [];
      for (const stmt of stmts) out.push(await stmt._exec());
      return out;
    },
  };
  return { sqlite, db };
}

test('trust anchor state write is CAS-guarded on epoch', async (ctx) => {
  const src = read('src/services/backup-v4.ts');
  assert.ok(src.includes('.epoch < excluded.epoch'), 'stale epoch cannot overwrite state');
  assert.ok(src.includes('changed concurrently; retry'), 'CAS loser fails before touching anchor row');

  const { db } = database(ctx);
  const env = { DB: db, ACCOUNT_ENCRYPTION_KEY: ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join('') } as unknown as Env;
  const signer = await generateBackupSignerKey();
  const publicKey = bytesToBase64Url(signer.publicKey);

  await addTrustedBackupSignerKey(env, signer.keyId, publicKey);
  assert.equal((await listTrustedBackupSignerKeys(env)).length, 1);

  // Concurrent pin vs unpin: exactly the interleaving that used to
  // brick the anchor. One side may lose the CAS, but the anchor
  // must stay usable afterwards either way.
  const settled = await Promise.allSettled([
    addTrustedBackupSignerKey(env, signer.keyId, publicKey),
    removeTrustedBackupSignerKey(env, signer.keyId),
  ]);
  assert.ok(settled.some((r) => r.status === 'fulfilled'));
  await addTrustedBackupSignerKey(env, signer.keyId, publicKey);
  const pins = await listTrustedBackupSignerKeys(env);
  assert.equal(pins.length, 1);
  assert.equal(pins[0].keyId, signer.keyId);

  await removeTrustedBackupSignerKey(env, signer.keyId);
  assert.equal((await listTrustedBackupSignerKeys(env)).length, 0);
});

test('trust/PRF/pushToken length caps', async () => {
  assert.equal(LIMITS.device.maxTrustKeyLength, 8192);
  assert.equal(LIMITS.device.maxPushTokenLength, 2048);
  const devices = read('src/handlers/devices.ts');
  assert.ok(devices.includes('hasOversizedTrustKey(body)'));
  assert.ok(devices.includes('hasOversizedTrustKey(body?.currentDevice)'));
  assert.ok(read('src/handlers/identity.ts').includes('maxPushTokenLength'));
  const prf = read('src/handlers/account-passkeys.ts');
  assert.ok(prf.includes('MAX_PRF_KEY_FIELD_LENGTH'));
  // mlkemPublicKey is now exact-length/canonical-base64 pinned (2092 chars).
  assert.ok(prf.includes('mlkemPublicKey.length !== 2092'));
  assert.ok(prf.includes('mlkemEncryptedPrivateKey.length > MAX_PRF_KEY_FIELD_LENGTH'));
  assert.ok(prf.includes('encryptedDirectUserKey.length > MAX_PRF_KEY_FIELD_LENGTH'));

  // Oversized push token is refused before any DB access.
  const response = await handleUpdateDeviceToken(
    new Request('https://vault.test/api/devices/identifier/dev-1/token', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pushToken: 'x'.repeat(LIMITS.device.maxPushTokenLength + 1) }),
    }),
    {} as Env,
    'user-1',
    'dev-1'
  );
  assert.equal(response.status, 400);
});

test('legacy empty-string predicates are tightened', async (ctx) => {
  const secret = ['Wf1qcxmWemU188F71/YhS3', 'mDUt8VG8Wc06HVlasRaY0='].join('');
  assert.equal(await sealAccountSecret('', secret, 'u1', 'totp_secret'), null);
  assert.equal(await openAccountSecret('', secret, 'u1', 'totp_secret'), null);

  const { sqlite, db } = database(ctx);
  sqlite.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, totp_secret TEXT, totp_recovery_code TEXT, api_key TEXT)`);
  sqlite.exec(`INSERT INTO users VALUES ('u1', '', '', '')`);
  await migrateAccountCredentials(db, secret);
  const row = sqlite.prepare('SELECT totp_secret, totp_recovery_code, api_key FROM users').get() as any;
  assert.deepEqual([row.totp_secret, row.totp_recovery_code, row.api_key], [null, null, null]);

  // Whitespace-only PRF material does not count as enrolled.
  const credential: any = {
    supportsPrf: true,
    encryptedDirectUserKey: null,
    mlkemEncryptedUserKey: '   ',
    mlkemEncryptedPrivateKey: ' ',
  };
  assert.equal(accountPasskeyPrfStatus(credential), 1);
  assert.ok(read('src/handlers/devices.ts').includes("value.trim() !== ''"));
  assert.ok(read('src/services/storage-user-repo.ts').includes("totp_secret <> ''"));
});

test('XAES temporary key material is zeroed, round-trip intact', async () => {
  const { enc, kid, encoded } = generateXaesKey();
  assert.equal(enc.length, 32);
  assert.ok(enc.some((b) => b !== 0));
  assert.equal(kid.length, 16);
  assert.ok(encoded.length > 64);
  const aad = new TextEncoder().encode('aad');
  const plaintext = new TextEncoder().encode('secret payload');
  const sealed = await xaesEncrypt(enc, plaintext, aad);
  const opened = await xaesDecrypt(enc, sealed, aad);
  assert.deepEqual(opened, plaintext);
  // The caller's key is still usable (not wiped by encrypt/decrypt).
  assert.ok(enc.some((b) => b !== 0));

  assert.ok(read('webapp/src/lib/crypto.ts').includes('derivedKey.fill(0)'));
  assert.ok(read('webapp/src/lib/crypto.ts').includes('random.fill(0)'));
  assert.ok(read('src/crypto/backup-v4/xaes.ts').includes('random.fill(0)'));
});

test('quota failure refunds', async (ctx) => {
  const { sqlite, db } = database(ctx);
  sqlite.exec('CREATE TABLE rate_limit_buckets(bucket_key TEXT PRIMARY KEY, count INTEGER, expires_at INTEGER, updated_at INTEGER, version INTEGER NOT NULL DEFAULT 0)');
  sqlite.exec('CREATE TABLE rate_limit_counters(name TEXT PRIMARY KEY, row_count INTEGER NOT NULL)');
  assert.equal(await enforceInstanceDailyLimit(db, 'registrations'), null);
  const used = () => Number((sqlite.prepare(
    "SELECT COALESCE(SUM(count),0) AS c FROM rate_limit_buckets WHERE bucket_key LIKE 'instance:registrations:%'"
  ).get() as any).c);
  assert.equal(used(), 1);
  await refundInstanceDailyLimit(db, 'registrations');
  assert.equal(used(), 0);

  // Failure paths refund; handler outcomes are not blanket-refunded.
  assert.ok(read('src/router.ts').includes('refundVaultWriteQuota'));
  assert.ok(read('src/handlers/accounts.ts').includes("refundInstanceDailyLimit(env.DB, 'registrations', 1, registrationReservation.bucketKey)"));
  assert.ok(read('src/handlers/attachments.ts').includes("refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey)"));
  assert.ok(read('src/handlers/sends-private.ts').includes("refundInstanceDailyLimit(env.DB, 'fileUploads', 1, uploadReservation.bucketKey)"));
  assert.ok(read('src/handlers/import.ts').includes("refundInstanceDailyLimit(env.DB, 'imports', 1, importReservation.bucketKey)"));
});

test('concurrent ALTER TABLE migration does not brick init', async (ctx) => {
  const { sqlite, db } = database(ctx);
  // Legacy shapes missing later columns on both migration paths.
  sqlite.exec('CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, master_password_hash TEXT NOT NULL, key TEXT NOT NULL, kdf_type INTEGER NOT NULL, kdf_iterations INTEGER NOT NULL, security_stamp TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)');
  sqlite.exec('CREATE TABLE webauthn_credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)');
  await Promise.all([
    ensureStorageSchema(db),
    ensureStorageSchema(db),
    ensureAccountPasskeySchema(db),
    ensureAccountPasskeySchema(db),
  ]);
  const userCols = (sqlite.prepare('PRAGMA table_info(users)').all() as any[]).map((r) => r.name);
  assert.ok(userCols.includes('totp_secret'));
  const credCols = (sqlite.prepare('PRAGMA table_info(webauthn_credentials)').all() as any[]).map((r) => r.name);
  assert.ok(credCols.includes('credential_id'));
  assert.ok(read('src/services/backup-v4.ts').includes('addColumnIfMissing'));
});

test('recovery passphrase edge whitespace rejected at creation only', () => {
  assert.equal(validateRecoveryPassphrase('Correct Horse1!Battery'), null);
  assert.match(validateRecoveryPassphrase(' Correct Horse1!Battery') || '', /whitespace/);
  assert.match(validateRecoveryPassphrase('Correct Horse1!Battery ') || '', /whitespace/);
  assert.match(validateRecoveryPassphrase('\tCorrect Horse1!Battery\n') || '', /whitespace/);
  // Internal whitespace stays allowed.
  assert.equal(validateRecoveryPassphrase('Correct  Horse1!  Battery'), null);
  // Verification path never consults the policy (existing files
  // with edge-whitespace passphrases keep working byte-for-byte).
  const priv = read('src/crypto/backup-v4/private-key-file.ts');
  assert.equal(priv.match(/validateRecoveryPassphrase\(/g)?.length, 1);
});
