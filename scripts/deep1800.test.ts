import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isSendOwnerActive } from '../src/handlers/sends-shared';
import { assertManifestShape } from '../src/services/backup-archive';
import { canonicalWebsiteIconContentType } from '../src/utils/content-type';
import { handleCors } from '../src/utils/response';
import { isTotpSecretStrongEnough } from '../src/utils/totp';
import { webVaultNotFoundResponse } from '../src/web-vault-visibility';
import type { Env } from '../src/types';

// deep1800 low-regression fixes: functional checks where cheap,
// source assertions pinning the rest in place.
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('1/24 banned owner Sends inaccessible; vanished file row not ready', async () => {
  const envWithStatus = (status: string | null) => ({
    DB: {
      prepare: () => ({
        bind: () => ({ first: async () => (status === null ? null : { status }) }),
      }),
    },
  }) as unknown as Env;
  assert.equal(await isSendOwnerActive(envWithStatus('active'), { userId: 'u1' }), true);
  assert.equal(await isSendOwnerActive(envWithStatus('banned'), { userId: 'u1' }), false);
  assert.equal(await isSendOwnerActive(envWithStatus(null), { userId: 'u1' }), false);
  const pub = read('src/handlers/sends-public.ts');
  // Every public entry point checks the owner: access, file, V2,
  // file V2, download, OAuth token issue.
  assert.equal(pub.split('isSendOwnerActive(env, send)').length - 1, 6);
  assert.ok(pub.includes('if (!row) return false;'));
});

test('4 OAuth send_access fails closed on unknown authType / missing hash', () => {
  const pub = read('src/handlers/sends-public.ts');
  const issue = pub.slice(pub.indexOf('issueSendAccessToken'));
  assert.ok(issue.includes('send.authType !== SendAuthType.None'));
  assert.ok(issue.includes('send.authType === SendAuthType.Password && !send.passwordHash'));
});

test('2 admin auto-promote only active users, audited', () => {
  const schema = read('src/services/storage-schema.ts');
  assert.ok(schema.includes("WHERE status = 'active' ORDER BY created_at ASC"));
  assert.ok(schema.includes('system.admin.auto_promote'));
});

test('3/11 backup DO heartbeat race + actor recheck', () => {
  const runner = read('src/durable/backup-transfer-runner.ts');
  assert.ok(runner.includes('touchInFlight'));
  assert.ok(runner.includes('await this.touchInFlight.promise.catch'));
  assert.equal(runner.split("actor.role !== 'admin' || actor.status !== 'active'").length - 1, 4); // +slh-dual reset endpoint
});

test('5 claimed attachment reclaim skips on blob error', () => {
  const att = read('src/handlers/attachments.ts');
  const reclaim = att.slice(att.indexOf('reclaimExpiredPendingAttachments'));
  assert.ok(!reclaim.slice(0, 2000).includes('getBlobObject(env, key).catch(() => null)'));
  assert.ok(reclaim.includes('a blob-store ERROR is not a missing blob'));
});

test('6 connector asset paths served despite backend-path exclusion', () => {
  assert.ok(read('src/web-vault-visibility.ts').includes('WEBAUTHN_CONNECTOR_ASSET_PATHS'));
  assert.ok(read('src/index.ts').includes('!WEBAUTHN_CONNECTOR_ASSET_PATHS.has(url.pathname)'));
});

test('7 legacy email-slot anchor pin migrates by profileId', () => {
  const auth = read('webapp/src/lib/api/auth.ts');
  assert.ok(auth.includes('migrate a pin written by an older build'));
  assert.ok(auth.includes('pin.profileId !== profileId'));
});

test('8 root restore dumps ignored and validator-synced', () => {
  for (const p of ['db.json', 'data.json', 'attachments/blob.bin']) {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', p], {
      cwd: new URL('..', import.meta.url),
    });
  }
  const validator = read('scripts/validate-supply-chain.mjs');
  assert.ok(validator.includes("'attachments/blob.bin'"));
});

test('9 icons only on exact DISABLE_ICON_DOWNLOAD=0', () => {
  const router = read('src/router-public.ts');
  assert.ok(router.includes("String(env.DISABLE_ICON_DOWNLOAD || '').trim() === '0'"));
  assert.ok(!router.includes('parseEnvBoolean(env.DISABLE_ICON_DOWNLOAD)'));
});

test('10 audit provider normalized; 23 banned-device audit action', () => {
  const identity = read('src/handlers/identity.ts');
  assert.ok(identity.includes("'unsupported'"));
  assert.ok(identity.includes('auth.login.failed.bad_two_factor:${user.id}:${auditProvider}'));
  assert.ok(identity.includes("'auth.login.failed.device_banned'"));
});

test('12/13 audit prune re-read; backup runtime future clamp', () => {
  assert.ok(read('src/services/audit-events.ts')
    .includes('const guard = { key: AUDIT_LOG_SETTINGS_KEY, value: current.raw };')); // prune batches guarded on re-read raw
  assert.ok(read('src/services/backup-config.ts').includes('nowMs + 5 * 60 * 1000'));
});

test('14 restore confirmation delete must change exactly one row', () => {
  const backup = read('src/handlers/backup.ts');
  assert.ok(backup.includes('Number(result.meta?.changes ?? 0) === 1'));
  assert.ok(backup.includes('if (!await clearRemoteRestoreConfirmation(env, raw))'));
});

test('15 dot-segment remote entries skipped per item', () => {
  const uploader = read('src/services/backup-uploader.ts');
  assert.ok(uploader.includes('function hasDotSegment'));
  assert.equal(uploader.split('hasDotSegment(').length - 1, 4);
});

test('16 manifest duplicate keys compared after JSON decoding', () => {
  const manifest = new TextEncoder().encode('{"exportedAt":"a","\\u0065xportedAt":"b"}');
  assert.throws(
    () => assertManifestShape(manifest, JSON.parse(new TextDecoder().decode(manifest))),
    /duplicate keys/
  );
  assert.ok(read('scripts/bitkey-recovery.ts').includes('JSON.parse(text.slice(stringStart, i + 1))'));
});

test('17 hidden/preflight HSTS; CORS Vary on rejected origin', () => {
  const hidden = webVaultNotFoundResponse(new Request('https://vault.example/'));
  assert.equal(hidden.headers.get('Strict-Transport-Security'), 'max-age=31536000');
  const preflight = handleCors(new Request('https://vault.example/api/x', {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil.example' },
  }), {} as Env);
  assert.equal(preflight.headers.get('Strict-Transport-Security'), 'max-age=31536000');
  assert.equal(preflight.headers.get('Vary'), 'Origin, Access-Control-Request-Headers');
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), null);
});

test('18 icon content type canonicalized to the whitelist', () => {
  assert.equal(canonicalWebsiteIconContentType('image/png; charset=binary'), 'image/png');
  assert.equal(canonicalWebsiteIconContentType('IMAGE/JPEG'), 'image/jpeg');
  assert.equal(canonicalWebsiteIconContentType('text/html'), null);
  assert.equal(canonicalWebsiteIconContentType('image/png\r\nX-Evil: 1'), null);
});

test('19 malformed Send link decodes safely to NotFound', () => {
  const app = read('webapp/src/App.tsx');
  assert.ok(app.includes('function safeDecodeURIComponent'));
  assert.ok(!app.includes('decodeURIComponent(publicSendMatch'));
});

test('20 recovery code recorded only after saveUser', () => {
  const passkeys = read('src/handlers/account-passkeys.ts');
  const save = passkeys.indexOf('await storage.saveUser(freshUser);');
  const record = passkeys.indexOf('recordMintedRecoveryCode(stepUpResult.newRecoveryCode)');
  assert.ok(save > 0 && record > save);
});

test('21 otpauth digits/period other than 6/30 refused at enrollment', () => {
  const secret = ['JBSWY3DPEHPK3PXP', 'GEZDGNBVGY3TQOJQ'].join(''); // non-periodic (repeat is low-entropy now)
  assert.equal(isTotpSecretStrongEnough(secret), true);
  assert.equal(isTotpSecretStrongEnough(`otpauth://totp/x?secret=${secret}&digits=6&period=30`), true);
  assert.equal(isTotpSecretStrongEnough(`otpauth://totp/x?secret=${secret}&digits=8`), false);
  assert.equal(isTotpSecretStrongEnough(`otpauth://totp/x?secret=${secret}&period=60`), false);
});

test('22/23 yubikey nfc strict; passkey order tiebreak; legacy totp no-op', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.ok(!accounts.includes('user.yubikeyNfc = !!(body.nfc'));
  assert.ok(accounts.includes('disabling TOTP that was never enrolled is a no-op'));
  assert.equal(
    read('src/services/storage-account-passkey-repo.ts').split('ORDER BY created_at ASC, id ASC').length - 1,
    2
  );
});

test('25 quota reconcile clamps negative/non-numeric sizes', () => {
  const quota = read('src/services/storage-quota.ts');
  assert.ok(quota.includes("typeof(size) IN ('integer', 'real')"));
  assert.ok(quota.includes("typeof(json_extract(data, '$.size'))"));
});

test('26/27 docs use npx --no-install; ensure-kv replaces empty id', () => {
  for (const doc of ['README.md', 'README_ZH.md', 'CONTRIBUTING.md']) {
    assert.ok(!/(^|\s)npx (wrangler|tsx|tsc)\b/.test(read(doc)), doc);
  }
  assert.ok(read('scripts/ensure-kv.cjs').includes('emptyIdLine'));
});
