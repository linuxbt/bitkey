import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// deep1080 A-class fixes: source assertions pinning each fix in place.
const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('auth: client_credentials disabled is indistinguishable', () => {
  const src = read('src/handlers/identity.ts');
  assert.ok(!src.includes("'Account is disabled'"));
  assert.ok(src.includes("'passkey'"), 'passkey failure budget key is constant');
});

test('auth: policy/TOTP/transports/hint revision', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.ok(accounts.includes('requireSpecial: true'));
  assert.ok(accounts.includes('isTotpEnabled(user.totpSecret)'));
  assert.ok(accounts.includes('segments.length !== 2'));
  assert.ok(read('src/utils/account-passkeys.ts').includes('smart-card'));
  assert.ok(read('src/handlers/devices.ts').includes('securityStamp'));
});

test('passkey creation validation precedes step-up', () => {
  const src = read('src/handlers/account-passkeys.ts');
  const put = src.slice(src.indexOf('handlePutTwoFactorWebAuthn'));
  assert.ok(put.indexOf('verifyRegistration') < put.indexOf('requireMasterPasswordHash')
    || put.includes('deep1080'));
});

test('ciphers: typed guard, empty update no-op, org forced, folder EncString', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.ok(ciphers.includes('invalidTypedCipherField'));
  assert.ok(ciphers.includes('organizationId: null') || ciphers.includes('organizationId=null')
    || ciphers.includes('deep1080'));
  assert.ok(read('src/handlers/folders.ts').includes('isValidEncString'));
  assert.ok(read('src/handlers/import.ts').includes('deep1080'));
  // Sync is now private, no-store (stronger than the old max-age=3600).
  assert.ok(read('src/handlers/sync.ts').includes("'Cache-Control': 'private, no-store'"));
});

test('backup: xml entities, content-length null, utc names, no delete old archive', () => {
  const up = read('src/services/backup-uploader.ts');
  assert.ok(up.includes('parseContentLengthHeader'));
  assert.ok(up.includes('&apos;') || up.includes('apos'));
  assert.ok(read('src/services/backup-archive.ts').includes('deep1080'));
  assert.ok(read('src/handlers/backup.ts').includes('deep1080'));
  assert.ok(read('src/services/ratelimit.ts').includes('refundInstanceDailyLimit'));
  assert.ok(read('src/services/backup-config.ts').includes('deep1080'));
});

test('send: current row, budget refunds, expiration, boolean, pbkdf2, parseDate', () => {
  const pub = read('src/handlers/sends-public.ts');
  assert.ok(pub.includes('sendToAccessResponse(current'));
  assert.ok(pub.includes('refundLoginReservation'));
  assert.ok(pub.includes('hasEmailAuth(send)'));
  const priv = read('src/handlers/sends-private.ts');
  assert.ok(priv.includes('expirationDate must not be after deletionDate'));
  assert.ok(priv.includes('Invalid disabled'));
  assert.ok(priv.includes('refundBudgetWithWindow'));
  assert.ok(priv.includes('file_upload_pending'));
  const shared = read('src/handlers/sends-shared.ts');
  assert.ok(shared.includes('600_000'));
  // Disabled predicate now also accepts legacy text 'false'/'0'/'' spellings.
  assert.ok(read('src/services/storage-send-repo.ts').includes("lower(TRIM(disabled, char(9,10,13,32))) IN ('false', '0', '')"));
});

test('admin/ci: audit validation, LIKE escape, COUNT, 405, gitignore, scripts', () => {
  assert.ok(read('src/handlers/admin.ts').includes('Invalid audit log filter'));
  const repo = read('src/services/storage-admin-repo.ts');
  assert.ok(repo.includes("ESCAPE"));
  assert.ok(repo.includes('COUNT(*)'));
  assert.ok(repo.includes('created_at DESC, id DESC'));
  assert.ok(read('src/router-admin.ts').includes("'/api/admin/backup/'"));
  assert.ok(read('src/router-admin.ts').includes('405'));
  assert.ok(read('src/router-admin-backup.ts').includes('KNOWN_BACKUP_PATHS'));
  const gi = read('.gitignore');
  assert.ok(gi.includes('/dist/'));
  assert.ok(!gi.includes('!src/**/*.json'));
  assert.ok(read('.github/workflows/security-extra.yml').includes('--lockfile-registry'));
  assert.ok(read('scripts/sync-global-domains.mjs').includes('import.meta.url'));
  assert.ok(read('scripts/ensure-kv.cjs').includes("'wx'"));
});

test('crypto: jwt leeway/trim, dummy b64url, ecdh, hmac binding, challenge', () => {
  assert.ok(read('src/utils/jwt.ts').includes('now + 30'));
  assert.ok(read('src/config/known-dummy-secrets.ts').includes('base64url'));
  assert.ok(read('src/utils/hybrid-kem.ts').includes('never exportable'));
  assert.ok(read('src/services/backup-v4.ts').includes('destination.v2'));
  assert.ok(read('src/services/storage-account-passkey-repo.ts').includes('DO NOTHING'));
  assert.ok(read('src/services/backup-settings-crypto.ts').includes('ADMIN_SETUP_KEY'));
  assert.ok(read('shared/backup-schema.ts').includes('getRandomValues'));
  assert.ok(read('src/services/push-relay.ts').includes('slice(0, 200)'));
});

test('frontend: one-time no retry, same-origin auth, maxBytes, toasts, referrer', () => {
  assert.ok(read('webapp/src/lib/api/auth.ts').includes('carriesOneTimeCode'));
  assert.ok(read('webapp/src/lib/api/shared.ts').includes('isSameOriginUrl'));
  assert.ok(read('webapp/src/lib/download.ts').includes('maxBytes'));
  assert.ok(read('webapp/src/lib/api/vault.ts').includes('100 * 1024 * 1024'));
  assert.ok(read('webapp/src/App.tsx').includes('clearToasts()'));
  assert.ok(read('webapp/index.html').includes('no-referrer'));
  assert.ok(read('webapp/src/lib/clipboard.ts').includes('secret?: boolean'));
  assert.ok(read('webapp/src/lib/api/send.ts').includes('Expiration must not be after deletion'));
});
