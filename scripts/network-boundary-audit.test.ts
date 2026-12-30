import assert from 'node:assert/strict';
import test from 'node:test';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { downloadRemoteBackupFile, listRemoteBackupEntries, setBackupDnsResolverForTests } from '../src/services/backup-uploader';
import { normalizeBackupEndpointUrl, normalizeBackupSettingsInput, redactBackupSettingsSecrets } from '../src/services/backup-config';
import { handleBootstrapTwoFactorYubiKeyConfig, handlePutTwoFactorYubiKey } from '../src/handlers/accounts';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { handlePublicRoute } from '../src/router-public';
import {
  createAttachmentUploadToken,
  createFileDownloadToken,
  createSendFileDownloadToken,
  createSendFileUploadToken,
} from '../src/utils/jwt';
import type { Env, User } from '../src/types';

const allowedHosts = 'backup.example.test, S3.EXAMPLE.TEST';
const dnsResolver = async (hostname: string) => [{ address: '8.8.8.8', family: 4 }];

test('remote backups require an explicit exact host both on save and on transfer', async ctx => {
  setBackupDnsResolverForTests(dnsResolver);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const outbound = ctx.mock.method(globalThis, 'fetch', async () => new Response('backup'));
  const record = createBackupDestinationRecord('webdav', 0);
  const config = { baseUrl: 'https://backup.example.test', username: 'user', ['password']: 'test', remotePath: '' };
  record.destination = config;
  const input = { destinations: [record] };
  for (const hosts of [undefined, '', 'example.test', '*.example.test', 'other.example.test']) {
    assert.throws(() => normalizeBackupSettingsInput(input, { destinations: [] }, hosts), /BACKUP_ALLOWED_HOSTS/);
    await assert.rejects(downloadRemoteBackupFile(record, 'backup.zip', hosts), /BACKUP_ALLOWED_HOSTS/);
  }
  for (const host of ['backup.example.test:8443', '127.0.0.1', '[::1]', '169.254.169.254', '192.168.1.1', '10.0.0.1']) {
    config.baseUrl = `https://${host}`;
    await assert.rejects(downloadRemoteBackupFile(record, 'backup.zip', `${allowedHosts},${host}`));
  }
  assert.equal(outbound.mock.callCount(), 0);
  config.baseUrl = 'https://backup.example.test:443';
  assert.equal(normalizeBackupSettingsInput(input, { destinations: [] }, allowedHosts).destinations.length, 1);
});

test('virtual-hosted S3 requires the final bucket hostname', async ctx => {
  setBackupDnsResolverForTests(dnsResolver);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const record = createBackupDestinationRecord('s3', 0);
  Object.assign(record.destination, { endpoint: 'https://s3.example.test', bucket: 'vault', addressingStyle: 'virtual-hosted-style',
    accessKeyId: 'test', ['secretAccessKey']: 'test' });
  const outbound = ctx.mock.method(globalThis, 'fetch', async () => new Response('backup'));
  await assert.rejects(downloadRemoteBackupFile(record, 'backup.zip', allowedHosts), /BACKUP_ALLOWED_HOSTS/);
  assert.equal(outbound.mock.callCount(), 0);
  await downloadRemoteBackupFile(record, 'backup.zip', 'vault.s3.example.test');
  assert.equal(String(outbound.mock.calls[0].arguments[0]), 'https://vault.s3.example.test/backup.zip');
});

test('masked credentials cannot move between approved backup hosts', () => {
  const hosts = 'one.example.test,two.example.test';
  for (const type of ['webdav', 's3'] as const) {
    const record = createBackupDestinationRecord(type, 0);
    if (type === 'webdav') {
      Object.assign(record.destination, { baseUrl: 'https://one.example.test', ['password']: 'fixture' });
    } else {
      Object.assign(record.destination, { endpoint: 'https://example.test', bucket: 'one',
        addressingStyle: 'virtual-hosted-style', ['secretAccessKey']: 'fixture' });
    }
    const previous = { destinations: [record] };
    const input = redactBackupSettingsSecrets(previous);
    const config = input.destinations[0].destination;
    assert.deepEqual(normalizeBackupSettingsInput(input, previous, hosts).destinations[0].destination, record.destination);
    if ('bucket' in config) config.bucket = 'two';
    else config.baseUrl = 'https://two.example.test';
    assert.throws(() => normalizeBackupSettingsInput(input, previous, hosts), /re-enter/i);
    if ('bucket' in config) Object.assign(config, { ['secretAccessKey']: 'replacement' });
    else Object.assign(config, { ['password']: 'replacement' });
    assert.equal(normalizeBackupSettingsInput(input, previous, hosts).destinations.length, 1);
  }
});

test('backup transfers reject redirects for WebDAV and S3 but accept direct HTTPS downloads', async ctx => {
  setBackupDnsResolverForTests(dnsResolver);
  ctx.after(() => setBackupDnsResolverForTests(null));
  let redirect = true;
  const calls: RequestInit[] = [];
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    calls.push(init);
    return redirect ? new Response(null, { status: 302, headers: { Location: 'http://127.0.0.1/secret' } }) : new Response('backup');
  });
  for (const type of ['webdav', 's3'] as const) {
    const destination = createBackupDestinationRecord(type, 0);
    destination.destination = type === 'webdav'
      ? { baseUrl: 'https://backup.example.test', username: 'user', password: 'secret', remotePath: '' }
      : { endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path', region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: '' };
    redirect = true;
    await assert.rejects(downloadRemoteBackupFile(destination, 'backup.zip', allowedHosts), /redirected/);
    redirect = false;
    assert.equal(new TextDecoder().decode((await downloadRemoteBackupFile(destination, 'backup.zip', allowedHosts)).bytes), 'backup');
  }
  assert.equal(calls.length, 4);
  assert.ok(calls.every(call => call.redirect === 'manual'));
});

test('backup endpoints reject HTTP and private destinations', () => {
  for (const url of ['http://example.com', 'https://127.0.0.1', 'https://[::1]', 'https://169.254.169.254']) {
    assert.throws(() => normalizeBackupEndpointUrl(url, 'Backup'));
  }
  assert.equal(normalizeBackupEndpointUrl('https://backup.example.com/', 'Backup'), 'https://backup.example.com');
});

test('an allowlisted hostname resolving to non-public addresses is rejected', async () => {
  const record = createBackupDestinationRecord('webdav', 0);
  record.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'secret', remotePath: '' };
  const outbound = { count: 0 };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => { outbound.count++; return new Response('backup'); }) as typeof fetch;
  try {
    const blocked = [
      '127.0.0.1', '10.0.0.1', '169.254.169.254', '192.88.99.1',
      '::1', '::', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe',
      'fc00::1', 'fe80::1', 'ff02::1', '2001:db8::1', '64:ff9b::7f00:1',
    ];
    for (const address of blocked) {
      setBackupDnsResolverForTests(async () => [{ address, family: address.includes(':') ? 6 : 4 }]);
      await assert.rejects(
        downloadRemoteBackupFile(record, 'backup.zip', 'backup.example.test'),
        /disallowed address/,
        address
      );
    }
    for (const address of ['8.8.8.8', '2606:4700:4700::1111', '::ffff:8.8.8.8']) {
      setBackupDnsResolverForTests(async () => [{ address, family: address.includes(':') ? 6 : 4 }]);
      await downloadRemoteBackupFile(record, 'backup.zip', 'backup.example.test');
    }
    assert.equal(outbound.count, 3);
  } finally {
    setBackupDnsResolverForTests(null);
    globalThis.fetch = originalFetch;
  }
});

test('S3 listing rejects repeated continuation tokens instead of looping forever', async ctx => {
  setBackupDnsResolverForTests(dnsResolver);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const destination = createBackupDestinationRecord('s3', 0);
  destination.destination = { endpoint: 'https://s3.example.test', bucket: 'backup', addressingStyle: 'path', region: 'auto', accessKeyId: 'key', secretAccessKey: 'secret', rootPath: '' };
  const outbound = ctx.mock.method(globalThis, 'fetch', async () => new Response('<ListBucketResult><NextContinuationToken>repeat</NextContinuationToken></ListBucketResult>'));
  await assert.rejects(listRemoteBackupEntries(destination, '', allowedHosts), /pagination limit/);
  assert.equal(outbound.mock.callCount(), 2);
});

test('remote responses are bounded by actual bytes even when Content-Length is missing or false', async ctx => {
  setBackupDnsResolverForTests(dnsResolver);
  ctx.after(() => setBackupDnsResolverForTests(null));
  const destination = createBackupDestinationRecord('webdav', 0);
  destination.destination = { baseUrl: 'https://backup.example.test', username: 'user', password: 'secret', remotePath: '' };
  let declaredSize = '200000000';
  ctx.mock.method(globalThis, 'fetch', async () => new Response('backup', { headers: { 'Content-Length': declaredSize } }));
  await assert.rejects(downloadRemoteBackupFile(destination, 'backup.zip', allowedHosts), /size limit/);
  declaredSize = '1';
  ctx.mock.method(globalThis, 'fetch', async () => new Response(new ReadableStream({ start(controller) {
    controller.enqueue(new Uint8Array(4 * 1024 * 1024 + 1)); controller.close();
  } }), { headers: { 'Content-Length': declaredSize } }));
  await assert.rejects(listRemoteBackupEntries(destination, '', allowedHosts), /size limit/);
});

test('icon proxy rejects private hosts and never follows upstream redirects', async ctx => {
  const calls: RequestInit[] = [];
  let redirect = true;
  ctx.mock.method(globalThis, 'fetch', async (_input: unknown, init: RequestInit) => {
    calls.push(init);
    return redirect ? new Response(null, { status: 302, headers: { Location: 'https://127.0.0.1/private' } })
      : new Response(new Uint8Array([137, 80, 78, 71]), { headers: { 'Content-Type': 'image/png' } });
  });
  const icon = async (host: string) => {
    const request = new Request(`https://vault.test/icons/${encodeURIComponent(host)}/icon.png?fallback=404`);
    return handlePublicRoute(request, {} as Env, new URL(request.url).pathname, 'GET', async () => null);
  };
  const iconEnv = { DISABLE_ICON_DOWNLOAD: '0' } as Env;
  for (const host of ['127.0.0.1', '169.254.169.254', 'localhost', 'internal.local']) await icon(host);
  assert.equal(calls.length, 0);
  const rejected = await handlePublicRoute(
    new Request('https://vault.test/icons/example.com/icon.png?fallback=404'),
    iconEnv,
    '/icons/example.com/icon.png',
    'GET',
    async () => null
  );
  assert.equal(rejected?.status, 404);
  assert.ok(calls.length > 0);
  assert.ok(calls.every(call => call.redirect === 'manual'));
  redirect = false;
  assert.equal((await handlePublicRoute(
    new Request('https://vault.test/icons/example.com/icon.png'),
    iconEnv,
    '/icons/example.com/icon.png',
    'GET',
    async () => null
  ))?.headers.get('Content-Type'), 'image/png');
  const disabledRequest = new Request('https://vault.test/icons/example.com/icon.png');
  const previousCalls = calls.length;
  assert.equal((await handlePublicRoute(disabledRequest, { DISABLE_ICON_DOWNLOAD: '1' } as Env, '/icons/example.com/icon.png', 'GET', async () => null))?.status, 200);
  assert.equal(calls.length, previousCalls);
});

test('ordinary users cannot bootstrap global Yubico credentials before request parsing or external calls', async ctx => {
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({ role: 'user', status: 'active' }) as User);
  const outbound = ctx.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected request'); });
  const response = await handleBootstrapTwoFactorYubiKeyConfig(new Request('https://vault.test/api/two-factor/yubikey/bootstrap', { method: 'POST', body: 'invalid' }), {} as Env, 'user');
  assert.equal(response.status, 403);
  assert.equal(outbound.mock.callCount(), 0);
});

test('YubiKey setup requires possession of a new key while allowing existing public IDs', async ctx => {
  const user = { id: 'owner', email: 'owner@example.test', role: 'user', status: 'active', yubikeyKey1: 'cccccccccccc', totpRecoveryCode: 'recovery' } as User;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  const save = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 0);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  const env = { DB: { prepare: () => ({ bind: () => ({ all: async () => ({ results: [] }) }) }) } } as unknown as Env;
  const submit = (key1: string, recoveryCode = 'recovery', extra: Record<string, unknown> = {}) => handlePutTwoFactorYubiKey(new Request('https://vault.test/api/two-factor/yubikey', {
    method: 'PUT', body: JSON.stringify({ masterPasswordHash: 'proof', key1, recoveryCode, ...extra }),
  }), env, user.id);
  // A new public ID without a full OTP is rejected before step-up, so
  // the one-time recovery code is not burned and nothing is enrolled.
  const rejected = await submit('dddddddddddd');
  assert.equal(rejected.status, 400);
  assert.equal(save.mock.callCount(), 0);
  assert.equal(user.yubikeyKey1, 'cccccccccccc');
  assert.equal(rejected.headers.get('X-NodeWarden-New-Recovery-Code'), null);
  assert.equal(user.totpRecoveryCode, 'recovery');
  // Resubmitting the identical key slots + NFC flag is a no-op: no
  // step-up, no save, no rotation.
  const noop = await submit(user.yubikeyKey1!);
  assert.equal(noop.status, 200);
  assert.equal(save.mock.callCount(), 0);
  assert.equal(user.totpRecoveryCode, 'recovery');
  // A real change (NFC on) with the still-valid code takes step-up:
  // rotation save + enrollment save, replacement surfaced.
  const accepted = await submit(user.yubikeyKey1!, 'recovery', { nfc: true });
  assert.equal(accepted.status, 200);
  assert.equal(save.mock.callCount(), 2);
  const rotated = accepted.headers.get('X-NodeWarden-New-Recovery-Code');
  assert.ok(rotated && rotated !== 'recovery');
  assert.equal(user.totpRecoveryCode, rotated);
  assert.equal(user.yubikeyNfc, true);
  // The consumed code cannot be replayed for the next change.
  assert.equal((await submit(user.yubikeyKey1!, 'recovery', { nfc: false })).status, 400);
  assert.equal(save.mock.callCount(), 2);
});

test('an administrator with fresh proof and OTP can configure global Yubico credentials', async ctx => {
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => ({ id: 'admin', email: 'admin@example.test', role: 'admin', status: 'active' }) as User);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  // No factor enrolled, so step-up passes once the passkey count is known.
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', async () => 0);
  // Credential replacement revokes sessions like the manual-config path.
  const saveUser = ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
  const deleteRefresh = ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 1);
  ctx.mock.method(StorageService.prototype, 'deleteTrustedTwoFactorTokensByUserId', async () => 1);
  const outbound = ctx.mock.method(globalThis, 'fetch', async () => new Response('Client ID:</th><td><b>123</b> Secret key:</th><td><code>issued-key</code>'));
  let writes = 0;
  const db = { prepare: () => ({ bind: () => ({ all: async () => ({ results: [] }) }) }), batch: async (rows: unknown[]) => { writes += rows.length; } };
  const response = await handleBootstrapTwoFactorYubiKeyConfig(new Request('https://vault.test/api/two-factor/yubikey/bootstrap', {
    method: 'POST', body: JSON.stringify({ masterPasswordHash: 'proof', otp: 'c'.repeat(44) }),
   }), {
    DB: db,
    JWT_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    ACCOUNT_ENCRYPTION_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64'),
  } as unknown as Env, 'admin');
  assert.equal(response.status, 200);
  assert.equal(outbound.mock.callCount(), 1);
  assert.equal(writes, 2);
  assert.equal(saveUser.mock.callCount(), 1, 'stamp rotation saved');
  assert.ok((saveUser.mock.calls[0].arguments[0] as User).securityStamp, 'new stamp minted');
  assert.equal(deleteRefresh.mock.callCount(), 1, 'old refresh tokens revoked');
});

test('token and signed upload/download routes enforce public budgets before handlers', async () => {
  // Signed routes precheck the token signature before deducting the
  // public bucket (forged tokens must not burn it), so reaching the
  // budget requires a genuinely signed token for the exact ids.
  const secret = crypto.randomUUID() + crypto.randomUUID();
  const env = { JWT_SECRET: secret } as Env;
  const paths = [
    ['POST', '/identity/connect/token'],
    ['GET', `/api/attachments/a/b?token=${await createFileDownloadToken('a', 'b', secret, 'stamp')}`],
    ['PUT', `/api/ciphers/a/attachment/b?token=${await createAttachmentUploadToken('u', 'a', 'b', secret, 'stamp')}`],
    ['POST', `/api/sends/a/file/b?token=${await createSendFileUploadToken('u', 'a', 'b', secret, 'stamp')}`],
    ['GET', `/api/sends/a/b?token=${await createSendFileDownloadToken('a', 'b', secret)}`],
  ];
  for (const [method, path] of paths) {
    const request = new Request('https://vault.test' + path, { method });
    let calls = 0;
    const response = await handlePublicRoute(request, env, new URL(request.url).pathname, method, async () => { calls++; return new Response(null, { status: 429 }); });
    assert.equal(response?.status, 429, path);
    assert.equal(calls, 1, path);
  }
  // Forged/missing tokens are refused before any budget deduction.
  for (const [method, path] of [
    ['GET', '/api/attachments/a/b'],
    ['GET', '/api/attachments/a/b?token=forged'],
    ['PUT', '/api/ciphers/a/attachment/b?token=forged'],
    ['POST', '/api/sends/a/file/b?token=forged'],
    ['GET', '/api/sends/a/b?token=forged'],
  ]) {
    const request = new Request('https://vault.test' + path, { method });
    let calls = 0;
    const response = await handlePublicRoute(request, env, new URL(request.url).pathname, method, async () => { calls++; return new Response(null, { status: 429 }); });
    assert.equal(response?.status, 401, path);
    assert.equal(calls, 0, path);
  }
});
