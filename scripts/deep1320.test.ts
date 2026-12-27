import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cipherToResponse, normalizeCipherForStorage } from '../src/handlers/ciphers';
import { parseMaxAccessCount } from '../src/handlers/sends-shared';
import { auditRequestMetadata } from '../src/services/audit-events';
import { getAttachmentObjectKey, getSendFileObjectKey } from '../src/services/blob-store';
import { buildProfileResponse } from '../src/utils/profile-response';
import { parseCsv, parseCsvRows } from '../webapp/src/lib/import-format-shared';
import {
  normalizeBitwardenEncryptedAccountImport,
  normalizeBitwardenImport,
} from '../webapp/src/lib/import-formats-bitwarden';
import { validateRecoveryPassphrase } from '../src/crypto/backup-v4/passphrase-policy.js';
import { decodeManifest, encodeManifest } from '../src/crypto/backup-v4/container.js';
import { encryptBackup, exportPublicKey, importPublicKey } from '../src/crypto/backup-v4/index.js';
import { generateHybridKeyPair } from '../src/utils/hybrid-kem.js';
import { computeHybridKeyId } from '../src/crypto/backup-v4/mlkem.js';
// @ts-expect-error plain .mjs validator without types
import { compareWranglerConfigs } from './validate-supply-chain.mjs';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('deep1320 dec*/proof fields are stripped at any depth on storage', () => {
  const cipher: any = {
    id: 'c1', type: '1', favorite: 1, reprompt: 7,
    name: '2.abc|def|ghi', decName: 'plain',
    masterPasswordHash: 'proof',
    login: {
      username: '2.abc|def|ghi', decUsername: 'user', decPassword: 'pw',
      autofillOnPageLoad: 1, passwordRevisionDate: 'not-a-date',
      uris: [{ uri: '2.abc|def|ghi', match: '3', decUri: 'https://x' }],
    },
    fields: [{ name: '2.abc|def|ghi', value: '2.abc|def|ghi', type: '1', linkedId: 'x', decValue: 'v' }],
    passwordHistory: [{ password: '2.abc|def|ghi', lastUsedDate: 'junk', decPassword: 'old' }],
    secureNote: { type: '2' },
  };
  normalizeCipherForStorage(cipher);
  const serialized = JSON.stringify(cipher);
  assert.ok(!serialized.includes('decName'));
  assert.ok(!serialized.includes('decPassword'));
  assert.ok(!serialized.includes('masterPasswordHash'));
  assert.equal(cipher.favorite, true);
  assert.equal(cipher.reprompt, 0);
  assert.equal(cipher.type, 1);
  assert.equal(cipher.login.autofillOnPageLoad, true);
  assert.equal(cipher.login.passwordRevisionDate, null);
  assert.equal(cipher.login.uris[0].match, null); // deep3480: non-integer match nulls (strict enum)
  assert.equal(cipher.fields[0].type, 1);
  assert.equal(cipher.fields[0].linkedId, null);
  assert.equal(cipher.passwordHistory[0].lastUsedDate, null);
  // deep2040: a typed payload mismatched with the item type is nulled.
  assert.equal(cipher.secureNote, null);
});

test('deep1320 response passthrough drops aliases/attachments2/dec/proof', () => {
  const cipher: any = {
    id: 'c1', userId: 'u1', type: 1, name: null, folderId: null,
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    archivedAt: null, deletedAt: null,
    Name: 'plain', Attachments2: [{ id: 'x' }], attachments2: [{ id: 'y' }],
    Card: { number: '4111' }, decName: 'plain', totpToken: '123456',
    login: null, fields: [{ name: null, value: null, type: 1, linkedId: null, decValue: 'v' }],
  };
  const response: any = cipherToResponse(cipher, []);
  assert.equal(response.Name, undefined);
  assert.equal(response.Attachments2, undefined);
  assert.equal(response.attachments2, undefined);
  assert.equal(response.Card, undefined);
  assert.equal(response.decName, undefined);
  assert.equal(response.totpToken, undefined);
  assert.equal(response.fields[0].decValue, undefined);
});

test('deep1320 CSV quote only opens at field start', () => {
  const rows = parseCsv('name,password,extra\nsite,"a""b,c",e\nother,x"y,z\n'); // extra column: over-wide rows now throw
  assert.equal(rows[0].password, 'a"b,c');
  assert.equal(rows[1].password, 'x"y');
  const raw = parseCsvRows('a,b\n"x,y",p"q,r\n');
  assert.deepEqual(raw[1], ['x,y', 'p"q', 'r']);
});

test('deep1320 Send maxAccessCount bounds', () => {
  assert.equal(parseMaxAccessCount(0).ok, false);
  assert.equal(parseMaxAccessCount(1_000_001).ok, false);
  assert.equal(parseMaxAccessCount(5).ok, true);
  assert.equal(parseMaxAccessCount(null).ok, true);
});

test('deep1320 audit path redacts invite code', () => {
  const meta = auditRequestMetadata(new Request('https://vault.example/api/admin/invites/SECRETCODE', { method: 'DELETE' }));
  assert.equal(meta.path, '/api/admin/invites/[redacted]');
});

test('deep1320 profile twoFactorEnabled uses TOTP validity', () => {
  const user: any = {
    id: 'u1', name: null, email: 'a@example.com', masterPasswordHint: null,
    totpSecret: 'not-a-valid-secret!!', yubikeyKey1: null,
    key: null, privateKey: null, securityStamp: 's', createdAt: '2026-01-01',
    role: 'user', status: 'active',
  };
  assert.equal(buildProfileResponse(user, false).twoFactorEnabled, false);
});

test('deep1320 JSON non-object items are skipped and counted', () => {
  const plain = normalizeBitwardenImport({
    folders: [], items: [{ id: 'a', type: 1, name: 'ok' }, 'junk', 42, null],
  } as any);
  assert.equal(plain.ciphers.length, 1);
  assert.equal(plain.skippedCount, 3);

  const encrypted = normalizeBitwardenEncryptedAccountImport({
    folders: [{ id: 'f1', name: '2.abc|def|ghi' }],
    items: [
      { id: 'a', type: 1, name: '2.abc|def|ghi', folderId: 'f1' },
      'junk',
      { id: 'b', type: 1, name: '2.abc|def|ghi', folderId: 'f1' },
    ],
  } as any);
  assert.equal(encrypted.ciphers.length, 2);
  assert.deepEqual(encrypted.folderRelationships, [
    { key: 0, value: 0 },
    { key: 1, value: 0 },
  ]);
  assert.equal(encrypted.skippedCount, 1);
});

test('deep1320 recovery passphrase creation cap', () => {
  const long = `Aa1!${'x'.repeat(2000)}`;
  assert.match(validateRecoveryPassphrase(long) || '', /at most 1024/);
});

test('deep1320 manifest backupId length enforced both ways', () => {
  const manifest: any = {
    formatVersion: 4, suiteId: 's', keyId: 'a'.repeat(64),
    backupId: new Uint8Array(8), archiveManifestHash: 'b'.repeat(64),
    exportedAt: '2026-01-01T00:00:00.000Z', appVersion: '1',
    tableCounts: {}, includes: { attachments: false },
    chunks: { count: 1, size: 1024, hashes: ['c'.repeat(64)] },
  };
  assert.throws(() => encodeManifest(manifest), /backupId/);
  manifest.backupId = new Uint8Array(16);
  const encoded = encodeManifest(manifest);
  assert.equal(decodeManifest(encoded).backupId.length, 16);
  const tampered = JSON.parse(new TextDecoder().decode(encoded));
  tampered.backupId = 'abcd';
  assert.throws(
    () => decodeManifest(new TextEncoder().encode(JSON.stringify(tampered))),
    /backupId/
  );
});

test('deep1320 encryptBackup rejects empty chunk; ML-KEM probe rejects bad key', async () => {
  const pair = await generateHybridKeyPair();
  const manifest: any = {
    archiveManifestHash: 'b'.repeat(64), exportedAt: '2026-01-01T00:00:00.000Z',
    appVersion: '1', tableCounts: {}, includes: { attachments: false },
    chunks: { count: 1, size: 1024, hashes: ['c'.repeat(64)] },
  };
  await assert.rejects(
    encryptBackup({
      publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
      manifest, chunks: [new Uint8Array(0)],
    }),
    /empty/
  );
  const exported = await exportPublicKey({
    publicKey: pair.mlkemPublicKey, ecdhPublicKey: pair.ecdhPublicKey,
  });
  const record = JSON.parse(exported.json);
  const badKey = new Uint8Array(pair.mlkemPublicKey.length).fill(0xff);
  record.publicKey = Buffer.from(badKey).toString('base64url');
  record.keyId = await computeHybridKeyId(badKey, pair.ecdhPublicKey);
  await assert.rejects(importPublicKey(JSON.stringify(record)));
});

test('deep1320 blob key segments validated', () => {
  assert.equal(getAttachmentObjectKey('cipher-1', 'att-1'), 'cipher-1/att-1');
  assert.throws(() => getAttachmentObjectKey('../etc', 'att-1'));
  assert.throws(() => getSendFileObjectKey('send/1', 'file-1'));
});

test('deep1320 wrangler drift rejects inline routes and validates custom domains', () => {
  const template = read('wrangler.kv.toml');
  const inline = `${template}\nroutes = [{ pattern = "vault.example.com", custom_domain = true }]\n`;
  assert.ok(compareWranglerConfigs(template, inline).some((p: string) => p.includes('routes')));
  const good = `${template}\n[[routes]]\npattern = "vault.example.com"\ncustom_domain = true\nzone_name = "example.com"\n`;
  assert.deepEqual(compareWranglerConfigs(template, good), []);
  const badDomain = `${template}\n[[routes]]\npattern = "*.example.com"\ncustom_domain = true\n`;
  assert.ok(compareWranglerConfigs(template, badDomain).some((p: string) => p.includes('custom-domain')));
  const unknownKey = `${template}\n[build]\ncommand = "npm run build"\nwatch_dir = "src"\n`;
  assert.ok(compareWranglerConfigs(template, unknownKey).some((p: string) => p.includes('watch_dir')));
});

test('deep1320 source pins for the remaining A-class fixes', () => {
  const pins: Array<[string, string]> = [
    ['src/services/storage-account-passkey-repo.ts', 'MAX_LIVE_PASSKEY_CHALLENGES_UNAUTHENTICATED'],
    ['src/handlers/identity.ts', 'loginIpRefundStatements'],
    ['src/handlers/identity.ts', 'Invalid web origin'],
    ['src/services/auth.ts', 'inputHash.length > 1024'],
    ['src/handlers/accounts.ts', 'providerEnabled'],
    ['src/router-public.ts', "gatePublicBody('send-access', LIMITS.rateLimit.sendAccessRequestsPerMinute);\n    if (gated instanceof Response) return gated;\n    return handleAccessSendFile"],
    ['src/handlers/import.ts', 'cipherFolderMap.has(key)'],
    ['src/handlers/backup.ts', 'backup_public_key_registered'],
    ['src/handlers/backup.ts', 'admin.backup.remote.inspect'],
    ['scripts/bitkey-recovery.ts', 'COMMAND_OPTIONS'],
    ['scripts/bitkey-recovery.ts', 'must not be the recovery file itself'],
    ['webapp/src/components/backup-center/BackupRecoveryKeyPanel.tsx', 'clearSecrets'],
    ['src/handlers/admin.ts', 'cannot ban another administrator'],
    ['src/handlers/admin.ts', 'cannot delete another administrator'],
    ['src/services/storage-admin-repo.ts', 'MAX_ACTIVE_INVITES'],
    ['.github/workflows/security-extra.yml', 'GITLEAKS_ENABLE_UPLOAD_ARTIFACT: "false"'],
    ['.gitignore', '*.toml.tmp-*'],
    ['scripts/worker.cjs', "must be '1', '0' or unset"],
    ['src/utils/account-passkeys.ts', 'payload.exp - payload.iat'],
    ['webapp/src/lib/kdf.ts', 'KDF_WORKER_TIMEOUT_MS'],
    ['webapp/src/components/TotpCodesPage.tsx', 'repromptSatisfied'],
    ['webapp/src/lib/website-icon-settings.ts', 'websiteIconsEnabled = false'],
    ['src/utils/response.ts', "frame-src 'none'"],
    ['webapp/src/hooks/useVaultSendActions.ts', 'txt_export_attachment_name_decrypt_failed'],
    ['webapp/src/components/ImportPage.tsx', 'txt_import_zip_duplicate_data_json'],
  ];
  for (const [path, needle] of pins) {
    assert.ok(read(path).includes(needle), `${path} missing pin: ${needle}`);
  }
});
