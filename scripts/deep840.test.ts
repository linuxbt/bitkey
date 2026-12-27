import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { parsePagination } from '../src/utils/pagination';
import { contentDispositionAttachment } from '../src/utils/content-disposition';
import { isSendAvailable, isSendDeletionDue } from '../src/handlers/sends-shared';
import { isTotpSecretStrongEnough, TOTP_MAX_SECRET_BYTES } from '../src/utils/totp';
import { assertCborStructure } from '../shared/cbor-precheck';
import { sanitizeDownloadFileName } from '../shared/download-filename';
import { parseSealedCipherBlob } from '../shared/cipher-blob';
import type { Send } from '../src/types';

// deep840 A-class fixes. Pure logic runs for real; handler-level items
// that need a full request stack are pinned by source assertions
// (same convention as deep720).

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('M4 invalid pageSize clamps to default, never drops pagination', () => {
  for (const bad of ['abc', '0', '-5', '1.5', 'NaN']) {
    const parsed = parsePagination(new URL(`https://x.test/?pageSize=${bad}`));
    assert.ok(parsed, bad);
    assert.ok(parsed.limit > 0, bad);
  }
  assert.equal(parsePagination(new URL('https://x.test/?pageSize=10'))?.limit, 10);
  assert.equal(parsePagination(new URL('https://x.test/')), null);
});

test('M4 ORDER BY carries an id tiebreaker everywhere paginated', () => {
  for (const file of [
    'src/services/storage-cipher-repo.ts',
    'src/services/storage-folder-repo.ts',
  ]) {
    assert.match(read(file), /ORDER BY[\s\S]{0,120}id/, file);
  }
});

test('Send invalid dates fail closed', () => {
  const base = {
    maxAccessCount: null, accessCount: 0, disabled: false,
    expirationDate: null, deletionDate: new Date(Date.now() + 86400000).toISOString(),
  } as unknown as Send;
  assert.equal(isSendAvailable(base), true);
  assert.equal(isSendAvailable({ ...base, expirationDate: 'not-a-date' } as Send), false);
  assert.equal(isSendAvailable({ ...base, deletionDate: 'garbage' } as Send), false);
  assert.equal(isSendDeletionDue({ ...base, deletionDate: 'garbage' } as Send), true);
  assert.equal(isSendDeletionDue(base), false);
});

test('CBOR pre-check accepts valid, rejects deep/oversized/truncated', () => {
  assertCborStructure(new Uint8Array([0xa1, 0x01, 0x02])); // {1:2}
  assertCborStructure(new Uint8Array([0x83, 0x01, 0x02, 0x03])); // [1,2,3]
  assertCborStructure(new Uint8Array([0xc0, 0x00])); // tag(0)
  assertCborStructure(new Uint8Array([0x5f, 0x42, 0x01, 0x02, 0xff])); // indefinite bytes
  assert.throws(() => assertCborStructure(new Uint8Array([0x81, 0x81, 0x81, 0x01]), { maxDepth: 2 }));
  assert.throws(() => assertCborStructure(new Uint8Array([0x01, 0x02]))); // trailing
  assert.throws(() => assertCborStructure(new Uint8Array([0x82, 0x01]))); // truncated
  assert.throws(() => assertCborStructure(new Uint8Array([0x5a, 0xff, 0xff, 0xff, 0xff]))); // huge declared
  assert.throws(() => assertCborStructure(new Uint8Array(100), { maxBytes: 10 }));
  assert.throws(() => assertCborStructure(new Uint8Array([0xff]))); // stray break
});

test('download filename sanitizer: bidi, reserved, trailing dots', () => {
  assert.equal(sanitizeDownloadFileName('report\u202Efdp.exe'), 'reportfdp.exe');
  assert.equal(sanitizeDownloadFileName('CON.txt'), '_CON.txt');
  assert.equal(sanitizeDownloadFileName('nul'), '_nul');
  assert.equal(sanitizeDownloadFileName('a/b\\c:d.txt'), 'a_b_c_d.txt');
  assert.equal(sanitizeDownloadFileName('name...  '), 'name');
  assert.equal(sanitizeDownloadFileName(''), 'download.bin');
  assert.match(contentDispositionAttachment('x\u202Ey.txt'), /filename="xy\.txt"/);
});

test('TOTP secret size cap', () => {
  assert.equal(TOTP_MAX_SECRET_BYTES, 128);
  const huge = 'A'.repeat(400); // 250 bytes decoded
  assert.equal(isTotpSecretStrongEnough(huge), false);
});

test('sealed blob parse caps', () => {
  assert.equal(parseSealedCipherBlob('x'.repeat(5 * 1024 * 1024), '7.' + 'A'.repeat(100)), null);
  assert.equal(parseSealedCipherBlob('{}', '7.' + 'A'.repeat(5000)), null);
});

test('CodeQL suppression registry reconciles with source directives', () => {
  const registry = read('.github/codeql-exclusions.yml');
  const entries = [...registry.matchAll(/- id: (\S+)\n\s+file: (\S+)/g)]
    .map((m) => ({ id: m[1], file: m[2] }));
  assert.ok(entries.length >= 1);
  for (const entry of entries) {
    assert.ok(
      read(entry.file).includes(`// codeql[${entry.id}]`),
      `${entry.file} missing directive for ${entry.id}`
    );
    // Both directive forms stay registered; the AlertSuppression
    // query itself is wired via the workflow `queries` input (the
    // `packs` input never ran it, alerts #91/#161/#165/#166).
    assert.ok(
      read(entry.file).includes(`// lgtm[${entry.id}]`),
      `${entry.file} missing same-line lgtm directive for ${entry.id}`
    );
  }
  // And every directive in the tree is registered.
  const scan = (dir: string): string[] => readdirSync(new URL(`../${dir}`, import.meta.url), { withFileTypes: true })
    .flatMap((e) => e.isDirectory() ? scan(`${dir}/${e.name}`) : [`${dir}/${e.name}`]);
  for (const file of [...scan('src'), ...scan('webapp'), ...scan('scripts'), ...scan('shared')]) {
    if (!/\.(ts|tsx|js|mjs|cjs)$/.test(file) || file.endsWith('deep840.test.ts')) continue;
    for (const line of read(file).split('\n')) {
      const m = line.match(/(?:^|\s)\/\/ codeql\[([^\]]+)\]/);
      if (!m) continue;
      // Mentions inside string literals (documented placeholder
      // forms, scanner fixtures) are not directives.
      const before = line.slice(0, m.index);
      if (/['"`]/.test(before)) continue;
      assert.ok(
        entries.some((e) => e.id === m[1] && e.file === file),
        `unregistered directive ${m[1]} in ${file}`
      );
    }
  }
});

test('CI workflows: node aligned, timeouts and concurrency present', () => {
  for (const wf of ['codeql.yml', 'security-extra.yml', 'sync-global-domains.yml']) {
    const text = read(`.github/workflows/${wf}`);
    assert.match(text, /concurrency:/, wf);
    assert.match(text, /timeout-minutes:/, wf);
    assert.ok(!/node-version: "(?!22\.23\.4)/.test(text), wf);
  }
  assert.match(read('.github/workflows/codeql.yml'), /setup-node/);
});

test('gitignore covers local secrets/dumps, migrations still tracked', () => {
  const ignore = read('.gitignore');
  for (const pattern of ['.npmrc', '*.dump', '*.sqlite', '*.db', '!migrations/**/*.sql']) {
    assert.ok(ignore.includes(pattern), pattern);
  }
});

test('auth A1-A10 source pins', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.match(accounts, /mintRecoveryCodeForEnable/);
  assert.match(accounts, /mintedRecoveryCode \? \{ recoveryCode:/);
  assert.match(read('src/services/auth.ts'), /rejectSpentRefreshTokenDetailed/);
  const identity = read('src/handlers/identity.ts');
  assert.match(identity, /rotateDeviceSessionStamp/);
  assert.match(identity, /notifyUserLogout/);
  assert.match(identity, /DUMMY_API_KEY_HASH/);
  assert.match(read('src/services/storage-account-passkey-repo.ts'), /MAX_LIVE_PASSKEY_CHALLENGES/);
  assert.match(read('src/services/storage-account-passkey-repo.ts'), /peekAccountPasskeyChallenge/);
  assert.match(accounts, /isBasicEmailAddress/);
  assert.match(read('src/utils/jwt.ts'), /token\.length > 8192/);
});

test('cipher/send/backup source pins', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.match(ciphers, /parseSealedCipherBlob/);
  assert.match(read('src/services/domain-rules.ts'), /MAX_TOTAL_DOMAINS/);
  assert.match(read('src/handlers/sends-shared.ts'), /1_000_000|1000000/);
  assert.match(read('src/services/backup-archive.ts'), /table count mismatch/);
  assert.match(read('src/services/backup-archive.ts'), /inconsistent attachment blob manifest/);
  assert.match(read('src/handlers/sends-public.ts'), /ignoreMaxAccessCount: true/);
  assert.match(read('src/services/maintenance-sweep.ts'), /used_attachment_download_tokens/);
  assert.match(read('src/services/maintenance-sweep.ts'), /auth_requests/);
  assert.match(read('src/web-vault-visibility.ts'), /'\/accounts'/);
  assert.match(read('src/web-vault-visibility.ts'), /'\/two-factor'/);
  assert.ok(!read('wrangler.toml').includes('DISABLE_ICON_DOWNLOAD'));
  assert.ok(!read('wrangler.kv.toml').includes('DISABLE_ICON_DOWNLOAD'));
  assert.match(read('src/router-public.ts'), /max-age=300/);
  assert.match(read('src/utils/response.ts'), /Permissions-Policy/);
});

test('frontend source pins', () => {
  assert.match(read('webapp/src/lib/app-support.ts'), /cachedInviteCode/);
  assert.match(read('webapp/src/App.tsx'), /nodewarden\.passwordGenerator\.settings/);
  const importPage = read('webapp/src/components/ImportPage.tsx');
  // Export passwords are not browser-saved; the master-password
  // confirmation is current-password, never new-password.
  assert.doesNotMatch(importPage, /autoComplete="new-password"/);
  assert.match(importPage, /autoComplete="current-password"/);
  assert.match(importPage, /autoComplete="off"\s+value=\{zipPassword\}/);
  assert.match(read('webapp/src/lib/download.ts'), /sanitizeDownloadFileName/);
  assert.match(read('webapp/src/lib/crypto.ts'), /decodeCborChecked/);
  assert.match(read('webapp/src/lib/offline-auth.ts'), /macKey\.length !== 16/);
});
