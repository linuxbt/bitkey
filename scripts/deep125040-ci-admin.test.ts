import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { handleAdminListInvites } from '../src/handlers/admin';
import { normalizeIconHost } from '../src/router-public';
import { StorageService } from '../src/services/storage';
import type { Env, User } from '../src/types';
import { listAdminInvites, saveAuditLogSettings } from '../webapp/src/lib/api/admin';

// deep125040 batch F (CI/admin/icon/docs low):
// 1. .gitignore *-key.txt / apikey.txt / *two-factor*.txt / 2fa*.txt /
//    emergency-kit.txt|pdf, mirrored in validator MUST_IGNORE and
//    vite fs.deny, without swallowing source files.
// 2. vite PUBLIC_SECRET_SHAPE_RE stems totp/qrcode/qr-code/
//    encryption/jwt/bearer; current public/ (incl. the webauthn
//    connectors) stays publishable.
// 3. Audit retention save passes pruned/truncated through the Web
//    API layer and LogCenter warns instead of plain success.
// 4. Invite list hasMore/continuationToken (limit+1 probe); the Web
//    client loops until complete instead of truncating at page one.
// 5. Icon proxy refuses tunnel-provider suffixes.
// 6. Both guides state the pre-setup config/version probe rule.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const root = new URL('..', import.meta.url).pathname;

function isIgnored(relPath: string): boolean {
  try {
    execFileSync('git', ['check-ignore', '-q', '--no-index', '--', relPath], {
      cwd: root,
      stdio: 'ignore',
    });
    return true;
  } catch (err: any) {
    if (err.status === 1) return false;
    throw err;
  }
}

test('deep125040 F1: key/two-factor/emergency-kit dumps ignored, source not', () => {
  for (const p of [
    'my-key.txt', 'nested/my-key.txt', 'apikey.txt', 'nested/apikey.txt',
    'my-two-factor.txt', 'two-factor-codes.txt', 'nested/two-factor.txt',
    '2fa.txt', '2fa-codes.txt', 'emergency-kit.txt', 'emergency-kit.pdf',
    'nested/emergency-kit.pdf',
  ]) {
    assert.equal(isIgnored(p), true, `${p} must be ignored`);
  }
  for (const p of [
    'src/two-factor.ts', 'scripts/2fa-check.ts',
    'webapp/src/lib/emergency-kit.ts', 'src/api-key.ts',
    'webapp/src/lib/api-key.ts', 'scripts/deep125040-ci-admin.test.ts',
  ]) {
    assert.equal(isIgnored(p), false, `${p} must stay committable`);
  }
  const validator = read('scripts/validate-supply-chain.mjs');
  for (const anchor of ["'my-key.txt'", "'apikey.txt'", "'two-factor-codes.txt'",
    "'2fa-codes.txt'", "'emergency-kit.pdf'", "'src/two-factor.ts'"]) {
    assert.ok(validator.includes(anchor), `validator anchor ${anchor}`);
  }
  const vite = read('webapp/vite.config.ts');
  for (const deny of ["'**/*-key.txt'", "'**/apikey.txt'",
    "'**/*two-factor*.txt'", "'**/2fa*.txt'",
    "'**/emergency-kit.txt'", "'**/emergency-kit.pdf'"]) {
    assert.ok(vite.includes(deny), `vite fs.deny ${deny}`);
  }
});

test('deep125040 F2: public secret stems cover totp/qr/encryption/jwt/bearer only', () => {
  const vite = read('webapp/vite.config.ts');
  const match = vite.match(/PUBLIC_SECRET_SHAPE_RE =\s*(\/.+\/i);/s);
  assert.ok(match, 'PUBLIC_SECRET_SHAPE_RE literal found');
  // Parse the regex literal by hand (no eval): scan for the closing
  // slash honoring escapes and character classes, then rebuild the
  // RegExp from the extracted source/flags after shape checks.
  const literal = match[1];
  let closeAt = -1;
  let inClass = false;
  for (let i = 1; i < literal.length; i += 1) {
    const ch = literal[i];
    if (ch === '\\') {
      i += 1;
    } else if (ch === '[') {
      inClass = true;
    } else if (ch === ']') {
      inClass = false;
    } else if (ch === '/' && !inClass) {
      closeAt = i;
      break;
    }
  }
  assert.ok(closeAt > 1, 'PUBLIC_SECRET_SHAPE_RE literal has a source');
  const source = literal.slice(1, closeAt);
  const flags = literal.slice(closeAt + 1);
  assert.equal(flags, 'i', 'PUBLIC_SECRET_SHAPE_RE stays case-insensitive');
  assert.ok(!/[\r\n]/.test(source), 'PUBLIC_SECRET_SHAPE_RE source is one line');
  const re = new RegExp(source, flags);
  for (const name of ['totp.png', 'my-qrcode.svg', 'qr-code.png',
    'encryption.png', 'jwt.png', 'bearer.png', 'TOTP-backup.svg']) {
    assert.equal(re.test(name), true, `${name} must be refused`);
  }
  for (const name of ['webauthn-connector.js', 'webauthn-connector.html',
    'webauthn-mobile-connector.js', 'webauthn-fallback-connector.html',
    'mastercard.svg', 'manifest.webmanifest', 'icon-512.png']) {
    assert.equal(re.test(name), false, `${name} must stay publishable`);
  }
  const walk = (dir: string, prefix = ''): string[] =>
    readdirSync(new URL(`../webapp/public/${dir}`, import.meta.url), { withFileTypes: true })
      .flatMap((entry) => {
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        return [rel, ...(entry.isDirectory() ? walk(`${dir}${entry.name}/`, rel) : [])];
      });
  for (const rel of walk('')) {
    for (const segment of rel.split('/')) {
      assert.equal(segment.startsWith('.') || re.test(segment), false,
        `current public asset ${rel} must not match the secret shape`);
    }
  }
});

test('deep125040 F3: retention pruned/truncated pass through to a UI warning', async () => {
  const authedFetch = async () => new Response(JSON.stringify({
    object: 'auditLogSettings', retentionDays: 7, maxEntries: null,
    pruned: 5000, truncated: true,
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  const result = await saveAuditLogSettings(
    authedFetch as any, { retentionDays: 7, maxEntries: null }, 'hash');
  assert.deepEqual(result, {
    retentionDays: 7, maxEntries: null, pruned: 5000, truncated: true,
  });
  const page = read('webapp/src/components/LogCenterPage.tsx');
  assert.ok(page.includes("next.truncated"), 'LogCenter checks truncated');
  assert.ok(page.includes("onNotify('warning', t('txt_log_retention_prune_truncated'))"),
    'LogCenter warns on a truncated retention prune');
  for (const locale of ['de', 'en', 'es', 'fi', 'fr', 'it', 'ja', 'ru', 'sv', 'zh-CN', 'zh-TW']) {
    assert.ok(read(`webapp/src/lib/i18n/locales/${locale}.ts`)
      .includes('"txt_log_retention_prune_truncated"'), `${locale} has the new key`);
  }
});

test('deep125040 F4: invite list paginates truthfully and Web loops to the end', async (ctx) => {
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  const invites = Array.from({ length: 5 }, (_, i) => ({
    code: String(i).repeat(64), status: 'active', createdBy: 'owner',
    usedBy: null, createdAt: '2026-12-27T00:00:00.000Z',
    updatedAt: '2026-12-27T00:00:00.000Z', expiresAt: '2027-01-27T00:00:00.000Z',
  }));
  ctx.mock.method(StorageService.prototype, 'listInvites',
    async (_inactive: boolean, limit?: number, offset = 0) =>
      invites.slice(offset, limit === undefined ? undefined : offset + limit));
  const admin = { id: 'owner', role: 'admin', status: 'active' } as unknown as User;
  const env = { DB: {} } as unknown as Env;

  const page1 = await (await handleAdminListInvites(
    new Request('https://vault.example.test/api/admin/invites?includeInactive=true&limit=2&offset=0'),
    env, admin)).json() as any;
  assert.equal(page1.data.length, 2);
  assert.equal(page1.hasMore, true, 'full page with rows behind it reports hasMore');
  assert.equal(page1.continuationToken, '2');

  const last = await (await handleAdminListInvites(
    new Request('https://vault.example.test/api/admin/invites?includeInactive=true&limit=2&offset=4'),
    env, admin)).json() as any;
  assert.equal(last.data.length, 1);
  assert.equal(last.hasMore, false);
  assert.equal(last.continuationToken, null);

  const exact = await (await handleAdminListInvites(
    new Request('https://vault.example.test/api/admin/invites?includeInactive=true&limit=5&offset=0'),
    env, admin)).json() as any;
  assert.equal(exact.data.length, 5);
  assert.equal(exact.hasMore, false, 'exact-fit page is not hasMore (limit+1 probe)');
  assert.equal(exact.continuationToken, null);

  // Web client: three server pages must come back as one full list.
  const pages: Record<string, unknown> = {
    '0': { data: [{ id: 'a' }, { id: 'b' }], hasMore: true, continuationToken: '2', object: 'list' },
    '2': { data: [{ id: 'c' }, { id: 'd' }], hasMore: true, continuationToken: '4', object: 'list' },
    '4': { data: [{ id: 'e' }], hasMore: false, continuationToken: null, object: 'list' },
  };
  const seen: string[] = [];
  const authedFetch = async (path: string) => {
    seen.push(path);
    const offset = new URL(`https://x.test${path}`).searchParams.get('offset') || '0';
    return new Response(JSON.stringify(pages[offset]), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  };
  const all = await listAdminInvites(authedFetch as any);
  assert.deepEqual(all.map((invite: any) => invite.id), ['a', 'b', 'c', 'd', 'e']);
  assert.equal(seen.length, 3, 'client followed continuationToken to the end');

  // A stuck token surfaces as a failure, not a silent truncation.
  const stuckFetch = async () => new Response(JSON.stringify({
    data: [{ id: 'a' }], hasMore: true, continuationToken: '0', object: 'list',
  }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  await assert.rejects(() => listAdminInvites(stuckFetch as any));
});

test('deep125040 F5: icon proxy refuses tunnel-provider suffixes', () => {
  for (const host of [
    'abc123.ngrok.app', 'abc123.ngrok.io', 'abc123.ngrok-free.app',
    'words-here.trycloudflare.com', 'myapp.loca.lt', 'myapp.serveo.net',
    'ngrok.app', 'trycloudflare.com', 'a.b.serveo.net',
  ]) {
    assert.equal(normalizeIconHost(host), null, `${host} must be refused`);
  }
  for (const host of ['example.com', 'notngrok.app.example.com',
    'ngrok.example.com', 'serveo.example.org']) {
    assert.equal(normalizeIconHost(host), host, `${host} stays allowed`);
  }
});

test('deep125040 F6: both guides state the pre-setup probe rule', () => {
  for (const guide of ['Bitkey-Beginners-Guide.md', 'Bitkey-新手部署教程.md']) {
    const text = read(guide);
    for (const needle of ['/config', '/api/config', '/api/version',
      'Administrator setup required']) {
      assert.ok(text.includes(needle), `${guide} mentions ${needle}`);
    }
  }
  assert.ok(read('Bitkey-Beginners-Guide.md')
    .includes('does not mean setup is complete'));
  assert.ok(read('Bitkey-新手部署教程.md').includes('并不代表初始化已完成'));
});
