import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  handleCreateAttachment,
  handleGetAttachment,
  handlePublicDownloadAttachment,
  handlePublicUploadAttachment,
  handleRenewAttachmentUpload,
} from '../src/handlers/attachments';
import {
  handleCreateFileSendV2,
  handleGetSendFileUpload,
  handlePublicUploadSendFile,
} from '../src/handlers/sends-private';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env } from '../src/types';
import {
  normalizeAuthenticationResponse,
  normalizeRegistrationResponse,
} from '../src/utils/account-passkeys';
import {
  createAttachmentUploadToken,
  createFileDownloadToken,
  createSendFileUploadToken,
  fileTokenStampMatches,
  verifyAttachmentUploadToken,
  verifyFileDownloadToken,
  verifySendFileUploadToken,
} from '../src/utils/jwt';
import { createAuthedFetch, updateProfile } from '../webapp/src/lib/api/auth';
import { clearCopiedClipboardNow, copyTextToClipboard } from '../webapp/src/lib/clipboard';

// deep115440 batch11 wave 3 (Low):
// 1. Attachment/Send upload tokens and the attachment download
//    token bind a digest of the owner's security stamp; a stamp
//    rotation kills already-issued tokens at the public use
//    points. Claim-less legacy tokens (max 5 minute life) are
//    refused, not grandfathered.
// 2. authedFetch never replays currentTotpToken /
//    userVerificationToken / popChallengeId / popResponse bodies
//    or X-NodeWarden-* header proofs.
// 3. updateProfile verifies the returned profile's account keys
//    against the pin, like getProfile.
// 4. The three WebAuthn connectors allowlist extensions to appid
//    only; account passkeys carry only the client's own prf, and
//    server-side extension results keep appid/prf.enabled only.
// 5. clearCopiedClipboardNow runs on the copy write queue.

const read = (path: string) =>
  readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const OWNER = 'owner';
const enc = (seed: number) =>
  `2.${Buffer.alloc(16, seed).toString('base64')}|${Buffer.alloc(32, seed).toString('base64')}|${Buffer.alloc(32, seed + 1).toString('base64')}`;
const diverseKey = (step: number, offset: number) =>
  Buffer.from(Array.from({ length: 32 }, (_, i) => (i * step + offset) % 256)).toString('base64');
const tick = (ms = 10) => new Promise((resolve) => setTimeout(resolve, ms));

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      if (/RETURNING/i.test(sql)) {
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      sqlite.prepare(sql).run(...values);
      const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
      return { success: true, meta: { changes: after - before } };
    },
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
    withSession() { return { prepare, batch: db.batch, getBookmark: () => null }; },
  };
  await ensureStorageSchema(db);
  sqlite.exec('PRAGMA foreign_keys = OFF');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,created_at,updated_at) VALUES(?,'owner@example.test','hash','key',1,6,256,4,'stamp-a','admin','active','now','now')"
  ).run(OWNER);
  const blobs = new Map<string, { value: ArrayBuffer; metadata: unknown }>();
  const env = {
    DB: db,
    JWT_SECRET: randomBytes(32).toString('hex'),
    ACCOUNT_ENCRYPTION_KEY: diverseKey(7, 1),
    ATTACHMENTS_KV: {
      put: async (key: string, value: unknown, options?: { metadata?: unknown }) => {
        const bytes = value instanceof ArrayBuffer
          ? value
          : await new Response(value as BodyInit).arrayBuffer();
        blobs.set(key, { value: bytes, metadata: options?.metadata ?? null });
      },
      getWithMetadata: async (key: string) => {
        const hit = blobs.get(key);
        return hit
          ? { value: hit.value, metadata: hit.metadata }
          : { value: null, metadata: null };
      },
      delete: async (key: string) => { blobs.delete(key); },
    },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const req = (body: unknown, path = '/api/x', method = 'POST') =>
    new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const one = (sql: string, ...args: unknown[]) =>
    sqlite.prepare(sql).get(...(args as any[])) as any;
  return { sqlite, db, env, req, one, blobs };
}

const tokenFromUrl = (url: string) => new URL(url).searchParams.get('token') || '';

test('batch11-1a: file tokens bind stamp digest; legacy claim-less tokens refused', async () => {
  const secret = randomBytes(32).toString('hex');
  const cases = [
    {
      mint: () => createFileDownloadToken('c1', 'a1', secret, 'stamp-a'),
      verify: verifyFileDownloadToken,
    },
    {
      mint: () => createAttachmentUploadToken(OWNER, 'c1', 'a1', secret, 'stamp-a'),
      verify: verifyAttachmentUploadToken,
    },
    {
      mint: () => createSendFileUploadToken(OWNER, 's1', 'f1', secret, 'stamp-a'),
      verify: verifySendFileUploadToken,
    },
  ];
  for (const { mint, verify } of cases) {
    const token = await mint();
    const claims = await verify(token, secret) as any;
    assert.ok(claims, 'fresh token verifies');
    assert.equal(typeof claims.stampDigest, 'string');
    assert.notEqual(claims.stampDigest, 'stamp-a', 'raw stamp never rides in the token');
    const payloadJson = Buffer.from(token.split('.')[1], 'base64url').toString();
    assert.doesNotMatch(payloadJson, /stamp-a/);
    assert.equal(await fileTokenStampMatches(claims.stampDigest, secret, 'stamp-a'), true);
    assert.equal(await fileTokenStampMatches(claims.stampDigest, secret, 'stamp-b'), false,
      'rotated stamp no longer matches');
    assert.equal(await fileTokenStampMatches(claims.stampDigest, secret, null), false);

    // Legacy token: same signed payload minus the digest claim.
    const legacyClaims = JSON.parse(payloadJson);
    delete legacyClaims.stampDigest;
    const data = `${token.split('.')[0]}.${Buffer.from(JSON.stringify(legacyClaims)).toString('base64url')}`;
    const legacy = `${data}.${createHmac('sha256', secret).update(data).digest('base64url')}`;
    assert.equal(await verify(legacy, secret), null,
      'claim-less legacy token refused, not grandfathered');
  }
});

test('batch11-1b: stamp rotation kills issued tokens at every public use point', async (ctx) => {
  const f = await fixture(ctx);
  const secret = f.env.JWT_SECRET;
  f.sqlite.prepare(
    "INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('c1',?,1,?,'{}','now','now')"
  ).run(OWNER, enc(1));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending) VALUES('a1','c1',?,10,'10 B',?,0)"
  ).run(enc(2), enc(3));
  f.sqlite.prepare(
    "INSERT INTO attachments(id,cipher_id,file_name,size,size_name,key,upload_pending,upload_pending_since) VALUES('a2','c1',?,4,'4 B',?,1,?)"
  ).run(enc(4), enc(5), Date.now());
  f.blobs.set('c1/a1', {
    value: new TextEncoder().encode('blob-bytes').buffer as ArrayBuffer,
    metadata: { contentType: 'application/octet-stream' },
  });
  const future = new Date(Date.now() + 7 * 86400_000).toISOString();
  f.sqlite.prepare(
    'INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date,file_upload_pending,file_upload_pending_since) ' +
    'VALUES(?,?,1,?,?,?,?,?,?,1,?)'
  ).run('s1', OWNER, enc(6),
    JSON.stringify({ id: 'f1', fileName: 'a.bin', size: 4 }), enc(7),
    'now', 'now', future, Date.now());

  const download = (token: string) => handlePublicDownloadAttachment(
    new Request(`https://vault.test/api/attachments/c1/a1?token=${encodeURIComponent(token)}`),
    f.env, 'c1', 'a1');
  const uploadForm = () => {
    const form = new FormData();
    form.append('data', new File(['data'], 'a.bin', { type: 'application/octet-stream' }));
    return form;
  };
  const attachmentUpload = (token: string) => handlePublicUploadAttachment(
    new Request(`https://vault.test/api/ciphers/c1/attachment/a2?token=${encodeURIComponent(token)}`,
      { method: 'POST', body: uploadForm() }),
    f.env, 'c1', 'a2');
  const sendUpload = (token: string) => handlePublicUploadSendFile(
    new Request(`https://vault.test/api/sends/s1/file/f1?token=${encodeURIComponent(token)}`,
      { method: 'POST', body: uploadForm() }),
    f.env, 's1', 'f1');

  // Pre-rotation: download works; spare tokens minted under stamp-a.
  const spareDownload = await createFileDownloadToken('c1', 'a1', secret, 'stamp-a');
  const staleAttachmentUpload = await createAttachmentUploadToken(OWNER, 'c1', 'a2', secret, 'stamp-a');
  const staleSendUpload = await createSendFileUploadToken(OWNER, 's1', 'f1', secret, 'stamp-a');
  const first = await download(await createFileDownloadToken('c1', 'a1', secret, 'stamp-a'));
  assert.equal(first.status, 200, await first.clone().text());
  assert.equal(await first.text(), 'blob-bytes');

  // Password change rotates the stamp: every issued token dies.
  f.sqlite.prepare("UPDATE users SET security_stamp = 'stamp-b' WHERE id = ?").run(OWNER);
  assert.equal((await download(spareDownload)).status, 401, 'pre-rotation download token dead');
  assert.equal(
    f.one('SELECT COUNT(*) AS c FROM used_attachment_download_tokens').c, 1,
    'refused download did not consume the single-use ticket');
  assert.equal((await attachmentUpload(staleAttachmentUpload)).status, 401,
    'pre-rotation attachment upload token dead');
  assert.equal(f.one("SELECT upload_pending AS p FROM attachments WHERE id = 'a2'").p, 1,
    'pending attachment untouched, renew can reissue');
  assert.equal((await sendUpload(staleSendUpload)).status, 401,
    'pre-rotation Send upload token dead');
  assert.equal(f.one("SELECT file_upload_pending AS p FROM sends WHERE id = 's1'").p, 1);

  // Fresh mints under the new stamp work end to end.
  const getRes = await handleGetAttachment(
    f.req(undefined, '/api/ciphers/c1/attachment/a1', 'GET'), f.env, OWNER, 'c1', 'a1');
  assert.equal(getRes.status, 200, await getRes.clone().text());
  const freshDownload = tokenFromUrl((await getRes.json() as any).url);
  assert.equal((await download(freshDownload)).status, 200, 'fresh download token works');

  const renewRes = await handleRenewAttachmentUpload(
    f.req(undefined, '/api/ciphers/c1/attachment/a2/renew', 'GET'), f.env, OWNER, 'c1', 'a2');
  assert.equal(renewRes.status, 200, await renewRes.clone().text());
  assert.equal((await attachmentUpload(tokenFromUrl((await renewRes.json() as any).url))).status, 201,
    'renewed attachment upload token works');
  assert.equal(f.one("SELECT upload_pending AS p FROM attachments WHERE id = 'a2'").p, 0);

  const sendRenewRes = await handleGetSendFileUpload(
    f.req(undefined, '/api/sends/s1/file/f1', 'GET'), f.env, OWNER, 's1', 'f1');
  assert.equal(sendRenewRes.status, 200, await sendRenewRes.clone().text());
  assert.equal((await sendUpload(tokenFromUrl((await sendRenewRes.json() as any).url))).status, 201,
    'renewed Send upload token works');
  assert.equal(f.one("SELECT file_upload_pending AS p FROM sends WHERE id = 's1'").p, 0);

  // Create-path mints bind the current stamp too.
  const createAtt = await handleCreateAttachment(
    f.req({ fileName: enc(8), key: enc(9), fileSize: 4 }, '/api/ciphers/c1/attachment/v2'),
    f.env, OWNER, 'c1');
  assert.equal(createAtt.status, 200, await createAtt.clone().text());
  const attClaims = await verifyAttachmentUploadToken(
    tokenFromUrl((await createAtt.json() as any).url), secret);
  assert.ok(attClaims);
  assert.equal(await fileTokenStampMatches(attClaims.stampDigest, secret, 'stamp-b'), true);
  assert.equal(await fileTokenStampMatches(attClaims.stampDigest, secret, 'stamp-a'), false);

  const createSend = await handleCreateFileSendV2(
    f.req({
      type: 1, name: enc(10), key: enc(11), file: { fileName: enc(12) },
      fileLength: 4, deletionDate: future,
    }, '/api/sends/file/v2'),
    f.env, OWNER);
  assert.equal(createSend.status, 200, await createSend.clone().text());
  const sendClaims = await verifySendFileUploadToken(
    tokenFromUrl((await createSend.json() as any).url), secret);
  assert.ok(sendClaims);
  assert.equal(await fileTokenStampMatches(sendClaims.stampDigest, secret, 'stamp-b'), true);
  assert.equal(await fileTokenStampMatches(sendClaims.stampDigest, secret, 'stamp-a'), false);
});

function stubFetch(handler: (input: string, init?: RequestInit) => Promise<Response>): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: unknown, init?: RequestInit) =>
    handler(String(input), init)) as typeof fetch;
  return () => { globalThis.fetch = original; };
}

const baseSession = (refreshToken: string) => ({
  email: 'user@example.test',
  accessToken: 'old-access',
  refreshToken,
  authMode: 'token',
  symEncKey: 'enc-key',
  symMacKey: 'mac-key',
}) as any;

test('batch11-2: authedFetch never replays one-time body keys or header proofs', async () => {
  // Body keys: PUT is otherwise retryable on 5xx.
  for (const key of ['currentTotpToken', 'userVerificationToken', 'popChallengeId', 'popResponse']) {
    let calls = 0;
    const restore = stubFetch(async () => {
      calls += 1;
      return new Response('err', { status: 500 });
    });
    try {
      const authedFetch = createAuthedFetch(() => baseSession(`rt-${key}`), () => {});
      const resp = await authedFetch('/api/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ [key]: 'one-time-value' }),
      });
      assert.equal(resp.status, 500);
      assert.equal(calls, 1, `${key} body must be sent exactly once`);
    } finally {
      restore();
    }
  }

  // 401 must not trigger refresh + replay either.
  {
    let calls = 0;
    const restore = stubFetch(async () => {
      calls += 1;
      return new Response('unauthorized', { status: 401 });
    });
    try {
      const authedFetch = createAuthedFetch(() => baseSession('rt-401'), () => {});
      const resp = await authedFetch('/api/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentTotpToken: '123456' }),
      });
      assert.equal(resp.status, 401);
      assert.equal(calls, 1, 'no refresh, no replay after 401');
    } finally {
      restore();
    }
  }

  // Header proofs over a non-JSON (multipart) body.
  for (const header of [
    'X-NodeWarden-Master-Password-Hash',
    'X-NodeWarden-Current-Totp-Token',
    'X-NodeWarden-Recovery-Code',
  ]) {
    let calls = 0;
    const restore = stubFetch(async () => {
      calls += 1;
      return new Response('unauthorized', { status: 401 });
    });
    try {
      const form = new FormData();
      form.append('file', new File(['zip'], 'backup.zip'));
      const authedFetch = createAuthedFetch(() => baseSession(`rt-${header}`), () => {});
      const resp = await authedFetch('/api/admin/backup/import', {
        method: 'POST',
        headers: { [header]: 'proof-value' },
        body: form,
      });
      assert.equal(resp.status, 401);
      assert.equal(calls, 1, `${header} proof must not be replayed after 401`);
    } finally {
      restore();
    }
  }

  // Control: a plain idempotent PUT still retries on 5xx.
  {
    let calls = 0;
    const restore = stubFetch(async () => {
      calls += 1;
      return calls === 1
        ? new Response('err', { status: 500 })
        : new Response('ok', { status: 200 });
    });
    try {
      const authedFetch = createAuthedFetch(() => baseSession('rt-control'), () => {});
      const resp = await authedFetch('/api/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'plain' }),
      });
      assert.equal(resp.status, 200);
      assert.equal(calls, 2, 'plain PUT keeps its retry');
    } finally {
      restore();
    }
  }
});

test('batch11-3: updateProfile verifies account keys against the pin', async () => {
  const original = (globalThis as any).localStorage;
  const store = new Map<string, string>();
  (globalThis as any).localStorage = {
    get length() { return store.size; },
    key: (index: number) => [...store.keys()][index] ?? null,
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => { store.set(key, value); },
    removeItem: (key: string) => { store.delete(key); },
  };
  try {
    const fetcherFor = (profile: unknown) => async () => Response.json(profile);

    const legacy = await updateProfile(
      fetcherFor({ id: 'u1', email: 'user@example.test', accountKeys: null }) as any,
      { masterPasswordHint: 'hint' });
    assert.equal((legacy as any).id, 'u1', 'legacy profile without anchor still saves');

    await assert.rejects(
      updateProfile(fetcherFor({ email: 'user@example.test' }) as any,
        { masterPasswordHint: 'hint' }),
      /no account id/,
      'profile without account id refused');

    store.set('bitkey.web.account-anchor-pin.v1:id:u1', JSON.stringify({
      profileId: 'u1', publicKey: 'pinned-public', verifyingKey: 'pinned-verifying',
    }));
    await assert.rejects(
      updateProfile(
        fetcherFor({ id: 'u1', email: 'user@example.test', accountKeys: null }) as any,
        { masterPasswordHint: 'hint' }),
      /stopped presenting/,
      'stripped anchor after pinning refused');
  } finally {
    (globalThis as any).localStorage = original;
  }
});

test('batch11-4: connector extensions appid-only; account passkey prf-only', async () => {
  const main: any = await import('../webapp/public/webauthn-connector.js');
  const mobile: any = await import('../webapp/public/webauthn-mobile-connector.js');
  const options = JSON.stringify({
    challenge: 'AQID',
    rpId: 'vault.example.test',
    extensions: {
      appid: 'https://vault.example.test',
      prf: { eval: { first: 'AA' } },
      largeBlob: { read: true },
      credBlob: 'AA',
    },
  });
  for (const connector of [main, mobile]) {
    const normalized = connector.normalizePublicKeyOptions(options, 'vault.example.test');
    assert.deepEqual(normalized.extensions, { appid: 'https://vault.example.test' },
      'only appid reaches the authenticator');
    const data = JSON.parse(connector.buildCredentialData({
      id: 'cred',
      rawId: Uint8Array.from([1, 2, 3]).buffer,
      type: 'public-key',
      getClientExtensionResults: () => ({
        appid: true,
        prf: { results: { first: 'secret' } },
        largeBlob: { blob: 'stored-bytes' },
      }),
      response: {
        authenticatorData: Uint8Array.from([4]).buffer,
        clientDataJSON: Uint8Array.from([5]).buffer,
        signature: Uint8Array.from([6]).buffer,
      },
    }));
    assert.deepEqual(data.extensions, { appid: true },
      'only the appid result returns to the parent');
  }
  // Fallback connector is an IIFE: pin both allowlist sites.
  const fallback = read('webapp/public/webauthn-fallback-connector.js');
  assert.equal(fallback.match(/"appid" in (copy\.|extensionResults)/g)?.length, 2);
  assert.doesNotMatch(fallback, /delete (copy\.)?extensions\.prf;/);

  // Account passkey client: only the client's own prf is added;
  // server-supplied extensions are never merged in.
  const client = read('webapp/src/lib/account-passkeys.ts');
  assert.match(client, /extensions: buildPrfExtension\(salt\)/);
  assert.doesNotMatch(client, /\.\.\.\(\(options as any\)\.extensions/);
  assert.match(client, /const \{ extensions: _extensions, \.\.\.rest \} = options as any;/);
  // Server options carry only the prf probe added there.
  assert.match(read('src/handlers/account-passkeys.ts'),
    /\(options as any\)\.extensions = \{ prf: \{\} \};/);

  // Server-side extension results: appid + prf.enabled only.
  const extensionResults = {
    appid: true,
    prf: { enabled: true, results: { first: 'secret' } },
    largeBlob: { blob: 'stored-bytes' },
  };
  const registration = normalizeRegistrationResponse({
    id: 'AQID',
    rawId: 'AQID',
    clientExtensionResults: extensionResults,
    response: {
      clientDataJSON: 'e30',
      attestationObject: 'oQ',
      authenticatorData: 'AQID',
    },
  });
  assert.ok(registration);
  assert.deepEqual(registration.clientExtensionResults,
    { appid: true, prf: { enabled: true } });
  const authentication = normalizeAuthenticationResponse({
    id: 'AQID',
    rawId: 'AQID',
    clientExtensionResults: extensionResults,
    response: {
      clientDataJSON: 'e30',
      authenticatorData: 'AQID',
      signature: 'AQID',
    },
  });
  assert.ok(authentication);
  assert.deepEqual(authentication.clientExtensionResults,
    { appid: true, prf: { enabled: true } });
});

test('batch11-5: clearCopiedClipboardNow serializes behind in-flight copies', async () => {
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const originalWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const writes: string[] = [];
  let releaseB!: () => void;
  const gateB = new Promise<void>((resolve) => { releaseB = resolve; });
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      clipboard: {
        writeText: async (text: string) => {
          if (text === 'secret-b') await gateB;
          writes.push(text);
        },
        readText: async () => writes.at(-1) ?? '',
      },
    },
  });
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { addEventListener: () => {}, dispatchEvent: () => true },
  });
  try {
    assert.equal(await copyTextToClipboard('secret-a', { notify: false }), true);
    assert.deepEqual(writes, ['secret-a']);

    // Copy B is in flight; the lock-time clear must queue behind
    // it, not write '' first and let B land after.
    const copyB = copyTextToClipboard('secret-b', { notify: false });
    await tick();
    const clear = clearCopiedClipboardNow();
    await tick();
    assert.deepEqual(writes, ['secret-a'], 'clear waits for the in-flight copy');
    releaseB();
    assert.equal(await copyB, true);
    await clear;
    assert.deepEqual(writes, ['secret-a', 'secret-b', ''],
      'clear lands after the copy it was issued behind');

    // A copy issued after the clear still lands, in call order.
    assert.equal(await copyTextToClipboard('secret-c', { notify: false }), true);
    await clearCopiedClipboardNow();
    assert.deepEqual(writes, ['secret-a', 'secret-b', '', 'secret-c', '']);
  } finally {
    if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
    else delete (globalThis as any).navigator;
    if (originalWindow) Object.defineProperty(globalThis, 'window', originalWindow);
    else delete (globalThis as any).window;
  }
});
