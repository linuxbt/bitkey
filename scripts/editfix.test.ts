// editfix: full edit chain, locally end to end — create every item
// type, sync through the snapshot loader, decrypt, run the login
// background repairs, then consecutive Web Vault edits (name and
// content together) and official-client-style edits, plus the
// legacy shapes behind the live reports: a nameless item whose
// stored name/key mismatch hid an intact sealed blob, and an edit
// conflict manufactured by an identical-content rewrite (repair /
// key re-wrap / stale snapshot) after the editor opened.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createPasswordVerifier } from '../src/services/password-verifier';
import { bytesToBase64 } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { createVaultCipher, updateCipher, repairCipherKeyMismatches, repairCipherUriChecksums } from '../webapp/src/lib/api/vault';
import { loadVaultCoreSyncSnapshot } from '../webapp/src/lib/api/vault-sync';
import { draftFromCipher, createEmptyDraft } from '../webapp/src/components/vault/vault-page-helpers';
import type { Env } from '../src/types';

// Fixture server secrets must clear the low-entropy/dummy gates:
// deterministic sha256-derived 32-byte keys, distinct per role.
const fixtureKey = (label: string) =>
  createHash('sha256').update(`batch4:editfix:${label}`).digest('base64');
const fixtureJwt = () =>
  createHash('sha256').update(`batch4:editfix:jwt`).digest('hex');
const OWNER = 'owner-1';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(16).fill(2);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac), accessToken: 't' };

const idbRecords = new Map<string, any>();
function completeRequest(result: unknown) {
  const request: any = { result, onsuccess: () => {}, onerror: () => {}, onupgradeneeded: () => {}, onblocked: () => {} };
  queueMicrotask(() => request.onsuccess());
  return request;
}
const idbStore = {
  get: (key: string) => completeRequest(idbRecords.get(key)),
  put: (value: any) => completeRequest(idbRecords.set(value.cacheKey, value)),
  delete: (key: string) => completeRequest(idbRecords.delete(key)),
};
Object.defineProperty(globalThis, 'indexedDB', {
  configurable: true,
  value: { open: () => completeRequest({ transaction: () => ({ objectStore: () => idbStore, onerror: null, onabort: null }) }) },
});

async function fixture(ctx: test.TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const prepare = (sql: string, values: any[] = []): any => ({
    bind: (...args: any[]) => prepare(sql, args),
    run: async () => {
      // D1 run() returns rows for SELECT / RETURNING statements and
      // counts trigger writes in meta.changes; node:sqlite run()
      // discards rows, so route those through all() + total_changes.
      if (/^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const before = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        const results = sqlite.prepare(sql).all(...values);
        const after = Number((sqlite.prepare('SELECT total_changes() AS n').get() as any).n);
        return { success: true, meta: { changes: after - before }, results };
      }
      return { success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } };
    },
    first: async () => sqlite.prepare(sql).get(...values) ?? null,
    all: async () => ({ success: true, results: sqlite.prepare(sql).all(...values) }),
  });
  const db: any = {
    prepare,
    async batch(statements: any[]) {
      const results = [];
      for (const s of statements) results.push(await s.run());
      return results;
    },
    withSession: () => ({ prepare, batch: db.batch, getBookmark: () => null }),
  };
  await ensureStorageSchema(db);
  const accountKey = fixtureKey('account');
  sqlite.prepare(
    "INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,kdf_memory,kdf_parallelism,security_stamp,role,status,totp_secret,totp_recovery_code,created_at,updated_at) VALUES(?,?,?,'key',1,6,256,4,'stamp-1','admin','active',NULL,NULL,'now','now')"
  ).run(OWNER, 'owner@example.test', await createPasswordVerifier('proof-hash'));
  const env = {
    DB: db, JWT_SECRET: fixtureJwt(), ACCOUNT_ENCRYPTION_KEY: accountKey,
    ATTACHMENTS: { get: async () => null, put: async () => {}, delete: async () => {} },
    ATTACHMENTS_KV: { get: async () => null, put: async () => {}, delete: async () => {} },
    NOTIFICATIONS_HUB: { idFromName: (n: string) => n, get: () => ({ fetch: async () => new Response(null, { status: 204 }) }) },
  } as unknown as Env;
  const user: any = { id: OWNER, email: 'owner@example.test', status: 'active', role: 'admin', securityStamp: 'stamp-1' };
  const authedFetch = async (path: string, init: any = {}) => {
    const method = init.method || 'GET';
    const request = new Request(`https://vault.test${path}`, {
      method,
      headers: { 'CF-Connecting-IP': '203.0.113.10', ...(init.headers || {}) },
      ...(init.body ? { body: init.body } : {}),
    });
    const resp = await handleAuthenticatedRoute(request, env, OWNER, user, path.split('?')[0], method);
    assert.ok(resp, `${method} ${path} handled`);
    return resp;
  };
  return { sqlite, env, authedFetch };
}

const sdkItem = {
  type: 1, name: null, notes: null,
  key: '7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUAICAgICAgICAgICAgICAgKhBVgYv0Nrko2amiRGV+TzKpzC4h7OgW2U27gDWFABJn5IyMgF4g07To71X/N35+0fzL0w4Vt8YAOe5A/b6A3UdQ8gFD/GAduSsoU4zzKb3h5FNnk9CkDsPnX03f0fT+IzXE+mRHUYkrxsHUs1pw==',
  data: JSON.stringify({
    format_version: 1,
    wrapped_cek: '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=',
    envelope: 'g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUAYNydVaJ4pYFc9RNbkrx6o6AAE4gQI6AAE4gAGhBUzYmptB4v7IVoa/K7lY8FE8fe+d5rETSVkg6dqwoYZBH8Vv0zvtuGo0hms4KAZZrGgLFGjdjST2VQGYikEjF6vs1yr35FrEq5YA2J7uuFf+mRid2ETKsQGRnw9BcIUniZ2Ijht0/n50BoqI0pb2B5UEK4QpWSdPcirAa6ztlwWwCOLMPDd/sFxNFc6wBwQi7P0czpe2v4eMH+/CRbnhW7cG2W14kJHc24cvW9EEC4Tm2arz+z+cg4YGnWF9m64rVbKFFvpOEz6VCsBnTwgDaW+Bzq280h/+GwOMRKwhOKobDr0LVJpO/Qx6k7tBEHWZ9LE9YVEX8QAyLt4ZsN8PuA==',
  }),
};

test('editfix full chain: all types, web and client consecutive edits', async (ctx) => {
  const f = await fixture(ctx);
  const ids: string[] = [];
  for (let i = 0; i < 10; i++) {
    const draft = createEmptyDraft(1);
    draft.name = `item-${i}`;
    draft.loginUsername = `user-${i}`;
    draft.loginPassword = `pw-${i}`;
    draft.loginUris = [{ uri: `https://example-${i}.test`, match: null, originalUri: '', extra: {} } as any];
    const created = await createVaultCipher(f.authedFetch as any, session, draft);
    ids.push(created.id);
  }
  // secure note + ssh
  const note = createEmptyDraft(2); note.name = 'note-1'; note.notes = 'secret note body';
  ids.push((await createVaultCipher(f.authedFetch as any, session, note)).id);
  const ssh = createEmptyDraft(5); ssh.name = 'ssh-1'; ssh.sshPrivateKey = 'PRIV'; ssh.sshPublicKey = 'PUB'; ssh.sshFingerprint = 'fp';
  ids.push((await createVaultCipher(f.authedFetch as any, session, ssh)).id);
  const card = createEmptyDraft(3); card.name='card-1'; card.cardholderName='Holder'; card.cardNumber='4111111111111111'; card.cardBrand='Visa'; card.cardExpMonth='12'; card.cardExpYear='2030'; card.cardCode='123';
  ids.push((await createVaultCipher(f.authedFetch as any, session, card)).id);
  const ident = createEmptyDraft(4); ident.name='ident-1'; ident.identFirstName='First'; ident.identLastName='Last'; ident.identEmail='a@b.test';
  ids.push((await createVaultCipher(f.authedFetch as any, session, ident)).id);
  const bank = createEmptyDraft(6); bank.name='bank-1'; bank.bankName='Bank'; bank.bankAccountNumber='123456';
  ids.push((await createVaultCipher(f.authedFetch as any, session, bank)).id);
  const lic = createEmptyDraft(7); lic.name='lic-1'; lic.driversLicenseFirstName='Lic'; lic.driversLicenseNumber='L123';
  ids.push((await createVaultCipher(f.authedFetch as any, session, lic)).id);
  const pass = createEmptyDraft(8); pass.name='pass-1'; pass.passportSurname='Sur'; pass.passportNumber='P123';
  ids.push((await createVaultCipher(f.authedFetch as any, session, pass)).id);

  await f.authedFetch('/api/sync');
  for (let round = 0; round < 3; round++) {
    const snapshot = await loadVaultCoreSyncSnapshot(f.authedFetch as any, `editfix-${round}`, { integritySecret: session.symEncKey });
    assert.equal(snapshot.ciphers.length, 17);
    const decrypted = [];
    for (const c of snapshot.ciphers) decrypted.push(await decryptSingleCipher(c as any, enc, mac));
    for (const d of decrypted) {
      assert.ok(d.decName, `decName for ${d.id} round ${round}: unresolved=${d.unresolved}`);
    }
    // background repairs like App.tsx after decrypt
    await repairCipherKeyMismatches(f.authedFetch as any, session, decrypted as any);
    await repairCipherUriChecksums(f.authedFetch as any, session, decrypted as any);
    // web edit every item
    for (const d of decrypted) {
      const draft = draftFromCipher(d as any);
      draft.name = `${d.decName}-r${round}`;
      draft.notes = `notes-r${round}`;
      if (draft.type === 1) { draft.loginUsername = `user-r${round}`; draft.loginPassword = `pw-r${round}`; }
      if (draft.type === 3) draft.cardNumber = `422222222222222${round}`;
      if (draft.type === 4) draft.identFirstName = `First-r${round}`;
      if (draft.type === 5) draft.sshPrivateKey = `PRIV-r${round}`;
      if (draft.type === 6) draft.bankAccountNumber = `65432${round}`;
      if (draft.type === 7) draft.driversLicenseNumber = `L12${round}`;
      if (draft.type === 8) draft.passportNumber = `P12${round}`;
      let updated;
      try {
        updated = await updateCipher(f.authedFetch as any, session, d as any, draft);
      } catch (e: any) {
        if (!/bulk-overwrit/i.test(e.message)) throw e;
        updated = await updateCipher(f.authedFetch as any, session, d as any, draft, undefined, { proof: { masterPasswordHash: 'proof-hash' } as any });
      }
      assert.ok(updated.revisionDate);
    }
  }
  // sealed SDK item chain
  {
    const imp = await f.authedFetch('/api/ciphers/import', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ ciphers: [sdkItem], folders: [], folderRelationships: [] }) });
    assert.equal(imp.status, 200, await imp.text());
    for (let round = 0; round < 2; round++) {
      const snap = await loadVaultCoreSyncSnapshot(f.authedFetch as any, `editfix-sealed-${round}`, { integritySecret: session.symEncKey, force: true } as any);
      const all = [];
      for (const c of snap.ciphers as any[]) all.push(await decryptSingleCipher(c, enc, mac));
      const target = all.find((c: any) => c.decName?.includes('Bitkey regression') || c.decName?.includes('sealed-edit'));
      assert.ok(target?.decName, 'sealed item must have a name in web');
      const draft = draftFromCipher(target as any);
      draft.name = `sealed-edit-${round}`;
      let updated;
      try {
        updated = await updateCipher(f.authedFetch as any, session, target as any, draft, undefined, { proof: { masterPasswordHash: 'proof-hash' } as any });
      } catch (e: any) {
        throw e;
      }
      const again = await decryptSingleCipher(updated as any, enc, mac);
      assert.equal(again.decName, `sealed-edit-${round}`);
    }
  }
  // client-style edits: sync, then PUT echo with truncated
  // revision, re-encrypted name and notes, two consecutive rounds
  const { encryptStr } = await import('../webapp/src/lib/crypto');
  for (let round = 0; round < 2; round++) {
    f.sqlite.exec("DELETE FROM rate_limit_buckets WHERE bucket_key LIKE '%cipher-overwrite%'");
    const snapshot = await loadVaultCoreSyncSnapshot(f.authedFetch as any, `editfix-client-${round}`, { integritySecret: session.symEncKey, force: true } as any);
    for (const c of snapshot.ciphers as any[]) {
      const body = { ...c, lastKnownRevisionDate: String(c.revisionDate).replace(/\.\d{3}Z$/, '.000Z') };
      delete body.revisionDate; delete body.creationDate; delete body.object; delete body.edit;
      delete body.viewPassword; delete body.permissions; delete body.collectionIds; delete body.attachments;
      delete body.organizationId; delete body.organizationUseTotp; delete body.encryptedFor;
      if (body.name) body.name = await encryptStr(`client-r${round}-${c.type}`, enc, mac);
      body.notes = await encryptStr(`client-notes-r${round}`, enc, mac);
      const resp = await f.authedFetch(`/api/ciphers/${c.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      assert.equal(resp.status, 200, `${c.id} type=${c.type}: ${await resp.text()}`);
    }
    const check = await loadVaultCoreSyncSnapshot(f.authedFetch as any, `editfix-client-check-${round}`, { integritySecret: session.symEncKey, force: true } as any);
    for (const c of check.ciphers as any[]) {
      const dec = await decryptSingleCipher(c, enc, mac);
      assert.ok(dec.decName, `client round ${round} type=${c.type} decName`);
      assert.equal(dec.decNotes, `client-notes-r${round}`);
    }
  }
});

test('editfix legacy shapes: nameless mismatch, conflict self-heal, real conflict', async (ctx) => {
  const f = await fixture(ctx);
  const draft0 = createEmptyDraft(1);
  draft0.name = 'legacy-1'; draft0.loginUsername = 'u'; draft0.loginPassword = 'p';
  const created = await createVaultCipher(f.authedFetch as any, session, draft0);

  // 1. stale snapshot via lagging revision-date (replica)
  const snap1 = await loadVaultCoreSyncSnapshot(f.authedFetch as any, 'editfix-stale', { integritySecret: session.symEncKey });
  const c1: any = snap1.ciphers.find((c: any) => c.id === created.id);
  // client edits server-side
  const clientBody = { ...c1, lastKnownRevisionDate: c1.revisionDate };
  delete clientBody.revisionDate; delete clientBody.creationDate; delete clientBody.object;
  delete clientBody.edit; delete clientBody.viewPassword; delete clientBody.permissions;
  delete clientBody.collectionIds; delete clientBody.attachments; delete clientBody.organizationId;
  delete clientBody.organizationUseTotp; delete clientBody.encryptedFor;
  const { encryptStr } = await import('../webapp/src/lib/crypto');
  clientBody.name = await encryptStr('legacy-1-client', enc, mac);
  let resp = await f.authedFetch(`/api/ciphers/${created.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(clientBody) });
  assert.equal(resp.status, 200, await resp.text());
  const snap2 = await loadVaultCoreSyncSnapshot(f.authedFetch as any, 'editfix-stale', { integritySecret: session.symEncKey });
  const c2: any = snap2.ciphers.find((c: any) => c.id === created.id);
  const dec2 = await decryptSingleCipher(c2, enc, mac);
  const draft2 = draftFromCipher(dec2 as any);
  draft2.name = 'legacy-1-web';
  const updated2 = await updateCipher(f.authedFetch as any, session, dec2 as any, draft2);
  assert.ok(updated2.revisionDate);

  // 2. nameless mismatch: sealed data present, name under wrong key
  const imp = await f.authedFetch('/api/ciphers/import', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ciphers: [sdkItem], folders: [], folderRelationships: [] }) });
  assert.equal(imp.status, 200, await imp.text());
  const snap3 = await loadVaultCoreSyncSnapshot(f.authedFetch as any, 'editfix-nameless', { integritySecret: session.symEncKey, force: true } as any);
  const sealed: any = snap3.ciphers.find((c: any) => c.data);
  const wrongName = await encryptStr('should-not-show', new Uint8Array(32).fill(9), new Uint8Array(16).fill(9));
  const mismatched = { ...sealed, name: wrongName };
  const decM = await decryptSingleCipher(mismatched, enc, mac);
  assert.equal(decM.decName, 'Bitkey regression');
  assert.equal(decM.unresolved, false);

  // 3. conflict self-heal: server copy rewritten with identical
  // plaintext (repair/re-wrap) after the editor opened; saving the
  // edit must land instead of demanding copy-and-reopen.
  f.sqlite.prepare("UPDATE ciphers SET updated_at = ? WHERE id = ?")
    .run(new Date(Date.now() - 10000).toISOString(), created.id);
  const snap4 = await loadVaultCoreSyncSnapshot(f.authedFetch as any, 'editfix-heal', { integritySecret: session.symEncKey, force: true } as any);
  const base: any = snap4.ciphers.find((c: any) => c.id === created.id);
  const baseDec = await decryptSingleCipher(base, enc, mac);
  const healDraft = draftFromCipher(baseDec as any);
  healDraft.name = 'legacy-1-healed';
  healDraft.loginPassword = 'pw-healed';
  // identical-content rewrite bumps revisionDate
  const rewriteBody = { ...base, name: await encryptStr(baseDec.decName!, enc, mac), lastKnownRevisionDate: base.revisionDate };
  delete rewriteBody.revisionDate; delete rewriteBody.creationDate; delete rewriteBody.object;
  delete rewriteBody.edit; delete rewriteBody.viewPassword; delete rewriteBody.permissions;
  delete rewriteBody.collectionIds; delete rewriteBody.attachments; delete rewriteBody.organizationId;
  delete rewriteBody.organizationUseTotp; delete rewriteBody.encryptedFor;
  resp = await f.authedFetch(`/api/ciphers/${created.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(rewriteBody) });
  assert.equal(resp.status, 200, await resp.text());
  const healed = await updateCipher(f.authedFetch as any, session, baseDec as any, healDraft);
  const healedDec = await decryptSingleCipher(healed as any, enc, mac);
  assert.equal(healedDec.decName, 'legacy-1-healed');
  assert.equal(healedDec.login?.decPassword, 'pw-healed');

  // 4. editfix2: no stale guard — even a genuinely conflicting
  // edit lands (last write wins, single-user vault); the exact CAS
  // at write time still prevents lost updates mid-request.
  f.sqlite.prepare("UPDATE ciphers SET updated_at = ? WHERE id = ?")
    .run(new Date(Date.now() - 10000).toISOString(), created.id);
  const snap5 = await loadVaultCoreSyncSnapshot(f.authedFetch as any, 'editfix-heal2', { integritySecret: session.symEncKey, force: true } as any);
  const base2: any = snap5.ciphers.find((c: any) => c.id === created.id);
  const base2Dec = await decryptSingleCipher(base2, enc, mac);
  const conflictDraft = draftFromCipher(base2Dec as any);
  conflictDraft.name = 'mine';
  const otherBody = { ...base2, name: await encryptStr('theirs', enc, mac), lastKnownRevisionDate: base2.revisionDate };
  delete otherBody.revisionDate; delete otherBody.creationDate; delete otherBody.object;
  delete otherBody.edit; delete otherBody.viewPassword; delete otherBody.permissions;
  delete otherBody.collectionIds; delete otherBody.attachments; delete otherBody.organizationId;
  delete otherBody.organizationUseTotp; delete otherBody.encryptedFor;
  resp = await f.authedFetch(`/api/ciphers/${created.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(otherBody) });
  assert.equal(resp.status, 200, await resp.text());
  const landed = await updateCipher(f.authedFetch as any, session, base2Dec as any, conflictDraft);
  assert.equal((await decryptSingleCipher(landed as any, enc, mac)).decName, 'mine');
});
