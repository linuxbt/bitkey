import assert from 'node:assert/strict';
import test from 'node:test';
import { accountPasskeyCredentialToResponse, buildWebAuthnPrfOption } from '../src/utils/account-passkeys';
import * as approvals from '../src/handlers/auth-requests';
import { handleUpdateAccountPasskeyEncryption } from '../src/handlers/account-passkeys';
import {
  enableAccountPasskeyDirectUnlock, getAccountPasskeyAttestationOptions,
  getAccountPasskeyUpdateAssertionOptions, saveAccountPasskey,
} from '../webapp/src/lib/api/auth';
import type { AccountPasskeyCredential, Env } from '../src/types';

const legacyCredential: AccountPasskeyCredential = {
  id: 'credential',
  userId: 'user',
  purpose: 'login',
  name: 'test',
  publicKey: 'public',
  credentialId: 'credential-id',
  counter: 0,
  type: null,
  aaGuid: null,
  transports: [],
  encryptedUserKey: '4.legacy',
  encryptedPublicKey: '7.public',
  encryptedPrivateKey: '7.private',
  encryptedDirectUserKey: null,
  supportsPrf: true,
  createdAt: '',
  updatedAt: '',
};

test('RSA-wrapped passkey copies are never exposed as an unlock path', () => {
  // A stored legacy RSA wrap alone no longer counts as direct unlock
  // and produces no PRF decryption option, even for Bitkey Web.
  assert.equal(buildWebAuthnPrfOption(legacyCredential), null);
  assert.equal(buildWebAuthnPrfOption(legacyCredential, true), null);
  const response = accountPasskeyCredentialToResponse(legacyCredential);
  assert.equal(response.prfStatus, 1);
  assert.equal(response.encryptedPublicKey, null);
  assert.equal(response.encryptedUserKey, null);

  const directCredential = { ...legacyCredential, encryptedDirectUserKey: '7.AA==' };
  assert.equal(accountPasskeyCredentialToResponse(directCredential).prfStatus, 0);
  assert.equal(buildWebAuthnPrfOption(directCredential), null);
  assert.deepEqual(buildWebAuthnPrfOption(directCredential, true), {
    BitkeyEncryptedUserKey: '7.AA==',
    CredentialId: 'credential-id',
    Transports: [],
    Object: 'webAuthnPrfDecryptionOption',
  });
});

test('login approval auth requests are deleted; lists stay empty for polling', async () => {
  const env = {} as Env;
  const request = new Request('https://vault.example.test/api/auth-requests');
  for (const response of await Promise.all([
    approvals.handleCreateAuthRequest(request, env),
    approvals.handleCreateAdminAuthRequest(request, env, 'user', 'user@example.test'),
    approvals.handleGetAuthRequest(request, env, 'user', 'id'),
    approvals.handleGetAuthRequestResponse(request, env, 'id'),
    approvals.handleUpdateAuthRequest(request, env, 'user', 'id'),
  ])) assert.equal(response.status, 403);
  for (const list of [approvals.handleListAuthRequests, approvals.handleListPendingAuthRequests]) {
    const response = await list(request, env, 'user');
    assert.equal(response.status, 200);
    const body = await response.json() as { data: unknown[]; Data: unknown[] };
    assert.deepEqual(body.data, []);
    assert.deepEqual(body.Data, []);
  }
});

test('passkey registration and update send only direct + ML-KEM wraps', async () => {
  const options = async () => Response.json({ options: {}, token: 'challenge' });
  const create = await getAccountPasskeyAttestationOptions(options, 'proof');
  const update = await getAccountPasskeyUpdateAssertionOptions(options, 'proof', 'credential');
  assert.equal('disableLegacyRsa' in create, false);
  assert.equal('disableLegacyRsa' in update, false);
  const requests: RequestInit[] = [];
  const save = async (_path: unknown, init?: RequestInit) => {
    requests.push(init!);
    return Response.json({ id: 'credential', prfStatus: 0 });
  };
  const keySet = { encryptedDirectUserKey: '7.AA==', mlkemEncryptedUserKey: 'blob' };
  const payload = { token: create.token, deviceResponse: {}, keySet };
  await saveAccountPasskey(save, { ...payload, name: 'test', supportsPrf: true });
  await enableAccountPasskeyDirectUnlock(save, { ...payload, token: update.token });
  assert.deepEqual(requests.map(request => request.method), ['POST', 'PUT']);
  for (const request of requests) {
    const body = JSON.parse(String(request.body));
    assert.equal(body.encryptedUserKey, undefined);
    assert.equal(body.encryptedPublicKey, undefined);
    assert.equal(body.encryptedPrivateKey, undefined);
    assert.equal(body.encryptedDirectUserKey, keySet.encryptedDirectUserKey);
    assert.equal(body.mlkemEncryptedUserKey, keySet.mlkemEncryptedUserKey);
  }
});

test('passkey update rejects legacy RSA wraps before credential verification', async () => {
  const env = {} as Env;
  const legacy = { encryptedUserKey: '4.AA==', encryptedPublicKey: '7.AA==', encryptedPrivateKey: '7.AA==' };
  for (const body of [legacy, { ...legacy, encryptedDirectUserKey: '7.AA==' }, { encryptedDirectUserKey: '4.AA==' }]) {
    const request = new Request('https://vault.example.test/api/webauthn', { method: 'PUT', body: JSON.stringify(body) });
    const response = await handleUpdateAccountPasskeyEncryption(request, env, 'user');
    assert.equal(response.status, 400);
    assert.match(await response.text(), /Invalid encrypted passkey key set/);
  }
});
