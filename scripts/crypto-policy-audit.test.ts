import assert from 'node:assert/strict';
import test from 'node:test';
import { isLegacyRsaKeyExchangeDisabled } from '../src/utils/crypto-policy';
import { accountPasskeyCredentialToResponse, buildWebAuthnPrfOption } from '../src/utils/account-passkeys';
import * as approvals from '../src/handlers/auth-requests';
import { handleUpdateAccountPasskeyEncryption } from '../src/handlers/account-passkeys';
import {
  enableAccountPasskeyDirectUnlock, getAccountPasskeyAttestationOptions,
  getAccountPasskeyUpdateAssertionOptions, saveAccountPasskey,
} from '../webapp/src/lib/api/auth';
import type { AccountPasskeyCredential, Env } from '../src/types';

test('legacy RSA key exchange stays compatible by default and accepts explicit disable values', () => {
  assert.equal(isLegacyRsaKeyExchangeDisabled({}), false);
  for (const value of ['1', 'true', 'TRUE', 'yes', 'on']) {
    assert.equal(isLegacyRsaKeyExchangeDisabled({ DISABLE_LEGACY_RSA_KEY_EXCHANGE: value }), true);
  }
  assert.equal(isLegacyRsaKeyExchangeDisabled({ DISABLE_LEGACY_RSA_KEY_EXCHANGE: '0' }), false);
});

test('the RSA switch removes legacy fields but preserves Bitkey direct passkey unlock', () => {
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
  const directCredential = {
    ...legacyCredential,
    encryptedDirectUserKey: '7.AA==',
  };

  assert.equal(buildWebAuthnPrfOption(legacyCredential)?.EncryptedPrivateKey, '7.private');
  assert.equal(buildWebAuthnPrfOption(legacyCredential, false), null);

  const oldResponse = accountPasskeyCredentialToResponse(legacyCredential, false);
  assert.equal(oldResponse.prfStatus, 1);
  assert.equal(oldResponse.encryptedPublicKey, null);
  assert.equal(oldResponse.encryptedUserKey, null);
  assert.equal(accountPasskeyCredentialToResponse(directCredential, false).prfStatus, 0);
  assert.equal(buildWebAuthnPrfOption(directCredential, false), null);
  assert.deepEqual(buildWebAuthnPrfOption(directCredential), buildWebAuthnPrfOption(legacyCredential));
  const directOption = buildWebAuthnPrfOption(directCredential, false, true);
  assert.deepEqual(buildWebAuthnPrfOption(directCredential, true, true), directOption);
  assert.deepEqual(directOption, {
    BitkeyEncryptedUserKey: '7.AA==',
    CredentialId: 'credential-id',
    Transports: [],
    Object: 'webAuthnPrfDecryptionOption',
  });
});

test('strict mode closes new and existing approval requests and keeps list polling available', async () => {
  const env = { DISABLE_LEGACY_RSA_KEY_EXCHANGE: '1' } as Env;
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

test('strict passkey registration and update send only the direct key wrap', async () => {
  const options = async () => Response.json({ options: {}, token: 'challenge', disableLegacyRsa: true });
  const create = await getAccountPasskeyAttestationOptions(options, 'proof');
  const update = await getAccountPasskeyUpdateAssertionOptions(options, 'proof', 'credential');
  assert.equal(create.disableLegacyRsa, true);
  assert.equal(update.disableLegacyRsa, true);
  const requests: RequestInit[] = [];
  const save = async (_path: unknown, init?: RequestInit) => {
    requests.push(init!);
    return Response.json({ id: 'credential', prfStatus: 0 });
  };
  const keySet = { encryptedDirectUserKey: '7.AA==' };
  const payload = { token: create.token, deviceResponse: {}, keySet };
  await saveAccountPasskey(save, { ...payload, name: 'test', supportsPrf: true });
  await enableAccountPasskeyDirectUnlock(save, { ...payload, token: update.token });
  assert.deepEqual(requests.map(request => request.method), ['POST', 'PUT']);
  for (const request of requests) {
    const body = JSON.parse(String(request.body));
    assert.deepEqual(Object.keys(body).filter(key => key.startsWith('encrypted')), ['encryptedDirectUserKey']);
    assert.equal(body.encryptedDirectUserKey, keySet.encryptedDirectUserKey);
  }
});

test('strict passkey update rejects legacy, mixed and malformed wraps before credential verification', async () => {
  const env = { DISABLE_LEGACY_RSA_KEY_EXCHANGE: '1' } as Env;
  const legacy = { encryptedUserKey: '4.AA==', encryptedPublicKey: '7.AA==', encryptedPrivateKey: '7.AA==' };
  for (const body of [legacy, { ...legacy, encryptedDirectUserKey: '7.AA==' }, { encryptedDirectUserKey: '4.AA==' }]) {
    const request = new Request('https://vault.example.test/api/webauthn', { method: 'PUT', body: JSON.stringify(body) });
    const response = await handleUpdateAccountPasskeyEncryption(request, env, 'user');
    assert.equal(response.status, 400);
    assert.match(await response.text(), /Invalid encrypted passkey key set/);
  }
});
