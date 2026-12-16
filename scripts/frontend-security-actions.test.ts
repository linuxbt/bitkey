import assert from 'node:assert/strict';
import test from 'node:test';
import { deleteAuthorizedDevice, deleteAuthorizedDevices, trustAuthorizedDevicePermanently, getApiKey, rotateApiKey } from '../webapp/src/lib/api/auth';
import { respondToAuthRequest } from '../webapp/src/lib/api/auth-requests';
import { validateMasterPasswordBreached, validateMasterPasswordStrength } from '../webapp/src/lib/password-security';

test('master password gate enforces length, character classes and rejects common passwords', () => {
  assert.equal(validateMasterPasswordStrength('Admin123456'), 'txt_master_password_too_short');
  assert.equal(validateMasterPasswordStrength('1234567890123456'), 'txt_master_password_too_predictable');
  assert.equal(validateMasterPasswordStrength('adminadminadmin1A!'), 'txt_master_password_common_fragment');
  assert.equal(validateMasterPasswordStrength('correct horse battery staple'), 'txt_master_password_missing_classes');
  assert.equal(validateMasterPasswordStrength('AAAAAAAAAAAAAAA1a!'), 'txt_master_password_low_variety');
  assert.ok(validateMasterPasswordStrength('Kd9#AbcdefghiXz2!', 'abcdefghi@example.test')?.startsWith('txt_master_password_'));
  assert.equal(validateMasterPasswordStrength('Tr7!vQ9#zLmP2xKd'), null);
});

test('breach check rejects a leaked password and tolerates an unavailable service', async () => {
  const hash = '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8';
  const leaked = async (input: RequestInfo | URL) => {
    assert.ok(String(input).endsWith(hash.slice(0, 5)));
    return new Response(`0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${hash.slice(5)}:12345`);
  };
  const clean = async () => new Response('0018A45C4D1DEF81644B54AB7F969B88D65:1');
  const offline = async () => { throw new Error('network down'); };
  assert.equal(await validateMasterPasswordBreached('password', leaked as typeof fetch), 'txt_master_password_breached');
  assert.equal(await validateMasterPasswordBreached('password', clean as typeof fetch), null);
  assert.equal(await validateMasterPasswordBreached('password', offline as typeof fetch), null);
});

test('device mutation clients carry master-password proof for every stored-device target', async () => {
  const requests: Request[] = [];
  const fetcher = async (path: string | Request, init?: RequestInit) => {
    requests.push(new Request('https://vault.test' + path, init));
    return Response.json({});
  };
  await trustAuthorizedDevicePermanently(fetcher as any, 'device/id', 'derived-proof');
  await deleteAuthorizedDevice(fetcher as any, 'device/id', 'derived-proof');
  await deleteAuthorizedDevices(fetcher as any, [{ identifier: 'one', hasStoredDevice: true }, { identifier: 'two', hasStoredDevice: true }], 'derived-proof');
  assert.equal(requests.length, 4);
  for (const request of requests) {
    assert.equal(request.headers.get('content-type'), 'application/json');
    assert.deepEqual(await request.json(), { masterPasswordHash: 'derived-proof' });
  }
});

test('approval client sends derived proof while rejection does not require a password', async () => {
  const bodies: any[] = [];
  const fetcher = async (_path: unknown, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)); bodies.push(body);
    return Response.json({ id: 'request', ...body });
  };
  await respondToAuthRequest(fetcher as any, 'request', { requestApproved: true, key: '4.encrypted', deviceIdentifier: 'approver', masterPasswordHash: 'derived-proof' });
  await respondToAuthRequest(fetcher as any, 'request', { requestApproved: false, deviceIdentifier: 'approver' });
  assert.equal(bodies[0].masterPasswordHash, 'derived-proof');
  assert.equal(bodies[1].masterPasswordHash, undefined);
});

test('API-key client differentiates one-time creation, existing hidden keys and rotation', async () => {
  const responses = [{ apiKey: 'first-secret', hasApiKey: true }, { apiKey: null, hasApiKey: true }, { apiKey: 'rotated-secret', hasApiKey: true }];
  const fetcher = async (_path: unknown, init?: RequestInit) => {
    assert.deepEqual(JSON.parse(String(init?.body)), { masterPasswordHash: 'derived-proof' });
    return Response.json(responses.shift());
  };
  assert.equal(await getApiKey(fetcher as any, 'derived-proof'), 'first-secret');
  assert.equal(await getApiKey(fetcher as any, 'derived-proof'), null);
  assert.equal(await rotateApiKey(fetcher as any, 'derived-proof'), 'rotated-secret');
});
