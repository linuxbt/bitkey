import assert from 'node:assert/strict';
import test from 'node:test';
import { deleteAuthorizedDevice, deleteAuthorizedDevices, trustAuthorizedDevicePermanently, getApiKey, rotateApiKey } from '../webapp/src/lib/api/auth';
import { respondToAuthRequest } from '../webapp/src/lib/api/auth-requests';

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
