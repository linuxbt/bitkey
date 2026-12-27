import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index';

test('uncaught pre-router throw returns generic JSON error, not Worker exception HTML or the internal reason', async () => {
  const env: any = {
    ASSETS: { fetch: async () => { throw new Error('asset boom'); } },
    DB: {},
  };
  const ctx: any = { waitUntil() {}, passThroughOnException() {} };
  const resp = await worker.fetch(
    new Request('https://vault.example.com/foo.html'), env, ctx);
  assert.equal(resp.status, 500);
  assert.match(resp.headers.get('content-type') || '', /application\/json/);
  const body: any = await resp.json();
  assert.equal(body.error_description, 'Internal server error');
  assert.doesNotMatch(JSON.stringify(body), /asset boom/);
});
