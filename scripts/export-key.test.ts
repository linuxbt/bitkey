import assert from 'node:assert/strict';
import test from 'node:test';
import { buildPlainBitwardenJsonDocument } from '../webapp/src/lib/export-formats';
import { bytesToBase64, encryptStr } from '../webapp/src/lib/crypto';

// export-key: SDK items carry a legacy item key (not XAES) beside
// outer fields and an intact sealed blob. Plaintext export used to
// abort with `item <id>.key` because unwrapXaesKey rejects the
// legacy key, even though the Web Vault displays the item via its
// sealed fallback. Export must fall back the same way, and the
// plaintext document must not carry the wrapped item key at all.
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(16).fill(2);
const sdkItem = {
  id: 'sdk-1', type: 1,
  key: '7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUAICAgICAgICAgICAgICAgKhBVgYv0Nrko2amiRGV+TzKpzC4h7OgW2U27gDWFABJn5IyMgF4g07To71X/N35+0fzL0w4Vt8YAOe5A/b6A3UdQ8gFD/GAduSsoU4zzKb3h5FNnk9CkDsPnX03f0fT+IzXE+mRHUYkrxsHUs1pw==',
  data: JSON.stringify({
    format_version: 1,
    wrapped_cek: '2.CyickrjPKoZ3gSJsvOeAvw==|ng1CQjZpRTHk5MSSE8qCJmp78+OiyYJaafHE7wwjnXrZ5NRKvofGltEx6KPU15D7P1kuEQ0j7JaxrUzHVh3KGJIO2Qw0IOsy4T9jcJKV7E8=|xdjXmdk3YtUVBWKULPyT9FOsXjLw/0oD0QOemcS9e6Y=',
    envelope: 'g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUAYNydVaJ4pYFc9RNbkrx6o6AAE4gQI6AAE4gAGhBUzYmptB4v7IVoa/K7lY8FE8fe+d5rETSVkg6dqwoYZBH8Vv0zvtuGo0hms4KAZZrGgLFGjdjST2VQGYikEjF6vs1yr35FrEq5YA2J7uuFf+mRid2ETKsQGRnw9BcIUniZ2Ijht0/n50BoqI0pb2B5UEK4QpWSdPcirAa6ztlwWwCOLMPDd/sFxNFc6wBwQi7P0czpe2v4eMH+/CRbnhW7cG2W14kJHc24cvW9EEC4Tm2arz+z+cg4YGnWF9m64rVbKFFvpOEz6VCsBnTwgDaW+Bzq280h/+GwOMRKwhOKobDr0LVJpO/Qx6k7tBEHWZ9LE9YVEX8QAyLt4ZsN8PuA==',
  }),
};

test('export-key: legacy-key SDK item with outer fields exports via sealed fallback', async () => {
  const wrongName = await encryptStr('should-not-show', new Uint8Array(32).fill(9), new Uint8Array(16).fill(9));
  const cipher: any = {
    ...sdkItem, name: wrongName, notes: null, folderId: null, favorite: false, reprompt: 0,
    login: { username: wrongName, password: null, totp: null, uris: [] },
    fields: [], passwordHistory: [],
  };
  const doc = await buildPlainBitwardenJsonDocument({
    ciphers: [cipher], folders: [],
    userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
  });
  const item = (doc.items as any[])[0];
  assert.equal(item.name, 'Bitkey regression');
  assert.equal('key' in item, false, 'plaintext export must not carry the wrapped item key');
});

test('export-key: truly damaged key without sealed blob still aborts loudly', async () => {
  // Fields under an unknown key too: the user-key retry (for a stale
  // item key beside user-key fields) cannot rescue this one either.
  const cipher: any = {
    id: 'bad-1', type: 1, key: '7.not-a-real-key', data: null,
    name: await encryptStr('x', new Uint8Array(32).fill(9), new Uint8Array(16).fill(9)),
    notes: null, folderId: null,
    favorite: false, reprompt: 0, login: null, fields: [], passwordHistory: [],
  };
  await assert.rejects(
    buildPlainBitwardenJsonDocument({
      ciphers: [cipher], folders: [],
      userEncB64: bytesToBase64(enc), userMacB64: bytesToBase64(mac),
    }),
    /item bad-1\.key/
  );
});
