import assert from 'node:assert/strict';
import test from 'node:test';
import { Encoder } from 'cbor-x';
import { assertCborStructure } from '../shared/cbor-precheck';

// itemfix: deep840's CBOR pre-check never marked the root done when
// the final leaf was a simple value/float (null/bool/float), so
// valid sealed items ending in such a value were rejected as
// "Truncated CBOR" and rendered nameless/empty in the web vault.
// Data was never rewritten; decryption was blocked at display time.

const enc = new Encoder({ mapsAsObjects: true });

test('sealed-item CBOR ending in null/bool/float passes pre-check', () => {
  const samples: unknown[] = [
    { a: null },
    { a: true },
    { a: 1.5 },
    { a: undefined },
    { version: '1', content: { name: 'x', notes: null, typeData: { type: 'login', username: 'u', password: 'p', totp: null, uris: [{ uri: 'https://a.com', match: null }], fido2Credentials: [{ credentialId: 'c', discoverable: true }] } } },
    { version: '1', content: { name: 'x', typeData: { type: 'login', autofillOnPageLoad: null } } },
    [1, [2, null]],
    { a: { b: false } },
  ];
  for (const sample of samples) {
    assertCborStructure(new Uint8Array(enc.encode(sample)), { maxBytes: 4 * 1024 * 1024 });
  }
  // Raw forms: {1:null}, {1:true}, [null], tag(0) null.
  assertCborStructure(new Uint8Array([0xa1, 0x01, 0xf6]));
  assertCborStructure(new Uint8Array([0xa1, 0x01, 0xf5]));
  assertCborStructure(new Uint8Array([0x81, 0xf6]));
  assertCborStructure(new Uint8Array([0xc0, 0xf6]));
});

test('pre-check still rejects hostile/truncated CBOR', () => {
  assert.throws(() => assertCborStructure(new Uint8Array([0xa1, 0x01]))); // truncated value
  assert.throws(() => assertCborStructure(new Uint8Array([0x81, 0xf6, 0xf6]))); // trailing
  assert.throws(() => assertCborStructure(new Uint8Array([0x81, 0x81, 0x81, 0x01]), { maxDepth: 2 }));
  assert.throws(() => assertCborStructure(new Uint8Array([0xff]))); // stray break
});
