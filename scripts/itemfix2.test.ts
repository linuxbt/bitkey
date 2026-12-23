import assert from 'node:assert/strict';
import test from 'node:test';
import { assertCborStructure } from '../shared/cbor-precheck';

// itemfix2: a secure note rendered nameless/empty in the web vault.
// Two display/write paths could produce that without touching the
// stored ciphertext:
// 1. The CBOR pre-check never marked the root done when an
//    indefinite-length container/string was the final leaf inside a
//    definite container or tag, rejecting valid sealed items as
//    "Truncated CBOR" (same class as itemfix, break-byte path).
// 2. keyfix retained the stored item key while accepting content
//    encrypted under a different key (web expansion of a legacy
//    sealed item generates a fresh key; auto-repair rewrites without
//    proof). The stored fields then no longer decrypt under the
//    recorded key and the item shows nameless/empty. The server
//    cannot distinguish a re-wrap from a re-key, so it must accept
//    the incoming key together with its content (official-client
//    behavior) instead of silently mismatching them. Reprompt
//    removal / attachment metadata rewrites still take proof, and
//    presented proof is still verified.

test('sealed-item CBOR ending in indefinite container/string passes pre-check', () => {
  const samples: number[][] = [
    [0xa1, 0x61, 0x61, 0x9f, 0x01, 0xff], // {a: [_ 1]}
    [0xa1, 0x61, 0x61, 0xbf, 0x61, 0x62, 0x01, 0xff], // {a: {_ b: 1}}
    [0xa1, 0x61, 0x61, 0x7f, 0x61, 0x62, 0xff], // {a: (_ "b")}
    [0xa1, 0x61, 0x61, 0x5f, 0x41, 0x01, 0xff], // {a: (_ h'01')}
    [0x81, 0xbf, 0x61, 0x61, 0x01, 0xff], // [{_ a: 1}]
    [0xc0, 0x9f, 0x01, 0xff], // tag(0) [_ 1]
    [0x9f, 0x01, 0xff], // [_ 1] root indefinite (already passed)
  ];
  for (const sample of samples) {
    assertCborStructure(new Uint8Array(sample), { maxBytes: 4 * 1024 * 1024 });
  }
});

test('pre-check still rejects hostile/truncated CBOR', () => {
  assert.throws(() => assertCborStructure(new Uint8Array([0xa1, 0x61, 0x61, 0x9f, 0x01]))); // unclosed indefinite
  assert.throws(() => assertCborStructure(new Uint8Array([0xa1, 0x61, 0x61, 0x9f, 0x01, 0xff, 0x01]))); // trailing
  assert.throws(() => assertCborStructure(new Uint8Array([0x81, 0xff]))); // break in definite array
});
