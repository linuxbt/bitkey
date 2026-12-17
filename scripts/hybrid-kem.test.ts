import test from "node:test";
import assert from "node:assert/strict";
import { generateHybridKeyPair, hybridEncapsulate, hybridDecapsulate } from "../src/utils/hybrid-kem";

test("hybrid KEM roundtrip combines ML-KEM-768 and RSA-OAEP-SHA256", async () => {
  const pair = await generateHybridKeyPair();
  assert.equal(pair.mlkemPublicKey.length, 1184);
  assert.equal(pair.mlkemSecretKey.length, 2400);
  const result = await hybridEncapsulate(pair.mlkemPublicKey, pair.rsaPublicKey, "passkey");
  assert.equal(result.mlkemCiphertext.length, 1088);
  assert.equal(result.sharedSecret.length, 32);
  const recovered = await hybridDecapsulate(
    { mlkemCiphertext: result.mlkemCiphertext, rsaCiphertext: result.rsaCiphertext },
    pair.mlkemSecretKey,
    pair.rsaPrivateKey,
    "passkey"
  );
  assert.deepEqual(recovered, result.sharedSecret);
});

test("hybrid KEM domain separation prevents cross-purpose key reuse", async () => {
  const pair = await generateHybridKeyPair();
  const result = await hybridEncapsulate(pair.mlkemPublicKey, pair.rsaPublicKey, "passkey");
  const wrongPurpose = await hybridDecapsulate(
    { mlkemCiphertext: result.mlkemCiphertext, rsaCiphertext: result.rsaCiphertext },
    pair.mlkemSecretKey,
    pair.rsaPrivateKey,
    "backup-settings"
  );
  assert.notDeepEqual(wrongPurpose, result.sharedSecret);
});
