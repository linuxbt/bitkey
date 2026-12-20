import test from "node:test";
import assert from "node:assert/strict";
import { generateHybridKeyPair, hybridEncapsulate, hybridDecapsulate } from "../src/utils/hybrid-kem";
import { buildMlkemUserKeyBlob, parseMlkemPasskeyBlob, unlockUserKeyWithMlkem } from "../webapp/src/lib/hybrid-kem-passkey";
import { bytesToBase64, createXaesKey, encodeXaesKey } from "../webapp/src/lib/crypto";

test("hybrid KEM roundtrip combines ML-KEM-1024 and RSA-OAEP-SHA256", async () => {
  const pair = await generateHybridKeyPair();
  assert.equal(pair.mlkemPublicKey.length, 1568);
  assert.equal(pair.mlkemSecretKey.length, 3168);
  const result = await hybridEncapsulate(pair.mlkemPublicKey, pair.rsaPublicKey, "passkey");
  assert.equal(result.mlkemCiphertext.length, 1568);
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

test("ML-KEM passkey blob roundtrip unlocks the same user key", async () => {
  const pair = await generateHybridKeyPair();
  const prfKey = crypto.getRandomValues(new Uint8Array(48));
  const xaes = createXaesKey();
  const userKeyBytes = encodeXaesKey(xaes.enc, xaes.kid);
  const material = await buildMlkemUserKeyBlob(prfKey, userKeyBytes, pair.rsaPublicKey);
  assert.equal(material.mlkemPublicKey.length > 0, true);
  assert.ok(material.mlkemEncryptedPrivateKey.startsWith("7."));
  assert.ok(material.mlkemEncryptedUserKey.startsWith("{"));
  const blob = parseMlkemPasskeyBlob(material.mlkemEncryptedUserKey);
  assert.ok(blob);
  assert.equal(blob.v, 2);
  assert.equal(blob.kem, "ML-KEM-1024+RSA-OAEP-SHA256");

  const legacyEncryptedPrivateKey = await import("../webapp/src/lib/crypto").then((cryptoModule) =>
    cryptoModule.encryptBw(pair.rsaPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), "pkcs8")
  );
  const unlocked = await unlockUserKeyWithMlkem(prfKey, {
    MlkemEncryptedUserKey: material.mlkemEncryptedUserKey,
    MlkemEncryptedPrivateKey: material.mlkemEncryptedPrivateKey,
    EncryptedPrivateKey: legacyEncryptedPrivateKey,
  });
  assert.equal(unlocked.symEncKey, bytesToBase64(xaes.enc));
  assert.equal(unlocked.symMacKey, bytesToBase64(xaes.kid));
});

test("ML-KEM passkey blob fails closed on a wrong PRF key", async () => {
  const pair = await generateHybridKeyPair();
  const prfKey = crypto.getRandomValues(new Uint8Array(48));
  const xaes = createXaesKey();
  const material = await buildMlkemUserKeyBlob(prfKey, encodeXaesKey(xaes.enc, xaes.kid), pair.rsaPublicKey);
  const wrongPrf = crypto.getRandomValues(new Uint8Array(48));
  await assert.rejects(
    unlockUserKeyWithMlkem(wrongPrf, {
      MlkemEncryptedUserKey: material.mlkemEncryptedUserKey,
      MlkemEncryptedPrivateKey: material.mlkemEncryptedPrivateKey,
      EncryptedPrivateKey: material.mlkemEncryptedPrivateKey,
    })
  );
});
