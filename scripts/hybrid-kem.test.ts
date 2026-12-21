import test from "node:test";
import assert from "node:assert/strict";
import {
  generateHybridKeyPair,
  hybridEncapsulate,
  hybridDecapsulate,
} from "../src/utils/hybrid-kem";
import {
  buildMlkemUserKeyBlob,
  parseMlkemPasskeyBlob,
  unlockUserKeyWithMlkem,
} from "../webapp/src/lib/hybrid-kem-passkey";
import { bytesToBase64, createXaesKey, encodeXaesKey } from "../webapp/src/lib/crypto";

test("hybrid KEM v3 roundtrip combines ML-KEM-1024 and P-384 ECDH", async () => {
  const pair = await generateHybridKeyPair();
  assert.equal(pair.mlkemPublicKey.length, 1568);
  assert.equal(pair.mlkemSecretKey.length, 3168);
  assert.equal(pair.ecdhPublicKey.length, 120);
  const result = await hybridEncapsulate(pair.mlkemPublicKey, pair.ecdhPublicKey, "passkey");
  assert.equal(result.mlkemCiphertext.length, 1568);
  assert.equal(result.ecdhCiphertext.length, 120);
  assert.equal(result.sharedSecret.length, 32);
  const recovered = await hybridDecapsulate(
    {
      mlkemCiphertext: result.mlkemCiphertext,
      ecdhCiphertext: result.ecdhCiphertext,
      mlkemPublicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    },
    pair.mlkemSecretKey,
    pair.ecdhPrivateKey,
    "passkey"
  );
  assert.deepEqual(recovered, result.sharedSecret);
});

test("hybrid KEM v3 combiner binds purpose, ciphertexts, and public keys", async () => {
  const pair = await generateHybridKeyPair();
  const other = await generateHybridKeyPair();
  const result = await hybridEncapsulate(pair.mlkemPublicKey, pair.ecdhPublicKey, "passkey");
  const base = {
    mlkemCiphertext: result.mlkemCiphertext,
    ecdhCiphertext: result.ecdhCiphertext,
    mlkemPublicKey: pair.mlkemPublicKey,
    ecdhPublicKey: pair.ecdhPublicKey,
  };
  const wrongPurpose = await hybridDecapsulate(base, pair.mlkemSecretKey, pair.ecdhPrivateKey, "backup");
  assert.notDeepEqual(wrongPurpose, result.sharedSecret);
  const wrongMlkemPk = await hybridDecapsulate(
    { ...base, mlkemPublicKey: other.mlkemPublicKey },
    pair.mlkemSecretKey,
    pair.ecdhPrivateKey,
    "passkey"
  );
  assert.notDeepEqual(wrongMlkemPk, result.sharedSecret);
  const wrongEcdhPk = await hybridDecapsulate(
    { ...base, ecdhPublicKey: other.ecdhPublicKey },
    pair.mlkemSecretKey,
    pair.ecdhPrivateKey,
    "passkey"
  );
  assert.notDeepEqual(wrongEcdhPk, result.sharedSecret);
  const tamperedCt = new Uint8Array(result.ecdhCiphertext);
  tamperedCt[tamperedCt.length - 1] ^= 1;
  await assert.rejects(
    hybridDecapsulate({ ...base, ecdhCiphertext: tamperedCt }, pair.mlkemSecretKey, pair.ecdhPrivateKey, "passkey")
  );
});

test("ML-KEM passkey blob v3 roundtrip unlocks the same user key", async () => {
  const prfKey = crypto.getRandomValues(new Uint8Array(48));
  const xaes = createXaesKey();
  const userKeyBytes = encodeXaesKey(xaes.enc, xaes.kid);
  const material = await buildMlkemUserKeyBlob(prfKey, userKeyBytes);
  assert.ok(material.mlkemEncryptedPrivateKey.startsWith("7."));
  const blob = parseMlkemPasskeyBlob(material.mlkemEncryptedUserKey);
  assert.ok(blob);
  assert.equal(blob.v, 3);
  assert.equal(blob.kem, "ML-KEM-1024+P-384-ECDH");

  const unlocked = await unlockUserKeyWithMlkem(prfKey, {
    MlkemEncryptedUserKey: material.mlkemEncryptedUserKey,
    MlkemEncryptedPrivateKey: material.mlkemEncryptedPrivateKey,
  });
  assert.equal(unlocked.symEncKey, bytesToBase64(xaes.enc));
  assert.equal(unlocked.symMacKey, bytesToBase64(xaes.kid));
});

test("ML-KEM passkey blob fails closed on a wrong PRF key", async () => {
  const prfKey = crypto.getRandomValues(new Uint8Array(48));
  const xaes = createXaesKey();
  const material = await buildMlkemUserKeyBlob(prfKey, encodeXaesKey(xaes.enc, xaes.kid));
  const wrongPrf = crypto.getRandomValues(new Uint8Array(48));
  await assert.rejects(
    unlockUserKeyWithMlkem(wrongPrf, {
      MlkemEncryptedUserKey: material.mlkemEncryptedUserKey,
      MlkemEncryptedPrivateKey: material.mlkemEncryptedPrivateKey,
    })
  );
});

test("legacy v1/v2 ML-KEM blobs no longer parse", () => {
  for (const v of [1, 2]) {
    const legacy = JSON.stringify({
      v,
      kem: "ML-KEM-1024+RSA-OAEP-SHA256",
      mlkemCt: "AA==",
      rsaCt: "AA==",
      userKey: "7.AA==",
      userKeyLabel: "bitkey-passkey-userkey",
    });
    assert.equal(parseMlkemPasskeyBlob(legacy), null);
  }
});
