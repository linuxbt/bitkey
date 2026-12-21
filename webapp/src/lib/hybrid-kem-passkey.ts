import {
  generateHybridKeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
} from '../../../src/utils/hybrid-kem';
import { bytesToBase64, base64ToBytes, encryptBw, decryptBw, hkdfExpand, parseXaesKey } from './crypto';
import { t } from './i18n';

/**
 * Hybrid KEM storage for passkey-derived vault key unwrapping.
 *
 * v3 (current): ML-KEM-1024 + P-384 ECDH with the CFRG-style HKDF combiner
 * (extract+expand, info binds ciphertexts and recipient public keys). The
 * blob is self-contained: both ciphertexts, both recipient public keys
 * (bound into the combiner), and the P-384 private key sealed under the
 * PRF-derived key. The ML-KEM secret key stays in the separate
 * `mlkemEncryptedPrivateKey` field as before.
 *
 * The pre-v3 ML-KEM + RSA-2048-OAEP format (v1/v2) is not read; only
 * v3 blobs parse and unlock.
 *
 * The standard Bitwarden RSA fields are generated separately and stay
 * unchanged, so official clients keep working; they never read this blob.
 */

const HYBRID_KEM_LABEL_V3 = 'ML-KEM-1024+P-384-ECDH';
const USER_KEY_LABEL = 'bitkey-passkey-userkey';

export interface MlkemPasskeyBlobV3 {
  v: 3;
  kem: typeof HYBRID_KEM_LABEL_V3;
  mlkemCt: string;
  ecdhCt: string;
  mlkemPk: string;
  ecdhPk: string;
  ecdhEncryptedPrivateKey: string;
  userKey: string;
  userKeyLabel: typeof USER_KEY_LABEL;
}

export type MlkemPasskeyBlob = MlkemPasskeyBlobV3;

export interface MlkemPasskeyMaterial {
  mlkemPublicKey: string;
  mlkemEncryptedPrivateKey: string;
  mlkemEncryptedUserKey: string;
}

export function parseMlkemPasskeyBlob(value: string | null | undefined): MlkemPasskeyBlob | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const blob = JSON.parse(value) as MlkemPasskeyBlob;
    if (!blob || typeof blob.kem !== 'string' || !blob.kem.startsWith('ML-KEM-') ||
        typeof blob.mlkemCt !== 'string' || typeof blob.userKey !== 'string' ||
        blob.userKeyLabel !== USER_KEY_LABEL) {
      return null;
    }
    if (blob.v === 3) {
      if (blob.kem !== HYBRID_KEM_LABEL_V3 ||
          typeof blob.ecdhCt !== 'string' || typeof blob.mlkemPk !== 'string' ||
          typeof blob.ecdhPk !== 'string' || typeof blob.ecdhEncryptedPrivateKey !== 'string') {
        return null;
      }
      return blob;
    }
    return null;
  } catch {
    return null;
  }
}

export async function buildMlkemUserKeyBlob(
  prfKey: Uint8Array,
  userKeyBytes: Uint8Array
): Promise<MlkemPasskeyMaterial> {
  const pair = await generateHybridKeyPair();
  const hybrid = await hybridEncapsulate(pair.mlkemPublicKey, pair.ecdhPublicKey, 'passkey');
  const enc = await hkdfExpand(hybrid.sharedSecret, USER_KEY_LABEL, 32);
  const kid = await hkdfExpand(hybrid.sharedSecret, `${USER_KEY_LABEL}-kid`, 16);
  const blob: MlkemPasskeyBlobV3 = {
    v: 3,
    kem: HYBRID_KEM_LABEL_V3,
    mlkemCt: bytesToBase64(hybrid.mlkemCiphertext),
    ecdhCt: bytesToBase64(hybrid.ecdhCiphertext),
    mlkemPk: bytesToBase64(pair.mlkemPublicKey),
    ecdhPk: bytesToBase64(pair.ecdhPublicKey),
    ecdhEncryptedPrivateKey: await encryptBw(pair.ecdhPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'pkcs8'),
    userKey: await encryptBw(userKeyBytes, enc, kid, 'bytes'),
    userKeyLabel: USER_KEY_LABEL,
  };
  return {
    mlkemPublicKey: bytesToBase64(pair.mlkemPublicKey),
    mlkemEncryptedPrivateKey: await encryptBw(pair.mlkemSecretKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'bytes'),
    mlkemEncryptedUserKey: JSON.stringify(blob),
  };
}

export async function unlockUserKeyWithMlkem(
  prfKey: Uint8Array,
  option: {
    MlkemEncryptedUserKey?: string;
    MlkemEncryptedPrivateKey?: string;
    mlkemEncryptedUserKey?: string;
    mlkemEncryptedPrivateKey?: string;
  }
): Promise<{ symEncKey: string; symMacKey: string }> {
  const blob = parseMlkemPasskeyBlob(option.MlkemEncryptedUserKey || option.mlkemEncryptedUserKey);
  const encryptedMlkemPrivateKey = option.MlkemEncryptedPrivateKey || option.mlkemEncryptedPrivateKey || '';
  if (!blob || !encryptedMlkemPrivateKey) {
    throw new Error(t('txt_passkey_cannot_unlock_vault'));
  }

  const mlkemSecretKey = await decryptBw(encryptedMlkemPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'bytes');
  const ecdhPrivateKey = await decryptBw(blob.ecdhEncryptedPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'pkcs8');
  const sharedSecret = await hybridDecapsulate(
    {
      mlkemCiphertext: base64ToBytes(blob.mlkemCt),
      ecdhCiphertext: base64ToBytes(blob.ecdhCt),
      mlkemPublicKey: base64ToBytes(blob.mlkemPk),
      ecdhPublicKey: base64ToBytes(blob.ecdhPk),
    },
    mlkemSecretKey,
    ecdhPrivateKey,
    'passkey'
  );
  const enc = await hkdfExpand(sharedSecret, USER_KEY_LABEL, 32);
  const kid = await hkdfExpand(sharedSecret, `${USER_KEY_LABEL}-kid`, 16);
  const userKey = parseXaesKey(await decryptBw(blob.userKey, enc, kid, 'bytes'));
  return { symEncKey: bytesToBase64(userKey.enc), symMacKey: bytesToBase64(userKey.kid) };
}
