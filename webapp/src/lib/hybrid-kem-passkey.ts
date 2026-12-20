import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { hybridDecapsulate, hybridEncapsulate } from '../../../src/utils/hybrid-kem';
import { bytesToBase64, base64ToBytes, encryptBw, decryptBw, hkdfExpand, parseXaesKey } from './crypto';
import { t } from './i18n';

/**
 * Hybrid KEM storage for passkey-derived vault key unwrapping.
 *
 * ML-KEM-1024 and RSA-OAEP-SHA256 run independently; their shared secrets are
 * combined with HKDF-SHA256 (IETF hybrid KEM draft). The ML-KEM ciphertext
 * plus the standard Bitwarden `4.` RSA-wrapped user key are stored in a JSON
 * blob (`mlkemEncryptedUserKey`), while the legacy fields stay unchanged so
 * official clients keep working: they only consume the RSA fields, so the
 * ML-KEM half can use Bitkey's maximum parameter set without breaking them.
 */

const HYBRID_KEM_LABEL = 'ML-KEM-1024+RSA-OAEP-SHA256';
// v2 blob: ML-KEM ciphertext + RSA-wrapped DEK, user key sealed under the hybrid secret.
// v1 blobs (ML-KEM-768) remain parseable but fall back to the RSA path when
// their ciphertext length cannot be decapsulated by ML-KEM-1024.
const USER_KEY_LABEL = 'bitkey-passkey-userkey';

export interface MlkemPasskeyBlob {
  v: 1 | 2;
  kem: typeof HYBRID_KEM_LABEL;
  mlkemCt: string;
  rsaCt: string;
  userKey: string;
  userKeyLabel: typeof USER_KEY_LABEL;
}

export interface MlkemPasskeyMaterial {
  mlkemPublicKey: string;
  mlkemEncryptedPrivateKey: string;
  mlkemEncryptedUserKey: string;
}

function serializeBlob(blob: MlkemPasskeyBlob): string {
  return JSON.stringify(blob);
}

export function parseMlkemPasskeyBlob(value: string | null | undefined): MlkemPasskeyBlob | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const blob = JSON.parse(value) as MlkemPasskeyBlob;
    if (!blob || (blob.v !== 1 && blob.v !== 2) || typeof blob.kem !== 'string' || !blob.kem.startsWith('ML-KEM-') ||
        typeof blob.mlkemCt !== 'string' || typeof blob.rsaCt !== 'string' ||
        typeof blob.userKey !== 'string' || blob.userKeyLabel !== USER_KEY_LABEL) {
      return null;
    }
    return blob;
  } catch {
    return null;
  }
}

export async function buildMlkemUserKeyBlob(
  prfKey: Uint8Array,
  userKeyBytes: Uint8Array,
  rsaPublicKey: Uint8Array
): Promise<MlkemPasskeyMaterial> {
  const seed = crypto.getRandomValues(new Uint8Array(ml_kem1024.lengths.seed!));
  const mlkemKeys = ml_kem1024.keygen(seed);
  const hybrid = await hybridEncapsulate(mlkemKeys.publicKey, rsaPublicKey, 'passkey');
  const enc = await hkdfExpand(hybrid.sharedSecret, USER_KEY_LABEL, 32);
  const kid = await hkdfExpand(hybrid.sharedSecret, `${USER_KEY_LABEL}-kid`, 16);
  const blob: MlkemPasskeyBlob = {
    v: 2,
    kem: HYBRID_KEM_LABEL,
    mlkemCt: bytesToBase64(hybrid.mlkemCiphertext),
    rsaCt: bytesToBase64(hybrid.rsaCiphertext),
    userKey: await encryptBw(userKeyBytes, enc, kid, 'bytes'),
    userKeyLabel: USER_KEY_LABEL,
  };
  return {
    mlkemPublicKey: bytesToBase64(mlkemKeys.publicKey),
    mlkemEncryptedPrivateKey: await encryptBw(mlkemKeys.secretKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'bytes'),
    mlkemEncryptedUserKey: serializeBlob(blob),
  };
}

export async function unlockUserKeyWithMlkem(
  prfKey: Uint8Array,
  option: {
    MlkemEncryptedUserKey?: string;
    MlkemEncryptedPrivateKey?: string;
    EncryptedPrivateKey?: string;
    mlkemEncryptedUserKey?: string;
    mlkemEncryptedPrivateKey?: string;
    encryptedPrivateKey?: string;
  }
): Promise<{ symEncKey: string; symMacKey: string }> {
  const blob = parseMlkemPasskeyBlob(option.MlkemEncryptedUserKey || option.mlkemEncryptedUserKey);
  const encryptedMlkemPrivateKey = option.MlkemEncryptedPrivateKey || option.mlkemEncryptedPrivateKey || '';
  // The RSA leg of the hybrid secret needs the legacy PKCS#8 private key.
  const encryptedRsaPrivateKey = option.EncryptedPrivateKey || option.encryptedPrivateKey || '';
  if (!blob || !encryptedMlkemPrivateKey || !encryptedRsaPrivateKey) {
    throw new Error(t('txt_passkey_cannot_unlock_vault'));
  }

  const mlkemSecretKey = await decryptBw(encryptedMlkemPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'bytes');
  const rsaPrivateKey = await decryptBw(encryptedRsaPrivateKey, prfKey.slice(0, 32), prfKey.slice(32, 48), 'pkcs8');
  const sharedSecret = await hybridDecapsulate(
    {
      mlkemCiphertext: base64ToBytes(blob.mlkemCt),
      rsaCiphertext: base64ToBytes(blob.rsaCt),
    },
    mlkemSecretKey,
    rsaPrivateKey,
    'passkey'
  );
  const enc = await hkdfExpand(sharedSecret, USER_KEY_LABEL, 32);
  const kid = await hkdfExpand(sharedSecret, `${USER_KEY_LABEL}-kid`, 16);
  const userKey = parseXaesKey(await decryptBw(blob.userKey, enc, kid, 'bytes'));
  return { symEncKey: bytesToBase64(userKey.enc), symMacKey: bytesToBase64(userKey.kid) };
}
