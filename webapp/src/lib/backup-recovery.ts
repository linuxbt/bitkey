/*
 * Backup V4 recovery-key operations that run entirely in the browser.
 * New keys are hybrid ML-KEM-1024 + P-384: both private legs are generated
 * locally, bundled and encrypted with the user's passphrase (Argon2id +
 * XAES-256-GCM, recovery file v2) and only ever handed back to the caller as
 * a recovery file. Pure ML-KEM recovery files are rejected.
 * Nothing here touches the network.
 *
 * deep1440: generation/verification delegate to the shared core
 * (src/crypto/backup-v4) instead of a browser-local copy of the
 * recovery-file format, so the two implementations cannot drift.
 */
import {
  decryptBackup,
  decryptRecoveryPrivateKeys,
  encryptHybridPrivateKeyFile,
  exportPublicKey,
  parseRecoveryFile,
  serializeRecoveryFile,
} from '../../../src/crypto/backup-v4/index';
import { generateHybridKeyPair } from '../../../src/utils/hybrid-kem';
import { base64UrlToBytes } from '../../../src/crypto/backup-v4/base64';
import { RECOVERY_PASSPHRASE_MIN_LENGTH, validateRecoveryPassphrase } from '../../../src/crypto/backup-v4/passphrase-policy';

export const BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH = RECOVERY_PASSPHRASE_MIN_LENGTH;
// Re-exported so the panel validates with the exact shared policy
// (length + uppercase/lowercase/digit/special + edge whitespace)
// instead of a length-only local check that drifted from it.
export { validateRecoveryPassphrase };

export interface BackupRecoveryKeyMaterial {
  /** backup-private.bitkey contents (JSON). Shown to the user exactly once. */
  recoveryFileJson: string;
  /** backup-public.json contents to register with the server. */
  publicKeyJson: string;
  keyId: string;
}

function validatePassphrase(passphrase: string): void {
  const error = validateRecoveryPassphrase(passphrase);
  if (error) throw new Error(error);
}

export async function generateBackupRecoveryKey(passphrase: string): Promise<BackupRecoveryKeyMaterial> {
  validatePassphrase(passphrase);
  const pair = await generateHybridKeyPair();
  try {
    const recoveryFile = await encryptHybridPrivateKeyFile(
      {
        mlkemPrivateKey: pair.mlkemSecretKey,
        ecdhPrivateKey: pair.ecdhPrivateKey,
        ecdhPublicKey: pair.ecdhPublicKey,
      },
      passphrase
    );
    const exported = await exportPublicKey({
      publicKey: pair.mlkemPublicKey,
      ecdhPublicKey: pair.ecdhPublicKey,
    });
    return {
      recoveryFileJson: serializeRecoveryFile(recoveryFile),
      publicKeyJson: exported.json,
      keyId: recoveryFile.header.keyId,
    };
  } finally {
    pair.mlkemSecretKey.fill(0);
    pair.ecdhPrivateKey.fill(0);
  }
}

export async function verifyBackupRecoveryFile(
  recoveryFileJson: string,
  passphrase: string
): Promise<{ keyId: string; publicKeyJson: string }> {
  const parsed = parseRecoveryFile(recoveryFileJson);
  const keys = await decryptRecoveryPrivateKeys(parsed, passphrase);
  try {
    const exported = await exportPublicKey({
      publicKey: keys.publicKey,
      ecdhPublicKey: keys.ecdhPublicKey,
    });
    return { keyId: keys.keyId, publicKeyJson: exported.json };
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}

export async function answerBackupKeyChallenge(
  recoveryFileJson: string,
  passphrase: string,
  containerBase64Url: string
): Promise<string> {
  const parsed = parseRecoveryFile(recoveryFileJson);
  const keys = await decryptRecoveryPrivateKeys(parsed, passphrase);
  try {
    const decrypted = await decryptBackup({
      privateKey: keys.mlkemPrivateKey,
      ecdhPrivateKey: keys.ecdhPrivateKey,
      container: base64UrlToBytes(containerBase64Url),
    });
    const challenge = decrypted.chunks[0];
    if (!challenge || challenge.length !== 32) {
      throw new Error('Invalid proof-of-possession challenge container');
    }
    return Array.from(challenge, (b) => b.toString(16).padStart(2, '0')).join('');
  } finally {
    keys.mlkemPrivateKey.fill(0);
    keys.ecdhPrivateKey.fill(0);
  }
}
