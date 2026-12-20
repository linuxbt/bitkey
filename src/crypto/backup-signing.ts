/**
 * Backup source-authentication signing (Backup V4).
 *
 * V4 encryption is end-to-end confidentiality to the user's ML-KEM public key.
 * That does NOT authenticate the source: anyone holding the public key can craft
 * a valid V4 container. This module adds a signature so a restore can tell the
 * difference between an archive produced by the trusted instance and one that was
 * forged by an attacker with write access to remote backup storage.
 *
 * The signer key is held by the Worker (Option A): it is generated on the first
 * backup and stored server-side, so unattended automatic backups keep working.
 * This stops an attacker who can only write to WebDAV/S3, but does not stop a
 * party who fully compromises Cloudflare and steals the signer private key.
 * Verification happens locally: the recovery CLI checks the signature against a
 * locally pinned signer public key before it will decrypt.
 *
 * ML-DSA-44 (FIPS 204) is used so the backup's source authenticity is
 * post-quantum, matching the ML-KEM-768 confidentiality of the payload.
 */
import { bytesToBase64Url, base64UrlToBytes } from './backup-v4/base64';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

export const BACKUP_SIGNATURE_SCHEME = 'bitkey-v4-sig-v4';
export const BACKUP_SIGNATURE_ALG = 'ML-DSA-44';

export interface BackupSignature {
  scheme: string;
  alg: string;
  signerKeyId: string;
  signature: string; // base64url of the ML-DSA-44 signature
  signedFields: {
    // keyId is the backup encryption (ML-KEM) key id.
    keyId: string;
    // signerKeyId is the ML-DSA signer key id; signing it binds the
    // signature to the exact key pair that produced it.
    signerKeyId: string;
    exportedAt: string;
    // Hash of the decrypted db.json. It is only known after decryption, which
    // lets a plaintext-restore consumer verify the signature too. db.enc is
    // already authenticated by the V4 container (chunks + manifest binding).
    dbJsonHash: string;
    archiveManifestHash: string;
    attachmentsHash: string;
  };
}

export interface BackupSignerKey {
  keyId: string;
  publicKey: Uint8Array; // ML-DSA-44 public key (1312 bytes)
  privateKey: Uint8Array; // ML-DSA-44 secret key (2560 bytes)
}

async function keyFingerprint(publicKey: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', publicKey);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Generate a new ML-DSA-44 signer keypair (Worker-held, Option A). */
export async function generateBackupSignerKey(): Promise<BackupSignerKey> {
  const { publicKey, secretKey } = ml_dsa44.keygen();
  const keyId = await keyFingerprint(publicKey);
  return { keyId, publicKey, privateKey: secretKey };
}

/** Canonical signed input. The signer and verifier must build identical bytes. */
export function buildBackupSigningDigest(signedFields: BackupSignature['signedFields']): string {
  return [
    BACKUP_SIGNATURE_SCHEME,
    signedFields.keyId,
    signedFields.signerKeyId,
    signedFields.exportedAt,
    signedFields.dbJsonHash,
    signedFields.archiveManifestHash,
    signedFields.attachmentsHash,
  ].join(' ');
}

export function signBackupDigest(privateKey: Uint8Array, signedFields: BackupSignature['signedFields']): string {
  const digest = new TextEncoder().encode(buildBackupSigningDigest(signedFields));
  return bytesToBase64Url(ml_dsa44.sign(digest, privateKey));
}

/**
 * Canonical attachment digest input. Both the Worker (at signing time) and the
 * recovery CLI (at verification time) hash every `attachments/...` entry and
 * feed the sorted `name:sha256hex` lines through this function, so an attacker
 * who swaps or corrupts an attachment blob invalidates the signature.
 */
export function buildAttachmentsDigestInput(entries: Array<{ name: string; sha256Hex: string }>): string {
  return entries
    .map((entry) => `${entry.name}:${entry.sha256Hex}`)
    .sort()
    .join('\n');
}

export function verifyBackupSignature(publicKey: Uint8Array, signatureB64Url: string, signedFields: BackupSignature['signedFields']): boolean {
  try {
    const digest = new TextEncoder().encode(buildBackupSigningDigest(signedFields));
    return ml_dsa44.verify(base64UrlToBytes(signatureB64Url), digest, publicKey);
  } catch {
    return false;
  }
}
