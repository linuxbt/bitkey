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
 * ML-DSA (FIPS 204) is used so the backup's source authenticity is
 * post-quantum, matching the ML-KEM confidentiality of the payload.
 *
 * Bitkey's own deployments default to the highest NIST category:
 * ML-DSA-87 (Category 5) with ML-KEM-1024 (Category 5). ML-DSA-44 remains
 * selectable for archives signed by earlier deployments, and Bitwarden's
 * official client protocol keeps its own COSE ML-DSA-44 account signatures
 * untouched because the client defines that format.
 */
import { bytesToBase64Url, base64UrlToBytes } from './backup-v4/base64';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const BACKUP_SIGNATURE_SCHEME = 'bitkey-v4-sig-v4';

export type BackupDsaAlg = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

/** Bitkey's own highest-security default. */
export const DEFAULT_BACKUP_DSA: BackupDsaAlg = 'ML-DSA-87';
export const BACKUP_SIGNATURE_ALG = DEFAULT_BACKUP_DSA;

export const BACKUP_DSA_PARAMS: Readonly<Record<BackupDsaAlg, { publicKeyBytes: number; privateKeyBytes: number }>> = Object.freeze({
  'ML-DSA-44': Object.freeze({ publicKeyBytes: 1312, privateKeyBytes: 2560 }),
  'ML-DSA-65': Object.freeze({ publicKeyBytes: 1952, privateKeyBytes: 4032 }),
  'ML-DSA-87': Object.freeze({ publicKeyBytes: 2592, privateKeyBytes: 4896 }),
});

const DSA_IMPLS = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
} as const;

export function normalizeBackupDsa(value: unknown): BackupDsaAlg | null {
  const normalized = String(value || '').trim().toUpperCase().replace(/_/g, '-');
  if (normalized === 'ML-DSA-44' || normalized === 'MLDSA44') return 'ML-DSA-44';
  if (normalized === 'ML-DSA-65' || normalized === 'MLDSA65') return 'ML-DSA-65';
  if (normalized === 'ML-DSA-87' || normalized === 'MLDSA87') return 'ML-DSA-87';
  return null;
}

/**
 * Resolve the signer algorithm. `BITKEY_PQ_SIGNATURE` wins, then
 * `BITKEY_PQ_SUITE=balanced` selects ML-DSA-44; otherwise the maximum
 * (ML-DSA-87) is used.
 */
export function backupDsaFromEnv(
  env: { BITKEY_PQ_SUITE?: string; BITKEY_PQ_SIGNATURE?: string } = {}
): BackupDsaAlg {
  const explicit = normalizeBackupDsa(env.BITKEY_PQ_SIGNATURE);
  if (explicit) return explicit;
  if (String(env.BITKEY_PQ_SUITE || '').trim().toLowerCase() === 'balanced') return 'ML-DSA-44';
  return DEFAULT_BACKUP_DSA;
}

/** Resolve the algorithm a signature declares, defaulting for pre-alg archives. */
export function resolveSignatureDsa(alg: unknown): BackupDsaAlg {
  return normalizeBackupDsa(alg) ?? 'ML-DSA-44';
}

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
  alg: BackupDsaAlg;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

async function keyFingerprint(publicKey: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', publicKey);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Generate a new signer keypair (Worker-held, Option A). */
export async function generateBackupSignerKey(alg: BackupDsaAlg = DEFAULT_BACKUP_DSA): Promise<BackupSignerKey> {
  const { publicKey, secretKey } = DSA_IMPLS[alg].keygen();
  const keyId = await keyFingerprint(publicKey);
  return { keyId, alg, publicKey, privateKey: secretKey };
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

export function signBackupDigest(
  privateKey: Uint8Array,
  signedFields: BackupSignature['signedFields'],
  alg: BackupDsaAlg = DEFAULT_BACKUP_DSA
): string {
  const digest = new TextEncoder().encode(buildBackupSigningDigest(signedFields));
  return bytesToBase64Url(DSA_IMPLS[alg].sign(digest, privateKey));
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

export function verifyBackupSignature(
  publicKey: Uint8Array,
  signatureB64Url: string,
  signedFields: BackupSignature['signedFields'],
  alg: BackupDsaAlg = DEFAULT_BACKUP_DSA
): boolean {
  try {
    if (publicKey.length !== BACKUP_DSA_PARAMS[alg].publicKeyBytes) return false;
    const digest = new TextEncoder().encode(buildBackupSigningDigest(signedFields));
    return DSA_IMPLS[alg].verify(base64UrlToBytes(signatureB64Url), digest, publicKey);
  } catch {
    return false;
  }
}
