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
 * Only the highest NIST category is used: ML-DSA-87 (Category 5) with
 * ML-KEM-1024 (Category 5). There is no downgrade configuration; signatures
 * declaring any other algorithm are rejected. (Bitwarden's official client
 * protocol keeps its own COSE ML-DSA-44 account signatures untouched because
 * the client defines that format; that is a separate surface.)
 */
import { bytesToBase64Url, base64UrlToBytes } from './backup-v4/base64';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256f } from '@noble/post-quantum/slh-dsa.js';

export const BACKUP_SIGNATURE_SCHEME = 'bitkey-v4-sig-v4';

/**
 * Dual-signature scheme (slh-dual): ML-DSA-87 (lattice) AND
 * SLH-DSA-SHA2-256f (hash-based, FIPS 205 Category 5) over the same
 * canonical input, which binds the suite identifier and BOTH signer
 * key ids. Stripping the SLH leg and relabelling the archive as the
 * legacy v4 scheme fails ML-DSA verification because the v4 digest
 * (scheme constant + six fields) differs from the v5 digest.
 * Legacy v4 archives keep verifying under the frozen v4 digest.
 */
export const BACKUP_SIGNATURE_SCHEME_V5 = 'bitkey-v4-sig-v5';
export const BACKUP_SIGNATURE_SUITE = 'ML-DSA-87+SLH-DSA-SHA2-256f';

export type BackupSlhAlg = 'SLH-DSA-SHA2-256f';
export const BACKUP_SLH_ALG: BackupSlhAlg = 'SLH-DSA-SHA2-256f';
export const BACKUP_SLH_PARAMS = Object.freeze({
  publicKeyBytes: 64,
  privateKeyBytes: 128,
  signatureBytes: 49856,
});

export function normalizeBackupSlh(value: unknown): BackupSlhAlg | null {
  const normalized = String(value || '').trim().toUpperCase().replace(/_/g, '-');
  if (normalized === 'SLH-DSA-SHA2-256F' || normalized === 'SLHDSA-SHA2-256F') return BACKUP_SLH_ALG;
  return null;
}

export type BackupDsaAlg = 'ML-DSA-87';

/** Bitkey's own highest-security default. */
export const DEFAULT_BACKUP_DSA: BackupDsaAlg = 'ML-DSA-87';
export const BACKUP_SIGNATURE_ALG = DEFAULT_BACKUP_DSA;

export const BACKUP_DSA_PARAMS: Readonly<Record<BackupDsaAlg, { publicKeyBytes: number; privateKeyBytes: number }>> = Object.freeze({
  'ML-DSA-87': Object.freeze({ publicKeyBytes: 2592, privateKeyBytes: 4896 }),
});

const DSA_IMPLS = {
  'ML-DSA-87': ml_dsa87,
} as const;

export function normalizeBackupDsa(value: unknown): BackupDsaAlg | null {
  const normalized = String(value || '').trim().toUpperCase().replace(/_/g, '-');
  if (normalized === 'ML-DSA-87' || normalized === 'MLDSA87') return 'ML-DSA-87';
  return null;
}

/** Resolve the algorithm a signature declares; anything but ML-DSA-87 is rejected. */
export function resolveSignatureDsa(alg: unknown): BackupDsaAlg | null {
  return normalizeBackupDsa(alg);
}

export interface BackupSignature {
  scheme: string;
  alg: string;
  signerKeyId: string;
  signature: string; // base64url of the ML-DSA-87 signature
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
    // v5 dual-signature only: suite identifier + SLH signer key id.
    // Both are inside BOTH signatures' canonical input, so neither
    // leg can be stripped, swapped, or transplanted across keys.
    signatureSuite?: string;
    slhSignerKeyId?: string;
  };
  // v5 dual-signature only: the SLH-DSA leg. Absent on legacy v4.
  secondSignature?: {
    alg: string;
    signerKeyId: string;
    signature: string; // base64url of the SLH-DSA-SHA2-256f signature
  };
}

export interface BackupSlhSignerKey {
  keyId: string;
  alg: BackupSlhAlg;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/** Generate an independent SLH-DSA signer keypair (never seed-derived from the ML-DSA signer). */
export async function generateBackupSlhSignerKey(): Promise<BackupSlhSignerKey> {
  const { publicKey, secretKey } = slh_dsa_sha2_256f.keygen();
  const keyId = await keyFingerprint(publicKey);
  return { keyId, alg: BACKUP_SLH_ALG, publicKey, privateKey: secretKey };
}

/**
 * Canonical v5 dual-signature input, signed by BOTH legs. The ML-DSA
 * leg signs it as-is; the SLH leg signs it under its own context
 * prefix so a signature can never be replayed across legs.
 */
export function buildBackupDualSigningDigest(
  signedFields: BackupSignature['signedFields']
): string {
  return [
    BACKUP_SIGNATURE_SCHEME_V5,
    signedFields.signatureSuite || '',
    signedFields.keyId,
    signedFields.signerKeyId,
    signedFields.slhSignerKeyId || '',
    signedFields.exportedAt,
    signedFields.dbJsonHash,
    signedFields.archiveManifestHash,
    signedFields.attachmentsHash,
  ].join(' ');
}

export function signBackupDualDigestMlDsa(
  privateKey: Uint8Array,
  signedFields: BackupSignature['signedFields']
): string {
  const digest = new TextEncoder().encode(buildBackupDualSigningDigest(signedFields));
  return bytesToBase64Url(ml_dsa87.sign(digest, privateKey));
}

export function verifyBackupDualSignatureMlDsa(
  publicKey: Uint8Array,
  signatureB64Url: string,
  signedFields: BackupSignature['signedFields']
): boolean {
  try {
    if (publicKey.length !== BACKUP_DSA_PARAMS['ML-DSA-87'].publicKeyBytes) return false;
    const digest = new TextEncoder().encode(buildBackupDualSigningDigest(signedFields));
    return ml_dsa87.verify(base64UrlToBytes(signatureB64Url), digest, publicKey);
  } catch {
    return false;
  }
}

const SLH_CONTEXT = 'bitkey-v4-sig-v5/slh-dsa-sha2-256f';

export function signBackupDualDigestSlh(
  privateKey: Uint8Array,
  signedFields: BackupSignature['signedFields']
): string {
  const digest = new TextEncoder().encode(
    `${SLH_CONTEXT} ${buildBackupDualSigningDigest(signedFields)}`);
  return bytesToBase64Url(slh_dsa_sha2_256f.sign(digest, privateKey));
}

export function verifyBackupDualSignatureSlh(
  publicKey: Uint8Array,
  signatureB64Url: string,
  signedFields: BackupSignature['signedFields']
): boolean {
  try {
    if (publicKey.length !== BACKUP_SLH_PARAMS.publicKeyBytes) return false;
    const signature = base64UrlToBytes(signatureB64Url);
    if (signature.length !== BACKUP_SLH_PARAMS.signatureBytes) return false;
    const digest = new TextEncoder().encode(
      `${SLH_CONTEXT} ${buildBackupDualSigningDigest(signedFields)}`);
    return slh_dsa_sha2_256f.verify(signature, digest, publicKey);
  } catch {
    return false;
  }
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
  alg: BackupDsaAlg | null = DEFAULT_BACKUP_DSA
): boolean {
  if (!alg) return false;
  try {
    if (publicKey.length !== BACKUP_DSA_PARAMS[alg].publicKeyBytes) return false;
    const digest = new TextEncoder().encode(buildBackupSigningDigest(signedFields));
    return DSA_IMPLS[alg].verify(base64UrlToBytes(signatureB64Url), digest, publicKey);
  } catch {
    return false;
  }
}
