// Export readiness gate.
//
// Exporting from a snapshot that has not finished loading/decrypting — or
// from a stale cached snapshot — silently produces an empty or incomplete
// file that still reports success. The export path therefore checks, in
// order:
//   1. the encrypted snapshot is actually loaded (arrays present, not the
//      `undefined` of a query that has not resolved yet),
//   2. decryption of that exact snapshot finished without error (decrypted
//      counts match encrypted counts, so no optimistic/unsettled patch is
//      missing from the encrypted side),
//   3. after a strict server revalidation (see vault-sync), the fresh
//      snapshot is non-empty.
// Anything else blocks the export with an explicit reason instead of
// downloading a misleading file.

export type VaultExportBlockReason =
  | 'not-loaded'
  | 'decrypt-incomplete'
  | 'empty';

export interface VaultExportReadinessInput {
  encryptedFolders: readonly unknown[] | undefined;
  encryptedCiphers: readonly unknown[] | undefined;
  decryptedFolderCount: number;
  decryptedCipherCount: number;
  decryptDone: boolean;
  decryptError: boolean;
}

// Pre-refresh check: is the locally held vault fully loaded and decrypted?
// Emptiness is deliberately not judged here — a stale empty cache may
// refresh into a non-empty vault, so 'empty' is only decided on the fresh
// snapshot via assessFreshVaultSnapshotForExport.
export function assessVaultExportReadiness(
  input: VaultExportReadinessInput
): VaultExportBlockReason | null {
  if (!Array.isArray(input.encryptedFolders) || !Array.isArray(input.encryptedCiphers)) {
    return 'not-loaded';
  }
  if (!input.decryptDone || input.decryptError) return 'decrypt-incomplete';
  if (
    input.decryptedFolderCount !== input.encryptedFolders.length ||
    input.decryptedCipherCount !== input.encryptedCiphers.length
  ) {
    return 'decrypt-incomplete';
  }
  return null;
}

// Post-refresh check on the server-revalidated snapshot.
export function assessFreshVaultSnapshotForExport(snapshot: {
  folders: readonly unknown[] | undefined;
  ciphers: readonly unknown[] | undefined;
}): VaultExportBlockReason | null {
  if (!Array.isArray(snapshot.folders) || !Array.isArray(snapshot.ciphers)) {
    return 'not-loaded';
  }
  if (snapshot.folders.length === 0 && snapshot.ciphers.length === 0) return 'empty';
  return null;
}
