import { useMemo } from 'preact/hooks';
import {
  type BackupExportClientProgressEvent,
  buildCompleteAdminBackupExport,
  deleteRemoteBackup,
  downloadRemoteBackup as fetchRemoteBackupPayload,
  exportBackupPublicKey,
  addTrustedBackupSignerKey,
  exportBackupSignerPublicKey,
  listTrustedBackupSignerKeys,
  removeTrustedBackupSignerKey,
  getAdminBackupSettings,
  importAdminBackup,
  inspectRemoteBackupIntegrity,
  listRemoteBackups,
  registerBackupPublicKey,
  restoreRemoteBackup as restoreRemoteBackupRequest,
  retireBackupPublicKey,
  runAdminBackupNow,
  saveAdminBackupSettings,
} from '@/lib/api/backup';
import { downloadBytesAsFile, downloadTextAsFile } from '@/lib/download';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';
import { t } from '@/lib/i18n';
import { dispatchBackupProgress } from '@/lib/backup-restore-progress';
import type { AuthedFetch } from '@/lib/api/shared';
import { stepUpProofFromInput } from '@/lib/api/auth';

interface UseBackupActionsOptions {
  authedFetch: AuthedFetch;
  onImported?: () => void;
  onRestored?: () => void;
}

export default function useBackupActions(options: UseBackupActionsOptions) {
  const { authedFetch, onImported, onRestored } = options;

  return useMemo(
    () => ({
      async exportBackup(masterPasswordHash: string, includeAttachments: boolean = false, stepUpCode?: string) {
        const generation = getLockGeneration();
        const payload = await buildCompleteAdminBackupExport(
          authedFetch,
          masterPasswordHash,
          includeAttachments,
          async (event: BackupExportClientProgressEvent) => {
            dispatchBackupProgress(event);
          },
          stepUpProofFromInput(stepUpCode)
        );
        // Locked while building the backup: do not land the download (or
        // report completion) on the lock screen.
        if (!isLockGenerationCurrent(generation)) throw new Error(t('txt_download_cancelled_locked'));
        downloadBytesAsFile(payload.bytes, payload.fileName, payload.mimeType);
        dispatchBackupProgress({
          operation: 'backup-export',
          source: 'local',
          step: 'export_complete',
          fileName: payload.fileName,
          stageTitle: 'txt_backup_export_progress_complete_title',
          stageDetail: 'txt_backup_export_progress_complete_detail',
          done: true,
          ok: true,
        });
        return {
          skippedPendingAttachments: payload.skippedPendingAttachments,
          skippedInvalidAttachments: payload.skippedInvalidAttachments,
        };
      },

      async importBackup(masterPasswordHash: string, file: File, replaceExisting: boolean = false, stepUpCode?: string, externalDestinationId?: string | null) {
        const result = await importAdminBackup(authedFetch, masterPasswordHash, file, replaceExisting, false, stepUpProofFromInput(stepUpCode), externalDestinationId);
        onImported?.();
        return result;
      },

      async importBackupAllowingChecksumMismatch(masterPasswordHash: string, file: File, replaceExisting: boolean = false, stepUpCode?: string, externalDestinationId?: string | null) {
        const result = await importAdminBackup(authedFetch, masterPasswordHash, file, replaceExisting, true, stepUpProofFromInput(stepUpCode), externalDestinationId);
        onImported?.();
        return result;
      },

      async loadSettings() {
        return getAdminBackupSettings(authedFetch);
      },

      async saveSettings(masterPasswordHash: string, settings: Parameters<typeof saveAdminBackupSettings>[2], stepUpCode?: string) {
        return saveAdminBackupSettings(authedFetch, masterPasswordHash, settings, stepUpProofFromInput(stepUpCode));
      },

      async runRemoteBackup(masterPasswordHash: string, destinationId?: string | null, stepUpCode?: string) {
        return runAdminBackupNow(authedFetch, masterPasswordHash, destinationId, stepUpProofFromInput(stepUpCode));
      },

      async listRemoteBackups(masterPasswordHash: string, destinationId: string, path: string) {
        return listRemoteBackups(authedFetch, masterPasswordHash, destinationId, path);
      },

      async downloadRemoteBackup(masterPasswordHash: string, destinationId: string, path: string, onProgress?: (percent: number | null) => void, stepUpCode?: string) {
        const generation = getLockGeneration();
        const payload = await fetchRemoteBackupPayload(authedFetch, masterPasswordHash, destinationId, path, onProgress, stepUpProofFromInput(stepUpCode));
        if (!isLockGenerationCurrent(generation)) throw new Error(t('txt_download_cancelled_locked'));
        downloadBytesAsFile(payload.bytes, payload.fileName, payload.mimeType);
      },

      async inspectRemoteBackup(masterPasswordHash: string, destinationId: string, path: string) {
        return inspectRemoteBackupIntegrity(authedFetch, masterPasswordHash, destinationId, path);
      },

      async deleteRemoteBackup(masterPasswordHash: string, destinationId: string, path: string, stepUpCode?: string) {
        await deleteRemoteBackup(authedFetch, masterPasswordHash, destinationId, path, stepUpProofFromInput(stepUpCode));
      },

      async restoreRemoteBackup(masterPasswordHash: string, destinationId: string, path: string, replaceExisting: boolean = false, stepUpCode?: string) {
        const result = await restoreRemoteBackupRequest(authedFetch, masterPasswordHash, destinationId, path, replaceExisting, false, stepUpProofFromInput(stepUpCode));
        onRestored?.();
        return result;
      },

      async restoreRemoteBackupAllowingChecksumMismatch(masterPasswordHash: string, destinationId: string, path: string, replaceExisting: boolean = false, stepUpCode?: string) {
        const result = await restoreRemoteBackupRequest(authedFetch, masterPasswordHash, destinationId, path, replaceExisting, true, stepUpProofFromInput(stepUpCode));
        onRestored?.();
        return result;
      },

      async loadBackupPublicKey() {
        return exportBackupPublicKey(authedFetch);
      },

      // Export the backup signer public key as a JSON file to pin offline
      // for restore verification. Read-only on the server: until the
      // first backup creates the signer key this rejects with a
      // "run a backup first" error, which the panel localizes. The
      // download is generation-gated like the other backup downloads.
      async exportBackupSignerPublicKey() {
        const generation = getLockGeneration();
        const signer = await exportBackupSignerPublicKey(authedFetch);
        if (!isLockGenerationCurrent(generation)) throw new Error(t('txt_download_cancelled_locked'));
        downloadTextAsFile(
          `${JSON.stringify(signer, null, 2)}\n`,
          `bitkey-backup-signer-public-key-${signer.keyId.slice(0, 8)}.json`,
          'application/json'
        );
        return signer;
      },

      async listPinnedBackupSignerKeys() {
        return listTrustedBackupSignerKeys(authedFetch);
      },

      async pinBackupSignerKey(legs: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string }, masterPasswordHash: string, stepUpCode?: string) {
        await addTrustedBackupSignerKey(authedFetch, legs, {
          masterPasswordHash,
          ...stepUpProofFromInput(stepUpCode),
        });
      },

      async removePinnedBackupSignerKey(keyId: string, masterPasswordHash: string, stepUpCode?: string) {
        await removeTrustedBackupSignerKey(authedFetch, keyId, {
          masterPasswordHash,
          ...stepUpProofFromInput(stepUpCode),
        });
      },

      async registerBackupPublicKey(publicKeyJson: string, masterPasswordHash: string, stepUpCode?: string) {
        return registerBackupPublicKey(authedFetch, publicKeyJson, masterPasswordHash, undefined, stepUpProofFromInput(stepUpCode));
      },

      async retireBackupPublicKey(keyId: string, masterPasswordHash: string, stepUpCode?: string) {
        return retireBackupPublicKey(authedFetch, keyId, masterPasswordHash, undefined, stepUpProofFromInput(stepUpCode));
      },
    }),
    [authedFetch, onImported, onRestored]
  );
}
