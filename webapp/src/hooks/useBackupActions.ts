import { useMemo } from 'preact/hooks';
import {
  type BackupExportClientProgressEvent,
  buildCompleteAdminBackupExport,
  deleteRemoteBackup,
  downloadRemoteBackup as fetchRemoteBackupPayload,
  exportBackupPublicKey,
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
import { downloadBytesAsFile } from '@/lib/download';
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
        const payload = await buildCompleteAdminBackupExport(
          authedFetch,
          masterPasswordHash,
          includeAttachments,
          async (event: BackupExportClientProgressEvent) => {
            dispatchBackupProgress(event);
          },
          stepUpProofFromInput(stepUpCode)
        );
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
      },

      async importBackup(masterPasswordHash: string, file: File, replaceExisting: boolean = false, stepUpCode?: string) {
        const result = await importAdminBackup(authedFetch, masterPasswordHash, file, replaceExisting, false, stepUpProofFromInput(stepUpCode));
        onImported?.();
        return result;
      },

      async importBackupAllowingChecksumMismatch(masterPasswordHash: string, file: File, replaceExisting: boolean = false, stepUpCode?: string) {
        const result = await importAdminBackup(authedFetch, masterPasswordHash, file, replaceExisting, true, stepUpProofFromInput(stepUpCode));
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

      async listRemoteBackups(destinationId: string, path: string) {
        return listRemoteBackups(authedFetch, destinationId, path);
      },

      async downloadRemoteBackup(masterPasswordHash: string, destinationId: string, path: string, onProgress?: (percent: number | null) => void, stepUpCode?: string) {
        const payload = await fetchRemoteBackupPayload(authedFetch, masterPasswordHash, destinationId, path, onProgress, stepUpProofFromInput(stepUpCode));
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
