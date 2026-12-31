import { createPortal } from 'preact/compat';
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import ConfirmDialog, { useDialogFocusTrap, useDialogLifecycle } from '@/components/ConfirmDialog';
import { installDirtyDraftLinkGuard } from '@/lib/dirty-draft-navigation';
import {
  type AdminBackupImportResponse,
  type AdminBackupRunResponse,
  type AdminBackupSettings,
  type BackupFileIntegrityCheckResult,
  type BackupDestinationRecord,
  type BackupDestinationType,
  type BackupPublicKeyResponse,
  type BackupSignerPublicKeyResponse,
  type BackupTrustedSignerKey,
  type RemoteBackupBrowserResponse,
  type RemoteBackupIntegrityResponse,
  setPendingRestoreConfirmation,
  verifyBackupFileIntegrity,
} from '@/lib/api/backup';
import {
  REMOTE_BROWSER_ITEMS_PER_PAGE,
  compareRemoteItems,
  createDraftBackupSettings,
  createDraftDestinationRecord,
  formatDateTime,
  getDestinationById,
  getFirstVisibleDestinationId,
  getRemoteBrowserCacheKey,
  getVisibleDestinations,
  invalidateRemoteBrowserCacheForDestination,
  isReplaceRequiredError,
  loadPersistedRemoteBrowserState,
  persistRemoteBrowserState,
} from '@/lib/backup-center';
import { BACKUP_PROGRESS_EVENT, type BackupProgressDetail, type BackupProgressOperation } from '@/lib/backup-restore-progress';
import { RECOMMENDED_PROVIDERS } from '@/lib/backup-recommendations';
import { t } from '@/lib/i18n';
import { localizeBackupWarning } from '@/lib/backup-warning-i18n';
import { BackupDestinationDetail } from './backup-center/BackupDestinationDetail';
import { BackupDestinationSidebar } from './backup-center/BackupDestinationSidebar';
import { BackupOperationsSidebar } from './backup-center/BackupOperationsSidebar';
import { BackupRecoveryKeyPanel } from './backup-center/BackupRecoveryKeyPanel';
import { BackupSignerKeyPanel } from './backup-center/BackupSignerKeyPanel';

interface BackupCenterPageProps {
  currentUserId: string | null;
  stepUpRequired?: boolean;
  onExport: (masterPassword: string, includeAttachments?: boolean, stepUpCode?: string) => Promise<{ skippedPendingAttachments: number; skippedInvalidAttachments: number }>;
  onImport: (masterPassword: string, file: File, replaceExisting?: boolean, stepUpCode?: string, externalDestinationId?: string | null) => Promise<AdminBackupImportResponse>;
  onImportAllowingChecksumMismatch: (masterPassword: string, file: File, replaceExisting?: boolean, stepUpCode?: string, externalDestinationId?: string | null) => Promise<AdminBackupImportResponse>;
  onLoadSettings: () => Promise<AdminBackupSettings>;
  onSaveSettings: (masterPassword: string, settings: AdminBackupSettings, stepUpCode?: string) => Promise<AdminBackupSettings>;
  onRunRemoteBackup: (masterPassword: string, destinationId?: string | null, stepUpCode?: string) => Promise<AdminBackupRunResponse>;
  onListRemoteBackups: (masterPassword: string, destinationId: string, path: string) => Promise<RemoteBackupBrowserResponse>;
  onDownloadRemoteBackup: (masterPassword: string, destinationId: string, path: string, onProgress?: (percent: number | null) => void, stepUpCode?: string) => Promise<void>;
  onInspectRemoteBackup: (masterPassword: string, destinationId: string, path: string) => Promise<RemoteBackupIntegrityResponse>;
  onDeleteRemoteBackup: (masterPassword: string, destinationId: string, path: string, stepUpCode?: string) => Promise<void>;
  onRestoreRemoteBackup: (masterPassword: string, destinationId: string, path: string, replaceExisting?: boolean, stepUpCode?: string) => Promise<AdminBackupImportResponse>;
  onRestoreRemoteBackupAllowingChecksumMismatch: (masterPassword: string, destinationId: string, path: string, replaceExisting?: boolean, stepUpCode?: string) => Promise<AdminBackupImportResponse>;
  onLoadBackupPublicKey: () => Promise<BackupPublicKeyResponse>;
  onExportBackupSignerPublicKey: () => Promise<BackupSignerPublicKeyResponse>;
  onListPinnedBackupSignerKeys: () => Promise<BackupTrustedSignerKey[]>;
  onPinBackupSignerKey: (legs: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string }, masterPassword: string, stepUpCode?: string) => Promise<void>;
  onRemovePinnedBackupSignerKey: (keyId: string, masterPassword: string, stepUpCode?: string) => Promise<void>;
  onRegisterBackupPublicKey: (publicKeyJson: string, masterPassword: string, stepUpCode?: string) => Promise<BackupPublicKeyResponse>;
  onRetireBackupPublicKey: (keyId: string, masterPassword: string, stepUpCode?: string) => Promise<BackupPublicKeyResponse>;
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
}

type PendingRestoreIntegrity =
  | { source: 'local'; fileName: string; result: BackupFileIntegrityCheckResult }
  | { source: 'remote'; fileName: string; path: string; result: BackupFileIntegrityCheckResult; guidance?: string };

type PendingBackupVerification =
  | { action: 'export' }
  | { action: 'saveSettings' }
  | { action: 'deleteDestination'; destinationId: string; settings: AdminBackupSettings }
  | { action: 'import'; replaceExisting: boolean; allowChecksumMismatch: boolean; knownIntegrity?: BackupFileIntegrityCheckResult }
  | { action: 'runRemoteBackup' }
  | { action: 'listRemote'; destinationId: string; path: string }
  | { action: 'downloadRemote'; path: string }
  | { action: 'deleteRemote'; destinationId: string; path: string }
  | { action: 'restoreRemote'; path: string; replaceExisting: boolean; allowChecksumMismatch: boolean; knownIntegrity?: BackupFileIntegrityCheckResult };

interface BackupProgressPhase {
  titleKey: string;
  detailKey: string;
}

interface BackupProgressState {
  operation: BackupProgressOperation;
  source: 'local' | 'remote' | null;
  includeAttachments: boolean;
  fileLabel: string;
  startedAt: number;
  phaseIndex: number;
  phases: BackupProgressPhase[];
  currentTitleKey: string;
  currentDetailKey: string;
}

const LOCAL_RESTORE_PHASES: BackupProgressPhase[] = [
  { titleKey: 'txt_backup_restore_progress_local_upload_title', detailKey: 'txt_backup_restore_progress_local_upload_detail' },
  { titleKey: 'txt_backup_restore_progress_local_shadow_title', detailKey: 'txt_backup_restore_progress_local_shadow_detail' },
  { titleKey: 'txt_backup_restore_progress_local_data_title', detailKey: 'txt_backup_restore_progress_local_data_detail' },
  { titleKey: 'txt_backup_restore_progress_local_files_title', detailKey: 'txt_backup_restore_progress_local_files_detail' },
  { titleKey: 'txt_backup_restore_progress_local_finalize_title', detailKey: 'txt_backup_restore_progress_local_finalize_detail' },
];

const REMOTE_RESTORE_PHASES: BackupProgressPhase[] = [
  { titleKey: 'txt_backup_restore_progress_remote_fetch_title', detailKey: 'txt_backup_restore_progress_remote_fetch_detail' },
  { titleKey: 'txt_backup_restore_progress_remote_shadow_title', detailKey: 'txt_backup_restore_progress_remote_shadow_detail' },
  { titleKey: 'txt_backup_restore_progress_remote_data_title', detailKey: 'txt_backup_restore_progress_remote_data_detail' },
  { titleKey: 'txt_backup_restore_progress_remote_files_title', detailKey: 'txt_backup_restore_progress_remote_files_detail' },
  { titleKey: 'txt_backup_restore_progress_remote_finalize_title', detailKey: 'txt_backup_restore_progress_remote_finalize_detail' },
];

const EXPORT_PROGRESS_PHASES: BackupProgressPhase[] = [
  { titleKey: 'txt_backup_archive_progress_collect_title', detailKey: 'txt_backup_archive_progress_collect_detail' },
  { titleKey: 'txt_backup_archive_progress_package_title', detailKey: 'txt_backup_archive_progress_package_detail' },
  { titleKey: 'txt_backup_archive_progress_ready_title', detailKey: 'txt_backup_archive_progress_ready_detail' },
  { titleKey: 'txt_backup_export_progress_save_title', detailKey: 'txt_backup_export_progress_save_detail' },
];

const EXPORT_WITH_ATTACHMENTS_PROGRESS_PHASES: BackupProgressPhase[] = [
  { titleKey: 'txt_backup_archive_progress_collect_title', detailKey: 'txt_backup_archive_progress_collect_with_attachments_detail' },
  { titleKey: 'txt_backup_archive_progress_package_title', detailKey: 'txt_backup_archive_progress_package_with_attachments_detail' },
  { titleKey: 'txt_backup_archive_progress_ready_title', detailKey: 'txt_backup_archive_progress_ready_detail' },
  { titleKey: 'txt_backup_export_progress_fetch_attachments_title', detailKey: 'txt_backup_export_progress_fetch_attachments_detail' },
  { titleKey: 'txt_backup_export_progress_rebuild_title', detailKey: 'txt_backup_export_progress_rebuild_detail' },
  { titleKey: 'txt_backup_export_progress_save_title', detailKey: 'txt_backup_export_progress_save_detail' },
];

const REMOTE_RUN_PROGRESS_PHASES: BackupProgressPhase[] = [
  { titleKey: 'txt_backup_remote_run_progress_prepare_title', detailKey: 'txt_backup_remote_run_progress_prepare_detail' },
  { titleKey: 'txt_backup_archive_progress_collect_title', detailKey: 'txt_backup_archive_progress_collect_with_attachments_detail' },
  { titleKey: 'txt_backup_archive_progress_package_title', detailKey: 'txt_backup_archive_progress_package_with_attachments_detail' },
  { titleKey: 'txt_backup_remote_run_progress_sync_attachments_title', detailKey: 'txt_backup_remote_run_progress_sync_attachments_detail' },
  { titleKey: 'txt_backup_remote_run_progress_upload_title', detailKey: 'txt_backup_remote_run_progress_upload_detail' },
  { titleKey: 'txt_backup_remote_run_progress_verify_title', detailKey: 'txt_backup_remote_run_progress_verify_detail' },
  { titleKey: 'txt_backup_remote_run_progress_cleanup_title', detailKey: 'txt_backup_remote_run_progress_cleanup_detail' },
];

function buildSkippedImportMessage(result: AdminBackupImportResponse): string | null {
  const parts: string[] = [];
  const skipped = result.skipped;
  if (skipped && skipped.attachments) {
    parts.push(t('txt_backup_restore_skipped_summary', {
      reason: skipped.reason || t('txt_backup_restore_skipped_reason_default'),
      attachments: String(skipped.attachments),
    }));
  }
  // deep5520: restore warnings reach the operator here.
  // deep31440: known server warning shapes are localized; unknown
  // ones pass through verbatim.
  for (const warning of result.warnings || []) {
    if (warning) parts.push(localizeBackupWarning(warning));
  }
  return parts.length ? parts.join(' | ') : null;
}

function buildIntegrityStatusMessage(result: BackupFileIntegrityCheckResult, options?: { remote?: boolean }): string {
  if (!result.hasChecksumPrefix) {
    return t(options?.remote ? 'txt_backup_remote_restore_completed_without_checksum' : 'txt_backup_restore_completed_without_checksum');
  }
  return t(options?.remote ? 'txt_backup_remote_restore_completed_verified' : 'txt_backup_restore_completed_verified');
}

function buildIntegrityWarningMessage(entry: PendingRestoreIntegrity): string {
  if (entry.source === 'remote') {
    return t('txt_backup_remote_restore_checksum_warning_message', {
      name: entry.fileName,
      expected: entry.result.expectedPrefix || '-----',
      actual: entry.result.actualPrefix,
    });
  }
  return t('txt_backup_restore_checksum_warning_message', {
    name: entry.fileName,
    expected: entry.result.expectedPrefix || '-----',
    actual: entry.result.actualPrefix,
  });
}

// closeout P1-8: local restore confirmations name the manifest
// completeness warnings the remote inspect already surfaces —
// skipped attachments (this backup does not contain them) and a
// missing inner encryption layer (restore uploads plaintext).
function buildLocalManifestWarnings(result: BackupFileIntegrityCheckResult | null | undefined): string {
  if (!result) return '';
  const warnings: string[] = [];
  if (result.skippedPendingAttachments) {
    warnings.push(t('txt_backup_warn_skipped_pending', {
      count: String(result.skippedPendingAttachments),
    }));
  }
  if (result.skippedInvalidAttachments) {
    warnings.push(t('txt_backup_warn_skipped_invalid', {
      count: String(result.skippedInvalidAttachments),
    }));
  }
  if (result.innerEncryption !== 'xaes-256-gcm-v1') {
    warnings.push(t('txt_backup_warn_no_inner_layer'));
  }
  return warnings.length ? ` ${warnings.join(' ')}` : '';
}

function buildExportedAtMessage(result: BackupFileIntegrityCheckResult | null | undefined): string {
  if (!result) return '';
  if (!result.exportedAt) return t('txt_backup_restore_exported_at_unknown');
  if (result.exportedAtStale) {
    return t('txt_backup_restore_exported_at_stale', {
      exportedAt: formatDateTime(result.exportedAt),
      days: String(result.exportedAtAgeDays ?? '?'),
    });
  }
  return t('txt_backup_restore_exported_at', { exportedAt: formatDateTime(result.exportedAt) });
}

function getBackupProgressPhases(
  operation: BackupProgressOperation,
  source: 'local' | 'remote' | null,
  includeAttachments: boolean
): BackupProgressPhase[] {
  if (operation === 'backup-restore') {
    return source === 'remote' ? REMOTE_RESTORE_PHASES : LOCAL_RESTORE_PHASES;
  }
  if (operation === 'backup-export') {
    return includeAttachments ? EXPORT_WITH_ATTACHMENTS_PROGRESS_PHASES : EXPORT_PROGRESS_PHASES;
  }
  return REMOTE_RUN_PROGRESS_PHASES;
}

// deep37440: dirty check for the selected destination. Runtime is
// operational metadata (last run/success/error), not user config, so
// it is excluded — a scheduled run updating runtime must not make
// an untouched draft look unsaved.
function destinationConfigKey(destination: BackupDestinationRecord): string {
  return JSON.stringify({
    name: destination.name,
    type: destination.type,
    includeAttachments: destination.includeAttachments,
    destination: destination.destination,
    schedule: destination.schedule,
  });
}

function getBackupProgressTitleKey(state: BackupProgressState): string {
  if (state.operation === 'backup-export') return 'txt_backup_export_progress_title';
  if (state.operation === 'backup-remote-run') return 'txt_backup_remote_run_progress_title';
  return state.source === 'remote'
    ? 'txt_backup_restore_progress_remote_title'
    : 'txt_backup_restore_progress_local_title';
}

export default function BackupCenterPage(props: BackupCenterPageProps) {
  const persistedRemoteStateRef = useRef(loadPersistedRemoteBrowserState(props.currentUserId));
  const persistedRemoteStateUserIdRef = useRef(props.currentUserId);
  const persistedRemoteState = persistedRemoteStateRef.current;
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  // deep25440: generation guard for the async local-file integrity
  // check — selecting file B while file A is still being inspected
  // must not let A's late result open a restore dialog for B.
  const localFileCheckGenerationRef = useRef(0);
  // deep37440: generation guard for loadRemoteBrowser — a slow
  // listing for destination/path A must not apply (cache, page,
  // refreshed-at, error toast, loading flag) after a newer listing
  // for B started, nor resurrect a listing a save/delete just
  // invalidated.
  const remoteBrowserLoadGenerationRef = useRef(0);
  const restoreProgressTimerRef = useRef<number | null>(null);
  const restoreProgressPendingRef = useRef<BackupProgressState | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportIncludeAttachments, setExportIncludeAttachments] = useState(false);
  const [importing, setImporting] = useState(false);
  const [loadingSettings, setLoadingSettings] = useState(true);
  const [savingSettings, setSavingSettings] = useState(false);
  const [runningRemoteBackup, setRunningRemoteBackup] = useState(false);
  const [loadingRemoteBrowser, setLoadingRemoteBrowser] = useState(false);
  const [downloadingRemotePath, setDownloadingRemotePath] = useState('');
  const [downloadingRemotePercent, setDownloadingRemotePercent] = useState<number | null>(null);
  const [restoringRemotePath, setRestoringRemotePath] = useState('');
  const [deletingRemotePath, setDeletingRemotePath] = useState('');
  const [, setLocalError] = useState('');
  const [restoreProgress, setRestoreProgress] = useState<BackupProgressState | null>(null);
  const [restoreElapsedSeconds, setRestoreElapsedSeconds] = useState(0);
  // deep18240: the progress overlay is a modal dialog like the other
  // standalone dialogs (import summary, password history, TOTP QR):
  // initial focus moves inside, Tab wraps, focus restores on close.
  const restoreProgressTrap = useDialogFocusTrap<HTMLElement>(!!restoreProgress);
  // deep49440 D8: the progress overlay is modal like the other
  // standalone dialogs, so it takes the body scroll lock too
  // (useDialogLifecycle with no cancel: a restore in flight is not
  // Escape-cancellable, only scroll-locked).
  useDialogLifecycle(!!restoreProgress, null);
  const [confirmLocalRestoreOpen, setConfirmLocalRestoreOpen] = useState(false);
  const [confirmReplaceOpen, setConfirmReplaceOpen] = useState(false);
  const [confirmRemoteReplaceOpen, setConfirmRemoteReplaceOpen] = useState(false);
  const [confirmIntegrityWarningOpen, setConfirmIntegrityWarningOpen] = useState(false);
  const [confirmDeleteDestinationOpen, setConfirmDeleteDestinationOpen] = useState(false);
  // deep49440 D2: discard confirmation for unsaved destination drafts.
  const [discardDraftConfirmOpen, setDiscardDraftConfirmOpen] = useState(false);
  const pendingDiscardActionRef = useRef<(() => void) | null>(null);
  // deep49440 C1: includes.attachments of the remote archive being
  // restored (the replace dialog opens after the integrity result
  // itself has been consumed by the exportedAt/replace flow).
  const [remoteRestoreIncludesAttachments, setRemoteRestoreIncludesAttachments] = useState<boolean | null>(null);
  const [confirmRemoteDeleteOpen, setConfirmRemoteDeleteOpen] = useState(false);
  const [pendingBackupVerification, setPendingBackupVerification] = useState<PendingBackupVerification | null>(null);
  const [backupPasswordValue, setBackupPasswordValue] = useState('');
  const [backupStepUpCode, setBackupStepUpCode] = useState('');
  const [backupPasswordError, setBackupPasswordError] = useState('');
  const [backupPasswordSubmitting, setBackupPasswordSubmitting] = useState(false);
  const [pendingRestoreIntegrity, setPendingRestoreIntegrity] = useState<PendingRestoreIntegrity | null>(null);
  const [pendingLocalIntegrity, setPendingLocalIntegrity] = useState<BackupFileIntegrityCheckResult | null>(null);
  // Destination holding the external attachment blobs for a local
  // external-archive import; sent as externalDestinationId so the
  // server fetches/hash-verifies them (deep360 MH2).
  const [externalDestinationId, setExternalDestinationId] = useState('');
  const [pendingExportedAtConfirm, setPendingExportedAtConfirm] = useState<{
    path: string;
    replaceExisting: boolean;
    allowChecksumMismatch: boolean;
    integrity: BackupFileIntegrityCheckResult;
    guidance?: string;
  } | null>(null);
  const confirmedExportedAtRef = useRef<{ path: string; exportedAt: string } | null>(null);
  const [pendingRemoteRestorePath, setPendingRemoteRestorePath] = useState('');
  const [pendingRemoteDeletePath, setPendingRemoteDeletePath] = useState('');
  const [savedSettings, setSavedSettings] = useState<AdminBackupSettings | null>(null);
  const [settings, setSettings] = useState<AdminBackupSettings>(createDraftBackupSettings);
  const [selectedDestinationId, setSelectedDestinationId] = useState<string | null>(persistedRemoteState.selectedDestinationId);
  const [selectedProviderId, setSelectedProviderId] = useState<string | null>(null);
  const [remoteBrowserCache, setRemoteBrowserCache] = useState<Record<string, RemoteBackupBrowserResponse>>(persistedRemoteState.cache);
  const [remoteBrowserPathByDestination, setRemoteBrowserPathByDestination] = useState<Record<string, string>>(persistedRemoteState.pathByDestination);
  const [remoteBrowserPageByKey, setRemoteBrowserPageByKey] = useState<Record<string, number>>(persistedRemoteState.pageByKey);
  const [remoteBrowserRefreshedAt, setRemoteBrowserRefreshedAt] = useState<Record<string, number>>(persistedRemoteState.refreshedAt || {});
  const [showAddChooser, setShowAddChooser] = useState(false);
  // 'unknown' until the recovery-key check settles; only a confirmed
  // missing key blocks enabling remote backup (server enforces the same).
  const [recoveryKeyState, setRecoveryKeyState] = useState<'unknown' | 'active' | 'none'>('unknown');

  const visibleDestinations = getVisibleDestinations(settings);
  const selectedDestination = getDestinationById(settings, selectedDestinationId);
  const savedSelectedDestination = getDestinationById(savedSettings, selectedDestinationId);
  const selectedDestinationIsSaved = !!savedSelectedDestination;
  // deep37440: run/browse act on the saved destination server-side;
  // unsaved draft edits are not what will be used.
  const selectedDestinationDirty = !!selectedDestination && !!savedSelectedDestination
    && destinationConfigKey(selectedDestination) !== destinationConfigKey(savedSelectedDestination);
  // deep49440 D2: any unsaved destination draft (edited, newly added
  // or deleted-but-unsaved) is lost when the page unmounts, so
  // leaving via a shell link or refresh/close must ask first, like
  // the vault/Send editors. Runtime metadata is excluded via
  // destinationConfigKey, so a scheduled run does not look dirty.
  const destinationDraftsDirty = !!savedSettings
    && JSON.stringify(settings.destinations.map((d) => [d.id, destinationConfigKey(d)]).sort())
      !== JSON.stringify(savedSettings.destinations.map((d) => [d.id, destinationConfigKey(d)]).sort());
  // deep127440 batchB: a selected restore file is unsaved page
  // state too — leaving silently dropped the selection (and any
  // integrity check already run on it).
  const pageDraftDirty = destinationDraftsDirty || !!selectedFile;
  const destinationDraftsDirtyRef = useRef(false);
  destinationDraftsDirtyRef.current = pageDraftDirty;
  const requestDiscardDestinationDrafts = useCallback((action: () => void): void => {
    if (!destinationDraftsDirtyRef.current) {
      action();
      return;
    }
    pendingDiscardActionRef.current = action;
    setDiscardDraftConfirmOpen(true);
  }, []);
  useEffect(() => {
    if (!pageDraftDirty || typeof window === 'undefined') return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [pageDraftDirty]);
  useEffect(
    () => installDirtyDraftLinkGuard(
      () => destinationDraftsDirtyRef.current,
      requestDiscardDestinationDrafts
    ),
    [requestDiscardDestinationDrafts]
  );
  const disableWhileBusy = exporting || importing || savingSettings || runningRemoteBackup || backupPasswordSubmitting;
  const currentRemoteBrowserPath = savedSelectedDestination ? (remoteBrowserPathByDestination[savedSelectedDestination.id] || '') : '';
  const currentRemoteBrowserKey = savedSelectedDestination ? getRemoteBrowserCacheKey(savedSelectedDestination.id, currentRemoteBrowserPath) : '';
  const remoteBrowser = currentRemoteBrowserKey ? remoteBrowserCache[currentRemoteBrowserKey] || null : null;
  const remoteBrowserItems = remoteBrowser?.items || [];
  const remoteBrowserTotalPages = Math.max(1, Math.ceil(remoteBrowserItems.length / REMOTE_BROWSER_ITEMS_PER_PAGE));
  const currentRemoteBrowserPage = Math.min(remoteBrowserPageByKey[currentRemoteBrowserKey] || 1, remoteBrowserTotalPages);
  const remoteBrowserVisibleItems = remoteBrowserItems.slice(
    (currentRemoteBrowserPage - 1) * REMOTE_BROWSER_ITEMS_PER_PAGE,
    currentRemoteBrowserPage * REMOTE_BROWSER_ITEMS_PER_PAGE
  );

  const selectedRecommendedProvider = RECOMMENDED_PROVIDERS.find((provider) => provider.id === selectedProviderId) || null;
  const recommendedWebDavProviders = RECOMMENDED_PROVIDERS.filter((provider) => provider.protocol === 'webdav');
  const recommendedS3Providers = RECOMMENDED_PROVIDERS.filter((provider) => provider.protocol === 's3');
  const remoteBackupBlocked = recoveryKeyState === 'none';
  const canRunSelectedDestination = !!selectedDestination && selectedDestinationIsSaved && !remoteBackupBlocked;
  const canBrowseSelectedDestination = !!savedSelectedDestination;
  const backupPasswordPromptTitle =
    pendingBackupVerification?.action === 'export'
      ? t('txt_backup_export')
      : pendingBackupVerification?.action === 'saveSettings' || pendingBackupVerification?.action === 'deleteDestination'
        ? t('txt_backup_save_settings')
        : pendingBackupVerification?.action === 'runRemoteBackup'
          ? t('txt_backup_run_manual')
        : pendingBackupVerification?.action === 'listRemote'
          ? t('txt_backup_remote_title')
        : pendingBackupVerification?.action === 'downloadRemote'
          ? t('txt_backup_remote_download')
          : pendingBackupVerification?.action === 'deleteRemote'
            ? t('txt_delete')
            : pendingBackupVerification?.action === 'restoreRemote'
              ? t('txt_backup_import')
              : t('txt_backup_import');

  function openBackupPasswordPrompt(request: PendingBackupVerification): void {
    setPendingBackupVerification(request);
    setBackupPasswordValue('');
    setBackupStepUpCode('');
    setBackupPasswordError('');
  }

  function showActionError(error: unknown, fallback: string): string {
    const message = error instanceof Error ? error.message : fallback;
    setLocalError(message);
    if (backupPasswordSubmitting || pendingBackupVerification) {
      setBackupPasswordError(message);
    }
    props.onNotify('error', message);
    return message;
  }

  useEffect(() => {
    let cancelled = false;
    setLoadingSettings(true);
    void props.onLoadSettings()
      .then((loaded) => {
        if (cancelled) return;
        setSavedSettings(loaded);
        setSettings(loaded);
        const nextSelectedDestinationId =
          (persistedRemoteState.selectedDestinationId
            && getVisibleDestinations(loaded).some((destination) => destination.id === persistedRemoteState.selectedDestinationId)
            ? persistedRemoteState.selectedDestinationId
            : null)
          || getFirstVisibleDestinationId(loaded);
        setSelectedDestinationId(nextSelectedDestinationId);
        setLocalError('');
      })
      .catch((error) => {
        if (cancelled) return;
        const message = error instanceof Error ? error.message : t('txt_backup_settings_load_failed');
        setLocalError(message);
        props.onNotify('error', message);
      })
      .finally(() => {
        if (!cancelled) setLoadingSettings(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    void props.onLoadBackupPublicKey()
      .then((response) => {
        if (!cancelled) setRecoveryKeyState(response.keyId ? 'active' : 'none');
      })
      .catch((error) => {
        if (cancelled) return;
        const message = error instanceof Error ? error.message : '';
        if (/no active backup public key/i.test(message)) setRecoveryKeyState('none');
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    // deep1200: only persist for the user this page mounted as. A
    // logout/user switch must not re-write this user's cached remote
    // listing under the next (or anonymous) identity after App's
    // lock/logout sweep cleared it.
    if (!props.currentUserId || props.currentUserId !== persistedRemoteStateUserIdRef.current) return;
    persistRemoteBrowserState(props.currentUserId, {
      cache: remoteBrowserCache,
      pathByDestination: remoteBrowserPathByDestination,
      pageByKey: remoteBrowserPageByKey,
      selectedDestinationId,
      refreshedAt: remoteBrowserRefreshedAt,
    });
  }, [props.currentUserId, remoteBrowserCache, remoteBrowserPageByKey, remoteBrowserPathByDestination, remoteBrowserRefreshedAt, selectedDestinationId]);

  useEffect(() => () => {
    // deep37440: an in-flight listing must not toast or write cache
    // state after the page unmounts (logout/lock).
    remoteBrowserLoadGenerationRef.current += 1;
  }, []);

  // No auto-load on mount/destination change: listing now requires the
  // master password, so it only runs on an explicit refresh (password
  // prompt) or reusing the password just entered for a run/delete. A
  // cached listing stays visible until then.

  useEffect(() => {
    if (!restoreProgress) {
      setRestoreElapsedSeconds(0);
      return;
    }
    setRestoreElapsedSeconds(Math.max(0, Math.floor((Date.now() - restoreProgress.startedAt) / 1000)));
    const tickTimer = window.setInterval(() => {
      setRestoreElapsedSeconds(Math.max(0, Math.floor((Date.now() - restoreProgress.startedAt) / 1000)));
    }, 1000);
    return () => window.clearInterval(tickTimer);
  }, [restoreProgress]);

  useEffect(() => {
    const handleProgress = (event: Event) => {
      const detail = (event as CustomEvent<BackupProgressDetail>).detail;
      if (!detail) return;
      const pending = restoreProgressPendingRef.current;
      const operation = detail.operation || pending?.operation || 'backup-restore';
      const source = (detail.source || pending?.source || null) as 'local' | 'remote' | null;
      const includeAttachments = pending?.includeAttachments || false;
      const phases = getBackupProgressPhases(operation, source, includeAttachments);
      const matchedPhaseIndex = phases.findIndex((phase) => phase.titleKey === detail.stageTitle);
      const phaseIndex = matchedPhaseIndex >= 0 ? matchedPhaseIndex : 0;
      const nextState: BackupProgressState = {
        operation,
        source,
        includeAttachments,
        fileLabel: detail.fileName || pending?.fileLabel || '',
        startedAt: pending?.operation === operation
          ? pending.startedAt
          : Date.now(),
        phaseIndex,
        phases,
        currentTitleKey: detail.stageTitle || phases[Math.max(0, phaseIndex)].titleKey,
        currentDetailKey: detail.stageDetail || phases[Math.max(0, phaseIndex)].detailKey,
      };
      restoreProgressPendingRef.current = nextState;
      if (restoreProgressTimerRef.current === null) {
        setRestoreProgress(nextState);
      }
      if (detail.done) {
        window.setTimeout(() => {
          setRestoreProgress((current) => (
            current && current.fileLabel === (detail.fileName || current.fileLabel) ? null : current
          ));
          setRestoreElapsedSeconds(0);
        }, detail.ok === false ? 1200 : 900);
      }
    };
    window.addEventListener(BACKUP_PROGRESS_EVENT, handleProgress as EventListener);
    return () => window.removeEventListener(BACKUP_PROGRESS_EVENT, handleProgress as EventListener);
  }, []);

  function updateSettings(mutator: (current: AdminBackupSettings) => AdminBackupSettings) {
    setSettings((current) => {
      const next = mutator(current);
      if (selectedDestinationId && !next.destinations.some((destination) => destination.id === selectedDestinationId)) {
        setSelectedDestinationId(getFirstVisibleDestinationId(next));
      }
      return next;
    });
  }

  function updateSelectedDestination(mutator: (destination: BackupDestinationRecord) => BackupDestinationRecord) {
    if (!selectedDestinationId) return;
    updateSettings((current) => ({
      ...current,
      destinations: current.destinations.map((destination) => (
        destination.id === selectedDestinationId ? mutator(destination) : destination
      )),
    }));
  }

  async function loadRemoteBrowser(
    masterPassword: string,
    destinationId: string,
    path: string = '',
    options?: { force?: boolean }
  ): Promise<boolean> {
    const cacheKey = getRemoteBrowserCacheKey(destinationId, path);
    // deep37440: only the latest load may apply its result. A
    // superseded load reports success to its caller (the newer
    // load owns the outcome and any error toast) and touches no
    // state — including the loading flag the newer load still owns.
    const generation = remoteBrowserLoadGenerationRef.current + 1;
    remoteBrowserLoadGenerationRef.current = generation;
    setRemoteBrowserPathByDestination((current) => ({ ...current, [destinationId]: path }));
    if (!options?.force && remoteBrowserCache[cacheKey]) {
      setLoadingRemoteBrowser(false);
      return true;
    }

    setLoadingRemoteBrowser(true);
    try {
      const browser = await props.onListRemoteBackups(masterPassword, destinationId, path);
      if (generation !== remoteBrowserLoadGenerationRef.current) return true;
      const nextBrowser = {
        ...browser,
        items: browser.items.slice().sort(compareRemoteItems),
      };
      setRemoteBrowserCache((current) => ({ ...current, [cacheKey]: nextBrowser }));
      setRemoteBrowserPageByKey((current) => ({ ...current, [cacheKey]: 1 }));
      setRemoteBrowserRefreshedAt((current) => ({ ...current, [cacheKey]: Date.now() }));
      return true;
    } catch (error) {
      if (generation !== remoteBrowserLoadGenerationRef.current) return true;
      const message = error instanceof Error ? error.message : t('txt_backup_remote_load_failed');
      setLocalError(message);
      if (pendingBackupVerification?.action === 'listRemote') {
        setBackupPasswordError(message);
      }
      props.onNotify('error', message);
      return false;
    } finally {
      if (generation === remoteBrowserLoadGenerationRef.current) {
        setLoadingRemoteBrowser(false);
      }
    }
  }

  function requestRemoteBrowserLoad(destinationId: string, path: string = ''): void {
    // deep37440: browsing lists the saved destination, not the
    // unsaved draft being edited — say so before the password prompt.
    if (destinationId === selectedDestinationId && selectedDestinationDirty) {
      props.onNotify('warning', t('txt_backup_remote_saved_basis'));
    }
    setRemoteBrowserPathByDestination((current) => ({ ...current, [destinationId]: path }));
    openBackupPasswordPrompt({ action: 'listRemote', destinationId, path });
  }

  function showRemoteBrowserPath(destinationId: string, path: string = ''): void {
    setRemoteBrowserPathByDestination((current) => ({ ...current, [destinationId]: path }));
  }

  function buildSettingsPayloadForSelectedDestination(): AdminBackupSettings {
    if (!selectedDestinationId || !selectedDestination) {
      return savedSettings || { destinations: [] };
    }
    const persistedDestinations = (savedSettings?.destinations || []).filter((destination) => destination.id !== selectedDestinationId);
    return {
      destinations: [...persistedDestinations, selectedDestination],
    };
  }

  function applySavedDestinationToDrafts(saved: AdminBackupSettings, destinationId: string | null) {
    if (!destinationId) {
      setSettings((current) => ({
        destinations: current.destinations.filter((destination) => !savedSettings?.destinations.some((savedDestination) => savedDestination.id === destination.id)),
      }));
      return;
    }
    const savedDestination = getDestinationById(saved, destinationId);
    setSettings((current) => ({
      destinations: current.destinations.map((destination) => (
        destination.id === destinationId && savedDestination ? savedDestination : destination
      )),
    }));
  }

  function resetSelectedFile() {
    localFileCheckGenerationRef.current += 1;
    setSelectedFile(null);
    setPendingLocalIntegrity(null);
    setExternalDestinationId('');
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  function resetPendingIntegrityWarning() {
    setPendingRestoreIntegrity(null);
    setConfirmIntegrityWarningOpen(false);
  }

  function startRestoreProgress(
    operation: BackupProgressOperation,
    fileLabel: string,
    options?: { source?: 'local' | 'remote' | null; includeAttachments?: boolean; delayMs?: number }
  ) {
    if (restoreProgressTimerRef.current !== null) {
      window.clearTimeout(restoreProgressTimerRef.current);
      restoreProgressTimerRef.current = null;
    }
    setRestoreElapsedSeconds(0);
    const source = options?.source || null;
    const includeAttachments = !!options?.includeAttachments;
    const phases = getBackupProgressPhases(operation, source, includeAttachments);
    restoreProgressPendingRef.current = {
      operation,
      source,
      includeAttachments,
      fileLabel,
      startedAt: Date.now(),
      phaseIndex: 0,
      phases,
      currentTitleKey: phases[0].titleKey,
      currentDetailKey: phases[0].detailKey,
    };
    restoreProgressTimerRef.current = window.setTimeout(() => {
      restoreProgressTimerRef.current = null;
      if (!restoreProgressPendingRef.current) return;
      setRestoreProgress(restoreProgressPendingRef.current);
    }, options?.delayMs ?? 480);
  }

  function clearRestoreProgress() {
    if (restoreProgressTimerRef.current !== null) {
      window.clearTimeout(restoreProgressTimerRef.current);
      restoreProgressTimerRef.current = null;
    }
    restoreProgressPendingRef.current = null;
    setRestoreProgress(null);
    setRestoreElapsedSeconds(0);
  }

  async function inspectLocalBackupFile(file: File): Promise<BackupFileIntegrityCheckResult> {
    // deep1440: reject oversize local files before reading them
    // whole (server archive cap is 64 MiB).
    if (file.size > 64 * 1024 * 1024) {
      throw new Error(t('txt_import_file_too_large', { size: 64 }));
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    return verifyBackupFileIntegrity(bytes, file.name || '');
  }

  async function inspectRemoteBackupFile(masterPassword: string, destinationId: string, path: string): Promise<PendingRestoreIntegrity> {
    const payload = await props.onInspectRemoteBackup(masterPassword, destinationId, path);
    const guidance = [
      payload.externalAttachmentGuidance || '',
      ...(payload.warnings || []),
    ].filter(Boolean).map((warning) => localizeBackupWarning(warning)).join(' ');
    return {
      source: 'remote',
      path,
      fileName: payload.fileName || path.split('/').pop() || path,
      result: {
        ...payload.integrity,
        attachmentStorage: payload.attachmentStorage || payload.integrity.attachmentStorage,
        externalAttachmentCount: payload.externalAttachmentCount ?? payload.integrity.externalAttachmentCount,
        includesAttachments: payload.includesAttachments ?? payload.integrity.includesAttachments ?? null,
      },
      ...(guidance ? { guidance } : {}),
    };
  }

  function handleAddDestination(type: BackupDestinationType) {
    updateSettings((current) => {
      const nextDestination = createDraftDestinationRecord(type, current.destinations.filter((destination) => destination.type === type).length + 1);
      setSelectedProviderId(null);
      setSelectedDestinationId(nextDestination.id);
      return {
        ...current,
        destinations: [...current.destinations, nextDestination],
      };
    });
    setShowAddChooser(false);
  }

  async function handleDeleteDestination() {
    if (!selectedDestinationId || savingSettings) return;
    const destinationIdToDelete = selectedDestinationId;
    const nextSettings: AdminBackupSettings = {
      destinations: (savedSettings?.destinations || []).filter((destination) => destination.id !== destinationIdToDelete),
    };

    openBackupPasswordPrompt({ action: 'deleteDestination', destinationId: destinationIdToDelete, settings: nextSettings });
    setConfirmDeleteDestinationOpen(false);
  }

  async function executeDeleteDestination(masterPassword: string, destinationIdToDelete: string, payload: AdminBackupSettings, stepUpCode?: string): Promise<boolean> {
    setSavingSettings(true);
    setLocalError('');
    try {
      const saved = await props.onSaveSettings(masterPassword, payload, stepUpCode);
      // deep37440: an in-flight listing for the deleted destination
      // must not resurrect its cache entry below.
      remoteBrowserLoadGenerationRef.current += 1;
      setLoadingRemoteBrowser(false);
      const nextDraftDestinations = settings.destinations.filter((destination) => destination.id !== destinationIdToDelete);
      const nextSelected = getFirstVisibleDestinationId({ destinations: nextDraftDestinations }) || getFirstVisibleDestinationId(saved);
      setSavedSettings(saved);
      setSettings({ destinations: nextDraftDestinations });
      setRemoteBrowserCache((current) => invalidateRemoteBrowserCacheForDestination(
        destinationIdToDelete,
        current,
        remoteBrowserPathByDestination,
        remoteBrowserPageByKey
      ).cache);
      setRemoteBrowserPathByDestination((current) => Object.fromEntries(Object.entries(current).filter(([key]) => key !== destinationIdToDelete)));
      setRemoteBrowserPageByKey((current) => Object.fromEntries(Object.entries(current).filter(([key]) => !key.startsWith(`${destinationIdToDelete}:`))));
      setRemoteBrowserRefreshedAt((current) => Object.fromEntries(Object.entries(current).filter(([key]) => !key.startsWith(`${destinationIdToDelete}:`))));
      setSelectedDestinationId(nextSelected);
      setConfirmDeleteDestinationOpen(false);
      props.onNotify('success', t('txt_backup_destination_deleted'));
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_settings_save_failed'));
      return false;
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleExport() {
    if (exporting) return;
    openBackupPasswordPrompt({ action: 'export' });
  }

  async function executeExport(masterPassword: string, stepUpCode?: string): Promise<boolean> {
    setLocalError('');
    setExporting(true);
    try {
      startRestoreProgress('backup-export', t('txt_backup_export'), { source: 'local', includeAttachments: exportIncludeAttachments });
      const skipped = await props.onExport(masterPassword, exportIncludeAttachments, stepUpCode);
      props.onNotify('success', t('txt_backup_export_success'));
      // deep5280: skipped pending attachments are not in the archive.
      if (skipped.skippedPendingAttachments > 0) {
        props.onNotify('warning', t('txt_backup_export_skipped_pending_warning', {
          count: String(skipped.skippedPendingAttachments),
        }));
      }
      // deep43440 D5: same for invalid-id/blob rows.
      if (skipped.skippedInvalidAttachments > 0) {
        props.onNotify('warning', t('txt_backup_export_skipped_invalid_warning', {
          count: String(skipped.skippedInvalidAttachments),
        }));
      }
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_export_failed'));
      window.setTimeout(() => clearRestoreProgress(), 1200);
      return false;
    } finally {
      setExporting(false);
    }
  }

  async function runLocalRestore(
    replaceExisting: boolean,
    allowChecksumMismatch: boolean = false,
    knownIntegrity?: BackupFileIntegrityCheckResult
  ) {
    if (importing) return;
    if (!selectedFile) {
      const message = t('txt_backup_file_required');
      setLocalError(message);
      props.onNotify('error', message);
      return;
    }
    // deep25440: close the confirm/integrity dialogs underneath
    // before the password prompt opens — stacked modals left the
    // lower dialog live (focus trap / cancel) behind the prompt.
    setConfirmLocalRestoreOpen(false);
    setConfirmReplaceOpen(false);
    setConfirmIntegrityWarningOpen(false);
    openBackupPasswordPrompt({
      action: 'import',
      replaceExisting,
      allowChecksumMismatch,
      knownIntegrity,
    });
  }

  async function executeLocalRestore(
    masterPassword: string,
    replaceExisting: boolean,
    allowChecksumMismatch: boolean = false,
    knownIntegrity?: BackupFileIntegrityCheckResult,
    stepUpCode?: string
  ): Promise<boolean> {
    if (importing) return false;
    if (!selectedFile) {
      const message = t('txt_backup_file_required');
      setLocalError(message);
      setBackupPasswordError(message);
      props.onNotify('error', message);
      return false;
    }
    setLocalError('');
    setConfirmLocalRestoreOpen(false);
    setConfirmReplaceOpen(false);
    setConfirmIntegrityWarningOpen(false);
    setImporting(true);
    try {
      const integrity = knownIntegrity || await inspectLocalBackupFile(selectedFile);
      startRestoreProgress('backup-restore', selectedFile.name || t('txt_backup_import'), {
        source: 'local',
        delayMs: replaceExisting ? 480 : 1400,
      });
      // The confirmation dialog already showed this exportedAt; echo it
      // to the server, which refuses a missing/mismatched confirmation.
      if (integrity.exportedAt) {
        setPendingRestoreConfirmation(selectedFile.name, integrity.exportedAt);
      }
      const externalId = integrity.attachmentStorage === 'external' ? externalDestinationId || null : null;
      const result = allowChecksumMismatch
        ? await props.onImportAllowingChecksumMismatch(masterPassword, selectedFile, replaceExisting, stepUpCode, externalId)
        : await props.onImport(masterPassword, selectedFile, replaceExisting, stepUpCode, externalId);
      props.onNotify('success', `${buildIntegrityStatusMessage(integrity)} ${t('txt_backup_restore_success_relogin')}`);
      const skippedMessage = buildSkippedImportMessage(result);
      if (skippedMessage) props.onNotify('warning', skippedMessage);
      resetSelectedFile();
      setConfirmLocalRestoreOpen(false);
      setConfirmReplaceOpen(false);
      resetPendingIntegrityWarning();
      return true;
    } catch (error) {
      if (!replaceExisting && isReplaceRequiredError(error)) {
        clearRestoreProgress();
        setConfirmLocalRestoreOpen(false);
        setConfirmReplaceOpen(true);
        return true;
      }
      showActionError(error, t('txt_backup_restore_failed'));
      window.setTimeout(() => clearRestoreProgress(), 1200);
      return false;
    } finally {
      setImporting(false);
    }
  }

  async function handleSaveSettings() {
    if (savingSettings) return;
    openBackupPasswordPrompt({ action: 'saveSettings' });
  }

  async function executeSaveSettings(masterPassword: string, stepUpCode?: string): Promise<boolean> {
    const payload = buildSettingsPayloadForSelectedDestination();
    const destinationIdToInvalidate = selectedDestinationId;
    setSavingSettings(true);
    setLocalError('');
    try {
      const saved = await props.onSaveSettings(masterPassword, payload, stepUpCode);
      const nextSelected =
        (selectedDestinationId && saved.destinations.some((destination) => destination.id === selectedDestinationId) && selectedDestinationId)
        || getFirstVisibleDestinationId(saved)
        || null;
      setSavedSettings(saved);
      applySavedDestinationToDrafts(saved, nextSelected);
      // deep37440: an in-flight listing against the pre-save config
      // must not repopulate the cache invalidated below.
      remoteBrowserLoadGenerationRef.current += 1;
      setLoadingRemoteBrowser(false);
      if (destinationIdToInvalidate) {
        setRemoteBrowserCache((current) => Object.fromEntries(Object.entries(current).filter(([key]) => !key.startsWith(`${destinationIdToInvalidate}:`))));
        setRemoteBrowserPathByDestination((current) => Object.fromEntries(Object.entries(current).filter(([key]) => key !== destinationIdToInvalidate)));
        setRemoteBrowserPageByKey((current) => Object.fromEntries(Object.entries(current).filter(([key]) => !key.startsWith(`${destinationIdToInvalidate}:`))));
        setRemoteBrowserRefreshedAt((current) => Object.fromEntries(Object.entries(current).filter(([key]) => !key.startsWith(`${destinationIdToInvalidate}:`))));
      }
      setSelectedDestinationId(nextSelected);
      props.onNotify('success', t('txt_backup_settings_saved'));
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_settings_save_failed'));
      return false;
    } finally {
      setSavingSettings(false);
    }
  }

  function handleToggleSelectedSchedule() {
    if (!selectedDestination) return;
    // Turning a schedule off stays allowed; turning one on needs a key.
    if (remoteBackupBlocked && !selectedDestination.schedule.enabled) return;
    updateSelectedDestination((destination) => ({
      ...destination,
      schedule: {
        ...destination.schedule,
        enabled: !destination.schedule.enabled,
      },
    }));
  }

  async function handleRunRemoteBackup() {
    if (!selectedDestination || runningRemoteBackup || remoteBackupBlocked) return;
    // deep37440: the run uses the saved destination server-side,
    // not unsaved draft edits — say so before the password prompt.
    if (selectedDestinationDirty) {
      props.onNotify('warning', t('txt_backup_remote_run_saved_basis'));
    }
    openBackupPasswordPrompt({ action: 'runRemoteBackup' });
  }

  async function executeRunRemoteBackup(masterPassword: string, stepUpCode?: string): Promise<boolean> {
    if (!selectedDestination) return false;
    setRunningRemoteBackup(true);
    setLocalError('');
    try {
      startRestoreProgress('backup-remote-run', selectedDestination.name || t('txt_backup_run_now'), {
        source: 'remote',
        includeAttachments: !!selectedDestination.includeAttachments,
      });
      const result = await props.onRunRemoteBackup(masterPassword, selectedDestination.id, stepUpCode);
      setSavedSettings(result.settings);
      // deep37440: the run used the saved config; unsaved draft
      // edits (warned about before the prompt) must survive it.
      // Only the run's runtime state merges into the draft.
      const ranDestination = getDestinationById(result.settings, selectedDestination.id);
      setSettings((current) => ({
        destinations: current.destinations.map((destination) => (
          destination.id === selectedDestination.id && ranDestination
            ? { ...destination, runtime: ranDestination.runtime }
            : destination
        )),
      }));
      setSelectedDestinationId(selectedDestination.id);
      await loadRemoteBrowser(masterPassword, selectedDestination.id, currentRemoteBrowserPath, { force: true });
      props.onNotify('success', t('txt_backup_remote_run_success_verified', { name: result.result.fileName }));
      // deep1320: prune/size warnings are surfaced, not hidden
      // behind the success toast.
      // deep37440: sizeWarnings are fixed English operator strings
      // like the restore warnings — localize the known shapes.
      const pruneWarnings = [
        result.result.pruneError || '',
        ...(result.result.sizeWarnings || []).map((warning) => localizeBackupWarning(warning)),
      ].filter(Boolean);
      if (pruneWarnings.length) {
        props.onNotify('warning', t('txt_backup_remote_run_prune_warning', { detail: pruneWarnings.join(' | ') }));
      }
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_remote_run_failed'));
      window.setTimeout(() => clearRestoreProgress(), 1200);
      return false;
    } finally {
      setRunningRemoteBackup(false);
    }
  }

  async function handleDownloadRemote(path: string) {
    openBackupPasswordPrompt({ action: 'downloadRemote', path });
  }

  async function executeDownloadRemote(masterPassword: string, path: string, stepUpCode?: string): Promise<boolean> {
    if (!savedSelectedDestination) return false;
    setDownloadingRemotePath(path);
    setDownloadingRemotePercent(null);
    setLocalError('');
    try {
      await props.onDownloadRemoteBackup(masterPassword, savedSelectedDestination.id, path, setDownloadingRemotePercent, stepUpCode);
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_remote_download_failed'));
      return false;
    } finally {
      setDownloadingRemotePath('');
      setDownloadingRemotePercent(null);
    }
  }

  async function handleDeleteRemote(path: string) {
    if (deletingRemotePath) return;
    if (!savedSelectedDestination) return;
    openBackupPasswordPrompt({ action: 'deleteRemote', destinationId: savedSelectedDestination.id, path });
    setConfirmRemoteDeleteOpen(false);
  }

  async function executeDeleteRemote(masterPassword: string, destinationId: string, path: string, stepUpCode?: string): Promise<boolean> {
    if (deletingRemotePath) return false;
    setDeletingRemotePath(path);
    setLocalError('');
    try {
      await props.onDeleteRemoteBackup(masterPassword, destinationId, path, stepUpCode);
      setConfirmRemoteDeleteOpen(false);
      setPendingRemoteDeletePath('');
      await loadRemoteBrowser(masterPassword, destinationId, remoteBrowserPathByDestination[destinationId] || '', { force: true });
      props.onNotify('success', t('txt_backup_remote_delete_success'));
      return true;
    } catch (error) {
      showActionError(error, t('txt_backup_remote_delete_failed'));
      return false;
    } finally {
      setDeletingRemotePath('');
    }
  }

  async function handleSelectedLocalFile(nextFile: File | null) {
    const generation = localFileCheckGenerationRef.current + 1;
    localFileCheckGenerationRef.current = generation;
    setSelectedFile(nextFile);
    setPendingLocalIntegrity(null);
    setLocalError('');
    resetPendingIntegrityWarning();
    setConfirmLocalRestoreOpen(false);
    if (!nextFile) return;

    try {
      const integrity = await inspectLocalBackupFile(nextFile);
      if (generation !== localFileCheckGenerationRef.current) return;
      setPendingLocalIntegrity(integrity);
      if (integrity.attachmentStorage === 'external') {
        // Default to the currently selected saved destination; the
        // confirm dialog lets the admin pick the one holding the blobs.
        setExternalDestinationId(savedSelectedDestination?.id || '');
      }
      if (!integrity.matches) {
        setPendingRestoreIntegrity({
          source: 'local',
          fileName: nextFile.name,
          result: integrity,
        });
        setConfirmIntegrityWarningOpen(true);
        return;
      }
      setConfirmLocalRestoreOpen(true);
    } catch (error) {
      if (generation !== localFileCheckGenerationRef.current) return;
      const message = error instanceof Error ? error.message : t('txt_backup_integrity_check_failed');
      setLocalError(message);
      props.onNotify('error', message);
    }
  }

  async function handlePromptRemoteRestore(path: string) {
    if (!savedSelectedDestination) return;
    setLocalError('');
    resetPendingIntegrityWarning();
    await runRemoteRestore(path, false);
  }

  async function runRemoteRestore(
    path: string,
    replaceExisting: boolean,
    allowChecksumMismatch: boolean = false,
    knownIntegrity?: BackupFileIntegrityCheckResult
  ) {
    if (restoringRemotePath) return;
    if (!savedSelectedDestination) return;
    // deep25440: same stacked-modal rule as local restore.
    setConfirmRemoteReplaceOpen(false);
    setConfirmIntegrityWarningOpen(false);
    setPendingExportedAtConfirm(null);
    openBackupPasswordPrompt({
      action: 'restoreRemote',
      path,
      replaceExisting,
      allowChecksumMismatch,
      knownIntegrity,
    });
  }

  async function executeRemoteRestore(
    masterPassword: string,
    path: string,
    replaceExisting: boolean,
    allowChecksumMismatch: boolean = false,
    knownIntegrity?: BackupFileIntegrityCheckResult,
    stepUpCode?: string
  ): Promise<boolean> {
    if (restoringRemotePath) return false;
    if (!savedSelectedDestination) return false;
    setConfirmRemoteReplaceOpen(false);
    setConfirmIntegrityWarningOpen(false);
    setRestoringRemotePath(path);
    setLocalError('');
    try {
      const integrity = knownIntegrity
        ? { result: knownIntegrity }
        : await inspectRemoteBackupFile(masterPassword, savedSelectedDestination.id, path);
      setRemoteRestoreIncludesAttachments(integrity.result.includesAttachments ?? null);
      if (!allowChecksumMismatch && !integrity.result.matches) {
        setPendingRestoreIntegrity(
          'source' in integrity
            ? integrity
            : {
              source: 'remote',
              path,
              fileName: path.split('/').pop() || path,
              result: integrity.result,
            }
        );
        setConfirmIntegrityWarningOpen(true);
        return true;
      }
      // Replay guard: show the archive exportedAt (with a stale-archive
      // warning) and require explicit confirmation before restoring.
      // The server re-checks the confirmed timestamp against the archive.
      const confirmed = confirmedExportedAtRef.current;
      if (!confirmed || confirmed.path !== path
        || confirmed.exportedAt !== (integrity.result.exportedAt || '')) {
        setPendingExportedAtConfirm({
          path,
          replaceExisting,
          allowChecksumMismatch,
          integrity: integrity.result,
          guidance: 'guidance' in integrity ? integrity.guidance : undefined,
        });
        return true;
      }
      confirmedExportedAtRef.current = null;
      if (integrity.result.exportedAt) {
        setPendingRestoreConfirmation(path, integrity.result.exportedAt);
      }
      startRestoreProgress('backup-restore', path.split('/').pop() || path, {
        source: 'remote',
        delayMs: replaceExisting ? 480 : 1400,
      });
      const result = allowChecksumMismatch
        ? await props.onRestoreRemoteBackupAllowingChecksumMismatch(masterPassword, savedSelectedDestination.id, path, replaceExisting, stepUpCode)
        : await props.onRestoreRemoteBackup(masterPassword, savedSelectedDestination.id, path, replaceExisting, stepUpCode);
      setConfirmRemoteReplaceOpen(false);
      setPendingRemoteRestorePath('');
      props.onNotify('success', `${buildIntegrityStatusMessage(integrity.result, { remote: true })} ${t('txt_backup_restore_success_relogin')}`);
      const skippedMessage = buildSkippedImportMessage(result);
      if (skippedMessage) props.onNotify('warning', skippedMessage);
      resetPendingIntegrityWarning();
      return true;
    } catch (error) {
      if (!replaceExisting && isReplaceRequiredError(error)) {
        setPendingRemoteRestorePath(path);
        setConfirmRemoteReplaceOpen(true);
        clearRestoreProgress();
        return true;
      }
      showActionError(error, t('txt_backup_remote_restore_failed'));
      window.setTimeout(() => clearRestoreProgress(), 1200);
      return false;
    } finally {
      setRestoringRemotePath('');
    }
  }

  async function submitBackupPasswordPrompt(): Promise<void> {
    const request = pendingBackupVerification;
    const masterPassword = backupPasswordValue;
    if (!request || backupPasswordSubmitting) return;
    if (!masterPassword.trim()) {
      setBackupPasswordError(t('txt_master_password_is_required'));
      return;
    }
    setBackupPasswordSubmitting(true);
    setBackupPasswordError('');
    let succeeded = false;
    try {
      if (request.action === 'export') {
        succeeded = await executeExport(masterPassword, backupStepUpCode);
      } else if (request.action === 'saveSettings') {
        succeeded = await executeSaveSettings(masterPassword, backupStepUpCode);
      } else if (request.action === 'deleteDestination') {
        succeeded = await executeDeleteDestination(masterPassword, request.destinationId, request.settings, backupStepUpCode);
      } else if (request.action === 'import') {
        succeeded = await executeLocalRestore(masterPassword, request.replaceExisting, request.allowChecksumMismatch, request.knownIntegrity, backupStepUpCode);
      } else if (request.action === 'runRemoteBackup') {
        succeeded = await executeRunRemoteBackup(masterPassword, backupStepUpCode);
      } else if (request.action === 'listRemote') {
        succeeded = await loadRemoteBrowser(masterPassword, request.destinationId, request.path, { force: true });
      } else if (request.action === 'downloadRemote') {
        succeeded = await executeDownloadRemote(masterPassword, request.path, backupStepUpCode);
      } else if (request.action === 'deleteRemote') {
        succeeded = await executeDeleteRemote(masterPassword, request.destinationId, request.path, backupStepUpCode);
      } else if (request.action === 'restoreRemote') {
        succeeded = await executeRemoteRestore(masterPassword, request.path, request.replaceExisting, request.allowChecksumMismatch, request.knownIntegrity, backupStepUpCode);
      }
    } finally {
      setBackupPasswordSubmitting(false);
    }
    if (succeeded) {
      setPendingBackupVerification(null);
      setBackupPasswordValue('');
      setBackupStepUpCode('');
      setBackupPasswordError('');
    }
  }

  const savedDestinations = savedSettings?.destinations || [];
  const localArchiveIsExternal = pendingLocalIntegrity?.attachmentStorage === 'external'
    || (pendingRestoreIntegrity?.source === 'local' && pendingRestoreIntegrity.result.attachmentStorage === 'external');
  const externalDestinationField = localArchiveIsExternal ? (
    <label className="field">
      <span>{t('txt_backup_external_attachments_destination')}</span>
      <select
        className="input"
        value={externalDestinationId}
        onInput={(event) => setExternalDestinationId((event.currentTarget as HTMLSelectElement).value)}
      >
        <option value="">{t('txt_backup_destination')}</option>
        {savedDestinations.map((destination) => (
          <option key={destination.id} value={destination.id}>
            {destination.name || destination.id}
          </option>
        ))}
      </select>
      <div className="field-help">
        {t('txt_backup_external_attachments_help', {
          count: String(pendingLocalIntegrity?.externalAttachmentCount
            ?? (pendingRestoreIntegrity?.source === 'local' ? pendingRestoreIntegrity.result.externalAttachmentCount ?? 0 : 0)),
        })}
      </div>
    </label>
  ) : null;

  return (
    <div className="backup-grid">
      <input
        ref={fileInputRef}
        type="file"
        hidden
        accept=".zip,application/zip"
        disabled={disableWhileBusy}
        onChange={(event) => {
          const input = event.currentTarget as HTMLInputElement;
          const nextFile = input.files?.[0] || null;
          // deep25440: reset immediately so re-selecting the same
          // file (after cancel/error) fires onChange again.
          input.value = '';
          void handleSelectedLocalFile(nextFile);
        }}
      />

      <BackupOperationsSidebar
        disableWhileBusy={disableWhileBusy}
        exporting={exporting}
        importing={importing}
        exportIncludeAttachments={exportIncludeAttachments}
        selectedProviderId={selectedProviderId}
        recommendedWebDavProviders={recommendedWebDavProviders}
        recommendedS3Providers={recommendedS3Providers}
        onExport={() => void handleExport()}
        onImport={() => fileInputRef.current?.click()}
        onExportIncludeAttachmentsChange={setExportIncludeAttachments}
        onSelectProvider={(providerId) => setSelectedProviderId(providerId)}
      />

      <BackupDestinationSidebar
        destinations={visibleDestinations}
        selectedDestinationId={selectedDestinationId}
        disableWhileBusy={disableWhileBusy}
        showAddChooser={showAddChooser}
        onSelectDestination={(destinationId) => {
          setSelectedProviderId(null);
          setSelectedDestinationId(destinationId);
        }}
        onToggleAddChooser={() => setShowAddChooser((current) => !current)}
        onAddDestination={handleAddDestination}
      />

      {remoteBackupBlocked ? (
        <div className="backup-recovery-warning backup-key-gate-banner" role="alert">
          <strong>{t('txt_backup_recovery_key_required_title')}</strong>
          <p>{t('txt_backup_recovery_key_required_body')}</p>
        </div>
      ) : null}

      <BackupDestinationDetail
        remoteBackupBlocked={remoteBackupBlocked}
        selectedRecommendedProvider={selectedRecommendedProvider}
        selectedDestination={selectedDestination}
        selectedDestinationIsSaved={selectedDestinationIsSaved}
        canRunSelectedDestination={canRunSelectedDestination}
        canBrowseSelectedDestination={canBrowseSelectedDestination}
        disableWhileBusy={disableWhileBusy}
        loadingSettings={loadingSettings}
        savingSettings={savingSettings}
        runningRemoteBackup={runningRemoteBackup}
        availableTimeZones={selectedDestination?.schedule.timezone ? [selectedDestination.schedule.timezone] : []}
        remoteBrowser={remoteBrowser}
        remoteBrowserVisibleItems={remoteBrowserVisibleItems}
        remoteBrowserCurrentPage={currentRemoteBrowserPage}
        remoteBrowserTotalPages={remoteBrowserTotalPages}
        loadingRemoteBrowser={loadingRemoteBrowser}
        downloadingRemotePath={downloadingRemotePath}
        downloadingRemotePercent={downloadingRemotePercent}
        restoringRemotePath={restoringRemotePath}
        deletingRemotePath={deletingRemotePath}
        onSaveSettings={() => void handleSaveSettings()}
        onToggleSchedule={handleToggleSelectedSchedule}
        onRunRemoteBackup={() => void handleRunRemoteBackup()}
        onPromptDeleteDestination={() => setConfirmDeleteDestinationOpen(true)}
        onUpdateDestination={updateSelectedDestination}
        onRefreshRemoteBrowser={() => {
          if (savedSelectedDestination) {
            requestRemoteBrowserLoad(savedSelectedDestination.id, currentRemoteBrowserPath);
          }
        }}
        onShowRemoteBrowserPath={(path) => {
          if (savedSelectedDestination) showRemoteBrowserPath(savedSelectedDestination.id, path);
        }}
        onDownloadRemoteBackup={(path) => void handleDownloadRemote(path)}
        onRestoreRemoteBackup={(path) => void handlePromptRemoteRestore(path)}
        onPromptDeleteRemoteBackup={(path) => {
          setPendingRemoteDeletePath(path);
          setConfirmRemoteDeleteOpen(true);
        }}
        onChangeRemoteBrowserPage={(page) => {
          if (!currentRemoteBrowserKey) return;
          setRemoteBrowserPageByKey((current) => ({ ...current, [currentRemoteBrowserKey]: page }));
        }}
      />

      <BackupRecoveryKeyPanel
        disableWhileBusy={disableWhileBusy}
        onLoadPublicKey={props.onLoadBackupPublicKey}
        onRegisterPublicKey={async (publicKeyJson, masterPassword, stepUpCode) => {
          const response = await props.onRegisterBackupPublicKey(publicKeyJson, masterPassword, stepUpCode);
          setRecoveryKeyState('active');
          return response;
        }}
        onRetirePublicKey={async (keyId, masterPassword, stepUpCode) => {
          const response = await props.onRetireBackupPublicKey(keyId, masterPassword, stepUpCode);
          setRecoveryKeyState('none');
          return response;
        }}
        stepUpRequired={props.stepUpRequired}
        onNotify={props.onNotify}
      />

      <BackupSignerKeyPanel
        disableWhileBusy={disableWhileBusy}
        stepUpRequired={props.stepUpRequired}
        onExportSignerPublicKey={props.onExportBackupSignerPublicKey}
        onListPinnedSignerKeys={props.onListPinnedBackupSignerKeys}
        onPinSignerKey={props.onPinBackupSignerKey}
        onRemovePinnedSignerKey={props.onRemovePinnedBackupSignerKey}
        onNotify={props.onNotify}
      />

      {restoreProgress && typeof document !== 'undefined' ? createPortal((
        <div className="restore-progress-overlay">
          <section ref={restoreProgressTrap.ref} tabIndex={-1} onKeyDown={restoreProgressTrap.onKeyDown} className="restore-progress-card restore-progress-modal" role="dialog" aria-modal="true" aria-label={t(getBackupProgressTitleKey(restoreProgress))}>
          <div className="restore-progress-head">
            <div>
              <div className="restore-progress-kicker">{t('txt_backup_progress_kicker')}</div>
              <h3 className="restore-progress-title">
                {t(getBackupProgressTitleKey(restoreProgress))}
              </h3>
              <p className="restore-progress-subtitle">
                {t('txt_backup_progress_subject', { name: restoreProgress.fileLabel })}
              </p>
            </div>
            <div className="restore-progress-elapsed" aria-hidden="true">
              {t('txt_backup_restore_progress_elapsed', { seconds: String(restoreElapsedSeconds) })}
            </div>
          </div>
          <div
            className="restore-progress-meter"
            role="progressbar"
            aria-label={t(restoreProgress.currentTitleKey)}
            aria-valuemin={0}
            aria-valuemax={restoreProgress.phases.length}
            aria-valuenow={restoreProgress.phaseIndex + 1}
          >
            <span
              aria-hidden="true"
              className="restore-progress-meter-bar"
              style={{
                width: `${((restoreProgress.phaseIndex + 1) / restoreProgress.phases.length) * 100}%`,
              }}
            />
          </div>
          <div className="restore-progress-current">
            <strong aria-live="polite">{t(restoreProgress.currentTitleKey)}</strong>
            <p>{t(restoreProgress.currentDetailKey)}</p>
          </div>
          <ol className="restore-progress-list">
            {restoreProgress.phases.map((phase, index) => {
              const status = index < restoreProgress.phaseIndex ? 'done' : index === restoreProgress.phaseIndex ? 'active' : 'pending';
              return (
                <li key={phase.titleKey} className={`restore-progress-item ${status}`}>
                  <span className="restore-progress-dot" />
                  <span className="restore-progress-item-text">{t(phase.titleKey)}</span>
                </li>
              );
            })}
          </ol>
          </section>
        </div>
      ), document.body) : null}

      <ConfirmDialog
        open={pendingBackupVerification !== null}
        title={backupPasswordPromptTitle}
        message={t('txt_enter_master_password_to_continue')}
        confirmText={t('txt_continue')}
        cancelText={t('txt_cancel')}
        confirmDisabled={backupPasswordSubmitting || !backupPasswordValue.trim()}
        cancelDisabled={backupPasswordSubmitting}
        onConfirm={() => void submitBackupPasswordPrompt()}
        onCancel={() => {
          if (backupPasswordSubmitting) return;
          setPendingBackupVerification(null);
          setBackupPasswordValue('');
          setBackupStepUpCode('');
          setBackupPasswordError('');
        }}
      >
        <label className="field">
          <span>{t('txt_master_password')}</span>
          <input
            id="backup-master-password"
            className="input"
            type="password"
            autoComplete="current-password"
            value={backupPasswordValue}
            aria-invalid={!!backupPasswordError}
            aria-describedby={backupPasswordError ? 'backup-master-password-error' : undefined}
            onInput={(event) => {
              setBackupPasswordValue((event.currentTarget as HTMLInputElement).value);
              if (backupPasswordError) setBackupPasswordError('');
            }}
          />
          {backupPasswordError ? (
            <div id="backup-master-password-error" className="local-error" role="alert">{backupPasswordError}</div>
          ) : null}
        </label>
        {props.stepUpRequired && pendingBackupVerification?.action !== 'listRemote' ? (
          <label className="field">
            <span>{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
            <input
              className="input"
              type="password"
              autoComplete="one-time-code"
              value={backupStepUpCode}
              onInput={(event) => setBackupStepUpCode((event.currentTarget as HTMLInputElement).value)}
            />
          </label>
        ) : null}
      </ConfirmDialog>

      <ConfirmDialog
        open={confirmLocalRestoreOpen}
        title={t('txt_backup_import')}
        message={selectedFile
          ? `${t('txt_backup_selected_file_name', { name: selectedFile.name })} ${buildExportedAtMessage(pendingLocalIntegrity)}${buildLocalManifestWarnings(pendingLocalIntegrity)}`
          : t('txt_backup_restore_note')}
        confirmText={t('txt_backup_import')}
        cancelText={t('txt_cancel')}
        confirmDisabled={importing || (localArchiveIsExternal && !externalDestinationId)}
        cancelDisabled={importing}
        danger
        onConfirm={() => void runLocalRestore(false)}
        onCancel={() => {
          if (importing) return;
          setConfirmLocalRestoreOpen(false);
          resetSelectedFile();
          resetPendingIntegrityWarning();
        }}
      >
        {externalDestinationField}
      </ConfirmDialog>

      <ConfirmDialog
        open={confirmReplaceOpen}
        title={t('txt_backup_replace_confirm_title')}
        message={`${t('txt_backup_replace_confirm_message')}${(pendingLocalIntegrity?.includesAttachments ?? (pendingRestoreIntegrity?.source === 'local' ? pendingRestoreIntegrity.result.includesAttachments : null)) === false ? ` ${t('txt_backup_replace_confirm_attachments_deleted')}` : ''}`}
        confirmText={importing ? t('txt_backup_restoring') : t('txt_backup_clear_and_restore')}
        cancelText={t('txt_cancel')}
        confirmDisabled={importing}
        cancelDisabled={importing}
        danger
        onConfirm={() => void runLocalRestore(
          true,
          pendingRestoreIntegrity?.source === 'local',
          pendingRestoreIntegrity?.source === 'local' ? pendingRestoreIntegrity.result : undefined
        )}
        onCancel={() => {
          if (importing) return;
          setConfirmReplaceOpen(false);
          resetSelectedFile();
          resetPendingIntegrityWarning();
        }}
      />

      <ConfirmDialog
        open={confirmRemoteReplaceOpen}
        title={t('txt_backup_replace_confirm_title')}
        message={`${t('txt_backup_replace_confirm_message')}${remoteRestoreIncludesAttachments === false ? ` ${t('txt_backup_replace_confirm_attachments_deleted')}` : ''}`}
        confirmText={restoringRemotePath ? t('txt_backup_restoring') : t('txt_backup_clear_and_restore')}
        cancelText={t('txt_cancel')}
        confirmDisabled={!!restoringRemotePath}
        cancelDisabled={!!restoringRemotePath}
        danger
        onConfirm={() => void runRemoteRestore(
          pendingRemoteRestorePath,
          true,
          pendingRestoreIntegrity?.source === 'remote' && pendingRestoreIntegrity.path === pendingRemoteRestorePath,
          pendingRestoreIntegrity?.source === 'remote' && pendingRestoreIntegrity.path === pendingRemoteRestorePath
            ? pendingRestoreIntegrity.result
            : undefined
        )}
        onCancel={() => {
          if (restoringRemotePath) return;
          setConfirmRemoteReplaceOpen(false);
          setPendingRemoteRestorePath('');
          resetPendingIntegrityWarning();
        }}
      />

      <ConfirmDialog
        open={confirmIntegrityWarningOpen}
        title={t('txt_backup_restore_checksum_warning_title')}
        message={pendingRestoreIntegrity
          ? `${buildIntegrityWarningMessage(pendingRestoreIntegrity)} ${buildExportedAtMessage(pendingRestoreIntegrity.result)}${pendingRestoreIntegrity.source === 'local' ? buildLocalManifestWarnings(pendingRestoreIntegrity.result) : ''}${pendingRestoreIntegrity.source === 'remote' && pendingRestoreIntegrity.guidance ? ` ${pendingRestoreIntegrity.guidance}` : ''}`
          : t('txt_backup_restore_checksum_warning_message_fallback')}
        variant="warning"
        confirmText={t('txt_backup_restore_checksum_warning_confirm')}
        cancelText={t('txt_cancel')}
        confirmDisabled={importing || !!restoringRemotePath || (pendingRestoreIntegrity?.source === 'local' && localArchiveIsExternal && !externalDestinationId)}
        cancelDisabled={importing || !!restoringRemotePath}
        danger
        onConfirm={() => {
          if (!pendingRestoreIntegrity) return;
          setConfirmIntegrityWarningOpen(false);
          if (pendingRestoreIntegrity.source === 'local') {
            void runLocalRestore(false, true, pendingRestoreIntegrity.result);
            return;
          }
          void runRemoteRestore(pendingRestoreIntegrity.path, false, true, pendingRestoreIntegrity.result);
        }}
        onCancel={() => {
          if (importing || restoringRemotePath) return;
          resetPendingIntegrityWarning();
          setPendingRemoteRestorePath('');
          setConfirmLocalRestoreOpen(false);
          resetSelectedFile();
        }}
      >
        {pendingRestoreIntegrity?.source === 'local' ? externalDestinationField : null}
      </ConfirmDialog>

      <ConfirmDialog
        open={!!pendingExportedAtConfirm}
        title={t('txt_backup_restore_exported_at_title')}
        message={pendingExportedAtConfirm ? `${buildExportedAtMessage(pendingExportedAtConfirm.integrity)}${pendingExportedAtConfirm.replaceExisting && pendingExportedAtConfirm.integrity.includesAttachments === false ? ` ${t('txt_backup_replace_confirm_attachments_deleted')}` : ''}${pendingExportedAtConfirm.guidance ? ` ${pendingExportedAtConfirm.guidance}` : ''}` : ''}
        variant={pendingExportedAtConfirm?.integrity.exportedAtStale ? 'warning' : undefined}
        confirmText={t('txt_backup_restore_exported_at_confirm')}
        cancelText={t('txt_cancel')}
        danger
        onConfirm={() => {
          if (!pendingExportedAtConfirm) return;
          const pending = pendingExportedAtConfirm;
          setPendingExportedAtConfirm(null);
          confirmedExportedAtRef.current = {
            path: pending.path,
            exportedAt: pending.integrity.exportedAt || '',
          };
          void runRemoteRestore(
            pending.path, pending.replaceExisting, pending.allowChecksumMismatch, pending.integrity);
        }}
        onCancel={() => {
          setPendingExportedAtConfirm(null);
          confirmedExportedAtRef.current = null;
          setPendingRemoteRestorePath('');
        }}
      />

      <ConfirmDialog
        open={confirmRemoteDeleteOpen}
        title={t('txt_delete')}
        message={t('txt_backup_remote_delete_confirm_message', { name: pendingRemoteDeletePath.split('/').pop() || pendingRemoteDeletePath })}
        confirmText={t('txt_delete')}
        cancelText={t('txt_cancel')}
        confirmDisabled={!!deletingRemotePath}
        cancelDisabled={!!deletingRemotePath}
        danger
        onConfirm={() => void handleDeleteRemote(pendingRemoteDeletePath)}
        onCancel={() => {
          if (deletingRemotePath) return;
          setConfirmRemoteDeleteOpen(false);
          setPendingRemoteDeletePath('');
        }}
      />

      <ConfirmDialog
        open={confirmDeleteDestinationOpen}
        title={t('txt_delete')}
        message={t('txt_backup_delete_destination_confirm_message', {
          name: selectedDestination?.name || t('txt_backup_delete_destination'),
        })}
        confirmText={t('txt_delete')}
        cancelText={t('txt_cancel')}
        confirmDisabled={savingSettings}
        cancelDisabled={savingSettings}
        danger
        onConfirm={() => void handleDeleteDestination()}
        onCancel={() => {
          if (savingSettings) return;
          setConfirmDeleteDestinationOpen(false);
        }}
      />

      <ConfirmDialog
        open={discardDraftConfirmOpen}
        title={t('txt_discard_unsaved_changes')}
        message={t('txt_discard_unsaved_changes_message')}
        confirmText={t('txt_discard')}
        cancelText={t('txt_cancel')}
        danger
        onConfirm={() => {
          const action = pendingDiscardActionRef.current;
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
          action?.();
        }}
        onCancel={() => {
          pendingDiscardActionRef.current = null;
          setDiscardDraftConfirmOpen(false);
        }}
      />
    </div>
  );
}
