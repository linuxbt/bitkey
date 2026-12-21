import { Download, ShieldCheck } from 'lucide-preact';
import { useState } from 'preact/hooks';
import type { BackupSignerPublicKeyResponse } from '@/lib/api/backup';
import { t } from '@/lib/i18n';

interface BackupSignerKeyPanelProps {
  disableWhileBusy: boolean;
  onExportSignerPublicKey: () => Promise<BackupSignerPublicKeyResponse>;
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
}

// The signer key is created by the first backup archive, not by this
// export (the endpoint is read-only and 404s until then). Match that
// server message so the user gets the localized "run a backup first"
// hint instead of a raw English error.
function isSignerNotCreatedError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : '';
  return /signer key has not been created yet|run a backup first/i.test(message);
}

export function BackupSignerKeyPanel(props: BackupSignerKeyPanelProps) {
  const [exporting, setExporting] = useState(false);
  const [exportedKeyId, setExportedKeyId] = useState('');
  const [notCreated, setNotCreated] = useState(false);

  async function handleExport() {
    if (exporting) return;
    setExporting(true);
    setNotCreated(false);
    try {
      const signer = await props.onExportSignerPublicKey();
      setExportedKeyId(signer.keyId);
      props.onNotify('success', t('txt_backup_signer_key_exported', { keyId: signer.keyId }));
    } catch (error) {
      if (isSignerNotCreatedError(error)) {
        setNotCreated(true);
        props.onNotify('warning', t('txt_backup_signer_key_not_created'));
      } else {
        props.onNotify(
          'error',
          error instanceof Error && error.message ? error.message : t('txt_backup_signer_key_export_failed')
        );
      }
    } finally {
      setExporting(false);
    }
  }

  return (
    <section className="backup-detail-panel backup-signer-panel">
      <div className="section-head">
        <div>
          <h3>{t('txt_backup_signer_key_title')}</h3>
          <p className="backup-recovery-intro">{t('txt_backup_signer_key_intro')}</p>
        </div>
        <button
          type="button"
          className="btn btn-secondary small"
          disabled={exporting || props.disableWhileBusy}
          onClick={() => void handleExport()}
        >
          <Download size={14} className="btn-icon" />
          {exporting ? t('txt_backup_signer_key_exporting') : t('txt_backup_signer_key_export')}
        </button>
      </div>
      {notCreated ? (
        <p className="backup-recovery-note" role="alert">{t('txt_backup_signer_key_not_created')}</p>
      ) : exportedKeyId ? (
        <div className="backup-recovery-active">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>{t('txt_backup_signer_key_exported', { keyId: exportedKeyId })}</span>
        </div>
      ) : null}
    </section>
  );
}
