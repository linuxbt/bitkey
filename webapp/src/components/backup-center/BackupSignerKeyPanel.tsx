import { Download, Pin, ShieldCheck, Trash2 } from 'lucide-preact';
import { useEffect, useState } from 'preact/hooks';
import type { BackupSignerPublicKeyResponse, BackupTrustedSignerKey } from '@/lib/api/backup';
import { t } from '@/lib/i18n';

interface BackupSignerKeyPanelProps {
  disableWhileBusy: boolean;
  stepUpRequired?: boolean;
  onExportSignerPublicKey: () => Promise<BackupSignerPublicKeyResponse>;
  onListPinnedSignerKeys: () => Promise<BackupTrustedSignerKey[]>;
  onPinSignerKey: (legs: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string }, masterPassword: string, stepUpCode?: string) => Promise<void>;
  onRemovePinnedSignerKey: (keyId: string, masterPassword: string, stepUpCode?: string) => Promise<void>;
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

function parseSignerKeyJson(text: string): {
  keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string;
} | null {
  try {
    const parsed = JSON.parse(text) as {
      keyId?: unknown; publicKey?: unknown; slhKeyId?: unknown; slhPublicKey?: unknown;
    };
    if (typeof parsed.keyId === 'string' && parsed.keyId.trim()
      && typeof parsed.publicKey === 'string' && parsed.publicKey.trim()) {
      const legs: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string } = {
        keyId: parsed.keyId.trim(), publicKey: parsed.publicKey.trim(),
      };
      // Dual-signature export carries the SLH-DSA leg too; pin both.
      if (typeof parsed.slhKeyId === 'string' && parsed.slhKeyId.trim()
        && typeof parsed.slhPublicKey === 'string' && parsed.slhPublicKey.trim()) {
        legs.slhKeyId = parsed.slhKeyId.trim();
        legs.slhPublicKey = parsed.slhPublicKey.trim();
      }
      return legs;
    }
  } catch {
    // fall through to null
  }
  return null;
}

export function BackupSignerKeyPanel(props: BackupSignerKeyPanelProps) {
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<BackupSignerPublicKeyResponse | null>(null);
  const [notCreated, setNotCreated] = useState(false);
  const [pinned, setPinned] = useState<BackupTrustedSignerKey[]>([]);
  const [pinJson, setPinJson] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [stepUpCode, setStepUpCode] = useState('');
  const [pinning, setPinning] = useState(false);
  const [removingKeyId, setRemovingKeyId] = useState('');

  async function refreshPinned() {
    try {
      setPinned(await props.onListPinnedSignerKeys());
    } catch {
      // Listing is best-effort on mount; pin/remove actions surface errors.
    }
  }

  useEffect(() => {
    void refreshPinned();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleExport() {
    if (exporting) return;
    setExporting(true);
    setNotCreated(false);
    try {
      const signer = await props.onExportSignerPublicKey();
      setExported(signer);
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

  async function handlePin(candidate: { keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string } | null) {
    if (pinning || !masterPassword.trim()) return;
    if (!candidate) {
      props.onNotify('error', t('txt_backup_signer_key_pin_invalid'));
      return;
    }
    setPinning(true);
    try {
      await props.onPinSignerKey(candidate, masterPassword, stepUpCode);
      setPinJson('');
      setMasterPassword('');
      setStepUpCode('');
      await refreshPinned();
      props.onNotify('success', t('txt_backup_signer_key_pinned', { keyId: candidate.keyId }));
    } catch (error) {
      props.onNotify(
        'error',
        error instanceof Error && error.message ? error.message : t('txt_backup_signer_key_pin_failed')
      );
    } finally {
      setPinning(false);
    }
  }

  async function handleRemove(keyId: string) {
    if (removingKeyId || !masterPassword.trim()) return;
    setRemovingKeyId(keyId);
    try {
      await props.onRemovePinnedSignerKey(keyId, masterPassword, stepUpCode);
      setMasterPassword('');
      setStepUpCode('');
      await refreshPinned();
      props.onNotify('success', t('txt_backup_signer_key_unpinned'));
    } catch (error) {
      props.onNotify(
        'error',
        error instanceof Error && error.message ? error.message : t('txt_backup_signer_key_unpin_failed')
      );
    } finally {
      setRemovingKeyId('');
    }
  }

  const busy = props.disableWhileBusy || pinning || Boolean(removingKeyId);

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
      ) : exported ? (
        <div className="backup-recovery-active">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>{t('txt_backup_signer_key_exported', { keyId: exported.keyId })}</span>
        </div>
      ) : null}

      <div className="backup-recovery-block">
        <h4>{t('txt_backup_signer_key_pin_title')}</h4>
        <p>{t('txt_backup_signer_key_pin_help')}</p>
        <label className="field">
          <span className="field-label">{t('txt_backup_signer_key_pin_paste_label')}</span>
          <textarea
            spellcheck={false}
            autoComplete="off"
            rows={4}
            value={pinJson}
            disabled={busy}
            onInput={(event) => setPinJson((event.currentTarget as HTMLTextAreaElement).value)}
          />
        </label>
        <label className="field">
          <span className="field-label">{t('txt_master_password')}</span>
          <input
            type="password"
            autoComplete="current-password"
            value={masterPassword}
            disabled={busy}
            onInput={(event) => setMasterPassword((event.currentTarget as HTMLInputElement).value)}
          />
        </label>
        {props.stepUpRequired ? (
          <label className="field">
            <span className="field-label">{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
            <input
              type="password"
              autoComplete="one-time-code"
              value={stepUpCode}
              disabled={busy}
              onInput={(event) => setStepUpCode((event.currentTarget as HTMLInputElement).value)}
            />
          </label>
        ) : null}
        <div className="backup-recovery-actions">
          <button
            type="button"
            className="btn btn-primary small"
            disabled={busy || !masterPassword.trim() || !pinJson.trim()}
            onClick={() => void handlePin(parseSignerKeyJson(pinJson))}
          >
            <Pin size={14} className="btn-icon" />
            {pinning ? t('txt_backup_signer_key_pinning') : t('txt_backup_signer_key_pin_button')}
          </button>
          {exported ? (
            <button
              type="button"
              className="btn btn-secondary small"
              disabled={busy || !masterPassword.trim()}
              onClick={() => void handlePin({
                keyId: exported.keyId,
                publicKey: exported.publicKey,
                ...(exported.slhKeyId && exported.slhPublicKey
                  ? { slhKeyId: exported.slhKeyId, slhPublicKey: exported.slhPublicKey } : {}),
              })}
            >
              <Pin size={14} className="btn-icon" />
              {t('txt_backup_signer_key_pin_exported')}
            </button>
          ) : null}
        </div>

        <h4>{t('txt_backup_signer_key_pinned_list')}</h4>
        {pinned.length === 0 ? (
          <p className="backup-recovery-note">{t('txt_backup_signer_key_pinned_none')}</p>
        ) : (
          <ul className="backup-pinned-signer-list">
            {pinned.map((key) => (
              <li key={key.keyId} className="backup-recovery-active">
                <ShieldCheck size={14} aria-hidden="true" />
                <span>{key.keyId}</span>
                <button
                  type="button"
                  className="btn btn-danger small"
                  disabled={busy || !masterPassword.trim()}
                  onClick={() => void handleRemove(key.keyId)}
                >
                  <Trash2 size={14} className="btn-icon" />
                  {t('txt_backup_signer_key_unpin')}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
