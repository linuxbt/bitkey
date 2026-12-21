import { KeyRound, ShieldCheck } from 'lucide-preact';
import { useEffect, useState } from 'preact/hooks';
import { t } from '@/lib/i18n';
import {
  BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH,
  generateBackupRecoveryKey,
  type BackupRecoveryKeyMaterial,
} from '@/lib/backup-recovery';
import {
  setPendingRecoveryKeyPop,
  type BackupPublicKeyResponse,
} from '@/lib/api/backup';
import { downloadTextAsFile } from '@/lib/download';

interface BackupRecoveryKeyPanelProps {
  disableWhileBusy: boolean;
  onLoadPublicKey: () => Promise<BackupPublicKeyResponse>;
  onRegisterPublicKey: (publicKeyJson: string, masterPassword: string, stepUpCode?: string) => Promise<BackupPublicKeyResponse>;
  onRetirePublicKey: (keyId: string, masterPassword: string, stepUpCode?: string) => Promise<BackupPublicKeyResponse>;
  stepUpRequired?: boolean;
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

export function BackupRecoveryKeyPanel(props: BackupRecoveryKeyPanelProps) {
  const [open, setOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [passphraseConfirm, setPassphraseConfirm] = useState('');
  const [generating, setGenerating] = useState(false);
  const [material, setMaterial] = useState<BackupRecoveryKeyMaterial | null>(null);
  const [masterPassword, setMasterPassword] = useState('');
  const [registerPassphrase, setRegisterPassphrase] = useState('');
  const [stepUpCode, setStepUpCode] = useState('');
  const [registering, setRegistering] = useState(false);
  const [retiring, setRetiring] = useState(false);
  const [activeKey, setActiveKey] = useState<BackupPublicKeyResponse | null>(null);
  const [activeKeyUnavailable, setActiveKeyUnavailable] = useState(false);
  const [error, setError] = useState('');
  const [downloaded, setDownloaded] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void props.onLoadPublicKey()
      .then((response) => {
        if (!cancelled) setActiveKey(response);
      })
      .catch(() => {
        if (!cancelled) setActiveKeyUnavailable(true);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  const passphraseTooShort = passphrase.length > 0 && passphrase.length < BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH;
  const passphraseMismatch = passphraseConfirm.length > 0 && passphrase !== passphraseConfirm;
  const canGenerate =
    !generating &&
    passphrase.length >= BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH &&
    passphrase === passphraseConfirm;

  async function handleGenerate() {
    if (!canGenerate) return;
    setGenerating(true);
    setError('');
    setDownloaded(false);
    try {
      const next = await generateBackupRecoveryKey(passphrase);
      setMaterial(next);
      setPassphrase('');
      setPassphraseConfirm('');
    } catch (err) {
      setError(errorMessage(err, t('txt_backup_recovery_key_generate_failed')));
    } finally {
      setGenerating(false);
    }
  }

  function handleDownload() {
    if (!material) return;
    setDownloaded(true);
    downloadTextAsFile(material.recoveryFileJson, `backup-private-${material.keyId.slice(0, 8)}.json`, 'application/json');
  }

  async function handleCopyPublicKey() {
    if (!material) return;
    try {
      await navigator.clipboard.writeText(material.publicKeyJson);
      props.onNotify('success', t('txt_backup_recovery_key_public_copied'));
    } catch {
      props.onNotify('error', t('txt_backup_recovery_key_clipboard_failed'));
    }
  }

  async function handleRegister() {
    // Never register a recovery key whose private file was not downloaded:
    // backups would be encrypted to a key nobody holds. Registration also
    // requires proof of possession: the recovery passphrase is re-entered
    // so the browser can decrypt the server challenge with the private
    // key locally (it never leaves this device).
    if (!material || registering || !masterPassword.trim() || !downloaded || !registerPassphrase) return;
    setRegistering(true);
    setError('');
    try {
      setPendingRecoveryKeyPop({
        publicKeyJson: material.publicKeyJson,
        recoveryFileJson: material.recoveryFileJson,
        passphrase: registerPassphrase,
      });
      const response = await props.onRegisterPublicKey(material.publicKeyJson, masterPassword, stepUpCode);
      setActiveKey(response);
      setActiveKeyUnavailable(false);
      setMasterPassword('');
      setRegisterPassphrase('');
      setStepUpCode('');
      props.onNotify('success', t('txt_backup_recovery_key_registered'));
    } catch (err) {
      setError(errorMessage(err, t('txt_backup_recovery_key_register_failed')));
    } finally {
      setRegistering(false);
    }
  }

  async function handleRetire() {
    if (!activeKey?.keyId || retiring || !masterPassword.trim()) return;
    setRetiring(true);
    setError('');
    try {
      await props.onRetirePublicKey(activeKey.keyId, masterPassword, stepUpCode);
      setActiveKey(null);
      setMasterPassword('');
      setStepUpCode('');
      props.onNotify('success', t('txt_backup_recovery_key_retired'));
    } catch (err) {
      setError(errorMessage(err, t('txt_backup_recovery_key_retire_failed')));
    } finally {
      setRetiring(false);
    }
  }

  function resetEverything() {
    setMaterial(null);
    setMasterPassword('');
    setRegisterPassphrase('');
    setStepUpCode('');
    setError('');
    setDownloaded(false);
  }

  return (
    <section className="backup-detail-panel backup-recovery-panel">
      <div className="section-head">
        <div>
          <h3>{t('txt_backup_recovery_key_title')}</h3>
          <p className="backup-recovery-intro">{t('txt_backup_recovery_key_intro')}</p>
        </div>
        <button type="button" className="btn btn-secondary small" onClick={() => setOpen((current) => !current)}>
          <KeyRound size={14} className="btn-icon" />
          {open ? t('txt_backup_recovery_key_close') : t('txt_backup_recovery_key_open')}
        </button>
      </div>

      {activeKey?.keyId ? (
        <div className="backup-recovery-active">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>
            {t('txt_backup_recovery_key_active', { keyId: activeKey.keyId })}
          </span>
        </div>
      ) : activeKeyUnavailable ? null : (
        <div className="backup-recovery-active muted">{t('txt_backup_recovery_key_none_active')}</div>
      )}

      {open ? (
        <div className="backup-recovery-body">
          <p className="backup-recovery-note">{t('txt_backup_recovery_key_local_only')}</p>

          {!material ? (
            <div className="backup-recovery-generate">
              <label className="field">
                <span className="field-label">{t('txt_backup_recovery_key_passphrase')}</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={passphrase}
                  disabled={generating}
                  onInput={(event) => setPassphrase((event.currentTarget as HTMLInputElement).value)}
                />
                <small className="field-help">
                  {t('txt_backup_recovery_key_passphrase_help', { min: String(BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH) })}
                </small>
              </label>
              <label className="field">
                <span className="field-label">{t('txt_backup_recovery_key_passphrase_confirm')}</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={passphraseConfirm}
                  disabled={generating}
                  onInput={(event) => setPassphraseConfirm((event.currentTarget as HTMLInputElement).value)}
                />
              </label>
              {passphraseTooShort ? <p className="field-error">{t('txt_backup_recovery_key_passphrase_too_short', { min: String(BACKUP_RECOVERY_MIN_PASSPHRASE_LENGTH) })}</p> : null}
              {passphraseMismatch ? <p className="field-error">{t('txt_backup_recovery_key_passphrase_mismatch')}</p> : null}
              <button type="button" className="btn btn-primary" disabled={!canGenerate || props.disableWhileBusy} onClick={() => void handleGenerate()}>
                {generating ? t('txt_backup_recovery_key_generating') : t('txt_backup_recovery_key_generate')}
              </button>
            </div>
          ) : (
            <div className="backup-recovery-result">
              <div className="backup-recovery-warning" role="alert">
                <strong>{t('txt_backup_recovery_key_show_once_title')}</strong>
                <p>{t('txt_backup_recovery_key_show_once_body')}</p>
              </div>

              <div className="backup-recovery-block">
                <h4>{t('txt_backup_recovery_key_private_file')}</h4>
                <p>{t('txt_backup_recovery_key_private_file_help')}</p>
                <button type="button" className="btn btn-primary" onClick={handleDownload}>
                  {t('txt_backup_recovery_key_download_private')}
                </button>
                {downloaded ? (
                  <p className="backup-recovery-downloaded">{t('txt_backup_recovery_key_downloaded_once')}</p>
                ) : null}
              </div>

              <div className="backup-recovery-block">
                <h4>{t('txt_backup_recovery_key_public_key')}</h4>
                <p>{t('txt_backup_recovery_key_public_key_help')}</p>
                <pre className="backup-recovery-public-json">{material.publicKeyJson}</pre>
                <button type="button" className="btn btn-secondary" onClick={() => void handleCopyPublicKey()}>
                  {t('txt_backup_recovery_key_copy_public')}
                </button>
              </div>

              <div className="backup-recovery-block">
                <h4>{t('txt_backup_recovery_key_register_title')}</h4>
                <p>{t('txt_backup_recovery_key_register_help')}</p>
                <label className="field">
                  <span className="field-label">{t('txt_master_password')}</span>
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={masterPassword}
                    disabled={registering}
                    onInput={(event) => setMasterPassword((event.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <label className="field">
                  <span className="field-label">{t('txt_backup_recovery_key_passphrase_reenter')}</span>
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={registerPassphrase}
                    disabled={registering}
                    onInput={(event) => setRegisterPassphrase((event.currentTarget as HTMLInputElement).value)}
                  />
                  <span className="field-help">{t('txt_backup_recovery_key_passphrase_reenter_help')}</span>
                </label>
                {props.stepUpRequired ? (
                  <label className="field">
                    <span className="field-label">{`${t('txt_verification_code')} / ${t('txt_recovery_code')}`}</span>
                    <input
                      type="password"
                      autoComplete="one-time-code"
                      value={stepUpCode}
                      onInput={(event) => setStepUpCode((event.currentTarget as HTMLInputElement).value)}
                    />
                  </label>
                ) : null}
                {!downloaded ? (
                  <p className="field-error">{t('txt_backup_recovery_key_download_first')}</p>
                ) : null}
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={registering || props.disableWhileBusy || !masterPassword.trim() || !downloaded || !registerPassphrase}
                  onClick={() => void handleRegister()}
                >
                  {registering ? t('txt_backup_recovery_key_registering') : t('txt_backup_recovery_key_register')}
                </button>
              </div>

              <button type="button" className="btn btn-secondary small" onClick={resetEverything}>
                {t('txt_backup_recovery_key_start_over')}
              </button>
            </div>
          )}

          {activeKey?.keyId ? (
            <div className="backup-recovery-block backup-recovery-retire">
              <h4>{t('txt_backup_recovery_key_retire_title')}</h4>
              <p>{t('txt_backup_recovery_key_retire_help')}</p>
              <label className="field">
                <span className="field-label">{t('txt_master_password')}</span>
                <input
                  type="password"
                  autoComplete="current-password"
                  value={masterPassword}
                  disabled={retiring}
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
                    onInput={(event) => setStepUpCode((event.currentTarget as HTMLInputElement).value)}
                  />
                </label>
              ) : null}
              <button
                type="button"
                className="btn btn-danger"
                disabled={retiring || props.disableWhileBusy || !masterPassword.trim()}
                onClick={() => void handleRetire()}
              >
                {retiring ? t('txt_backup_recovery_key_retiring') : t('txt_backup_recovery_key_retire')}
              </button>
            </div>
          ) : null}

          {error ? <p className="field-error" role="alert">{error}</p> : null}
        </div>
      ) : null}
    </section>
  );
}
