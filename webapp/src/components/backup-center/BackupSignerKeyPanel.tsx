import { Download, Pin, ShieldCheck, Trash2 } from 'lucide-preact';
import { useEffect, useRef, useState } from 'preact/hooks';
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

type SignerLegs = {
  keyId: string; publicKey: string; slhKeyId?: string; slhPublicKey?: string;
};

// Decoded byte length of a base64url public key, or null when it
// does not decode. Leg identity is by size: ML-DSA-87 = 2592 B,
// SLH-DSA-SHA2-256f = 64 B.
function publicKeyByteLength(publicKey: string): number | null {
  try {
    const normalized = publicKey.trim().replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    return atob(padded).length;
  } catch {
    return null;
  }
}

function signerLegLabel(publicKey: string): string {
  const length = publicKeyByteLength(publicKey);
  if (length === 2592) return 'ML-DSA-87';
  if (length === 64) return 'SLH-DSA-SHA2-256f';
  return t('txt_backup_signer_key_leg_unknown');
}

// Returns the legs, 'partial-slh' when exactly one SLH field is
// present (a truncated paste must refuse, not silently pin a
// single leg), or null when the JSON itself is unusable.
function parseSignerKeyJson(text: string): SignerLegs | 'partial-slh' | null {
  try {
    const parsed = JSON.parse(text) as {
      keyId?: unknown; publicKey?: unknown; slhKeyId?: unknown; slhPublicKey?: unknown;
    };
    if (typeof parsed.keyId === 'string' && parsed.keyId.trim()
      && typeof parsed.publicKey === 'string' && parsed.publicKey.trim()) {
      const legs: SignerLegs = {
        keyId: parsed.keyId.trim(), publicKey: parsed.publicKey.trim(),
      };
      const hasSlhKeyId = typeof parsed.slhKeyId === 'string' && !!parsed.slhKeyId.trim();
      const hasSlhPublicKey = typeof parsed.slhPublicKey === 'string' && !!parsed.slhPublicKey.trim();
      if (hasSlhKeyId !== hasSlhPublicKey) return 'partial-slh';
      // Dual-signature export carries the SLH-DSA leg too; pin both.
      if (hasSlhKeyId && hasSlhPublicKey) {
        legs.slhKeyId = (parsed.slhKeyId as string).trim();
        legs.slhPublicKey = (parsed.slhPublicKey as string).trim();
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
  // List state is explicit: a failed load must never render as
  // "no pinned keys" (the admin would believe the offline anchor
  // is absent and re-pin/reset on false premises).
  const [pinnedState, setPinnedState] = useState<'loading' | 'error' | 'ready'>('loading');
  // Ref guards: state updates are async, so a fast double-click
  // could fire export/pin/remove twice (two step-up consumptions).
  const exportInFlightRef = useRef(false);
  const pinInFlightRef = useRef(false);
  const removeInFlightRef = useRef(false);
  const [pinJson, setPinJson] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [stepUpCode, setStepUpCode] = useState('');
  const [pinning, setPinning] = useState(false);
  const [removingKeyId, setRemovingKeyId] = useState('');

  async function refreshPinned() {
    try {
      setPinned(await props.onListPinnedSignerKeys());
      setPinnedState('ready');
    } catch {
      setPinnedState('error');
    }
  }

  useEffect(() => {
    void refreshPinned();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleExport() {
    if (exportInFlightRef.current) return;
    exportInFlightRef.current = true;
    setExporting(true);
    setNotCreated(false);
    try {
      const signer = await props.onExportSignerPublicKey();
      setExported(signer);
      props.onNotify('success', t('txt_backup_signer_key_exported', { keyId: signer.keyId }));
      if (!signer.slhKeyId || !signer.slhPublicKey) {
        // No SLH leg yet: this export pins only one leg of the
        // dual signature. Say so before it is filed away as the
        // complete offline anchor.
        props.onNotify('warning', t('txt_backup_signer_key_export_no_slh'));
      }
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
      exportInFlightRef.current = false;
      setExporting(false);
    }
  }

  async function handlePin(candidate: SignerLegs | 'partial-slh' | null) {
    if (pinInFlightRef.current || !masterPassword.trim()) return;
    if (candidate === 'partial-slh') {
      props.onNotify('error', t('txt_backup_signer_key_pin_partial_slh'));
      return;
    }
    if (!candidate) {
      props.onNotify('error', t('txt_backup_signer_key_pin_invalid'));
      return;
    }
    if (publicKeyByteLength(candidate.publicKey) !== 2592
      || (candidate.slhPublicKey
        && publicKeyByteLength(candidate.slhPublicKey) !== 64)
      || (candidate.slhKeyId
        && candidate.slhKeyId.toLowerCase() === candidate.keyId.toLowerCase())) {
      props.onNotify('error', t('txt_backup_signer_key_pin_invalid'));
      return;
    }
    if (!candidate.slhKeyId || !candidate.slhPublicKey) {
      // Old single-signed export: pinning is legitimate for old
      // archives, but it is one leg only — an explicit confirm,
      // not a toast that scrolls past while the pin lands.
      if (!window.confirm(t('txt_backup_signer_key_pin_single_leg'))) return;
    }
    pinInFlightRef.current = true;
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
      pinInFlightRef.current = false;
      setPinning(false);
    }
  }

  async function handleRemove(key: BackupTrustedSignerKey) {
    if (removeInFlightRef.current || !masterPassword.trim()) return;
    const leg = signerLegLabel(key.publicKey);
    // Confirm names the leg being removed; dropping one leg of a
    // dual pair downgrades restore trust to single-leg (dual
    // archives then fail), which the confirm must say out loud.
    const legsPresent = new Set(pinned.map((entry) => signerLegLabel(entry.publicKey)));
    const downgrade = pinned.length > 1 && legsPresent.size > 1
      ? ` ${t('txt_backup_signer_key_unpin_single_leg_downgrade', { leg })}` : '';
    const confirmText = pinned.length <= 1
      ? `${t('txt_backup_signer_key_unpin_confirm', { keyId: key.keyId })} ${t('txt_backup_signer_key_unpin_last')}`
      : `${leg} · ${t('txt_backup_signer_key_unpin_confirm', { keyId: key.keyId })}${downgrade}`;
    if (!window.confirm(confirmText)) return;
    removeInFlightRef.current = true;
    setRemovingKeyId(key.keyId);
    try {
      await props.onRemovePinnedSignerKey(key.keyId, masterPassword, stepUpCode);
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
      removeInFlightRef.current = false;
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
        <>
          <div className="backup-recovery-active">
            <ShieldCheck size={14} aria-hidden="true" />
            <span>{t('txt_backup_signer_key_exported', { keyId: exported.keyId })}</span>
          </div>
          {!exported.slhKeyId || !exported.slhPublicKey ? (
            <p className="backup-recovery-note" role="alert">
              {t('txt_backup_signer_key_export_no_slh')}
            </p>
          ) : null}
        </>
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
        {pinnedState === 'loading' ? (
          <p className="backup-recovery-note">{t('txt_loading')}</p>
        ) : pinnedState === 'error' ? (
          <p className="backup-recovery-note" role="alert">{t('txt_load_failed')}</p>
        ) : pinned.length === 0 ? (
          <p className="backup-recovery-note">{t('txt_backup_signer_key_pinned_none')}</p>
        ) : (
          <ul className="backup-pinned-signer-list">
            {pinned.map((key) => (
              <li key={key.keyId} className="backup-recovery-active">
                <ShieldCheck size={14} aria-hidden="true" />
                <span>{signerLegLabel(key.publicKey)} · {key.keyId}</span>
                <button
                  type="button"
                  className="btn btn-danger small"
                  aria-label={`${t('txt_backup_signer_key_unpin')} ${signerLegLabel(key.publicKey)} ${key.keyId}`}
                  disabled={busy || !masterPassword.trim()}
                  onClick={() => void handleRemove(key)}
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
