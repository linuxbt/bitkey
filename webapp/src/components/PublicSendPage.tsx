import { useEffect, useRef, useState } from 'preact/hooks';
import { Clipboard, Download, Eye, EyeOff, Lock } from 'lucide-preact';
import { accessPublicSend, accessPublicSendFile, decryptPublicSend, decryptPublicSendFileBytes } from '@/lib/api/send';
import { copyTextToClipboard } from '@/lib/clipboard';
import { toBufferSource } from '@/lib/crypto';
import { downloadBytesAsFile, readResponseBytesWithProgress } from '@/lib/download';
import NotFoundPage from '@/components/NotFoundPage';
import StandalonePageFrame from '@/components/StandalonePageFrame';
import { getDemoPublicSend, IS_DEMO_MODE } from '@/lib/demo';
import { getLocale, t } from '@/lib/i18n';
import { looksLikeCipherString } from '@/lib/app-support';

interface PublicSendPageProps {
  accessId: string;
  keyPart: string | null;
}

interface PublicSendFileData {
  id: string;
  fileName?: string | null;
  sizeName?: string | null;
}

interface PublicSendData {
  id: string;
  type: 0 | 1;
  decName?: string | null;
  decText?: string | null;
  decTextHidden?: boolean;
  decFileName?: string | null;
  expirationDate?: string | null;
  file?: PublicSendFileData | null;
}

function decodeBase64Url(value: string): Uint8Array | null {
  try {
    const raw = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = raw + '='.repeat((4 - (raw.length % 4)) % 4);
    const decoded = atob(padded);
    const out = new Uint8Array(decoded.length);
    for (let i = 0; i < decoded.length; i += 1) out[i] = decoded.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function hasUsableSendKey(keyPart: string | null): boolean {
  if (!keyPart) return false;
  const bytes = decodeBase64Url(keyPart);
  return !!bytes && bytes.length >= 16;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' ? value as Record<string, unknown> : null;
}

function formatSendDate(value: string | null | undefined): string {
  if (!value) return '';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return '';
  return parsed.toLocaleString(getLocale());
}

function optionalString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

// deep3600: a name that failed decryption may still hold the raw
// EncString; treat it as absent so display/download fall back to a
// generic name. Plain legacy names pass through unchanged.
function plainSendFileName(value: string | null | undefined): string | null {
  const name = String(value || '').trim();
  return name && !looksLikeCipherString(name) ? name : null;
}

function parsePublicSendData(value: unknown): PublicSendData | null {
  const source = asRecord(value);
  if (!source) return null;
  const id = optionalString(source.id);
  const rawType = Number(source.type);
  if (!id || (rawType !== 0 && rawType !== 1)) return null;

  const fileSource = asRecord(source.file);
  const fileId = optionalString(fileSource?.id);
  const file = fileSource && fileId
    ? {
        id: fileId,
        fileName: optionalString(fileSource.fileName),
        sizeName: optionalString(fileSource.sizeName),
      }
    : null;
  if (rawType === 1 && !file) return null;

  return {
    id,
    type: rawType,
    decName: optionalString(source.decName),
    decText: optionalString(source.decText),
    // deep25440: the sender's hidden flag (text.hidden) rides along
    // in the access payload; the page masks the text until revealed.
    decTextHidden: asRecord(source.text)?.hidden === true,
    decFileName: optionalString(source.decFileName),
    expirationDate: optionalString(source.expirationDate),
    file,
  };
}

export default function PublicSendPage(props: PublicSendPageProps) {
  const initialDemoSend = IS_DEMO_MODE ? getDemoPublicSend(props.accessId) : null;
  const [loading, setLoading] = useState(!IS_DEMO_MODE);
  const [password, setPassword] = useState('');
  const [needPassword, setNeedPassword] = useState(false);
  const [error, setError] = useState('');
  const [notFound, setNotFound] = useState(IS_DEMO_MODE && !initialDemoSend);
  // deep115440: bind the loaded Send to the accessId it was loaded
  // for and judge during render, like VaultPage's revealCurrent —
  // an effect-only clear paints the previous link's Send for one
  // frame after switching links. Every write goes through
  // setSendData, which stamps the accessId of the render that
  // started the load, so a late result for the old link is gated
  // out under the new one even before the effect cleanup runs.
  const [sendState, setSendState] = useState<{ accessId: string; data: PublicSendData | null }>(
    { accessId: props.accessId, data: initialDemoSend },
  );
  const sendData = sendState.accessId === props.accessId ? sendState.data : null;
  // The switch frame (stale stamp, effect not run yet) is a loading
  // frame, not the previous link's password form / unavailable note.
  const effectiveLoading = loading || sendState.accessId !== props.accessId;
  const setSendData = (data: PublicSendData | null) => {
    setSendState({ accessId: props.accessId, data });
  };
  const [busy, setBusy] = useState(false);
  const [downloadPercent, setDownloadPercent] = useState<number | null>(null);
  const [textRevealed, setTextRevealed] = useState(false);
  const loadRequestRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);
  const downloadGenerationRef = useRef(0);

  async function loadSend(pass?: string): Promise<void> {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    const requestId = loadRequestRef.current + 1;
    loadRequestRef.current = requestId;
    loadAbortRef.current = controller;
    setBusy(true);
    setError('');
    setNotFound(false);
    setLoading(true);
    try {
      if (IS_DEMO_MODE) {
        const demoSend = getDemoPublicSend(props.accessId);
        if (!demoSend) {
          setNotFound(true);
          setSendData(null);
          return;
        }
        setSendData(demoSend);
        setNeedPassword(false);
        return;
      }
      if (!hasUsableSendKey(props.keyPart)) {
        setNotFound(true);
        setSendData(null);
        return;
      }
      const data = await accessPublicSend(props.accessId, props.keyPart, pass, { signal: controller.signal });
      if (controller.signal.aborted || requestId !== loadRequestRef.current) return;
      if (!props.keyPart) {
        setError(t('txt_this_link_is_missing_decryption_key'));
        setSendData(null);
        return;
      }
      const decrypted = await decryptPublicSend(data, props.keyPart);
      if (controller.signal.aborted || requestId !== loadRequestRef.current) return;
      const parsed = parsePublicSendData(decrypted);
      if (!parsed) throw new Error(t('txt_send_unavailable'));
      setTextRevealed(false);
      setSendData(parsed);
      setNeedPassword(false);
      // deep2760: a text Send needs the password no more once unlocked;
      // a file Send still needs it for the download request.
      if (parsed.type !== 1) setPassword('');
    } catch (e) {
      if (controller.signal.aborted || requestId !== loadRequestRef.current) return;
      const err = e as Error & { status?: number };
      if (err.status === 401) {
        setNeedPassword(true);
        setError(t('txt_this_send_is_password_protected'));
      } else if (err.status === 404) {
        setNeedPassword(false);
        setNotFound(true);
        setError('');
      } else {
        setError(err.message || t('txt_failed_to_open_send'));
      }
      setSendData(null);
    } finally {
      if (controller.signal.aborted || requestId !== loadRequestRef.current) return;
      setBusy(false);
      setLoading(false);
    }
  }

  async function downloadFile(): Promise<void> {
    if (!sendData?.id || !sendData?.file?.id) return;
    // deep3000: generation guard — a link switch (or a newer
    // download) invalidates this run's state writes and file save.
    const generation = downloadGenerationRef.current + 1;
    downloadGenerationRef.current = generation;
    const stale = () => generation !== downloadGenerationRef.current;
    setBusy(true);
    setDownloadPercent(null);
    setError('');
    try {
      if (IS_DEMO_MODE) {
        const bytes = new TextEncoder().encode('NodeWarden demo file Send.\nThis download is generated locally in demo mode.\n');
        downloadBytesAsFile(bytes, plainSendFileName(sendData.decFileName) || plainSendFileName(sendData.file?.fileName) || 'nodewarden-demo-send.txt', 'application/octet-stream');
        return;
      }
      const url = await accessPublicSendFile(sendData.id, sendData.file.id, props.keyPart, password || undefined);
      if (stale()) return;
      const resp = await fetch(url, { cache: 'no-store' });
      if (stale()) { await resp.body?.cancel().catch(() => undefined); return; }
      if (!resp.ok) throw new Error(t('txt_download_failed'));
      const encryptedBytes = await readResponseBytesWithProgress(resp, (progress) => {
        if (!stale()) setDownloadPercent(progress.percent);
      });
      if (stale()) return;
      let blob: Blob;
      if (props.keyPart) {
        try {
          const decryptedBytes = await decryptPublicSendFileBytes(encryptedBytes, props.keyPart);
          blob = new Blob([toBufferSource(decryptedBytes)], { type: 'application/octet-stream' });
        } catch {
          // Legacy compatibility: early web-created file sends uploaded plaintext bytes.
          blob = new Blob([toBufferSource(encryptedBytes)], { type: 'application/octet-stream' });
        }
      } else {
        blob = new Blob([toBufferSource(encryptedBytes)], { type: 'application/octet-stream' });
      }
      downloadBytesAsFile(
        new Uint8Array(await blob.arrayBuffer()),
        plainSendFileName(sendData.decFileName) || plainSendFileName(sendData.file?.fileName) || t('txt_send_file'),
        'application/octet-stream'
      );
    } catch (e) {
      if (stale()) return;
      const err = e as Error;
      setError(err.message || t('txt_download_failed'));
    } finally {
      if (!stale()) {
        setBusy(false);
        setDownloadPercent(null);
      }
    }
  }

  useEffect(() => {
    // deep3000: switching links clears the previous send's password,
    // data and error immediately (never show/send them under the new
    // link) and invalidates any in-flight download.
    downloadGenerationRef.current += 1;
    setTextRevealed(false);
    setPassword('');
    setSendData(null);
    setError('');
    setNeedPassword(false);
    setDownloadPercent(null);
    if (IS_DEMO_MODE) {
      const demoSend = getDemoPublicSend(props.accessId);
      setSendData(demoSend);
      setNotFound(!demoSend);
      setNeedPassword(false);
      setError('');
      setLoading(false);
      return;
    }
    void loadSend();
    return () => {
      loadAbortRef.current?.abort();
    };
  }, [props.accessId, props.keyPart]);

  if (!effectiveLoading && notFound) {
    return <NotFoundPage title={t('txt_page_not_found')} message={t('txt_send_unavailable')} />;
  }

  return (
    <div className="auth-page public-send-page">
      <StandalonePageFrame
        title={sendData ? (sendData.decName || t('txt_no_name')) : t('txt_nodewarden_send')}
        eyebrow={sendData ? t('txt_nodewarden_send') : undefined}
      >
        {effectiveLoading && <p className="muted">{t('txt_loading')}</p>}

        {!effectiveLoading && needPassword && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadSend(password);
            }}
          >
            <label className="field">
              <span>{t('txt_password')}</span>
              <div className="password-wrap">
                <input
                  className="input"
                  type="password"
                  value={password}
                  autoComplete="off"
                  onInput={(e) => setPassword((e.currentTarget as HTMLInputElement).value)}
                />
              </div>
            </label>
            <button type="submit" className="btn btn-primary full" disabled={busy}>
              <Lock size={14} className="btn-icon" /> {t('txt_unlock_send')}
            </button>
          </form>
        )}

        {!effectiveLoading && sendData && (
          <>
            {sendData.type === 0 ? (
              <div className="card public-send-card">
                <div className="public-send-card-head">
                  <span>{t('txt_text_send')}</span>
                  <span className="public-send-actions">
                    {sendData.decTextHidden ? (
                      <button
                        type="button"
                        className="btn btn-secondary small public-send-reveal-btn"
                        aria-pressed={textRevealed}
                        onClick={() => setTextRevealed((current) => !current)}
                      >
                        {textRevealed
                          ? <><EyeOff size={14} className="btn-icon" /> {t('txt_hide')}</>
                          : <><Eye size={14} className="btn-icon" /> {t('txt_reveal')}</>}
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn btn-secondary small public-send-copy-btn"
                      disabled={!sendData.decText}
                      onClick={() => void copyTextToClipboard(sendData.decText || '')}
                    >
                      <Clipboard size={14} className="btn-icon" />
                      {t('txt_copy')}
                    </button>
                  </span>
                </div>
                <div className="notes">
                  {sendData.decTextHidden && !textRevealed
                    ? '••••••••••••'
                    : (sendData.decText || '')}
                </div>
              </div>
            ) : (
              <div className="card public-send-card">
                <div className="kv-line">
                  <span>{t('txt_file')}</span>
                  <strong>{plainSendFileName(sendData.decFileName) || plainSendFileName(sendData.file?.fileName) || sendData.file?.sizeName || t('txt_encrypted_file')}</strong>
                </div>
                <button type="button" className="btn btn-primary full" disabled={busy} onClick={() => void downloadFile()}>
                  <Download size={14} className="btn-icon" /> {downloadPercent == null ? (busy ? t('txt_downloading') : t('txt_download')) : t('txt_downloading_percent', { percent: downloadPercent })}
                </button>
              </div>
            )}
            {!!sendData.expirationDate && <p className="muted">{t('txt_expires_at_value', { value: formatSendDate(sendData.expirationDate) })}</p>}
          </>
        )}

        {!effectiveLoading && !sendData && !needPassword && !error && (
          <p className="muted">
            <Eye size={14} className="inline-status-icon" /> {t('txt_send_unavailable')}
          </p>
        )}
        {!!error && !effectiveLoading && <p className="local-error" role="alert">{error}</p>}
      </StandalonePageFrame>
    </div>
  );
}
