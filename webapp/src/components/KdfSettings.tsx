import { useEffect, useState } from 'preact/hooks';
import { getPreloginKdfConfig, type PreloginKdfConfig } from '@/lib/api/auth';
import { validateKdfConfig } from '../../../shared/kdf';
import { t } from '@/lib/i18n';

export default function KdfSettings(props: { email: string; onSave: (password: string, kdf: PreloginKdfConfig) => Promise<void> }) {
  const [config, setConfig] = useState<PreloginKdfConfig | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    let active = true;
    getPreloginKdfConfig(props.email, 600000).then(value => { if (active) setConfig(value); })
      .catch(value => { if (active) setError(String(value)); });
    return () => { active = false; };
  }, [props.email]);
  async function save() {
    if (!config || busy) return;
    const invalid = validateKdfConfig(config);
    if (invalid) { setError(invalid); return; }
    setBusy(true); setError('');
    try { await props.onSave(password, config); setPassword(''); }
    catch (value) { setError(value instanceof Error ? value.message : String(value)); }
    finally { setBusy(false); }
  }
  return <section className="settings-submodule">
    <h3>{t('txt_kdf_settings')}</h3>
    <p className="field-help">{t('txt_kdf_help')}</p>
    {error && <p role="alert">{error}</p>}
    {config && <fieldset disabled={busy} className="settings-vertical-fields" style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
      <label className="field"><span>{t('txt_kdf_algorithm')}</span>
        <select className="input" value={config.kdfType} onChange={e => {
          const kdfType = Number(e.currentTarget.value);
          setConfig(kdfType === 1 ? { kdfType, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }
            : { kdfType, kdfIterations: 600000, kdfMemory: null, kdfParallelism: null });
        }}><option value="0">PBKDF2-SHA256</option><option value="1">Argon2id</option></select>
      </label>
      <label className="field"><span>{t('txt_kdf_iterations')}</span>
        <input className="input" type="number" min={config.kdfType === 0 ? 100000 : 2} max={config.kdfType === 0 ? 2000000 : 10} step="1"
          value={config.kdfIterations} onInput={e => setConfig({ ...config, kdfIterations: Number(e.currentTarget.value) })} />
      </label>
      {config.kdfType === 1 && <>
        <label className="field"><span>{t('txt_kdf_memory')}</span><input className="input" type="number" min="16" max="256" step="1"
          value={config.kdfMemory ?? 64} onInput={e => setConfig({ ...config, kdfMemory: Number(e.currentTarget.value) })} /></label>
        <label className="field"><span>{t('txt_kdf_parallelism')}</span><input className="input" type="number" min="1" max="16" step="1"
          value={config.kdfParallelism ?? 4} onInput={e => setConfig({ ...config, kdfParallelism: Number(e.currentTarget.value) })} /></label>
      </>}
      <label className="field"><span>{t('txt_current_password')}</span><input className="input" type="password" autoComplete="current-password"
        value={password} onInput={e => setPassword(e.currentTarget.value)} /></label>
      <label className="checkbox-inline"><input type="checkbox" checked={confirm} onChange={e => setConfirm(e.currentTarget.checked)} />
        <span>{t('txt_kdf_confirm')}</span></label>
      <button type="button" className="btn btn-danger" disabled={!password || !confirm || busy} onClick={() => void save()}>{t('txt_save')}</button>
    </fieldset>}
  </section>;
}
