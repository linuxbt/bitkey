import { ACCOUNT_KDF } from '../../../shared/kdf';
import { t } from '@/lib/i18n';

export default function KdfSettings() {
  return <section className="settings-submodule">
    <h3>{t('txt_kdf_settings')}</h3>
    <div className="settings-vertical-fields">
      <div className="field"><span>{t('txt_kdf_algorithm')}</span><strong>Argon2id</strong></div>
      <div className="field"><span>{t('txt_kdf_iterations')}</span><strong>{ACCOUNT_KDF.kdfIterations}</strong></div>
      <div className="field"><span>{t('txt_kdf_memory')}</span><strong>{ACCOUNT_KDF.kdfMemory}</strong></div>
      <div className="field"><span>{t('txt_kdf_parallelism')}</span><strong>{ACCOUNT_KDF.kdfParallelism}</strong></div>
    </div>
  </section>;
}
