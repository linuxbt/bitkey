import type { JSX } from 'preact';
import { useState } from 'preact/hooks';
import { Eye, EyeOff } from 'lucide-preact';
import { t } from '@/lib/i18n';

export default function SecretInput(props: JSX.InputHTMLAttributes<HTMLInputElement>) {
  const [visible, setVisible] = useState(false);
  const action = t(visible ? 'txt_hide' : 'txt_reveal');
  return (
    <div className="password-wrap">
      <input className="input" autoComplete="off" {...props} type={visible ? 'text' : 'password'} autoCapitalize="none" autoCorrect="off" spellcheck={false} />
      <button type="button" className="eye-btn" title={action} aria-label={action} onClick={() => setVisible(!visible)}>
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}
