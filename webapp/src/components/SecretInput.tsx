import type { JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { Eye, EyeOff } from 'lucide-preact';
import { t } from '@/lib/i18n';

export default function SecretInput(props: JSX.InputHTMLAttributes<HTMLInputElement>) {
  const [visible, setVisible] = useState(false);
  const action = t(visible ? 'txt_hide' : 'txt_reveal');
  // deep1320: an external value change (switching items/records)
  // re-masks; typing while revealed does not.
  const lastTypedRef = useRef<string | null>(null);
  const value = typeof props.value === 'string' ? props.value : null;
  useEffect(() => {
    if (value !== null && lastTypedRef.current !== null && value !== lastTypedRef.current) {
      setVisible(false);
    }
    lastTypedRef.current = value;
  }, [value]);
  const { onInput, ...rest } = props;
  return (
    <div className="password-wrap">
      <input
        className="input"
        autoComplete="off"
        {...rest}
        type={visible ? 'text' : 'password'}
        autoCapitalize="none"
        autoCorrect="off"
        spellcheck={false}
        onInput={(event) => {
          lastTypedRef.current = (event.currentTarget as HTMLInputElement).value;
          onInput?.(event as never);
        }}
      />
      <button type="button" className="eye-btn" title={action} aria-label={action} aria-pressed={visible} onClick={() => setVisible(!visible)}>
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}
