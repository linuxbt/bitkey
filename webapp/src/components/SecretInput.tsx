import type { JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { Eye, EyeOff } from 'lucide-preact';
import { t } from '@/lib/i18n';

export default function SecretInput(props: JSX.InputHTMLAttributes<HTMLInputElement>) {
  const [visible, setVisible] = useState(false);
  const action = t(visible ? 'txt_hide' : 'txt_reveal');
  // deep1320: an external value change (switching items/records)
  // re-masks; typing while revealed does not.
  // deep37440: that includes controlled/uncontrolled switches (a
  // value appearing where there was none is a different secret,
  // even if the field was revealed while empty), and identity
  // switches where the same component position is reused for a
  // different field (id/name/aria-label/autoComplete/inputMode/
  // readOnly change) even when the value coincidentally matches.
  const lastTypedRef = useRef<string | null>(null);
  const value = typeof props.value === 'string' ? props.value : null;
  useEffect(() => {
    if (value !== lastTypedRef.current) {
      setVisible(false);
    }
    lastTypedRef.current = value;
  }, [value]);
  const identity = [
    props.id || '',
    props.name || '',
    props['aria-label'] || '',
    props.autoComplete || '',
    props.inputMode || '',
    props.readOnly ? 'readOnly' : '',
  ].join('|');
  const identityRef = useRef(identity);
  useEffect(() => {
    if (identityRef.current !== identity) {
      identityRef.current = identity;
      setVisible(false);
    }
  }, [identity]);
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
