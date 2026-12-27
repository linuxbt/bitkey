import type { JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { Eye, EyeOff } from 'lucide-preact';
import { t } from '@/lib/i18n';

export default function SecretInput(props: JSX.InputHTMLAttributes<HTMLInputElement>) {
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
  const identity = [
    props.id || '',
    props.name || '',
    props['aria-label'] || '',
    props.autoComplete || '',
    props.inputMode || '',
    props.readOnly ? 'readOnly' : '',
  ].join('|');
  // deep115440: bind the reveal to the (value, identity) snapshot
  // taken when it was revealed and judge it during render, like
  // VaultPage's revealCurrent — an effect-only reset paints the new
  // secret as text for one frame. Typing while revealed updates the
  // snapshot's typed value, so typing (and a controlled echo of
  // what was typed) stays revealed; any other value, or the same
  // value under a different identity, is masked on its first frame.
  const [revealSnapshot, setRevealSnapshot] = useState<{
    value: string | null;
    typedValue: string | null;
    identity: string;
  } | null>(null);
  const visible = !!revealSnapshot
    && revealSnapshot.identity === identity
    && (value === revealSnapshot.value
      || (value !== null && value === revealSnapshot.typedValue));
  const setVisible = (next: boolean) => {
    setRevealSnapshot(next ? { value, typedValue: value, identity } : null);
  };
  const action = t(visible ? 'txt_hide' : 'txt_reveal');
  useEffect(() => {
    if (value !== lastTypedRef.current) {
      setVisible(false);
    }
    lastTypedRef.current = value;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);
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
          const next = (event.currentTarget as HTMLInputElement).value;
          lastTypedRef.current = next;
          if (visible) {
            setRevealSnapshot((current) => (current ? { ...current, typedValue: next } : current));
          }
          onInput?.(event as never);
        }}
      />
      <button type="button" className="eye-btn" title={action} aria-label={action} aria-pressed={visible} onClick={() => setVisible(!visible)}>
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}
