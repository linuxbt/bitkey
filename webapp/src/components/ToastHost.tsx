import type { ToastMessage } from '@/lib/types';
import { t } from '@/lib/i18n';

interface ToastHostProps {
  toasts: ToastMessage[];
  onClose: (id: string) => void;
}

export default function ToastHost({ toasts, onClose }: ToastHostProps) {
  // deep21840: the live region stays mounted (empty) at all times.
  // Rendering it together with the first toast let screen readers
  // miss the announcement, since the region and its content arrived
  // in the same DOM update. The empty stack has no height, so it
  // neither shows nor intercepts clicks.
  // deep43440 F5: no aria-live on the list itself — each item
  // carries role=status/alert, which is its own live region;
  // nesting both double-announces.
  return (
    <ul className="toast-stack">
      {toasts.map((toast) => (
        <li key={toast.id} className={`toast-item ${toast.type}`} role={toast.type === 'error' ? 'alert' : 'status'}>
          <div className="toast-text">{toast.text}</div>
          <button type="button" className="toast-close" onClick={() => onClose(toast.id)} aria-label={t('txt_close')}>
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M3 3l8 8M11 3l-8 8" />
            </svg>
          </button>
          {!toast.persistent && <div className="toast-progress" />}
        </li>
      ))}
    </ul>
  );
}
