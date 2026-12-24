import { useState } from 'preact/hooks';
import type { ToastMessage } from '@/lib/types';

export function useToastManager() {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  function removeToast(id: string) {
    setToasts((prev) => prev.filter((toast) => toast.id !== id));
  }

  function pushToast(
    type: ToastMessage['type'],
    text: string,
    options: { persistent?: boolean } = {}
  ) {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    const persistent = options.persistent === true;
    // deep3240: persistent toasts are never evicted by newer ones.
    setToasts((prev) => {
      const kept = prev.filter((toast) => toast.persistent);
      const transient = prev.filter((toast) => !toast.persistent).slice(-3);
      return [...kept, ...transient, { id, type, text, persistent }];
    });
    if (!persistent) {
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((toast) => toast.id !== id));
      }, 4500);
    }
  }

  function clearToasts() {
    setToasts([]);
  }

  return {
    toasts,
    pushToast,
    removeToast,
    clearToasts,
  };
}
