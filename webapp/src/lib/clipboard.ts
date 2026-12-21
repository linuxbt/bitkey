import { dispatchAppNotify } from '@/lib/app-notify';
import { t } from '@/lib/i18n';

interface CopyTextOptions {
  successMessage?: string;
  errorMessage?: string;
  emptyMessage?: string;
  notify?: boolean;
  onSuccess?: () => void;
  onError?: () => void;
  /** Milliseconds before the copied secret is cleared. 0 disables. */
  clearAfterMs?: number;
}

export const CLIPBOARD_CLEAR_AFTER_MS = 60_000;

let clearTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * Schedule clearing a copied secret from the clipboard. Only clears when
 * the clipboard still holds exactly what we copied, so a later user copy
 * is never clobbered. readText may be denied (permissions/focus); in that
 * case we leave the clipboard alone rather than guessing.
 */
export function scheduleClipboardClear(text: string, clearAfterMs: number = CLIPBOARD_CLEAR_AFTER_MS): void {
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = null;
  if (!text || clearAfterMs <= 0 || typeof navigator === 'undefined' || !navigator.clipboard) return;
  clearTimer = setTimeout(() => {
    clearTimer = null;
    void (async () => {
      try {
        const current = await navigator.clipboard.readText();
        if (current === text) await navigator.clipboard.writeText('');
      } catch {
        // Clipboard read denied; do not clear blindly.
      }
    })();
  }, clearAfterMs);
}

export async function copyTextToClipboard(value: string, options: CopyTextOptions = {}): Promise<boolean> {
  const text = String(value || '');
  if (!text.trim()) {
    if (options.notify !== false) {
      dispatchAppNotify('warning', options.emptyMessage || t('txt_nothing_to_copy'));
    }
    return false;
  }

  try {
    await navigator.clipboard.writeText(text);
    scheduleClipboardClear(text, options.clearAfterMs ?? CLIPBOARD_CLEAR_AFTER_MS);
    options.onSuccess?.();
    if (options.notify !== false) {
      dispatchAppNotify('success', options.successMessage || t('txt_copied'));
    }
    return true;
  } catch {
    options.onError?.();
    if (options.notify !== false) {
      dispatchAppNotify('error', options.errorMessage || t('txt_copy_failed'));
    }
    return false;
  }
}
