import { dispatchAppNotify } from '@/lib/app-notify';
import { t } from '@/lib/i18n';
import { getLockGeneration, isLockGenerationCurrent } from '@/lib/lock-generation';

interface CopyTextOptions {
  successMessage?: string;
  errorMessage?: string;
  emptyMessage?: string;
  notify?: boolean;
  onSuccess?: () => void;
  onError?: () => void;
  /** Milliseconds before the copied secret is cleared. 0 disables. */
  clearAfterMs?: number;
  /** deep1080: false for non-secret copies (no auto-clear scheduled). */
  secret?: boolean;
  /**
   * Lock generation captured when the async action that produced this
   * value started (Send/invite creation). If the vault locked since, the
   * copy is dropped instead of landing a share link on the clipboard
   * behind the lock screen. Capturing at copy time alone is too late:
   * the lock may already have happened while the request was in flight.
   */
  lockGeneration?: number;
}

export const CLIPBOARD_CLEAR_AFTER_MS = 60_000;

// The last secret we put on the clipboard and have not yet confirmed
// cleared. Kept so the clear can be retried when the first attempt is
// denied (unfocused document, missing clipboard-read permission) and so
// lock/logout/page-hide can clear it immediately instead of waiting for
// the timer.
let pendingSecret: string | null = null;
// deep3240: copy sequence — only the latest copy registers pending.
let copySequence = 0;
// deep5040/deep17040: serialize copy writes AND the pending-clear
// read+write on one queue. Unserialized, a clear whose readText
// resolved before a fresh copy landed could write '' after it and
// erase the just-copied secret.
let copyWriteQueue: Promise<unknown> = Promise.resolve();
let clearTimer: ReturnType<typeof setTimeout> | null = null;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
let retryListenersArmed = false;

function clipboardAvailable(): boolean {
  return typeof navigator !== 'undefined' && !!navigator.clipboard;
}

function stopTimers(): void {
  if (clearTimer) clearTimeout(clearTimer);
  if (retryTimer) clearTimeout(retryTimer);
  clearTimer = null;
  retryTimer = null;
}

function disarmRetryListeners(): void {
  if (!retryListenersArmed) return;
  retryListenersArmed = false;
  try {
    window.removeEventListener('focus', onRetrySignal);
    document.removeEventListener('visibilitychange', onRetrySignal);
  } catch {
    // Non-browser environment; timers still apply.
  }
}

function onRetrySignal(): void {
  try {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
  } catch {
    // Fall through and attempt the clear anyway.
  }
  void attemptPendingClear();
}

// When the timed clear cannot read the clipboard (permission denied or
// document unfocused), keep the pending secret and retry on the next
// focus/visibility return — when readText is allowed again — plus a slow
// timer retry. Giving up silently would leave the secret on the
// clipboard indefinitely.
function armRetry(): void {
  if (!pendingSecret) return;
  if (!retryListenersArmed) {
    retryListenersArmed = true;
    try {
      window.addEventListener('focus', onRetrySignal);
      document.addEventListener('visibilitychange', onRetrySignal);
    } catch {
      retryListenersArmed = false;
    }
  }
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = setTimeout(() => {
    retryTimer = null;
    void attemptPendingClear();
  }, 15_000);
}

function settlePending(): void {
  pendingSecret = null;
  stopTimers();
  disarmRetryListeners();
}

/**
 * Try to clear the pending secret. Only clears when the clipboard still
 * holds exactly what we copied, so a later user copy is never clobbered;
 * if the clipboard now holds something else the pending secret is gone
 * and we stop tracking it. Returns false when the clipboard could not be
 * read, in which case the clear stays pending and is retried.
 */
// readText() with permission still at "prompt" makes the browser show
// a clipboard-permission dialog — and the timed clear/retry tends to
// fire exactly when the user next pastes or focuses the login form,
// so the dialog appears to be caused by pasting. Never request the
// permission: only read when it is already granted. Querying the
// Permissions API does not prompt. When it is not granted the clear
// stays pending (retried on focus/visibility) and lock/logout/
// page-hide still overwrite unconditionally via clearCopiedClipboardNow.
async function clipboardReadGranted(): Promise<boolean> {
  try {
    const permissions = (navigator as Navigator & {
      permissions?: { query?: (descriptor: { name: string }) => Promise<{ state: string }> };
    }).permissions;
    if (!permissions?.query) return false;
    const status = await permissions.query({ name: 'clipboard-read' });
    return status.state === 'granted';
  } catch {
    // Browsers without a clipboard-read permission descriptor
    // (Firefox/Safari) throw here; treat as not granted.
    return false;
  }
}

function attemptPendingClear(): Promise<boolean> {
  // Capture the target at enqueue time: a copy queued ahead of this
  // clear replaces pendingSecret, and the clear must then no-op
  // instead of clearing the newer secret it finds when it runs.
  const text = pendingSecret;
  if (!text) return Promise.resolve(true);
  const run = copyWriteQueue.then(() => attemptPendingClearSerialized(text));
  copyWriteQueue = run.catch(() => undefined);
  return run;
}

async function attemptPendingClearSerialized(text: string): Promise<boolean> {
  if (pendingSecret !== text) return true; // A newer copy superseded it.
  if (!clipboardAvailable() || !(await clipboardReadGranted())) {
    if (pendingSecret === text) armRetry();
    return false;
  }
  try {
    const current = await navigator.clipboard.readText();
    if (pendingSecret !== text) return true; // A newer copy superseded it.
    if (current === text) await navigator.clipboard.writeText('');
    settlePending();
    return true;
  } catch {
    if (pendingSecret === text) armRetry();
    return false;
  }
}

/**
 * Clear a copied secret right now (vault lock, logout, page hide).
 * Unlike the timed clear this overwrites unconditionally when a secret
 * is still pending: at lock time the user expects the secret gone, and
 * readText may be unavailable exactly when the page is going away. The
 * only thing it can clobber is a copy made within the clear window
 * after the secret, which is the safer side of the trade-off.
 */
export function clearCopiedClipboardNow(): Promise<void> {
  // deep115440 batch11: run on copyWriteQueue like every other
  // clipboard write. Unserialized, a clear issued while a copy
  // write was still in flight wrote '' first and the copy then
  // landed after it, leaving the secret on the clipboard past
  // the lock/logout that was supposed to clear it. The pending
  // secret is read when the queued clear runs, so it also covers
  // a copy that was queued ahead of it; a copy queued after the
  // clear still lands after it, in call order.
  const run = copyWriteQueue.then(() => clearCopiedClipboardNowSerialized());
  copyWriteQueue = run.catch(() => undefined);
  return run;
}

async function clearCopiedClipboardNowSerialized(): Promise<void> {
  const text = pendingSecret;
  if (!text) return;
  settlePending();
  if (!clipboardAvailable()) return;
  try {
    await navigator.clipboard.writeText('');
  } catch {
    // Best effort: the page may already be unloading. Re-arm as pending
    // so a later focus (bfcache restore) retries the checked clear.
    if (!pendingSecret) {
      pendingSecret = text;
      armRetry();
    }
  }
}

let pageHideListenerArmed = false;
function armPageHideClear(): void {
  if (pageHideListenerArmed || typeof window === 'undefined') return;
  pageHideListenerArmed = true;
  // Closing/hiding the page must not leave the copied secret behind for
  // the next user of the machine. pagehide is the last reliable hook;
  // beforeunload covers older engines.
  window.addEventListener('pagehide', () => void clearCopiedClipboardNow());
  window.addEventListener('beforeunload', () => void clearCopiedClipboardNow());
}

/**
 * Schedule clearing a copied secret from the clipboard. Only clears when
 * the clipboard still holds exactly what we copied, so a later user copy
 * is never clobbered. If the clipboard cannot be read when the timer
 * fires, the clear stays pending and retries on focus/visibility return
 * instead of being abandoned.
 */
export function scheduleClipboardClear(text: string, clearAfterMs: number = CLIPBOARD_CLEAR_AFTER_MS): void {
  stopTimers();
  disarmRetryListeners();
  pendingSecret = null;
  if (!text || clearAfterMs <= 0 || !clipboardAvailable()) return;
  pendingSecret = text;
  armPageHideClear();
  clearTimer = setTimeout(() => {
    clearTimer = null;
    void attemptPendingClear();
  }, clearAfterMs);
}

// deep5040: the write+registration section runs on copyWriteQueue
// (declared above): two concurrent copies used to interleave
// writeText resolutions, so the earlier secret could land after the
// later copy registered its pending-clear.
export function copyTextToClipboard(value: string, options: CopyTextOptions = {}): Promise<boolean> {
  // deep5520: capture the lock generation at call time, not when the
  // queued write finally runs — a copy queued behind another write
  // must not adopt the post-lock generation and land its secret on
  // the clipboard behind the lock screen.
  const queuedOptions: CopyTextOptions = {
    ...options,
    lockGeneration: options.lockGeneration ?? getLockGeneration(),
  };
  const run = copyWriteQueue.then(() => copyTextToClipboardSerialized(value, queuedOptions));
  copyWriteQueue = run.catch(() => undefined);
  return run;
}

async function copyTextToClipboardSerialized(value: string, options: CopyTextOptions = {}): Promise<boolean> {
  const text = String(value || '');
  // deep2760: whitespace-only values are real secrets; only '' is empty.
  if (!text) {
    if (options.notify !== false) {
      dispatchAppNotify('warning', options.emptyMessage || t('txt_nothing_to_copy'));
    }
    return false;
  }

  // Lock-generation gate: a copy that resolves after the vault was
  // locked/logged out must not land its secret on the clipboard behind
  // the lock screen (the lock-time clear already ran by then). Callers
  // whose value came from an async action pass the generation captured
  // when that action started; a stale one drops the copy before writing.
  const generation = options.lockGeneration ?? getLockGeneration();
  if (!isLockGenerationCurrent(generation)) return false;
  const sequence = ++copySequence;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    options.onError?.();
    if (options.notify !== false) {
      dispatchAppNotify('error', options.errorMessage || t('txt_copy_failed'));
    }
    return false;
  }
  if (!isLockGenerationCurrent(generation)) {
    // We just wrote it, so clear it again right away rather than
    // reporting a successful copy of a secret into a locked vault.
    pendingSecret = text;
    // Already running on copyWriteQueue: clear inline instead of
    // enqueueing behind ourselves.
    await clearCopiedClipboardNowSerialized();
    return false;
  }
  if (sequence !== copySequence) {
    // A newer copy superseded this one while the write was in
    // flight; it owns the pending-clear registration.
    return true;
  }
  if (options.secret !== false) {
    scheduleClipboardClear(text, options.clearAfterMs ?? CLIPBOARD_CLEAR_AFTER_MS);
  } else {
    // deep1920: this write overwrote the clipboard, so any pending
    // secret is no longer there; settle instead of retrying forever
    // and later clearing unrelated content on lock.
    settlePending();
  }
  options.onSuccess?.();
  if (options.notify !== false) {
    dispatchAppNotify('success', options.successMessage || t('txt_copied'));
  }
  return true;
}
