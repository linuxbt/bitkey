// Cross-tab lock/logout synchronization.
//
// Locking or logging out in one tab must lock every other tab of the same
// origin: otherwise a second tab keeps the decrypted vault and its in-memory
// vault keys after the user believes the vault is locked. Messages carry no
// secrets — only the action, a random per-tab sender id and a nonce — and
// are sent over BroadcastChannel with a localStorage `storage` event
// fallback for browsers without BroadcastChannel. Unlock is deliberately
// never synchronized: vault keys must not cross tabs.
//
// A tab restored from the back/forward cache, or resumed after being
// frozen/discarded in the background, may have missed both transports while
// it was suspended — yet it comes back with the decrypted vault still in
// memory. subscribeLockSync therefore re-reads the stored message on
// `pageshow` and on `visibilitychange` to visible, and applies it if the
// lock/logout happened after this tab subscribed (see
// parseStoredLockSyncForResume for why older messages are ignored).

export type LockSyncAction = 'lock' | 'logout';

export interface LockSyncMessage {
  type: LockSyncAction;
  senderId: string;
  nonce: string;
  at: number;
}

const LOCK_SYNC_CHANNEL = 'bitkey.lock-sync.v1';
const LOCK_SYNC_STORAGE_KEY = 'bitkey.lock-sync.v1';

function randomId(): string {
  try {
    return Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  }
}

const senderId = randomId();
let channel: BroadcastChannel | null = null;

function getChannel(): BroadcastChannel | null {
  if (channel) return channel;
  try {
    if (typeof BroadcastChannel === 'undefined') return null;
    channel = new BroadcastChannel(LOCK_SYNC_CHANNEL);
    // Node (tests) keeps the process alive for an open channel; browsers
    // have no unref and keep delivering while the page is open.
    (channel as { unref?: () => void }).unref?.();
  } catch {
    channel = null;
  }
  return channel;
}

export function parseLockSyncMessage(raw: unknown): LockSyncMessage | null {
  let value: unknown = raw;
  if (typeof raw === 'string') {
    try {
      value = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== 'object') return null;
  const message = value as Record<string, unknown>;
  if (message.type !== 'lock' && message.type !== 'logout') return null;
  if (typeof message.senderId !== 'string' || !message.senderId) return null;
  if (typeof message.nonce !== 'string' || !message.nonce) return null;
  return {
    type: message.type,
    senderId: message.senderId,
    nonce: message.nonce,
    at: typeof message.at === 'number' && Number.isFinite(message.at) ? message.at : 0,
  };
}

// Builds the receiving side: validates, ignores this tab's own messages and
// dedupes the same message arriving over both transports.
export function createLockSyncReceiver(
  handler: (action: LockSyncAction) => void,
  ownSenderId: string = senderId
): (raw: unknown) => void {
  const seenNonces: string[] = [];
  return (raw: unknown) => {
    const message = parseLockSyncMessage(raw);
    if (!message || message.senderId === ownSenderId) return;
    if (seenNonces.includes(message.nonce)) return;
    seenNonces.push(message.nonce);
    if (seenNonces.length > 32) seenNonces.splice(0, seenNonces.length - 32);
    handler(message.type);
  };
}

// Decides whether the message persisted in localStorage must be applied
// when this tab resumes (bfcache restore / unfreeze / return to visible).
//
// Only a lock/logout broadcast *after* this tab subscribed can have been
// missed by it. A message older than the subscription predates this page:
// the user has since opened this tab and unlocked it deliberately, so
// replaying that stale lock on every visibility change would lock a vault
// nobody asked to lock. A message from after the subscription is fed
// through the normal receiver, whose nonce dedupe makes the re-read a
// no-op when the tab already received it live (including the case where it
// locked, the user unlocked again, and the tab later toggles visibility).
export function parseStoredLockSyncForResume(raw: unknown, subscribedAt: number): LockSyncMessage | null {
  const message = parseLockSyncMessage(raw);
  if (!message) return null;
  if (!Number.isFinite(subscribedAt) || message.at < subscribedAt) return null;
  if (message.at > Date.now() + 5 * 60 * 1000) return null;
  return message;
}

export function broadcastLockSync(action: LockSyncAction): void {
  const message: LockSyncMessage = {
    type: action,
    senderId,
    nonce: randomId(),
    at: Date.now(),
  };
  try {
    getChannel()?.postMessage(message);
  } catch {
    // BroadcastChannel is best-effort; the storage event below is the fallback.
  }
  try {
    localStorage.setItem(LOCK_SYNC_STORAGE_KEY, JSON.stringify(message));
  } catch {
    // Storage may be unavailable (private mode quotas); nothing else to do.
  }
}

// deep127440 batchB: once a tab has unlocked into the app, the
// persisted lock/logout message has done its job for every tab
// that was awake to receive it, and keeping it forever leaves a
// stale lock timestamp in localStorage that a later resume
// recheck must keep deduping against. Entering the unlocked app
// clears it; the next lock/logout broadcasts a fresh one.
export function clearStoredLockSyncMessage(): void {
  try {
    localStorage.removeItem(LOCK_SYNC_STORAGE_KEY);
  } catch {
    // Storage unavailable; the stale message stays deduped by nonce.
  }
}

export function subscribeLockSync(handler: (action: LockSyncAction) => void): () => void {
  const receive = createLockSyncReceiver(handler);
  const subscribedAt = Date.now();
  const bc = getChannel();
  const onMessage = (event: MessageEvent) => receive(event.data);
  const onStorage = (event: StorageEvent) => {
    if (event.key === LOCK_SYNC_STORAGE_KEY && event.newValue) receive(event.newValue);
  };
  // bfcache restore (pageshow) and unfreeze/return-to-visible
  // (visibilitychange) are the moments a suspended tab can discover it
  // missed a cross-tab lock/logout while its decrypted vault sat in
  // memory. Re-read the persisted message and apply it immediately, before
  // the user can interact with the restored page. The receiver's own-tab
  // filter and nonce dedupe keep this from re-locking a tab that already
  // handled the message and was deliberately unlocked afterwards.
  const recheckStoredLockSync = () => {
    try {
      const message = parseStoredLockSyncForResume(
        localStorage.getItem(LOCK_SYNC_STORAGE_KEY),
        subscribedAt
      );
      if (message) receive(message);
    } catch {
      // Storage unavailable; live transports above still apply.
    }
  };
  const onPageShow = () => recheckStoredLockSync();
  const onVisibilityChange = () => {
    try {
      if (document.visibilityState === 'visible') recheckStoredLockSync();
    } catch {
      // ignore: pageshow recheck still applies
    }
  };
  try {
    bc?.addEventListener('message', onMessage);
  } catch {
    // ignore: storage fallback still applies
  }
  try {
    window.addEventListener('storage', onStorage);
    window.addEventListener('pageshow', onPageShow);
  } catch {
    // ignore: BroadcastChannel still applies
  }
  try {
    document.addEventListener('visibilitychange', onVisibilityChange);
  } catch {
    // ignore: pageshow recheck still applies
  }
  return () => {
    try {
      bc?.removeEventListener('message', onMessage);
    } catch {
      // ignore
    }
    try {
      window.removeEventListener('storage', onStorage);
      window.removeEventListener('pageshow', onPageShow);
    } catch {
      // ignore
    }
    try {
      document.removeEventListener('visibilitychange', onVisibilityChange);
    } catch {
      // ignore
    }
  };
}
