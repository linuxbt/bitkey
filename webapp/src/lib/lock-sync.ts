// Cross-tab lock/logout synchronization.
//
// Locking or logging out in one tab must lock every other tab of the same
// origin: otherwise a second tab keeps the decrypted vault and its in-memory
// vault keys after the user believes the vault is locked. Messages carry no
// secrets — only the action, a random per-tab sender id and a nonce — and
// are sent over BroadcastChannel with a localStorage `storage` event
// fallback for browsers without BroadcastChannel. Unlock is deliberately
// never synchronized: vault keys must not cross tabs.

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

export function subscribeLockSync(handler: (action: LockSyncAction) => void): () => void {
  const receive = createLockSyncReceiver(handler);
  const bc = getChannel();
  const onMessage = (event: MessageEvent) => receive(event.data);
  const onStorage = (event: StorageEvent) => {
    if (event.key === LOCK_SYNC_STORAGE_KEY && event.newValue) receive(event.newValue);
  };
  try {
    bc?.addEventListener('message', onMessage);
  } catch {
    // ignore: storage fallback still applies
  }
  try {
    window.addEventListener('storage', onStorage);
  } catch {
    // ignore: BroadcastChannel still applies
  }
  return () => {
    try {
      bc?.removeEventListener('message', onMessage);
    } catch {
      // ignore
    }
    try {
      window.removeEventListener('storage', onStorage);
    } catch {
      // ignore
    }
  };
}
