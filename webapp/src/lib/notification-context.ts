// Per-tab notification context id.
//
// The device identifier is persisted in localStorage and therefore shared by
// every tab of this browser. The server echoes that device identifier as a
// notification's ContextId, so comparing ContextId against the device
// identifier cannot distinguish "this tab made the change" from "another tab
// made the change": the other tab's notification was discarded as our own,
// and the change it carried was never applied here.
//
// This id is generated in memory once per tab (never persisted, so a
// duplicated tab still gets a fresh one) and is deliberately not the device
// identifier. Only a ContextId equal to this tab's own id may be treated as
// self-originated. Until the server echoes a per-tab context, no incoming
// ContextId matches, so notifications are applied idempotently instead of
// being dropped on a shared-device guess.
let notificationContextId: string | null = null;

function randomContextSuffix(): string {
  const cryptoObject = typeof crypto !== 'undefined' ? crypto : undefined;
  if (cryptoObject && typeof cryptoObject.randomUUID === 'function') {
    return cryptoObject.randomUUID();
  }
  if (cryptoObject && typeof cryptoObject.getRandomValues === 'function') {
    const bytes = cryptoObject.getRandomValues(new Uint8Array(16));
    return Array.from(bytes).map((byte) => byte.toString(16).padStart(2, '0')).join('');
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

export function getNotificationContextId(): string {
  if (!notificationContextId) {
    // The prefix keeps this namespace disjoint from device identifiers.
    notificationContextId = `tab:${randomContextSuffix()}`;
  }
  return notificationContextId;
}

export function isOwnNotificationContext(contextId: unknown): boolean {
  const normalized = String(contextId || '').trim();
  return normalized.length > 0 && normalized === getNotificationContextId();
}
