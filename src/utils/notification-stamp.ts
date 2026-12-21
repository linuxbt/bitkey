// Hash binding for notification sockets: the hub and the negotiate handler
// compare hashes so raw security/device stamps never enter Durable Object
// storage or internal routing URLs.
export async function hashNotificationStamp(stamp: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`bitkey-notification-stamp:${stamp}`)
  );
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}
