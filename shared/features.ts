// Vite and Wrangler replace these constants at build time. Unconfigured builds stay off.
declare const __BITKEY_ENABLE_API_KEY__: boolean | undefined;
declare const __BITKEY_ENABLE_SEND__: boolean | undefined;
declare const __BITKEY_ENABLE_INVITES__: boolean | undefined;

export function isApiKeyEnabled(): boolean {
  return typeof __BITKEY_ENABLE_API_KEY__ !== 'undefined' && __BITKEY_ENABLE_API_KEY__ === true;
}

export function isSendEnabled(): boolean {
  return typeof __BITKEY_ENABLE_SEND__ !== 'undefined' && __BITKEY_ENABLE_SEND__ === true;
}

export function isInviteEnabled(): boolean {
  return typeof __BITKEY_ENABLE_INVITES__ !== 'undefined' && __BITKEY_ENABLE_INVITES__ === true;
}
