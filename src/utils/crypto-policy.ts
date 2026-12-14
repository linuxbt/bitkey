import type { Env } from '../types';

/**
 * Keep the default compatible with existing Bitwarden clients. Set the
 * variable to 1/true/yes/on only when legacy RSA key exchange must be blocked.
 */
export function isLegacyRsaKeyExchangeDisabled(
  env: Pick<Env, 'DISABLE_LEGACY_RSA_KEY_EXCHANGE'>
): boolean {
  return /^(1|true|yes|on)$/i.test(String(env.DISABLE_LEGACY_RSA_KEY_EXCHANGE || '').trim());
}
