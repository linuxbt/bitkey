import { argon2idAsync } from '@noble/hashes/argon2.js';
import { validateKdfConfig, type KdfConfig } from '../../../shared/kdf';
import { pbkdf2, requireWebCrypto, toBufferSource } from './crypto';

export async function deriveMasterKey(email: string, password: string, kdf: KdfConfig): Promise<Uint8Array> {
  assertValidKdfConfig(kdf);
  const salt = new TextEncoder().encode(email.trim().toLowerCase());
  if (kdf.kdfType === 0) return pbkdf2(password, salt, kdf.kdfIterations, 32);
  // Bitwarden hashes the normalized email salt before Argon2id (version 0x13).
  const hashedSalt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(salt)));
  return argon2idAsync(new TextEncoder().encode(password), hashedSalt, {
    t: kdf.kdfIterations, m: kdf.kdfMemory! * 1024, p: kdf.kdfParallelism!, dkLen: 32,
    maxmem: kdf.kdfMemory! * 1024 * 1024 + 1024 * 1024, asyncTick: 10,
  });
}

export function assertValidKdfConfig(kdf: KdfConfig): void {
  const error = validateKdfConfig(kdf);
  if (error) throw new Error(error);
}
