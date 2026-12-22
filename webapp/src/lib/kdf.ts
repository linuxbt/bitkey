import { argon2idAsync } from '@noble/hashes/argon2.js';
import { validateKdfConfig, type KdfConfig } from '../../../shared/kdf';
import { requireWebCrypto, toBufferSource } from './crypto';

export async function deriveMasterKey(email: string, password: string, kdf: KdfConfig): Promise<Uint8Array> {
  assertValidKdfConfig(kdf);
  const salt = new TextEncoder().encode(email.trim().toLowerCase());
  // Bitwarden hashes the normalized email salt before Argon2id (version 0x13).
  const hashedSalt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(salt)));
  return argon2idAsync(new TextEncoder().encode(password), hashedSalt, {
    t: kdf.kdfIterations, m: kdf.kdfMemory! * 1024, p: kdf.kdfParallelism!, dkLen: 32,
    // asyncTick only controls how often noble yields to the event loop;
    // 10ms added ~15-20% wall time in timer overhead (worse on phones
    // with clamped timers). 50ms keeps the spinner responsive without
    // changing any KDF parameter or output.
    maxmem: kdf.kdfMemory! * 1024 * 1024 + 1024 * 1024, asyncTick: 50,
  });
}

export function assertValidKdfConfig(kdf: KdfConfig): void {
  const error = validateKdfConfig(kdf);
  if (error) throw new Error(error);
}
