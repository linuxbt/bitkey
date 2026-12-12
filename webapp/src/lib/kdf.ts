import { argon2idAsync } from '@noble/hashes/argon2.js';
import type { KdfConfig } from '../../../shared/kdf';
import { pbkdf2, requireWebCrypto, toBufferSource } from './crypto';

export async function deriveMasterKey(email: string, password: string, kdf: KdfConfig): Promise<Uint8Array> {
  const salt = new TextEncoder().encode(email.trim().toLowerCase());
  if (kdf.kdfType === 0) return pbkdf2(password, salt, kdf.kdfIterations, 32);
  if (kdf.kdfType !== 1) throw new Error('Unsupported KDF type');
  // Bitwarden hashes the normalized email salt before Argon2id (version 0x13).
  const hashedSalt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(salt)));
  const memory = kdf.kdfMemory;
  const parallelism = kdf.kdfParallelism;
  if (!Number.isSafeInteger(kdf.kdfIterations) || kdf.kdfIterations < 1 || kdf.kdfIterations > 10 ||
      memory == null || !Number.isSafeInteger(memory) || memory < 16 || memory > 1024 ||
      parallelism == null || !Number.isSafeInteger(parallelism) || parallelism < 1 || parallelism > 16) {
    throw new Error('Invalid Argon2id parameters');
  }
  return argon2idAsync(new TextEncoder().encode(password), hashedSalt, {
    t: kdf.kdfIterations, m: memory * 1024, p: parallelism, dkLen: 32,
    maxmem: memory * 1024 * 1024 + 1024 * 1024, asyncTick: 10,
  });
}
