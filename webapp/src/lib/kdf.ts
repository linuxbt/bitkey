import { argon2idAsync } from '@noble/hashes/argon2.js';
import { argon2id as argon2idWasm } from 'hash-wasm';
import { validateKdfConfig, type KdfConfig } from '../../../shared/kdf';
import { requireWebCrypto, toBufferSource } from './crypto';

export async function deriveMasterKey(email: string, password: string, kdf: KdfConfig): Promise<Uint8Array> {
  assertValidKdfConfig(kdf);
  const salt = new TextEncoder().encode(email.trim().toLowerCase());
  // Bitwarden hashes the normalized email salt before Argon2id (version 0x13).
  const hashedSalt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(salt)));
  // Same parameters, same output either way (verified byte-identical);
  // the WASM build is ~3x faster than pure JS, which took ~14s to the
  // TOTP prompt on an older desktop. Fall back to noble if WASM is
  // unavailable (CSP, old browser) so login never breaks.
  try {
    return await argon2idWasm({
      password,
      salt: hashedSalt,
      parallelism: kdf.kdfParallelism!,
      iterations: kdf.kdfIterations,
      memorySize: kdf.kdfMemory! * 1024,
      hashLength: 32,
      outputType: 'binary',
    });
  } catch {
    return argon2idAsync(new TextEncoder().encode(password), hashedSalt, {
      t: kdf.kdfIterations, m: kdf.kdfMemory! * 1024, p: kdf.kdfParallelism!, dkLen: 32,
      maxmem: kdf.kdfMemory! * 1024 * 1024 + 1024 * 1024, asyncTick: 50,
    });
  }
}

export function assertValidKdfConfig(kdf: KdfConfig): void {
  const error = validateKdfConfig(kdf);
  if (error) throw new Error(error);
}
