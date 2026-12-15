export interface KdfConfig {
  kdfType: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

// Prelogin must describe every account without looking up the submitted email.
export const ACCOUNT_KDF = Object.freeze({ kdfType: 1, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 });

export function validateKdfConfig(config: Partial<KdfConfig>): string | null {
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (config.kdfIterations !== ACCOUNT_KDF.kdfIterations || config.kdfMemory !== ACCOUNT_KDF.kdfMemory ||
      config.kdfParallelism !== ACCOUNT_KDF.kdfParallelism) {
    return 'Custom account KDF parameters are not supported. Use the fixed Argon2id settings.';
  }
  return null;
}

// External JSON files carry their own KDF. These parameters never configure an account.
export function validatePasswordProtectedFileKdfConfig(config: KdfConfig): string | null {
  if (config.kdfType === 0) {
    const validIterations = typeof config.kdfIterations === 'number' && Number.isSafeInteger(config.kdfIterations)
      && config.kdfIterations >= 100000 && config.kdfIterations <= 2000000;
    return validIterations ? null : 'PBKDF2 iterations must be an integer between 100000 and 2000000';
  }
  const integerInRange = (value: unknown, min: number, max: number) =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (!integerInRange(config.kdfIterations, ACCOUNT_KDF.kdfIterations, 10)) return `Argon2id iterations must be an integer between ${ACCOUNT_KDF.kdfIterations} and 10`;
  if (!integerInRange(config.kdfMemory, ACCOUNT_KDF.kdfMemory, 256)) return `Argon2id memory must be an integer between ${ACCOUNT_KDF.kdfMemory} and 256 MiB`;
  if (!integerInRange(config.kdfParallelism, ACCOUNT_KDF.kdfParallelism, 16)) return `Argon2id parallelism must be an integer between ${ACCOUNT_KDF.kdfParallelism} and 16`;
  return null;
}
