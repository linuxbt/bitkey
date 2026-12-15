export interface KdfConfig {
  kdfType: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

function validateArgon2id(config: KdfConfig, iterations: number, memory: number, parallelism: number): string | null {
  const integerInRange = (value: unknown, min: number, max: number) =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (!integerInRange(config.kdfIterations, iterations, 10)) return `Argon2id iterations must be an integer between ${iterations} and 10`;
  if (!integerInRange(config.kdfMemory, memory, 256)) return `Argon2id memory must be an integer between ${memory} and 256 MiB`;
  if (!integerInRange(config.kdfParallelism, parallelism, 16)) return `Argon2id parallelism must be an integer between ${parallelism} and 16`;
  return null;
}

export function validateKdfConfig(config: KdfConfig): string | null {
  return validateArgon2id(config, 3, 32, 3);
}

// Existing vaults and files need their exact original parameters to decrypt.
export function validateStoredKdfConfig(config: KdfConfig): string | null {
  return validateArgon2id(config, 2, 16, 1);
}

export function validatePasswordProtectedFileKdfConfig(config: KdfConfig): string | null {
  if (config.kdfType === 0) {
    const validIterations = typeof config.kdfIterations === 'number' && Number.isSafeInteger(config.kdfIterations)
      && config.kdfIterations >= 100000 && config.kdfIterations <= 2000000;
    return validIterations ? null : 'PBKDF2 iterations must be an integer between 100000 and 2000000';
  }
  return validateStoredKdfConfig(config);
}
