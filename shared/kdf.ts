export interface KdfConfig {
  kdfType: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

export function validateKdfConfig(config: KdfConfig): string | null {
  const integerInRange = (value: unknown, min: number, max: number) =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (!integerInRange(config.kdfIterations, 2, 10)) return 'Argon2id iterations must be an integer between 2 and 10';
  if (!integerInRange(config.kdfMemory, 16, 256)) return 'Argon2id memory must be an integer between 16 and 256 MiB';
  if (!integerInRange(config.kdfParallelism, 1, 16)) return 'Argon2id parallelism must be an integer between 1 and 16';
  return null;
}

export function validatePasswordProtectedFileKdfConfig(config: KdfConfig): string | null {
  if (config.kdfType === 0) {
    const validIterations = typeof config.kdfIterations === 'number' && Number.isSafeInteger(config.kdfIterations)
      && config.kdfIterations >= 100000 && config.kdfIterations <= 2000000;
    return validIterations ? null : 'PBKDF2 iterations must be an integer between 100000 and 2000000';
  }
  return validateKdfConfig(config);
}
