export interface KdfConfig {
  kdfType: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

// Prelogin must describe every account without looking up the submitted email.
export const ACCOUNT_KDF = Object.freeze({ kdfType: 1, kdfIterations: 6, kdfMemory: 256, kdfParallelism: 4 });

export function validateKdfConfig(config: Partial<KdfConfig>): string | null {
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (config.kdfIterations !== ACCOUNT_KDF.kdfIterations || config.kdfMemory !== ACCOUNT_KDF.kdfMemory ||
      config.kdfParallelism !== ACCOUNT_KDF.kdfParallelism) {
    return 'Custom account KDF parameters are not supported. Use the fixed Argon2id settings.';
  }
  return null;
}

// External JSON files carry their own KDF. These parameters never configure an account.
// File minimums stay at the previous account profile so existing exports remain importable.
const FILE_ARGON2_MIN = Object.freeze({ kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 });
export function validatePasswordProtectedFileKdfConfig(config: KdfConfig): string | null {
  if (config.kdfType === 0) {
    // Legacy import compatibility: accept 100,000–2,000,000 for existing Bitwarden files.
    // New exports must use 600,000+ (see validatePasswordProtectedExportKdfConfig).
    const validIterations = typeof config.kdfIterations === 'number' && Number.isSafeInteger(config.kdfIterations)
      && config.kdfIterations >= 100000 && config.kdfIterations <= 2000000;
    return validIterations ? null : 'PBKDF2 iterations must be an integer between 100000 and 2000000';
  }
  const integerInRange = (value: unknown, min: number, max: number) =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
  if (config.kdfType !== 1) return 'KDF type must be Argon2id';
  if (!integerInRange(config.kdfIterations, FILE_ARGON2_MIN.kdfIterations, 10)) return `Argon2id iterations must be an integer between ${FILE_ARGON2_MIN.kdfIterations} and 10`;
  if (!integerInRange(config.kdfMemory, FILE_ARGON2_MIN.kdfMemory, 256)) return `Argon2id memory must be an integer between ${FILE_ARGON2_MIN.kdfMemory} and 256 MiB`;
  if (!integerInRange(config.kdfParallelism, FILE_ARGON2_MIN.kdfParallelism, 16)) return `Argon2id parallelism must be an integer between ${FILE_ARGON2_MIN.kdfParallelism} and 16`;
  return null;
}

// New exports must use PBKDF2 with at least 600,000 iterations (OWASP / Bitwarden
// current recommendation). Legacy imports keep the wider 100,000-2,000,000 range
// in validatePasswordProtectedFileKdfConfig so older Bitwarden files still open.
export const MIN_EXPORT_PBKDF2_ITERATIONS = 600000;

export function validatePasswordProtectedExportKdfConfig(config: KdfConfig): string | null {
  if (config.kdfType === 0) {
    const validIterations = typeof config.kdfIterations === 'number' && Number.isSafeInteger(config.kdfIterations)
      && config.kdfIterations >= MIN_EXPORT_PBKDF2_ITERATIONS && config.kdfIterations <= 2000000;
    return validIterations
      ? null
      : `PBKDF2 iterations for new exports must be an integer between ${MIN_EXPORT_PBKDF2_ITERATIONS} and 2000000`;
  }
  return validatePasswordProtectedFileKdfConfig(config);
}
