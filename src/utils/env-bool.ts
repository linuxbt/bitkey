// deep1440: runtime boolean env parsing. Recognized true/false
// spellings parse as themselves; an unrecognized non-empty value
// returns null so each caller can fail closed in its own direction
// (hide the vault, keep the relay off, keep icon download off)
// instead of silently treating a typo as the permissive value.
export function parseEnvBoolean(value: string | undefined): boolean | null {
  const normalized = String(value || '').trim().toLowerCase();
  if (!normalized) return null;
  if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
  if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  return null;
}

export function envBooleanOr(value: string | undefined, failClosed: boolean): boolean {
  const parsed = parseEnvBoolean(value);
  return parsed === null ? failClosed : parsed;
}
