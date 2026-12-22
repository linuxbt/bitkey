import { LIMITS } from '../config/limits';

export function parseBulkIds(value: unknown, maxIds: number = LIMITS.performance.importItemLimit): string[] | null {
  if (!Array.isArray(value) || value.length > maxIds) return null;
  const ids: string[] = [];
  for (const id of value) {
    if (typeof id !== 'string' || !id.trim() || id.length > 128) return null;
    ids.push(id.trim());
  }
  return Array.from(new Set(ids));
}
