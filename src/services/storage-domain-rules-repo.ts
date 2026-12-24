import type { UserDomainSettings } from '../types';
import { customRulesToActiveEquivalentDomains, normalizeCustomEquivalentDomains, normalizeEquivalentDomains, normalizeExcludedGlobalTypes } from './domain-rules';

// Storage adapter for the domain_settings table.
//
// CONTRACT:
// equivalent_domains is kept as the active derived groups for compatibility and
// fallback reads. custom_equivalent_domains is the full rule list that preserves
// UI/client state. Save both together through saveUserDomainSettings().
function parseJsonArray<T>(raw: string | null | undefined, fallback: T[]): T[] {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed as T[] : fallback;
  } catch {
    return fallback;
  }
}

export function userDomainSettingsStatement(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare('SELECT equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at FROM domain_settings WHERE user_id = ?')
    .bind(userId);
}

export function mapUserDomainSettingsRow(userId: string, row: {
  equivalent_domains: string | null;
  custom_equivalent_domains: string | null;
  excluded_global_equivalent_domains: string | null;
  updated_at: string | null;
} | null | undefined): UserDomainSettings {
  const equivalentDomains = normalizeEquivalentDomains(parseJsonArray<string[]>(row?.equivalent_domains, []));
  // deep3480: a valid JSON empty array means the owner deleted every
  // custom rule; trust it instead of resurrecting groups from the
  // stale equivalent column. Only a missing/corrupt custom column
  // falls back to synthesis (legacy equivalent-only rows).
  let customColumnValid = false;
  let storedCustomEquivalentDomains: ReturnType<typeof normalizeCustomEquivalentDomains> = [];
  if (row?.custom_equivalent_domains) {
    try {
      const parsed = JSON.parse(row.custom_equivalent_domains) as unknown;
      if (Array.isArray(parsed)) {
        customColumnValid = true;
        storedCustomEquivalentDomains = normalizeCustomEquivalentDomains(parsed);
      }
    } catch { /* corrupt: fall through to synthesis */ }
  }
  const customEquivalentDomains = customColumnValid
    ? storedCustomEquivalentDomains
    : normalizeCustomEquivalentDomains(equivalentDomains);

  return {
    userId,
    // deep3120: derive the active groups from the custom rules on
    // every read instead of trusting the stored equivalent_domains
    // column — a stale/wider stored copy (legacy row, backup
    // import, older suffix rules) must not widen autofill past
    // what the custom rules say. Legacy equivalent-only rows are
    // covered: custom was synthesized from them above.
    equivalentDomains: customRulesToActiveEquivalentDomains(customEquivalentDomains),
    customEquivalentDomains,
    // deep2760: legacy rows may hold non-number/object entries;
    // normalize on read like the write path does.
    excludedGlobalEquivalentDomains: normalizeExcludedGlobalTypes(
      parseJsonArray<unknown>(row?.excluded_global_equivalent_domains, [])
    ),
    updatedAt: row?.updated_at || null,
  };
}

export async function getUserDomainSettings(db: D1Database, userId: string): Promise<UserDomainSettings> {
  const row = await userDomainSettingsStatement(db, userId).first<any>();
  return mapUserDomainSettingsRow(userId, row);
}

export async function saveUserDomainSettings(
  db: D1Database,
  userId: string,
  equivalentDomains: string[][],
  customEquivalentDomains: UserDomainSettings['customEquivalentDomains'],
  excludedGlobalEquivalentDomains: number[],
  updatedAt: string
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO domain_settings(user_id, equivalent_domains, custom_equivalent_domains, excluded_global_equivalent_domains, updated_at) ' +
      'VALUES(?, ?, ?, ?, ?) ' +
      'ON CONFLICT(user_id) DO UPDATE SET ' +
      'equivalent_domains = excluded.equivalent_domains, ' +
      'custom_equivalent_domains = excluded.custom_equivalent_domains, ' +
      'excluded_global_equivalent_domains = excluded.excluded_global_equivalent_domains, ' +
      'updated_at = excluded.updated_at'
    )
    .bind(
      userId,
      JSON.stringify(equivalentDomains),
      JSON.stringify(customEquivalentDomains),
      JSON.stringify(excludedGlobalEquivalentDomains),
      updatedAt
    )
    .run();
}
