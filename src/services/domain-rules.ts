import bitwardenGlobalDomainsRaw from '../static/global_domains.bitwarden.json';
import customGlobalDomainsRaw from '../static/global_domains.custom.json';
import type { CustomEquivalentDomain, DomainRulesResponse, GlobalEquivalentDomain } from '../types';
import { normalizeEquivalentDomain } from '../../shared/domain-normalize';

// CONTRACT:
// Equivalent domains are a Bitwarden compatibility surface. The DB stores both
// the full custom rule list and the derived active equivalent-domain groups:
// - custom_equivalent_domains: UI/client rules with id + excluded state.
// - equivalent_domains: active groups derived from non-excluded custom rules.
// - excluded_global_equivalent_domains: disabled global rule type ids.
// Do not treat equivalent_domains and custom_equivalent_domains as accidental
// duplicates without a migration and compatibility plan.
type RawGlobalDomain = Partial<GlobalEquivalentDomain> & {
  Type?: unknown;
  Domains?: unknown;
  Excluded?: unknown;
};

// Generous sanity caps (orders of magnitude above any real rule set:
// the bundled global list is 22 groups, largest 53 domains) so a
// hostile or corrupt payload cannot bloat storage or the merge pass.
// Excess groups/domains are dropped, never an error for normal input.
const MAX_DOMAIN_GROUPS = 1_000;
const MAX_DOMAINS_PER_GROUP = 1_000;
const MAX_TOTAL_DOMAINS = 20_000;
const MAX_CUSTOM_DOMAIN_ID_LENGTH = 512;

function normalizeDomain(value: unknown): string {
  return normalizeEquivalentDomain(value);
}

function normalizeGlobalDomain(entry: RawGlobalDomain): GlobalEquivalentDomain | null {
  const type = Number(entry.type ?? entry.Type);
  if (!Number.isInteger(type)) return null;

  const rawDomains = entry.domains ?? entry.Domains;
  if (!Array.isArray(rawDomains)) return null;

  const domains = Array.from(new Set(rawDomains.map(normalizeDomain).filter(Boolean)));
  if (domains.length < 2) return null;

  return {
    type,
    domains,
    excluded: (entry.excluded ?? entry.Excluded) === true,
  };
}

function normalizeGlobalDomains(input: unknown): GlobalEquivalentDomain[] {
  if (!Array.isArray(input)) return [];

  const seen = new Set<number>();
  const out: GlobalEquivalentDomain[] = [];
  for (const entry of input) {
    const normalized = normalizeGlobalDomain(entry as RawGlobalDomain);
    if (!normalized || seen.has(normalized.type)) continue;
    seen.add(normalized.type);
    out.push(normalized);
  }
  return out;
}

const bitwardenGlobalDomains = normalizeGlobalDomains(bitwardenGlobalDomainsRaw);
const customGlobalDomains = normalizeGlobalDomains(customGlobalDomainsRaw);

export const globalDomains: readonly GlobalEquivalentDomain[] = [
  ...bitwardenGlobalDomains,
  ...customGlobalDomains,
];

export function normalizeEquivalentDomains(input: unknown): string[][] {
  if (!Array.isArray(input)) return [];

  const groups: string[][] = [];
  const seenGroups = new Set<string>();
  let totalDomains = 0;
  for (const group of input) {
    if (groups.length >= MAX_DOMAIN_GROUPS || totalDomains >= MAX_TOTAL_DOMAINS) break;
    if (!Array.isArray(group)) continue;
    const domains = Array.from(new Set(
      group.slice(0, MAX_DOMAINS_PER_GROUP).map(normalizeDomain).filter(Boolean)
    )).slice(0, MAX_TOTAL_DOMAINS - totalDomains);
    if (domains.length < 2) continue;
    const key = domains.slice().sort().join('\n');
    if (seenGroups.has(key)) continue;
    seenGroups.add(key);
    totalDomains += domains.length;
    groups.push(domains);
  }
  return groups;
}

export function mergeEquivalentDomainGroups(input: string[][]): string[][] {
  const parent = new Map<string, string>();

  function find(domain: string): string {
    const current = parent.get(domain);
    if (!current) {
      parent.set(domain, domain);
      return domain;
    }
    if (current === domain) return domain;
    const root = find(current);
    parent.set(domain, root);
    return root;
  }

  function union(a: string, b: string): void {
    const rootA = find(a);
    const rootB = find(b);
    if (rootA !== rootB) parent.set(rootB, rootA);
  }

  for (const group of normalizeEquivalentDomains(input)) {
    if (group.length < 2) continue;
    const [first, ...rest] = group;
    find(first);
    for (const domain of rest) union(first, domain);
  }

  const components = new Map<string, string[]>();
  for (const domain of parent.keys()) {
    const root = find(domain);
    const group = components.get(root) || [];
    group.push(domain);
    components.set(root, group);
  }

  return Array.from(components.values())
    .map((group) => group.sort())
    .filter((group) => group.length >= 2)
    .sort((a, b) => a[0].localeCompare(b[0]));
}

export function expandCustomEquivalentDomainsWithGlobals(
  customGroups: string[][],
  activeGlobalGroups: string[][]
): string[][] {
  const normalizedCustomGroups = normalizeEquivalentDomains(customGroups);
  if (!normalizedCustomGroups.length) return [];

  const customDomains = new Set(normalizedCustomGroups.flat());
  return mergeEquivalentDomainGroups([
    ...activeGlobalGroups,
    ...normalizedCustomGroups,
  ]).filter((group) => group.some((domain) => customDomains.has(domain)));
}

function createCustomDomainId(domains: string[], index: number): string {
  const id = `custom:${domains.slice().sort().join('|')}:${index}`;
  // deep43440 C5: a generated id must obey the same 512 cap as a
  // supplied one; a huge group fell back to an unbounded id that
  // later saves then replaced (unstable identity). The short form
  // keeps index + group size; the caller's :dup loop still
  // guarantees uniqueness.
  return id.length <= MAX_CUSTOM_DOMAIN_ID_LENGTH
    ? id
    : `custom:${index}:${domains.length}`;
}

export function normalizeCustomEquivalentDomains(input: unknown): CustomEquivalentDomain[] {
  if (!Array.isArray(input)) return [];

  const rules: CustomEquivalentDomain[] = [];
  const seenGroups = new Map<string, number>();
  const seenIds = new Set<string>();
  let totalDomains = 0;
  for (const [index, item] of input.entries()) {
    // deep840 L5: cumulative cap across rules, not just per rule.
    if (rules.length >= MAX_DOMAIN_GROUPS || totalDomains >= MAX_TOTAL_DOMAINS) break;
    const record = Array.isArray(item)
      ? { domains: item, excluded: false, id: '' }
      : item && typeof item === 'object'
        ? item as Record<string, unknown>
        : null;
    if (!record) continue;

    const normalized = normalizeEquivalentDomains([record.domains ?? record.Domains])[0];
    if (!normalized) continue;
    // deep2040: the cumulative cap actually accumulates across
    // rules (it was checked but never incremented), truncating the
    // rule that crosses it like normalizeEquivalentDomains does.
    const domains = normalized.slice(0, MAX_TOTAL_DOMAINS - totalDomains);
    if (domains.length < 2) break;

    const key = domains.slice().sort().join('\n');
    const seenIndex = seenGroups.get(key);
    if (seenIndex !== undefined) {
      // deep37440 B5: a duplicate group with conflicting excluded
      // flags resolves excluded-wins — the safer reading (the
      // group does not autofill) must not depend on entry order.
      // The update handler refuses the conflict with 400; this
      // covers stored/imported data reaching the normalizer.
      if ((record.excluded ?? record.Excluded) === true) {
        rules[seenIndex].excluded = true;
      }
      continue;
    }
    seenGroups.set(key, rules.length);
    totalDomains += domains.length;

    const rawId = String(record.id ?? record.Id ?? '').trim();
    // deep2160: a duplicate id is regenerated — two rules sharing
    // an id made exclude/delete-by-id hit the wrong rule.
    let ruleId = rawId && rawId.length <= MAX_CUSTOM_DOMAIN_ID_LENGTH && !seenIds.has(rawId)
      ? rawId
      : createCustomDomainId(domains, index);
    while (seenIds.has(ruleId)) ruleId = `${ruleId}:dup`;
    seenIds.add(ruleId);
    rules.push({
      // An overlong id is replaced with a generated one rather than
      // dropping the rule or storing an unbounded string.
      id: ruleId,
      domains,
      // Strict boolean: the string "false" must not exclude a rule.
      excluded: (record.excluded ?? record.Excluded) === true,
    });
  }
  return rules;
}

// deep37440 B5: the same normalized group arriving twice with
// different excluded flags is ambiguous at the write path (which
// reading did the client mean?) — the handler refuses it; the
// normalizer above resolves stored/imported copies excluded-wins.
export function hasCustomEquivalentDomainExcludedConflict(input: unknown): boolean {
  if (!Array.isArray(input)) return false;
  const excludedByGroup = new Map<string, boolean>();
  for (const item of input) {
    const record = Array.isArray(item)
      ? { domains: item, excluded: false }
      : item && typeof item === 'object'
        ? item as Record<string, unknown>
        : null;
    if (!record) continue;
    const domains = normalizeEquivalentDomains([record.domains ?? record.Domains])[0];
    if (!domains) continue;
    const key = domains.slice().sort().join('\n');
    const excluded = (record.excluded ?? record.Excluded) === true;
    const seen = excludedByGroup.get(key);
    if (seen !== undefined && seen !== excluded) return true;
    excludedByGroup.set(key, excluded);
  }
  return false;
}

// deep37440 B4: semantic (post-normalization) comparison keys for
// alias-conflict detection. Order, casing and www./scheme noise
// that normalization erases are not conflicts; anything that
// survives normalization and differs is.
export function equivalentDomainGroupsSemanticKey(input: unknown): string {
  return JSON.stringify(
    mergeEquivalentDomainGroups(normalizeEquivalentDomains(input)));
}

export function customEquivalentDomainsSemanticKey(input: unknown): string {
  const rules = normalizeCustomEquivalentDomains(input)
    .map((rule) => ({ domains: [...rule.domains].sort(), excluded: rule.excluded }))
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b), 'en'));
  return JSON.stringify(rules);
}

export function excludedGlobalTypesSemanticKey(input: unknown): string {
  return JSON.stringify(
    [...normalizeExcludedGlobalTypes(input)].sort((a, b) => a - b));
}

export function customRulesToActiveEquivalentDomains(rules: CustomEquivalentDomain[]): string[][] {
  return mergeEquivalentDomainGroups(rules
    .filter((rule) => !rule.excluded)
    .map((rule) => rule.domains));
}

export function normalizeExcludedGlobalTypes(input: unknown): number[] {
  if (!Array.isArray(input)) return [];

  const validTypes = new Set(globalDomains.map((entry) => entry.type));
  const seen = new Set<number>();
  const out: number[] = [];
  for (const item of input) {
    // Only an integer type number, or {type: integer, excluded:
    // true}, counts: Number() turned false/null into type 0 and
    // true/"1" into type 1, excluding a global rule nobody named.
    const record = typeof item === 'object' && item !== null && !Array.isArray(item)
      ? item as Record<string, unknown>
      : null;
    // deep3840: PascalCase Type/Excluded (the casing official
    // clients send for globalEquivalentDomains) counts too; the
    // strict boolean/integer checks below still apply.
    const type = record ? record.type ?? record.Type : item;
    const excluded = record ? (record.excluded ?? record.Excluded) === true : true;
    if (!excluded || typeof type !== 'number' || !Number.isInteger(type)
      || !validTypes.has(type) || seen.has(type)) continue;
    seen.add(type);
    out.push(type);
  }
  return out;
}

// deep120240 batchB: live-write strictness. The normalizers above
// stay lenient for stored/imported data (drop/truncate/resolve),
// but on the live update route every silently-dropped piece is a
// rule the client believes it set: a snake_case/variant-spelled
// domain key, a non-boolean excluded, a domain entry that does
// not normalize, a group that dedups below two, an over-cap list
// the normalizer would truncate, an unknown global type, or an
// equivalentDomains list that disagrees with the active custom
// groups (custom silently won). All are a 400 here, checked by
// the handler before password/step-up so no proof is burned.
// The Web Vault sends equivalentDomains as exactly the active
// (non-excluded) custom groups, so the semantic (merged,
// order/casing/www-insensitive) comparison passes it unchanged.
function normalizedDomainKey(key: string): string {
  return key.replace(/[-_]/g, '').toLowerCase();
}

// Canonical spellings are exactly the camelCase and PascalCase
// forms the handler/step-up readers accept (proof fields
// included: MasterPasswordHash / CurrentTotpToken / TotpToken /
// RecoveryCode are canonical, not variants).
const DOMAIN_LIVE_CANONICAL_KEYS = new Set([
  'equivalentDomains', 'EquivalentDomains',
  'customEquivalentDomains', 'CustomEquivalentDomains',
  'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
  'globalEquivalentDomains', 'GlobalEquivalentDomains',
  'masterPasswordHash', 'MasterPasswordHash',
  'currentTotpToken', 'CurrentTotpToken',
  'totpToken', 'TotpToken',
  'recoveryCode', 'RecoveryCode',
  'domains', 'Domains', 'excluded', 'Excluded',
  'id', 'Id', 'type', 'Type',
]);
const DOMAIN_LIVE_KNOWN_NORMALIZED = new Set(
  [...DOMAIN_LIVE_CANONICAL_KEYS].map(normalizedDomainKey));

// deep127440 A2: any non-canonical spelling whose normalized name
// hits a known field — separator variants (equivalent_domains,
// ex-cluded) and pure case variants (EQUIVALENTDOMAINS,
// equivalentdomains, DOMAINS, ID) alike — was silently ignored
// while the client believed it set the rule/proof. Canonical
// camel/Pascal spellings pass; truly unknown keys stay ignored
// for compatibility.
function domainVariantKey(record: Record<string, unknown>): string | null {
  for (const key of Object.keys(record)) {
    if (DOMAIN_LIVE_CANONICAL_KEYS.has(key)) continue;
    if (DOMAIN_LIVE_KNOWN_NORMALIZED.has(normalizedDomainKey(key))) {
      return key;
    }
  }
  return null;
}

function liveDomainGroupError(
  group: unknown, field: string
): { domains: string[] } | { error: string } {
  if (!Array.isArray(group)) return { error: `${field} entries must be arrays` };
  if (group.length > MAX_DOMAINS_PER_GROUP) {
    return { error: `${field} groups must contain at most ${MAX_DOMAINS_PER_GROUP} domains` };
  }
  const domains = new Set<string>();
  for (const entry of group) {
    if (typeof entry !== 'string' || !normalizeDomain(entry)) {
      return { error: `${field} domains must be valid domain strings` };
    }
    domains.add(normalizeDomain(entry));
  }
  if (domains.size < 2) {
    return { error: `${field} groups must contain at least two distinct domains` };
  }
  return { domains: [...domains] };
}

export function liveDomainSettingsError(
  payload: Record<string, unknown>
): string | null {
  const variant = domainVariantKey(payload);
  if (variant) return `Unsupported field: ${variant}`;
  const present = (keys: string[]) => keys.filter(
    (key) => Object.prototype.hasOwnProperty.call(payload, key)
      && payload[key] !== undefined);
  const equivalentKeys = present(['equivalentDomains', 'EquivalentDomains']);
  const customKeys = present([
    'customEquivalentDomains', 'CustomEquivalentDomains']);
  const excludedKeys = present([
    'excludedGlobalEquivalentDomains', 'ExcludedGlobalEquivalentDomains',
    'globalEquivalentDomains', 'GlobalEquivalentDomains',
  ]);
  for (const key of [...equivalentKeys, ...customKeys, ...excludedKeys]) {
    if (!Array.isArray(payload[key])) return `${key} must be an array`;
  }
  // Every spelling present is validated, not only the first: a
  // malformed second spelling was silently shadowed before.
  for (const key of equivalentKeys) {
    let equivalentTotal = 0;
    const groups = payload[key] as unknown[];
    if (groups.length > MAX_DOMAIN_GROUPS) {
      return `equivalentDomains must contain at most ${MAX_DOMAIN_GROUPS} groups`;
    }
    for (const group of groups) {
      const checked = liveDomainGroupError(group, 'equivalentDomains');
      if ('error' in checked) return checked.error;
      equivalentTotal += checked.domains.length;
      if (equivalentTotal > MAX_TOTAL_DOMAINS) {
        return `equivalentDomains must contain at most ${MAX_TOTAL_DOMAINS} domains`;
      }
    }
  }
  for (const key of customKeys) {
    let customTotal = 0;
    const rules = payload[key] as unknown[];
    if (rules.length > MAX_DOMAIN_GROUPS) {
      return `customEquivalentDomains must contain at most ${MAX_DOMAIN_GROUPS} groups`;
    }
    // deep122640 B4: a duplicate non-empty custom id was silently
    // regenerated by the normalizer, so exclude/delete-by-id in
    // the client could hit a different rule than the one it
    // named. Live writes refuse it; the lenient normalizer
    // (stored/imported data) is unchanged. Empty/absent ids are
    // generated as before and never collide here.
    const seenCustomIds = new Set<string>();
    for (const item of rules) {
      if (Array.isArray(item)) {
        const checked = liveDomainGroupError(item, 'customEquivalentDomains');
        if ('error' in checked) return checked.error;
        customTotal += checked.domains.length;
        if (customTotal > MAX_TOTAL_DOMAINS) {
          return `customEquivalentDomains must contain at most ${MAX_TOTAL_DOMAINS} domains`;
        }
        continue;
      }
      if (!item || typeof item !== 'object') {
        return 'customEquivalentDomains entries must be objects';
      }
      const record = item as Record<string, unknown>;
      const innerVariant = domainVariantKey(record);
      if (innerVariant) return `Unsupported field: ${innerVariant}`;
      for (const excludedKey of ['excluded', 'Excluded']) {
        if (Object.prototype.hasOwnProperty.call(record, excludedKey)
          && typeof record[excludedKey] !== 'boolean') {
          return 'customEquivalentDomains excluded must be a boolean';
        }
      }
      for (const idKey of ['id', 'Id']) {
        if (!Object.prototype.hasOwnProperty.call(record, idKey)) continue;
        const id = record[idKey];
        if (id !== null && id !== undefined
          && (typeof id !== 'string'
            || id.trim().length > MAX_CUSTOM_DOMAIN_ID_LENGTH)) {
          return `customEquivalentDomains id must be a string of at most ${MAX_CUSTOM_DOMAIN_ID_LENGTH} characters`;
        }
      }
      const effectiveId = String(record.id ?? record.Id ?? '').trim();
      if (effectiveId) {
        if (seenCustomIds.has(effectiveId)) {
          return 'customEquivalentDomains ids must be unique';
        }
        seenCustomIds.add(effectiveId);
      }
      const domainsRaw = Object.prototype.hasOwnProperty.call(record, 'domains')
        ? record.domains
        : record.Domains;
      if (domainsRaw === undefined) {
        return 'customEquivalentDomains domains are required';
      }
      const checked = liveDomainGroupError(
        domainsRaw, 'customEquivalentDomains');
      if ('error' in checked) return checked.error;
      customTotal += checked.domains.length;
      if (customTotal > MAX_TOTAL_DOMAINS) {
        return `customEquivalentDomains must contain at most ${MAX_TOTAL_DOMAINS} domains`;
      }
    }
  }
  for (const key of excludedKeys) {
    // deep122640 B4: the same global type arriving with both
    // excluded readings (a bare type number counts as excluded,
    // as in the normalizer) was silently resolved to excluded;
    // which reading the client meant is unknowable, so the live
    // write refuses it. Repeating one reading stays accepted.
    const excludedByType = new Map<number, boolean>();
    for (const item of payload[key] as unknown[]) {
      const record = item && typeof item === 'object' && !Array.isArray(item)
        ? item as Record<string, unknown>
        : null;
      if (record) {
        const innerVariant = domainVariantKey(record);
        if (innerVariant) return `Unsupported field: ${innerVariant}`;
        for (const excludedKey of ['excluded', 'Excluded']) {
          if (Object.prototype.hasOwnProperty.call(record, excludedKey)
            && typeof record[excludedKey] !== 'boolean') {
            return 'globalEquivalentDomains excluded must be a boolean';
          }
        }
      }
      const type = record
        ? (Object.prototype.hasOwnProperty.call(record, 'type')
          ? record.type : record.Type)
        : item;
      // An unknown integer type stays accepted (a newer client
      // may know global rules this server's list has not synced;
      // the normalizer drops it) — only a non-integer entry,
      // which could never name a rule, is refused.
      if (typeof type !== 'number' || !Number.isInteger(type)) {
        return 'excludedGlobalEquivalentDomains entries must be integer global domain types';
      }
      const excluded = record
        ? (record.excluded ?? record.Excluded) === true
        : true;
      const seenExcluded = excludedByType.get(type);
      if (seenExcluded !== undefined && seenExcluded !== excluded) {
        return 'Conflicting excluded values for a global equivalent domain type';
      }
      excludedByType.set(type, excluded);
    }
  }
  // Both lists sent: equivalentDomains must be the active custom
  // groups semantically (merged), or one of the two readings the
  // client sent would be silently discarded.
  if (equivalentKeys.length && customKeys.length) {
    const active = customRulesToActiveEquivalentDomains(
      normalizeCustomEquivalentDomains(payload[customKeys[0]]));
    if (equivalentDomainGroupsSemanticKey(payload[equivalentKeys[0]])
      !== equivalentDomainGroupsSemanticKey(active)) {
      return 'equivalentDomains must match the active customEquivalentDomains groups';
    }
  }
  return null;
}

export function buildDomainsResponse(
  equivalentDomains: string[][],
  customEquivalentDomains: CustomEquivalentDomain[],
  excludedGlobalEquivalentDomains: number[],
  options: { omitExcludedGlobals?: boolean } = {}
): DomainRulesResponse {
  const excluded = new Set(excludedGlobalEquivalentDomains);
  const activeGlobalDomainGroups = globalDomains
    .filter((entry) => !excluded.has(entry.type))
    .map((entry) => entry.domains);
  const mergedEquivalentDomains = expandCustomEquivalentDomainsWithGlobals(
    equivalentDomains,
    activeGlobalDomainGroups
  );
  const globals = globalDomains
    .map((entry) => ({
      type: entry.type,
      domains: entry.domains,
      excluded: excluded.has(entry.type),
    }))
    .filter((entry) => !options.omitExcludedGlobals || !entry.excluded);

  return {
    equivalentDomains: mergedEquivalentDomains,
    customEquivalentDomains,
    globalEquivalentDomains: globals,
    object: 'domains',
  };
}
