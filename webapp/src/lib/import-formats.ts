import type { CiphersImportPayload } from '@/lib/api/vault';
import type { ImportSourceId } from '@/lib/import-format-sources';
import { countDroppedAttachmentsInValue, noteDroppedAttachments, noteDroppedHistory, noteDroppedPasskeys, parseCsv, parseCsvRows, skipImportItem } from '@/lib/import-format-shared';
import { IMPORT_SOURCES } from '@/lib/import-format-sources';
import { t } from '@/lib/i18n';
import {
  parseArcCsv,
  parseAscendoCsv,
  parseBlackberryCsv,
  parseBlurCsv,
  parseButtercupCsv,
  parseCodebookCsv,
  parseDashlaneCsv,
  parseDashlaneJson,
  parseEncryptrCsv,
  parseKeePassCsv,
  parseKeePassXCsv,
  parseKeePassXml,
  parseLastPassCsv,
} from '@/lib/import-formats-csv-misc';
import {
  parseAvastCsv,
  parseAvastJson,
  parseAviraCsv,
  parseBitwardenCsv,
  parseChromeCsv,
  parseFirefoxCsv,
  parseSafariCsv,
} from '@/lib/import-formats-browser';
import {
  parseMSecureCsv,
  parseMykiCsv,
  parseNetwrixCsv,
  parseNordpassCsv,
  parsePasskyJson,
  parsePassmanJson,
  parsePasswordBossJson,
  parsePsonoJson,
  parseRoboFormCsv,
  parseZohoVaultCsv,
} from '@/lib/import-formats-advanced';
import { parseOnePassword1Pif, parseOnePassword1PuxJson, parseOnePasswordCsv } from '@/lib/import-formats-onepassword';
import {
  parseEnpassCsv,
  parseEnpassJson,
  parseKeeperCsv,
  parseKeeperJson,
  parseLogMeOnceCsv,
  parseMeldiumCsv,
  parseProtonPassJson,
} from '@/lib/import-formats-password-managers';

const IMPORT_SOURCE_PARSERS: Record<ImportSourceId, (textRaw: string) => CiphersImportPayload> = {
  bitwarden_json: () => {
    throw new Error('bitwarden_json is handled by dedicated JSON flow');
  },
  bitwarden_zip: () => {
    throw new Error('bitwarden_zip is handled by dedicated zip flow');
  },
  nodewarden_json: () => {
    throw new Error('nodewarden_json is handled by dedicated JSON flow');
  },
  bitwarden_csv: parseBitwardenCsv,
  onepassword_1pux: parseOnePassword1PuxJson,
  onepassword_1pif: parseOnePassword1Pif,
  onepassword_mac_csv: (textRaw) => parseOnePasswordCsv(textRaw, true),
  onepassword_win_csv: (textRaw) => parseOnePasswordCsv(textRaw, false),
  protonpass_json: parseProtonPassJson,
  avira_csv: parseAviraCsv,
  avast_csv: parseAvastCsv,
  avast_json: parseAvastJson,
  chrome: parseChromeCsv,
  edge: parseChromeCsv,
  brave: parseChromeCsv,
  opera: parseChromeCsv,
  vivaldi: parseChromeCsv,
  firefox_csv: parseFirefoxCsv,
  safari_csv: parseSafariCsv,
  lastpass: parseLastPassCsv,
  dashlane_csv: parseDashlaneCsv,
  dashlane_json: parseDashlaneJson,
  keepass_csv: parseKeePassCsv,
  keepass_xml: parseKeePassXml,
  keepassx_csv: parseKeePassXCsv,
  arc_csv: parseArcCsv,
  ascendo_csv: parseAscendoCsv,
  blackberry_csv: parseBlackberryCsv,
  blur_csv: parseBlurCsv,
  buttercup_csv: parseButtercupCsv,
  codebook_csv: parseCodebookCsv,
  encryptr_csv: parseEncryptrCsv,
  enpass_csv: parseEnpassCsv,
  enpass_json: parseEnpassJson,
  keeper_csv: parseKeeperCsv,
  keeper_json: parseKeeperJson,
  logmeonce_csv: parseLogMeOnceCsv,
  meldium_csv: parseMeldiumCsv,
  msecure_csv: parseMSecureCsv,
  myki_csv: parseMykiCsv,
  netwrix_csv: parseNetwrixCsv,
  nordpass_csv: parseNordpassCsv,
  roboform_csv: parseRoboFormCsv,
  zohovault_csv: parseZohoVaultCsv,
  passman_json: parsePassmanJson,
  passky_json: parsePasskyJson,
  psono_json: parsePsonoJson,
  passwordboss_json: parsePasswordBossJson,
};

// Count attachment references in the raw source that the parser cannot
// carry over, so the import summary can warn instead of silently
// dropping them. JSON sources are scanned structurally; 1Password 1pif
// is one JSON object per line; KeePass XML stores entry attachments as
// <Binary> elements (the <Meta><Binaries> pool alone is not an entry
// attachment, so only binaries inside entries are counted by requiring
// a preceding </String> or <Entry> context is too fragile — instead the
// pool is subtracted).
function countSourceDroppedAttachments(source: ImportSourceId, textRaw: string): number {
  if (source === 'keepass_xml') {
    const binaries = (textRaw.match(/<Binary[\s>]/g) || []).length;
    const poolMatch = textRaw.match(/<Binaries>([\s\S]*?)<\/Binaries>/);
    const poolBinaries = poolMatch ? (poolMatch[1].match(/<Binary[\s>]/g) || []).length : 0;
    return Math.max(0, binaries - poolBinaries);
  }
  if (source === 'onepassword_1pif') {
    let count = 0;
    for (const line of textRaw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        count += countDroppedAttachmentsInValue(JSON.parse(trimmed));
      } catch {
        // Malformed lines are already counted as skipped by the parser.
      }
    }
    return count;
  }
  const trimmed = textRaw.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return 0;
  try {
    return countDroppedAttachmentsInValue(JSON.parse(trimmed));
  } catch {
    return 0;
  }
}

// Passkeys and password-history entries in third-party sources cannot
// be carried over by these parsers (only Bitwarden formats carry
// fido2Credentials, and only Bitwarden/1Password carry history). Count
// them structurally with narrow key names so the import summary warns
// instead of silently dropping them. 1Password history is carried by
// its parser (truncation counted there), so it is excluded here.
const DROPPED_PASSKEY_KEYS = new Set([
  'passkeys', 'passkey', 'passkeycredentials', 'fido2credentials',
  'fidocredentials', 'webauthncredentials', 'webauthncredential',
]);
const DROPPED_HISTORY_KEYS = new Set([
  'passwordhistory', 'passwordhistories', 'previouspasswords', 'oldpasswords',
]);

function countDroppedEntries(value: unknown): number {
  if (Array.isArray(value)) {
    return value.filter((entry) => entry && (typeof entry !== 'object' || Object.keys(entry as object).length > 0)).length;
  }
  if (value && typeof value === 'object') return Object.keys(value).length ? 1 : 0;
  if (typeof value === 'string') return value.trim() ? 1 : 0;
  return 0;
}

function countDroppedPasskeysAndHistoryInValue(
  value: unknown,
  includeHistory: boolean,
  depth = 0
): { passkeys: number; history: number } {
  if (!value || typeof value !== 'object' || depth > 12) return { passkeys: 0, history: 0 };
  if (Array.isArray(value)) {
    return value.reduce(
      (sum, entry) => {
        const next = countDroppedPasskeysAndHistoryInValue(entry, includeHistory, depth + 1);
        return { passkeys: sum.passkeys + next.passkeys, history: sum.history + next.history };
      },
      { passkeys: 0, history: 0 }
    );
  }
  let passkeys = 0;
  let history = 0;
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (DROPPED_PASSKEY_KEYS.has(normalizedKey)) {
      passkeys += countDroppedEntries(entry);
      continue;
    }
    if (includeHistory && DROPPED_HISTORY_KEYS.has(normalizedKey)) {
      history += countDroppedEntries(entry);
      continue;
    }
    const next = countDroppedPasskeysAndHistoryInValue(entry, includeHistory, depth + 1);
    passkeys += next.passkeys;
    history += next.history;
  }
  return { passkeys, history };
}

function countSourceDroppedPasskeysAndHistory(
  source: ImportSourceId,
  textRaw: string
): { passkeys: number; history: number; deletedObjects: number } {
  if (source === 'keepass_xml') {
    // Entry history versions and DeletedObjects tombstones are not
    // imported; count both so neither disappears silently.
    let history = 0;
    for (const block of textRaw.match(/<History>[\s\S]*?<\/History>/g) || []) {
      history += (block.match(/<Entry[\s>]/g) || []).length;
    }
    const deletedObjects = (textRaw.match(/<DeletedObject[\s>]/g) || []).length;
    return { passkeys: 0, history, deletedObjects };
  }
  const includeHistory = source !== 'onepassword_1pux' && source !== 'onepassword_1pif';
  if (source === 'onepassword_1pif') {
    let passkeys = 0;
    for (const line of textRaw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        passkeys += countDroppedPasskeysAndHistoryInValue(JSON.parse(trimmed), false).passkeys;
      } catch {
        // Malformed lines are already counted as skipped by the parser.
      }
    }
    return { passkeys, history: 0, deletedObjects: 0 };
  }
  const trimmed = textRaw.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return { ...countDroppedPasskeysAndHistoryInValue(JSON.parse(trimmed), includeHistory), deletedObjects: 0 };
    } catch {
      return { passkeys: 0, history: 0, deletedObjects: 0 };
    }
  }
  // CSV sources: a passkey/history column with values cannot be carried,
  // except parsers that import unmapped columns as custom fields
  // (Buttercup/Myki/Netwrix/KeePassX), where the value is preserved.
  if (['buttercup_csv', 'myki_csv', 'netwrix_csv', 'keepassx_csv'].includes(source)) {
    return { passkeys: 0, history: 0, deletedObjects: 0 };
  }
  let passkeys = 0;
  let history = 0;
  for (const row of parseCsv(textRaw)) {
    for (const [key, entry] of Object.entries(row)) {
      if (!entry.trim()) continue;
      const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (DROPPED_PASSKEY_KEYS.has(normalizedKey)) passkeys += 1;
      else if (DROPPED_HISTORY_KEYS.has(normalizedKey)) history += 1;
    }
  }
  return { passkeys, history, deletedObjects: 0 };
}

// CSV header signatures per source: groups of alternative column names
// (normalized: lowercase, alphanumerics only); every group must have at
// least one column present. Without this, selecting the wrong format
// silently imported garbage rows (empty names/passwords) or reported a
// misleading empty import. Positional formats with no header row
// (Ascendo, Enpass, Keeper, LogMeOnce, mSecure) are exempt from the
// signature check and only rejected when the file plainly carries a
// different format's header row.
const CSV_HEADER_SIGNATURES: Partial<Record<ImportSourceId, string[][]>> = {
  bitwarden_csv: [['name'], ['loginusername', 'loginpassword', 'loginuri']],
  chrome: [['name'], ['url'], ['username'], ['password']],
  edge: [['name'], ['url'], ['username'], ['password']],
  brave: [['name'], ['url'], ['username'], ['password']],
  opera: [['name'], ['url'], ['username'], ['password']],
  vivaldi: [['name'], ['url'], ['username'], ['password']],
  arc_csv: [['url'], ['username'], ['password']],
  firefox_csv: [['url', 'hostname'], ['username'], ['password'], ['httprealm', 'formactionorigin', 'guid', 'timecreated', 'timelastused', 'timepasswordchanged']],
  safari_csv: [['title'], ['url'], ['username'], ['password']],
  lastpass: [['url'], ['username'], ['password'], ['name'], ['grouping', 'extra', 'fav']],
  keepass_csv: [['account'], ['loginname'], ['password']],
  keepassx_csv: [['title'], ['username'], ['password'], ['url']],
  onepassword_mac_csv: [['title'], ['uuid', 'type', 'notesplain', 'ainfo']],
  onepassword_win_csv: [['title'], ['uuid', 'type', 'notesplain', 'ainfo', 'tags']],
  avira_csv: [['name'], ['website'], ['username', 'secondaryusername'], ['password']],
  avast_csv: [['name'], ['web'], ['login'], ['password']],
  blackberry_csv: [['name'], ['username'], ['password'], ['grouping', 'fav', 'extra']],
  blur_csv: [['label', 'domain'], ['password'], ['email', 'username']],
  buttercup_csv: [['title'], ['username'], ['password'], ['groupname', 'groupid', 'type']],
  codebook_csv: [['entry'], ['username', 'email'], ['password'], ['category', 'website']],
  encryptr_csv: [['label'], ['entrytype']],
  myki_csv: [['nickname'], ['additionalinfo']],
  netwrix_csv: [['beschreibung'], ['benutzername'], ['passwort']],
  roboform_csv: [['name'], ['login'], ['pwd', 'password'], ['url']],
  zohovault_csv: [['passwordname', 'secretname']],
  nordpass_csv: [['type'], ['name'], ['password']],
  meldium_csv: [['displayname'], ['username'], ['password'], ['url']],
};

const POSITIONAL_CSV_SOURCES: ReadonlySet<ImportSourceId> = new Set([
  'ascendo_csv', 'enpass_csv', 'keeper_csv', 'logmeonce_csv', 'msecure_csv',
]);

function normalizeCsvHeader(cell: string): string {
  return cell.replace(/^\uFEFF/, '').trim().toLowerCase().replace(/[^a-z0-9]/g, '');
}

function assertCsvHeaderMatchesSource(source: ImportSourceId, textRaw: string): void {
  const signature = CSV_HEADER_SIGNATURES[source];
  const isDashlane = source === 'dashlane_csv';
  if (!signature && !isDashlane && !POSITIONAL_CSV_SOURCES.has(source)) return;
  const firstRow = parseCsvRows(textRaw)[0] || [];
  const headers = firstRow.map(normalizeCsvHeader).filter(Boolean);
  const headerSet = new Set(headers);
  const formatLabel = IMPORT_SOURCES.find((item) => item.id === source)?.label || source;
  const mismatch = (expected: string) => {
    throw new Error(t('txt_import_csv_header_mismatch', {
      format: formatLabel,
      expected,
      found: headers.slice(0, 8).join(', ') || '-',
    }));
  };

  if (isDashlane) {
    // Dashlane CSV is two shapes distinguished by the leading columns:
    // credentials (username,title,password,...) or notes (title,note).
    const credentials = headers[0] === 'username' && headerSet.has('title') && headerSet.has('password');
    const notes = headers[0] === 'title' && headers[1] === 'note';
    if (!credentials && !notes) mismatch('username, title, password / title, note');
    return;
  }
  if (signature) {
    const missing = signature.filter((group) => !group.some((name) => headerSet.has(name)));
    if (missing.length) {
      mismatch(signature.map((group) => group[0]).join(', '));
    }
    return;
  }
  // Positional format: reject only a plainly foreign header row (e.g. a
  // Chrome/Bitwarden export fed to the Keeper parser would otherwise
  // become garbage items named after the header cells).
  const foreignHeader =
    headerSet.has('loginusername') || headerSet.has('loginpassword') ||
    (headers[0] === 'name' && headers[1] === 'url' && headerSet.has('username') && headerSet.has('password')) ||
    (headerSet.has('account') && headerSet.has('loginname'));
  if (foreignHeader) mismatch(formatLabel);
}

export function parseImportPayloadBySource(source: ImportSourceId, textRaw: string): CiphersImportPayload {
  assertCsvHeaderMatchesSource(source, textRaw);
  const payload = IMPORT_SOURCE_PARSERS[source](textRaw);
  noteDroppedAttachments(payload, countSourceDroppedAttachments(source, textRaw));
  const dropped = countSourceDroppedPasskeysAndHistory(source, textRaw);
  noteDroppedPasskeys(payload, dropped.passkeys);
  noteDroppedHistory(payload, dropped.history);
  for (let i = 0; i < dropped.deletedObjects; i++) skipImportItem(payload);
  return payload;
}
