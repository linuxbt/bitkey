import type { CiphersImportPayload } from '@/lib/api/vault';
import type { ImportSourceId } from '@/lib/import-format-sources';
import { countDroppedAttachmentsInValue, noteDroppedAttachments } from '@/lib/import-format-shared';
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

export function parseImportPayloadBySource(source: ImportSourceId, textRaw: string): CiphersImportPayload {
  const payload = IMPORT_SOURCE_PARSERS[source](textRaw);
  noteDroppedAttachments(payload, countSourceDroppedAttachments(source, textRaw));
  return payload;
}
