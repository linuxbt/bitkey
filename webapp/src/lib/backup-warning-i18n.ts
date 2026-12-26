import { t } from './i18n';

/**
 * deep31440: server backup/restore warnings are fixed English
 * operator strings. Map the known shapes to localized text (keeping
 * counts and failure detail), and pass anything unrecognized through
 * verbatim so no warning detail is ever swallowed.
 */
const COUNT_PATTERNS: Array<{ re: RegExp; key: string }> = [
  {
    re: /^(\d+) external attachment blob\(s\) were restored with size-only verification:/,
    key: 'txt_backup_warn_size_only_restored',
  },
  {
    re: /^(\d+) attachment\(s\) were retrieved from the staged copies of a previous failed restore attempt$/,
    key: 'txt_backup_warn_pending_recovered',
  },
  {
    re: /^(\d+) pending attachment\(s\) had no uploaded blob and were skipped at export; this backup does not contain them$/,
    key: 'txt_backup_warn_skipped_pending',
  },
  {
    re: /^(\d+) external attachment blob\(s\) in this legacy archive have no SHA-256 in the signed manifest and will be restored with size-only verification$/,
    key: 'txt_backup_warn_legacy_no_hash',
  },
];

const EXACT_KEYS = new Map<string, string>([
  [
    'This backup has no inner encryption layer (BACKUP_ENCRYPTION_KEY was not set at export), so restoring it uploads the plaintext restore archive',
    'txt_backup_warn_no_inner_layer',
  ],
  [
    'Could not parse this archive manifest; whether its external attachment blobs carry SHA-256 hashes is unknown',
    'txt_backup_warn_manifest_unparseable',
  ],
  [
    'Encrypted Backup V4 archive signature cannot be verified by the server (the signed payload is inside the encrypted container); decrypt it locally with the recovery CLI, whose output archive is signature-checked before restore',
    'txt_backup_warn_v4_unverifiable',
  ],
  [
    'Backup archive is too large; its signature was not verified',
    'txt_backup_warn_archive_too_large',
  ],
  [
    'Backup archive contains both db.json and db.inner; refusing to restore',
    'txt_backup_warn_both_db',
  ],
  [
    'Backup archive is missing manifest.json or a db.json/db.inner within the restore size limit; its signature cannot be verified',
    'txt_backup_warn_missing_manifest_db',
  ],
  [
    'Backup archive is not signed; signed archives are required',
    'txt_backup_warn_not_signed',
  ],
  ['Backup signature is malformed', 'txt_backup_warn_signature_malformed'],
  [
    'Backup signature dbJsonHash does not match the archive db.json/db.inner bytes; the archive may be forged or tampered with',
    'txt_backup_warn_signature_hash_mismatch',
  ],
  [
    'BACKUP_ENCRYPTION_KEY has low entropy (too few distinct characters): this backup was decrypted with it, but new backups are refused until it is replaced with an independent random 32-byte key encoded as standard Base64. Keep the old value until every backup made with it has been replaced.',
    'txt_backup_warn_low_entropy_key',
  ],
  [
    'Attachment bytes are external blobs on this destination. Decrypt the archive with the recovery CLI, then import it with this destination selected (server fetches and hash-verifies the blobs) or merge the downloaded attachments/ blobs via the CLI (--external-blobs-dir). The archive alone does not contain the attachments.',
    'txt_backup_warn_external_guidance',
  ],
]);

export function localizeBackupWarning(warning: string): string {
  const text = String(warning || '').trim();
  if (!text) return text;
  let prefix = '';
  let body = text;
  if (body.startsWith('Unverified manifest: ')) {
    prefix = t('txt_backup_warn_unverified_prefix');
    body = body.slice('Unverified manifest: '.length);
  }
  for (const { re, key } of COUNT_PATTERNS) {
    const match = body.match(re);
    if (match) return prefix + t(key, { count: match[1] });
  }
  const exactKey = EXACT_KEYS.get(body);
  if (exactKey) return prefix + t(exactKey);
  const signatureFailed = body.match(/^Backup signature verification failed(?::\s*(.*))?$/s);
  if (signatureFailed) {
    const detail = signatureFailed[1] ? `: ${signatureFailed[1]}` : '';
    return prefix + t('txt_backup_warn_signature_failed', { detail });
  }
  return text;
}
