import { t } from './i18n';

/**
 * deep31440: server backup/restore warnings are fixed English
 * operator strings. Map the known shapes to localized text (keeping
 * counts and failure detail), and pass anything unrecognized through
 * verbatim so no warning detail is ever swallowed.
 * deep37440: the export-side sizeWarnings shapes (pending/invalid
 * skips, external oversized attachments, 80%-of-limit capacity,
 * no inner encryption layer) are mapped too, so a remote run's
 * warnings localize like the restore-side ones.
 */
const PATTERNS: Array<{ re: RegExp; key: string; params: string[] }> = [
  {
    re: /^(\d+) external attachment blob\(s\) were restored with size-only verification:/,
    key: 'txt_backup_warn_size_only_restored',
    params: ['count'],
  },
  {
    re: /^(\d+) attachment\(s\) were retrieved from the staged copies of a previous failed restore attempt$/,
    key: 'txt_backup_warn_pending_recovered',
    params: ['count'],
  },
  {
    re: /^(\d+) pending attachment\(s\) had no uploaded blob and were skipped at export; this backup does not contain them$/,
    key: 'txt_backup_warn_skipped_pending',
    params: ['count'],
  },
  {
    // Export-side wording (sizeWarnings at backup time) drops the
    // "at export" the inspect-side manifest warning carries.
    re: /^(\d+) pending attachment\(s\) had no uploaded blob and were skipped; this backup does not contain them$/,
    key: 'txt_backup_warn_skipped_pending',
    params: ['count'],
  },
  {
    re: /^(\d+) attachment\(s\) with an invalid id\/blob segment were skipped(?: at export)?; this backup does not contain them$/,
    key: 'txt_backup_warn_skipped_invalid',
    params: ['count'],
  },
  {
    re: /^Attachments total (\d+) MiB, beyond the (\d+) MiB inline archive limit: attachment bytes are stored as external blobs on the destination and this archive alone is not self-contained$/,
    key: 'txt_backup_warn_external_oversized',
    params: ['size', 'limit'],
  },
  {
    re: /^Backup database is at (\d+)% of the (\d+) MiB restore limit$/,
    key: 'txt_backup_warn_database_near_limit',
    params: ['percent', 'limit'],
  },
  {
    re: /^Backup archive is at (\d+)% of the (\d+) MiB restore limit$/,
    key: 'txt_backup_warn_archive_near_limit',
    params: ['percent', 'limit'],
  },
  {
    re: /^Backup manifest is at (\d+)% of the (\d+) MiB restore limit$/,
    key: 'txt_backup_warn_manifest_near_limit',
    params: ['percent', 'limit'],
  },
  {
    re: /^(\d+) external attachment blob\(s\) in this legacy archive have no SHA-256 in the signed manifest and will be restored with size-only verification$/,
    key: 'txt_backup_warn_legacy_no_hash',
    params: ['count'],
  },
  {
    // deep115440 batch7: count-driven external switch (deep43440)
    // localizes like the byte-size shape above.
    re: /^(\d+) attachments exceed the (\d+)-entry inline archive limit: attachment bytes are stored as external blobs on the destination and this archive alone is not self-contained$/,
    key: 'txt_backup_warn_external_entry_limit',
    params: ['count', 'limit'],
  },
];

const EXACT_KEYS = new Map<string, string>([
  [
    'This backup has no inner encryption layer (BACKUP_ENCRYPTION_KEY was not set at export), so restoring it uploads the plaintext restore archive',
    'txt_backup_warn_no_inner_layer',
  ],
  [
    // Export-side wording: keeps the "set the Secret" advice the
    // restore-side shape above does not carry.
    'BACKUP_ENCRYPTION_KEY is not set: this backup has no inner encryption layer, so restoring it uploads the plaintext restore archive. Set the Secret to keep plaintext off the network on restore',
    'txt_backup_warn_no_inner_layer_export',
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
    'This backup was exported without attachments; restoring it does not restore any attachment files',
    'txt_backup_warn_without_attachments',
  ],
  [
    'Backup trust anchors were cleared and backup destination settings were not restored: before the next backup, re-register the recovery key, re-pin/regenerate the backup signer, and re-enter backup destinations.',
    'txt_backup_warn_trust_anchors_cleared',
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
  for (const { re, key, params } of PATTERNS) {
    const match = body.match(re);
    if (match) {
      const values: Record<string, string> = {};
      params.forEach((name, index) => {
        values[name] = match[index + 1];
      });
      return prefix + t(key, values);
    }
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
