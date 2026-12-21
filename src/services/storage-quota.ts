import { LIMITS } from '../config/limits';

export const STORAGE_QUOTA_ERROR = 'User file storage quota exceeded or invalid file size';
export const INSTANCE_FILE_QUOTA_ERROR = 'Instance file storage quota exceeded';
export const INSTANCE_ACCOUNT_QUOTA_ERROR = 'Instance account quota exceeded';
export const VAULT_DATA_QUOTA_ERROR = 'Vault data quota exceeded';

// Metadata reserves capacity before upload. Triggers also cover imports and
// restores atomically; deleting metadata automatically returns its capacity.
function usage(user: string, excludedAttachment = "''", excludedSend = "''"): { bytes: string; objects: string } {
  const attachments = 'FROM attachments a JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = ' + user + ' AND a.id <> ' + excludedAttachment;
  const sends = 'FROM sends s WHERE s.user_id = ' + user + ' AND s.type = 1 AND s.id <> ' + excludedSend;
  return {
    bytes: '(SELECT COALESCE(SUM(MAX(0, a.size)), 0) ' + attachments + ") + (SELECT COALESCE(SUM(MAX(0, COALESCE(json_extract(s.data, '$.size'), 0))), 0) " + sends + ')',
    objects: '(SELECT COUNT(*) ' + attachments + ') + (SELECT COUNT(*) ' + sends + ')',
  };
}

function check(size: string, existing: ReturnType<typeof usage>): string {
  return "SELECT CASE WHEN typeof(" + size + ") <> 'integer' OR " + size + ' < 0 OR ' + existing.bytes + ' + ' + size + ' > ' + LIMITS.storage.maxUserFileBytes + ' OR ' + existing.objects + ' + 1 > ' + LIMITS.storage.maxUserFileObjects + " THEN RAISE(ABORT, '" + STORAGE_QUOTA_ERROR + "') END;";
}

const newSendBytes = "CASE WHEN NEW.type = 1 THEN json_extract(NEW.data, '$.size') ELSE 0 END";
const oldSendBytes = "CASE WHEN OLD.type = 1 THEN COALESCE(json_extract(OLD.data, '$.size'), 0) ELSE 0 END";

export const STORAGE_QUOTA_TRIGGERS = [
  ...['INSERT', 'UPDATE'].map(event => 'CREATE TRIGGER IF NOT EXISTS quota_attachments_' + event.toLowerCase() + ' BEFORE ' + event + ' ON attachments BEGIN ' + check('NEW.size', usage('(SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)', 'NEW.id')) + ' END'),
  ...['INSERT', 'UPDATE'].map(event => 'CREATE TRIGGER IF NOT EXISTS quota_sends_' + event.toLowerCase() + ' BEFORE ' + event + ' ON sends WHEN NEW.type = 1 BEGIN ' + check("json_extract(NEW.data, '$.size')", usage('NEW.user_id', "''", 'NEW.id')) + ' END'),
  'CREATE TRIGGER IF NOT EXISTS quota_cipher_owner BEFORE UPDATE OF user_id ON ciphers WHEN NEW.user_id <> OLD.user_id BEGIN SELECT CASE WHEN ' + usage('NEW.user_id').bytes + ' + (SELECT COALESCE(SUM(size), 0) FROM attachments WHERE cipher_id = OLD.id) > ' + LIMITS.storage.maxUserFileBytes + ' OR ' + usage('NEW.user_id').objects + ' + (SELECT COUNT(*) FROM attachments WHERE cipher_id = OLD.id) > ' + LIMITS.storage.maxUserFileObjects + " THEN RAISE(ABORT, '" + STORAGE_QUOTA_ERROR + "') END; END",
  `CREATE TRIGGER IF NOT EXISTS instance_users_insert BEFORE INSERT ON users WHEN (SELECT COUNT(*) FROM users) >= ${LIMITS.storage.maxInstanceUsers} BEGIN SELECT RAISE(ABORT, '${INSTANCE_ACCOUNT_QUOTA_ERROR}'); END`,
  'CREATE TABLE IF NOT EXISTS instance_file_usage (id INTEGER PRIMARY KEY CHECK(id = 1), bytes INTEGER NOT NULL, objects INTEGER NOT NULL)',
  'CREATE TRIGGER IF NOT EXISTS instance_files_limit BEFORE UPDATE ON instance_file_usage ' +
    `WHEN (NEW.bytes > OLD.bytes AND NEW.bytes > ${LIMITS.storage.maxInstanceFileBytes}) OR (NEW.objects > OLD.objects AND NEW.objects > ${LIMITS.storage.maxInstanceFileObjects}) ` +
    `BEGIN SELECT RAISE(ABORT, '${INSTANCE_FILE_QUOTA_ERROR}'); END`,
  // AFTER triggers count actual changes, including upserts and cascading deletes.
  // The aggregate changes in the same statement without scanning every user's files.
  'CREATE TRIGGER IF NOT EXISTS instance_attachments_insert AFTER INSERT ON attachments BEGIN UPDATE instance_file_usage SET bytes = bytes + NEW.size, objects = objects + 1; END',
  'CREATE TRIGGER IF NOT EXISTS instance_attachments_delete AFTER DELETE ON attachments BEGIN UPDATE instance_file_usage SET bytes = bytes - OLD.size, objects = objects - 1; END',
  'CREATE TRIGGER IF NOT EXISTS instance_attachments_update AFTER UPDATE OF size ON attachments WHEN NEW.size <> OLD.size BEGIN UPDATE instance_file_usage SET bytes = bytes + NEW.size - OLD.size; END',
  `CREATE TRIGGER IF NOT EXISTS instance_sends_insert AFTER INSERT ON sends WHEN NEW.type = 1 BEGIN UPDATE instance_file_usage SET bytes = bytes + ${newSendBytes}, objects = objects + 1; END`,
  `CREATE TRIGGER IF NOT EXISTS instance_sends_delete AFTER DELETE ON sends WHEN OLD.type = 1 BEGIN UPDATE instance_file_usage SET bytes = bytes - ${oldSendBytes}, objects = objects - 1; END`,
  'CREATE TRIGGER IF NOT EXISTS instance_sends_update AFTER UPDATE OF type, data ON sends ' +
    `WHEN ${newSendBytes} <> ${oldSendBytes} OR NEW.type <> OLD.type BEGIN ` +
    `UPDATE instance_file_usage SET bytes = bytes + ${newSendBytes} - ${oldSendBytes}, objects = objects + (NEW.type = 1) - (OLD.type = 1); END`,
  // Derived state, never imported from a backup. Preserve over-limit installations and allow cleanup.
  'INSERT OR REPLACE INTO instance_file_usage(id, bytes, objects) SELECT 1, ' +
    "(SELECT COALESCE(SUM(size), 0) FROM attachments) + (SELECT COALESCE(SUM(json_extract(data, '$.size')), 0) FROM sends WHERE type = 1), " +
    '(SELECT COUNT(*) FROM attachments) + (SELECT COUNT(*) FROM sends WHERE type = 1)',
];


// Vault row-data quota: total per user across ciphers/folders/sends/domain
// settings, plus a single-row cap. length(CAST(x AS BLOB)) counts bytes.
// Updates that shrink a row are always allowed so over-limit legacy vaults
// can clean up.
const B = (col: string) => `length(CAST(COALESCE(${col}, '') AS BLOB))`;
const vaultRowBytes: Record<string, string> = {
  ciphers: `(${B('NEW.data')}+${B('NEW.name')}+${B('NEW.notes')}+${B('NEW.key')})`,
  folders: `(${B('NEW.name')})`,
  sends: `(${B('NEW.data')}+${B('NEW.name')}+${B('NEW.notes')}+${B('NEW.key')})`,
  domain_settings: `(${B('NEW.equivalent_domains')}+${B('NEW.custom_equivalent_domains')}+${B('NEW.excluded_global_equivalent_domains')})`,
};
const vaultOldRowBytes: Record<string, string> = {
  ciphers: `(${B('OLD.data')}+${B('OLD.name')}+${B('OLD.notes')}+${B('OLD.key')})`,
  folders: `(${B('OLD.name')})`,
  sends: `(${B('OLD.data')}+${B('OLD.name')}+${B('OLD.notes')}+${B('OLD.key')})`,
  domain_settings: `(${B('OLD.equivalent_domains')}+${B('OLD.custom_equivalent_domains')}+${B('OLD.excluded_global_equivalent_domains')})`,
};
function vaultTotalExcluding(table: string, userExpr: string): string {
  const parts = [
    `(SELECT COALESCE(SUM(length(CAST(COALESCE(data,'') AS BLOB))+length(CAST(COALESCE(name,'') AS BLOB))+length(CAST(COALESCE(notes,'') AS BLOB))+length(CAST(COALESCE(key,'') AS BLOB))),0) FROM ciphers WHERE user_id=${userExpr}${table==='ciphers'?' AND id<>NEW.id':''})`,
    `(SELECT COALESCE(SUM(length(CAST(COALESCE(name,'') AS BLOB))),0) FROM folders WHERE user_id=${userExpr}${table==='folders'?' AND id<>NEW.id':''})`,
    `(SELECT COALESCE(SUM(length(CAST(COALESCE(data,'') AS BLOB))+length(CAST(COALESCE(name,'') AS BLOB))+length(CAST(COALESCE(notes,'') AS BLOB))+length(CAST(COALESCE(key,'') AS BLOB))),0) FROM sends WHERE user_id=${userExpr}${table==='sends'?' AND id<>NEW.id':''})`,
    `(SELECT COALESCE(SUM(length(CAST(COALESCE(equivalent_domains,'') AS BLOB))+length(CAST(COALESCE(custom_equivalent_domains,'') AS BLOB))+length(CAST(COALESCE(excluded_global_equivalent_domains,'') AS BLOB))),0) FROM domain_settings WHERE user_id=${userExpr}${table==='domain_settings'?' AND user_id<>NEW.user_id':''})`,
  ];
  return '(' + parts.join('+') + ')';
}
export const VAULT_DATA_QUOTA_TRIGGERS = Object.keys(vaultRowBytes).flatMap(table =>
  ['INSERT','UPDATE'].map(event => {
    const shrinkGuard = event === 'UPDATE' ? ` AND ${vaultRowBytes[table]} > ${vaultOldRowBytes[table]}` : '';
    return `CREATE TRIGGER IF NOT EXISTS quota_vault_${table}_${event.toLowerCase()} BEFORE ${event} ON ${table} BEGIN SELECT CASE WHEN (${vaultRowBytes[table]} > ${LIMITS.storage.maxVaultRowBytes} OR ${vaultTotalExcluding(table,'NEW.user_id')} + ${vaultRowBytes[table]} > ${LIMITS.storage.maxUserVaultDataBytes})${shrinkGuard} THEN RAISE(ABORT, '${VAULT_DATA_QUOTA_ERROR}') END; END`;
  }));

export function validateBackupFileQuota(db: { users?: unknown[]; ciphers: Record<string, any>[]; attachments: Record<string, any>[] }): void {
  if ((db.users?.length ?? 0) > LIMITS.storage.maxInstanceUsers) throw new Error(INSTANCE_ACCOUNT_QUOTA_ERROR);
  if (db.attachments.length > LIMITS.storage.maxInstanceFileObjects) throw new Error(INSTANCE_FILE_QUOTA_ERROR);
  let bytes = 0;
  const vaultTotals = new Map<string, number>();
  for (const cipher of db.ciphers) {
    const rowBytes = ['data','name','notes','key'].reduce((n,k)=>n+new TextEncoder().encode(String(cipher[k] ?? '')).length,0);
    if (rowBytes > LIMITS.storage.maxVaultRowBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
    const owner = String(cipher.user_id ?? '');
    const total = (vaultTotals.get(owner) || 0) + rowBytes;
    if (total > LIMITS.storage.maxUserVaultDataBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
    vaultTotals.set(owner, total);
  }
  const owners = new Map(db.ciphers.map(row => [String(row.id), String(row.user_id)]));
  const totals = new Map<string, { bytes: number; objects: number }>();
  for (const attachment of db.attachments) {
    const size = attachment.size;
    if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) throw new Error(STORAGE_QUOTA_ERROR);
    const owner = owners.get(String(attachment.cipher_id)) || '';
    const total = totals.get(owner) || { bytes: 0, objects: 0 };
    total.bytes += size;
    total.objects += 1;
    if (total.bytes > LIMITS.storage.maxUserFileBytes || total.objects > LIMITS.storage.maxUserFileObjects) throw new Error(STORAGE_QUOTA_ERROR);
    bytes += size;
    if (bytes > LIMITS.storage.maxInstanceFileBytes) throw new Error(INSTANCE_FILE_QUOTA_ERROR);
    totals.set(owner, total);
  }
}
