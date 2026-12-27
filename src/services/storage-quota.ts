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
    // deep1800: typeof guards — SQLite MAX(0, 'text') returns the
    // text (type ordering), poisoning the sum; non-numeric sizes
    // count as 0 here (the insert/update check rejects them).
    bytes: "(SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(a.size) IN ('integer', 'real') THEN a.size ELSE 0 END)), 0) " + attachments + ") + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(s.data) AND typeof(json_extract(s.data, '$.size')) IN ('integer', 'real') THEN json_extract(s.data, '$.size') ELSE 0 END)), 0) " + sends + ')',
    objects: '(SELECT COUNT(*) ' + attachments + ') + (SELECT COUNT(*) ' + sends + ')',
  };
}

function check(size: string, existing: ReturnType<typeof usage>, gate?: string, allowInvalidSize?: string): string {
  // Size type/sign is checked unless `allowInvalidSize` proves a
  // non-growth rewrite of a legacy non-integer row (deep21840
  // below). The quota totals are checked unconditionally unless
  // `gate` limits them to growth / owner moves (deep3600 attachment
  // triggers below). The gate lives in the trigger body, not WHEN:
  // SQLite WHEN cannot contain subqueries and the owner comparison
  // needs one.
  const totals = existing.bytes + ' + ' + size + ' > ' + LIMITS.storage.maxUserFileBytes + ' OR ' + existing.objects + ' + 1 > ' + LIMITS.storage.maxUserFileObjects;
  const invalidSize = "(typeof(" + size + ") <> 'integer' OR " + size + ' < 0)'
    + (allowInvalidSize ? ' AND NOT (' + allowInvalidSize + ')' : '');
  // A proven non-growth rewrite also skips the totals: an unchanged
  // text size reads as "growth" to the gate (SQLite type ordering
  // puts text above numbers), yet usage does not move.
  const gatedTotals = gate
    ? '(' + gate + ')' + (allowInvalidSize ? ' AND NOT (' + allowInvalidSize + ')' : '') + ' AND (' + totals + ')'
    : totals;
  return 'SELECT CASE WHEN ' + invalidSize + ' OR ' + gatedTotals + " THEN RAISE(ABORT, '" + STORAGE_QUOTA_ERROR + "') END;";
}

// deep3600: an already over-quota account (limit lowered, legacy
// rows, file Sends pushing the shared total over) must still rename
// an attachment, replace its key, or move it pending -> claimed ->
// completed: none of those grow usage. Only a size increase (over
// the row's effective stored size; non-numeric/negative legacy sizes
// count as 0, matching usage()) or a move to a cipher owned by
// someone else re-checks the totals.
const attachmentUpdateGate =
  "(NEW.size > CASE WHEN typeof(OLD.size) IN ('integer', 'real') AND OLD.size > 0 THEN OLD.size ELSE 0 END"
  + ' OR (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) IS NOT (SELECT user_id FROM ciphers WHERE id = OLD.cipher_id))';
// The upsert save path (INSERT ... ON CONFLICT DO UPDATE) fires the
// insert trigger for an existing row too; a non-growth same-owner
// rewrite through it is the same rename/re-key as above, not a new
// object. A plain duplicate-id insert still dies on the PK.
const attachmentInsertGate =
  'NOT EXISTS (SELECT 1 FROM attachments existing JOIN ciphers existing_cipher ON existing_cipher.id = existing.cipher_id'
  + ' WHERE existing.id = NEW.id'
  + ' AND existing_cipher.user_id IS (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)'
  + " AND NEW.size <= CASE WHEN typeof(existing.size) IN ('integer', 'real') AND existing.size > 0 THEN existing.size ELSE 0 END)";

// deep3840: same non-growth gate for file Sends as attachments
// above. An already over-quota account must still disable, rename,
// re-password, or re-expire a file Send: none of those grow usage.
// Only a size increase (over the row's effective stored size;
// non-numeric/negative legacy sizes count as 0, matching usage()),
// an owner change, or a text -> file type change re-checks the
// totals. The upsert save path fires the insert trigger for an
// existing row too, so the insert trigger carries the mirror gate
// (a plain duplicate-id insert still dies on the PK).
const newSendSize = "(CASE WHEN json_valid(NEW.data) THEN json_extract(NEW.data, '$.size') END)";
const effectiveSendSize = (row: string) =>
  "CASE WHEN " + row + ".type = 1 AND json_valid(" + row + ".data) AND typeof(json_extract(" + row + ".data, '$.size')) IN ('integer', 'real') AND json_extract(" + row + ".data, '$.size') > 0 THEN json_extract(" + row + ".data, '$.size') ELSE 0 END";
const sendUpdateGate =
  '(' + newSendSize + ' > ' + effectiveSendSize('OLD')
  + ' OR NEW.user_id IS NOT OLD.user_id OR OLD.type <> 1)';
const sendInsertGate =
  'NOT EXISTS (SELECT 1 FROM sends existing WHERE existing.id = NEW.id'
  + ' AND existing.user_id IS NEW.user_id AND existing.type = 1'
  + ' AND ' + newSendSize + ' <= ' + effectiveSendSize('existing') + ')';

// deep21840: a legacy non-integer size (real from a JSON `123.0`,
// text, negative, NULL) must not brick every later non-growth
// update — rename/disable/re-password of that row is not growth.
// The waiver is narrow: same owner, and either the size value is
// byte-identical to the stored one (IS, so '100' IS 100 is false)
// or a non-negative real no larger than the effective stored size
// (usage() counts reals, so a real shrink cannot mint quota).
// Changing an integer size TO a string/negative/NULL — which
// usage() would count as 0 while the blob stays — is never waived,
// and neither is a brand-new row or an owner move.
const attachmentOwnerSame =
  '(SELECT user_id FROM ciphers WHERE id = NEW.cipher_id) IS (SELECT user_id FROM ciphers WHERE id = OLD.cipher_id)';
const attachmentUpdateAllowInvalidSize =
  '(' + attachmentOwnerSame
  + " AND (NEW.size IS OLD.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0"
  + " AND NEW.size <= CASE WHEN typeof(OLD.size) IN ('integer', 'real') AND OLD.size > 0 THEN OLD.size ELSE 0 END)))";
const attachmentInsertAllowInvalidSize =
  'EXISTS (SELECT 1 FROM attachments existing JOIN ciphers existing_cipher ON existing_cipher.id = existing.cipher_id'
  + ' WHERE existing.id = NEW.id'
  + ' AND existing_cipher.user_id IS (SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)'
  + " AND (NEW.size IS existing.size OR (typeof(NEW.size) = 'real' AND NEW.size >= 0"
  + " AND NEW.size <= CASE WHEN typeof(existing.size) IN ('integer', 'real') AND existing.size > 0 THEN existing.size ELSE 0 END)))";
const rawSendSize = (row: string) =>
  '(CASE WHEN ' + row + '.type = 1 AND json_valid(' + row + ".data) THEN json_extract(" + row + ".data, '$.size') END)";
const sendUpdateAllowInvalidSize =
  '(NEW.user_id IS OLD.user_id AND OLD.type = 1'
  + ' AND (' + newSendSize + ' IS ' + rawSendSize('OLD')
  + " OR (typeof(" + newSendSize + ") = 'real' AND " + newSendSize + ' >= 0'
  + ' AND ' + newSendSize + ' <= ' + effectiveSendSize('OLD') + ')))';
const sendInsertAllowInvalidSize =
  'EXISTS (SELECT 1 FROM sends existing WHERE existing.id = NEW.id'
  + ' AND existing.user_id IS NEW.user_id AND existing.type = 1'
  + ' AND (' + newSendSize + ' IS ' + rawSendSize('existing')
  + " OR (typeof(" + newSendSize + ") = 'real' AND " + newSendSize + ' >= 0'
  + ' AND ' + newSendSize + ' <= ' + effectiveSendSize('existing') + ')))';

// deep14640: AFTER-trigger deltas clamp exactly like the
// reconcile below (MAX(0, numeric size, else 0)). A legacy
// negative/text size subtracted raw on delete/update minted
// instance quota (or poisoned the counter to text), while the
// reconcile had counted that row as 0.
const clampedSize = (expr: string) =>
  `MAX(0, CASE WHEN typeof(${expr}) IN ('integer', 'real') THEN ${expr} ELSE 0 END)`;
const newSendBytes = `CASE WHEN NEW.type = 1 AND json_valid(NEW.data) THEN ${clampedSize("json_extract(NEW.data, '$.size')")} ELSE 0 END`;
const oldSendBytes = `CASE WHEN OLD.type = 1 AND json_valid(OLD.data) THEN ${clampedSize("json_extract(OLD.data, '$.size')")} ELSE 0 END`;

// deep49440 G1: derived-counter reconcile statements, shared by the
// schema bootstrap (below) and the daily maintenance sweep, so both
// repair drift with exactly the measure the triggers maintain.
export const INSTANCE_FILE_USAGE_RECONCILE_SQL =
  'INSERT OR REPLACE INTO instance_file_usage(id, bytes, objects) SELECT 1, ' +
  // deep1800: reconcile clamps negative/non-numeric legacy sizes
  // to 0 instead of seeding a negative (quota-minting) counter.
  "(SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(size) IN ('integer', 'real') THEN size ELSE 0 END)), 0) FROM attachments) + (SELECT COALESCE(SUM(MAX(0, CASE WHEN json_valid(data) AND typeof(json_extract(data, '$.size')) IN ('integer', 'real') THEN json_extract(data, '$.size') ELSE 0 END)), 0) FROM sends WHERE type = 1), " +
  '(SELECT COUNT(*) FROM attachments) + (SELECT COUNT(*) FROM sends WHERE type = 1)';

export const STORAGE_QUOTA_TRIGGERS = [
  // Replace (not CREATE IF NOT EXISTS): an existing install must not
  // keep stale quota definitions after limits/logic change. Drops and
  // recreates ride the same schema batch, so no window is unguarded.
  'DROP TRIGGER IF EXISTS quota_attachments_insert',
  'DROP TRIGGER IF EXISTS quota_attachments_update',
  'DROP TRIGGER IF EXISTS quota_sends_insert',
  'DROP TRIGGER IF EXISTS quota_sends_update',
  'DROP TRIGGER IF EXISTS quota_cipher_owner',
  'DROP TRIGGER IF EXISTS instance_users_insert',
  'DROP TRIGGER IF EXISTS instance_files_limit',
  'DROP TRIGGER IF EXISTS instance_attachments_insert',
  'DROP TRIGGER IF EXISTS instance_attachments_delete',
  'DROP TRIGGER IF EXISTS instance_attachments_update',
  'DROP TRIGGER IF EXISTS instance_sends_insert',
  'DROP TRIGGER IF EXISTS instance_sends_delete',
  'DROP TRIGGER IF EXISTS instance_sends_update',
  'CREATE TRIGGER quota_attachments_insert BEFORE INSERT ON attachments BEGIN ' + check('NEW.size', usage('(SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)', 'NEW.id'), attachmentInsertGate, attachmentInsertAllowInvalidSize) + ' END',
  'CREATE TRIGGER quota_attachments_update BEFORE UPDATE ON attachments BEGIN ' + check('NEW.size', usage('(SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)', 'NEW.id'), attachmentUpdateGate, attachmentUpdateAllowInvalidSize) + ' END',
  'CREATE TRIGGER quota_sends_insert BEFORE INSERT ON sends WHEN NEW.type = 1 BEGIN ' + check(newSendSize, usage('NEW.user_id', "''", 'NEW.id'), sendInsertGate, sendInsertAllowInvalidSize) + ' END',
  'CREATE TRIGGER quota_sends_update BEFORE UPDATE ON sends WHEN NEW.type = 1 BEGIN ' + check(newSendSize, usage('NEW.user_id', "''", 'NEW.id'), sendUpdateGate, sendUpdateAllowInvalidSize) + ' END',
  'CREATE TRIGGER quota_cipher_owner BEFORE UPDATE OF user_id ON ciphers WHEN NEW.user_id <> OLD.user_id BEGIN SELECT CASE WHEN ' + usage('NEW.user_id').bytes + " + (SELECT COALESCE(SUM(MAX(0, CASE WHEN typeof(size) IN ('integer', 'real') THEN size ELSE 0 END)), 0) FROM attachments WHERE cipher_id = OLD.id) > " + LIMITS.storage.maxUserFileBytes + ' OR ' + usage('NEW.user_id').objects + ' + (SELECT COUNT(*) FROM attachments WHERE cipher_id = OLD.id) > ' + LIMITS.storage.maxUserFileObjects + " THEN RAISE(ABORT, '" + STORAGE_QUOTA_ERROR + "') END; END",
  // deep55440 J5: existing-id exemption, mirroring the attachment/
  // Send/vault insert gates above. The upsert save path (INSERT ...
  // ON CONFLICT(id) DO UPDATE) fires this BEFORE INSERT trigger for
  // an existing row too; at the account cap every rewrite of an
  // existing user (profile save, restore re-import) aborted as if
  // it were a new account. A plain duplicate-id insert still dies
  // on the PK, so the exemption cannot mint an account past the cap.
  `CREATE TRIGGER instance_users_insert BEFORE INSERT ON users WHEN (SELECT COUNT(*) FROM users) >= ${LIMITS.storage.maxInstanceUsers} AND NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, '${INSTANCE_ACCOUNT_QUOTA_ERROR}'); END`,
  'CREATE TABLE IF NOT EXISTS instance_file_usage (id INTEGER PRIMARY KEY CHECK(id = 1), bytes INTEGER NOT NULL, objects INTEGER NOT NULL)',
  'CREATE TRIGGER instance_files_limit BEFORE UPDATE ON instance_file_usage ' +
    `WHEN (NEW.bytes > OLD.bytes AND NEW.bytes > ${LIMITS.storage.maxInstanceFileBytes}) OR (NEW.objects > OLD.objects AND NEW.objects > ${LIMITS.storage.maxInstanceFileObjects}) ` +
    `BEGIN SELECT RAISE(ABORT, '${INSTANCE_FILE_QUOTA_ERROR}'); END`,
  // AFTER triggers count actual changes, including upserts and cascading deletes.
  // The aggregate changes in the same statement without scanning every user's files.
  `CREATE TRIGGER instance_attachments_insert AFTER INSERT ON attachments BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + ${clampedSize('NEW.size')}), objects = objects + 1; END`,
  `CREATE TRIGGER instance_attachments_delete AFTER DELETE ON attachments BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes - ${clampedSize('OLD.size')}), objects = MAX(0, objects - 1); END`,
  `CREATE TRIGGER instance_attachments_update AFTER UPDATE OF size ON attachments WHEN NEW.size <> OLD.size BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + ${clampedSize('NEW.size')} - ${clampedSize('OLD.size')}); END`,
  `CREATE TRIGGER instance_sends_insert AFTER INSERT ON sends WHEN NEW.type = 1 BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes + ${newSendBytes}), objects = objects + 1; END`,
  `CREATE TRIGGER instance_sends_delete AFTER DELETE ON sends WHEN OLD.type = 1 BEGIN UPDATE instance_file_usage SET bytes = MAX(0, bytes - ${oldSendBytes}), objects = MAX(0, objects - 1); END`,
  'CREATE TRIGGER instance_sends_update AFTER UPDATE OF type, data ON sends ' +
    `WHEN ${newSendBytes} <> ${oldSendBytes} OR NEW.type <> OLD.type BEGIN ` +
    `UPDATE instance_file_usage SET bytes = MAX(0, bytes + ${newSendBytes} - ${oldSendBytes}), objects = MAX(0, objects + (NEW.type = 1) - (OLD.type = 1)); END`,
  // Derived state, never imported from a backup. Preserve over-limit installations and allow cleanup.
  INSTANCE_FILE_USAGE_RECONCILE_SQL,
  // deep55440 J6: narrow repair for insane rate-limit counters.
  // The schema bootstrap only seeds a missing counter row
  // (ON CONFLICT DO NOTHING), so a text/negative/fractional
  // row_count survived every ensure rerun the cold probe forced.
  // Only an insane row is rewritten, from the live table count the
  // counter tracks; a sane (possibly drifted) counter is left to
  // the cron reconciliation, and the COUNT subquery runs only for
  // a row that matches the insanity predicate.
  "UPDATE rate_limit_counters SET row_count = (SELECT COUNT(*) FROM login_attempts_ip WHERE NOT (substr(ip, 1, 2) = '__')) WHERE name = 'login' AND (typeof(row_count) <> 'integer' OR row_count < 0)",
  "UPDATE rate_limit_counters SET row_count = (SELECT COUNT(*) FROM rate_limit_buckets WHERE NOT (substr(bucket_key, 1, 2) = '__') AND NOT (substr(bucket_key, 1, 9) = 'instance:')) WHERE name = 'strict' AND (typeof(row_count) <> 'integer' OR row_count < 0)",
];


// Vault row-data quota: total per user across ciphers/folders/sends/domain
// settings, a single-row cap, and per-table row-count caps (deep360
// #23/#25). length(CAST(x AS BLOB)) counts bytes. Updates that shrink a
// row are always allowed so over-limit legacy vaults can clean up.
//
// The per-user total lives in the derived user_vault_usage counter,
// maintained incrementally by AFTER triggers in the same statement, so
// a bulk import/restore is O(rows) instead of re-summing the whole vault
// per row (O(N^2); 1000 rows took ~24s). The counter is reconciled from
// the real tables every time the schema bootstrap runs (once per schema
// version), which also repairs any drift from a table-swap restore.
// Derived state, never imported from a backup.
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
// Counter column + row cap per table. domain_settings is keyed by
// user_id (one row per user by construction), so it needs no cap.
const vaultRowCountColumn: Record<string, string> = {
  ciphers: 'cipher_rows',
  folders: 'folder_rows',
  sends: 'send_rows',
  domain_settings: 'domain_rows',
};
const vaultRowCap: Record<string, number> = {
  ciphers: LIMITS.storage.maxUserCipherRows,
  folders: LIMITS.storage.maxUserFolderRows,
  sends: LIMITS.storage.maxUserSendRows,
  domain_settings: 1,
};
const usageBytes = (userExpr: string) =>
  `COALESCE((SELECT bytes FROM user_vault_usage WHERE user_id = ${userExpr}), 0)`;
const usageRows = (table: string, userExpr: string) =>
  `COALESCE((SELECT ${vaultRowCountColumn[table]} FROM user_vault_usage WHERE user_id = ${userExpr}), 0)`;

function vaultBeforeTrigger(table: string, event: 'INSERT' | 'UPDATE'): string {
  const rowBytes = vaultRowBytes[table];
  const oldBytes = vaultOldRowBytes[table];
  if (event === 'INSERT') {
    // Upserts (INSERT ... ON CONFLICT DO UPDATE) fire this trigger for
    // an existing row too: exclude that row's current bytes/count so
    // updating at the cap is not double-charged (the AFTER UPDATE
    // trigger then applies only the delta).
    const pk = table === 'domain_settings' ? 'user_id = NEW.user_id' : 'id = NEW.id AND user_id = NEW.user_id';
    const existingBytes = `COALESCE((SELECT ${vaultRowBytes[table].replaceAll('NEW.', '')} FROM ${table} WHERE ${pk}), 0)`;
    const existingRow = `(SELECT COUNT(*) FROM ${table} WHERE ${pk})`;
    // deep25440 E1: non-growth exemption, mirroring the UPDATE
    // trigger's shrink-free rule. The upsert save path fires this
    // INSERT trigger for an existing row; an already over-quota
    // legacy vault (total, row count, or this row over the row cap)
    // must still rewrite that row at the same or smaller size —
    // without the exemption every edit through the upsert path
    // bricked while the plain UPDATE path allowed it. The pk match
    // pins the same owner, so a cross-owner id collision (existing
    // row under someone else) gets no exemption and still dies on
    // the quota check / PK.
    const nonGrowthRewrite = `(${existingRow} = 1 AND ${rowBytes} <= ${existingBytes})`;
    return `CREATE TRIGGER quota_vault_${table}_insert BEFORE INSERT ON ${table} BEGIN SELECT CASE WHEN NOT ${nonGrowthRewrite} AND (${rowBytes} > ${LIMITS.storage.maxVaultRowBytes} OR ${usageBytes('NEW.user_id')} - ${existingBytes} + ${rowBytes} > ${LIMITS.storage.maxUserVaultDataBytes} OR ${usageRows(table, 'NEW.user_id')} + 1 - ${existingRow} > ${vaultRowCap[table]}) THEN RAISE(ABORT, '${VAULT_DATA_QUOTA_ERROR}') END; END`;
  }
  // Same-owner shrink stays free; growth is checked against the counter
  // with this row's old bytes swapped for its new bytes. An owner move
  // is checked against the destination's bytes and row cap even when
  // the row shrinks, so a move cannot smuggle rows past either cap.
  return `CREATE TRIGGER quota_vault_${table}_update BEFORE UPDATE ON ${table} BEGIN SELECT CASE WHEN (NEW.user_id = OLD.user_id AND ${rowBytes} > ${oldBytes} AND (${rowBytes} > ${LIMITS.storage.maxVaultRowBytes} OR ${usageBytes('NEW.user_id')} - ${oldBytes} + ${rowBytes} > ${LIMITS.storage.maxUserVaultDataBytes})) OR (NEW.user_id <> OLD.user_id AND (${rowBytes} > ${LIMITS.storage.maxVaultRowBytes} OR ${usageBytes('NEW.user_id')} + ${rowBytes} > ${LIMITS.storage.maxUserVaultDataBytes} OR ${usageRows(table, 'NEW.user_id')} + 1 > ${vaultRowCap[table]})) THEN RAISE(ABORT, '${VAULT_DATA_QUOTA_ERROR}') END; END`;
}

function usageUpsert(userExpr: string, bytesDelta: string, table: string, rowDelta: number): string {
  const col = vaultRowCountColumn[table];
  // Absent counter (row predates the counter and reconciliation has not
  // run yet): start from zero, never negative, so a delete cannot mint
  // quota. Reconciliation at schema bootstrap repairs the totals.
  return `INSERT INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) VALUES(${userExpr}, MAX(0, ${bytesDelta}), ${table === 'ciphers' ? Math.max(0, rowDelta) : 0}, ${table === 'folders' ? Math.max(0, rowDelta) : 0}, ${table === 'sends' ? Math.max(0, rowDelta) : 0}, ${table === 'domain_settings' ? Math.max(0, rowDelta) : 0}) ON CONFLICT(user_id) DO UPDATE SET bytes = MAX(0, bytes + (${bytesDelta})), ${col} = MAX(0, ${col} + (${rowDelta}))`;
}

function vaultAfterTriggers(table: string): string[] {
  const rowBytes = vaultRowBytes[table];
  const oldBytes = vaultOldRowBytes[table];
  return [
    `CREATE TRIGGER quota_vault_usage_${table}_insert AFTER INSERT ON ${table} BEGIN ${usageUpsert('NEW.user_id', rowBytes, table, 1)}; END`,
    `CREATE TRIGGER quota_vault_usage_${table}_delete AFTER DELETE ON ${table} BEGIN ${usageUpsert('OLD.user_id', `-(${oldBytes})`, table, -1)}; END`,
    // Same-owner: adjust bytes by the delta. Owner move: debit the old
    // owner, credit the new one (bytes and row count).
    `CREATE TRIGGER quota_vault_usage_${table}_update AFTER UPDATE ON ${table} WHEN NEW.user_id <> OLD.user_id OR ${rowBytes} <> ${oldBytes} BEGIN ` +
      `UPDATE user_vault_usage SET bytes = MAX(0, bytes - ${oldBytes}), ${vaultRowCountColumn[table]} = MAX(0, ${vaultRowCountColumn[table]} - 1) WHERE user_id = OLD.user_id AND NEW.user_id <> OLD.user_id; ` +
      `${usageUpsert('NEW.user_id', `CASE WHEN NEW.user_id = OLD.user_id THEN ${rowBytes} - ${oldBytes} ELSE ${rowBytes} END`, table, 0).replace(`${vaultRowCountColumn[table]} + (0)`, `${vaultRowCountColumn[table]} + (CASE WHEN NEW.user_id = OLD.user_id THEN 0 ELSE 1 END)`)}; END`,
  ];
}

const vaultTables = Object.keys(vaultRowBytes);
// deep49440 G1: see INSTANCE_FILE_USAGE_RECONCILE_SQL. REPLACE
// first, delete stale after (deep31440) — clearing first left the
// counter empty if the rebuild then failed.
export const USER_VAULT_USAGE_RECONCILE_SQLS = [
  'INSERT OR REPLACE INTO user_vault_usage(user_id, bytes, cipher_rows, folder_rows, send_rows, domain_rows) ' +
    'SELECT user_id, SUM(bytes), SUM(cipher_rows), SUM(folder_rows), SUM(send_rows), SUM(domain_rows) FROM (' +
    `SELECT user_id, SUM(${B('data')}+${B('name')}+${B('notes')}+${B('key')}) AS bytes, COUNT(*) AS cipher_rows, 0 AS folder_rows, 0 AS send_rows, 0 AS domain_rows FROM ciphers GROUP BY user_id UNION ALL ` +
    `SELECT user_id, SUM(${B('name')}), 0, COUNT(*), 0, 0 FROM folders GROUP BY user_id UNION ALL ` +
    `SELECT user_id, SUM(${B('data')}+${B('name')}+${B('notes')}+${B('key')}), 0, 0, COUNT(*), 0 FROM sends GROUP BY user_id UNION ALL ` +
    `SELECT user_id, SUM(${B('equivalent_domains')}+${B('custom_equivalent_domains')}+${B('excluded_global_equivalent_domains')}), 0, 0, 0, COUNT(*) FROM domain_settings GROUP BY user_id` +
    ') GROUP BY user_id',
  'DELETE FROM user_vault_usage WHERE user_id NOT IN (' +
    'SELECT user_id FROM ciphers UNION SELECT user_id FROM folders ' +
    'UNION SELECT user_id FROM sends UNION SELECT user_id FROM domain_settings)',
] as const;

export const VAULT_DATA_QUOTA_TRIGGERS = [
  'CREATE TABLE IF NOT EXISTS user_vault_usage (user_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0, cipher_rows INTEGER NOT NULL DEFAULT 0, folder_rows INTEGER NOT NULL DEFAULT 0, send_rows INTEGER NOT NULL DEFAULT 0, domain_rows INTEGER NOT NULL DEFAULT 0)',
  // Folder-clear compatibility predicates match the legacy folderId
  // inside cipher JSON; expression indexes keep that from scanning
  // every cipher the user owns on folder delete (deep360 #28).
  // json_valid guard: a legacy/opaque non-JSON data value must not
  // make every cipher insert fail inside the index expression.
  "CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.folderId') END))",
  "CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json_snake ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.folder_id') END))",
  // deep3120: $.FolderId clear predicate (folder delete) gets its
  // own expression index like the other two spellings.
  "CREATE INDEX IF NOT EXISTS idx_ciphers_user_folder_json_pascal ON ciphers(user_id, (CASE WHEN json_valid(data) THEN json_extract(data, '$.FolderId') END))",
  // Replace (not CREATE IF NOT EXISTS) the pre-counter triggers: an
  // existing install must not keep the O(N^2) full-sum definitions.
  ...vaultTables.flatMap(table => [
    `DROP TRIGGER IF EXISTS quota_vault_${table}_insert`,
    `DROP TRIGGER IF EXISTS quota_vault_${table}_update`,
    `DROP TRIGGER IF EXISTS quota_vault_usage_${table}_insert`,
    `DROP TRIGGER IF EXISTS quota_vault_usage_${table}_delete`,
    `DROP TRIGGER IF EXISTS quota_vault_usage_${table}_update`,
  ]),
  ...vaultTables.flatMap(table => [
    vaultBeforeTrigger(table, 'INSERT'),
    vaultBeforeTrigger(table, 'UPDATE'),
    ...vaultAfterTriggers(table),
  ]),
  // Reconcile the derived counter from the real tables. Runs once per
  // schema bootstrap (version-gated in storage.ts), never per request.
  ...USER_VAULT_USAGE_RECONCILE_SQLS,
];

// Byte count of one vault row exactly as the quota triggers measure it:
// UTF-8 bytes of each stored column, NULL counting as empty.
export function vaultDataRowBytes(parts: Array<string | null | undefined>): number {
  const encoder = new TextEncoder();
  return parts.reduce((total, part) => total + encoder.encode(part ?? '').byteLength, 0);
}

// Current per-user vault-data total across every table the triggers
// cover, using the same byte formula, for pre-write quota checks.
export async function getUserVaultDataBytes(db: D1Database, userId: string): Promise<number> {
  // O(1) counter read; fall back to the full sum only when no counter
  // row exists (vault predates the counter and the schema bootstrap
  // has not reconciled yet), so the pre-write check never under-reads.
  try {
    const counter = await db.prepare('SELECT bytes FROM user_vault_usage WHERE user_id = ?')
      .bind(userId).first<{ bytes: number }>();
    if (counter) return Number(counter.bytes ?? 0);
  } catch {
    // Counter table not created yet; use the sum below.
  }
  const row = await db.prepare(
    'SELECT ' +
    "(SELECT COALESCE(SUM(length(CAST(COALESCE(data,'') AS BLOB))+length(CAST(COALESCE(name,'') AS BLOB))+length(CAST(COALESCE(notes,'') AS BLOB))+length(CAST(COALESCE(key,'') AS BLOB))),0) FROM ciphers WHERE user_id=?) + " +
    "(SELECT COALESCE(SUM(length(CAST(COALESCE(name,'') AS BLOB))),0) FROM folders WHERE user_id=?) + " +
    "(SELECT COALESCE(SUM(length(CAST(COALESCE(data,'') AS BLOB))+length(CAST(COALESCE(name,'') AS BLOB))+length(CAST(COALESCE(notes,'') AS BLOB))+length(CAST(COALESCE(key,'') AS BLOB))),0) FROM sends WHERE user_id=?) + " +
    "(SELECT COALESCE(SUM(length(CAST(COALESCE(equivalent_domains,'') AS BLOB))+length(CAST(COALESCE(custom_equivalent_domains,'') AS BLOB))+length(CAST(COALESCE(excluded_global_equivalent_domains,'') AS BLOB))),0) FROM domain_settings WHERE user_id=?) AS total"
  ).bind(userId, userId, userId, userId).first<{ total: number }>();
  return Number(row?.total ?? 0);
}

// True when adding rows of the given byte sizes would trip a vault-data
// quota trigger: any single row over the row cap, or the user total over
// the per-user cap.
export function exceedsVaultDataQuota(existingBytes: number, newRowBytes: number[]): boolean {
  let total = existingBytes;
  for (const rowBytes of newRowBytes) {
    if (rowBytes > LIMITS.storage.maxVaultRowBytes) return true;
    total += rowBytes;
    if (total > LIMITS.storage.maxUserVaultDataBytes) return true;
  }
  return false;
}

// True when adding the given numbers of new rows would trip a
// per-table row-count cap (deep360 #25), for pre-write checks.
export function exceedsVaultRowQuota(
  existing: { ciphers?: number; folders?: number; sends?: number },
  added: { ciphers?: number; folders?: number; sends?: number }
): boolean {
  return (existing.ciphers ?? 0) + (added.ciphers ?? 0) > LIMITS.storage.maxUserCipherRows
    || (existing.folders ?? 0) + (added.folders ?? 0) > LIMITS.storage.maxUserFolderRows
    || (existing.sends ?? 0) + (added.sends ?? 0) > LIMITS.storage.maxUserSendRows;
}

export function validateBackupFileQuota(db: { users?: unknown[]; ciphers: Record<string, any>[]; attachments: Record<string, any>[]; folderRows?: Record<string, any>[]; domainSettingsRows?: Record<string, any>[] }): void {
  if ((db.users?.length ?? 0) > LIMITS.storage.maxInstanceUsers) throw new Error(INSTANCE_ACCOUNT_QUOTA_ERROR);
  if (db.attachments.length > LIMITS.storage.maxInstanceFileObjects) throw new Error(INSTANCE_FILE_QUOTA_ERROR);
  let bytes = 0;
  const vaultTotals = new Map<string, number>();
  const vaultRowTotals = new Map<string, number>();
  for (const cipher of db.ciphers) {
    const rowBytes = ['data','name','notes','key'].reduce((n,k)=>n+new TextEncoder().encode(String(cipher[k] ?? '')).length,0);
    if (rowBytes > LIMITS.storage.maxVaultRowBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
    const owner = String(cipher.user_id ?? '');
    const ownerRows = (vaultRowTotals.get(owner) || 0) + 1;
    if (ownerRows > LIMITS.storage.maxUserCipherRows) throw new Error(VAULT_DATA_QUOTA_ERROR);
    vaultRowTotals.set(owner, ownerRows);
    const total = (vaultTotals.get(owner) || 0) + rowBytes;
    if (total > LIMITS.storage.maxUserVaultDataBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
    vaultTotals.set(owner, total);
  }
  // deep2760: folders/domain_settings share the per-user vault byte
  // budget and their row caps (2000 folders, 1 domain row per user,
  // matching vaultRowCap); restore precheck previously ignored them
  // and only failed mid-restore at the triggers.
  const addVaultRows = (rows: Record<string, any>[] | undefined, fields: string[], rowCap: number) => {
    const counts = new Map<string, number>();
    for (const row of rows || []) {
      const rowBytes = fields.reduce((n, k) => n + new TextEncoder().encode(String(row[k] ?? '')).length, 0);
      if (rowBytes > LIMITS.storage.maxVaultRowBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
      const owner = String(row.user_id ?? '');
      const ownerRows = (counts.get(owner) || 0) + 1;
      if (ownerRows > rowCap) throw new Error(VAULT_DATA_QUOTA_ERROR);
      counts.set(owner, ownerRows);
      const total = (vaultTotals.get(owner) || 0) + rowBytes;
      if (total > LIMITS.storage.maxUserVaultDataBytes) throw new Error(VAULT_DATA_QUOTA_ERROR);
      vaultTotals.set(owner, total);
    }
  };
  addVaultRows(db.folderRows, ['name'], LIMITS.storage.maxUserFolderRows);
  addVaultRows(db.domainSettingsRows, ['equivalent_domains', 'custom_equivalent_domains', 'excluded_global_equivalent_domains'], 1);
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
