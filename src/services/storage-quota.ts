import { LIMITS } from '../config/limits';

export const STORAGE_QUOTA_ERROR = 'User file storage quota exceeded or invalid file size';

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

export const STORAGE_QUOTA_TRIGGERS = [
  ...['INSERT', 'UPDATE'].map(event => 'CREATE TRIGGER IF NOT EXISTS quota_attachments_' + event.toLowerCase() + ' BEFORE ' + event + ' ON attachments BEGIN ' + check('NEW.size', usage('(SELECT user_id FROM ciphers WHERE id = NEW.cipher_id)', 'NEW.id')) + ' END'),
  ...['INSERT', 'UPDATE'].map(event => 'CREATE TRIGGER IF NOT EXISTS quota_sends_' + event.toLowerCase() + ' BEFORE ' + event + ' ON sends WHEN NEW.type = 1 BEGIN ' + check("json_extract(NEW.data, '$.size')", usage('NEW.user_id', "''", 'NEW.id')) + ' END'),
  'CREATE TRIGGER IF NOT EXISTS quota_cipher_owner BEFORE UPDATE OF user_id ON ciphers WHEN NEW.user_id <> OLD.user_id BEGIN SELECT CASE WHEN ' + usage('NEW.user_id').bytes + ' + (SELECT COALESCE(SUM(size), 0) FROM attachments WHERE cipher_id = OLD.id) > ' + LIMITS.storage.maxUserFileBytes + ' OR ' + usage('NEW.user_id').objects + ' + (SELECT COUNT(*) FROM attachments WHERE cipher_id = OLD.id) > ' + LIMITS.storage.maxUserFileObjects + " THEN RAISE(ABORT, '" + STORAGE_QUOTA_ERROR + "') END; END",
];

export function validateBackupFileQuota(db: { ciphers: Record<string, any>[]; attachments: Record<string, any>[] }): void {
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
    totals.set(owner, total);
  }
}
