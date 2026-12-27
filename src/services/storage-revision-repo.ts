// deep55440 B3/J1: the one revision-date normalization shared by
// /api/sync (revisionStamp) and /api/accounts/revision-date. A
// garbage/epoch/far-future stored revision must not produce a 0 or
// pinned-future stamp (clients then believe themselves current
// forever, or the Web Vault legitimizes a stale snapshot);
// normalize epoch/ISO, else fall back to now so the client
// resyncs. Epoch stamps are seconds or milliseconds, number or
// digit string (the legacy shapes epochDateMs accepts for cipher
// dates); other pure-digit strings are not dates.
export function normalizeRevisionDate(value: unknown): string {
  let epochMs: number | null = null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 1e12 && value < 1e14) epochMs = Math.trunc(value);
    else if (value >= 1e9 && value < 1e11) epochMs = Math.trunc(value) * 1000;
  } else if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d{13}$/.test(trimmed)) epochMs = Number(trimmed);
    else if (/^\d{10}$/.test(trimmed)) epochMs = Number(trimmed) * 1000;
  }
  const parsed = epochMs ?? (typeof value === 'string' && !/^\d+$/.test(value.trim())
    ? Date.parse(value)
    : NaN);
  if (!Number.isFinite(parsed) || parsed <= 0
    || parsed > Date.now() + 5 * 60 * 1000) {
    return new Date().toISOString();
  }
  return new Date(parsed).toISOString();
}

export async function getRevisionDate(db: D1Database, userId: string): Promise<string> {
  const row = await db
    .prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?')
    .bind(userId)
    .first<{ revision_date: string }>();

  if (row?.revision_date) return row.revision_date;

  const date = new Date().toISOString();
  await db
    .prepare(
      'INSERT INTO user_revisions(user_id, revision_date) VALUES(?, ?) ' +
        'ON CONFLICT(user_id) DO NOTHING'
    )
    .bind(userId, date)
    .run();

  // A concurrent first write may have won the insert; report the stored
  // value, not the one this call proposed.
  const stored = await db
    .prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?')
    .bind(userId)
    .first<{ revision_date: string }>();
  return stored?.revision_date ?? date;
}

export function revisionBumpStatement(db: D1Database, userId: string, date: string): D1PreparedStatement {
  return db
    .prepare(
      'INSERT INTO user_revisions(user_id, revision_date) VALUES(?, ?) ' +
        'ON CONFLICT(user_id) DO UPDATE SET revision_date = ' +
        'CASE WHEN user_revisions.revision_date >= excluded.revision_date ' +
        "THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', user_revisions.revision_date, '+0.001 seconds'), excluded.revision_date) " +
        'ELSE excluded.revision_date END ' +
        'RETURNING revision_date'
    )
    .bind(userId, date);
}

export async function updateRevisionDate(db: D1Database, userId: string): Promise<string> {
  const date = new Date().toISOString();
  // Strictly monotonic: clients compare revision dates to decide whether
  // to resync, so a bump must always move forward — even for successive
  // writes inside the same millisecond or after a wall-clock step back.
  // The CASE runs atomically inside the upsert, so concurrent bumps
  // cannot produce equal or regressing values either.
  const row = await revisionBumpStatement(db, userId, date)
    .first<{ revision_date: string }>();
  return row?.revision_date ?? date;
}
