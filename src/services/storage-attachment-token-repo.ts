type ShouldRunPeriodicCleanup = (lastRunAt: number, intervalMs: number) => boolean;

export async function ensureUsedAttachmentDownloadTokenTable(db: D1Database): Promise<void> {
  await db
    .prepare(
      'CREATE TABLE IF NOT EXISTS used_attachment_download_tokens (' +
        'jti TEXT PRIMARY KEY, ' +
        'expires_at INTEGER NOT NULL' +
        ')'
    )
    .run();
  await db
    .prepare(
      'CREATE INDEX IF NOT EXISTS idx_used_attachment_download_tokens_expires ' +
        'ON used_attachment_download_tokens(expires_at)'
    )
    .run();
}

// deep4080: read-only peek so replaying a spent token is refused
// before the blob is fetched/buffered; the atomic consume below
// remains the authority under concurrency.
export async function isAttachmentDownloadTokenUsed(
  db: D1Database,
  jti: string
): Promise<boolean> {
  const row = await db
    .prepare('SELECT jti FROM used_attachment_download_tokens WHERE jti = ?')
    .bind(jti)
    .first<{ jti: string }>();
  return !!row;
}

export async function consumeAttachmentDownloadToken(
  db: D1Database,
  shouldRunPeriodicCleanup: ShouldRunPeriodicCleanup,
  lastCleanupAt: number,
  cleanupIntervalMs: number,
  jti: string,
  expUnixSeconds: number
): Promise<{ consumed: boolean; cleanedUpAt: number | null }> {
  const nowMs = Date.now();
  let cleanedUpAt: number | null = null;

  if (shouldRunPeriodicCleanup(lastCleanupAt, cleanupIntervalMs)) {
    await db
      .prepare('DELETE FROM used_attachment_download_tokens WHERE expires_at < ?')
      .bind(nowMs)
      .run();
    cleanedUpAt = nowMs;
  }

  const expiresAtMs = expUnixSeconds * 1000;
  const result = await db
    .prepare(
      'INSERT INTO used_attachment_download_tokens(jti, expires_at) VALUES(?, ?) ' +
        'ON CONFLICT(jti) DO NOTHING'
    )
    .bind(jti, expiresAtMs)
    .run();

  return {
    consumed: (result.meta.changes ?? 0) > 0,
    cleanedUpAt,
  };
}
