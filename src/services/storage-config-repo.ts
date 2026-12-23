export async function isRegistered(db: D1Database): Promise<boolean> {
  const row = await db.prepare('SELECT value FROM config WHERE key = ?').bind('registered').first<{ value: string }>();
  return row?.value === 'true';
}

export async function getConfigValue(db: D1Database, key: string): Promise<string | null> {
  const row = await db.prepare('SELECT value FROM config WHERE key = ?').bind(key).first<{ value: string }>();
  return typeof row?.value === 'string' ? row.value : null;
}

export async function compareAndSwapConfigValue(
  db: D1Database,
  key: string,
  expected: string | null,
  value: string
): Promise<boolean> {
  const result = expected === null
    ? await db.prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING')
        .bind(key, value).run()
    : await db.prepare('UPDATE config SET value = ? WHERE key = ? AND value = ?')
        .bind(value, key, expected).run();
  return Number(result.meta.changes ?? 0) > 0;
}

export async function setConfigValue(db: D1Database, key: string, value: string): Promise<void> {
  await db
    .prepare('INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .bind(key, value)
    .run();
}
