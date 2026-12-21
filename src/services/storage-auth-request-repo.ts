// Auth-requests (device approval login) were removed: the RSA key exchange
// they depended on no longer exists in this system. Only cleanup of any
// legacy rows remains; the table itself stays for schema compatibility.
// Wired in StorageService.initializeDatabase: pruned at startup and at
// most hourly after that (fetch and the scheduled sweep both pass
// through it), so legacy rows cannot accumulate forever.
const AUTH_REQUEST_EXPIRATION_MS = 15 * 60 * 1000;

export async function pruneExpiredAuthRequests(db: D1Database, nowMs: number = Date.now()): Promise<number> {
  const cutoff = new Date(nowMs - AUTH_REQUEST_EXPIRATION_MS).toISOString();
  const result = await db.prepare('DELETE FROM auth_requests WHERE creation_date < ?').bind(cutoff).run();
  return Number(result.meta.changes ?? 0);
}
