// Auth-requests (device approval login) were removed: the RSA key exchange
// they depended on no longer exists in this system. Only cleanup of any
// legacy rows remains; the table itself stays for schema compatibility.
// Wired in StorageService.initializeDatabase: pruned at startup and at
// most hourly after that (fetch and the scheduled sweep both pass
// through it), so legacy rows cannot accumulate forever.
const AUTH_REQUEST_EXPIRATION_MS = 15 * 60 * 1000;

export async function pruneExpiredAuthRequests(db: D1Database, nowMs: number = Date.now()): Promise<number> {
  const cutoff = new Date(nowMs - AUTH_REQUEST_EXPIRATION_MS).toISOString();
  const result = await db.prepare(
    'DELETE FROM auth_requests WHERE creation_date < ? ' +
    // Non-ISO creation_date never ages out by string compare.
    "OR creation_date NOT GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]*'"
  ).bind(cutoff).run();
  return Number(result.meta.changes ?? 0);
}
