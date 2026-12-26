import { RateLimitService } from './ratelimit';
import {
  accountPasskeySchemaReady,
  markAccountPasskeySchemaReady,
} from './storage-account-passkey-repo';

// deep49440: primaryConsistentDb lives in this leaf module (ratelimit
// and the passkey repo import nothing from storage) so modules that
// storage itself imports — push-relay, backup-import — and the
// notifications hub can anchor their revocation/quiesce reads to the
// primary without an import cycle through storage.ts. storage.ts
// re-exports it for existing importers.
//
// stalefix: with D1 read replication enabled, an unanchored read may
// be served by a lagging replica. For sync and cipher update that
// manufactures "client copy out of date" right after a resync (the
// sync body, or the update handler's cipher read, trails the row the
// client just synced). Anchor those paths to the primary; without
// replication (or in local/test runtimes without sessions) this is
// the same database as before.
export function primaryConsistentDb(db: D1Database): D1Database {
  const withSession = (db as { withSession?: unknown }).withSession;
  if (typeof withSession !== 'function') return db;
  try {
    const session = (db as D1Database).withSession('first-primary') as unknown as D1Database;
    // speedfix: the session is a fresh handle identity every
    // request, and the schema-ready marks are keyed by handle.
    // Without the carry-over, getSyncBootstrap re-ran
    // ensureAccountPasskeySchema's ~11 serial DDL round trips on
    // every sync (5-12s over remote D1). Same database, same
    // schema: inherit the base handle's marks, invent none.
    if (accountPasskeySchemaReady(db)) markAccountPasskeySchemaReady(session);
    if (RateLimitService.tablesReady(db)) RateLimitService.markTablesReady(session);
    return session;
  } catch {
    return db;
  }
}
