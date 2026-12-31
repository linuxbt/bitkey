import type { Env } from '../types';
import type { BackupDestinationRecord } from '../services/backup-config';
import {
  requireBackupDestination,
  isBackupDueNow,
  loadBackupSettings,
} from '../services/backup-config';
import {
  BackupRunInvalidatedError,
  createRemoteBackupTransferSession,
  downloadRemoteBackupFile,
  pruneOrphanedRemoteAttachmentBlobsChunk,
  BACKUP_DOWNLOAD_MAX_BYTES,
  ensureRemoteRestoreCandidate,
  type OrphanedAttachmentBlobScanCursor,
} from '../services/backup-uploader';
import { getBlobObject } from '../services/blob-store';
import { StorageService } from '../services/storage';
import { notifyUserBackupProgress, notifyUserBackupRestoreProgress } from './notifications-hub';
import {
  assertBackupRunStillValid,
  backupDestinationIdentity,
  executeConfiguredBackup,
  importAndAuditLocalExternalBackupFile,
  importAndAuditRemoteBackupFile,
  runImportAndAudit,
  verifyRemoteBackupArchiveSignatureCore,
  type BackupRunFencing,
  type RemoteAttachmentSyncItem,
} from '../handlers/backup';
import { MAX_BACKUP_ARCHIVE_BYTES, isSafeBackupAttachmentBlobName, verifyBackupArchiveFileNameChecksum } from '../services/backup-archive';
import { zipSync } from 'fflate';
import {
  resetBackupSignerKey,
  signBackupArchiveDual,
  signRemoteAttachmentIndex,
  verifyPlaintextSignatureFromHashes,
  verifyRemoteAttachmentIndexSignature,
} from '../services/backup-v4';
import { base64UrlToBytes } from '../crypto/backup-v4/base64';
import { sha256 } from '@noble/hashes/sha2.js';

const BACKUP_JOB_STATE_KEY = 'backup.job.state.v1';
const BACKUP_JOB_LEASE_MS = 10 * 60 * 1000;
const BACKUP_JOB_HEARTBEAT_MS = 30 * 1000;
/** Scheduled backups run a single due-snapshot pass per invocation
 * (deep360 #10), then yield the job lease to manual work. */
export const SCHEDULED_BACKUP_PASSES_PER_INVOCATION = 1;

interface BackupJobState {
  token: string;
  reason: string;
  acquiredAt: string;
  touchedAt: string;
  expiresAtMs: number;
}

interface RemoteAttachmentChunkRequest {
  destination: BackupDestinationRecord;
  attachments: RemoteAttachmentSyncItem[];
  fencing?: BackupRunFencing;
}

interface RemoteAttachmentDownloadRequest {
  destination: BackupDestinationRecord;
  blobName?: string | null;
  /** Per-blob byte cap from the signed manifest (deep2040). */
  maxBytes?: number | null;
}

interface RemoteAttachmentBatchDownloadRequest {
  destination: BackupDestinationRecord;
  blobNames?: string[] | null;
  /** Per-blob byte cap from the signed db.json; larger stored blobs are skipped. */
  maxBlobBytes?: number | null;
}

interface ConfiguredBackupRunRequest {
  actorUserId?: string | null;
  auditMetadata?: Record<string, unknown> | null;
  destinationId?: string | null;
  targetDeviceIdentifier?: string | null;
  trigger?: 'manual' | 'scheduled';
}

interface RemoteBackupRestoreRequest {
  actorUserId?: string | null;
  allowChecksumMismatch?: boolean;
  auditMetadata?: Record<string, unknown> | null;
  destinationId?: string | null;
  path?: string | null;
  replaceExisting?: boolean;
  targetDeviceIdentifier?: string | null;
}

function badRequest(message: string, status: number = 400): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

// Incremental hashing (deep600 #4): external blobs can be 100 MiB.
// Hash in 1 MiB slices / stream chunks instead of handing whole
// buffers to crypto.subtle, and never hold the local, uploaded, and
// read-back copies at the same time (peak was ~300 MiB).
function sha256HexOfBytes(bytes: Uint8Array): string {
  const hash = sha256.create();
  for (let offset = 0; offset < bytes.byteLength; offset += 1024 * 1024) {
    hash.update(bytes.subarray(offset, offset + 1024 * 1024));
  }
  return Array.from(hash.digest(), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function sha256HexOfStream(
  body: ReadableStream | null, expectedBytes: number
): Promise<string | null> {
  if (!body) return expectedBytes === 0 ? sha256HexOfBytes(new Uint8Array()) : null;
  const hash = sha256.create();
  const reader = body.getReader();
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > expectedBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    hash.update(value);
  }
  if (total !== expectedBytes) return null;
  return Array.from(hash.digest(), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Collect a blob body with the declared size as a hard cap
 * (deep13440): the upload re-read used to buffer via
 * Response.arrayBuffer() and check the length afterwards, so a blob
 * swapped for a far larger object between the hash pass and this
 * read was held whole before the mismatch was noticed. Returns null
 * on any size mismatch; the stream is cancelled past the cap.
 */
async function readBlobBytesWithLimit(
  body: ReadableStream | null, expectedBytes: number
): Promise<Uint8Array | null> {
  if (!body) return expectedBytes === 0 ? new Uint8Array() : null;
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > expectedBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  if (total !== expectedBytes) return null;
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

/** Download-and-hash in its own scope so the buffer is released on return. */
async function remoteBlobHashMatches(
  session: ReturnType<typeof createRemoteBackupTransferSession>,
  path: string, sizeBytes: number, expectedSha256: string
): Promise<boolean> {
  const remote = await session.download(path, sizeBytes).catch(() => null);
  return !!remote && remote.bytes.byteLength === sizeBytes
    && sha256HexOfBytes(remote.bytes) === expectedSha256;
}

export class BackupTransferRunner {
  private lastHeartbeatAt = 0;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private heartbeatToken: string | null = null;
  private leaseLostError: Error | null = null;
  private touchInFlight: { token: string; promise: Promise<void> } | null = null;

  constructor(
    private readonly state: DurableObjectState,
    private readonly env: Env
  ) {
  }

  private async acquireJob(reason: string): Promise<string | null> {
    // deep2520: read-check-write inside one storage transaction.
    // Separate get/put let two concurrent acquires both see an
    // expired/absent lease and both write, each believing it held
    // the job while the other's token sat in storage.
    const token = await this.state.storage.transaction(async (txn) => {
      const nowMs = Date.now();
      const current = await txn.get<BackupJobState>(BACKUP_JOB_STATE_KEY);
      if (current?.expiresAtMs && current.expiresAtMs > nowMs) {
        return null;
      }
      const nextToken = crypto.randomUUID();
      const nowIso = new Date(nowMs).toISOString();
      await txn.put<BackupJobState>(BACKUP_JOB_STATE_KEY, {
        token: nextToken,
        reason,
        acquiredAt: nowIso,
        touchedAt: nowIso,
        expiresAtMs: nowMs + BACKUP_JOB_LEASE_MS,
      });
      return nextToken;
    });
    if (token) this.lastHeartbeatAt = 0;
    return token;
  }

  /**
   * Renew the job lease. Losing the lease (another run took over after
   * expiry) is fatal and must abort the run: silently continuing meant
   * two runs uploading/pruning the same destination concurrently. The
   * previous implementation returned quietly on token mismatch, so a
   * long run whose lease lapsed never noticed.
   */
  // deep1800: concurrent touches (interval heartbeat vs keepAlive
  // checkpoints) share one in-flight renewal, and releaseJob awaits
  // it before deleting the lease row — otherwise a renewal that read
  // the row before release could put it back after the delete,
  // resurrecting a lease that blocks the next run until expiry.
  private touchJob(token: string, force = false): Promise<void> {
    // deep2280: never let a stale holder borrow another run's renewal.
    if (this.touchInFlight) {
      if (this.touchInFlight.token === token) return this.touchInFlight.promise;
      return this.touchInFlight.promise.catch(() => undefined).then(() => this.touchJob(token, force));
    }
    const pending = this.touchJobInner(token, force);
    this.touchInFlight = { token, promise: pending };
    // deep2520: clear via a direct reaction, not catch().finally()
    // (two microtask hops): a caller awaiting the renewal resumed
    // first and a follow-up touchJob in the same tick was handed
    // the already-settled promise, silently skipping revalidation.
    const clearInFlight = () => {
      if (this.touchInFlight?.promise === pending) this.touchInFlight = null;
    };
    void pending.then(clearInFlight, clearInFlight);
    return pending;
  }

  private async touchJobInner(token: string, force = false): Promise<void> {
    if (this.leaseLostError && this.heartbeatToken === token) {
      throw this.leaseLostError;
    }
    const nowMs = Date.now();
    if (!force && this.heartbeatToken === token && nowMs - this.lastHeartbeatAt < BACKUP_JOB_HEARTBEAT_MS) return;
    // deep2760: lastHeartbeatAt updates only after a renewed outcome
    // below; stamping it before the transaction let a failed renewal
    // throttle (skip) the next checkpoint's revalidation.

    // deep2520: validate-and-renew atomically; a takeover landing
    // between the get and the put was overwritten by the stale
    // holder's renewal, resurrecting its lease over the new run's.
    const outcome = await this.state.storage.transaction(async (txn) => {
      const current = await txn.get<BackupJobState>(BACKUP_JOB_STATE_KEY);
      if (current?.token !== token) return 'lost' as const;
      if (current.expiresAtMs <= nowMs) return 'expired' as const;
      await txn.put<BackupJobState>(BACKUP_JOB_STATE_KEY, {
        ...current,
        touchedAt: new Date(nowMs).toISOString(),
        expiresAtMs: nowMs + BACKUP_JOB_LEASE_MS,
      });
      return 'renewed' as const;
    });
    if (outcome !== 'renewed') {
      const error = new Error(outcome === 'lost'
        ? 'Backup job lease was lost to another run; aborting this run before further upload or pruning'
        // Expired but unclaimed: another run may already be starting,
        // so extending now would race it. An expired lease is lost.
        : 'Backup job lease expired; aborting this run before further upload or pruning');
      if (this.heartbeatToken === token) this.leaseLostError = error;
      throw error;
    }
    this.lastHeartbeatAt = nowMs;
  }

  /**
   * Interval heartbeat for the whole job: loop-level touchJob calls only
   * run between items, so a single upload/download/restore step longer
   * than the lease window used to let the lease lapse mid-flight. The
   * interval keeps renewing during long awaits; if renewal discovers
   * the lease is gone, the error is recorded and the next touchJob (the
   * keepAlive hook the backup/restore paths call between phases, in
   * particular before upload and before pruning) throws it.
   */
  private startJobHeartbeat(token: string): void {
    this.stopJobHeartbeat();
    this.heartbeatToken = token;
    this.leaseLostError = null;
    this.lastHeartbeatAt = 0;
    this.heartbeatTimer = setInterval(() => {
      void this.touchJob(token, true).catch(() => {
        // Recorded in leaseLostError by touchJob; surfaced at the next
        // keepAlive checkpoint instead of crashing the interval.
      });
    }, BACKUP_JOB_HEARTBEAT_MS);
  }

  private stopJobHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    this.heartbeatToken = null;
    this.leaseLostError = null;
  }

  private async releaseJob(token: string): Promise<void> {
    if (this.heartbeatToken === token) this.stopJobHeartbeat();
    // Let an in-flight renewal settle before deleting (see touchJob).
    if (this.touchInFlight) await this.touchInFlight.promise.catch(() => undefined);
    // deep2520: check-and-delete atomically, so a takeover between
    // the get and the delete cannot have its fresh lease deleted.
    await this.state.storage.transaction(async (txn) => {
      const current = await txn.get<BackupJobState>(BACKUP_JOB_STATE_KEY);
      if (current?.token === token) {
        await txn.delete(BACKUP_JOB_STATE_KEY);
      }
    });
  }

  private async runConfiguredBackup(request: Request): Promise<Response> {
    let body: ConfiguredBackupRunRequest;
    try {
      body = await request.json<ConfiguredBackupRunRequest>();
    } catch {
      return badRequest('Backup run payload is invalid');
    }

    const trigger = body.trigger === 'scheduled' ? 'scheduled' : 'manual';
    const actorUserId = String(body.actorUserId || '').trim() || null;
    if (trigger === 'manual' && !actorUserId) {
      return badRequest('Manual backup run requires an actor');
    }
    // deep1800: re-verify the actor at the DO boundary, not only in
    // the HTTP handler that forwarded the request.
    if (trigger === 'manual' && actorUserId) {
      const actor = await new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY).getUserById(actorUserId);
      if (!actor || actor.role !== 'admin' || actor.status !== 'active') return badRequest('Forbidden', 403);
    }

    const token = await this.acquireJob(`${trigger}:${actorUserId || 'system'}`);
    if (!token) {
      return badRequest('Another backup run is already in progress', 409);
    }
    this.startJobHeartbeat(token);

    try {
      await this.touchJob(token);
      const storage = new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY);
      const progress = actorUserId
        ? async (event: {
          operation: 'backup-remote-run';
          step: string;
          fileName: string;
          stageTitle: string;
          stageDetail: string;
          done?: boolean;
          ok?: boolean;
          error?: string | null;
        }) => {
          await notifyUserBackupProgress(
            this.env,
            actorUserId,
            event,
            String(body.targetDeviceIdentifier || '').trim() || null
          );
        }
        : null;

      // deep5760: snapshot settings pre-run; a post-success reload
      // failure must not turn a committed backup into a 500.
      const settingsSnapshot = await loadBackupSettings(storage, this.env, 'UTC').catch(() => null);
      const result = await executeConfiguredBackup(
        this.env,
        storage,
        actorUserId,
        trigger,
        body.destinationId || null,
        () => this.touchJob(token),
        progress,
        body.auditMetadata || null
      );
      const settings = await loadBackupSettings(storage, this.env, 'UTC').catch(() => settingsSnapshot);

      return new Response(JSON.stringify({
        object: 'backup-runner-result',
        result,
        settings,
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    } catch (error) {
      return badRequest(error instanceof Error ? error.message : 'Backup run failed', 500);
    } finally {
      await this.releaseJob(token);
    }
  }

  private async runScheduledBackups(scheduledTimeMs?: number | null): Promise<Response> {
    const token = await this.acquireJob('scheduled');
    if (!token) {
      return badRequest('Another backup run is already in progress', 409);
    }
    this.startJobHeartbeat(token);

    let completed = 0;
    let skipped = 0;
    const failures: Array<{ destinationId: string; error: string }> = [];
    try {
      await this.touchJob(token);
      const storage = new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY);
      const settings = await loadBackupSettings(storage, this.env, 'UTC');
      // One pass per invocation (deep360 #10): the old rescan loop
      // chased slots that became due while it ran, holding the job
      // lease indefinitely and starving manual backups/restores. Due
      // destinations are snapshotted once; anything becoming due
      // during the pass (including a failed destination's next slot)
      // waits for the next cron tick, which also yields the lease to
      // manual work in between.
      // deep3000: judge the slot by the cron scheduledTime when the
      // caller supplied one (a delayed chain must not consume a
      // later slot than the tick that fired).
      const now = scheduledTimeMs && Number.isFinite(scheduledTimeMs)
        ? new Date(scheduledTimeMs) : new Date();
      const dueDestinations = settings.destinations.filter(
        (destination) => isBackupDueNow(destination, now));
      for (const destination of dueDestinations) {
        await this.touchJob(token);
        try {
          const result = await executeConfiguredBackup(
            this.env,
            storage,
            null,
            'scheduled',
            destination.id,
            () => this.touchJob(token)
          );
          // deep2880: disabled/deleted since the due snapshot —
          // skipped without an attempt, not a completion or failure.
          if (result.skipped) skipped += 1;
          else completed += 1;
        } catch (error) {
          failures.push({
            destinationId: destination.id,
            error: error instanceof Error ? error.message : 'Scheduled backup failed',
          });
        }
      }

      return new Response(JSON.stringify({
        ok: true,
        completed,
        skipped,
        failed: failures.length,
        failures,
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    } catch (error) {
      return badRequest(error instanceof Error ? error.message : 'Scheduled backup failed', 500);
    } finally {
      await this.releaseJob(token);
    }
  }

  private async restoreRemoteBackup(request: Request): Promise<Response> {
    let body: RemoteBackupRestoreRequest;
    try {
      body = await request.json<RemoteBackupRestoreRequest>();
    } catch {
      return badRequest('Remote restore payload is invalid');
    }

    const actorUserId = String(body.actorUserId || '').trim() || null;
    if (!actorUserId) {
      return badRequest('Remote restore requires an actor');
    }
    // deep1800: same DO-boundary actor re-verification as manual backup.
    {
      const actor = await new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY).getUserById(actorUserId);
      if (!actor || actor.role !== 'admin' || actor.status !== 'active') return badRequest('Forbidden', 403);
    }

    const token = await this.acquireJob(`restore:${actorUserId}`);
    if (!token) {
      return badRequest('Another backup or restore run is already in progress', 409);
    }
    this.startJobHeartbeat(token);

    try {
      await this.touchJob(token);
      const storage = new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY);
      const settings = await loadBackupSettings(storage, this.env, 'UTC');
      const destination = requireBackupDestination(settings, body.destinationId || null);
      const path = ensureRemoteRestoreCandidate(String(body.path || ''));
      const restoreFileNameFromPath = path.split('/').pop() || path;
      const targetDeviceIdentifier = String(body.targetDeviceIdentifier || '').trim() || null;
      const replaceExisting = !!body.replaceExisting;

      await notifyUserBackupRestoreProgress(
        this.env,
        actorUserId,
        {
          operation: 'backup-restore',
          source: 'remote',
          step: 'remote_fetch_archive',
          fileName: restoreFileNameFromPath,
          stageTitle: 'txt_backup_restore_progress_remote_fetch_title',
          stageDetail: 'txt_backup_restore_progress_remote_fetch_detail',
          replaceExisting,
        },
        targetDeviceIdentifier
      );

      // deep13440: restore only ever accepts archives up to the
      // 64 MiB restore cap; do not buffer a larger remote object
      // (up to the generic download cap) just to reject it later.
      const remoteFile = await downloadRemoteBackupFile(
        destination, path, this.env.BACKUP_ALLOWED_HOSTS, MAX_BACKUP_ARCHIVE_BYTES);
      const checksumOk = await verifyBackupArchiveFileNameChecksum(remoteFile.bytes, remoteFile.fileName || path);
      if (!checksumOk && !body.allowChecksumMismatch) {
        return badRequest('Remote backup file checksum does not match its filename');
      }

      const result = await importAndAuditRemoteBackupFile(
        this.env,
        storage,
        actorUserId,
        remoteFile,
        destination,
        path,
        replaceExisting,
        !checksumOk,
        body.auditMetadata || null,
        targetDeviceIdentifier,
        () => this.touchJob(token)
      );

      return new Response(JSON.stringify(result.result), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    } catch (error) {
      return badRequest(error instanceof Error ? error.message : 'Remote backup restore failed', 500);
    } finally {
      await this.releaseJob(token);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST') {
      return badRequest('Not found', 404);
    }

    // Dual-signature delegation (slh-dual): ordinary-Worker callers
    // hand the hashes/payload to sign or verify here so SLH-DSA
    // signing (~250ms CPU) and dual verification never run under
    // the free-plan 10ms Worker CPU budget. Private keys never
    // leave this DO; only hashes in, signatures/verdicts out.
    if (url.pathname === '/internal/sign-backup-archive') {
      const body = await request.json().catch(() => null) as {
        keyId?: unknown; exportedAt?: unknown; dbJsonHash?: unknown;
        archiveManifestHash?: unknown; attachmentsHash?: unknown;
      } | null;
      const hex64 = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{64}$/i.test(v);
      if (!body || !hex64(body.keyId) || !hex64(body.dbJsonHash)
          || !hex64(body.archiveManifestHash) || !hex64(body.attachmentsHash)
          || typeof body.exportedAt !== 'string'
          || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(body.exportedAt)) {
        return badRequest('Backup signing payload is invalid');
      }
      try {
        const result = await signBackupArchiveDual(this.env, {
          keyId: body.keyId as string,
          exportedAt: body.exportedAt,
          dbJsonHash: body.dbJsonHash as string,
          archiveManifestHash: body.archiveManifestHash as string,
          attachmentsHash: body.attachmentsHash as string,
        });
        return Response.json(result);
      } catch (error) {
        return badRequest(error instanceof Error ? error.message : 'Backup signing failed', 409);
      }
    }

    if (url.pathname === '/internal/sign-remote-attachment-index') {
      const body = await request.json().catch(() => null) as { canonicalPayload?: unknown } | null;
      if (!body || typeof body.canonicalPayload !== 'string') {
        return badRequest('Index signing payload is invalid');
      }
      try {
        return Response.json(await signRemoteAttachmentIndex(this.env, body.canonicalPayload));
      } catch (error) {
        return badRequest(error instanceof Error ? error.message : 'Index signing failed', 409);
      }
    }

    if (url.pathname === '/internal/verify-remote-attachment-index') {
      const body = await request.json().catch(() => null) as {
        canonicalPayload?: unknown; signature?: unknown;
      } | null;
      if (!body || typeof body.canonicalPayload !== 'string') {
        return badRequest('Index verification payload is invalid');
      }
      const verified = await verifyRemoteAttachmentIndexSignature(
        this.env, body.canonicalPayload,
        body.signature as Parameters<typeof verifyRemoteAttachmentIndexSignature>[2]
      ).catch(() => false);
      return Response.json({ verified });
    }

    if (url.pathname === '/internal/verify-plaintext-restore-signature') {
      const body = await request.json().catch(() => null) as {
        signature?: unknown; manifestBase64Url?: unknown; dbJsonHash?: unknown;
        attachmentEntries?: unknown; attachmentSizes?: unknown;
      } | null;
      if (!body || !body.signature || typeof body.signature !== 'object'
          || typeof body.manifestBase64Url !== 'string'
          || typeof body.dbJsonHash !== 'string'
          || !Array.isArray(body.attachmentEntries)
          || !body.attachmentSizes || typeof body.attachmentSizes !== 'object') {
        return badRequest('Signature verification payload is invalid');
      }
      try {
        const warning = await verifyPlaintextSignatureFromHashes(this.env, {
          signature: body.signature as Parameters<typeof verifyPlaintextSignatureFromHashes>[1]['signature'],
          manifestBytes: base64UrlToBytes(body.manifestBase64Url),
          dbJsonHash: body.dbJsonHash,
          attachmentEntries: body.attachmentEntries as Array<{ name: string; sha256Hex: string }>,
          attachmentSizes: body.attachmentSizes as Record<string, number>,
        });
        return Response.json({ verified: true, warning });
      } catch (error) {
        return Response.json({
          verified: false,
          error: error instanceof Error ? error.message : 'Backup signature verification failed',
        });
      }
    }

    if (url.pathname === '/internal/precheck-backup-archive-signature') {
      // Whole-archive signature precheck, delegated from the
      // ordinary Worker (free-plan CPU budget) to a dedicated
      // instance: no job lease is taken, so a long backup/restore
      // holding the runner lease never blocks inspection/restore
      // prechecks, and the core verifies inline here instead of
      // delegating back to a stub. Oversize bodies are refused
      // from Content-Length before the body is read, and again on
      // the actual bytes (a lying/absent header cannot smuggle a
      // larger archive into memory).
      const declaredLength = Number(request.headers.get('Content-Length'));
      if (Number.isFinite(declaredLength) && declaredLength > MAX_BACKUP_ARCHIVE_BYTES) {
        return badRequest('Backup archive is too large', 413);
      }
      const bytes = new Uint8Array(await request.arrayBuffer());
      if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) {
        return badRequest('Backup archive is too large', 413);
      }
      const result = await verifyRemoteBackupArchiveSignatureCore(this.env, bytes);
      return Response.json(result);
    }

    if (url.pathname === '/internal/prune-orphan-attachment-blobs-chunk') {
      // One bounded orphan-blob scan chunk (see
      // pruneOrphanedRemoteAttachmentBlobsChunk for the request
      // budget), delegated to a dedicated instance so each chunk
      // gets its own subrequest budget. Like the upload chunk,
      // this DO does not hold the backup job lease, so it
      // revalidates the run fencing itself — destination identity
      // must match both the handed snapshot and current settings,
      // the recovery key/signer must still be the archive's, no
      // restore may be running — before the chunk and again
      // before each directory's deletes. An invalidation is
      // flagged as such so the caller rethrows it instead of
      // folding it into a prune warning.
      let body: {
        destination?: BackupDestinationRecord;
        referencedBlobNames?: unknown;
        cursor?: OrphanedAttachmentBlobScanCursor | null;
        fencing?: BackupRunFencing;
      };
      try {
        body = await request.json();
      } catch {
        return badRequest('Orphan blob prune chunk payload is invalid');
      }
      if (!body?.destination || !body.fencing
        || !Array.isArray(body.referencedBlobNames)
        || !body.referencedBlobNames.every((name) => typeof name === 'string')
        || !(body.cursor === null || body.cursor === undefined
          || (typeof body.cursor === 'object'
            && Number.isSafeInteger(body.cursor.dirIndex)
            && body.cursor.dirIndex >= 0
            && (body.cursor.afterEntry === null
              || typeof body.cursor.afterEntry === 'string')))) {
        return badRequest('Orphan blob prune chunk payload is invalid');
      }
      const fencing = body.fencing;
      if (fencing.destinationId !== body.destination.id
        || fencing.destinationIdentity !== backupDestinationIdentity(body.destination)) {
        return Response.json({
          error: 'Orphan blob prune chunk fencing does not match the destination',
          invalidated: true,
        }, { status: 409 });
      }
      const storage = new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY);
      try {
        await assertBackupRunStillValid(
          this.env, storage, fencing, 'retention pruning delete');
        const result = await pruneOrphanedRemoteAttachmentBlobsChunk(
          body.destination,
          this.env.BACKUP_ALLOWED_HOSTS,
          body.referencedBlobNames as string[],
          body.cursor ?? null,
          undefined,
          {
            assertStillValid: async () => {
              await assertBackupRunStillValid(
                this.env, storage, fencing, 'retention pruning delete');
            },
          });
        return Response.json(result);
      } catch (error) {
        if (error instanceof BackupRunInvalidatedError) {
          return Response.json(
            { error: error.message, invalidated: true }, { status: 409 });
        }
        return badRequest(
          error instanceof Error ? error.message : 'Remote attachment blob cleanup failed',
          500);
      }
    }

    if (url.pathname === '/internal/reset-backup-signer') {
      // Signer reset generates both legs (SLH keygen alone can
      // exceed the free-plan 10ms Worker CPU budget), so the
      // keygen runs here; the handler already did admin + step-up
      // verification, and the actor is re-checked here.
      const body = await request.json().catch(() => null) as {
        actorId?: unknown; pinPreviousSigner?: unknown;
      } | null;
      const actorId = typeof body?.actorId === 'string' ? body.actorId : '';
      const actor = actorId
        ? await new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY).getUserById(actorId)
        : null;
      if (!actor || actor.role !== 'admin' || actor.status !== 'active') {
        return badRequest('Forbidden', 403);
      }
      try {
        const result = await resetBackupSignerKey(this.env, actorId, {
          pinPreviousSigner: body?.pinPreviousSigner === true,
        });
        return Response.json(result);
      } catch (error) {
        return badRequest(
          error instanceof Error ? error.message : 'Backup signer key reset failed', 409);
      }
    }

    if (url.pathname === '/internal/run-configured-backup') {
      return this.runConfiguredBackup(request);
    }

    if (url.pathname === '/internal/run-scheduled-backups') {
      const body = await request.json().catch(() => null) as { scheduledTimeMs?: unknown } | null;
      return this.runScheduledBackups(
        typeof body?.scheduledTimeMs === 'number' ? body.scheduledTimeMs : null);
    }

    if (url.pathname === '/internal/restore-remote-backup') {
      return this.restoreRemoteBackup(request);
    }

    if (url.pathname === '/internal/restore-local-backup') {
      const actorId = request.headers.get('X-Backup-Actor') || '';
      const actor = await new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY).getUserById(actorId);
      if (!actor || actor.role !== 'admin' || actor.status !== 'active') return badRequest('Forbidden', 403);
      const token = await this.acquireJob(`restore-local:${actorId}`);
      if (!token) return badRequest('Another backup or restore run is already in progress', 409);
      this.startJobHeartbeat(token);
      try {
        const bytes = new Uint8Array(await request.arrayBuffer());
        if (bytes.byteLength > MAX_BACKUP_ARCHIVE_BYTES) return badRequest('Backup archive is too large', 413);
        // Encrypted V4 archives must be decrypted locally with the recovery CLI.
        // The recovery private key and passphrase never enter the Worker, so this
        // branch only accepts a plaintext restore archive.
        const externalDestinationId = decodeURIComponent(
          request.headers.get('X-Backup-External-Destination') || '');
        const result = externalDestinationId
          ? await importAndAuditLocalExternalBackupFile(
            this.env, request, actor, bytes,
            decodeURIComponent(request.headers.get('X-Backup-File') || 'bitkey_backup.zip'),
            request.headers.get('X-Backup-Replace') === '1',
            externalDestinationId,
            {
              trigger: 'local-external', bytes: bytes.byteLength,
              checksumMismatchAccepted: request.headers.get('X-Backup-Checksum-Mismatch') === '1',
            }, () => this.touchJob(token))
          : await runImportAndAudit(this.env, request, actor, bytes,
    decodeURIComponent(request.headers.get('X-Backup-File') || 'bitkey_backup.zip'),
          request.headers.get('X-Backup-Replace') === '1', {
            trigger: 'local', bytes: bytes.byteLength,
            checksumMismatchAccepted: request.headers.get('X-Backup-Checksum-Mismatch') === '1',
          }, () => this.touchJob(token));
        return Response.json(result.result);
      } catch (error) {
        return badRequest(error instanceof Error ? error.message : 'Backup import failed', 400);
      } finally {
        await this.releaseJob(token);
      }
    }

    if (url.pathname === '/internal/download-remote-attachment') {
      let body: RemoteAttachmentDownloadRequest;
      try {
        body = await request.json<RemoteAttachmentDownloadRequest>();
      } catch {
        return badRequest('Remote attachment download payload is invalid');
      }
      const blobName = String(body?.blobName || '').trim();
      if (!body?.destination || !isSafeBackupAttachmentBlobName(blobName)) {
        return badRequest('Remote attachment download payload is invalid');
      }
      const maxBytes = Number(body?.maxBytes);
      // deep13440: a known 0-byte blob keeps its 0 cap; only an
      // absent/invalid cap (legacy caller) falls back to the generic
      // download cap. Number(null) is 0, so null counts as absent.
      const cap = body?.maxBytes !== undefined && body?.maxBytes !== null
        && Number.isFinite(maxBytes) && maxBytes >= 0 ? maxBytes : BACKUP_DOWNLOAD_MAX_BYTES;
      // deep5760: only a real 404 is a missing blob; transient
      // failures must not be cached as absent (restore then deleted
      // the row and swapped anyway). Same rule as the batch path.
      let file: Awaited<ReturnType<typeof downloadRemoteBackupFile>>;
      try {
        file = await downloadRemoteBackupFile(body.destination, `attachments/${blobName}`, this.env.BACKUP_ALLOWED_HOSTS, cap);
      } catch (error) {
        if (error instanceof Error && /download failed: 404$/.test(error.message)) {
          return badRequest('Remote attachment not found', 404);
        }
        return badRequest('Remote attachment download failed', 502);
      }
      return new Response(file.bytes, {
        status: 200,
        headers: {
          'Content-Type': file.contentType || 'application/octet-stream',
          'Cache-Control': 'no-store',
        },
      });
    }

    if (url.pathname === '/internal/download-remote-attachment-batch') {
      let body: RemoteAttachmentBatchDownloadRequest;
      try {
        body = await request.json<RemoteAttachmentBatchDownloadRequest>();
      } catch {
        return badRequest('Remote attachment batch download payload is invalid');
      }
      const blobNames = Array.from(new Set(
        (Array.isArray(body?.blobNames) ? body.blobNames : [])
          .map((blobName) => String(blobName || '').trim())
          .filter(isSafeBackupAttachmentBlobName)
      ));
      if (!body?.destination || !blobNames.length || blobNames.length > 40) {
        return badRequest('Remote attachment batch download payload is invalid');
      }
       // Memory bounds: per-blob cap comes from the signed manifest (db.json
       // row.size), so a write-only storage attacker cannot swap in a huge
       // blob and OOM this runner. The total buffered batch is capped as well.
       const maxBlobBytes = Number(body?.maxBlobBytes);
       // deep13440: maxBlobBytes 0 is a known cap (every blob in the
       // batch is 0 bytes), not "unknown"; only absent/invalid falls
       // back to the generic download cap.
       const perBlobCap = body?.maxBlobBytes !== undefined && body?.maxBlobBytes !== null
         && Number.isFinite(maxBlobBytes) && maxBlobBytes >= 0 ? maxBlobBytes : BACKUP_DOWNLOAD_MAX_BYTES;
       // deep1080: per-blob caps from the signed sizes — the batch max
       // must not let a small blob be swapped for a much larger one.
       const blobSizes = (body as { blobSizes?: Record<string, unknown> })?.blobSizes || {};
       const batchBudget = MAX_BACKUP_ARCHIVE_BYTES;
       const encoder = new TextEncoder();
       const entries: Array<{ blobName: string; path: string; sizeBytes: number }> = [];
       // deep6000: confirmed-404 blobs are named explicitly, so
       // the loader can tell "genuinely missing" from "not
       // accounted for" (manifest loss / version skew).
       const missing: string[] = [];
       const files: Record<string, Uint8Array> = {};
       let bufferedBytes = 0;
       let truncated = false;
       for (let i = 0; i < blobNames.length; i += 1) {
         const blobName = blobNames[i];
         const ownCap = Number(blobSizes[blobName]);
         // deep13440: a present 0 is the signed cap for a 0-byte
         // blob; only a missing/invalid entry uses the batch cap.
         const hasOwnCap = blobSizes[blobName] !== undefined && blobSizes[blobName] !== null
           && Number.isFinite(ownCap) && ownCap >= 0;
         const cap = hasOwnCap ? ownCap : perBlobCap;
         // deep3240: a blob whose signed size already exceeds the
         // remaining batch budget is not downloaded at all.
         if (hasOwnCap && bufferedBytes + ownCap > batchBudget) {
           truncated = true;
           break;
         }
         // deep1440: enforce the per-blob cap during the download,
         // not after the whole blob is already buffered.
         // deep4320: only a 404 is a genuinely missing blob. Any other
         // failure (5xx, transport, oversize) is transient/unknown:
         // mark the batch truncated so the loader falls back to the
         // single-file download instead of caching the blob as absent.
         let file: Awaited<ReturnType<typeof downloadRemoteBackupFile>> | null;
         try {
           file = await downloadRemoteBackupFile(body.destination, `attachments/${blobName}`, this.env.BACKUP_ALLOWED_HOSTS, cap);
         } catch (error) {
           if (error instanceof Error && /download failed: 404$/.test(error.message)) {
             missing.push(blobName);
             continue;
           }
           truncated = true;
           break;
         }
         if (file.bytes.byteLength > cap) {
           truncated = true;
           continue;
         }
         if (bufferedBytes + file.bytes.byteLength > batchBudget) {
           truncated = true;
           break;
         }
         bufferedBytes += file.bytes.byteLength;
         const path = `files/${i}.bin`;
         entries.push({ blobName, path, sizeBytes: file.bytes.byteLength });
         files[path] = file.bytes;
       }
       files['manifest.json'] = encoder.encode(JSON.stringify({ version: 1, truncated, entries, missing }));

      // deep115440: batch entries are encrypted attachment blobs
      // (incompressible) plus a tiny manifest — store, don't burn
      // DO CPU deflating ciphertext at the default level.
      return new Response(zipSync(files, { level: 0 }), {
        status: 200,
        headers: {
          'Content-Type': 'application/zip',
          'Cache-Control': 'no-store',
        },
      });
    }

    // Scheduled-maintenance lease (deep480 #4): cron purges/sweeps
    // acquire the same job lease backups/restores use, so a purge can
    // never run concurrently with a backup — neither in the same cron
    // tick nor across overlapping ticks. The token only ever travels
    // over the internal DO stub, never to a client.
    if (url.pathname === '/internal/acquire-maintenance-lease') {
      const token = await this.acquireJob('scheduled-maintenance');
      if (!token) return badRequest('Another backup run is already in progress', 409);
      return Response.json({ token });
    }
    if (url.pathname === '/internal/touch-maintenance-lease'
      || url.pathname === '/internal/release-maintenance-lease') {
      let body: { token?: string };
      try {
        body = await request.json<{ token?: string }>();
      } catch {
        return badRequest('Maintenance lease payload is invalid');
      }
      const token = String(body?.token || '');
      if (!token) return badRequest('Maintenance lease payload is invalid');
      if (url.pathname === '/internal/release-maintenance-lease') {
        await this.releaseJob(token);
        return Response.json({ ok: true });
      }
      try {
        await this.touchJob(token, true);
      } catch (error) {
        return badRequest(error instanceof Error ? error.message : 'Maintenance lease lost', 409);
      }
      return Response.json({ ok: true });
    }

    if (url.pathname !== '/internal/upload-attachment-chunk') {
      return badRequest('Not found', 404);
    }

    let body: RemoteAttachmentChunkRequest;
    try {
      body = await request.json<RemoteAttachmentChunkRequest>();
    } catch {
      return badRequest('Attachment chunk payload is invalid');
    }

    if (!body?.destination || !Array.isArray(body.attachments) || !body.fencing) {
      return badRequest('Attachment chunk payload is invalid');
    }
    // Fencing (deep360 #5): this DO does not hold the backup job
    // lease, so it revalidates the run itself — destination identity
    // must match both the handed snapshot and current settings, the
    // recovery key/signer must still be the archive's, no restore may
    // be running — before the chunk and again before every write. A
    // retirement/destination change/restore mid-chunk stops further
    // writes to the old destination instead of completing the chunk
    // on stale authority.
    const fencing = body.fencing;
    if (fencing.destinationId !== body.destination.id
      || fencing.destinationIdentity !== backupDestinationIdentity(body.destination)) {
      return badRequest('Attachment chunk fencing does not match the destination', 409);
    }
    const storage = new StorageService(this.env.DB, this.env.ACCOUNT_ENCRYPTION_KEY);
    const remoteSession = createRemoteBackupTransferSession(body.destination, this.env.BACKUP_ALLOWED_HOSTS);
    let uploaded = 0;
    let skipped = 0;
    try {
      await assertBackupRunStillValid(this.env, storage, fencing, 'attachment sync chunk');
      for (const attachment of body.attachments) {
        const blobName = String(attachment?.blobName || '').trim();
        if (!isSafeBackupAttachmentBlobName(blobName)) {
          return badRequest('Attachment chunk payload is invalid');
        }
        // Sync-skip only with content proof (deep360 #3 + deep480
        // #3): the index entry must match the archive hash/size AND
        // the blob actually on the destination must hash to the
        // expected SHA-256. Size alone is not proof — a same-size
        // corrupted/replaced blob used to be skipped, the backup
        // reported success, and retention pruning then deleted the
        // older good backups. A replayed/stale index, a deleted
        // blob, or a hash mismatch all re-upload instead.
        const expectedSha256 = String(attachment.sha256Hex || '').toLowerCase();
        const indexMatches = attachment.indexSizeBytes === attachment.sizeBytes
          && /^[0-9a-f]{64}$/.test(expectedSha256)
          && attachment.indexSha256Hex === expectedSha256;
        if (indexMatches) {
          const stat = await remoteSession.stat(`attachments/${blobName}`).catch(() => null);
          if (stat && stat.size === attachment.sizeBytes
            && await remoteBlobHashMatches(
              remoteSession, `attachments/${blobName}`, attachment.sizeBytes, expectedSha256)) {
            skipped += 1;
            continue;
          }
        }
        await assertBackupRunStillValid(this.env, storage, fencing, 'attachment blob upload');
        const object = await getBlobObject(this.env, blobName);
        if (!object) {
          return badRequest(`Attachment blob missing for ${blobName}`, 409);
        }
        // Verify the local blob by streaming (deep600 #4): a 100 MiB
        // blob is never buffered just to hash it. The one unavoidable
        // whole-buffer copy is the putFile payload (the transfer
        // session API is bytes-based); it is fetched per attempt and
        // released before the read-back download, so local + upload +
        // read-back copies never coexist.
        const localSha256 = await sha256HexOfStream(object.body, attachment.sizeBytes);
        if (!localSha256) {
          return badRequest(`Attachment blob size mismatch for ${blobName}`, 409);
        }
        if (/^[0-9a-f]{64}$/.test(expectedSha256) && localSha256 !== expectedSha256) {
          return badRequest(`Attachment blob hash mismatch for ${blobName}`, 409);
        }
        // Upload + read-back hash verification (deep480 #3): a put
        // that lands corrupted at the same size must not count as a
        // good backup that pruning then relies on. One retry for a
        // transient corruption; a second mismatch fails the chunk
        // (and therefore the backup, before any pruning).
        let verified = false;
        for (let attempt = 1; attempt <= 2 && !verified; attempt += 1) {
          await assertBackupRunStillValid(this.env, storage, fencing, 'attachment blob upload');
          const uploadObject = await getBlobObject(this.env, blobName);
          // deep13440: re-verify the object's own size before reading
          // and cap the read at the declared size (see
          // readBlobBytesWithLimit) instead of buffering whole.
          if (uploadObject && uploadObject.size !== attachment.sizeBytes) {
            await uploadObject.body?.cancel().catch(() => undefined);
          }
          let bytes: Uint8Array | null = uploadObject
            && uploadObject.size === attachment.sizeBytes
            ? await readBlobBytesWithLimit(uploadObject.body, attachment.sizeBytes)
            : null;
          if (!bytes || bytes.byteLength !== attachment.sizeBytes
              || sha256HexOfBytes(bytes) !== localSha256) {
            return badRequest(`Attachment blob size mismatch for ${blobName}`, 409);
          }
          await remoteSession.putFile(`attachments/${blobName}`, bytes, {
            contentType: object.contentType,
          });
          bytes = null;
          verified = await remoteBlobHashMatches(
            remoteSession, `attachments/${blobName}`, attachment.sizeBytes, localSha256);
        }
        if (!verified) {
          return badRequest(
            `Attachment blob upload verification failed for ${blobName}: ` +
            'remote content does not match the local hash after retry', 502);
        }
        uploaded += 1;
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Attachment sync failed';
      return badRequest(message, /aborting|lease was lost/.test(message) ? 409 : 500);
    }

    return new Response(JSON.stringify({
      ok: true,
      uploaded,
      skipped,
    }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }
}
