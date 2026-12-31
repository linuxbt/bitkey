import { Env } from '../types';

const DEFAULT_CONTENT_TYPE = 'application/octet-stream';
export const KV_MAX_OBJECT_BYTES = 25 * 1024 * 1024;

export class BlobCleanupError extends Error {}

interface KVBlobMetadata {
  size?: number;
  contentType?: string;
  customMetadata?: Record<string, string> | null;
}

export interface BlobObject {
  body: ReadableStream | null;
  size: number;
  contentType: string;
}

export interface PutBlobOptions {
  size: number;
  contentType?: string;
  customMetadata?: Record<string, string>;
}

function hasR2Storage(env: Env): env is Env & { ATTACHMENTS: R2Bucket } {
  return !!env.ATTACHMENTS;
}

function hasKvStorage(env: Env): env is Env & { ATTACHMENTS_KV: KVNamespace } {
  return !!env.ATTACHMENTS_KV;
}

export function hasDualBlobStorage(env: Env): boolean {
  return hasR2Storage(env) && hasKvStorage(env);
}

let dualStorageWarned = false;

// Both bindings present usually means a KV->R2 migration in progress (or a
// leftover binding). Never switch silently: writes go to R2, reads fall
// back to KV so pre-migration objects stay visible, deletes cover both,
// and the operator is told once per isolate to finish the migration and
// drop the unused binding.
function warnDualBlobStorageOnce(env: Env): void {
  if (!hasDualBlobStorage(env) || dualStorageWarned) return;
  dualStorageWarned = true;
  console.warn(
    'Both ATTACHMENTS (R2) and ATTACHMENTS_KV are bound: new blobs are written to R2, ' +
    'reads fall back to KV for pre-migration objects, and deletes cover both. ' +
    'Migrate remaining KV objects to R2, then remove the ATTACHMENTS_KV binding.'
  );
}

export function getBlobStorageKind(env: Env): 'r2' | 'kv' | null {
  // Keep R2 as preferred backend when both are bound (see dual-binding
  // read-fallback/delete-both behavior below).
  if (hasR2Storage(env)) return 'r2';
  if (hasKvStorage(env)) return 'kv';
  return null;
}

export function getBlobStorageMaxBytes(env: Env, configuredLimit: number): number {
  if (getBlobStorageKind(env) === 'kv') {
    return Math.min(configuredLimit, KV_MAX_OBJECT_BYTES);
  }
  return configuredLimit;
}

// deep1320: blob key segments are server-generated IDs; anything
// with separators/traversal must never reach the object store key.
function assertBlobKeySegment(value: string, label: string): string {
  const segment = String(value || '');
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(segment) || segment.includes('..')) {
    throw new Error(`Invalid ${label} for blob key`);
  }
  return segment;
}

export function getAttachmentObjectKey(cipherId: string, attachmentId: string): string {
  return `${assertBlobKeySegment(cipherId, 'cipher id')}/${assertBlobKeySegment(attachmentId, 'attachment id')}`;
}

export function getSendFileObjectKey(sendId: string, fileId: string): string {
  return `sends/${assertBlobKeySegment(sendId, 'send id')}/${assertBlobKeySegment(fileId, 'file id')}`;
}

export async function putBlobObject(
  env: Env,
  key: string,
  value: string | ArrayBuffer | ArrayBufferView | ReadableStream,
  options: PutBlobOptions
): Promise<void> {
  const contentType = options.contentType || DEFAULT_CONTENT_TYPE;
  if (!Number.isSafeInteger(options.size) || options.size < 0) throw new Error('Invalid blob size');
  if (hasKvStorage(env) && !hasR2Storage(env) && options.size > KV_MAX_OBJECT_BYTES) {
    throw new Error('KV object too large');
  }
  if (!hasR2Storage(env) && !hasKvStorage(env)) throw new Error('Attachment storage is not configured');
  warnDualBlobStorageOnce(env);

  let copying: Promise<void> | undefined;
  let bounded: ReadableStream | undefined;
  if (value instanceof ReadableStream) {
    // R2 needs a known-length stream; this also prevents lying about reserved capacity.
    const stream = new FixedLengthStream(options.size);
    bounded = stream.readable;
    copying = value.pipeTo(stream.writable);
    value = bounded;
  } else {
    const size = typeof value === 'string' ? new TextEncoder().encode(value).byteLength : value.byteLength;
    if (size !== options.size) throw new Error('Blob size does not match reserved capacity');
  }

  const writing = writeBlobObject(env, key, value, options, contentType);
  try {
    await Promise.all([copying, writing]);
  } catch (error) {
    await bounded?.cancel(error).catch(() => {});
    // Settle the pending write before cleanup or a caller can release its upload permit.
    await Promise.allSettled([copying, writing]);
    // KV may commit a known-length prefix before a stream length error surfaces.
    if (copying && hasKvStorage(env) && !hasR2Storage(env)) {
      try {
        await env.ATTACHMENTS_KV.delete(key);
      } catch {
        throw new BlobCleanupError('Could not confirm removal of a partial KV object');
      }
    }
    throw error;
  }
}

async function writeBlobObject(
  env: Env,
  key: string,
  value: string | ArrayBuffer | ArrayBufferView | ReadableStream,
  options: PutBlobOptions,
  contentType: string
): Promise<void> {

  if (hasR2Storage(env)) {
    await env.ATTACHMENTS.put(key, value, {
      httpMetadata: { contentType },
      customMetadata: options.customMetadata,
    });
    return;
  }

  if (hasKvStorage(env)) {
    if (options.size > KV_MAX_OBJECT_BYTES) {
      throw new Error('KV object too large');
    }
    const metadata: KVBlobMetadata = {
      size: options.size,
      contentType,
      customMetadata: options.customMetadata || null,
    };
    await env.ATTACHMENTS_KV.put(key, value, { metadata });
    return;
  }

  throw new Error('Attachment storage is not configured');
}

export async function getBlobObject(env: Env, key: string): Promise<BlobObject | null> {
  warnDualBlobStorageOnce(env);
  if (hasR2Storage(env)) {
    const object = await env.ATTACHMENTS.get(key);
    if (object) {
      return {
        body: object.body,
        size: Number(object.size) || 0,
        contentType: object.httpMetadata?.contentType || DEFAULT_CONTENT_TYPE,
      };
    }
    // Dual-bound (migration): an R2 miss may be a pre-migration KV object.
    // Fall through instead of reporting it gone.
    if (!hasKvStorage(env)) return null;
  }

  if (hasKvStorage(env)) {
    const result = await env.ATTACHMENTS_KV.getWithMetadata<KVBlobMetadata>(key, 'arrayBuffer');
    if (!result.value) return null;

    // deep840: actual byte length wins over stored metadata.
    const size = result.value.byteLength;
    const body = new Response(result.value).body;

    return {
      body,
      size,
      contentType: result.metadata?.contentType || DEFAULT_CONTENT_TYPE,
    };
  }

  return null;
}

/**
 * Existence check without loading the object body. The upload paths
 * only need to know whether a blob is already present; a full KV get
 * would materialize up to 25MB just to answer that. R2 uses head, KV
 * uses a streamed get + cancel (list's free-plan quota is far
 * smaller than reads'). Both bound backends are checked, matching
 * getBlobObject's read fallback.
 */
export async function blobObjectExists(env: Env, key: string): Promise<boolean> {
  warnDualBlobStorageOnce(env);
  if (hasR2Storage(env)) {
    if (typeof env.ATTACHMENTS.head === 'function') {
      if (await env.ATTACHMENTS.head(key)) return true;
    } else {
      const object = await env.ATTACHMENTS.get(key);
      if (object) {
        await object.body?.cancel().catch(() => undefined);
        return true;
      }
    }
    if (!hasKvStorage(env)) return false;
  }
  if (hasKvStorage(env)) {
    // closeout3: KV list has a tiny free-plan daily quota (1,000/day)
    // that upload existence checks burned through; a streamed get +
    // immediate cancel answers existence from the read quota instead
    // and never materializes the object. Test doubles without a
    // stream get fall back to getWithMetadata.
    try {
      const stream = await env.ATTACHMENTS_KV.get(key, 'stream');
      if (!stream) return false;
      await stream.cancel().catch(() => undefined);
      return true;
    } catch {
      const result = await env.ATTACHMENTS_KV.getWithMetadata<KVBlobMetadata>(key, 'arrayBuffer');
      return !!result.value;
    }
  }
  return false;
}

export async function deleteBlobObject(env: Env, key: string): Promise<void> {
  // deep37440 G-L4: no backend bound is not a successful delete —
  // silently resolving let callers drop the row/quota reservation
  // believing the bytes were gone. Mirror putBlobObject's error.
  if (!hasR2Storage(env) && !hasKvStorage(env)) {
    throw new Error('Attachment storage is not configured');
  }
  warnDualBlobStorageOnce(env);
  // Delete from every bound backend: with both bound, removing only the
  // preferred (R2) copy would leave the KV copy readable via the read
  // fallback above, resurrecting a deleted attachment.
  const deletions: Promise<void>[] = [];
  if (hasR2Storage(env)) deletions.push(env.ATTACHMENTS.delete(key));
  if (hasKvStorage(env)) deletions.push(env.ATTACHMENTS_KV.delete(key));
  const results = await Promise.allSettled(deletions);
  const failed = results.find((result) => result.status === 'rejected');
  if (failed && failed.status === 'rejected') throw failed.reason;
}

export interface BlobKeyPage {
  keys: Array<{ key: string; uploadedAtMs: number | null }>;
  /** Opaque continuation cursor; null when the listing is complete. */
  cursor: string | null;
  backend: 'r2' | 'kv';
}

/**
 * List one bounded page of blob keys from the primary backend (R2 when
 * bound, else KV) for orphan reconciliation. With both bound, only R2
 * is listed: KV copies are migration leftovers whose deletion is the
 * operator's migration step, and read fallback keeps them visible.
 * Returns null when no backend is bound or listing is unavailable.
 */
export async function listBlobKeys(
  env: Env,
  options: { limit: number; cursor?: string | null }
): Promise<BlobKeyPage | null> {
  const limit = Math.max(1, Math.min(1000, Math.floor(options.limit) || 1));
  if (hasR2Storage(env)) {
    if (typeof env.ATTACHMENTS.list !== 'function') return null;
    const page = await env.ATTACHMENTS.list({
      limit,
      ...(options.cursor ? { cursor: options.cursor } : {}),
    });
    // Truncated without a cursor cannot be continued; reporting a null
    // cursor would look complete, so fail the listing instead.
    if (page.truncated && !page.cursor) return null;
    return {
      keys: page.objects.map((object) => ({
        key: object.key,
        uploadedAtMs: object.uploaded ? new Date(object.uploaded).getTime() : null,
      })),
      cursor: page.truncated ? (page.cursor ?? null) : null,
      backend: 'r2',
    };
  }
  if (hasKvStorage(env)) {
    if (typeof env.ATTACHMENTS_KV.list !== 'function') return null;
    const page = await env.ATTACHMENTS_KV.list({
      limit,
      ...(options.cursor ? { cursor: options.cursor } : {}),
    });
    if (!page.list_complete && !page.cursor) return null;
    return {
      // KV list carries no upload time; callers must not age-gate on it.
      keys: page.keys.map((entry) => ({ key: entry.name, uploadedAtMs: null })),
      cursor: page.list_complete ? null : (page.cursor ?? null),
      backend: 'kv',
    };
  }
  return null;
}
