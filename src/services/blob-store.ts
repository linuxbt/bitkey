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

export function getBlobStorageKind(env: Env): 'r2' | 'kv' | null {
  // Keep R2 as preferred backend when both are bound.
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

export function getAttachmentObjectKey(cipherId: string, attachmentId: string): string {
  return `${cipherId}/${attachmentId}`;
}

export function getSendFileObjectKey(sendId: string, fileId: string): string {
  return `sends/${sendId}/${fileId}`;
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
  if (hasR2Storage(env)) {
    const object = await env.ATTACHMENTS.get(key);
    if (!object) return null;
    return {
      body: object.body,
      size: Number(object.size) || 0,
      contentType: object.httpMetadata?.contentType || DEFAULT_CONTENT_TYPE,
    };
  }

  if (hasKvStorage(env)) {
    const result = await env.ATTACHMENTS_KV.getWithMetadata<KVBlobMetadata>(key, 'arrayBuffer');
    if (!result.value) return null;

    const sizeFromMeta = Number(result.metadata?.size || 0);
    const size = sizeFromMeta > 0 ? sizeFromMeta : result.value.byteLength;
    const body = new Response(result.value).body;

    return {
      body,
      size,
      contentType: result.metadata?.contentType || DEFAULT_CONTENT_TYPE,
    };
  }

  return null;
}

export async function deleteBlobObject(env: Env, key: string): Promise<void> {
  if (hasR2Storage(env)) {
    await env.ATTACHMENTS.delete(key);
    return;
  }
  if (hasKvStorage(env)) {
    await env.ATTACHMENTS_KV.delete(key);
    return;
  }
}
