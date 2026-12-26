import { LIMITS } from '../config/limits';
import { Env } from '../types';
import { errorResponse } from './response';

export interface DirectUploadPayload {
  body: ReadableStream;
  contentType: string;
  size: number;
}

interface ParseDirectUploadOptions {
  expectedSize?: number | null;
  expectedFileName?: string | null;
  maxFileSize: number;
  tooLargeMessage: string;
  missingBodyMessage?: string;
  contentLengthRequiredMessage?: string;
  sizeMismatchMessage?: string;
  fileNameMismatchMessage?: string;
}

const MULTIPART_FORMDATA_OVERHEAD_BYTES = 256 * 1024;

export function buildDirectUploadUrl(request: Request, path: string, token: string): string {
  const version = '2023-11-03';
  const expiresAt = '2099-12-31T23:59:59Z';
  const origin = new URL(request.url).origin;
  return `${origin}${path}?sv=${encodeURIComponent(version)}&se=${encodeURIComponent(expiresAt)}&token=${encodeURIComponent(token)}`;
}

export function getSafeJwtSecret(env: Env): string | null {
  const secret = (env.JWT_SECRET || '').trim();
  if (!secret || secret.length < LIMITS.auth.jwtSecretMinLength) {
    return null;
  }
  return secret;
}

export function getMultipartRequestMaxBytes(maxFileSize: number): number {
  return maxFileSize + MULTIPART_FORMDATA_OVERHEAD_BYTES;
}

function parseContentLength(request: Request): number | null {
  const raw = request.headers.get('content-length');
  if (!raw) return null;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) return null;
  return Math.floor(value);
}

/**
 * Bound a multipart request body to `maxBytes` before any formData parsing.
 *
 * With a valid Content-Length the runtime's HTTP framing already bounds the
 * body stream to the declared length, so a declared size within the cap
 * passes through untouched (no extra buffering) and an over-cap declaration
 * is rejected without reading the body at all.
 *
 * Without Content-Length (chunked transfer encoding, or an unparsable
 * header) nothing bounds the stream: formData() would buffer the entire
 * body before the caller could check the file size. Instead the stream is
 * counted chunk by chunk and aborted the moment the cumulative total
 * exceeds the cap, so at most `maxBytes` is ever held and the rest of an
 * oversized upload is never read. Within the cap the buffered bytes are
 * handed back as a reconstructed request for formData parsing.
 *
 * Returns the request to parse, or 'too-large' when the cap is exceeded.
 */
export async function enforceMultipartBodyLimit(
  request: Request,
  maxBytes: number
): Promise<Request | 'too-large'> {
  const declaredSize = parseContentLength(request);
  if (declaredSize !== null) {
    return declaredSize > maxBytes ? 'too-large' : request;
  }
  if (!request.body) {
    return request;
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        // Ignore cancellation races after the oversized body is rejected.
      }
      return 'too-large';
    }
    chunks.push(value);
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const headers = new Headers(request.headers);
  headers.set('content-length', String(total));
  return new Request(request.url, {
    method: request.method,
    headers,
    body,
    redirect: request.redirect,
  });
}

/**
 * Wrap a raw (non-multipart) upload body in a stream counter that
 * aborts the moment more than `maxBytes` arrive and errors if the
 * stream ends short of `expectedBytes`. Content-Length framing
 * normally bounds the body, but a chunked body paired with a declared
 * expected size had nothing enforcing that size until the blob store's
 * fixed-length stream — after quota/claim checks in the caller. This
 * makes the bound intrinsic to the payload stream itself.
 */
export function countUploadStream(
  body: ReadableStream,
  maxBytes: number,
  expectedBytes: number
): ReadableStream {
  let total = 0;
  const counter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > maxBytes) {
        controller.error(new Error('Upload exceeds declared size'));
        return;
      }
      controller.enqueue(chunk);
    },
    flush(controller) {
      if (total !== expectedBytes) {
        controller.error(new Error('Upload size does not match declared size'));
      }
    },
  });
  // pipeTo rejects when the counter errors; the readable side surfaces
  // the same error to the consumer. Swallow the pipe rejection here so
  // it is not an unhandled rejection when the consumer handles it.
  void body.pipeTo(counter.writable).catch(() => {});
  return counter.readable;
}

export async function parseDirectUploadPayload(
  request: Request,
  options: ParseDirectUploadOptions
): Promise<DirectUploadPayload | Response> {
  const {
    expectedSize = null,
    expectedFileName = null,
    maxFileSize,
    tooLargeMessage,
    missingBodyMessage = 'No file uploaded',
    contentLengthRequiredMessage = 'Content-Length is required for direct uploads',
    sizeMismatchMessage,
    fileNameMismatchMessage,
  } = options;
  const contentType = request.headers.get('content-type') || '';

  if (contentType.includes('multipart/form-data')) {
    // The multipart cap must follow the *expected* file size, not just
    // the absolute maximum: a 1-byte attachment declaration previously
    // let formData() buffer up to maxFileSize (100MB) before the size
    // check ran. Now a declared Content-Length beyond
    // expected+overhead is rejected without reading the body, and a
    // chunked body is stream-counted and aborted the moment it crosses
    // expected+overhead, so at most that much is ever buffered.
    if (
      expectedSize !== null && expectedSize !== undefined &&
      (!Number.isSafeInteger(expectedSize) || expectedSize < 0)
    ) {
      return errorResponse(sizeMismatchMessage || 'File size does not match.', 400);
    }
    const effectiveMaxFileSize = expectedSize === null || expectedSize === undefined
      ? maxFileSize
      : Math.min(maxFileSize, expectedSize);
    const declaredSize = parseContentLength(request);
    if (declaredSize !== null && declaredSize > getMultipartRequestMaxBytes(maxFileSize)) {
      return errorResponse(tooLargeMessage, 413);
    }
    if (
      declaredSize !== null &&
      declaredSize > getMultipartRequestMaxBytes(effectiveMaxFileSize)
    ) {
      return errorResponse(sizeMismatchMessage || 'File size does not match.', 400);
    }
    const limited = await enforceMultipartBodyLimit(
      request,
      getMultipartRequestMaxBytes(effectiveMaxFileSize)
    );
    if (limited === 'too-large') {
      // Chunked overflow past the effective cap: if an expected size
      // below the absolute maximum set that cap, this is a size
      // mismatch; otherwise the file is simply too large.
      return effectiveMaxFileSize < maxFileSize
        ? errorResponse(sizeMismatchMessage || 'File size does not match.', 400)
        : errorResponse(tooLargeMessage, 413);
    }
    let formData: FormData;
    try {
      formData = await limited.formData();
    } catch {
      return errorResponse(missingBodyMessage, 400);
    }
    const file = formData.get('data');
    // deep18240: a plain string field named data is not an upload;
    // reading .size/.stream off it used to throw a 500. It is the
    // same missing-body case as an absent field. Duck-typed so a
    // File from another realm still counts.
    if (!file || typeof file === 'string'
      || typeof (file as File).size !== 'number'
      || typeof (file as File).name !== 'string'
      || typeof (file as File).stream !== 'function') {
      return errorResponse(missingBodyMessage, 400);
    }
    if (file.size > maxFileSize) {
      return errorResponse(tooLargeMessage, 413);
    }
    if (expectedFileName && file.name !== expectedFileName) {
      return errorResponse(fileNameMismatchMessage || 'File name does not match.', 400);
    }
    if (expectedSize !== null && expectedSize !== undefined && file.size !== expectedSize) {
      return errorResponse(sizeMismatchMessage || 'File size does not match.', 400);
    }
    return {
      body: file.stream(),
      contentType: file.type || 'application/octet-stream',
      size: file.size,
    };
  }

  if (!request.body) {
    return errorResponse(missingBodyMessage, 400);
  }

  const declaredSize = parseContentLength(request);
  const uploadSize = declaredSize ?? (expectedSize && expectedSize > 0 ? expectedSize : null);
  if (uploadSize === null) {
    return errorResponse(contentLengthRequiredMessage, 400);
  }
  if (uploadSize > maxFileSize) {
    return errorResponse(tooLargeMessage, 413);
  }
  if (expectedSize !== null && expectedSize !== undefined && uploadSize !== expectedSize) {
    return errorResponse(sizeMismatchMessage || 'File size does not match.', 400);
  }

  return {
    body: countUploadStream(request.body, uploadSize, uploadSize),
    contentType: contentType || 'application/octet-stream',
    size: uploadSize,
  };
}
