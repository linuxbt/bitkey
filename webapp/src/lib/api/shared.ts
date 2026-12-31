import { t, translateServerError } from '../i18n';
import { dispatchAppNotify } from '../app-notify';
import type { SessionState, TokenError } from '../types';

export type AuthedFetch = (input: string, init?: RequestInit) => Promise<Response>;

// A recovery code presented as step-up proof is one-time: the server
// rotates it and returns the replacement in this header on success and
// failure responses alike. authedFetch captures it on every response
// (including retries) and warns immediately, so no call site can drop it.
// Dedupe by value: the same response may pass several capture points, and
// a replayed request cannot rotate the same code twice.
let lastNotifiedRotatedRecoveryCode: string | null = null;

export function clearRotatedRecoveryCode(): void {
  lastNotifiedRotatedRecoveryCode = null;
}

export function captureRotatedRecoveryCode(resp: Response): void {
  const code = resp.headers.get('X-NodeWarden-New-Recovery-Code');
  if (!code || code === lastNotifiedRotatedRecoveryCode) return;
  lastNotifiedRotatedRecoveryCode = code;
  // deep3240: the replacement code is shown once — never auto-dismiss.
  dispatchAppNotify('warning', t('txt_backup_recovery_code_rotated', { code }), { persistent: true });
}
export type SessionSetter = (next: SessionState | null) => void;

// closeout3: attachment/Send download+upload URLs come from server
// JSON; a compromised/misdirected response must not bounce the
// browser (with the encrypted blob, or a credentialed fetch) to
// another origin. The server only ever issues same-origin paths.
export function assertSameOriginUrl(url: string): string {
  const base = typeof location !== 'undefined' ? location.href : 'http://localhost/';
  let parsed: URL;
  try {
    parsed = new URL(url, base);
  } catch {
    throw new Error('Invalid file URL');
  }
  if (parsed.origin !== new URL(base).origin) {
    throw new Error('Refusing cross-origin file URL');
  }
  return url;
}

/** Fresh proof for destructive / protection-removing operations
 * (permanent delete, attachment delete, attachment fileName/key
 * rewrite, folder deletion, reprompt removal, Send password/auth
 * change):
 * the master password hash plus a step-up code when 2FA is enrolled.
 * The server refuses these operations without it, including from
 * official Bitwarden clients. */
export interface SensitiveOperationProof {
  masterPasswordHash: string;
  currentTotpToken?: string;
  recoveryCode?: string;
}

/** UI-collected proof input; the action layer derives the hash. */
export interface SensitiveProofInput {
  masterPassword: string;
  stepUpCode: string;
}

export const BULK_API_CHUNK_SIZE = 200;

export function chunkArray<T>(items: T[], size: number): T[][] {
  if (items.length <= size) return [items];
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

export async function parseJson<T>(response: Response): Promise<T | null> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

export function parseContentDispositionFileName(response: Response, fallback: string): string {
  const header = String(response.headers.get('Content-Disposition') || '').trim();
  if (!header) return fallback;

  const utf8Match = header.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1]);
    } catch {
      // Ignore malformed filename*= values and fall back to the plain filename.
    }
  }

  const plainMatch = header.match(/filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;]+)/i);
  const raw = plainMatch?.[1] || plainMatch?.[2] || '';
  const normalized = String(raw).trim().replace(/^"+|"+$/g, '');
  return normalized || fallback;
}

export async function parseErrorMessage(resp: Response, fallback: string): Promise<string> {
  const body = await parseJson<TokenError>(resp);
  return translateServerError(body?.error_description || body?.message || body?.error, fallback);
}

export function createApiError(message: string, status?: number): Error & { status?: number } {
  const error = new Error(message) as Error & { status?: number };
  if (status !== undefined) error.status = status;
  return error;
}

export function requiredError(messageKey: string): never {
  throw new Error(t(messageKey));
}

interface UploadWithProgressOptions {
  accessToken?: string;
  method?: string;
  headers?: HeadersInit;
  body?: XMLHttpRequestBodyInit | null;
  onProgress?: (percent: number | null) => void;
}

interface DirectEncryptedUploadOptions {
  accessToken: string;
  uploadUrl: string;
  payload: XMLHttpRequestBodyInit;
  fileUploadType: number | null | undefined;
  unsupportedMessage: string;
  onProgress?: (percent: number | null) => void;
}

// deep1080: bearer token only travels to same-origin upload URLs.
function isSameOriginUrl(input: string): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return new URL(input, window.location.origin).origin === window.location.origin;
  } catch {
    return false;
  }
}

function toAbsoluteUrl(input: string): string {
  if (typeof window === 'undefined') return input;
  return new URL(input, window.location.origin).toString();
}

function parseXhrHeaders(raw: string): Headers {
  const headers = new Headers();
  for (const line of raw.split(/\r?\n/)) {
    const index = line.indexOf(':');
    if (index <= 0) continue;
    const name = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    if (name) headers.append(name, value);
  }
  return headers;
}

export async function uploadWithProgress(input: string, options: UploadWithProgressOptions = {}): Promise<Response> {
  if (typeof XMLHttpRequest === 'undefined') {
    const headers = new Headers(options.headers || {});
    if (options.accessToken && isSameOriginUrl(input)) headers.set('Authorization', `Bearer ${options.accessToken}`);
    return fetch(input, {
      method: options.method || 'POST',
      headers,
      body: options.body ?? null,
    });
  }

  return new Promise<Response>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(options.method || 'POST', toAbsoluteUrl(input), true);

    const headers = new Headers(options.headers || {});
    if (options.accessToken && isSameOriginUrl(input)) headers.set('Authorization', `Bearer ${options.accessToken}`);
    headers.forEach((value, key) => xhr.setRequestHeader(key, value));

    xhr.upload.onprogress = (event) => {
      if (!options.onProgress) return;
      if (!event.lengthComputable || event.total <= 0) {
        options.onProgress(null);
        return;
      }
      options.onProgress(Math.max(0, Math.min(100, Math.round((event.loaded / event.total) * 100))));
    };

    xhr.onerror = () => reject(new Error('Network error'));
    xhr.onabort = () => reject(new Error('Upload aborted'));
    xhr.onload = () => {
      options.onProgress?.(100);
      resolve(
        new Response(xhr.responseText || null, {
          status: xhr.status,
          statusText: xhr.statusText,
          headers: parseXhrHeaders(xhr.getAllResponseHeaders()),
        })
      );
    };

    xhr.send(options.body ?? null);
  });
}

export async function uploadDirectEncryptedPayload(options: DirectEncryptedUploadOptions): Promise<Response> {
  assertSameOriginUrl(options.uploadUrl);
  if (options.fileUploadType !== 1) {
    throw new Error(options.unsupportedMessage);
  }

  return uploadWithProgress(options.uploadUrl, {
    accessToken: options.accessToken,
    method: 'PUT',
    headers: {
      'Content-Type': 'application/octet-stream',
      'x-ms-blob-type': 'BlockBlob',
    },
    body: options.payload,
    onProgress: options.onProgress,
  });
}
