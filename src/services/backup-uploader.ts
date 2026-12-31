import {
  BackupDestinationRecord,
  BackupDestinationType,
  type S3BackupDestination as S3Config,
  type WebDavBackupDestination as WebDavConfig,
  allowedBackupOrigin,
  assertSafeBackupRootPath,
  s3BucketBaseUrl,
} from './backup-config';
import { LIMITS } from '../config/limits';
import { isBlockedIpLiteral } from '../utils/ip-address';

const BACKUP_TRANSFER_TIMEOUT_MS = 120_000;
export const BACKUP_DOWNLOAD_MAX_BYTES = Math.max(64 * 1024 * 1024, LIMITS.attachment.maxFileSizeBytes);
const BACKUP_LIST_MAX_BYTES = 4 * 1024 * 1024;
// Hard cap on S3 listing entries accumulated across pages.
const MAX_S3_LIST_ITEMS = 10_000;

type WebDavBackupDestination = WebDavConfig & { approvedOrigin: string };
type S3BackupDestination = S3Config & { approvedOrigin: string };
export type ResolvedAddress = { address: string; family: number };
// A resolver must return concrete addresses; passing the raw hostname back
// is a fail-open bug, so tests that cannot resolve DNS opt in explicitly.
export type BackupDnsOptions = { resolve?: (hostname: string, port: number) => Promise<ResolvedAddress[]> };

function isBlockedResolvedAddress(address: string): boolean {
  // A resolver must return concrete addresses. Anything that is not a
  // clearly public IP literal (private/special ranges, embedded-IPv4
  // forms, unparseable values, bare hostnames) fails closed.
  return isBlockedIpLiteral(address) !== false;
}

// Reject hostnames that resolve to private, loopback, link-local, multicast
// or metadata addresses so a DNS change cannot redirect an approved hostname
// off-target. The resolver must be available and return concrete addresses;
// a bare-hostname result is treated as "could not verify" and fails closed.
export async function assertResolvedAddressesPublic(
  url: URL,
  resolve: (hostname: string, port: number) => Promise<ResolvedAddress[]> = resolveHostAddresses
): Promise<void> {
  let records: ResolvedAddress[];
  try {
    records = await resolve(url.hostname, url.port ? Number(url.port) : 443);
  } catch {
    throw new Error('Backup destination host could not be resolved');
  }
  if (!records.length) {
    throw new Error('Backup destination host could not be resolved');
  }
  if (records.every(record => record.address === url.hostname)) {
    throw new Error('Backup destination could not be verified against a resolver');
  }
  if (records.some(record => isBlockedResolvedAddress(record.address))) {
    throw new Error('Backup destination resolves to a disallowed address');
  }
}

// Test-only override. Production code never sets it, so transfers keep the
// fail-closed default resolver below.
let backupDnsResolverOverride: ((hostname: string, port: number) => Promise<ResolvedAddress[]>) | null = null;

export function setBackupDnsResolverForTests(
  resolver: ((hostname: string, port: number) => Promise<ResolvedAddress[]>) | null
): void {
  backupDnsResolverOverride = resolver;
}

// Resolve at the edge. The Workers sockets resolver is the authoritative
// answer; when it is unavailable the transfer must fail closed, because
// passing the raw hostname to the address check would let a DNS change
// silently bypass the private-address filter.
async function resolveHostAddresses(hostname: string, port: number): Promise<ResolvedAddress[]> {
  if (backupDnsResolverOverride) return backupDnsResolverOverride(hostname, port);
  let sockets: { resolveDns?: (hostname: string, port?: number) => Promise<ResolvedAddress[]> } | null = null;
  try {
    sockets = await import('cloudflare:sockets' as string);
  } catch {
    // Local tooling and unit tests do not provide the module; fall through
    // to the Node DNS API when the worker is built with nodejs_compat.
  }
  if (sockets && typeof sockets.resolveDns === 'function') {
    return sockets.resolveDns(hostname, port);
  }
  // The sockets module may load without resolveDns (its API is not
  // documented), so try the Node DNS API before failing closed.
  try {
    const dns = await import('node:dns' as string);
    const settled = await Promise.allSettled([
      dns.promises?.resolve4?.(hostname),
      dns.promises?.resolve6?.(hostname),
    ]);
    const records: ResolvedAddress[] = [];
    let failed = false;
    for (const result of settled) {
      if (result.status === 'fulfilled' && Array.isArray(result.value)) {
        for (const address of result.value) records.push({ address: String(address), family: 0 });
      } else if (result.status === 'rejected') {
        // ENODATA/ENOTFOUND means this family simply has no records, which
        // is normal for IPv4-only or IPv6-only hosts. Other errors (timeout,
        // SERVFAIL) are real failures and must not be ignored.
        const code = String((result.reason as { code?: string } | null)?.code || '');
        if (!['ENODATA', 'ENOTFOUND', 'EAI_NONAME', 'EAI_NODATA'].includes(code)) failed = true;
      } else {
        failed = true;
      }
    }
    if (records.length && !failed) return records;
    if (!records.length && !failed) {
      // Both families answered "no records"; lookup() is the documented
      // Workers-supported entry point and may still know the host.
      const looked = await dns.promises?.lookup?.(hostname, { all: true });
      if (Array.isArray(looked)) {
        return looked.map((entry: { address: string; family: number }) => ({
          address: String(entry.address),
          family: Number(entry.family) || 0,
        }));
      }
    }
  } catch {
    // No Node DNS API either; fail closed below.
  }
  throw new Error('Backup DNS resolver is unavailable; cannot verify destination');
}

// Do not forward credentials or backup contents to redirect targets.
// Known limitation: the check above is a pre-flight against the resolver,
// while the fetch below resolves the name again; a full fix requires an
// egress proxy that pins the verified address for the actual connection.
async function fetchBackup(
  approvedOrigin: string,
  input: string | URL,
  init: RequestInit,
  dnsOptions: BackupDnsOptions = {}
): Promise<Response> {
  const url = new URL(input);
  if (url.origin !== approvedOrigin || url.username || url.password) throw new Error('Unexpected backup destination');
  // deep1440: one deadline covers DNS verification + transfer; a
  // slow resolver must not extend the total beyond the transfer cap.
  const deadlineMs = Date.now() + BACKUP_TRANSFER_TIMEOUT_MS;
  // deep14640: clear the deadline timer once verification settles
  // — an uncleared 120s timer kept the isolate/process alive long
  // after the transfer finished.
  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      assertResolvedAddressesPublic(url, dnsOptions.resolve),
      new Promise<never>((_resolve, reject) => {
        deadlineTimer = setTimeout(
          () => reject(new Error('Backup destination DNS verification timed out')),
          BACKUP_TRANSFER_TIMEOUT_MS);
      }),
    ]);
  } finally {
    if (deadlineTimer !== undefined) clearTimeout(deadlineTimer);
  }
  const remainingMs = Math.max(1, deadlineMs - Date.now());
  const response = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(remainingMs) });
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    throw new Error('Backup endpoint redirected; configure its final HTTPS URL');
  }
  // deep3000: error bodies are never read by callers (status only);
  // cancel so the connection is not held by an unread body. The
  // returned response keeps its status/headers for the caller.
  if (response.status >= 400) {
    await response.body?.cancel().catch(() => undefined);
  }
  return response;
}

async function readBackupResponse(response: Response, maxBytes: number): Promise<Uint8Array> {
  const length = Number(response.headers.get('Content-Length'));
  if (Number.isFinite(length) && length > maxBytes) {
    await response.body?.cancel();
    throw new Error('Remote backup response exceeds size limit');
  }
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    void reader.cancel().catch(() => undefined);
  }, BACKUP_TRANSFER_TIMEOUT_MS);
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (timedOut) throw new Error('Remote backup response timed out');
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error('Remote backup response exceeds size limit');
      }
      chunks.push(value);
    }
  } finally {
    clearTimeout(timeout);
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

export interface BackupUploadResult {
  provider: BackupDestinationType;
  remotePath: string;
}

export interface RemoteBackupItem {
  path: string;
  name: string;
  isDirectory: boolean;
  size: number | null;
  modifiedAt: string | null;
}

export interface RemoteBackupListResult {
  provider: BackupDestinationType;
  currentPath: string;
  parentPath: string | null;
  items: RemoteBackupItem[];
}

export interface RemoteBackupFile {
  provider: BackupDestinationType;
  remotePath: string;
  fileName: string;
  contentType: string;
  bytes: Uint8Array;
}

export interface RemoteBackupFileStat {
  provider: BackupDestinationType;
  remotePath: string;
  size: number | null;
  modifiedAt: string | null;
}

export interface RemoteBackupFilePutOptions {
  contentType?: string;
}

// Retention pruning may only delete archives this instance created, named
// bitkey_backup_<timestamp>[_<hash>].zip by buildBackupArchive. A shared
// destination (bucket root, synced folder) can hold unrelated .zip files;
// matching every .zip would let retention delete other people's archives.
// Restore/delete-by-selection stays any-.zip (ensureRemoteRestoreCandidate)
// because there the user explicitly picks the file.
function isBackupArchiveName(name: string): boolean {
  return /^bitkey_backup_.+\.zip$/i.test(String(name || '').trim());
}

// deep1440: AWS SigV4 URI encoding — everything except
// A-Za-z0-9-_.~ is percent-encoded (encodeURIComponent leaves
// !'()* bare, which S3 canonicalization does not accept).
export function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`);
}

function encodePathSegments(path: string): string {
  return path
    .split('/')
    .filter(Boolean)
    .map((segment) => awsUriEncode(segment))
    .join('/');
}

function trimSlashes(value: string): string {
  let next = String(value || '');
  while (next.startsWith('/')) next = next.slice(1);
  while (next.endsWith('/')) next = next.slice(0, -1);
  return next;
}

function trimTrailingSlashes(value: string): string {
  let next = String(value || '');
  while (next.endsWith('/')) next = next.slice(0, -1);
  return next;
}

function buildJoinedPath(...segments: string[]): string {
  return segments.map(trimSlashes).filter(Boolean).join('/');
}

function normalizeRelativePath(path: string): string {
  const normalized = trimSlashes(path).replace(/\\/g, '/');
  if (!normalized) return '';
  if (normalized.length > 1024) {
    throw new Error('Invalid remote backup path');
  }
  const parts = normalized.split('/').filter(Boolean);
  for (const part of parts) {
    // Percent-encoded dot/slash segments (%2e%2e, %2f) must not
    // slip past the raw check and collapse outside the configured
    // prefix after a downstream decode; control chars never belong
    // in a remote path either.
    let decoded: string;
    try {
      decoded = decodeURIComponent(part);
    } catch {
      throw new Error('Invalid remote backup path');
    }
    if (decoded === '.' || decoded === '..'
      || decoded.includes('/') || decoded.includes('\\')
      || /[\u0000-\u001F\u007F]/.test(decoded)) {
      throw new Error('Invalid remote backup path');
    }
  }
  return parts.join('/');
}

// deep1200: an empty (or whitespace/slashes-only) path is never a
// valid backup file target. Listing the destination root with ''
// stays legal; download/upload/delete/exists/stat must name a file,
// otherwise the request silently targets the destination root/dir.
function requireNonEmptyBackupPath(path: string): string {
  const normalized = normalizeRelativePath(path);
  if (!normalized || !normalized.trim()) {
    throw new Error('Backup path is required');
  }
  return normalized;
}

// deep1800: a remote listing entry containing a '.'/'..' segment is
// skipped individually; parentPath()/normalizeRelativePath() throw on
// such segments, which used to fail the whole listing.
function hasDotSegment(path: string): boolean {
  return path.replace(/\\/g, '/').split('/').some((part) => part === '.' || part === '..');
}

// deep14640: a listing entry carrying a backslash or control
// character is skipped individually — normalizeRelativePath would
// rewrite '\' to '/' downstream, so acting on the listed path
// could target a different object than the one listed.
function hasUnsafeListEntryChars(path: string): boolean {
  return /[\\\u0000-\u001F\u007F]/.test(path);
}

// deep21840: an S3 listing entry whose relative path carries an
// empty segment (leading '/', '//' inside, or a trailing '/' on a
// file key) is an alias of a different object once downstream
// normalization collapses the extra slashes — acting on the listed
// path could target that other object. Skip it individually
// instead of normalizing it into the listing. A CommonPrefixes
// entry legitimately ends in exactly one '/', so that single
// trailing slash is allowed there.
function hasEmptyListSegment(path: string, allowTrailingSlash: boolean): boolean {
  const value = allowTrailingSlash && path.endsWith('/') ? path.slice(0, -1) : path;
  return value.split('/').some((part) => part === '');
}

function basename(path: string): string {
  const normalized = trimSlashes(path);
  if (!normalized) return '';
  const parts = normalized.split('/').filter(Boolean);
  return parts[parts.length - 1] || '';
}

function parentPath(path: string): string | null {
  const normalized = normalizeRelativePath(path);
  if (!normalized) return null;
  const parts = normalized.split('/');
  parts.pop();
  return parts.length ? parts.join('/') : '';
}

function sortRemoteItems(items: RemoteBackupItem[]): RemoteBackupItem[] {
  return items.slice().sort((a, b) => {
    const aIsAttachmentsDir = a.isDirectory && a.name === 'attachments';
    const bIsAttachmentsDir = b.isDirectory && b.name === 'attachments';
    if (aIsAttachmentsDir !== bIsAttachmentsDir) return aIsAttachmentsDir ? -1 : 1;
    if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
    return a.name.localeCompare(b.name, 'en');
  });
}

export function decodeXmlText(value: string): string {
  // CDATA sections carry literal text: entity references inside them
  // must NOT be decoded. Split first, decode only the non-CDATA parts.
  return value.split(/(<!\[CDATA\[[\s\S]*?\]\]>)/g).map((part) => {
    if (part.startsWith('<![CDATA[')) return part.slice(9, -3);
    return decodeXmlEntities(part);
  }).join('');
}

function decodeXmlEntities(value: string): string {
  // deep1080: full predefined set + numeric character references
  // (decimal/hex), bounded to valid scalar values.
  return value.replace(/&(amp|lt|gt|quot|apos|#\d{1,7}|#x[0-9a-fA-F]{1,6});/g, (_match, entity: string) => {
    switch (entity) {
      case 'amp': return '&';
      case 'lt': return '<';
      case 'gt': return '>';
      case 'quot': return '"';
      case 'apos': return "'";
      default: {
        const code = entity.startsWith('#x')
          ? parseInt(entity.slice(2), 16)
          : parseInt(entity.slice(1), 10);
        return Number.isInteger(code) && code > 0 && code <= 0x10ffff
          && !(code >= 0xd800 && code <= 0xdfff)
          ? String.fromCodePoint(code)
          : _match;
      }
    }
  });
}

function parseContentLengthHeader(response: Response): number | null {
  const raw = response.headers.get('Content-Length');
  if (raw === null || raw.trim() === '') return null;
  const size = Number(raw);
  return Number.isSafeInteger(size) && size >= 0 ? size : null;
}

function parseHttpDate(value: string): string | null {
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : null;
}

const XML_KNOWN_TAG_LIST = [
  'response',
  'href',
  'resourcetype',
  'getcontentlength',
  'getlastmodified',
  'commonprefixes',
  'prefix',
  'contents',
  'key',
  'size',
  'lastmodified',
  'nextcontinuationtoken',
  'istruncated',
] as const;
type XmlKnownTag = (typeof XML_KNOWN_TAG_LIST)[number];
const XML_KNOWN_TAGS: ReadonlySet<string> = new Set(XML_KNOWN_TAG_LIST);
// Bounded so a hostile server cannot force unbounded work or memory even
// though the raw response is already capped.
const XML_MAX_BLOCKS = 10_000;

// Static literal patterns per allowlisted tag: no runtime string (and
// therefore no user input) ever becomes a regex source. Keyed by the tag
// union so adding a tag to XML_KNOWN_TAG_LIST without a pattern (or vice
// versa) is a compile error.
const XML_TAG_PATTERNS: Record<XmlKnownTag, { open: RegExp; close: RegExp }> = {
  response: { open: /<(?:[^:>\s]+:)?response(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?response\s*>/gi },
  href: { open: /<(?:[^:>\s]+:)?href(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?href\s*>/gi },
  resourcetype: { open: /<(?:[^:>\s]+:)?resourcetype(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?resourcetype\s*>/gi },
  getcontentlength: { open: /<(?:[^:>\s]+:)?getcontentlength(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?getcontentlength\s*>/gi },
  getlastmodified: { open: /<(?:[^:>\s]+:)?getlastmodified(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?getlastmodified\s*>/gi },
  commonprefixes: { open: /<(?:[^:>\s]+:)?commonprefixes(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?commonprefixes\s*>/gi },
  prefix: { open: /<(?:[^:>\s]+:)?prefix(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?prefix\s*>/gi },
  contents: { open: /<(?:[^:>\s]+:)?contents(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?contents\s*>/gi },
  key: { open: /<(?:[^:>\s]+:)?key(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?key\s*>/gi },
  size: { open: /<(?:[^:>\s]+:)?size(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?size\s*>/gi },
  lastmodified: { open: /<(?:[^:>\s]+:)?lastmodified(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?lastmodified\s*>/gi },
  nextcontinuationtoken: { open: /<(?:[^:>\s]+:)?nextcontinuationtoken(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?nextcontinuationtoken\s*>/gi },
  // deep1680: without this entry extractXmlFirst('IsTruncated') always
  // returned null and the truncated-without-token check below was dead.
  istruncated: { open: /<(?:[^:>\s]+:)?istruncated(?=[\s>])/gi, close: /<\/(?:[^:>\s]+:)?istruncated\s*>/gi },
};

// Linear scan: find each opening tag, then the next matching closing tag.
// No backtracking regex is involved, so unclosed tags cost O(n) each pass.
function extractXmlBlocks(xml: string, tagName: string): string[] {
  const tag = tagName.toLowerCase();
  if (!XML_KNOWN_TAGS.has(tag)) return [];
  const patterns = XML_TAG_PATTERNS[tag as XmlKnownTag];
  const blocks: string[] = [];
  const openPattern = patterns.open;
  let searchFrom = 0;
  while (blocks.length < XML_MAX_BLOCKS) {
    openPattern.lastIndex = searchFrom;
    const open = openPattern.exec(xml);
    if (!open) break;
    const tagEnd = xml.indexOf('>', open.index);
    if (tagEnd === -1) break;
    if (xml[tagEnd - 1] === '/') {
      blocks.push('');
      searchFrom = tagEnd + 1;
      continue;
    }
    const closePattern = patterns.close;
    closePattern.lastIndex = tagEnd + 1;
    const close = closePattern.exec(xml);
    if (!close) break;
    blocks.push(xml.slice(tagEnd + 1, close.index));
    searchFrom = close.index + close[0].length;
  }
  if (blocks.length >= XML_MAX_BLOCKS) {
    // Fail closed instead of silently truncating: a partial listing
    // presented as complete would drive retention/orphan pruning on
    // false data (the S3 path already throws past its item cap).
    openPattern.lastIndex = searchFrom;
    if (openPattern.exec(xml)) {
      throw new Error('Remote listing item limit exceeded');
    }
  }
  return blocks;
}

function extractXmlFirst(xml: string, tagName: string): string | null {
  const tag = tagName.toLowerCase();
  if (!XML_KNOWN_TAGS.has(tag)) return null;
  const blocks = extractXmlBlocks(xml, tagName);
  for (const block of blocks) {
    if (block) return decodeXmlText(block.trim());
  }
  return null;
}

async function sha256Hex(value: Uint8Array | string): Promise<string> {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256Raw(keyBytes: Uint8Array, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return new Uint8Array(signature);
}

// RFC 7617: the userid must not contain a colon (the first colon splits
// userid from password), and credentials are UTF-8 before base64
// (RFC 7617 charset). Plain btoa() throws on any non-Latin-1 character,
// which broke WebDAV backups for CJK/emoji usernames and passwords.
export function toBasicAuthHeader(username: string, password: string): string {
  if (username.includes(':')) throw new Error('WebDAV username must not contain a colon');
  const bytes = new TextEncoder().encode(`${username}:${password}`);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return `Basic ${btoa(binary)}`;
}

function buildCanonicalQueryString(url: URL): string {
  const params = Array.from(url.searchParams.entries()).sort(([aKey, aValue], [bKey, bValue]) => {
    if (aKey === bKey) return aValue.localeCompare(bValue);
    return aKey.localeCompare(bKey);
  });
  return params
    .map(([key, value]) => `${awsUriEncode(key)}=${awsUriEncode(value)}`)
    .join('&');
}

async function buildAwsV4Authorization(
  method: string,
  url: URL,
  headers: Record<string, string>,
  payloadHashHex: string,
  accessKeyId: string,
  secretAccessKey: string,
  region: string
): Promise<string> {
  const amzDate = headers['x-amz-date'];
  const shortDate = amzDate.slice(0, 8);
  const headerEntries = Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value] as const).sort(([a], [b]) => a.localeCompare(b));
  const canonicalHeaders = headerEntries
    .map(([name, value]) => `${name}:${String(value).trim().replace(/\s+/g, ' ')}`)
    .join('\n');
  const signedHeaders = headerEntries.map(([name]) => name).join(';');
  const canonicalRequest = [
    method.toUpperCase(),
    // pathname is already percent-encoded; only the sub-delims
    // encodeURIComponent/URL leave bare still need encoding.
    (url.pathname || '/').replace(/[!'()*]/g,
      (char) => `%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`),
    buildCanonicalQueryString(url),
    `${canonicalHeaders}\n`,
    signedHeaders,
    payloadHashHex,
  ].join('\n');
  const credentialScope = `${shortDate}/${region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = await hmacSha256Raw(new TextEncoder().encode(`AWS4${secretAccessKey}`), shortDate);
  const kRegion = await hmacSha256Raw(kDate, region);
  const kService = await hmacSha256Raw(kRegion, 's3');
  const kSigning = await hmacSha256Raw(kService, 'aws4_request');
  const signatureBytes = await hmacSha256Raw(kSigning, stringToSign);
  const signature = Array.from(signatureBytes).map((byte) => byte.toString(16).padStart(2, '0')).join('');

  return `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
}

/** Destination config completeness, shared by the run path and the
 * pre-step-up read-only precheck (deep23040). */
export function ensureDestinationConfigReady(destination: BackupDestinationRecord): void {
  if (destination.type === 'webdav') {
    const config = destination.destination as WebDavConfig;
    if (!String(config.baseUrl || '').trim()) throw new Error('WebDAV server URL is required');
    if (!String(config.username || '').trim()) throw new Error('WebDAV username is required');
    if (String(config.username).includes(':')) throw new Error('WebDAV username must not contain a colon');
    if (!String(config.password || '')) throw new Error('WebDAV password is required');
    // Defense in depth for destinations that bypassed settings
    // normalization (legacy stored values, direct callers): a '..' segment
    // must never reach URL joining.
    assertSafeBackupRootPath(String(config.remotePath || ''), 'WebDAV remote path');
    return;
  }
  if (destination.type === 's3') {
    const config = destination.destination as S3Config;
    assertSafeBackupRootPath(String(config.rootPath || ''), 'S3 root path');
    if (!String(config.endpoint || '').trim()) throw new Error('S3 endpoint is required');
    if (!String(config.bucket || '').trim()) throw new Error('S3 bucket is required');
    if (!String(config.accessKeyId || '').trim()) throw new Error('S3 access key is required');
    if (!String(config.secretAccessKey || '')) throw new Error('S3 secret key is required');
  }
}

function buildWebDavUrl(baseUrl: string, relativePath: string): string {
  const trimmedBase = trimTrailingSlashes(baseUrl);
  const normalized = normalizeRelativePath(relativePath);
  return normalized ? `${trimmedBase}/${encodePathSegments(normalized)}` : trimmedBase;
}

function webDavFullPath(config: WebDavBackupDestination, relativePath: string): string {
  return buildJoinedPath(config.remotePath, normalizeRelativePath(relativePath));
}

async function ensureWebDavDirectory(config: WebDavBackupDestination, directoryPath: string, authHeader: string): Promise<void> {
  const segments = trimSlashes(directoryPath).split('/').filter(Boolean);
  let current = '';
  for (const segment of segments) {
    current = buildJoinedPath(current, segment);
    const url = buildWebDavUrl(config.baseUrl, current);
    const response = await fetchBackup(config.approvedOrigin, url, {
      method: 'MKCOL',
      headers: {
        Authorization: authHeader,
      },
    });
    if ([200, 201, 204, 405].includes(response.status)) continue;
    throw new Error(`WebDAV directory creation failed: ${response.status}`);
  }
}

async function ensureWebDavDirectoryCached(
  config: WebDavBackupDestination,
  directoryPath: string,
  authHeader: string,
  ensuredDirectories: Set<string>
): Promise<void> {
  const segments = trimSlashes(directoryPath).split('/').filter(Boolean);
  let current = '';
  for (const segment of segments) {
    current = buildJoinedPath(current, segment);
    if (ensuredDirectories.has(current)) continue;
    const url = buildWebDavUrl(config.baseUrl, current);
    const response = await fetchBackup(config.approvedOrigin, url, {
      method: 'MKCOL',
      headers: {
        Authorization: authHeader,
      },
    });
    if ([200, 201, 204, 405].includes(response.status)) {
      ensuredDirectories.add(current);
      continue;
    }
    throw new Error(`WebDAV directory creation failed: ${response.status}`);
  }
}

async function putToWebDav(
  config: WebDavBackupDestination,
  relativePath: string,
  bytes: Uint8Array,
  options: RemoteBackupFilePutOptions = {},
  ensuredDirectories?: Set<string>
): Promise<void> {
  const authHeader = toBasicAuthHeader(config.username, config.password);
  const remoteFilePath = buildJoinedPath(config.remotePath, relativePath);
  const remoteDir = parentPath(remoteFilePath);

  if (remoteDir) {
    if (ensuredDirectories) {
      await ensureWebDavDirectoryCached(config, remoteDir, authHeader, ensuredDirectories);
    } else {
      await ensureWebDavDirectory(config, remoteDir, authHeader);
    }
  }

  const response = await fetchBackup(config.approvedOrigin, buildWebDavUrl(config.baseUrl, remoteFilePath), {
    method: 'PUT',
    headers: {
      Authorization: authHeader,
      'Content-Type': options.contentType || 'application/octet-stream',
      'Content-Length': String(bytes.byteLength),
    },
    body: bytes,
  });

  // deep4800: 207 multistatus can carry per-resource failures (same
  // as DELETE below); response.ok covers 207, so without this an
  // unstored archive/blob/index was reported as uploaded.
  if (response.status === 207) {
    throw new Error('WebDAV upload failed: 207 multistatus');
  }
  if (!response.ok) {
    throw new Error(`WebDAV upload failed: ${response.status}`);
  }
}

async function uploadToWebDav(config: WebDavBackupDestination, archive: Uint8Array, fileName: string): Promise<BackupUploadResult> {
  await putToWebDav(config, fileName, archive, { contentType: 'application/zip' });
  return {
    provider: 'webdav',
    remotePath: buildJoinedPath(config.remotePath, fileName),
  };
}

function parseWebDavResponsePath(baseUrl: string, href: string): string {
  const base = new URL(baseUrl);
  const target = new URL(href, base);
  // deep1440: an href pointing at another origin is not an entry of
  // this destination, whatever its path looks like.
  if (target.origin !== base.origin) throw new Error('WebDAV href origin mismatch');
  // deep14640: an encoded slash/backslash (%2f/%5c) inside a path
  // segment must be refused before decoding — decoded, it would
  // forge extra segments and alias the entry to a different
  // object than the one the server listed.
  if (/%2f|%5c/i.test(target.pathname)) throw new Error('WebDAV href has encoded separator');
  const basePath = trimSlashes(decodeURIComponent(base.pathname));
  const entryPath = trimSlashes(decodeURIComponent(target.pathname));
  if (!basePath) return entryPath;
  if (entryPath === basePath) return '';
  // deep2400: an href outside the destination base path is not an
  // entry of this destination; aliasing it to a relative path made
  // list/retention act on a different object than the one listed.
  if (!entryPath.startsWith(`${basePath}/`)) throw new Error('WebDAV href outside destination path');
  return entryPath.slice(basePath.length + 1);
}

async function listWebDavEntries(config: WebDavBackupDestination, relativePath: string): Promise<RemoteBackupListResult> {
  const currentPath = normalizeRelativePath(relativePath);
  const targetFullPath = webDavFullPath(config, currentPath);
  const authHeader = toBasicAuthHeader(config.username, config.password);
  const response = await fetchBackup(config.approvedOrigin, buildWebDavUrl(config.baseUrl, targetFullPath), {
    method: 'PROPFIND',
    headers: {
      Authorization: authHeader,
      Depth: '1',
      'Content-Type': 'application/xml; charset=utf-8',
    },
    body: `<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>`,
  });
  if (response.status === 404) {
    return {
      provider: 'webdav',
      currentPath,
      parentPath: parentPath(currentPath),
      items: [],
    };
  }
  if (!response.ok) {
    throw new Error(`WebDAV listing failed: ${response.status}`);
  }

  const xml = new TextDecoder().decode(await readBackupResponse(response, BACKUP_LIST_MAX_BYTES));
  // deep3240: a 200 error/login page is not an empty listing —
  // treating it as one would prune/orphan-scan on false emptiness.
  if (!/<(?:[^:>]+:)?multistatus[\s>]/i.test(xml)) {
    throw new Error('WebDAV listing failed: response is not a multistatus document');
  }
  const rootFullPath = trimSlashes(config.remotePath);
  const items: RemoteBackupItem[] = [];
  for (const block of extractXmlBlocks(xml, 'response')) {
    const href = extractXmlFirst(block, 'href');
    if (!href) continue;
    let fullPath: string;
    try {
      fullPath = trimSlashes(parseWebDavResponsePath(config.baseUrl, href));
    } catch {
      continue; // deep1080: one malformed href must not fail the listing
    }
    if (!fullPath) continue;
    if (fullPath === targetFullPath) continue;
    if (rootFullPath && !(fullPath === rootFullPath || fullPath.startsWith(`${rootFullPath}/`))) continue;
    const relative = rootFullPath
      ? fullPath === rootFullPath
        ? ''
        : fullPath.slice(rootFullPath.length + 1)
      : fullPath;
    if (!relative || hasDotSegment(relative) || hasUnsafeListEntryChars(relative)) continue;
    let directParent: string | null;
    try {
      directParent = parentPath(relative);
    } catch {
      continue; // one malformed entry must not poison the listing
    }
    if ((directParent || '') !== currentPath) continue;

    const resourceTypeBlock = extractXmlFirst(block, 'resourcetype') || '';
    const isDirectory = /<(?:[^:>]+:)?collection\b/i.test(resourceTypeBlock);
    const sizeRaw = extractXmlFirst(block, 'getcontentlength');
    const modifiedAtRaw = extractXmlFirst(block, 'getlastmodified');
    items.push({
      path: relative,
      name: basename(relative) || relative,
      isDirectory,
      size: !isDirectory && sizeRaw && sizeRaw.trim() !== ''
        && Number.isSafeInteger(Number(sizeRaw)) && Number(sizeRaw) >= 0
        ? Number(sizeRaw) : null,
      modifiedAt: modifiedAtRaw ? parseHttpDate(modifiedAtRaw) : null,
    });
  }

  // deep840: a hostile/buggy server repeating entries must not
  // multiply retention or orphan-scan work.
  const seenPaths = new Set<string>();
  const deduped = items.filter((item) => {
    if (seenPaths.has(item.path)) return false;
    seenPaths.add(item.path);
    return true;
  });
  return {
    provider: 'webdav',
    currentPath,
    parentPath: parentPath(currentPath),
    items: sortRemoteItems(deduped),
  };
}

async function downloadFromWebDav(config: WebDavBackupDestination, relativePath: string, maxBytes?: number): Promise<RemoteBackupFile> {
  const normalized = normalizeRelativePath(relativePath);
  if (!normalized || normalized.endsWith('/')) {
    throw new Error('Please select a backup file');
  }
  const authHeader = toBasicAuthHeader(config.username, config.password);
  const remotePath = webDavFullPath(config, normalized);
  const response = await fetchBackup(config.approvedOrigin, buildWebDavUrl(config.baseUrl, remotePath), {
    method: 'GET',
    headers: {
      Authorization: authHeader,
    },
  });
  if (!response.ok) {
    throw new Error(`WebDAV download failed: ${response.status}`);
  }
  return {
    provider: 'webdav',
    remotePath: normalized,
    fileName: basename(normalized) || 'backup.zip',
    contentType: String(response.headers.get('Content-Type') || 'application/zip').trim() || 'application/zip',
    bytes: await readBackupResponse(response, Math.min(BACKUP_DOWNLOAD_MAX_BYTES, maxBytes ?? BACKUP_DOWNLOAD_MAX_BYTES)),
  };
}

async function deleteFromWebDav(config: WebDavBackupDestination, relativePath: string): Promise<void> {
  const authHeader = toBasicAuthHeader(config.username, config.password);
  const remotePath = webDavFullPath(config, relativePath);
  const response = await fetchBackup(config.approvedOrigin, buildWebDavUrl(config.baseUrl, remotePath), {
    method: 'DELETE',
    headers: {
      Authorization: authHeader,
    },
  });
  // deep3480: 207 multistatus can carry per-resource failures.
  if (response.status === 207) {
    throw new Error('WebDAV delete failed: 207 multistatus');
  }
  if (!response.ok && response.status !== 404) {
    throw new Error(`WebDAV delete failed: ${response.status}`);
  }
}

async function existsInWebDav(config: WebDavBackupDestination, relativePath: string): Promise<boolean> {
  return (await statWebDavFile(config, relativePath)) !== null;
}

async function statWebDavFile(config: WebDavBackupDestination, relativePath: string): Promise<RemoteBackupFileStat | null> {
  const authHeader = toBasicAuthHeader(config.username, config.password);
  const remotePath = webDavFullPath(config, relativePath);
  const response = await fetchBackup(config.approvedOrigin, buildWebDavUrl(config.baseUrl, remotePath), {
    method: 'HEAD',
    headers: {
      Authorization: authHeader,
    },
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(`WebDAV existence check failed: ${response.status}`);
  }
  const size = parseContentLengthHeader(response);
  return {
    provider: 'webdav',
    remotePath: normalizeRelativePath(relativePath),
    size,
    modifiedAt: parseHttpDate(response.headers.get('Last-Modified') || ''),
  };
}

function s3ObjectUrl(config: S3BackupDestination, objectKey: string): URL {
  return new URL(`${trimTrailingSlashes(s3BucketBaseUrl(config).toString())}/${encodePathSegments(objectKey)}`);
}

function normalizeS3ObjectKey(config: S3BackupDestination, relativePath: string): string {
  return buildJoinedPath(config.rootPath, normalizeRelativePath(relativePath));
}

async function signedS3Request(
  config: S3BackupDestination,
  method: 'GET' | 'PUT' | 'DELETE' | 'HEAD',
  url: URL,
  body?: Uint8Array,
  contentType?: string
): Promise<Response> {
  const payloadHashHex = await sha256Hex(body || new Uint8Array());
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const headers: Record<string, string> = {
    host: url.host,
    'x-amz-content-sha256': payloadHashHex,
    'x-amz-date': amzDate,
  };
  if (method === 'PUT') headers['content-type'] = contentType || 'application/octet-stream';

  const authorization = await buildAwsV4Authorization(
    method,
    url,
    headers,
    payloadHashHex,
    config.accessKeyId,
    config.secretAccessKey,
    config.region || 'auto'
  );

  return fetchBackup(config.approvedOrigin, url, {
    method,
    headers: {
      Authorization: authorization,
      'X-Amz-Content-Sha256': headers['x-amz-content-sha256'],
      'X-Amz-Date': headers['x-amz-date'],
      ...(method === 'PUT' ? { 'Content-Type': headers['content-type'] } : {}),
    },
    body,
  });
}

// deep3600: bounded 64 KiB prefix read shared by the S3 PUT/DELETE
// 200+XML <Error> checks. A hostile/buggy endpoint must not make us
// buffer an unbounded body just to look for an error document; the
// rest of the stream is cancelled, never drained.
async function readS3ResponsePrefix(response: Response): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < 64 * 1024) {
      const { done, value } = await reader.read();
      if (done) break;
      const bounded = value.byteLength > 64 * 1024 - total
        ? value.subarray(0, 64 * 1024 - total)
        : value;
      chunks.push(bounded);
      total += bounded.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
  const prefixBytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { prefixBytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(prefixBytes);
}

async function putToS3(
  config: S3BackupDestination,
  relativePath: string,
  bytes: Uint8Array,
  options: RemoteBackupFilePutOptions = {}
): Promise<void> {
  const objectKey = normalizeS3ObjectKey(config, relativePath);
  const url = s3ObjectUrl(config, objectKey);
  const response = await signedS3Request(config, 'PUT', url, bytes, options.contentType);

  if (!response.ok) {
    throw new Error(`S3 upload failed: ${response.status}`);
  }
  // Some S3-compatible stores answer a failed PUT with 200 and an XML
  // <Error> body. Trusting the status alone recorded the attachment
  // index generation for a write that never landed. A successful PUT
  // body is empty or a small XML receipt, so scan a bounded prefix.
  if (response.body) {
    const prefix = await readS3ResponsePrefix(response);
    if (/<(?:[^:>\s]+:)?Error[\s>]/.test(prefix)) {
      const code = prefix.match(/<(?:[^:>\s]+:)?Code[^>]*>([^<]{1,128})</)?.[1]?.trim();
      throw new Error(`S3 upload failed: 200 response carried an XML error${code ? ` (${code})` : ''}`);
    }
  }
}

async function uploadToS3(config: S3BackupDestination, archive: Uint8Array, fileName: string): Promise<BackupUploadResult> {
  await putToS3(config, fileName, archive, { contentType: 'application/zip' });
  return {
    provider: 's3',
    remotePath: normalizeS3ObjectKey(config, fileName),
  };
}

async function listS3Entries(config: S3BackupDestination, relativePath: string): Promise<RemoteBackupListResult> {
  const currentPath = normalizeRelativePath(relativePath);
  const targetPrefixBase = normalizeS3ObjectKey(config, currentPath);
  const targetPrefix = trimSlashes(targetPrefixBase) ? `${trimSlashes(targetPrefixBase)}/` : '';
  const rootPrefix = trimSlashes(config.rootPath);
  // deep23040: dedupe during accumulation (a buggy endpoint
  // repeating entries across pages must not inflate the count);
  // the item cap below applies to the deduped size. Last wins,
  // matching the previous end-of-listing dedupe.
  const items = new Map<string, RemoteBackupItem>();
  let continuationToken = '';
  const seenTokens = new Set<string>();
  // deep2160: total listing byte budget across pages (each page is
  // already capped; 100 pages of them was not).
  let totalListBytes = 0;

  do {
    const url = s3BucketBaseUrl(config);
    url.searchParams.set('list-type', '2');
    url.searchParams.set('max-keys', '1000');
    url.searchParams.set('delimiter', '/');
    if (targetPrefix) url.searchParams.set('prefix', targetPrefix);
    if (continuationToken) url.searchParams.set('continuation-token', continuationToken);

    const response = await signedS3Request(config, 'GET', url);
    if (!response.ok) {
      throw new Error(`S3 listing failed: ${response.status}`);
    }

    const pageBytes = await readBackupResponse(response, BACKUP_LIST_MAX_BYTES);
    totalListBytes += pageBytes.byteLength;
    if (totalListBytes > 32 * 1024 * 1024) {
      throw new Error('S3 listing total size limit exceeded');
    }
    const xml = new TextDecoder().decode(pageBytes);
    // deep3240: see WebDAV — a 200 error page is not an empty bucket.
    if (!/<(?:[^:>]+:)?ListBucketResult[\s>]/i.test(xml)) {
      throw new Error('S3 listing failed: response is not a ListBucketResult document');
    }

    for (const prefix of extractXmlBlocks(xml, 'CommonPrefixes')) {
      // deep21840: keep the raw prefix — trimming slashes first
      // would normalize empty-segment aliases into real entries.
      // Only the exact configured root is stripped; extra slashes
      // in the relative remainder mark the entry as an alias.
      const fullPrefix = extractXmlFirst(prefix, 'Prefix') || '';
      if (!fullPrefix) continue;
      const relative = rootPrefix
        ? fullPrefix === rootPrefix
          ? ''
          : fullPrefix.startsWith(`${rootPrefix}/`)
            ? fullPrefix.slice(rootPrefix.length + 1)
            : ''
        : fullPrefix;
      if (!relative || hasEmptyListSegment(relative, true)) continue;
      const itemPath = relative.endsWith('/') ? relative.slice(0, -1) : relative;
      if (!itemPath) continue;
      if (hasDotSegment(itemPath) || hasUnsafeListEntryChars(itemPath)) continue;
      let prefixParent: string | null;
      try {
        prefixParent = parentPath(itemPath);
      } catch {
        continue; // one malformed entry must not poison the listing
      }
      if ((prefixParent || '') !== currentPath) continue;
      items.set(`d:${itemPath}`, {
        path: itemPath,
        name: basename(itemPath) || itemPath,
        isDirectory: true,
        size: null,
        modifiedAt: null,
      });
    }

    for (const content of extractXmlBlocks(xml, 'Contents')) {
      // deep21840: raw key, same alias rule as CommonPrefixes
      // above; a file key gets no trailing-slash allowance.
      const fullKey = extractXmlFirst(content, 'Key') || '';
      if (!fullKey || (targetPrefix && fullKey === targetPrefix)) continue;
      const relative = rootPrefix
        ? fullKey.startsWith(`${rootPrefix}/`)
          ? fullKey.slice(rootPrefix.length + 1)
          : ''
        : fullKey;
      const normalizedRelative = relative;
      if (!normalizedRelative || hasEmptyListSegment(normalizedRelative, false)
        || hasDotSegment(normalizedRelative)
        || hasUnsafeListEntryChars(normalizedRelative)) continue;
      let contentParent: string | null;
      try {
        contentParent = parentPath(normalizedRelative);
      } catch {
        continue; // one malformed entry must not poison the listing
      }
      if ((contentParent || '') !== currentPath) continue;
      items.set(`f:${normalizedRelative}`, {
        path: normalizedRelative,
        name: basename(normalizedRelative) || normalizedRelative,
        isDirectory: false,
        size: (() => { const raw = extractXmlFirst(content, 'Size');
          const n = raw === null || raw.trim() === '' ? NaN : Number(raw);
          return Number.isSafeInteger(n) && n >= 0 ? n : null; })(),
        modifiedAt: parseHttpDate(extractXmlFirst(content, 'LastModified') || '') || null,
      });
    }

    if (items.size > MAX_S3_LIST_ITEMS) {
      throw new Error('S3 listing item limit exceeded');
    }
    continuationToken = extractXmlFirst(xml, 'NextContinuationToken') || '';
    // deep2040: a hostile/buggy endpoint must not make us echo an
    // unbounded token back in the next signed request URL.
    if (continuationToken.length > 8192) {
      throw new Error('S3 listing continuation token too large');
    }
    // deep1560: a truncated listing with no continuation token is an
    // incomplete listing, not the end — never present it as complete
    // (retention/pruning decisions rest on this list).
    if (!continuationToken
      && (extractXmlFirst(xml, 'IsTruncated') || '').trim().toLowerCase() === 'true') {
      throw new Error('S3 listing truncated without continuation token');
    }
    if (continuationToken) {
      if (seenTokens.has(continuationToken) || seenTokens.size >= 100) {
        throw new Error('S3 listing pagination limit exceeded');
      }
      seenTokens.add(continuationToken);
    }
  } while (continuationToken);

  return {
    provider: 's3',
    currentPath,
    parentPath: parentPath(currentPath),
    items: sortRemoteItems(Array.from(items.values())),
  };
}

async function downloadFromS3(config: S3BackupDestination, relativePath: string, maxBytes?: number): Promise<RemoteBackupFile> {
  const normalized = normalizeRelativePath(relativePath);
  if (!normalized || normalized.endsWith('/')) {
    throw new Error('Please select a backup file');
  }
  const objectKey = normalizeS3ObjectKey(config, normalized);
  const url = s3ObjectUrl(config, objectKey);
  const response = await signedS3Request(config, 'GET', url);
  if (!response.ok) {
    throw new Error(`S3 download failed: ${response.status}`);
  }
  return {
    provider: 's3',
    remotePath: normalized,
    fileName: basename(normalized) || 'backup.zip',
    contentType: String(response.headers.get('Content-Type') || 'application/zip').trim() || 'application/zip',
    bytes: await readBackupResponse(response, Math.min(BACKUP_DOWNLOAD_MAX_BYTES, maxBytes ?? BACKUP_DOWNLOAD_MAX_BYTES)),
  };
}

async function deleteFromS3(config: S3BackupDestination, relativePath: string): Promise<void> {
  const objectKey = normalizeS3ObjectKey(config, relativePath);
  const url = s3ObjectUrl(config, objectKey);
  const response = await signedS3Request(config, 'DELETE', url);
  if (!response.ok && response.status !== 404) {
    throw new Error(`S3 delete failed: ${response.status}`);
  }
  // deep3480: same 200+XML <Error> trap as PUT. deep3600: scan the
  // same bounded 64 KiB prefix instead of buffering the whole body;
  // a body read failure still counts as no error document, as before.
  if (response.ok && response.body) {
    const prefix = await readS3ResponsePrefix(response).catch(() => '');
    if (/<(?:[^:>\s]+:)?Error[\s>]/.test(prefix)) {
      throw new Error('S3 delete failed: 200 response carried an XML error');
    }
  }
}

async function existsInS3(config: S3BackupDestination, relativePath: string): Promise<boolean> {
  return (await statS3File(config, relativePath)) !== null;
}

async function statS3File(config: S3BackupDestination, relativePath: string): Promise<RemoteBackupFileStat | null> {
  const objectKey = normalizeS3ObjectKey(config, relativePath);
  const url = s3ObjectUrl(config, objectKey);
  const response = await signedS3Request(config, 'HEAD', url);
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(`S3 existence check failed: ${response.status}`);
  }
  const size = parseContentLengthHeader(response);
  return {
    provider: 's3',
    remotePath: normalizeRelativePath(relativePath),
    size,
    modifiedAt: parseHttpDate(response.headers.get('Last-Modified') || ''),
  };
}

interface ConfiguredDestinationAdapter {
  provider: 'webdav' | 's3';
  config: WebDavBackupDestination | S3BackupDestination;
  upload: (config: WebDavBackupDestination | S3BackupDestination, archive: Uint8Array, fileName: string) => Promise<BackupUploadResult>;
  putFile: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string, bytes: Uint8Array, options?: RemoteBackupFilePutOptions) => Promise<void>;
  list: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<RemoteBackupListResult>;
  download: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string, maxBytes?: number) => Promise<RemoteBackupFile>;
  deleteFile: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<void>;
  exists: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<boolean>;
  stat: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<RemoteBackupFileStat | null>;
}

export interface RemoteBackupTransferSession {
  provider: BackupDestinationType;
  uploadArchive(archive: Uint8Array, fileName: string): Promise<BackupUploadResult>;
  putFile(relativePath: string, bytes: Uint8Array, options?: RemoteBackupFilePutOptions): Promise<void>;
  list(relativePath: string): Promise<RemoteBackupListResult>;
  download(relativePath: string, maxBytes?: number): Promise<RemoteBackupFile>;
  deleteFile(relativePath: string): Promise<void>;
  exists(relativePath: string): Promise<boolean>;
  stat(relativePath: string): Promise<RemoteBackupFileStat | null>;
}

function resolveConfiguredDestinationAdapter(
  destination: BackupDestinationRecord,
  allowedHosts: string | undefined
): ConfiguredDestinationAdapter {
  ensureDestinationConfigReady(destination);
  const approvedOrigin = allowedBackupOrigin(destination, allowedHosts);

  if (destination.type === 'webdav') {
    return {
      provider: 'webdav',
      config: { ...destination.destination as WebDavConfig, approvedOrigin },
      upload: (config, archive, fileName) => uploadToWebDav(config as WebDavBackupDestination, archive, fileName),
      putFile: (config, relativePath, bytes, options) => putToWebDav(config as WebDavBackupDestination, relativePath, bytes, options),
      list: (config, relativePath) => listWebDavEntries(config as WebDavBackupDestination, relativePath),
      download: (config, relativePath, maxBytes) => downloadFromWebDav(config as WebDavBackupDestination, relativePath, maxBytes),
      deleteFile: (config, relativePath) => deleteFromWebDav(config as WebDavBackupDestination, relativePath),
      exists: (config, relativePath) => existsInWebDav(config as WebDavBackupDestination, relativePath),
      stat: (config, relativePath) => statWebDavFile(config as WebDavBackupDestination, relativePath),
    };
  }
  if (destination.type === 's3') {
    return {
      provider: 's3',
      config: { ...destination.destination as S3Config, approvedOrigin },
      upload: (config, archive, fileName) => uploadToS3(config as S3BackupDestination, archive, fileName),
      putFile: (config, relativePath, bytes, options) => putToS3(config as S3BackupDestination, relativePath, bytes, options),
      list: (config, relativePath) => listS3Entries(config as S3BackupDestination, relativePath),
      download: (config, relativePath, maxBytes) => downloadFromS3(config as S3BackupDestination, relativePath, maxBytes),
      deleteFile: (config, relativePath) => deleteFromS3(config as S3BackupDestination, relativePath),
      exists: (config, relativePath) => existsInS3(config as S3BackupDestination, relativePath),
      stat: (config, relativePath) => statS3File(config as S3BackupDestination, relativePath),
    };
  }

  throw new Error('Unsupported backup destination type');
}

export function createRemoteBackupTransferSession(destination: BackupDestinationRecord, allowedHosts: string | undefined): RemoteBackupTransferSession {
  const adapter = resolveConfiguredDestinationAdapter(destination, allowedHosts);
  const ensuredDirectories = adapter.provider === 'webdav' ? new Set<string>() : null;

  const putFile = async (relativePath: string, bytes: Uint8Array, options: RemoteBackupFilePutOptions = {}): Promise<void> => {
    const normalized = requireNonEmptyBackupPath(relativePath);
    if (adapter.provider === 'webdav' && ensuredDirectories) {
      await putToWebDav(adapter.config as WebDavBackupDestination, normalized, bytes, options, ensuredDirectories);
      return;
    }
    await adapter.putFile(adapter.config, normalized, bytes, options);
  };

  return {
    provider: adapter.provider,
    uploadArchive: async (archive: Uint8Array, fileName: string) => {
      await putFile(fileName, archive, { contentType: 'application/zip' });
      return {
        provider: adapter.provider,
        remotePath: adapter.provider === 'webdav'
          ? buildJoinedPath((adapter.config as WebDavBackupDestination).remotePath, fileName)
          : normalizeS3ObjectKey(adapter.config as S3BackupDestination, fileName),
      };
    },
    putFile,
    list: async (relativePath: string) => adapter.list(adapter.config, relativePath),
    download: async (relativePath: string, maxBytes?: number) =>
      adapter.download(adapter.config, requireNonEmptyBackupPath(relativePath), maxBytes),
    deleteFile: async (relativePath: string) => adapter.deleteFile(adapter.config, requireNonEmptyBackupPath(relativePath)),
    exists: async (relativePath: string) => adapter.exists(adapter.config, requireNonEmptyBackupPath(relativePath)),
    stat: async (relativePath: string) => adapter.stat(adapter.config, requireNonEmptyBackupPath(relativePath)),
  };
}

export async function uploadBackupArchive(
  destination: BackupDestinationRecord,
  archive: Uint8Array,
  fileName: string,
  allowedHosts: string | undefined
): Promise<BackupUploadResult> {
  return createRemoteBackupTransferSession(destination, allowedHosts).uploadArchive(archive, fileName);
}

export async function listRemoteBackupEntries(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<RemoteBackupListResult> {
  return createRemoteBackupTransferSession(destination, allowedHosts).list(relativePath);
}

export async function downloadRemoteBackupFile(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined, maxBytes?: number): Promise<RemoteBackupFile> {
  return createRemoteBackupTransferSession(destination, allowedHosts).download(requireNonEmptyBackupPath(relativePath), maxBytes);
}

export async function deleteRemoteBackupFile(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<void> {
  const normalized = ensureRemoteRestoreCandidate(relativePath);
  const session = createRemoteBackupTransferSession(destination, allowedHosts);
  await session.deleteFile(normalized);
  // deep4320: a 2xx delete is not proof (some providers answer success
  // without deleting); confirm the archive is actually gone.
  if (await session.stat(normalized)) {
    throw new Error('Remote backup archive still exists after delete');
  }
}

export async function remoteBackupFileExists(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<boolean> {
  const normalized = requireNonEmptyBackupPath(relativePath);
  return createRemoteBackupTransferSession(destination, allowedHosts).exists(normalized);
}

export async function uploadRemoteBackupFile(
  destination: BackupDestinationRecord,
  relativePath: string,
  bytes: Uint8Array,
  allowedHosts: string | undefined,
  options: RemoteBackupFilePutOptions = {}
): Promise<void> {
  const normalized = requireNonEmptyBackupPath(relativePath);
  await createRemoteBackupTransferSession(destination, allowedHosts).putFile(normalized, bytes, options);
}

/**
 * Archive recency for retention pruning (deep360 #4). Remote mtime is
 * attacker/storage-controlled: touching an old archive used to make
 * it "newest" and push genuinely newer history into the excess set.
 * Order by (1) the just-uploaded archive, (2) registration time from
 * the signed attachment index when both are known, (3) the timestamp
 * embedded in the archive file name at export. Remote mtime is never
 * consulted.
 */
export function backupArchiveFileNameTimeMs(name: string): number {
  const match = String(name || '').match(/bitkey_backup_(\d{8})_(\d{6})/i);
  if (!match) return 0;
  const [, date, time] = match;
  const year = Number(date.slice(0, 4));
  const month = Number(date.slice(4, 6));
  const day = Number(date.slice(6, 8));
  const hour = Number(time.slice(0, 2));
  const minute = Number(time.slice(2, 4));
  const second = Number(time.slice(4, 6));
  // Date.UTC silently rolls overflows over (month 13, Feb 30, hour 24),
  // which would let a forged name claim a different recency. Reject
  // out-of-range components, then round-trip to catch impossible dates
  // (Feb 29/30, Apr 31) and years Date.UTC remaps (0-99 -> 19xx).
  if (month < 1 || month > 12 || day < 1 || day > 31
    || hour > 23 || minute > 59 || second > 59) return 0;
  const parsed = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (!Number.isFinite(parsed.getTime())
    || parsed.getUTCFullYear() !== year
    || parsed.getUTCMonth() !== month - 1
    || parsed.getUTCDate() !== day
    || parsed.getUTCHours() !== hour
    || parsed.getUTCMinutes() !== minute
    || parsed.getUTCSeconds() !== second) return 0;
  return parsed.getTime();
}

/**
 * One effective time per archive (deep2760): registration time
 * when known, else the file-name timestamp, future-clamped to
 * now (deep6000: a future registeredAt — clock skew / crafted
 * manifest — pinned that archive as newest until the date
 * arrived, and retention deleted genuinely new archives as
 * excess; the rebuild path already clamps, sorting must too).
 * An unparseable/absent time is 0 (no usable age), never NaN.
 * Shared by recency ordering and the grandfather-anchor pick so
 * both judge age identically. Index values are untouched.
 */
export function effectiveBackupArchiveTimeMs(
  name: string,
  registeredAtMs?: ReadonlyMap<string, number>,
  nowMs: number = Date.now()
): number {
  const raw = registeredAtMs?.get(name) ?? backupArchiveFileNameTimeMs(name);
  if (!Number.isFinite(raw)) return 0;
  return Math.min(raw, nowMs);
}

export function compareBackupItemsByRecency(
  a: RemoteBackupItem,
  b: RemoteBackupItem,
  preferredFileName?: string,
  registeredAtMs?: ReadonlyMap<string, number>
): number {
  if (preferredFileName) {
    const aPreferred = a.name === preferredFileName ? 1 : 0;
    const bPreferred = b.name === preferredFileName ? 1 : 0;
    if (aPreferred !== bPreferred) return bPreferred - aPreferred;
  }
  const nowMs = Date.now();
  const aTime = effectiveBackupArchiveTimeMs(a.name, registeredAtMs, nowMs);
  const bTime = effectiveBackupArchiveTimeMs(b.name, registeredAtMs, nowMs);
  if (aTime !== bTime) return bTime - aTime;
  return b.name.localeCompare(a.name, 'en');
}

export interface PruneRemoteBackupArchivesResult {
  /** Archives actually deleted (excess archives whose delete succeeded). */
  prunedArchiveNames: string[];
  /** Archives still on the destination, including excess ones whose delete failed. */
  retainedArchiveNames: string[];
  /** Excess archives whose delete failed; they remain and count as retained. */
  failedArchiveNames: string[];
  /** Registered archives (per archiveAttachmentRefs) absent from the
   * destination listing and not pruned by this run. The caller
   * unregisters only duplicate copies among them (deep117840 C1);
   * a missing countable archive stays registered, fail-closed. */
  missingRegisteredNames: string[];
  /** Every non-directory name in the destination listing this run
   * judged, so the caller can confirm a duplicate is really gone
   * before unregistering it. */
  listedArchiveNames: string[];
  archivePruneError: string | null;
  deletedAttachmentBlobNames: string[];
  /** Blob listings/deletes that failed during the orphan scan. */
  attachmentPruneFailedCount: number;
  attachmentPruneError: string | null;
}

/** In-flight revalidation failed (key retired / destination changed /
 * restore started): abort the run phase, never fold into prune errors. */
export class BackupRunInvalidatedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BackupRunInvalidatedError';
  }
}

export interface PruneRemoteBackupArchivesOptions {
  /**
   * Attachment blob names referenced by each archive, keyed by archive
   * file name (maintained in the remote attachment index). Orphan blob
   * cleanup only runs when EVERY retained archive has an entry here:
   * a retained archive whose references are unknown (exported before the
   * index tracked them) may still need its external blobs, so deleting
   * "unreferenced" blobs then could break its restore.
   */
  archiveAttachmentRefs?: ReadonlyMap<string, readonly string[]>;
  /** Archive names this instance registered (uploaded+verified). When
   * provided, prune only ever deletes registered archives: a forged
   * same-pattern file with a future timestamp cannot push real history
   * into the excess set. Unregistered files are ignored entirely.
   * The caller passes the retention-countable set: a refs entry
   * outside it is a duplicate copy, whose absence from the listing
   * does not block orphan-blob cleanup (deep117840 C1). */
  registeredArchiveNames?: ReadonlySet<string>;
  /** Registration time (ms) per archive from the signed index; prune
   * ordering uses this / the file-name timestamp, never remote mtime. */
  archiveRegisteredAtMs?: ReadonlyMap<string, number>;
  /**
   * Lease renewal hook, awaited between scan/delete batches. The orphan
   * scan walks one remote directory per cipher, so on a large vault it
   * can outlive the backup runner lease unless the caller renews it;
   * batching exists so this hook gets regular chances to run.
   */
  keepAlive?: () => Promise<void>;
  /**
   * In-flight revalidation, awaited immediately before every delete
   * (each excess archive, and each cipher directory's orphan blobs).
   * The caller throws when the recovery key was retired or the
   * destination changed mid-run; that abort propagates — it is never
   * collected as a per-item delete failure — so pruning stops instead
   * of deleting from the old destination on stale authority.
   */
  assertStillValid?: () => Promise<void>;
  /** Legacy batching knob, kept for call-site compatibility; the
   * orphan scan is budget-chunked now (see orphanScanChunkRunner). */
  attachmentScanBatchSize?: number;
  /**
   * One bounded chunk of the orphan-blob scan. The caller injects
   * a delegate that runs the chunk in a separate Durable Object
   * instance (its own subrequest budget) instead of inline in
   * this request; prune loops it with keepAlive/assertStillValid
   * between chunks until the cursor is exhausted. Without it the
   * scan runs inline (fixtures, no DO binding).
   */
  orphanScanChunkRunner?: (
    referencedBlobNames: ReadonlySet<string>,
    cursor: OrphanedAttachmentBlobScanCursor | null
  ) => Promise<OrphanedAttachmentBlobScanChunkResult>;
  /** Called with the outcome so the caller can persist index updates. */
  onPruned?: (result: PruneRemoteBackupArchivesResult) => Promise<void>;
}

/** Resumable position in the orphan-blob scan: cipher directories
 * in sorted order, entries within a directory in sorted order.
 * afterEntry is the last orphan entry already processed (deleted
 * or failed — failures are counted, never retried in this scan)
 * in directory dirIndex, or null at a directory boundary. */
export interface OrphanedAttachmentBlobScanCursor {
  dirIndex: number;
  afterEntry: string | null;
}

export interface OrphanedAttachmentBlobScanChunkResult {
  deleted: string[];
  failedCount: number;
  errors: string[];
  /** Next position, or null when the scan is complete. Always
   * strictly ahead of the cursor the chunk was handed. */
  nextCursor: OrphanedAttachmentBlobScanCursor | null;
}

/**
 * External-request budget per orphan-scan chunk: the attachments
 * root listing counts 1, each cipher-directory listing 1, each
 * blob delete reserves 2 (delete + stat recheck). 36 keeps one
 * chunk far inside a Durable Object request's subrequest budget
 * while still clearing ~17 orphan blobs or ~35 empty directories
 * per chunk.
 */
export const ORPHANED_ATTACHMENT_BLOB_SCAN_CHUNK_BUDGET = 36;

function isSafeRemoteAttachmentBlobName(value: string): boolean {
  const parts = String(value || '').split('/');
  return parts.length === 2
    && parts.every((part) => part !== '.' && part !== '..' && /^[A-Za-z0-9._-]+$/.test(part));
}

const MAX_PRUNE_ERROR_SAMPLES = 5;

function pruneErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

/**
 * One bounded, resumable chunk of the orphan-blob cleanup:
 * delete external attachment blobs (attachments/<cipherId>/
 * <attachmentId>) that no retained archive references. Only the
 * exact two-segment blob shape this instance uploads is a
 * candidate; the index file and any unknown shape are left alone.
 *
 * The scan walks cipher directories (sorted) and their entries
 * (sorted) under an external-request budget — root listing 1,
 * directory listing 1, delete+stat reserved as 2 — and returns a
 * cursor the caller feeds back for the next chunk, so a vault
 * with thousands of cipher directories never has to fit one
 * request's subrequest budget. A directory is only started when
 * the remaining budget covers its listing plus one delete pair,
 * so every chunk either finishes or strictly advances the
 * cursor. Failures are collected per directory/blob instead of
 * aborting the scan: one unreadable directory must neither stop
 * cleanup of the rest nor be silently reported as success, and a
 * failed delete is counted and skipped past, never retried here.
 * The result carries the failure count and sample errors so the
 * caller can surface them (audit / run result) rather than
 * claiming a clean prune. A root-listing failure throws (the
 * scan could not even start); assertStillValid aborts propagate.
 */
export async function pruneOrphanedRemoteAttachmentBlobsChunk(
  destination: BackupDestinationRecord,
  allowedHosts: string | undefined,
  referencedBlobNames: ReadonlySet<string> | readonly string[],
  cursor: OrphanedAttachmentBlobScanCursor | null,
  budget: number = ORPHANED_ATTACHMENT_BLOB_SCAN_CHUNK_BUDGET,
  options: Pick<PruneRemoteBackupArchivesOptions, 'keepAlive' | 'assertStillValid'> = {}
): Promise<OrphanedAttachmentBlobScanChunkResult> {
  if (!Number.isSafeInteger(budget) || budget < 4) {
    // Root listing + directory listing + one delete pair is the
    // smallest chunk that can guarantee cursor progress.
    throw new Error('Orphan attachment blob scan chunk budget is too small');
  }
  if (cursor !== null && (!Number.isSafeInteger(cursor.dirIndex) || cursor.dirIndex < 0
    || (cursor.afterEntry !== null && typeof cursor.afterEntry !== 'string'))) {
    throw new Error('Orphan attachment blob scan cursor is invalid');
  }
  const referenced = referencedBlobNames instanceof Set
    ? referencedBlobNames : new Set(referencedBlobNames);
  const adapter = resolveConfiguredDestinationAdapter(destination, allowedHosts);
  const deleted: string[] = [];
  const errors: string[] = [];
  let failedCount = 0;
  const recordFailure = (where: string, error: unknown) => {
    failedCount += 1;
    if (errors.length < MAX_PRUNE_ERROR_SAMPLES) {
      errors.push(`${where}: ${pruneErrorMessage(error, 'Remote attachment blob cleanup failed')}`);
    }
  };

  let remaining = budget;
  const top = await adapter.list(adapter.config, 'attachments');
  remaining -= 1;
  // Code-unit order, matching the afterEntry cursor comparison
  // below: locale order would let the cursor skip or repeat
  // entries whose names sort differently under locale rules.
  const byName = (a: RemoteBackupItem, b: RemoteBackupItem) =>
    (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const cipherDirs = top.items
    .filter((item) => item.isDirectory
      && /^[A-Za-z0-9._-]+$/.test(item.name) && item.name !== '.' && item.name !== '..')
    .sort(byName);

  let dirIndex = cursor?.dirIndex ?? 0;
  let afterEntry = cursor?.afterEntry ?? null;
  while (dirIndex < cipherDirs.length) {
    // Reserve the directory listing plus one delete pair before
    // starting a directory; otherwise this chunk could spend its
    // last requests listing and return the cursor it was handed.
    if (remaining < 3) {
      return { deleted, failedCount, errors, nextCursor: { dirIndex, afterEntry } };
    }
    const item = cipherDirs[dirIndex];
    let listing;
    remaining -= 1;
    try {
      listing = await adapter.list(adapter.config, `attachments/${item.name}`);
    } catch (error) {
      recordFailure(`attachments/${item.name}`, error);
      dirIndex += 1;
      afterEntry = null;
      continue;
    }
    // Revalidate once per directory, immediately before its deletes:
    // a retirement/destination change during the previous directory
    // must stop this directory's deletes, not just the next chunk's.
    const orphanEntries = listing.items
      .filter((entry) => !entry.isDirectory
        && isSafeRemoteAttachmentBlobName(`${item.name}/${entry.name}`)
        && !referenced.has(`${item.name}/${entry.name}`)
        && (afterEntry === null || entry.name > afterEntry))
      .sort(byName);
    if (orphanEntries.length) await options.assertStillValid?.();
    let deletesSinceFencing = 0;
    let exhausted = false;
    for (const entry of orphanEntries) {
      if (remaining < 2) {
        exhausted = true;
        break;
      }
      // Re-fence every batch of deletes inside one large directory
      // (deep3240), not only at its start.
      if (deletesSinceFencing >= 25) {
        await options.keepAlive?.();
        await options.assertStillValid?.();
        deletesSinceFencing = 0;
      }
      deletesSinceFencing += 1;
      remaining -= 2;
      const blobName = `${item.name}/${entry.name}`;
      try {
        await adapter.deleteFile(adapter.config, `attachments/${blobName}`);
        // deep5760: stat recheck like archive prune — a fake-success
        // delete must keep the blob tracked in the index.
        if (await adapter.stat(adapter.config, `attachments/${blobName}`)) {
          throw new Error('Remote attachment blob still exists after delete');
        }
        deleted.push(blobName);
      } catch (error) {
        recordFailure(`attachments/${blobName}`, error);
      }
      afterEntry = entry.name;
    }
    if (exhausted) {
      return { deleted, failedCount, errors, nextCursor: { dirIndex, afterEntry } };
    }
    dirIndex += 1;
    afterEntry = null;
  }
  return { deleted, failedCount, errors, nextCursor: null };
}

function isOrphanScanCursorAhead(
  next: OrphanedAttachmentBlobScanCursor,
  previous: OrphanedAttachmentBlobScanCursor | null
): boolean {
  if (!previous) return next.dirIndex > 0 || next.afterEntry !== null;
  if (next.dirIndex !== previous.dirIndex) return next.dirIndex > previous.dirIndex;
  return (next.afterEntry ?? '') > (previous.afterEntry ?? '');
}

/**
 * Drive the orphan scan to completion chunk by chunk, renewing
 * the caller's lease and revalidating the run between chunks.
 * The cursor must strictly advance and the chunk count is capped,
 * so a buggy/foreign chunk runner can neither loop forever nor
 * silently re-scan (and re-delete) the same entries.
 */
async function pruneOrphanedRemoteAttachmentBlobs(
  destination: BackupDestinationRecord,
  allowedHosts: string | undefined,
  referencedBlobNames: ReadonlySet<string>,
  options: PruneRemoteBackupArchivesOptions
): Promise<{ deleted: string[]; failedCount: number; errors: string[] }> {
  const deleted: string[] = [];
  const errors: string[] = [];
  let failedCount = 0;
  let cursor: OrphanedAttachmentBlobScanCursor | null = null;
  const maxChunks = 10_000;
  for (let chunkIndex = 0; ; chunkIndex += 1) {
    if (chunkIndex >= maxChunks) {
      throw new Error('Remote attachment blob cleanup exceeded the chunk limit');
    }
    await options.keepAlive?.();
    await options.assertStillValid?.();
    const outcome: OrphanedAttachmentBlobScanChunkResult = options.orphanScanChunkRunner
      ? await options.orphanScanChunkRunner(referencedBlobNames, cursor)
      : await pruneOrphanedRemoteAttachmentBlobsChunk(
        destination, allowedHosts, referencedBlobNames, cursor,
        ORPHANED_ATTACHMENT_BLOB_SCAN_CHUNK_BUDGET, options);
    if (!outcome || !Array.isArray(outcome.deleted)
      || !outcome.deleted.every((name) => typeof name === 'string')
      || !Number.isSafeInteger(outcome.failedCount) || outcome.failedCount < 0
      || !Array.isArray(outcome.errors)
      || !outcome.errors.every((message) => typeof message === 'string')
      || (outcome.nextCursor !== null
        && (!Number.isSafeInteger(outcome.nextCursor.dirIndex)
          || outcome.nextCursor.dirIndex < 0
          || (outcome.nextCursor.afterEntry !== null
            && typeof outcome.nextCursor.afterEntry !== 'string')))) {
      throw new Error('Remote attachment blob cleanup chunk returned an invalid result');
    }
    deleted.push(...outcome.deleted);
    failedCount += outcome.failedCount;
    for (const message of outcome.errors) {
      if (errors.length < MAX_PRUNE_ERROR_SAMPLES) errors.push(message);
    }
    if (!outcome.nextCursor) break;
    if (!isOrphanScanCursorAhead(outcome.nextCursor, cursor)) {
      throw new Error('Remote attachment blob cleanup chunk did not advance its cursor');
    }
    cursor = outcome.nextCursor;
  }
  await options.keepAlive?.();
  return { deleted, failedCount, errors };
}

export async function pruneRemoteBackupArchives(
  destination: BackupDestinationRecord,
  retentionCount: number | null,
  allowedHosts: string | undefined,
  preferredFileName?: string,
  options: PruneRemoteBackupArchivesOptions = {}
): Promise<number> {
  // deep3480: retention null = keep every archive, but orphan
  // attachment blobs must still be reclaimed below.
  const adapter = resolveConfiguredDestinationAdapter(destination, allowedHosts);
  const listing = await adapter.list(adapter.config, '');
  // deep31440: the just-uploaded, verified archive must appear in
  // the listing. Its absence means the listing is incomplete
  // (eventual consistency / masked error), so retention math on it
  // could delete archives that are actually within retention.
  // Abort before any delete; the caller merges this as pruneError.
  if (preferredFileName
    && !listing.items.some((item) => !item.isDirectory && item.name === preferredFileName)) {
    throw new Error(
      `Remote backup listing does not contain the just-uploaded archive ${preferredFileName}; ` +
      'retention pruning aborted');
  }
  // deep2520: only canonical top-level names are prune candidates.
  // A listing entry whose name carries a path, padding or encoding
  // variant ("./x.zip", "x.zip ", "dir/x.zip") must not be counted
  // toward retention or deleted through a non-canonical path, and
  // duplicate listing rows for one archive count once (prune count
  // and retention math were inflated by repeats).
  const seenArchiveNames = new Set<string>();
  const backupFiles = listing.items
    .filter((item) => {
      if (item.isDirectory || !isBackupArchiveName(item.name)) return false;
      // deep2760: path must be exactly the canonical name, so a
      // listing row cannot redirect the delete to another object.
      if (item.path !== item.name
        || item.name !== item.name.trim() || item.name.includes('/')
        || item.name.includes('\\') || item.name.includes('\0')) return false;
      if (seenArchiveNames.has(item.name)) return false;
      seenArchiveNames.add(item.name);
      return !options.registeredArchiveNames
        || options.registeredArchiveNames.has(item.name)
        || item.name === preferredFileName;
    })
    .sort((a, b) => compareBackupItemsByRecency(a, b, preferredFileName, options.archiveRegisteredAtMs));
  const keepCount = retentionCount ?? Number.POSITIVE_INFINITY;
  const retained = backupFiles.slice(0, keepCount);
  // Grandfather anchor: the oldest countable archive with a
  // usable age is retained permanently, on top of the retention
  // count (retention N keeps N+1). Slow poisoning — each new
  // backup quietly replacing history until every retained
  // archive postdates the compromise/corruption — can then never
  // prune away the last pre-incident restore point; only manual
  // deletion removes the anchor. backupFiles is already the
  // countable set (registered representatives + the just-uploaded
  // archive), so an unregistered oldest file never becomes the
  // anchor and duplicates never count. An archive with no usable
  // age (effective time 0) cannot anchor: its age is unproven.
  // Retention null, count within retention, and a single archive
  // behave exactly as before (the anchor is already retained).
  if (retentionCount !== null && backupFiles.length > keepCount) {
    const nowMs = Date.now();
    let anchor: RemoteBackupItem | null = null;
    let anchorTimeMs = Number.POSITIVE_INFINITY;
    for (const item of backupFiles) {
      const timeMs = effectiveBackupArchiveTimeMs(
        item.name, options.archiveRegisteredAtMs, nowMs);
      // <= so equal-age ties resolve to the last in recency order,
      // deterministically the same archive every run.
      if (timeMs > 0 && timeMs <= anchorTimeMs) {
        anchor = item;
        anchorTimeMs = timeMs;
      }
    }
    if (anchor && !retained.includes(anchor)) retained.push(anchor);
  }
  const retainedNames = new Set(retained.map((item) => item.name));
  const excess = backupFiles.filter((item) => !retainedNames.has(item.name));

  // Delete excess archives one by one, collecting failures: a single
  // failed delete must not abort the rest, and a failed archive is still
  // on the destination, so it stays "retained" for blob-reference and
  // index purposes instead of being reported as pruned.
  const prunedArchiveNames: string[] = [];
  const failedArchiveNames: string[] = [];
  const archiveErrors: string[] = [];
  for (const item of excess) {
    await options.keepAlive?.();
    // Outside the try: a revalidation abort must stop the whole prune,
    // not be recorded as one more failed delete and continue deleting.
    await options.assertStillValid?.();
    try {
      await adapter.deleteFile(adapter.config, item.path);
      // deep4320: confirm with stat — a fake-success delete must keep
      // the archive retained (and its blobs referenced), not pruned.
      if (await adapter.stat(adapter.config, item.path)) {
        throw new Error('Remote backup archive still exists after delete');
      }
      prunedArchiveNames.push(item.name);
    } catch (error) {
      failedArchiveNames.push(item.name);
      if (archiveErrors.length < MAX_PRUNE_ERROR_SAMPLES) {
        archiveErrors.push(`${item.name}: ${pruneErrorMessage(error, 'Remote backup archive delete failed')}`);
      }
    }
  }
  const archivePruneError = failedArchiveNames.length
    ? `${failedArchiveNames.length} excess backup archive(s) could not be deleted: ${archiveErrors.join('; ')}`
    : null;
  const stillRetained = [
    ...retained,
    ...excess.filter((item) => failedArchiveNames.includes(item.name)),
  ];

  // Retention must also reclaim the external attachment blobs of pruned
  // archives (and of attachments deleted from the vault): without this
  // they accumulate on the destination forever. Runs even when no archive
  // was excess, since a blob can become orphaned while every archive is
  // still retained.
  let deletedAttachmentBlobNames: string[] = [];
  let attachmentPruneFailedCount = 0;
  let attachmentPruneError: string | null = null;
  const refs = options.archiveAttachmentRefs;
  // Archives present on the destination but NOT registered in the index
  // (uploaded by a previous instance, before registration existed, or
  // after an index rebuild) may still reference external blobs. Their
  // references are unknown, so no blob may be treated as orphaned while
  // such an archive remains — deleting "unreferenced" blobs then would
  // break that archive's restore. Archive pruning above is unaffected:
  // unregistered archives are never deleted either.
  // deep3240: ANY unregistered root .zip (renamed copy, other tool's
  // archive) may reference external blobs; not only the canonical
  // bitkey_backup_* pattern.
  const unregisteredArchiveNames = listing.items
    .filter((item) =>
      !item.isDirectory && /\.zip$/i.test(item.name)
      && item.path === item.name && !item.name.includes('/')
      && item.name !== preferredFileName
      && !(options.registeredArchiveNames?.has(item.name) ?? false)
      && !(refs?.has(item.name) ?? false)
      && !prunedArchiveNames.includes(item.name))
    .map((item) => item.name);
  // deep6000: a registered archive missing from this listing
  // (eventual consistency, a masked 404, an unparseable href)
  // means the reference set is incomplete — its external blobs
  // would read as orphans and be deleted while the archive still
  // needs them. Skip the scan and say so.
  // deep117840 C1: only a missing COUNTABLE archive (one in
  // registeredArchiveNames) blocks the scan. A missing duplicate
  // copy shares its representative's exact refs, so the reference
  // set is still complete; it used to block orphan cleanup
  // forever because onPruned kept every duplicate registered.
  // The result carries the missing/listed sets so onPruned can
  // unregister listing-confirmed-missing duplicates; a missing
  // countable archive stays registered and fail-closed. Without
  // registeredArchiveNames every missing archive blocks, as before.
  const listedNames = new Set(listing.items.filter((item) => !item.isDirectory).map((item) => item.name));
  const missingRegisteredNames = refs
    ? [...refs.keys()].filter((name) => !listedNames.has(name) && !prunedArchiveNames.includes(name))
    : [];
  const blockingMissingNames = options.registeredArchiveNames
    ? missingRegisteredNames.filter((name) => options.registeredArchiveNames!.has(name))
    : missingRegisteredNames;
  if (refs && blockingMissingNames.length === 0 && unregisteredArchiveNames.length === 0 && stillRetained.every((item) => refs.has(item.name))) {
    const referenced = new Set<string>();
    for (const item of stillRetained) {
      for (const blobName of refs.get(item.name) || []) {
        if (isSafeRemoteAttachmentBlobName(blobName)) referenced.add(blobName);
      }
    }
    // deep2160: renamed copies of a generation stay on the
    // destination (prune only counts representatives) and remain
    // restorable, so their refs count too — otherwise pruning the
    // representative orphan-deleted blobs the copy still needs.
    for (const item of listing.items) {
      if (item.isDirectory || !isBackupArchiveName(item.name)) continue;
      if (prunedArchiveNames.includes(item.name)) continue;
      for (const blobName of refs.get(item.name) || []) {
        if (isSafeRemoteAttachmentBlobName(blobName)) referenced.add(blobName);
      }
    }
    try {
      const outcome = await pruneOrphanedRemoteAttachmentBlobs(
        destination, allowedHosts, referenced, options);
      deletedAttachmentBlobNames = outcome.deleted;
      attachmentPruneFailedCount = outcome.failedCount;
      if (outcome.failedCount) {
        attachmentPruneError =
          `${outcome.failedCount} attachment blob cleanup operation(s) failed: ${outcome.errors.join('; ')}`;
        console.warn('Remote attachment blob prune partially failed', { error: attachmentPruneError });
      }
    } catch (error) {
      if (error instanceof BackupRunInvalidatedError) throw error;
      // Archive pruning already committed; surface the blob failure to the
      // caller (audit) instead of failing the whole backup run. A scan
      // that could not even list the attachments root is one failure,
      // never a silent success.
      attachmentPruneFailedCount = Math.max(1, attachmentPruneFailedCount);
      attachmentPruneError = pruneErrorMessage(error, 'Remote attachment blob cleanup failed');
      console.warn('Remote attachment blob prune failed', { error: attachmentPruneError });
    }
  } else if (refs && blockingMissingNames.length > 0) {
    const sample = blockingMissingNames.slice(0, 3)
      .map((name) => name.slice(0, 128)).join(', ');
    attachmentPruneFailedCount = Math.max(1, attachmentPruneFailedCount);
    attachmentPruneError =
      `Attachment blob cleanup skipped: ${blockingMissingNames.length} registered archive(s) `
      + `were missing from the destination listing, so blob references may be incomplete (${sample}`
      + `${blockingMissingNames.length > 3 ? ', …' : ''})`;
    console.warn('Remote attachment blob prune skipped: registered archive(s) missing from listing', {
      error: attachmentPruneError,
    });
  } else if (refs && unregisteredArchiveNames.length > 0) {
    // deep4800: fail-closed above stays (the ZIP may reference
    // external blobs), but it must not be silent — a stray/renamed
    // ZIP otherwise disabled orphan-blob reclaim forever while every
    // run reported a clean prune. Surface it through the same
    // prune-error channel the caller audits, naming the blockers so
    // the owner can remove or register them. One failed cleanup
    // operation, however many ZIPs block it.
    const sample = unregisteredArchiveNames.slice(0, 3)
      .map((name) => name.slice(0, 128)).join(', ');
    attachmentPruneFailedCount = Math.max(1, attachmentPruneFailedCount);
    attachmentPruneError =
      `Attachment blob cleanup skipped: ${unregisteredArchiveNames.length} unregistered ZIP archive(s) `
      + `on the destination may reference external blobs (${sample}`
      + `${unregisteredArchiveNames.length > 3 ? ', …' : ''})`;
    console.warn('Remote attachment blob prune skipped: unregistered ZIP archive(s) present', {
      error: attachmentPruneError,
    });
  }
  await options.onPruned?.({
    prunedArchiveNames,
    retainedArchiveNames: stillRetained.map((item) => item.name),
    failedArchiveNames,
    missingRegisteredNames,
    listedArchiveNames: [...listedNames],
    archivePruneError,
    deletedAttachmentBlobNames,
    attachmentPruneFailedCount,
    attachmentPruneError,
  });
  return prunedArchiveNames.length;
}

export function ensureRemoteRestoreCandidate(relativePath: string): string {
  const normalized = normalizeRelativePath(relativePath);
  if (!normalized || !/\.zip$/i.test(normalized)) {
    throw new Error('Please select a backup ZIP file');
  }
  return normalized;
}
