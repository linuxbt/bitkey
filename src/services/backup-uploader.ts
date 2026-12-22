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

const BACKUP_TRANSFER_TIMEOUT_MS = 120_000;
export const BACKUP_DOWNLOAD_MAX_BYTES = Math.max(64 * 1024 * 1024, LIMITS.attachment.maxFileSizeBytes);
const BACKUP_LIST_MAX_BYTES = 4 * 1024 * 1024;

type WebDavBackupDestination = WebDavConfig & { approvedOrigin: string };
type S3BackupDestination = S3Config & { approvedOrigin: string };
export type ResolvedAddress = { address: string; family: number };
// A resolver must return concrete addresses; passing the raw hostname back
// is a fail-open bug, so tests that cannot resolve DNS opt in explicitly.
export type BackupDnsOptions = { resolve?: (hostname: string, port: number) => Promise<ResolvedAddress[]> };

function isBlockedIpv4(a: number, b: number, c: number): boolean {
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) ||
    (a === 192 && b === 88 && c === 99) ||   // 192.88.99.0/24 - deprecated 6to4 relay anycast
    a >= 224
  );
}

function isBlockedResolvedAddress(address: string): boolean {
  const normalized = address.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const ipv4 = normalized.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b, c] = ipv4.slice(1).map(Number);
    return isBlockedIpv4(a, b, c);
  }
  // Hostnames are not IP addresses; do not block them here.
  if (!normalized.includes(':')) return false;
  const hextets = parseIpv6Hextets(normalized);
  // An IPv6-looking string we cannot parse must not be treated as public.
  return hextets ? isBlockedIpv6(hextets) : true;
}

// Expands an IPv6 literal into eight hextets, including dotted-quad tails.
function parseIpv6Hextets(value: string): number[] | null {
  let text = value.split('%')[0].replace(/^\[|\]$/g, '');
  if (!text.includes(':')) return null;
  const dotted = text.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (dotted) {
    const parts = dotted.slice(1).map(Number);
    if (parts.some((part) => part > 255)) return null;
    text = text.slice(0, text.length - dotted[0].length)
      + ((parts[0] << 8) | parts[1]).toString(16) + ':'
      + ((parts[2] << 8) | parts[3]).toString(16);
  }
  const sides = text.split('::');
  if (sides.length > 2) return null;
  const toGroups = (side: string) => (side ? side.split(':') : []);
  const left = toGroups(sides[0]);
  const right = sides.length === 2 ? toGroups(sides[1]) : [];
  const missing = 8 - left.length - right.length;
  if (sides.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...left, ...Array<string>(Math.max(missing, 0)).fill('0'), ...right];
  const hextets = groups.map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? Number.parseInt(group, 16) : Number.NaN));
  return hextets.some(Number.isNaN) ? null : hextets;
}

function embeddedIpv4(high: number, low: number): string {
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

function isBlockedIpv6(hextets: number[]): boolean {
  const [first, second] = hextets;
  const lastHigh = hextets[6];
  const lastLow = hextets[7];
  // IPv4-mapped (::ffff:a.b.c.d) and the deprecated IPv4-compatible form
  // (::a.b.c.d, which includes ::1 and ::) inherit the IPv4 verdict.
  if (hextets.slice(0, 5).every((part) => part === 0) && (hextets[5] === 0xffff || hextets[5] === 0)) {
    return isBlockedResolvedAddress(embeddedIpv4(lastHigh, lastLow));
  }
  // NAT64 (64:ff9b::/96) embeds the IPv4 destination in the last 32 bits.
  if (first === 0x64 && second === 0xff9b && hextets.slice(2, 6).every((part) => part === 0)) {
    return isBlockedResolvedAddress(embeddedIpv4(lastHigh, lastLow));
  }
  const blocked =
    first === 0 ||                                 // unspecified and other low ranges
    (first & 0xfe00) === 0xfc00 ||                  // unique local
    (first & 0xffc0) === 0xfe80 ||                  // link-local
    (first & 0xff00) === 0xff00 ||                  // multicast
    (first === 0x2001 && second === 0x0db8) ||      // documentation
    first === 0x2002 ||                            // 6to4 embeds an unchecked IPv4 address
    (first === 0x0100 && hextets.slice(1, 4).every((part) => part === 0)); // discard-only
  // Only global unicast (2000::/3) passes; anything unclassified is denied.
  return blocked || (first & 0xe000) !== 0x2000;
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
  if (!dnsOptions.resolve) await assertResolvedAddressesPublic(url);
  const response = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(BACKUP_TRANSFER_TIMEOUT_MS) });
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    throw new Error('Backup endpoint redirected; configure its final HTTPS URL');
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

function encodePathSegments(path: string): string {
  return path
    .split('/')
    .filter(Boolean)
    .map((segment) => encodeURIComponent(segment))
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
  const parts = normalized.split('/').filter(Boolean);
  if (parts.some((part) => part === '.' || part === '..')) {
    throw new Error('Invalid remote backup path');
  }
  return parts.join('/');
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

function decodeXmlText(value: string): string {
  return value.replace(/&(amp|lt|gt|quot|#39);/g, (_match, entity) => {
    switch (entity) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case '#39':
        return "'";
      default:
        return _match;
    }
  });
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
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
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
    url.pathname || '/',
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

function ensureDestinationConfigReady(destination: BackupDestinationRecord): void {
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
  const basePath = trimSlashes(decodeURIComponent(base.pathname));
  const entryPath = trimSlashes(decodeURIComponent(target.pathname));
  if (!basePath) return entryPath;
  if (entryPath === basePath) return '';
  return entryPath.startsWith(`${basePath}/`) ? entryPath.slice(basePath.length + 1) : entryPath;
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
  const rootFullPath = trimSlashes(config.remotePath);
  const items: RemoteBackupItem[] = [];
  for (const block of extractXmlBlocks(xml, 'response')) {
    const href = extractXmlFirst(block, 'href');
    if (!href) continue;
    const fullPath = trimSlashes(parseWebDavResponsePath(config.baseUrl, href));
    if (!fullPath) continue;
    if (fullPath === targetFullPath) continue;
    if (rootFullPath && !(fullPath === rootFullPath || fullPath.startsWith(`${rootFullPath}/`))) continue;
    const relative = rootFullPath
      ? fullPath === rootFullPath
        ? ''
        : fullPath.slice(rootFullPath.length + 1)
      : fullPath;
    if (!relative) continue;
    const directParent = parentPath(relative);
    if ((directParent || '') !== currentPath) continue;

    const resourceTypeBlock = extractXmlFirst(block, 'resourcetype') || '';
    const isDirectory = /<(?:[^:>]+:)?collection\b/i.test(resourceTypeBlock);
    const sizeRaw = extractXmlFirst(block, 'getcontentlength');
    const modifiedAtRaw = extractXmlFirst(block, 'getlastmodified');
    items.push({
      path: relative,
      name: basename(relative) || relative,
      isDirectory,
      size: !isDirectory && sizeRaw && Number.isFinite(Number(sizeRaw)) ? Number(sizeRaw) : null,
      modifiedAt: modifiedAtRaw ? parseHttpDate(modifiedAtRaw) : null,
    });
  }

  return {
    provider: 'webdav',
    currentPath,
    parentPath: parentPath(currentPath),
    items: sortRemoteItems(items),
  };
}

async function downloadFromWebDav(config: WebDavBackupDestination, relativePath: string): Promise<RemoteBackupFile> {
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
    bytes: await readBackupResponse(response, BACKUP_DOWNLOAD_MAX_BYTES),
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
  const size = Number(response.headers.get('Content-Length') || '');
  return {
    provider: 'webdav',
    remotePath: normalizeRelativePath(relativePath),
    size: Number.isFinite(size) ? size : null,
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
  const items: RemoteBackupItem[] = [];
  let continuationToken = '';
  const seenTokens = new Set<string>();

  do {
    const url = s3BucketBaseUrl(config);
    url.searchParams.set('list-type', '2');
    url.searchParams.set('delimiter', '/');
    if (targetPrefix) url.searchParams.set('prefix', targetPrefix);
    if (continuationToken) url.searchParams.set('continuation-token', continuationToken);

    const response = await signedS3Request(config, 'GET', url);
    if (!response.ok) {
      throw new Error(`S3 listing failed: ${response.status}`);
    }

    const xml = new TextDecoder().decode(await readBackupResponse(response, BACKUP_LIST_MAX_BYTES));

    for (const prefix of extractXmlBlocks(xml, 'CommonPrefixes')) {
      const fullPrefix = trimSlashes(extractXmlFirst(prefix, 'Prefix') || '');
      if (!fullPrefix) continue;
      const relative = rootPrefix
        ? fullPrefix === rootPrefix
          ? ''
          : fullPrefix.startsWith(`${rootPrefix}/`)
            ? fullPrefix.slice(rootPrefix.length + 1)
            : ''
        : fullPrefix;
      const normalizedRelative = trimSlashes(relative);
      if (!normalizedRelative) continue;
      const itemPath = trimTrailingSlashes(normalizedRelative);
      if ((parentPath(itemPath) || '') !== currentPath) continue;
      items.push({
        path: itemPath,
        name: basename(itemPath) || itemPath,
        isDirectory: true,
        size: null,
        modifiedAt: null,
      });
    }

    for (const content of extractXmlBlocks(xml, 'Contents')) {
      const fullKey = trimSlashes(extractXmlFirst(content, 'Key') || '');
      if (!fullKey || (targetPrefix && fullKey === trimSlashes(targetPrefix))) continue;
      const relative = rootPrefix
        ? fullKey.startsWith(`${rootPrefix}/`)
          ? fullKey.slice(rootPrefix.length + 1)
          : ''
        : fullKey;
      const normalizedRelative = trimSlashes(relative);
      if (!normalizedRelative || (parentPath(normalizedRelative) || '') !== currentPath) continue;
      items.push({
        path: normalizedRelative,
        name: basename(normalizedRelative) || normalizedRelative,
        isDirectory: false,
        size: Number(extractXmlFirst(content, 'Size') || 0) || null,
        modifiedAt: parseHttpDate(extractXmlFirst(content, 'LastModified') || '') || null,
      });
    }

    continuationToken = extractXmlFirst(xml, 'NextContinuationToken') || '';
    if (continuationToken) {
      if (seenTokens.has(continuationToken) || seenTokens.size >= 100) {
        throw new Error('S3 listing pagination limit exceeded');
      }
      seenTokens.add(continuationToken);
    }
  } while (continuationToken);

  const deduped = new Map<string, RemoteBackupItem>();
  for (const item of items) deduped.set(`${item.isDirectory ? 'd' : 'f'}:${item.path}`, item);

  return {
    provider: 's3',
    currentPath,
    parentPath: parentPath(currentPath),
    items: sortRemoteItems(Array.from(deduped.values())),
  };
}

async function downloadFromS3(config: S3BackupDestination, relativePath: string): Promise<RemoteBackupFile> {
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
    bytes: await readBackupResponse(response, BACKUP_DOWNLOAD_MAX_BYTES),
  };
}

async function deleteFromS3(config: S3BackupDestination, relativePath: string): Promise<void> {
  const objectKey = normalizeS3ObjectKey(config, relativePath);
  const url = s3ObjectUrl(config, objectKey);
  const response = await signedS3Request(config, 'DELETE', url);
  if (!response.ok && response.status !== 404) {
    throw new Error(`S3 delete failed: ${response.status}`);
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
  const size = Number(response.headers.get('Content-Length') || '');
  return {
    provider: 's3',
    remotePath: normalizeRelativePath(relativePath),
    size: Number.isFinite(size) ? size : null,
    modifiedAt: parseHttpDate(response.headers.get('Last-Modified') || ''),
  };
}

interface ConfiguredDestinationAdapter {
  provider: 'webdav' | 's3';
  config: WebDavBackupDestination | S3BackupDestination;
  upload: (config: WebDavBackupDestination | S3BackupDestination, archive: Uint8Array, fileName: string) => Promise<BackupUploadResult>;
  putFile: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string, bytes: Uint8Array, options?: RemoteBackupFilePutOptions) => Promise<void>;
  list: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<RemoteBackupListResult>;
  download: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<RemoteBackupFile>;
  deleteFile: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<void>;
  exists: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<boolean>;
  stat: (config: WebDavBackupDestination | S3BackupDestination, relativePath: string) => Promise<RemoteBackupFileStat | null>;
}

export interface RemoteBackupTransferSession {
  provider: BackupDestinationType;
  uploadArchive(archive: Uint8Array, fileName: string): Promise<BackupUploadResult>;
  putFile(relativePath: string, bytes: Uint8Array, options?: RemoteBackupFilePutOptions): Promise<void>;
  list(relativePath: string): Promise<RemoteBackupListResult>;
  download(relativePath: string): Promise<RemoteBackupFile>;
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
      download: (config, relativePath) => downloadFromWebDav(config as WebDavBackupDestination, relativePath),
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
      download: (config, relativePath) => downloadFromS3(config as S3BackupDestination, relativePath),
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
    const normalized = normalizeRelativePath(relativePath);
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
    download: async (relativePath: string) => adapter.download(adapter.config, relativePath),
    deleteFile: async (relativePath: string) => adapter.deleteFile(adapter.config, normalizeRelativePath(relativePath)),
    exists: async (relativePath: string) => adapter.exists(adapter.config, normalizeRelativePath(relativePath)),
    stat: async (relativePath: string) => adapter.stat(adapter.config, normalizeRelativePath(relativePath)),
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

export async function downloadRemoteBackupFile(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<RemoteBackupFile> {
  return createRemoteBackupTransferSession(destination, allowedHosts).download(relativePath);
}

export async function deleteRemoteBackupFile(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<void> {
  const normalized = ensureRemoteRestoreCandidate(relativePath);
  await createRemoteBackupTransferSession(destination, allowedHosts).deleteFile(normalized);
}

export async function remoteBackupFileExists(destination: BackupDestinationRecord, relativePath: string, allowedHosts: string | undefined): Promise<boolean> {
  const normalized = normalizeRelativePath(relativePath);
  return createRemoteBackupTransferSession(destination, allowedHosts).exists(normalized);
}

export async function uploadRemoteBackupFile(
  destination: BackupDestinationRecord,
  relativePath: string,
  bytes: Uint8Array,
  allowedHosts: string | undefined,
  options: RemoteBackupFilePutOptions = {}
): Promise<void> {
  const normalized = normalizeRelativePath(relativePath);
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
  const ms = Date.UTC(
    Number(date.slice(0, 4)), Number(date.slice(4, 6)) - 1, Number(date.slice(6, 8)),
    Number(time.slice(0, 2)), Number(time.slice(2, 4)), Number(time.slice(4, 6)));
  return Number.isFinite(ms) ? ms : 0;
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
  const aRegistered = registeredAtMs?.get(a.name);
  const bRegistered = registeredAtMs?.get(b.name);
  if (aRegistered !== undefined && bRegistered !== undefined && aRegistered !== bRegistered) {
    return bRegistered - aRegistered;
  }
  const aTime = backupArchiveFileNameTimeMs(a.name);
  const bTime = backupArchiveFileNameTimeMs(b.name);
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
   * into the excess set. Unregistered files are ignored entirely. */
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
  /** Cipher directories scanned per batch (tests shrink this). */
  attachmentScanBatchSize?: number;
  /** Called with the outcome so the caller can persist index updates. */
  onPruned?: (result: PruneRemoteBackupArchivesResult) => Promise<void>;
}

function isSafeRemoteAttachmentBlobName(value: string): boolean {
  const parts = String(value || '').split('/');
  return parts.length === 2
    && parts.every((part) => part !== '.' && part !== '..' && /^[A-Za-z0-9._-]+$/.test(part));
}

const DEFAULT_ATTACHMENT_SCAN_BATCH_SIZE = 25;
const MAX_PRUNE_ERROR_SAMPLES = 5;

function pruneErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

/**
 * Delete external attachment blobs (attachments/<cipherId>/<attachmentId>)
 * that no retained archive references. Only the exact two-segment blob
 * shape this instance uploads is a candidate; the index file and any
 * unknown shape are left alone.
 *
 * The scan is batched by cipher directory with the caller's lease renewed
 * between batches, and failures are collected per directory/blob instead
 * of aborting the whole scan: one unreadable directory must neither stop
 * cleanup of the rest nor be silently reported as success. The result
 * carries the failure count and sample errors so the caller can surface
 * them (audit / run result) rather than claiming a clean prune.
 */
async function pruneOrphanedRemoteAttachmentBlobs(
  adapter: ConfiguredDestinationAdapter,
  referencedBlobNames: ReadonlySet<string>,
  options: Pick<PruneRemoteBackupArchivesOptions, 'keepAlive' | 'assertStillValid' | 'attachmentScanBatchSize'>
): Promise<{ deleted: string[]; failedCount: number; errors: string[] }> {
  const deleted: string[] = [];
  const errors: string[] = [];
  let failedCount = 0;
  const recordFailure = (where: string, error: unknown) => {
    failedCount += 1;
    if (errors.length < MAX_PRUNE_ERROR_SAMPLES) {
      errors.push(`${where}: ${pruneErrorMessage(error, 'Remote attachment blob cleanup failed')}`);
    }
  };

  const top = await adapter.list(adapter.config, 'attachments');
  const cipherDirs = top.items.filter((item) => item.isDirectory
    && /^[A-Za-z0-9._-]+$/.test(item.name) && item.name !== '.' && item.name !== '..');
  const batchSize = Math.max(1, Math.floor(options.attachmentScanBatchSize || DEFAULT_ATTACHMENT_SCAN_BATCH_SIZE));
  for (let offset = 0; offset < cipherDirs.length; offset += batchSize) {
    await options.keepAlive?.();
    await options.assertStillValid?.();
    for (const item of cipherDirs.slice(offset, offset + batchSize)) {
      let listing;
      try {
        listing = await adapter.list(adapter.config, `attachments/${item.name}`);
      } catch (error) {
        recordFailure(`attachments/${item.name}`, error);
        continue;
      }
      // Revalidate once per directory, immediately before its deletes:
      // a retirement/destination change during the previous directory
      // must stop this directory's deletes, not just the next batch's.
      const orphanEntries = listing.items.filter((entry) => !entry.isDirectory
        && isSafeRemoteAttachmentBlobName(`${item.name}/${entry.name}`)
        && !referencedBlobNames.has(`${item.name}/${entry.name}`));
      if (orphanEntries.length) await options.assertStillValid?.();
      for (const entry of orphanEntries) {
        const blobName = `${item.name}/${entry.name}`;
        try {
          await adapter.deleteFile(adapter.config, `attachments/${blobName}`);
          deleted.push(blobName);
        } catch (error) {
          recordFailure(`attachments/${blobName}`, error);
        }
      }
    }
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
  if (retentionCount === null) return 0;
  const adapter = resolveConfiguredDestinationAdapter(destination, allowedHosts);
  const listing = await adapter.list(adapter.config, '');
  const backupFiles = listing.items
    .filter((item) => !item.isDirectory && isBackupArchiveName(item.name)
      && (!options.registeredArchiveNames
        || options.registeredArchiveNames.has(item.name)
        || item.name === preferredFileName))
    .sort((a, b) => compareBackupItemsByRecency(a, b, preferredFileName, options.archiveRegisteredAtMs));
  const retained = backupFiles.slice(0, retentionCount);
  const excess = backupFiles.slice(retentionCount);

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
  const unregisteredArchivesPresent = listing.items.some((item) =>
    !item.isDirectory && isBackupArchiveName(item.name)
    && item.name !== preferredFileName
    && !(options.registeredArchiveNames?.has(item.name) ?? false)
    && !(refs?.has(item.name) ?? false)
    && !prunedArchiveNames.includes(item.name));
  if (refs && !unregisteredArchivesPresent && stillRetained.every((item) => refs.has(item.name))) {
    const referenced = new Set<string>();
    for (const item of stillRetained) {
      for (const blobName of refs.get(item.name) || []) {
        if (isSafeRemoteAttachmentBlobName(blobName)) referenced.add(blobName);
      }
    }
    try {
      const outcome = await pruneOrphanedRemoteAttachmentBlobs(adapter, referenced, options);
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
  }
  await options.onPruned?.({
    prunedArchiveNames,
    retainedArchiveNames: stillRetained.map((item) => item.name),
    failedArchiveNames,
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
