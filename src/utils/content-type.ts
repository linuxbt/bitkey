const ACTIVE_DOWNLOAD_MEDIA_TYPES = new Set([
  'application/xhtml+xml',
  'application/xml',
  'image/svg+xml',
  'text/html',
  'text/xml',
  'text/xsl',
  'multipart/x-mixed-replace',
]);

const SAFE_ICON_MEDIA_TYPES = new Set([
  'image/avif',
  'image/bmp',
  'image/gif',
  'image/jpeg',
  'image/png',
  'image/vnd.microsoft.icon',
  'image/webp',
  'image/x-icon',
]);

function normalizeMediaType(contentType: string | null | undefined): string {
  return String(contentType || '')
    .split(';', 1)[0]
    .trim()
    .toLowerCase();
}

export function isSafeWebsiteIconContentType(contentType: string | null | undefined): boolean {
  return SAFE_ICON_MEDIA_TYPES.has(normalizeMediaType(contentType));
}

// deep1800: the icon proxy echoes only the canonical whitelisted
// media type, never the upstream header verbatim (parameters or
// malformed values must not reach the response).
export function canonicalWebsiteIconContentType(contentType: string | null | undefined): string | null {
  const mediaType = normalizeMediaType(contentType);
  return SAFE_ICON_MEDIA_TYPES.has(mediaType) ? mediaType : null;
}

export function sanitizeDownloadContentType(contentType: string | null | undefined): string {
  const mediaType = normalizeMediaType(contentType);
  if (!mediaType) return 'application/octet-stream';
  if (
    ACTIVE_DOWNLOAD_MEDIA_TYPES.has(mediaType) ||
    // Browsers render every XML-based type (e.g. application/foo+xml) as an
    // XML document that may carry XHTML/SVG script.
    mediaType.endsWith('+xml') ||
    // Malformed media types must not reach the response header verbatim.
    !/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(mediaType)
  ) {
    return 'application/octet-stream';
  }
  // deep2880: echo only the canonical media type, never the stored
  // header verbatim (same rule as the icon proxy above). Abnormal
  // parameters in blob metadata (controls, non-ASCII) made the
  // Response constructor throw AFTER the single-use download token
  // was consumed, burning the recipient's only download.
  return mediaType;
}
