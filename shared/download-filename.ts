// deep840: one download file-name sanitizer for server headers and the
// web vault. Strips bidi/zero-width controls (extension spoofing),
// path separators, control characters and trailing dots/spaces, and
// defuses Windows reserved device names.
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any dot/space run.
function stripTrailingDotsAndSpaces(value: string): string {
  let end = value.length;
  while (end > 0 && (value[end - 1] === '.' || value[end - 1] === ' ')) end -= 1;
  return value.slice(0, end);
}

export function sanitizeDownloadFileName(
  fileName: string | null | undefined,
  fallback: string = 'download.bin'
): string {
  const cleaned = String(fileName || '')
    .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '_')
    .replace(/[\u0000-\u001F\u007F"\\/:*?<>|]/g, '_')
    // Bidi overrides/isolates, directional marks, zero-width chars, BOM.
    .replace(/[\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g, '')
    .trim();
  const cleanedTrimmed = stripTrailingDotsAndSpaces(cleaned);
  let value = cleanedTrimmed || fallback;
  if (WINDOWS_RESERVED.test(value)) value = `_${value}`;
  if (value.length > 255) {
    const extension = value.match(/\.[^.\s]{1,16}$/)?.[0] || '';
    value = stripTrailingDotsAndSpaces([...value].slice(0, 255 - extension.length).join('')) + extension;
  }
  return value || fallback;
}
