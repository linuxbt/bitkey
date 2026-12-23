/**
 * Build a `Content-Disposition: attachment` header value that is safe for
 * any stored file name.
 *
 * Header values cannot carry raw non-ASCII text: putting a Chinese or
 * emoji attachment/Send file name straight into `filename="..."` makes
 * the Headers constructor throw, turning the download into a 500. Emit
 * both forms instead (RFC 6266 / RFC 5987):
 *
 *   attachment; filename="<ASCII fallback>"; filename*=UTF-8''<encoded>
 *
 * Modern clients (including the bundled web vault parser) prefer
 * `filename*` and recover the original name; older clients get the
 * ASCII fallback with non-ASCII characters replaced by `_`.
 */
import { sanitizeDownloadFileName } from '../../shared/download-filename';

export function contentDispositionAttachment(
  fileName: string | null | undefined,
  fallback: string = 'attachment'
): string {
  // deep840: shared sanitizer (bidi controls, reserved names, ...).
  const value = sanitizeDownloadFileName(fileName, fallback);

  let asciiFallback = value.replace(/[^\x20-\x7E]/g, '_');
  const extension = asciiFallback.match(/\.[A-Za-z0-9]{1,16}$/)?.[0] || '';
  const asciiStem = extension ? asciiFallback.slice(0, -extension.length) : asciiFallback;
  if (!/[A-Za-z0-9]/.test(asciiStem)) {
    // Nothing readable survived in the stem (e.g. a purely CJK name; the
    // extension's letters do not count): use the caller's fallback,
    // keeping the extension if the fallback does not already carry one.
    asciiFallback = fallback.includes('.') ? fallback : `${fallback}${extension}`;
  }

  // encodeURIComponent leaves ! ' ( ) * unescaped; of those only ! is an
  // RFC 5987 attr-char, the rest must be percent-encoded in filename*.
  const encoded = encodeURIComponent(value).replace(
    /['()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`
  );

  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}
