/**
 * deep31440: in-app link guard for dirty editor drafts. The vault /
 * Send editors already confirm before switching items, cancelling or
 * refreshing (beforeunload), but a same-origin navigation link in the
 * app shell (sidebar, mobile tabs) unmounted the page and silently
 * discarded unsaved changes. While a draft is dirty, intercept plain
 * left-clicks on same-origin links that would change the route and
 * route them through the editor's existing discard confirmation;
 * confirming replays the navigation through history + popstate so
 * the router picks it up without a reload.
 */
export function installDirtyDraftLinkGuard(
  isDirty: () => boolean,
  requestDiscard: (action: () => void) => void
): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return () => undefined;
  }
  const onClick = (event: MouseEvent) => {
    if (event.defaultPrevented || event.button !== 0
      || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    if (!isDirty()) return;
    const target = event.target as Element | null;
    const anchor = target?.closest?.('a[href]') as HTMLAnchorElement | null;
    if (!anchor || anchor.hasAttribute('download')) return;
    const targetAttr = anchor.getAttribute('target');
    if (targetAttr && targetAttr !== '_self') return;
    let url: URL;
    try {
      url = new URL(anchor.href, window.location.href);
    } catch {
      return;
    }
    if (url.origin !== window.location.origin) return;
    // Same route (including pure in-page anchors like the skip link)
    // does not unmount the editor; let it through.
    if (url.pathname === window.location.pathname
      && url.search === window.location.search) {
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    const destination = `${url.pathname}${url.search}${url.hash}`;
    requestDiscard(() => {
      window.history.pushState(null, '', destination);
      window.dispatchEvent(new PopStateEvent('popstate'));
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
  };
  document.addEventListener('click', onClick, true);
  return () => document.removeEventListener('click', onClick, true);
}
