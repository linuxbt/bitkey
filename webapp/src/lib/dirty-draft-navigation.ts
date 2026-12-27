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
 *
 * deep55440 F4: hash routes count too. The app derives its route
 * from a `#/...` hash when one is present, so a same-pathname link
 * to `#/settings/...` (or a manual hash edit / back-forward landing
 * on a different hash route) unmounted the editor exactly like a
 * pathname navigation, but the old guard let same-pathname clicks
 * through and never listened for hashchange. Hash-route changes are
 * now guarded the same way: clicks are intercepted, and a bare
 * hashchange is reverted synchronously and replayed only after the
 * discard confirmation. Pure in-page anchors (`#main`, the skip
 * link) and invite-style `#?invite=` hashes are not routes and pass.
 */

// The route the app would render for a URL: a `#/...` hash wins
// over the pathname, mirroring App's routeLocation derivation.
// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any slash run.
function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}

function effectiveRoute(url: URL): string {
  const hash = url.hash || '';
  if (hash.startsWith('#/')) {
    const hashPath = hash.slice(1).split('?')[0].split('#')[0];
    const trimmed = stripTrailingSlashes(hashPath.replace(/^\/+/, ''));
    return trimmed ? `/${trimmed}` : '/';
  }
  return url.pathname.length > 1 ? stripTrailingSlashes(url.pathname) : '/';
}

export function installDirtyDraftLinkGuard(
  isDirty: () => boolean,
  requestDiscard: (action: () => void) => void
): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return () => undefined;
  }
  let lastUrl = window.location.href;
  // Set while we apply a confirmed (or reverted) URL ourselves, so
  // the hashchange we dispatch for the router is not re-guarded.
  let applyingOwnUrl = false;
  const applyUrl = (destination: string, replace: boolean) => {
    applyingOwnUrl = true;
    try {
      if (replace) window.history.replaceState(null, '', destination);
      else window.history.pushState(null, '', destination);
      lastUrl = window.location.href;
      window.dispatchEvent(new PopStateEvent('popstate'));
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    } finally {
      applyingOwnUrl = false;
    }
  };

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
    const current = new URL(window.location.href);
    // Same effective route (including pure in-page anchors like the
    // skip link) does not unmount the editor; let it through. A
    // hash route that differs from the current effective route
    // does unmount it, even on the same pathname.
    if (effectiveRoute(url) === effectiveRoute(current)
      && url.pathname === current.pathname
      && url.search === current.search) {
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    const destination = `${url.pathname}${url.search}${url.hash}`;
    requestDiscard(() => applyUrl(destination, false));
  };

  const onHashChange = () => {
    if (applyingOwnUrl) {
      lastUrl = window.location.href;
      return;
    }
    const nextUrl = window.location.href;
    if (!isDirty()) {
      lastUrl = nextUrl;
      return;
    }
    let previous: URL;
    let next: URL;
    try {
      previous = new URL(lastUrl);
      next = new URL(nextUrl);
    } catch {
      lastUrl = nextUrl;
      return;
    }
    if (effectiveRoute(next) === effectiveRoute(previous)) {
      lastUrl = nextUrl;
      return;
    }
    // Revert synchronously (replaceState fires no hashchange, so
    // dispatch one for the router to re-read the restored hash),
    // then ask; confirming replays the destination.
    const destination = `${next.pathname}${next.search}${next.hash}`;
    const restore = `${previous.pathname}${previous.search}${previous.hash}`;
    applyUrl(restore, true);
    requestDiscard(() => applyUrl(destination, false));
  };

  // Keep lastUrl current across pathname navigations (router
  // pushState + popstate, back/forward) so a later hashchange is
  // compared against the real previous URL. A popstate whose only
  // change is the hash must NOT sync here: hashchange fires right
  // after it and is the event that guards the hash route.
  const onPopState = (event: PopStateEvent) => {
    if (applyingOwnUrl) return;
    // A synthetic popstate is the router's own programmatic
    // navigation (already decided by app code: lock, logout, a
    // confirmed discard) — always sync. A trusted popstate is
    // back/forward: sync only across a pathname change, and let
    // the following hashchange guard a hash-only route change.
    if (!event.isTrusted) {
      lastUrl = window.location.href;
      return;
    }
    try {
      if (new URL(window.location.href).pathname !== new URL(lastUrl).pathname) {
        lastUrl = window.location.href;
      }
    } catch {
      lastUrl = window.location.href;
    }
  };

  document.addEventListener('click', onClick, true);
  window.addEventListener('hashchange', onHashChange);
  window.addEventListener('popstate', onPopState);
  return () => {
    document.removeEventListener('click', onClick, true);
    window.removeEventListener('hashchange', onHashChange);
    window.removeEventListener('popstate', onPopState);
  };
}
