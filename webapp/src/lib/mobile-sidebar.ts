import { useEffect, useRef } from 'preact/hooks';

/**
 * deep49440 D7: mobile sidebar sheet keyboard/focus behavior. The
 * sheet could only be closed by tapping the mask or the close
 * button: Escape did nothing, focus stayed behind the sheet, and
 * closing left focus wherever it happened to be. While open,
 * Escape closes it, focus moves to its first focusable element
 * (the close button), and closing restores focus to the element
 * that opened it (falling back to the shell sidebar toggle, which
 * touch browsers may not focus on tap).
 */
export function useMobileSidebarFocus<T extends HTMLElement>(
  open: boolean,
  onClose: () => void
) {
  const ref = useRef<T | null>(null);
  const restoreFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open || typeof window === 'undefined' || typeof document === 'undefined') return;
    const activeElement = document.activeElement;
    restoreFocusRef.current = activeElement instanceof HTMLElement
      && activeElement !== document.body
      ? activeElement
      : document.querySelector<HTMLElement>('.mobile-sidebar-toggle');
    const frameId = window.requestAnimationFrame(() => {
      const root = ref.current;
      if (!root) return;
      const first = root.querySelector<HTMLElement>(
        'button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex="-1"])'
      );
      (first || root).focus({ preventScroll: true });
    });
    const onKeyDown = (event: KeyboardEvent) => {
      // Escape during IME composition cancels the composition.
      if (event.key !== 'Escape' || event.isComposing) return;
      event.preventDefault();
      onCloseRef.current();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(frameId);
      window.removeEventListener('keydown', onKeyDown);
      const target = restoreFocusRef.current;
      restoreFocusRef.current = null;
      if (target && document.contains(target)) {
        target.focus({ preventScroll: true });
      }
    };
  }, [open ]);

  return ref;
}
