import { dispatchAppNotify } from './app-notify';
import { t } from './i18n';

export function registerNodeWardenServiceWorker(): void {
  if (typeof window === 'undefined') return;
  if (!('serviceWorker' in navigator)) return;
  if (import.meta.env.DEV) return;

  // deep31440: when a new worker takes over a tab that was already
  // controlled, the running shell may reference retired chunks.
  // Tell the owner once (persistent toast) to refresh; the first
  // install (no prior controller) stays silent.
  // deep43440 F2: mutable — a tab that started uncontrolled (first
  // install) silently adopts the first controller, and a LATER
  // takeover in the same tab is an update worth notifying about.
  // The const version never notified those tabs at all.
  let hadController = Boolean(navigator.serviceWorker.controller);
  let updateNotified = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController) {
      hadController = true;
      return;
    }
    if (updateNotified) return;
    updateNotified = true;
    dispatchAppNotify('warning', t('txt_app_update_available'), { persistent: true });
  });

  const register = () => {
    void navigator.serviceWorker.register('/sw.js', { scope: '/' })
      .then((registration) => {
        // deep1440: long-lived tabs check for a new worker when
        // they return to the foreground, throttled to hourly.
        let lastUpdateCheck = Date.now();
        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState !== 'visible') return;
          if (Date.now() - lastUpdateCheck < 60 * 60 * 1000) return;
          lastUpdateCheck = Date.now();
          void registration.update().catch(() => undefined);
        });
        // deep2040: a tab left open and visible for days also checks
        // hourly, not only on foreground transitions.
        window.setInterval(() => {
          lastUpdateCheck = Date.now();
          void registration.update().catch(() => undefined);
        }, 60 * 60 * 1000);
        return registration.update();
      })
      .catch(() => {
        // PWA support is progressive enhancement; the vault still works
        // without it. When HIDE_WEB_VAULT is on, /sw.js is a
        // self-destroying worker: registering/updating it is exactly
        // how a previously installed worker retires and clears its
        // cached shell, so this path must not be skipped on a guess
        // that the vault is hidden.
      });
  };

  if (document.readyState === 'complete') {
    register();
    return;
  }

  window.addEventListener('load', register, { once: true });
}
