/**
 * Session hygiene auto-lock controller for the decrypted PQ keystore.
 *
 * Locks (clears in-memory keystore/passphrase state via the caller's `lock`
 * callback) when:
 *   - no user interaction has occurred for `idleMs` (default 15 minutes);
 *   - the page becomes hidden (visibilitychange);
 *   - the browser network status changes (offline/online events).
 *
 * Pure DOM-event wiring with injectable window/document so it can be unit
 * tested in Node without touching global state.
 */

export const KEYSTORE_IDLE_LOCK_MS = 15 * 60_000;

type ListenerTarget = {
  addEventListener?: (type: string, listener: any, options?: any) => void;
  removeEventListener?: (type: string, listener: any, options?: any) => void;
};

export interface KeystoreAutoLockOptions {
  hasUnlocked: () => boolean;
  lock: () => void;
  isBusy?: () => boolean;
  idleMs?: number;
  win?: ListenerTarget | null;
  doc?: (ListenerTarget & { hidden?: boolean }) | null;
}

export interface KeystoreAutoLockController {
  resetIdle(): void;
  lockNow(): void;
  handleVisibilityChange(hidden?: boolean): void;
  handleNetworkChange(): void;
  destroy(): void;
}

export function createKeystoreAutoLock(
  options: KeystoreAutoLockOptions
): KeystoreAutoLockController {
  const idleMs =
    typeof options.idleMs === 'number' && Number.isFinite(options.idleMs) && options.idleMs > 0
      ? options.idleMs
      : KEYSTORE_IDLE_LOCK_MS;
  let idleTimer: ReturnType<typeof setTimeout> | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let pendingLock = false;
  let destroyed = false;

  const clearIdle = (): void => {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  const clearRetry = (): void => {
    if (retryTimer !== null) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
  };

  function scheduleRetry(): void {
    if (destroyed || retryTimer !== null) return;
    // Persistent retry while an in-flight operation is busy so auto-lock is
    // never permanently defeated by a busy flag lasting past a single tick.
    retryTimer = setTimeout(() => {
      retryTimer = null;
      if (destroyed) return;
      attemptLock();
    }, 500);
  }

  function attemptLock(): void {
    if (destroyed || !options.hasUnlocked()) {
      pendingLock = false;
      clearRetry();
      return;
    }
    if (options.isBusy && options.isBusy()) {
      pendingLock = true;
      scheduleRetry();
      return;
    }
    pendingLock = false;
    clearRetry();
    options.lock();
  }

  const resetIdle = (): void => {
    if (destroyed) return;
    clearIdle();
    if (pendingLock) {
      attemptLock();
      if (!pendingLock) return;
    }
    idleTimer = setTimeout(() => {
      idleTimer = null;
      attemptLock();
    }, idleMs);
  };

  const lockNow = (): void => {
    if (destroyed) return;
    clearIdle();
    attemptLock();
  };

  const handleVisibilityChange = (hidden?: boolean): void => {
    const isHidden =
      typeof hidden === 'boolean'
        ? hidden
        : Boolean(options.doc && options.doc.hidden);
    if (isHidden) {
      lockNow();
    } else {
      resetIdle();
    }
  };

  const handleNetworkChange = (): void => {
    lockNow();
  };

  const win = options.win ?? null;
  const doc = options.doc ?? null;
  const activityListener = (): void => resetIdle();
  const visibilityListener = (): void => handleVisibilityChange();
  const networkListener = (): void => handleNetworkChange();

  if (win?.addEventListener) {
    win.addEventListener('pointerdown', activityListener, { passive: true });
    win.addEventListener('keydown', activityListener, { passive: true });
    win.addEventListener('touchstart', activityListener, { passive: true });
    win.addEventListener('input', activityListener, { passive: true });
    win.addEventListener('offline', networkListener);
    win.addEventListener('online', networkListener);
  }
  if (doc?.addEventListener) {
    doc.addEventListener('visibilitychange', visibilityListener);
  }
  resetIdle();

  return {
    resetIdle,
    lockNow,
    handleVisibilityChange,
    handleNetworkChange,
    destroy: () => {
      destroyed = true;
      clearIdle();
      clearRetry();
      if (win?.removeEventListener) {
        win.removeEventListener('pointerdown', activityListener);
        win.removeEventListener('keydown', activityListener);
        win.removeEventListener('touchstart', activityListener);
        win.removeEventListener('input', activityListener);
        win.removeEventListener('offline', networkListener);
        win.removeEventListener('online', networkListener);
      }
      if (doc?.removeEventListener) {
        doc.removeEventListener('visibilitychange', visibilityListener);
      }
    },
  };
}
