// Automatic sign-in with the only identity provider (FR-IDN-01, FR-IDN-05):
// with one provider the login page goes straight to it instead of asking for
// a click (owner decision, issue #146). A marker in sessionStorage limits
// this to one attempt per two minutes, so a sign-in that comes back without
// a session (blocked cookies, a failing identity provider) shows the login
// page instead of looping. Without storage the page never redirects on its
// own. The marker is cleared once a session exists, so after logout the
// next visit redirects again.

/** Minimal storage surface (window.sessionStorage), injectable for tests. */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const storageKey = "zeroray.autoLogin";
/** How long after an automatic attempt the login page waits for a click. */
export const autoLoginPauseMs = 2 * 60 * 1000;

function sessionStore(): StorageLike | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

/**
 * Decides whether the login page may redirect on its own now, and if so
 * records the attempt. Returns false when storage is unavailable.
 */
export function claimAutoLogin(storage: StorageLike | null = sessionStore(), now: number = Date.now()): boolean {
  if (!storage) return false;
  try {
    const last = Number(storage.getItem(storageKey));
    if (Number.isFinite(last) && last > 0 && now - last >= 0 && now - last < autoLoginPauseMs) return false;
    storage.setItem(storageKey, String(now));
    // Storage that silently drops writes would loop: read it back.
    return storage.getItem(storageKey) === String(now);
  } catch {
    return false;
  }
}

/** Forgets the last attempt, once a session exists. */
export function resetAutoLogin(storage: StorageLike | null = sessionStore()): void {
  try {
    storage?.removeItem(storageKey);
  } catch {
    // Nothing to forget.
  }
}
