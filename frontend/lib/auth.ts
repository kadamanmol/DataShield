// Access token storage: kept in memory, mirrored to sessionStorage so a page reload in the
// same tab keeps the user signed in. Never localStorage (shared across tabs, outlives the
// session) and never a cookie set from JavaScript.

const STORAGE_KEY = "datashield.session";
// Treat the token as expired a little early so a request never races its expiry.
const EXPIRY_MARGIN_MS = 15_000;

interface Session {
  token: string;
  expiresAt: number; // epoch ms
}

let current: Session | null = null;
const listeners = new Set<() => void>();

/** Get told when the user signs in or out (for useSyncExternalStore). */
export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function notify(): void {
  listeners.forEach((l) => l());
}

function storage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null; // storage can be disabled by the browser
  }
}

function load(): Session | null {
  const raw = storage()?.getItem(STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<Session>;
    if (typeof parsed.token === "string" && typeof parsed.expiresAt === "number") {
      return { token: parsed.token, expiresAt: parsed.expiresAt };
    }
  } catch {
    // fall through: corrupt entry
  }
  storage()?.removeItem(STORAGE_KEY);
  return null;
}

export function setToken(token: string, expiresInSeconds: number, now: number = Date.now()): void {
  current = { token, expiresAt: now + expiresInSeconds * 1000 };
  storage()?.setItem(STORAGE_KEY, JSON.stringify(current));
  notify();
}

/**
 * Whether a token that has not expired is stored. Reads only: it never clears an expired
 * token or notifies listeners, so it is safe as a useSyncExternalStore snapshot, which React
 * calls while rendering (getToken would clear the token and update RequireAuth mid-render).
 */
export function hasValidToken(now: number = Date.now()): boolean {
  const session = current ?? load();
  return session !== null && session.expiresAt - EXPIRY_MARGIN_MS > now;
}

export function getToken(now: number = Date.now()): string | null {
  const session = current ?? load();
  if (!session) return null;
  if (session.expiresAt - EXPIRY_MARGIN_MS <= now) {
    clearToken();
    return null;
  }
  current = session;
  return session.token;
}

export function clearToken(): void {
  const hadSession = current !== null || storage()?.getItem(STORAGE_KEY) != null;
  current = null;
  storage()?.removeItem(STORAGE_KEY);
  if (hadSession) notify();
}

/** Only follow same-site relative paths after login (no open redirects). */
export function safeNextPath(next: string | null | undefined): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.includes("\\")) {
    return "/orgs";
  }
  return next;
}
