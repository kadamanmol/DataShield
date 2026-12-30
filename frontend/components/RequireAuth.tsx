"use client";

import { usePathname, useRouter } from "next/navigation";
import { useEffect, useSyncExternalStore } from "react";

import { setUnauthorizedHandler } from "@/lib/api";
import { getToken, hasValidToken, subscribe } from "@/lib/auth";

// The snapshot only reads: an expired token is cleared by getToken in the effect below.
const signedInSnapshot = () => hasValidToken();
const serverSnapshot = () => false; // no token on the server: render "Loading…" first

/** Renders children only when signed in; any 401 from the API sends the user to /login. */
export function RequireAuth({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const signedIn = useSyncExternalStore(subscribe, signedInSnapshot, serverSnapshot);

  useEffect(() => {
    const toLogin = () => router.replace(`/login?next=${encodeURIComponent(pathname || "/orgs")}`);
    setUnauthorizedHandler(toLogin);
    // Read storage directly: during hydration `signedIn` is still the server value (false).
    if (!getToken()) toLogin();
    return () => setUnauthorizedHandler(null);
  }, [router, pathname, signedIn]);

  if (!signedIn) {
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  }
  return <>{children}</>;
}
