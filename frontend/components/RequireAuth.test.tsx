import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { clearToken, getToken, hasValidToken, setToken, subscribe } from "@/lib/auth";

const replace = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace }),
  usePathname: () => "/orgs/o1/devices/d1/exposure",
}));

import { RequireAuth } from "./RequireAuth";

afterEach(() => {
  clearToken();
  replace.mockReset();
  vi.restoreAllMocks();
});

describe("hasValidToken", () => {
  it("only reads: an expired token is not cleared and listeners are not called", () => {
    setToken("t", 60, 0);
    const listener = vi.fn();
    const unsubscribe = subscribe(listener);
    expect(hasValidToken(10_000)).toBe(true);
    expect(hasValidToken(60_000)).toBe(false);
    expect(listener).not.toHaveBeenCalled();
    expect(getToken(10_000)).toBe("t"); // still stored
    unsubscribe();
  });
});

describe("RequireAuth", () => {
  it("sends an expired session to login without updating itself during render", () => {
    // A session that ran out while the tab was open, as after a long break.
    window.sessionStorage.setItem(
      "datashield.session",
      JSON.stringify({ token: "old", expiresAt: Date.now() - 60_000 }),
    );
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    render(
      <RequireAuth>
        <p>secret page</p>
      </RequireAuth>,
    );
    expect(screen.queryByText("secret page")).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent("Loading");
    expect(replace).toHaveBeenCalledWith(
      `/login?next=${encodeURIComponent("/orgs/o1/devices/d1/exposure")}`,
    );
    expect(window.sessionStorage.getItem("datashield.session")).toBeNull();
    const renderWarnings = errors.mock.calls.filter((c) =>
      String(c[0]).includes("Cannot update a component"),
    );
    expect(renderWarnings).toEqual([]);
  });

  it("handles a session that runs out while the page is open", () => {
    // The real case: the page is up, the token expires, and the next render reads it.
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-30T09:00:00Z"));
    setToken("t", 3600);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const page = (
      <RequireAuth>
        <p>secret page</p>
      </RequireAuth>
    );
    const { rerender } = render(page);
    expect(screen.getByText("secret page")).toBeInTheDocument();

    vi.setSystemTime(new Date("2026-12-30T11:00:00Z"));
    rerender(
      <RequireAuth>
        <p>secret page</p>
      </RequireAuth>,
    );
    expect(screen.queryByText("secret page")).toBeNull();
    expect(replace).toHaveBeenCalled();
    const renderWarnings = errors.mock.calls.filter((c) =>
      String(c[0]).includes("Cannot update a component"),
    );
    expect(renderWarnings).toEqual([]);
    vi.useRealTimers();
  });

  it("shows the page with a valid session", () => {
    setToken("t", 3600);
    render(
      <RequireAuth>
        <p>secret page</p>
      </RequireAuth>,
    );
    expect(screen.getByText("secret page")).toBeInTheDocument();
    expect(replace).not.toHaveBeenCalled();
  });
});
