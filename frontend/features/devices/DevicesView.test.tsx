import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { Device } from "@/lib/types";

import { DevicesView } from "./DevicesView";

const ORG = "11111111-1111-1111-1111-111111111111";
const SERVER = "https://api.datashield.test";

const now = new Date();
const minutesAgo = (m: number) => new Date(now.getTime() - m * 60_000).toISOString();

const laptop: Device = {
  id: "d-1",
  name: "Dev MacBook",
  platform: "macos",
  os_version: "15.2",
  agent_version: "0.2.0",
  status: "active",
  enrolled_at: minutesAgo(60 * 24),
  last_seen_at: minutesAgo(3),
  revoked_at: null,
};
const oldMac: Device = {
  id: "d-2",
  name: "Old Mac mini",
  platform: "macos",
  os_version: null,
  agent_version: null,
  status: "revoked",
  enrolled_at: minutesAgo(60 * 24 * 30),
  last_seen_at: null,
  revoked_at: minutesAgo(60),
};

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

type Route = { method: string; path: string; respond: () => Response };
let routes: Route[] = [];
const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
  const method = init?.method ?? "GET";
  const path = String(input);
  const route = routes.find((r) => r.method === method && r.path === path);
  if (!route) throw new Error(`unexpected request ${method} ${path}`);
  return route.respond();
});

function on(method: string, path: string, respond: () => Response) {
  routes.push({ method, path, respond });
}

const devicesPath = `/api/v1/organizations/${ORG}/devices`;
const tokenPath = `/api/v1/organizations/${ORG}/device-enrollment-tokens`;

beforeEach(() => {
  routes = [];
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

describe("DevicesView", () => {
  it("lists devices with their details", async () => {
    on("GET", devicesPath, () => json(200, [laptop, oldMac]));
    render(<DevicesView orgId={ORG} role="viewer" serverUrl={SERVER} />);

    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3); // header + 2 devices

    const first = within(rows[1]);
    expect(first.getByRole("rowheader")).toHaveTextContent("Dev MacBook");
    expect(first.getByText("macOS")).toBeInTheDocument();
    expect(first.getByText("15.2")).toBeInTheDocument();
    expect(first.getByText("0.2.0")).toBeInTheDocument();
    expect(first.getByText("Active")).toBeInTheDocument();
    expect(first.getByText(/3 minutes ago/)).toBeInTheDocument();

    // Each device links to what its AI tools can reach.
    expect(first.getByRole("link", { name: "What AI can reach on Dev MacBook" })).toHaveAttribute(
      "href",
      `/orgs/${ORG}/devices/d-1/exposure`,
    );

    const second = within(rows[2]);
    expect(second.getByText("Revoked")).toBeInTheDocument();
    expect(second.getByText("never")).toBeInTheDocument();

    // Viewers can't add or revoke.
    expect(screen.queryByRole("button", { name: "Add device" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Revoke/ })).not.toBeInTheDocument();

    const [, init] = fetchMock.mock.calls[0];
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer jwt-test");
  });

  it("shows an empty state that explains how to enroll the first device", async () => {
    on("GET", devicesPath, () => json(200, []));
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);

    expect(await screen.findByRole("heading", { name: "No devices yet" })).toBeInTheDocument();
    expect(screen.getByText(/to get a one-time enrollment token/)).toBeInTheDocument();
    expect(screen.getByText(/datashield-agent enroll --server/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("tells viewers in the empty state to ask an admin", async () => {
    on("GET", devicesPath, () => json(200, []));
    render(<DevicesView orgId={ORG} role="viewer" serverUrl={SERVER} />);
    expect(await screen.findByText(/Ask an organization admin or owner/)).toBeInTheDocument();
  });

  it("shows a new enrollment token once, with expiry and the exact enroll command", async () => {
    on("GET", devicesPath, () => json(200, []));
    const expires = new Date(now.getTime() + 60 * 60_000).toISOString();
    let tokenCalls = 0;
    on("POST", tokenPath, () => {
      tokenCalls += 1;
      return json(201, { id: "tok-1", token: "dsenr_testtoken123", expires_at: expires });
    });
    render(<DevicesView orgId={ORG} role="owner" serverUrl={SERVER} />);

    fireEvent.click(await screen.findByRole("button", { name: "Add device" }));

    expect(await screen.findByTestId("enrollment-token")).toHaveTextContent("dsenr_testtoken123");
    expect(screen.getByTestId("enroll-command")).toHaveTextContent(
      `datashield-agent enroll --server ${SERVER} --token dsenr_testtoken123`,
    );
    const notice = screen.getByText(/shown only once/).closest("p") as HTMLElement;
    expect(notice).toHaveTextContent(/expires in (1 hour|59 minutes)/);
    expect(notice.querySelector("time")).toHaveAttribute("datetime", expires);
    expect(screen.getByRole("button", { name: "Copy enrollment token" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy enroll command" })).toBeInTheDocument();
    // While the token is up there is no second "Add device" button.
    expect(screen.queryByRole("button", { name: "Add device" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Done, hide the token/ }));
    await screen.findByRole("button", { name: "Add device" });
    expect(screen.queryByText("dsenr_testtoken123")).not.toBeInTheDocument();
    expect(screen.queryByText(/dsenr_testtoken123/)).not.toBeInTheDocument();
    expect(tokenCalls).toBe(1);
  });

  it("copies the enroll command", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    on("GET", devicesPath, () => json(200, []));
    on("POST", tokenPath, () =>
      json(201, { id: "tok-1", token: "dsenr_copyme", expires_at: new Date(now.getTime() + 3_600_000).toISOString() }),
    );
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);
    fireEvent.click(await screen.findByRole("button", { name: "Add device" }));
    fireEvent.click(await screen.findByRole("button", { name: "Copy enroll command" }));
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith(`datashield-agent enroll --server ${SERVER} --token dsenr_copyme`),
    );
  });

  it("shows a friendly message when adding a device is forbidden", async () => {
    on("GET", devicesPath, () => json(200, []));
    on("POST", tokenPath, () =>
      json(403, { error: { code: "forbidden", message: "Insufficient role for this action", request_id: "r" } }),
    );
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);
    fireEvent.click(await screen.findByRole("button", { name: "Add device" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Only organization admins and owners can add devices/);
    expect(screen.queryByTestId("enrollment-token")).not.toBeInTheDocument();
  });

  it("revokes an active device only after confirming", async () => {
    on("GET", devicesPath, () => json(200, [laptop, oldMac]));
    let revokeCalls = 0;
    on("POST", `${devicesPath}/d-1/revoke`, () => {
      revokeCalls += 1;
      return json(200, { ...laptop, status: "revoked", revoked_at: new Date().toISOString() });
    });
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);

    // Only the active device has a Revoke action.
    expect(await screen.findByRole("button", { name: "Revoke Dev MacBook" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke Old Mac mini" })).not.toBeInTheDocument();

    // Cancel does nothing.
    fireEvent.click(screen.getByRole("button", { name: "Revoke Dev MacBook" }));
    let dialog = screen.getByRole("dialog", { name: "Revoke Dev MacBook?" });
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(revokeCalls).toBe(0);

    // Escape also cancels.
    fireEvent.click(screen.getByRole("button", { name: "Revoke Dev MacBook" }));
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(revokeCalls).toBe(0);

    // Confirm revokes.
    fireEvent.click(screen.getByRole("button", { name: "Revoke Dev MacBook" }));
    dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke device" }));
    expect(await screen.findByText(/was revoked/)).toBeInTheDocument();
    expect(revokeCalls).toBe(1);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const row = screen.getByRole("rowheader", { name: "Dev MacBook" }).closest("tr") as HTMLElement;
    expect(within(row).getByText("Revoked")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Revoke / })).not.toBeInTheDocument();
  });

  it("keeps the dialog open with a friendly message when revoking is forbidden", async () => {
    on("GET", devicesPath, () => json(200, [laptop]));
    on("POST", `${devicesPath}/d-1/revoke`, () =>
      json(403, { error: { code: "forbidden", message: "Insufficient role for this action", request_id: "r" } }),
    );
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);
    fireEvent.click(await screen.findByRole("button", { name: "Revoke Dev MacBook" }));
    fireEvent.click(screen.getByRole("button", { name: "Revoke device" }));
    const dialog = screen.getByRole("dialog");
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(/Only organization admins and owners can revoke/);
  });

  it("signs out on 401", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    on("GET", devicesPath, () => json(401, { error: { code: "unauthorized", message: "Not authenticated", request_id: "r" } }));
    render(<DevicesView orgId={ORG} role="admin" serverUrl={SERVER} />);
    await waitFor(() => expect(handler).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows load errors with a retry", async () => {
    let calls = 0;
    on("GET", devicesPath, () => {
      calls += 1;
      return calls === 1
        ? json(500, { error: { code: "internal_error", message: "Internal server error", request_id: "r" } })
        : json(200, [laptop]);
    });
    render(<DevicesView orgId={ORG} role="viewer" serverUrl={SERVER} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Couldn't load devices: Internal server error/);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });
});
