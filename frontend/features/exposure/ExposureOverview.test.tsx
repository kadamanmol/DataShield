import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";

import { ExposureOverview } from "./ExposureOverview";
import { DEVICE, ORG, overviewPath, scannedMac, unscannedMac } from "./fixtures";
import { apiError, fetchMock, json, onGet, resetRoutes } from "./testing";

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

describe("ExposureOverview", () => {
  it("lists devices with tools, folders, open findings by severity and last upload", async () => {
    onGet(overviewPath, () => json(200, [scannedMac, unscannedMac]));
    render(<ExposureOverview orgId={ORG} />);

    expect(screen.getByRole("heading", { level: 1, name: "What your AI can reach" })).toBeInTheDocument();
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3); // header + 2 devices

    const headers = within(rows[0]).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual([
      "Device",
      "Status",
      "AI tools",
      "Folders reached",
      "Open findings",
      "By severity",
      "Last upload",
    ]);

    const first = within(rows[1]);
    const link = first.getByRole("link", { name: "Dev MacBook" });
    expect(link).toHaveAttribute("href", `/orgs/${ORG}/devices/${DEVICE}/exposure`);
    expect(first.getByText("macOS")).toBeInTheDocument();
    expect(first.getByText("Active")).toBeInTheDocument();
    const cells = first.getAllByRole("cell").map((c) => c.textContent);
    expect(cells.slice(1, 4)).toEqual(["3", "4", "5"]);
    expect(first.getByText("2 high")).toBeInTheDocument();
    expect(first.getByText("2 medium")).toBeInTheDocument();
    expect(first.getByText("1 low")).toBeInTheDocument();
    expect(first.getByText("30 minutes ago")).toBeInTheDocument();

    // A device without a scan shows no misleading zeros.
    const second = within(rows[2]);
    expect(second.getByRole("link", { name: "Spare Mac mini" })).toBeInTheDocument();
    expect(second.getByText("No scan yet")).toBeInTheDocument();
    expect(second.queryByText("0")).not.toBeInTheDocument();

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(overviewPath);
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer jwt-test");
  });

  it("explains `datashield-agent scan` when no device has uploaded a scan", async () => {
    onGet(overviewPath, () => json(200, []));
    render(<ExposureOverview orgId={ORG} />);

    expect(await screen.findByRole("heading", { name: "No device has uploaded a scan yet" })).toBeInTheDocument();
    expect(screen.getByText("datashield-agent scan")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Devices" })).toHaveAttribute("href", `/orgs/${ORG}/devices`);
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows the empty state, with a count, when enrolled devices haven't scanned yet", async () => {
    onGet(overviewPath, () => json(200, [unscannedMac]));
    render(<ExposureOverview orgId={ORG} />);

    expect(await screen.findByRole("heading", { name: "No device has uploaded a scan yet" })).toBeInTheDocument();
    expect(screen.getByText(/1 device is enrolled but hasn't sent a scan/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows a plain message on 403", async () => {
    onGet(overviewPath, () => apiError(403, "forbidden", "Insufficient role for this action"));
    render(<ExposureOverview orgId={ORG} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/don't have permission/);
  });

  it("signs out on 401", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    onGet(overviewPath, () => apiError(401, "unauthorized", "Not authenticated"));
    render(<ExposureOverview orgId={ORG} />);
    await waitFor(() => expect(handler).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows load errors with a retry", async () => {
    let calls = 0;
    onGet(overviewPath, () => {
      calls += 1;
      return calls === 1 ? apiError(500, "internal_error", "Internal server error") : json(200, [scannedMac]);
    });
    render(<ExposureOverview orgId={ORG} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Couldn't load exposure: Internal server error/);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });
});
