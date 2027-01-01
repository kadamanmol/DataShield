import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import { REACH_NOTE } from "@/lib/cloud";
import type { Role } from "@/lib/types";

import { CloudAccountView } from "./CloudAccountView";
import {
  ACCOUNT,
  ORG,
  accountPath,
  emptyInventory,
  finishedScan,
  inventory,
  inventoryPath,
  pendingAccount,
  runningScan,
  scanPath,
  scannedAccount,
  scansPath,
  verifiedAccount,
} from "./fixtures";
import { apiError, calls, fetchMock, json, on, onSequence, resetRoutes } from "./testing";

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  on("GET", scansPath, () => json(200, [])); // the scan history, loaded on its own
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function renderView(role: Role = "viewer") {
  return render(<CloudAccountView orgId={ORG} accountId={ACCOUNT} role={role} />);
}

describe("CloudAccountView", () => {
  it("shows the account, its last scan and the findings to fix first, high then medium", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => json(200, inventory));
    renderView();

    expect(await screen.findByRole("heading", { level: 1, name: "Production" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /All cloud accounts/ })).toHaveAttribute("href", `/orgs/${ORG}/cloud`);
    expect(screen.getByText("123456789012")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/Last scan Finished 30 minutes ago · 2 buckets, 2 identities/);

    const fixFirst = screen.getByRole("region", { name: "Fix these first" });
    const items = within(fixFirst).getAllByRole("listitem");
    // Open high first (API order kept), then medium; low and resolved are left out.
    expect(items.map((li) => li.querySelector("strong")?.textContent)).toEqual([
      "Bucket is public",
      "Full admin access",
      "Unused access key",
      "Console user without MFA",
    ]);
    expect(items[0]).toHaveTextContent("Bucket acme-public-assets");
    expect(items[0]).toHaveTextContent("Policy is public: yes; Block public policy: no");
    expect(items[0]).toHaveTextContent("Fix: Turn on Block Public Access for the bucket.");
    expect(items[1]).toHaveTextContent("User ci-bot");
    expect(items[1]).toHaveTextContent("AdministratorAccess is attached to the user");
    expect(items[2]).toHaveTextContent("Key id last4: WXYZ; Created at: 2026-09-01");
    // No scan polling for a finished scan, and no Scan now for members.
    expect(screen.queryByRole("button", { name: "Scan now" })).not.toBeInTheDocument();
  });

  it("lists buckets with their settings and who can reach them, under the reach note", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => json(200, inventory));
    renderView();

    expect(await screen.findByText(REACH_NOTE)).toBeInTheDocument();
    const tab = screen.getByRole("tab", { name: "Buckets (2)" });
    expect(tab).toHaveAttribute("aria-selected", "true");

    const table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "S3 buckets" });
    const rows = within(table).getAllByRole("row").slice(1);

    const pub = within(rows[0]);
    expect(pub.getByRole("rowheader")).toHaveTextContent("acme-public-assets");
    expect(pub.getByText("ap-south-1")).toBeInTheDocument();
    expect(pub.getByText("Public")).toBeInTheDocument();
    expect(pub.getByText("S3 managed keys")).toBeInTheDocument();
    expect(pub.getByText("Suspended")).toBeInTheDocument();
    expect(pub.getByText("Off")).toBeInTheDocument();
    expect(pub.getByText("1 high")).toBeInTheDocument();
    expect(pub.getByText("No user or role found")).toBeInTheDocument();

    const data = within(rows[1]);
    expect(data.getByText("Blocked")).toBeInTheDocument();
    expect(data.getByText("KMS key")).toBeInTheDocument();
    expect(data.getAllByText("On")).toHaveLength(2); // versioning and logging
    expect(data.getByText("None")).toBeInTheDocument();
    expect(data.getByText("2 identities")).toBeInTheDocument();
    const reach = data.getByRole("list", { name: "Identities that can reach acme-data" });
    const [bot, app] = within(reach).getAllByRole("listitem");
    expect(bot).toHaveTextContent("ci-bot (user) readwrite");
    expect(within(bot).queryByText("conditional")).not.toBeInTheDocument();
    expect(app).toHaveTextContent("app (role) read");
    expect(within(app).getByText("conditional")).toBeInTheDocument();
    expect(within(app).queryByText("write")).not.toBeInTheDocument();
  });

  it("lists identities with MFA, admin, key ages by last 4 only, and bucket reach", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => json(200, inventory));
    renderView();

    fireEvent.click(await screen.findByRole("tab", { name: "Identities (2)" }));
    expect(screen.getByRole("tab", { name: "Identities (2)" })).toHaveAttribute("aria-selected", "true");
    const table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "IAM users and roles" });
    const rows = within(table).getAllByRole("row").slice(1);

    const bot = within(rows[0]);
    expect(bot.getByRole("rowheader")).toHaveTextContent("ci-bot");
    expect(bot.getByText("User")).toBeInTheDocument();
    expect(bot.getByText("Off")).toBeInTheDocument();
    expect(bot.getByText("Full admin")).toBeInTheDocument();
    expect(rows[0]).toHaveTextContent("…WXYZ active, 120 days old, never used");
    expect(bot.getByText("3 days ago")).toBeInTheDocument();
    expect(bot.getByText("2")).toBeInTheDocument();

    const app = within(rows[1]);
    expect(app.getByText("Role")).toBeInTheDocument();
    expect(app.getByText("No")).toBeInTheDocument();
    expect(app.getByText("2 hours ago")).toBeInTheDocument();
    expect(app.getByText("None")).toBeInTheDocument(); // no open findings

    // Arrow keys move between tabs.
    fireEvent.keyDown(screen.getByRole("tab", { name: "Identities (2)" }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Buckets (2)" })).toHaveAttribute("aria-selected", "true");
  });

  it("shows an empty state before the first scan", async () => {
    on("GET", accountPath, () => json(200, verifiedAccount));
    on("GET", inventoryPath, () => apiError(404, "not_found", "No inventory"));
    renderView("admin");

    expect(await screen.findByRole("heading", { name: "No scan results yet" })).toBeInTheDocument();
    expect(screen.getByText(/Press Scan now/)).toBeInTheDocument();
    expect(screen.getByText(/Never scanned/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeInTheDocument();
    expect(screen.queryByText(REACH_NOTE)).not.toBeInTheDocument();
  });

  it("says when there are no findings", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => json(200, { ...inventory, findings: [] }));
    renderView();
    const fixFirst = await screen.findByRole("region", { name: "Fix these first" });
    expect(fixFirst).toHaveTextContent("No open findings in the last scan.");
  });

  it("says when only low findings are open", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () =>
      json(200, { ...inventory, findings: inventory.findings.filter((f) => f.severity === "low") }),
    );
    renderView();
    const fixFirst = await screen.findByRole("region", { name: "Fix these first" });
    expect(fixFirst).toHaveTextContent("No high or medium findings are open. 2 low findings are listed");
  });

  it("shows empty bucket and identity lists", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => json(200, emptyInventory));
    renderView();
    expect(await screen.findByText("No S3 buckets in this account.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Identities (0)" }));
    expect(screen.getByText("No IAM users or roles in this account.")).toBeInTheDocument();
  });

  it("asks members to finish setup elsewhere and hides Scan now for an unverified account", async () => {
    on("GET", accountPath, () => json(200, pendingAccount));
    on("GET", inventoryPath, () => json(200, emptyInventory));
    renderView("owner");
    expect(await screen.findByRole("link", { name: "Finish the setup on the Cloud page" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Scan now" })).not.toBeInTheDocument();
  });

  it("follows a running scan and reloads the inventory when it finishes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    onSequence("GET", accountPath, [
      () => json(200, { ...verifiedAccount, last_scan: runningScan }),
      () => json(200, { ...verifiedAccount, last_scan: finishedScan }),
    ]);
    onSequence("GET", inventoryPath, [() => json(200, emptyInventory), () => json(200, inventory)]);
    on("GET", scanPath(), () => json(200, finishedScan));
    renderView("admin");

    expect(await screen.findByText("The first scan is running. Results show here when it finishes.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scanning…" })).toBeDisabled();

    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(await screen.findByRole("tab", { name: "Buckets (2)" })).toBeInTheDocument();
    expect(calls("GET", scanPath())).toHaveLength(1);
    expect(calls("GET", inventoryPath)).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Scan now" })).toBeEnabled();

    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(calls("GET", scanPath())).toHaveLength(1);
  });

  it("shows not found for an unknown account", async () => {
    on("GET", accountPath, () => apiError(404, "not_found", "Not found"));
    on("GET", inventoryPath, () => apiError(404, "not_found", "Not found"));
    renderView();
    expect(await screen.findByRole("heading", { name: "Cloud account not found" })).toBeInTheDocument();
  });

  it("shows an error when the inventory of a scanned account fails", async () => {
    on("GET", accountPath, () => json(200, scannedAccount));
    on("GET", inventoryPath, () => apiError(500, "internal", "Database unavailable"));
    renderView();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load this cloud account: Database unavailable");
  });
});
