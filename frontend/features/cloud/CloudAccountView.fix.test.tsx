import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { cloudFix, currentUser, mePath, members, membersPath, remediation, remediationPath } from "@/features/fixes/fixtures";
import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { CloudInventory } from "@/lib/types";

import { CloudAccountView } from "./CloudAccountView";
import { ACCOUNT, ORG, accountPath, cloudFindings, inventory, inventoryPath, scannedAccount, scansPath } from "./fixtures";
import { apiError, calls, fetchMock, json, on, resetRoutes } from "./testing";

const fixPath = (id: string) => `/api/v1/organizations/${ORG}/findings/${id}/fix`;

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  on("GET", scansPath, () => json(200, []));
  on("GET", membersPath, () => json(200, members));
  on("GET", mePath, () => json(200, currentUser));
  on("GET", accountPath, () => json(200, scannedAccount));
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function serve(inv: CloudInventory = inventory) {
  on("GET", inventoryPath, () => json(200, inv));
}

function renderView() {
  return render(<CloudAccountView orgId={ORG} accountId={ACCOUNT} role="admin" />);
}

async function fixFirst(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name: "Fix these first" })).closest("section") as HTMLElement;
}

describe("CloudAccountView fixes (wave 3)", () => {
  it("puts a Fix button on each open finding, with the low ones under Other findings", async () => {
    serve();
    renderView();

    const section = await fixFirst();
    const items = within(section).getAllByRole("listitem");
    expect(items).toHaveLength(4);
    for (const li of items) expect(within(li).getByRole("button", { name: /^Fix:/ })).toBeInTheDocument();
    expect(within(section).getByRole("button", { name: "Fix: Bucket is public (acme-public-assets)" })).toBeInTheDocument();

    const others = screen.getByRole("list", { name: "Other findings you can fix" });
    const low = within(others).getAllByRole("listitem");
    expect(low.map((li) => li.querySelector("strong")?.textContent)).toEqual(["Versioning off", "Access logging off"]);
    // Resolved findings get no fix.
    expect(screen.queryByText("Old access key")).not.toBeInTheDocument();
  });

  it("opens the fix with the AWS commands and the note that DataShield never changes the account", async () => {
    serve();
    on("GET", fixPath("cf-2"), () => json(200, cloudFix));
    renderView();

    const section = await fixFirst();
    fireEvent.click(within(section).getByRole("button", { name: "Fix: Bucket is public (acme-public-assets)" }));
    const panel = await screen.findByRole("dialog", { name: "Fix: Bucket is public" });
    const cmds = await within(panel).findByRole("region", { name: "AWS commands" });
    expect(within(cmds).getByRole("note")).toHaveTextContent("DataShield never changes your AWS account; run these yourself.");
    expect(within(cmds).getAllByRole("button", { name: /^Copy AWS command/ })).toHaveLength(2);
    expect(within(panel).queryByTestId("agent-command")).not.toBeInTheDocument();
  });

  it("falls back to the finding's fix text when the server has no fix", async () => {
    serve();
    on("GET", fixPath("cf-2"), () => apiError(404, "not_found", "Not found"));
    renderView();

    const section = await fixFirst();
    fireEvent.click(within(section).getByRole("button", { name: "Fix: Bucket is public (acme-public-assets)" }));
    const panel = await screen.findByRole("dialog");
    expect(await within(panel).findByText("No guided fix yet.")).toBeInTheDocument();
    expect(within(panel).getByText("Turn on Block Public Access for the bucket.")).toBeInTheDocument();
  });

  it("shows badges from remediation_state and updates one after dismissing", async () => {
    serve({
      ...inventory,
      findings: cloudFindings.map((f) =>
        f.id === "cf-3" ? { ...f, remediation_state: "verified" } : f.id === "cf-4" ? { ...f, remediation_state: "in_progress" } : f,
      ),
    });
    on("GET", fixPath("cf-2"), () => json(200, cloudFix));
    on("PUT", remediationPath("cf-2"), () =>
      json(200, remediation({ finding_id: "cf-2", state: "dismissed", dismissed_reason: "other" })),
    );
    on("GET", `/api/v1/organizations/${ORG}/remediations/rem-1/events`, () => json(200, []));
    renderView();

    const section = await fixFirst();
    expect(within(section.querySelector("#finding-cf-3") as HTMLElement).getByText("Verified")).toHaveClass("badge-ok");
    const others = screen.getByRole("list", { name: "Other findings you can fix" });
    expect(within(others.querySelector("#finding-cf-4") as HTMLElement).getByText("In progress")).toBeInTheDocument();

    fireEvent.click(within(section).getByRole("button", { name: "Fix: Bucket is public (acme-public-assets)" }));
    const panel = await screen.findByRole("dialog");
    fireEvent.change(await within(panel).findByRole("combobox", { name: "State" }), { target: { value: "dismissed" } });
    fireEvent.change(within(panel).getByRole("combobox", { name: "Why dismiss it?" }), { target: { value: "other" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Dismiss" }));
    await waitFor(() => expect(calls("PUT", remediationPath("cf-2"))).toHaveLength(1));
    fireEvent.click(within(panel).getByRole("button", { name: "Close" }));
    expect(within(section.querySelector("#finding-cf-2") as HTMLElement).getByText("Dismissed")).toBeInTheDocument();
  });

  it("lists a dismissed (suppressed) finding under Other findings so it can be reopened", async () => {
    serve({
      ...inventory,
      findings: cloudFindings.map((f) => (f.id === "cf-2" ? { ...f, status: "suppressed" } : f)),
    });
    renderView();

    await fixFirst();
    const others = screen.getByRole("list", { name: "Other findings you can fix" });
    const item = others.querySelector("#finding-cf-2") as HTMLElement;
    expect(within(item).getByText("Dismissed")).toBeInTheDocument();
    expect(within(item).getByRole("button", { name: /^Fix:/ })).toBeInTheDocument();
  });
});
