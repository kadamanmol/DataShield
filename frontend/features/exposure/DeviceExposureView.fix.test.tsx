import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, bodyOf, calls, fetchMock, json, on, resetRoutes } from "@/features/cloud/testing";
import {
  currentUser,
  deviceFix,
  mePath,
  members,
  membersPath,
  remediation,
  remediationPath,
} from "@/features/fixes/fixtures";
import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { DeviceExposure } from "@/lib/types";

import { DeviceExposureView } from "./DeviceExposureView";
import {
  DEVICE,
  ORG,
  devicePath,
  explanations,
  explanationsPath,
  exposureWithRisks,
  mcpActivityPath,
  resolvedFinding,
  resolvedRisk,
} from "./fixtures";

const fixPath = (id: string) => `/api/v1/organizations/${ORG}/findings/${id}/fix`;
const eventsPath = `/api/v1/organizations/${ORG}/remediations/rem-1/events`;

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  on("GET", mcpActivityPath(), () => apiError(404, "not_found", "Not found"));
  on("GET", explanationsPath(), () => apiError(404, "not_found", "Not found"));
  on("GET", membersPath, () => json(200, members));
  on("GET", mePath, () => json(200, currentUser));
  on("GET", eventsPath, () => json(200, []));
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function serve(data: DeviceExposure, status = "open") {
  on("GET", devicePath(status), () => json(200, data));
}

function renderView() {
  return render(<DeviceExposureView orgId={ORG} deviceId={DEVICE} />);
}

async function risksSection(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { level: 2, name: "Risks" })).closest("section") as HTMLElement;
}

async function findingsTable(): Promise<HTMLElement> {
  const h = await screen.findByRole("heading", { level: 2, name: "Secrets AI can reach" });
  return within(h.closest("section") as HTMLElement).getByRole("table");
}

function riskItem(section: HTMLElement, id: string): HTMLElement {
  const li = section.querySelector(`#finding-${id}`);
  if (!li) throw new Error(`no risk ${id}`);
  return li as HTMLElement;
}

describe("DeviceExposureView fixes (wave 3)", () => {
  it("puts a Fix button on every open risk and secret", async () => {
    serve(exposureWithRisks);
    renderView();

    const section = await risksSection();
    const riskButtons = within(section).getAllByRole("button", { name: /^Fix:/ });
    expect(riskButtons).toHaveLength(exposureWithRisks.risks!.length);
    expect(within(riskItem(section, "r-2")).getByRole("button", { name: "Fix: AI tool can read your whole home folder (/Users/dev)" })).toBeInTheDocument();

    const table = await findingsTable();
    expect(within(table).getByRole("columnheader", { name: "Fix" })).toBeInTheDocument();
    expect(within(table).getAllByRole("button", { name: /^Fix:/ })).toHaveLength(exposureWithRisks.findings.length);
    expect(
      within(table).getByRole("button", { name: "Fix: AWS secret access key in /Users/dev/projects/api/.env" }),
    ).toBeInTheDocument();
  });

  it("shows remediation badges from the rows' remediation_state", async () => {
    serve({
      ...exposureWithRisks,
      risks: exposureWithRisks.risks!.map((r) =>
        r.id === "r-2" ? { ...r, remediation_state: "in_progress" } : r.id === "r-1" ? { ...r, remediation_state: "open" } : r,
      ),
      findings: exposureWithRisks.findings.map((f) =>
        f.id === "f-1" ? { ...f, remediation_state: "fixed_pending_verify" } : f,
      ),
    });
    renderView();

    const section = await risksSection();
    expect(within(riskItem(section, "r-2")).getByText("In progress")).toHaveClass("badge");
    // "open" and null show no badge.
    expect(within(riskItem(section, "r-1")).queryByText("Open")).not.toBeInTheDocument();
    const table = await findingsTable();
    const row = table.querySelector("#finding-f-1") as HTMLElement;
    expect(within(row).getByText("Waiting for next scan")).toBeInTheDocument();
  });

  it("opens the fix panel from a risk and updates the badge after a save", async () => {
    serve(exposureWithRisks);
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    on("PUT", remediationPath("r-2"), () => json(200, remediation({ state: "in_progress" })));
    renderView();

    const section = await risksSection();
    fireEvent.click(within(riskItem(section, "r-2")).getByRole("button", { name: /^Fix:/ }));
    const panel = await screen.findByRole("dialog", { name: "Fix: AI tool can read your whole home folder" });
    expect(await within(panel).findByTestId("agent-command")).toHaveTextContent(
      "datashield-agent fix narrow-folders --tool cursor --server fs-home --keep ~/code/app",
    );

    fireEvent.change(within(panel).getByRole("combobox", { name: "State" }), { target: { value: "in_progress" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls("PUT", remediationPath("r-2"))).toHaveLength(1));
    expect(bodyOf(calls("PUT", remediationPath("r-2"))[0])).toEqual({ state: "in_progress" });

    fireEvent.click(within(panel).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(within(riskItem(section, "r-2")).getByText("In progress")).toBeInTheDocument();
  });

  it("falls back to the risk's own fix text when there is no guided fix", async () => {
    serve(exposureWithRisks);
    on("GET", fixPath("r-2"), () => apiError(404, "not_found", "Not found"));
    renderView();

    const section = await risksSection();
    fireEvent.click(within(riskItem(section, "r-2")).getByRole("button", { name: /^Fix:/ }));
    const panel = await screen.findByRole("dialog");
    expect(await within(panel).findByText("No guided fix yet.")).toBeInTheDocument();
    expect(within(panel).getByText(exposureWithRisks.risks!.find((r) => r.id === "r-2")!.fix)).toBeInTheDocument();
  });

  it("falls back to the explanation's steps, then to the generic secret fix, for a secret", async () => {
    serve(exposureWithRisks);
    on("GET", explanationsPath(), () => json(200, explanations));
    on("GET", fixPath("f-1"), () => apiError(404, "not_found", "Not found"));
    on("GET", fixPath("f-3"), () => apiError(404, "not_found", "Not found"));
    renderView();

    const table = await findingsTable();
    // Wait for the explanations to arrive.
    await within(table).findAllByText("Why it matters");
    fireEvent.click(within(table.querySelector("#finding-f-1") as HTMLElement).getByRole("button", { name: /^Fix:/ }));
    let panel = await screen.findByRole("dialog");
    expect(await within(panel).findByText("No guided fix yet.")).toBeInTheDocument();
    expect(within(panel).getByText("Move the file out of the folders AI tools can read")).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: "Close" }));

    fireEvent.click(within(table.querySelector("#finding-f-3") as HTMLElement).getByRole("button", { name: /^Fix:/ }));
    panel = await screen.findByRole("dialog");
    expect(await within(panel).findByText(/Move the secret out of this file/)).toBeInTheDocument();
  });

  it("has no Fix button on resolved rows, and names a dismissed one", async () => {
    serve(
      {
        ...exposureWithRisks,
        risks: [resolvedRisk, { ...exposureWithRisks.risks![1], status: "suppressed", remediation_state: "dismissed" }],
        findings: [resolvedFinding],
      },
      "all",
    );
    serve(exposureWithRisks);
    renderView();

    await risksSection();
    fireEvent.change(screen.getByRole("combobox", { name: "Show" }), { target: { value: "all" } });
    const section = await risksSection();
    await waitFor(() => expect(section.querySelector(`#finding-${resolvedRisk.id}`)).not.toBeNull());
    expect(within(riskItem(section, resolvedRisk.id)).queryByRole("button", { name: /^Fix:/ })).not.toBeInTheDocument();
    const dismissed = riskItem(section, "r-2");
    expect(within(dismissed).getAllByText("Dismissed")).toHaveLength(2); // the status and the fix badge
    expect(within(dismissed).getByRole("button", { name: /^Fix:/ })).toBeInTheDocument(); // to reopen it

    const table = await findingsTable();
    expect(within(table).queryByRole("button", { name: /^Fix:/ })).not.toBeInTheDocument();
  });
});
