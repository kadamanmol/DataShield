import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { DeviceExposure } from "@/lib/types";

import { DeviceExposureView } from "./DeviceExposureView";
import {
  DEVICE,
  ORG,
  devicePath,
  exposure,
  explanations,
  explanationsPath,
  mcpActivityPath,
  resolvedFinding,
} from "./fixtures";
import { apiError, fetchMock, json, onGet, requestedPaths, resetRoutes } from "./testing";

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  onGet(mcpActivityPath(), () => apiError(404, "not_found", "Not found")); // a backend without the MCP proxy
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function renderView() {
  return render(<DeviceExposureView orgId={ORG} deviceId={DEVICE} />);
}

describe("DeviceExposureView", () => {
  it("explains the page and shows summary cards", async () => {
    onGet(devicePath(), () => json(200, exposure));
    renderView();

    expect(
      await screen.findByRole("heading", { level: 1, name: "What AI can reach on Dev MacBook" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/never uploads the secret values/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /All devices/ })).toHaveAttribute("href", `/orgs/${ORG}/exposure`);

    const summary = screen.getByRole("region", { name: "Summary" });
    const terms = within(summary).getAllByRole("term").map((t) => t.textContent);
    expect(terms).toEqual(["AI tools", "Folders reached", "Open findings"]);
    const values = within(summary).getAllByRole("definition").map((d) => d.textContent);
    expect(values).toEqual(["3", "4", "3", "2 high1 low"]);

    // The default request asks for open findings.
    const exposurePaths = requestedPaths().filter((p) => p.includes("/exposure"));
    expect(exposurePaths).toEqual([devicePath("open")]);
  });

  it("shows the findings to fix first and why each one matters", async () => {
    onGet(devicePath(), () => json(200, exposure));
    onGet(explanationsPath(), () => json(200, explanations));
    renderView();

    const fixFirst = await screen.findByRole("region", { name: "Fix these first" });
    expect(
      await within(fixFirst).findByText(/First step: Turn off this key in the cloud console and create a new one\./),
    ).toBeInTheDocument();

    const table = screen.getByRole("table");
    expect(within(table).getAllByText("Why it matters")).toHaveLength(2);
    expect(within(table).getByText(/Claude Desktop can read this file and can send data off this Mac/)).toBeInTheDocument();
    expect(within(table).getAllByText("AI")).toHaveLength(1);
  });

  it("lists steps to fix first when nothing is in the worst case", async () => {
    const calm = {
      ...exposure,
      findings: exposure.findings.map((f) => ({
        ...f,
        reachable_by: f.reachable_by.map((a) => ({ ...a, egress: false, tool_egress: false })),
      })),
    };
    onGet(devicePath(), () => json(200, calm));
    onGet(explanationsPath(), () => json(200, explanations));
    renderView();
    const fixFirst = await screen.findByRole("region", { name: "Fix these first" });
    expect(fixFirst).toHaveTextContent("Cloud account key");
    expect(fixFirst).toHaveTextContent("Turn off this key in the cloud console and create a new one.");
  });

  it("still shows the page when explanations fail", async () => {
    onGet(devicePath(), () => json(200, exposure));
    onGet(explanationsPath(), () => apiError(500, "internal", "boom"));
    renderView();
    await screen.findByRole("table");
    await waitFor(() => expect(requestedPaths()).toContain(explanationsPath()));
    expect(screen.queryByText(/First step:/)).not.toBeInTheDocument();
    expect(screen.queryByText("Why it matters")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("lists each tool's servers and the folders they reach", async () => {
    onGet(devicePath(), () => json(200, exposure));
    renderView();

    const section = (await screen.findByRole("heading", { name: "AI tools and what they can reach" })).closest(
      "section",
    ) as HTMLElement;
    const toolHeadings = within(section)
      .getAllByRole("heading", { level: 3 })
      .map((h) => h.textContent);
    expect(toolHeadings).toEqual(["Claude Code", "Claude Desktop", "Cursor"]);

    const desktop = within(section).getByRole("article", { name: "Claude Desktop" });
    const servers = within(desktop).getAllByRole("heading", { level: 4 });
    expect(servers.map((h) => h.textContent)).toEqual([
      "fetch-and-files can send data out",
      "filesystem ",
    ]);
    // Egress badge only on the server that can send data out.
    expect(within(servers[0]).getByText("can send data out")).toBeInTheDocument();
    expect(within(servers[1]).queryByText("can send data out")).not.toBeInTheDocument();

    const fsFolders = within(desktop).getByRole("list", { name: "Folders filesystem can reach" });
    const items = within(fsFolders).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(within(items[0]).getByText("/Users/dev/Documents")).toBeInTheDocument();
    expect(within(items[0]).getByText("can change files")).toBeInTheDocument();
    expect(within(items[0]).getByText("no open findings")).toBeInTheDocument();
    expect(within(items[0]).getByText("Folder given to a file server")).toBeInTheDocument();
    expect(within(items[1]).getByText("2 open findings")).toBeInTheDocument();

    const fetchFolders = within(desktop).getByRole("list", { name: "Folders fetch-and-files can reach" });
    expect(within(fetchFolders).getByText("read only")).toBeInTheDocument();

    // A tool's own agent reads as "Built-in agent", not "(built-in)".
    const code = within(section).getByRole("article", { name: "Claude Code" });
    expect(within(code).getByRole("heading", { level: 4 })).toHaveTextContent("Built-in agent");
    expect(within(code).getByText("Claude Code project")).toBeInTheDocument();
    expect(within(code).getByText("1 open finding")).toBeInTheDocument();
    expect(within(section).queryByText("(built-in)")).not.toBeInTheDocument();
  });

  it("lists findings with readable rule names and who can reach them", async () => {
    onGet(devicePath(), () => json(200, exposure));
    renderView();

    const section = (await screen.findByRole("heading", { name: "Secrets AI can reach" })).closest(
      "section",
    ) as HTMLElement;
    const table = within(section).getByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(4); // header + 3 findings
    expect(within(rows[0]).queryByText("Status")).not.toBeInTheDocument(); // only open ones shown

    const names = rows.slice(1).map((r) => within(r).getByRole("rowheader").textContent);
    expect(names).toEqual(["Private key (PEM)", "AWS secret access key", "acme-future-rule"]);

    const aws = within(rows[2]);
    expect(aws.getByText("High")).toBeInTheDocument();
    expect(aws.getByText("/Users/dev/projects/api/.env")).toBeInTheDocument();
    expect(aws.getByRole("cell", { name: "3" })).toBeInTheDocument();
    const access = aws.getAllByRole("listitem").map((li) => li.textContent);
    expect(access).toEqual([
      "Claude Desktop · filesystem · can change files",
      "Claude Desktop · fetch-and-files can send data out",
    ]);
    expect(aws.getAllByRole("time")[0]).toHaveAttribute("dateTime", "2026-12-28T09:00:00+00:00");

    const unknown = within(rows[3]);
    expect(unknown.getByText("Low")).toBeInTheDocument();
    expect(unknown.getByRole("cell", { name: "—" })).toBeInTheDocument(); // no line number
    expect(unknown.getByText(/Cursor · Built-in agent/)).toBeInTheDocument();
  });

  it("puts a high finding reachable by a server that can send data out first", async () => {
    onGet(devicePath(), () => json(200, exposure));
    renderView();

    const worst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section") as HTMLElement;
    expect(worst).toHaveTextContent(/1 high-severity secret is in a folder that an AI tool can read, and that tool can also send data off/);
    expect(within(worst).getAllByRole("listitem")).toHaveLength(1);
    expect(worst).toHaveTextContent("AWS secret access key in /Users/dev/projects/api/.env:3");
    expect(worst).toHaveTextContent("reachable by Claude Desktop (fetch-and-files)");
    // The local-only private key and the low finding are not the worst case.
    expect(worst).not.toHaveTextContent("deploy_key");

    const table = screen.getByRole("table");
    const flagged = within(table).getAllByText("Fix first");
    expect(flagged).toHaveLength(1);
    expect(flagged[0].closest("tr")).toHaveTextContent("AWS secret access key");
  });

  it("shows no worst-case panel when no high finding can leave the device", async () => {
    const safe: DeviceExposure = {
      ...exposure,
      findings: exposure.findings.map((f) => ({
        ...f,
        reachable_by: f.reachable_by.map((a) => ({ ...a, egress: false })),
      })),
    };
    onGet(devicePath(), () => json(200, safe));
    renderView();
    await screen.findByRole("table");
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();
    expect(screen.queryByText("Fix first")).not.toBeInTheDocument();
  });

  it("flags a secret a local server reads when its tool can send data out another way", async () => {
    const viaFetch = {
      ...exposure,
      tools: exposure.tools.map((t) => ({ ...t, egress: true })),
      findings: exposure.findings.map((f) => ({
        ...f,
        reachable_by: f.reachable_by.map((a) => ({ ...a, egress: false, tool_egress: true })),
      })),
    };
    onGet(devicePath(), () => json(200, viaFetch));
    renderView();

    const worst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section") as HTMLElement;
    expect(worst).toHaveTextContent("sends out through another server");
    expect(within(screen.getByRole("table")).getAllByText("tool can send it out").length).toBeGreaterThan(0);
  });

  it("asks the API for resolved or all findings when the filter changes", async () => {
    onGet(devicePath("open"), () => json(200, exposure));
    onGet(devicePath("resolved"), () => json(200, { ...exposure, findings: [resolvedFinding] }));
    onGet(devicePath("all"), () => json(200, { ...exposure, findings: [...exposure.findings, resolvedFinding] }));
    renderView();

    const filter = await screen.findByRole("combobox", { name: "Show" });
    expect(filter).toHaveValue("open");

    fireEvent.change(filter, { target: { value: "resolved" } });
    await waitFor(() => expect(requestedPaths()).toContain(devicePath("resolved")));
    const table = await screen.findByRole("table");
    await waitFor(() => expect(within(table).getAllByRole("row")).toHaveLength(2));
    expect(within(table).getByRole("columnheader", { name: "Status" })).toBeInTheDocument();
    expect(within(table).getByText("Resolved")).toBeInTheDocument();
    expect(within(table).getByRole("rowheader")).toHaveTextContent("GitHub token");
    expect(within(table).getByText("No AI tool now")).toBeInTheDocument();

    fireEvent.change(screen.getByRole("combobox", { name: "Show" }), { target: { value: "all" } });
    await waitFor(() => expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(5));
    expect(requestedPaths().filter((p) => p.includes("/exposure"))).toEqual([
      devicePath("open"),
      devicePath("resolved"),
      devicePath("all"),
    ]);
  });

  it("marks findings the on-device AI found or lowered", async () => {
    const base = exposure.findings[0];
    onGet(devicePath(), () =>
      json(200, {
        ...exposure,
        ai_checks: "on",
        findings: [
          {
            ...base,
            id: "f-ai-1",
            rule_id: "confidential-payroll",
            path: "/Users/dev/Documents/offer.pdf",
            line: 1,
            ai_note: "ai-label",
          },
          {
            ...base,
            id: "f-ai-2",
            rule_id: "generic-secret-assignment",
            severity: "low",
            reachable_by: [],
            ai_note: "likely-example",
          },
        ],
      }),
    );
    renderView();
    const payroll = (await screen.findByText("Payroll document")).closest("tr") as HTMLElement;
    expect(within(payroll).getByText("Found by AI")).toBeInTheDocument();
    expect(within(payroll).getByText("whole file")).toBeInTheDocument();
    const example = screen.getByText("Password, token or secret in a settings file").closest("tr") as HTMLElement;
    expect(within(example).getByText("AI: likely an example")).toBeInTheDocument();
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("says when the AI checks were off for the last scan", async () => {
    onGet(devicePath(), () => json(200, { ...exposure, ai_checks: "off-apple-intelligence" }));
    renderView();
    const note = await screen.findByRole("note");
    expect(note).toHaveTextContent("AI checks were off on this Mac for the last scan");
    expect(note).toHaveTextContent("Apple Intelligence is turned off in System Settings.");
  });

  it("says when there are no open findings", async () => {
    onGet(devicePath(), () => json(200, { ...exposure, findings: [] }));
    renderView();
    expect(await screen.findByText("No open secrets in the folders AI tools can reach.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("explains how to scan when the device hasn't uploaded yet", async () => {
    const fresh: DeviceExposure = {
      ...exposure,
      device: { ...exposure.device, last_upload_at: null },
      summary: { tools: 0, folders: 0, open_findings: 0, by_severity: { high: 0, medium: 0, low: 0 } },
      tools: [],
      findings: [],
    };
    onGet(devicePath(), () => json(200, fresh));
    renderView();
    expect(
      await screen.findByRole("heading", { name: "This device hasn't uploaded a scan yet" }),
    ).toBeInTheDocument();
    expect(screen.getByText("datashield-agent scan")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "AI tools and what they can reach" })).not.toBeInTheDocument();
  });

  it("shows 'device not found' on 404", async () => {
    onGet(devicePath(), () => apiError(404, "not_found", "Device not found"));
    renderView();
    expect(await screen.findByRole("heading", { name: "Device not found" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "See all devices" })).toHaveAttribute("href", `/orgs/${ORG}/exposure`);
  });

  it("shows a plain message on 403", async () => {
    onGet(devicePath(), () => apiError(403, "forbidden", "Insufficient role for this action"));
    renderView();
    expect(await screen.findByRole("alert")).toHaveTextContent(/don't have permission/);
  });

  it("signs out on 401", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    onGet(devicePath(), () => apiError(401, "unauthorized", "Not authenticated"));
    renderView();
    await waitFor(() => expect(handler).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows load errors with a retry", async () => {
    let calls = 0;
    onGet(devicePath(), () => {
      calls += 1;
      return calls === 1 ? apiError(500, "internal_error", "Internal server error") : json(200, exposure);
    });
    renderView();
    expect(await screen.findByRole("alert")).toHaveTextContent(/Couldn't load this device: Internal server error/);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent("Dev MacBook");
  });
});
