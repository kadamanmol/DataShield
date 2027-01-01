import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { DeviceExposure } from "@/lib/types";

import { DeviceExposureView } from "./DeviceExposureView";
import {
  DEVICE,
  FIX,
  ORG,
  devicePath,
  exposure,
  exposureWithRisks,
  mcpActivityPath,
  resolvedFinding,
  resolvedRisk,
  riskConfigSendOut,
  riskEnvSendOut,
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

async function risksSection(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { level: 2, name: "Risks" })).closest("section") as HTMLElement;
}

/** The risk entry for a rule id and a subject path. */
function riskItem(section: HTMLElement, ruleId: string, path: string): HTMLElement {
  const item = within(section)
    .getAllByRole("listitem")
    .find((li) => li.classList.contains("risk") && li.textContent?.includes(ruleId) && li.textContent.includes(path));
  if (!item) throw new Error(`no risk ${ruleId} for ${path}`);
  return item;
}

function detail(item: HTMLElement, term: string): HTMLElement {
  const dt = within(item).getByText(term, { selector: "dt" });
  return dt.nextElementSibling as HTMLElement;
}

describe("DeviceExposureView risks (AI rules)", () => {
  it("lists risks before the tools and secrets, in the API's order", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();

    const section = await risksSection();
    const h2s = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(h2s.indexOf("Risks")).toBeLessThan(h2s.indexOf("AI tools and what they can reach"));
    expect(h2s.indexOf("Risks")).toBeLessThan(h2s.indexOf("Secrets AI can reach"));

    const titles = within(section)
      .getAllByRole("heading", { level: 3 })
      .map((h) => h.textContent);
    expect(titles).toEqual([
      "High Secret reachable by an AI tool AI-001",
      "High AI tool can read your whole home folder AI-002",
      "High AI tool can change a folder that holds secrets AI-003",
      "High Secret reachable by an AI tool that can send data out AI-004",
      "Medium Secret reachable by an AI tool that can send data out AI-004",
    ]);
    // Severity is a badge with text, the rule id is shown small.
    expect(within(section).getAllByText("High")[0]).toHaveClass("badge");
    expect(within(section).getAllByText("AI-004")[0]).toHaveClass("rule-id");
  });

  it("shows subject, evidence and fix for a secret reachable by a tool (AI-001)", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const item = riskItem(await risksSection(), "AI-001", "deploy_key");

    expect(detail(item, "Where")).toHaveTextContent("/Users/dev/notes/deploy_key");
    const why = detail(item, "Why");
    expect(why).toHaveTextContent("1 secret in this file: Private key (PEM) (line 1, high).");
    const readers = within(why).getByRole("list", { name: "AI tools that can read this file" });
    expect(within(readers).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Claude Code · Built-in agent · can change files",
    ]);
    expect(within(why).queryByText("can send data out")).not.toBeInTheDocument();
    expect(detail(item, "Fix")).toHaveTextContent(FIX["AI-001"]);
  });

  it("shows the tool, server and folder for a whole-home-folder reach (AI-002)", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const item = riskItem(await risksSection(), "AI-002", "/Users/dev");

    expect(detail(item, "Where")).toHaveTextContent("Claude Desktop · filesystem · /Users/dev");
    const why = detail(item, "Why");
    expect(within(why).getByText("read only")).toBeInTheDocument();
    expect(within(why).getByText("tool can send data out")).toBeInTheDocument();
    expect(within(why).getByText("3 open secrets under it")).toBeInTheDocument();
    expect(within(why).getByText("Folder given to a file server")).toBeInTheDocument();
    expect(detail(item, "Fix")).toHaveTextContent(FIX["AI-002"]);
  });

  it("shows write access and the secrets under a folder a tool can change (AI-003)", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const item = riskItem(await risksSection(), "AI-003", "/Users/dev/notes");

    expect(detail(item, "Where")).toHaveTextContent("Claude Code · Built-in agent · /Users/dev/notes");
    const why = detail(item, "Why");
    expect(within(why).getByText("can change files")).toBeInTheDocument();
    expect(within(why).queryByText("tool can send data out")).not.toBeInTheDocument();
    expect(within(why).getByText("1 open secret under it")).toBeInTheDocument();
    expect(detail(item, "Fix")).toHaveTextContent(FIX["AI-003"]);
    expect(item).not.toHaveTextContent("(built-in)");
  });

  it("flags which tools can send a reachable secret out (AI-004)", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const item = riskItem(await risksSection(), "AI-004", "/Users/dev/projects/api/.env");

    expect(detail(item, "Where")).toHaveTextContent("/Users/dev/projects/api/.env");
    const why = detail(item, "Why");
    expect(why).toHaveTextContent("AWS secret access key (line 3, high)");
    const readers = within(why).getAllByRole("listitem").map((li) => li.textContent);
    expect(readers).toEqual([
      "Claude Desktop · fetch-and-files can send data out",
      "Claude Desktop · filesystem · can change files tool can send it out",
    ]);
    expect(detail(item, "Fix")).toHaveTextContent(FIX["AI-004"]);
  });

  it("puts the open AI-004 risks, high first, under Fix these first", async () => {
    // Medium before high in the payload: the panel still lists high first.
    onGet(devicePath(), () =>
      json(200, { ...exposureWithRisks, risks: [riskConfigSendOut, riskEnvSendOut, ...exposureWithRisks.risks!.slice(0, 3)] }),
    );
    renderView();

    const worst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section") as HTMLElement;
    expect(worst).toHaveTextContent(
      "2 files with secrets are in a folder that an AI tool can read, and that tool can also send data off this device.",
    );
    const items = within(worst).getAllByRole("listitem").map((li) => li.textContent);
    expect(items).toEqual([
      "High AWS secret access key in /Users/dev/projects/api/.env:3, reachable by Claude Desktop (fetch-and-files), Claude Desktop (filesystem, sends out through another server)",
      "Medium acme-future-rule in /Users/dev/projects/web/config.yml, reachable by Cursor (Built-in agent)",
    ]);
    // AI-001, AI-002 and AI-003 are not in it.
    expect(worst).not.toHaveTextContent("deploy_key");

    // The secrets table marks the files of those risks.
    const flagged = within(screen.getByRole("table")).getAllByText("Fix first");
    expect(flagged.map((b) => b.closest("tr")?.querySelector("th")?.textContent)).toEqual([
      "AWS secret access key",
      "acme-future-rule",
    ]);
  });

  it("shows no Fix these first panel when risks hold no open AI-004", async () => {
    onGet(devicePath(), () => json(200, { ...exposureWithRisks, risks: exposureWithRisks.risks!.slice(0, 3) }));
    renderView();
    await risksSection();
    // The findings alone would make the AWS key a worst case; the API's risks decide instead.
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();
    expect(screen.queryByText("Fix first")).not.toBeInTheDocument();
  });

  it("says when the last scan found no risks", async () => {
    onGet(devicePath(), () =>
      json(200, {
        ...exposureWithRisks,
        summary: { ...exposureWithRisks.summary, open_risks: 0, risks_by_severity: { high: 0, medium: 0, low: 0 } },
        risks: [],
      }),
    );
    renderView();
    const section = await risksSection();
    expect(within(section).getByText("No risks found in the last scan.")).toBeInTheDocument();
    expect(within(section).queryByRole("list")).not.toBeInTheDocument();
  });

  it("adds open risks by severity to the summary cards", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const summary = await screen.findByRole("region", { name: "Summary" });
    const terms = within(summary).getAllByRole("term").map((t) => t.textContent);
    expect(terms).toEqual(["AI tools", "Folders reached", "Open findings", "Open risks"]);
    const values = within(summary).getAllByRole("definition").map((d) => d.textContent);
    expect(values).toEqual(["3", "4", "3", "2 high1 low", "5", "4 high1 medium"]);
  });

  it("applies the status filter to risks and secrets with one request", async () => {
    onGet(devicePath("open"), () => json(200, exposureWithRisks));
    onGet(devicePath("resolved"), () =>
      json(200, { ...exposureWithRisks, findings: [resolvedFinding], risks: [resolvedRisk] }),
    );
    onGet(devicePath("all"), () =>
      json(200, { ...exposureWithRisks, risks: [] satisfies DeviceExposure["risks"] }),
    );
    renderView();

    // One filter, in the Risks section header.
    const section = await risksSection();
    expect(screen.getAllByRole("combobox")).toHaveLength(1);
    const filter = within(section).getByRole("combobox", { name: "Show" });

    fireEvent.change(filter, { target: { value: "resolved" } });
    await waitFor(() => expect(within(section).getAllByRole("heading", { level: 3 })).toHaveLength(1));
    const item = within(section).getByRole("list", { name: "Resolved risks" });
    expect(within(item).getByText("Resolved")).toHaveClass("badge");
    expect(within(item).getByText("no open secrets under it")).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getByRole("rowheader")).toHaveTextContent("GitHub token");
    // A resolved AI-004 would not be in Fix these first; here there is none at all.
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();

    fireEvent.change(filter, { target: { value: "all" } });
    expect(await within(section).findByText("No risks yet.")).toBeInTheDocument();
    expect(requestedPaths().filter((p) => p.includes("/exposure"))).toEqual([devicePath("open"), devicePath("resolved"), devicePath("all")]);
  });

  it("still renders an older backend's payload without risks", async () => {
    // `exposure` has no `risks`, `open_risks` or `risks_by_severity`.
    expect("risks" in exposure).toBe(false);
    onGet(devicePath(), () => json(200, exposure));
    renderView();

    await screen.findByRole("heading", { name: "Secrets AI can reach" });
    expect(screen.queryByRole("heading", { name: "Risks" })).not.toBeInTheDocument();
    expect(screen.queryByText("Open risks")).not.toBeInTheDocument();
    // The filter stays with the secrets, and Fix these first falls back to the findings.
    const findings = screen.getByRole("heading", { name: "Secrets AI can reach" }).closest("section") as HTMLElement;
    expect(within(findings).getByRole("combobox", { name: "Show" })).toBeInTheDocument();
    const worst = screen.getByRole("heading", { name: "Fix these first" }).closest("section") as HTMLElement;
    expect(worst).toHaveTextContent("1 high-severity secret is");
  });
});
