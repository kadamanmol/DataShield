// Retest of the Risks page against malformed, partial, extreme and out-of-order API data.
// Any console error or warning (React key warnings, act warnings, crashes) fails the test.

import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { DeviceExposure, ExposureDeviceSummary, ExposureFinding, ExposureRisk } from "@/lib/types";

import { DeviceExposureView } from "./DeviceExposureView";
import { ExposureOverview } from "./ExposureOverview";
import { McpActivitySection } from "./McpActivitySection";
import {
  DEVICE,
  ORG,
  devicePath,
  exposure,
  exposureWithRisks,
  explanations,
  explanationsPath,
  mcpActivity,
  mcpActivityPath,
  overviewPath,
  riskEnvSendOut,
  riskHome,
  riskSecretSent,
  scannedMac,
  scannedMacWithRisks,
} from "./fixtures";
import { apiError, fetchMock, json, onGet, resetRoutes } from "./testing";

let sideAnswers: { mcp?: () => Response; explanations?: () => Response } = {};
let consoleSpies: ReturnType<typeof vi.spyOn>[] = [];

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  // By default a backend without the MCP proxy or explanations; a test may answer them itself.
  sideAnswers = {};
  onGet(mcpActivityPath(), () => sideAnswers.mcp?.() ?? apiError(404, "not_found", "Not found"));
  onGet(explanationsPath(), () => sideAnswers.explanations?.() ?? apiError(404, "not_found", "Not found"));
  consoleSpies = [vi.spyOn(console, "error"), vi.spyOn(console, "warn")];
});

afterEach(() => {
  const calls = consoleSpies.flatMap((s) => s.mock.calls.map((c: unknown[]) => c.map(String).join(" ").slice(0, 300)));
  consoleSpies.forEach((s) => s.mockRestore());
  fetchMock.mockReset(); // back to the route table
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
  expect(calls, "console errors/warnings during the test").toEqual([]);
});

const seen = { first_seen_at: "2026-12-28T09:00:00+00:00", last_seen_at: "2026-12-29T09:00:00+00:00" };

function fileRisk(id: string, path: string, extra: Partial<ExposureRisk> = {}): ExposureRisk {
  return {
    id,
    rule_id: "AI-004",
    title: "Secret reachable by an AI tool that can send data out",
    severity: "high",
    status: "open",
    fix: "Move the secret out of reach.",
    ...seen,
    subject: { kind: "file", path, tool_id: null, server: null },
    evidence: {
      secrets: [{ rule_id: "github-token", line: 2, severity: "high" }],
      reachable_by: [{ tool_id: "cursor", server: "(built-in)", write: true, egress: true, tool_egress: true }],
    },
    ...extra,
  };
}

function withRisks(risks: unknown, extra: Partial<DeviceExposure> = {}): DeviceExposure {
  return { ...exposureWithRisks, risks: risks as ExposureRisk[], ...extra };
}

function renderView() {
  return render(<DeviceExposureView orgId={ORG} deviceId={DEVICE} />);
}

async function risksSection(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { level: 2, name: "Risks" })).closest("section") as HTMLElement;
}

function riskItems(section: HTMLElement): HTMLElement[] {
  return within(section)
    .queryAllByRole("listitem")
    .filter((li) => li.classList.contains("risk"));
}

/** The page also asks for the MCP activity and the explanations; only this is the exposure call. */
function isExposureCall(input: unknown): boolean {
  return /\/exposure\?/.test(String(input));
}

const notFound = () => apiError(404, "not_found", "Not found");

/** A response the test resolves when it chooses, to replay out-of-order answers. */
function deferred() {
  let resolve!: (r: Response) => void;
  const promise = new Promise<Response>((r) => (resolve = r));
  return { promise, resolve };
}

describe("missing and partial fields", () => {
  it("old backend payload (no risks, no risk counts) falls back to the computed worst case", async () => {
    onGet(devicePath(), () => json(200, exposure));
    renderView();
    expect(await screen.findByRole("heading", { level: 2, name: "Fix these first" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { level: 2, name: "Risks" })).not.toBeInTheDocument();
    expect(screen.queryByText("Open risks")).not.toBeInTheDocument();
    // The filter stays with the secrets list.
    const secrets = screen.getByRole("heading", { level: 2, name: "Secrets AI can reach" }).closest("section")!;
    expect(within(secrets).getByLabelText("Show")).toBeInTheDocument();
  });

  it("risks: null is treated like an older backend, not a crash", async () => {
    onGet(devicePath(), () => json(200, { ...exposure, risks: null }));
    renderView();
    expect(await screen.findByRole("heading", { level: 2, name: "Fix these first" })).toBeInTheDocument();
  });

  it("empty risks: no Fix these first panel, empty message, filter in Risks", async () => {
    onGet(devicePath(), () => json(200, withRisks([])));
    renderView();
    const section = await risksSection();
    expect(within(section).getByText("No risks found in the last scan.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();
    expect(screen.queryByText("Fix first")).not.toBeInTheDocument();
  });

  it("summary without risk fields hides the risk card but keeps the rest", async () => {
    const s = { ...exposure.summary };
    onGet(devicePath(), () => json(200, withRisks([riskHome], { summary: s })));
    renderView();
    await risksSection();
    expect(screen.queryByText("Open risks")).not.toBeInTheDocument();
    expect(screen.getByText("Open findings")).toBeInTheDocument();
  });

  it("summary with open_risks but no risks_by_severity shows the count without a contradicting None", async () => {
    const s = { ...exposure.summary, open_risks: 2 };
    onGet(devicePath(), () => json(200, withRisks([riskHome], { summary: s })));
    renderView();
    await risksSection();
    const card = screen.getByText("Open risks").closest(".card") as HTMLElement;
    expect(within(card).getByText("2")).toBeInTheDocument();
    // No breakdown sent: no "None" next to a count of 2.
    expect(within(card).queryByText("None")).not.toBeInTheDocument();
  });

  it("file evidence without reachable_by does not crash the page", async () => {
    const r = fileRisk("r-a", "/Users/dev/a/.env", {
      evidence: { secrets: [{ rule_id: "github-token", line: 1, severity: "high" }] } as never,
    });
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    expect(riskItems(section)).toHaveLength(1);
    expect(within(section).getByText(/No AI tool can read it now/)).toBeInTheDocument();
    // Still listed in Fix these first, without a "reachable by" tail.
    const fixFirst = screen.getByRole("heading", { level: 2, name: "Fix these first" }).closest("section")!;
    expect(within(fixFirst).getByText("/Users/dev/a/.env:1")).toBeInTheDocument();
  });

  it("file evidence without secrets but with reachable_by still shows who can read it", async () => {
    const r = fileRisk("r-b", "/Users/dev/b/.env", {
      evidence: {
        reachable_by: [{ tool_id: "cursor", server: "(built-in)", write: false, egress: true, tool_egress: true }],
      } as never,
    });
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    const item = riskItems(section)[0];
    expect(within(item).getByText(/Cursor · Built-in agent/)).toBeInTheDocument();
  });

  it("missing or null evidence shows 'No details.'", async () => {
    const a = fileRisk("r-c", "/x/c", { evidence: null as never });
    const b = fileRisk("r-d", "/x/d");
    delete (b as Partial<ExposureRisk>).evidence;
    onGet(devicePath(), () => json(200, withRisks([a, b])));
    renderView();
    const section = await risksSection();
    expect(within(section).getAllByText("No details.")).toHaveLength(2);
  });

  it("secrets with missing severity or rule_id do not crash", async () => {
    const r = fileRisk("r-e", "/x/e", {
      evidence: {
        secrets: [{ line: null } as never, { rule_id: "private-key", line: 4, severity: null } as never],
        reachable_by: [],
      },
    });
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    expect(within(section).getByText(/2 secrets in this file/)).toBeInTheDocument();
    expect(within(section).getByText(/Private key \(PEM\) \(line 4/)).toBeInTheDocument();
  });

  it("folder risk with null tool_id/server and partial evidence", async () => {
    const r: ExposureRisk = {
      ...riskHome,
      id: "r-f",
      subject: { kind: "folder", path: "/Users/x", tool_id: null, server: null },
      evidence: { folder_path: "/Users/x" } as never,
    };
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    const item = riskItems(section)[0];
    const where = within(item).getByText("Where", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(where).toHaveTextContent("AI tool · /Users/x");
    expect(within(item).getByText("read only")).toBeInTheDocument();
    expect(within(item).getByText("no open secrets under it")).toBeInTheDocument();
  });

  it("subject missing entirely does not crash", async () => {
    const r = fileRisk("r-g", "/x/g");
    delete (r as Partial<ExposureRisk>).subject;
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    expect(riskItems(section)).toHaveLength(1);
  });

  it("unknown rule ids and severities render with readable text, never an empty badge", async () => {
    const risks = [
      fileRisk("r-1", "/x/1", { rule_id: "AI-999", severity: "critical" }),
      fileRisk("r-2", "/x/2", { rule_id: "DS-007", severity: "info" }),
      fileRisk("r-3", "/x/3", { severity: "" }),
      fileRisk("r-4", "/x/4", { severity: undefined as never }),
    ];
    onGet(devicePath(), () => json(200, withRisks(risks)));
    renderView();
    const section = await risksSection();
    const items = riskItems(section);
    expect(items).toHaveLength(4);
    for (const item of items) {
      const badge = within(item).getByRole("heading", { level: 3 }).querySelector(".badge") as HTMLElement;
      expect(badge.textContent?.trim()).not.toBe("");
    }
    expect(within(section).getByText("AI-999")).toBeInTheDocument();
    expect(within(section).getByText("DS-007")).toBeInTheDocument();
    // AI-999 is not AI-004, so it is not in "Fix these first"; the "" one is AI-004 and is.
    const fixFirst = screen.getByRole("heading", { level: 2, name: "Fix these first" }).closest("section")!;
    expect(within(fixFirst).queryByText("/x/1:2")).not.toBeInTheDocument();
    expect(within(fixFirst).getByText("/x/3:2")).toBeInTheDocument();
  });

  it("a dismissed ('suppressed') risk shown under Open says its status", async () => {
    onGet(devicePath(), () => json(200, withRisks([fileRisk("r-s", "/x/s", { status: "suppressed" })])));
    renderView();
    const section = await risksSection();
    expect(within(riskItems(section)[0]).getByText("Dismissed")).toBeInTheDocument();
    // Not open, so not in Fix these first.
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();
  });

  it("null, missing and invalid dates render without throwing", async () => {
    const risks = [
      fileRisk("r-d1", "/x/d1", { first_seen_at: null as never, last_seen_at: "not a date" }),
      fileRisk("r-d2", "/x/d2", { first_seen_at: undefined as never, last_seen_at: "" }),
    ];
    onGet(devicePath(), () => json(200, withRisks(risks)));
    renderView();
    const section = await risksSection();
    expect(riskItems(section)).toHaveLength(2);
    // An unparseable date is not put in a machine-readable dateTime attribute.
    for (const t of section.querySelectorAll("time")) {
      expect(Number.isNaN(new Date(t.getAttribute("dateTime")!).getTime())).toBe(false);
    }
  });
});

describe("extreme data", () => {
  it("renders 500 risks and 2,000 findings quickly", async () => {
    const risks = Array.from({ length: 500 }, (_, i) =>
      i % 2 ? fileRisk(`r-${i}`, `/Users/dev/p${i}/.env`) : { ...riskHome, id: `r-${i}` },
    );
    const findings: ExposureFinding[] = Array.from({ length: 2000 }, (_, i) => ({
      ...exposure.findings[0],
      id: `f-${i}`,
      path: `/Users/dev/p${i % 500}/.env`,
      line: i,
    }));
    onGet(devicePath(), () => json(200, withRisks(risks, { findings })));
    const t0 = performance.now();
    renderView();
    const section = await risksSection();
    const elapsed = performance.now() - t0;
    expect(riskItems(section)).toHaveLength(500);
    // Findings sit in p0..p499; only the odd ones have an AI-004 risk.
    expect(screen.getAllByText("Fix first")).toHaveLength(1000);
    expect(within(screen.getByRole("heading", { name: "Fix these first" }).closest("section")!).getByText(
      "And 245 more, listed under Risks below.",
    )).toBeInTheDocument();
    expect(elapsed).toBeLessThan(15_000);
  }, 30_000);

  it("HTML and script-looking strings render as text", async () => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
    const r = fileRisk("r-x", `/Users/dev/${evil}`, {
      title: evil,
      fix: evil,
      rule_id: evil,
      evidence: {
        secrets: [{ rule_id: evil, line: 1, severity: evil }],
        reachable_by: [{ tool_id: evil, server: evil, write: false, egress: true, tool_egress: true }],
      },
    });
    onGet(devicePath(), () => json(200, withRisks([r])));
    const { container } = renderView();
    await risksSection();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(screen.getAllByText(evil, { exact: false }).length).toBeGreaterThan(0);
  });

  it("unicode, emoji and right-to-left text render as given", async () => {
    const path = "/Users/دانيال/📁 プロジェクト/.env";
    onGet(devicePath(), () =>
      json(200, withRisks([fileRisk("r-u", path, { title: "خطر 🔥", fix: "修正してください" })])),
    );
    renderView();
    const section = await risksSection();
    expect(within(section).getByText(path)).toBeInTheDocument();
    expect(within(section).getByText("修正してください")).toBeInTheDocument();
  });

  it("a 4,000-character path without spaces renders whole and its element can wrap", async () => {
    const path = "/" + "a".repeat(4000);
    onGet(devicePath(), () => json(200, withRisks([fileRisk("r-long", path)])));
    renderView();
    const section = await risksSection();
    const code = within(section).getByText(path);
    expect(code).toHaveClass("path");
  });

  it("CSS lets long unbroken text wrap wherever the page shows API strings", () => {
    const css = readFileSync(join(process.cwd(), "app/globals.css"), "utf8");
    const block = (selector: string) => {
      const m = css.match(new RegExp(`(^|\\n|,)\\s*${selector.replace(/[.*]/g, "\\$&")}\\s*[,{][^}]*}`));
      return m?.[0] ?? "";
    };
    expect(block(".path")).toMatch(/overflow-wrap:\s*anywhere/);
    // Risk entries hold API titles, rule ids and fix text; the Fix these first panel holds paths.
    expect(block(".risk")).toMatch(/overflow-wrap:\s*anywhere/);
    expect(block(".panel-danger")).toMatch(/overflow-wrap:\s*anywhere/);
    // Grid cells must be allowed to shrink below their content.
    expect(block(".risk-details dd")).toMatch(/min-width:\s*0/);
    // The device name is in the page title.
    expect(block(".page-header h1")).toMatch(/overflow-wrap:\s*anywhere/);
  });

  it("duplicate risk ids, findings ids, access rows and tools give no React key warnings", async () => {
    const r = fileRisk("dup", "/x/dup", {
      evidence: {
        secrets: [{ rule_id: "github-token", line: 1, severity: "high" }],
        reachable_by: [
          { tool_id: "cursor", server: "(built-in)", write: true, egress: true, tool_egress: true },
          { tool_id: "cursor", server: "(built-in)", write: true, egress: true, tool_egress: true },
        ],
      },
    });
    const f = { ...exposure.findings[0], reachable_by: [...exposure.findings[0].reachable_by, ...exposure.findings[0].reachable_by] };
    const tools = [...exposure.tools, exposure.tools[0]];
    onGet(devicePath(), () => json(200, withRisks([r, r, { ...r, id: "dup2" }], { findings: [f, f], tools })));
    renderView();
    const section = await risksSection();
    expect(riskItems(section)).toHaveLength(3);
    // Duplicate tool ids must not produce duplicate DOM ids.
    const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("tool ids with spaces still label their panel", async () => {
    const tools = [{ tool_id: "my tool", name: "My Tool", servers: [] }];
    onGet(devicePath(), () => json(200, withRisks([], { tools })));
    renderView();
    expect(await screen.findByRole("article", { name: "My Tool" })).toBeInTheDocument();
  });

  it("a risk whose file isn't in findings is still listed and flagged nowhere else", async () => {
    onGet(devicePath(), () => json(200, withRisks([fileRisk("r-orphan", "/nowhere/.env")])));
    renderView();
    const fixFirst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section")!;
    expect(within(fixFirst).getByText("/nowhere/.env:2")).toBeInTheDocument();
    expect(screen.queryByText("Fix first")).not.toBeInTheDocument();
  });
});

describe("behaviour", () => {
  it("an older status response never overwrites a newer one", async () => {
    const answers: Record<string, ReturnType<typeof deferred>> = {
      open: deferred(),
      resolved: deferred(),
      all: deferred(),
    };
    fetchMock.mockImplementation(async (input) => {
      if (!isExposureCall(input)) return notFound();
      const s = new URL(String(input), "http://x").searchParams.get("status")!;
      return answers[s].promise;
    });
    const page = (status: string) =>
      withRisks([fileRisk(`r-${status}`, `/only/${status}`, { status: status === "all" ? "open" : status })], {
        findings: [],
      });

    renderView();
    await act(async () => answers.open.resolve(json(200, page("open"))));
    await risksSection();

    const select = screen.getByLabelText("Show");
    fireEvent.change(select, { target: { value: "resolved" } });
    fireEvent.change(select, { target: { value: "all" } });
    // The newer answer arrives first, then the stale one.
    await act(async () => answers.all.resolve(json(200, page("all"))));
    await act(async () => answers.resolved.resolve(json(200, page("resolved"))));
    await act(async () => new Promise((r) => setTimeout(r, 20)));

    const section = await risksSection();
    expect(within(section).getByText("/only/all")).toBeInTheDocument();
    expect(within(section).queryByText("/only/resolved")).not.toBeInTheDocument();
    expect(select).toHaveValue("all");
  });

  it("switching back to a status already shown re-fetches and shows its data", async () => {
    onGet(devicePath("open"), () => json(200, withRisks([fileRisk("r-o", "/o")])));
    onGet(devicePath("resolved"), () => json(200, withRisks([fileRisk("r-r", "/r", { status: "resolved" })])));
    renderView();
    await screen.findByText("/o", { selector: ".risk code" });
    const select = screen.getByLabelText("Show");
    fireEvent.change(select, { target: { value: "resolved" } });
    await screen.findByText("/r", { selector: ".risk code" });
    fireEvent.change(select, { target: { value: "open" } });
    await screen.findByText("/o", { selector: ".risk code" });
    expect(screen.queryByText("/r", { selector: ".risk code" })).not.toBeInTheDocument();
  });

  it.each([
    [404, "not_found", "Device not found"],
    [403, "forbidden", "You don't have permission to see this organization's exposure."],
    [500, "internal", "Boom"],
  ])("HTTP %i on the exposure call", async (status, code, text) => {
    onGet(devicePath(), () => apiError(status, code, "Boom"));
    renderView();
    expect(await screen.findByText(text, { exact: false })).toBeInTheDocument();
  });

  it("401 hands over to the sign-in redirect", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    onGet(devicePath(), () => apiError(401, "unauthorized", "expired"));
    renderView();
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("network error shows a retry that works", async () => {
    let fail = true;
    fetchMock.mockImplementation(async (input) => {
      if (fail) throw new TypeError("Failed to fetch");
      if (!isExposureCall(input)) return notFound();
      return json(200, exposureWithRisks);
    });
    renderView();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Can't reach the DataShield server");
    fail = false;
    fireEvent.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await risksSection()).toBeInTheDocument();
  });

  it("a non-JSON 200 body shows an error, not a crash", async () => {
    fetchMock.mockImplementation(async () => new Response("<html>proxy</html>", { status: 200 }));
    renderView();
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });

  it("headings go h1 > h2 > h3 without skipping and every risk badge has text", async () => {
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    await risksSection();
    const levels = [...document.querySelectorAll("h1,h2,h3,h4,h5,h6")].map((h) => Number(h.tagName[1]));
    expect(levels[0]).toBe(1);
    for (let i = 1; i < levels.length; i++) expect(levels[i] - levels[i - 1]).toBeLessThanOrEqual(1);
    for (const b of document.querySelectorAll(".badge")) expect(b.textContent?.trim()).not.toBe("");
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("columnheader").length).toBeGreaterThan(0);
  });
});

describe("overview", () => {
  it("keeps the API's order (no client re-sort) and handles partial risk counts", async () => {
    const rows: ExposureDeviceSummary[] = [
      { ...scannedMacWithRisks, device_id: "a", name: "A", risks_by_severity: { high: 2 } as never },
      { ...scannedMac, device_id: "b", name: "B", open_risks: null as never },
      { ...scannedMacWithRisks, device_id: "c", name: "C", risks_by_severity: undefined },
      { ...scannedMac, device_id: "d", name: "D" },
    ];
    onGet(overviewPath, () => json(200, rows));
    render(<ExposureOverview orgId={ORG} />);
    const table = await screen.findByRole("table");
    const names = within(table)
      .getAllByRole("rowheader")
      .map((h) => within(h).getByRole("link").textContent);
    expect(names).toEqual(["A", "B", "C", "D"]);
    const body = within(table).getAllByRole("row").slice(1);
    const riskCell = (row: HTMLElement) => within(row).getAllByRole("cell")[3];
    expect(riskCell(body[0])).toHaveTextContent("2 high");
    expect(riskCell(body[1])).toHaveTextContent("—"); // open_risks null: unknown, not "None"
    // open_risks but no breakdown: the count is visible, not "None".
    expect(riskCell(body[2])).toHaveTextContent("5 open risks");
    expect(riskCell(body[2])).not.toHaveTextContent("None");
    expect(riskCell(body[3])).toHaveTextContent("—"); // older backend
  });

  it("duplicate device ids, long and HTML names render without warnings", async () => {
    const name = "<b>x</b>" + "n".repeat(500);
    onGet(overviewPath, () => json(200, [{ ...scannedMacWithRisks, name }, { ...scannedMacWithRisks, name }]));
    const { container } = render(<ExposureOverview orgId={ORG} />);
    await screen.findByRole("table");
    expect(container.querySelector("b")).toBeNull();
  });

  it.each([
    [403, "You don't have permission"],
    [500, "Boom"],
  ])("overview HTTP %i shows an error", async (status, text) => {
    onGet(overviewPath, () => apiError(status, "x", "Boom"));
    render(<ExposureOverview orgId={ORG} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
  });

  it("evidence that is file-shaped and sent with riskEnvSendOut keeps its server names", async () => {
    onGet(devicePath(), () => json(200, withRisks([riskEnvSendOut])));
    renderView();
    const fixFirst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section")!;
    expect(fixFirst).toHaveTextContent("Claude Desktop (fetch-and-files)");
  });
});

describe("second round", () => {
  it("an answer without a device shows the error with Try again, not a crash", async () => {
    onGet(devicePath(), () => json(200, { ...exposureWithRisks, device: undefined }));
    renderView();
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("null entries, numeric ids and missing arrays inside the answer", async () => {
    const tools = [{ tool_id: "cursor", name: "Cursor" }, null];
    const findings = [{ ...exposure.findings[0], reachable_by: undefined }, null];
    const risks = [null, { ...fileRisk("x", "/n/1"), id: 7 }, "junk"];
    onGet(devicePath(), () => json(200, withRisks(risks, { tools: tools as never, findings: findings as never })));
    renderView();
    const section = await risksSection();
    expect(riskItems(section)).toHaveLength(3);
    expect(screen.getByRole("article", { name: "Cursor" })).toHaveTextContent("No servers or folders found");
    expect(screen.getByRole("table")).toHaveTextContent("No AI tool now");
  });

  it("old backend: findings without reachable_by do not crash the computed worst case", async () => {
    const findings = exposure.findings.map((f) => ({ ...f, reachable_by: undefined }));
    onGet(devicePath(), () => json(200, { ...exposure, findings }));
    renderView();
    expect(await screen.findByRole("heading", { level: 2, name: "Secrets AI can reach" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Fix these first" })).not.toBeInTheDocument();
  });

  it("switching device drops the old device's late answer", async () => {
    const other = "99999999-9999-9999-9999-999999999999";
    const late = deferred();
    fetchMock.mockImplementation(async (input) => {
      if (!isExposureCall(input)) return notFound();
      return String(input).includes(DEVICE)
        ? late.promise
        : json(200, withRisks([fileRisk("r-other", "/other")], { device: { ...exposure.device, id: other, name: "Other" } }));
    });
    const { rerender } = renderView();
    rerender(<DeviceExposureView orgId={ORG} deviceId={other} />);
    expect(await screen.findByRole("heading", { level: 1, name: "What AI can reach on Other" })).toBeInTheDocument();
    await act(async () => late.resolve(json(200, exposureWithRisks)));
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("What AI can reach on Other");
    expect(screen.getByRole("heading", { level: 2, name: "Risks" }).closest("section")).toHaveAttribute(
      "aria-busy",
      "false",
    );
  });

  it("overview: a non-list answer is an error; a missing last_upload_at means not scanned", async () => {
    onGet(overviewPath, () => json(200, { devices: [] }));
    const { unmount } = render(<ExposureOverview orgId={ORG} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("can't read");
    unmount();
    resetRoutes();
    onGet(overviewPath, () => json(200, [{ ...scannedMac, last_upload_at: undefined, by_severity: undefined }]));
    render(<ExposureOverview orgId={ORG} />);
    expect(await screen.findByRole("heading", { name: "No device has uploaded a scan yet" })).toBeInTheDocument();
  });

  it("overview: switching organization drops the old organization's late answer", async () => {
    const late = deferred();
    fetchMock.mockImplementation(async (input) =>
      String(input).includes(ORG) ? late.promise : json(200, [{ ...scannedMacWithRisks, name: "New org Mac" }]),
    );
    const { rerender } = render(<ExposureOverview orgId={ORG} />);
    rerender(<ExposureOverview orgId="other-org" />);
    expect(await screen.findByRole("link", { name: "New org Mac" })).toBeInTheDocument();
    await act(async () => late.resolve(json(200, [{ ...scannedMac, name: "Old org Mac" }])));
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(screen.queryByRole("link", { name: "Old org Mac" })).not.toBeInTheDocument();
  });

  it("many tools on one file wrap inside Fix these first and keep every name", async () => {
    const reachable_by = Array.from({ length: 60 }, (_, i) => ({
      tool_id: `tool-${i}`,
      server: `server-${i}`,
      write: false,
      egress: true,
      tool_egress: true,
    }));
    onGet(devicePath(), () =>
      json(200, withRisks([fileRisk("r-many", "/m", { evidence: { secrets: [], reachable_by } })])),
    );
    renderView();
    const fixFirst = (await screen.findByRole("heading", { name: "Fix these first" })).closest("section")!;
    expect(fixFirst).toHaveTextContent("tool-59 (server-59)");
    expect(fixFirst).toHaveClass("panel-danger");
    // No secrets listed: the entry still names something.
    expect(within(fixFirst).getByText("Secret")).toBeInTheDocument();
  });
});

describe("third round", () => {
  it("an error on a filter switch, then Try again, loads that filter", async () => {
    let failResolved = true;
    onGet(devicePath("open"), () => json(200, withRisks([fileRisk("r-o", "/o")])));
    onGet(devicePath("resolved"), () =>
      failResolved
        ? apiError(503, "unavailable", "Down for a moment")
        : json(200, withRisks([fileRisk("r-r", "/r", { status: "resolved" })])),
    );
    renderView();
    await screen.findByText("/o", { selector: ".risk code" });
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "resolved" } });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Down for a moment");
    failResolved = false;
    fireEvent.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("/r", { selector: ".risk code" })).toBeInTheDocument();
    expect(screen.getByLabelText("Show")).toHaveValue("resolved");
  });

  it("severity in another case and a zero line number", async () => {
    const r = fileRisk("r-z", "/z", {
      severity: "HIGH",
      evidence: { secrets: [{ rule_id: "github-token", line: 0, severity: "Medium" }], reachable_by: [] },
    });
    onGet(devicePath(), () => json(200, withRisks([r])));
    renderView();
    const section = await risksSection();
    expect(within(section).getByText(/line 0/)).toBeInTheDocument();
    expect(within(riskItems(section)[0]).getByRole("heading", { level: 3 })).toHaveTextContent("HIGH");
  });
});

// Parts of the page added after the first retest: MCP activity, AI-005/006, explanations, fixes.
describe("newer parts of the page", () => {
  it("findings without a rule, path, status or severity do not crash the table", async () => {
    const findings = [{ id: "f-bare" }, { ...exposure.findings[0], id: "f-nulls", rule_id: null, path: null, severity: null }];
    onGet(devicePath(), () => json(200, withRisks([], { findings: findings as never })));
    renderView();
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(within(table).getAllByText("Unknown secret type")).toHaveLength(2);
    for (const b of table.querySelectorAll(".badge")) expect(b.textContent?.trim()).not.toBe("");
  });

  it("keeps MCP evidence, server subjects and the fix state of a risk", async () => {
    onGet(devicePath(), () =>
      json(200, withRisks([{ ...riskSecretSent, remediation_state: "in_progress" }, { ...riskSecretSent, id: "r-e", evidence: {} }])),
    );
    renderView();
    const [full, empty] = riskItems(await risksSection());
    expect(full).toHaveTextContent("AWS access key ID (high) found in what the AI tool sent to this server, 3 times");
    expect(within(full).getByText("In progress")).toBeInTheDocument();
    expect(within(full).getByText("Where", { selector: "dt" }).nextElementSibling?.querySelector(".path")).toBeNull();
    expect(within(empty).getByText("No details.")).toBeInTheDocument();
  });

  it.each([null, {}, { fix_first: null, findings: null }, { fix_first: [null], findings: [null, { finding_id: "f-1" }] }])(
    "explanations answering %j never break the page",
    async (body) => {
      sideAnswers.explanations = () => json(200, body);
      onGet(devicePath(), () => json(200, exposure));
      renderView();
      await screen.findByRole("table");
      await waitFor(() => expect(fetchMock.mock.calls.map(([u]) => String(u))).toContain(explanationsPath()));
      await act(async () => new Promise((r) => setTimeout(r, 20)));
      expect(screen.getByRole("table")).toBeInTheDocument();
    },
  );

  it.each([null, {}, { servers: null, wrapped_servers: null, recent: null }])(
    "MCP activity answering %j says it couldn't load",
    async (body) => {
      sideAnswers.mcp = () => json(200, body);
      onGet(devicePath(), () => json(200, exposureWithRisks));
      renderView();
      expect(await screen.findByText("Couldn't load the AI activity.")).toBeInTheDocument();
      expect(await risksSection()).toBeInTheDocument();
    },
  );

  it("MCP activity: an invalid date is a dash, and repeated servers and events give no key warnings", async () => {
    const server = { ...mcpActivity.servers[0], last_event_at: "not a date" };
    const event = { ...mcpActivity.recent[0], at: "not a date" };
    sideAnswers.mcp = () => json(200, { ...mcpActivity, servers: [server, server], recent: [event, event] });
    onGet(devicePath(), () => json(200, exposureWithRisks));
    renderView();
    const table = await screen.findByRole("table", { name: "Recent MCP proxy events" });
    const section = table.closest("section") as HTMLElement;
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(section.querySelectorAll("time")).toHaveLength(0);
  });

  it("MCP activity: an older answer never overwrites a newer one", async () => {
    const answers = [deferred(), deferred()];
    let call = 0;
    fetchMock.mockImplementation(async () => answers[call++].promise);
    const section = (key: string) => <McpActivitySection orgId={ORG} deviceId={DEVICE} tools={[]} refreshKey={key} />;
    const { rerender } = render(section("0"));
    rerender(section("1"));
    await act(async () => answers[1].resolve(json(200, mcpActivity)));
    await screen.findByRole("table", { name: "Recent MCP proxy events" });
    await act(async () => answers[0].resolve(json(200, mcpActivity)));
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(screen.getByRole("table", { name: "Recent MCP proxy events" })).toBeInTheDocument();
  });

  it("explanations: an older answer never removes the newer ones", async () => {
    const answers = [deferred(), deferred()];
    let call = 0;
    // A new scan is uploaded between the two filters, so the explanations are asked for again.
    const rescanned = { ...exposure, device: { ...exposure.device, last_upload_at: new Date().toISOString() } };
    fetchMock.mockImplementation(async (input) => {
      if (String(input).includes("/explanations")) return answers[call++].promise;
      if (!isExposureCall(input)) return notFound();
      return json(200, String(input).endsWith("status=all") ? rescanned : exposure);
    });
    renderView();
    await screen.findByRole("table");
    await waitFor(() => expect(call).toBe(1));
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "all" } });
    await waitFor(() => expect(call).toBe(2));
    await act(async () => answers[1].resolve(json(200, explanations)));
    expect((await screen.findAllByText("Why it matters")).length).toBeGreaterThan(0);
    await act(async () => answers[0].resolve(json(200, explanations)));
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(screen.queryAllByText("Why it matters").length).toBeGreaterThan(0);
  });
});
