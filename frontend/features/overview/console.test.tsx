// The organization-wide pages of the Glass console: Overview, AI access, Findings, AI activity.

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AiAccessView } from "@/features/access/AiAccessView";
import { ActivityView } from "@/features/activity/ActivityView";
import { apiError, fetchMock, json, onGet, requestedPaths, resetRoutes } from "@/features/exposure/testing";
import { FindingsView } from "@/features/findings/FindingsView";
import { clearToken, setToken } from "@/lib/auth";
import type { OrgFinding, Overview, ReachFolder } from "@/lib/types";

import { OverviewView } from "./OverviewView";

const search = vi.hoisted(() => ({ query: "" }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(search.query) }));

const ORG = "org-1";
const base = `/api/v1/organizations/${ORG}`;
const none = { high: 0, medium: 0, low: 0 };

const finding: OrgFinding = {
  id: "f-1", rule_id: "AI-004", title: "Secret can be sent out", severity: "high", status: "open",
  subject: { kind: "file", label: "/Users/maya/code/.env", path: "/Users/maya/code/.env", tool_id: null, server: null },
  source: "device", device_id: "d-1", cloud_account_id: null, device_name: "mac-maya", cloud_account_name: null,
  tools: ["cursor"], line: null, ai_note: null, first_seen_at: "2027-01-01T10:00:00Z", last_seen_at: "2027-01-01T10:00:00Z",
  remediation_state: null,
};

const overview: Overview = {
  devices: 3, devices_scanned: 2, last_upload_at: "2027-01-01T10:00:00Z",
  open_risks: { high: 2, medium: 1, low: 0 }, open_secrets: { high: 1, medium: 0, low: 0 }, open_cloud: none,
  folders: 5, files_with_secrets: 1,
  tools: [
    { tool_id: "cursor", name: "Cursor", devices: 2, open_risks: 3, high_risks: 2 },
    { tool_id: "claude-code", name: "Claude Code", devices: 1, open_risks: 0, high_risks: 0 },
  ],
  fix_first: [finding],
  fixes: { open: 0, in_progress: 1, fixed_pending_verify: 0, verified: 4, dismissed: 0 },
  top_devices: [], cloud_accounts: [],
  mcp: { window_days: 7, events: { logged: 1, redacted: 2, blocked: 3 }, top_devices: [] },
};

const folder = (id: string, over: Partial<ReachFolder> = {}): ReachFolder => ({
  asset_id: id, device_id: "d-1", device_name: "mac-maya", path: `/Users/maya/${id}`, write: true, egress: true,
  servers: ["fs"], severity: null, risks: [], files_total: 0, files: [], ...over,
});

const code = folder("code", {
  severity: "high", files_total: 5,
  files: [
    {
      asset_id: "env", path: "/Users/maya/code/.env", severity: "high",
      secrets: [{ finding_id: "s-1", rule_id: "github-token", severity: "high", line: 3, ai_note: null }],
      risks: [{ finding_id: "f-1", rule_id: "AI-004", title: "Secret can be sent out", severity: "high", remediation_state: null }],
    },
  ],
});

const reachPath = (tool: string, risks = false, offset = 0) =>
  `${base}/ai-tools/${tool}/reach?only_risks=${risks}&limit=4&offset=${offset}`;
const reach = (folders: ReachFolder[], total = folders.length, offset = 0) => () =>
  json(200, { tool_id: "x", folders_total: total, offset, folders });
const findingsPath = (kind: string, status = "open", rest = "") => `${base}/findings?kind=${kind}&status=${status}${rest}`;

beforeEach(() => {
  resetRoutes();
  search.query = "";
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
});

describe("Overview", () => {
  it("shows the totals, what to fix first and the tools", async () => {
    onGet(`${base}/overview`, () => json(200, overview));
    render(<OverviewView orgId={ORG} />);
    const first = (await screen.findByRole("heading", { name: "Secret can be sent out" })).closest("li") as HTMLElement;
    expect(first).toHaveTextContent("~/code/.env on mac-maya, reachable by Cursor");
    expect(screen.getByText("Open AI risks").parentElement).toHaveTextContent("3");
    expect(screen.getByText("2 scanned so far")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^Cursor/ })).toHaveAttribute("href", `/orgs/${ORG}/exposure?tool=cursor`);
    expect(screen.getByText("They can reach 5 folders. 1 file in them holds secrets.", { exact: false })).toBeInTheDocument();
  });

  it("offers the first steps in an empty organization", async () => {
    onGet(`${base}/overview`, () => json(200, { ...overview, devices: 0 }));
    render(<OverviewView orgId={ORG} />);
    expect(await screen.findByRole("link", { name: "Add a device" })).toHaveAttribute("href", `/orgs/${ORG}/devices`);
  });

  it("says what failed and loads again", async () => {
    let fail = true;
    onGet(`${base}/overview`, () => (fail ? apiError(500, "error", "Server broke") : json(200, overview)));
    render(<OverviewView orgId={ORG} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the overview: Server broke");
    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Fix these first")).toBeInTheDocument();
  });
});

describe("AI access", () => {
  const view = () => render(<AiAccessView orgId={ORG} orgName="Acme" />);

  it("opens on the worst file of the first tool, with its secrets and a fix", async () => {
    onGet(`${base}/overview`, () => json(200, overview));
    onGet(reachPath("cursor"), reach([code, folder("docs")]));
    view();
    const details = await screen.findByRole("region", { name: "Details" });
    await within(details).findByRole("heading", { name: ".env" });
    expect(details).toHaveTextContent("GitHub token");
    expect(details).toHaveTextContent("line 3");
    expect(within(details).getByRole("link", { name: "mac-maya" })).toHaveAttribute("href", `/orgs/${ORG}/devices/d-1/exposure`);
    expect(within(details).getByRole("button", { name: "See how to fix it" })).toBeInTheDocument();
    expect(screen.getByText("and 2 more files")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Folder \/Users\/maya\/docs on mac-maya/ }));
    expect(details).toHaveTextContent("No open findings in this folder.");
    expect(within(details).queryByRole("button", { name: "See how to fix it" })).not.toBeInTheDocument();
  });

  it("starts with the tool from the link, switches tools and filters", async () => {
    search.query = "tool=claude-code";
    onGet(`${base}/overview`, () => json(200, overview));
    onGet(reachPath("claude-code"), reach([]));
    onGet(reachPath("cursor"), reach([code]));
    onGet(reachPath("cursor", true), reach([]));
    view();
    expect(await screen.findByText("The last scans found Claude Code but no folders it can reach.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Cursor/ }));
    expect(await screen.findByRole("button", { name: /^File/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Only with findings" }));
    expect(await screen.findByText(/^Nothing here/)).toBeInTheDocument();
  });

  it("pages through many folders", async () => {
    onGet(`${base}/overview`, () => json(200, overview));
    onGet(reachPath("cursor"), reach(["a", "b", "c", "d"].map((id) => folder(id)), 5));
    onGet(reachPath("cursor", false, 4), reach([folder("e")], 5, 4));
    view();
    expect(await screen.findByText("Folders 1 to 4 of 5, highest risk first")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Folders 5 to 5 of 5, highest risk first")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("keeps the tools when the folders can't be loaded", async () => {
    onGet(`${base}/overview`, () => json(200, overview));
    onGet(reachPath("cursor"), () => apiError(500, "error", "Server broke"));
    view();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load its folders: Server broke");
    expect(screen.getByRole("button", { name: /^Claude Code/ })).toBeInTheDocument();
  });
});

describe("Findings", () => {
  const devices = () => onGet(`${base}/exposure/devices`, () => json(200, [{ device_id: "d-1", name: "mac-maya" }]));

  it("lists risks, and asks again for each filter", async () => {
    devices();
    onGet(findingsPath("risk"), () => json(200, [finding]));
    onGet(findingsPath("secret"), () =>
      json(200, [{ ...finding, id: "s-1", rule_id: "github-token", line: 3, tools: ["claude-code", "cursor"] }]),
    );
    onGet(findingsPath("secret", "dismissed"), () => json(200, []));
    onGet(findingsPath("secret", "dismissed", "&device_id=d-1"), () => json(200, []));
    render(<FindingsView orgId={ORG} />);
    expect(await screen.findByText("Secret can be sent out")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Secrets AI can reach" }));
    const row = (await screen.findByText("GitHub token")).closest("tr") as HTMLElement;
    expect(row).toHaveTextContent("line 3, mac-maya");
    expect(row).toHaveTextContent("Claude CodeCursor");
    fireEvent.click(screen.getByRole("button", { name: "Dismissed" }));
    expect(await screen.findByText("No dismissed secrets.")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("combobox", { name: "Device" }), { target: { value: "d-1" } });
    expect(await screen.findByText("No dismissed secrets on this device.")).toBeInTheDocument();
  });

  it("loads more with the cursor added to the filter", async () => {
    devices();
    onGet(findingsPath("risk"), () => {
      const r = json(200, [finding]);
      r.headers.set("X-Next-Cursor", "c.1");
      return r;
    });
    onGet(findingsPath("risk", "open", "&cursor=c.1"), () => json(200, [{ ...finding, id: "f-2" }]));
    render(<FindingsView orgId={ORG} />);
    fireEvent.click(await screen.findByRole("button", { name: "Load more risks" }));
    await waitFor(() => expect(screen.getAllByText("Secret can be sent out")).toHaveLength(2));
  });
});

describe("AI activity", () => {
  const row = (id: string, name: string, logged: number) => ({
    device_id: id, name, platform: "macos", wrapped_servers: 1,
    events_7d: { logged, redacted: 0, blocked: 0 }, last_event_at: null,
  });
  const detail = (id: string) => `${base}/devices/${id}/mcp-activity`;

  it("adds the devices up and shows the busiest one, then the one picked", async () => {
    onGet(`${base}/mcp-activity`, () => json(200, [row("d-1", "quiet", 1), row("d-2", "busy", 4)]));
    for (const id of ["d-1", "d-2"]) onGet(detail(id), () => json(200, { wrapped_servers: [], servers: [], recent: [] }));
    render(<ActivityView orgId={ORG} />);
    expect(await screen.findByRole("heading", { name: "In detail: busy" })).toBeInTheDocument();
    expect(screen.getByText("The secret went through").closest(".filter")).toHaveTextContent("5");
    fireEvent.click(screen.getByRole("button", { name: "Show quiet" }));
    expect(await screen.findByRole("heading", { name: "In detail: quiet" })).toBeInTheDocument();
    await waitFor(() => expect(requestedPaths()).toContain(detail("d-1")));
  });
});
