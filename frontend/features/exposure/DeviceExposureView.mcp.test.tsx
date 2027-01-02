import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";

import { DeviceExposureView } from "./DeviceExposureView";
import {
  DEVICE,
  ORG,
  devicePath,
  exposure,
  exposureWithMcpRisks,
  mcpActivity,
  mcpActivityNoneWrapped,
  mcpActivityPath,
} from "./fixtures";
import { installToolIds } from "./McpActivitySection";
import { apiError, fetchMock, json, onGet, requestedPaths, resetRoutes } from "./testing";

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

function renderView() {
  return render(<DeviceExposureView orgId={ORG} deviceId={DEVICE} />);
}

async function activitySection(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { level: 2, name: "AI activity" })).closest("section") as HTMLElement;
}

describe("DeviceExposureView AI activity (MCP proxy)", () => {
  it("shows each server's last 7 days and the recent events, names and counts only", async () => {
    onGet(devicePath(), () => json(200, exposure));
    onGet(mcpActivityPath(), () => json(200, mcpActivity));
    renderView();

    const section = await activitySection();
    const h2s = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(h2s.indexOf("AI activity")).toBeGreaterThan(h2s.indexOf("AI tools and what they can reach"));

    const servers = await within(section).findByRole("table", {
      name: "MCP servers and what the proxy did in the last 7 days",
    });
    const rows = within(servers).getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getByRole("rowheader").textContent)).toEqual([
      "Claude Desktop · fetch-and-files can send data out",
      "Claude Desktop · filesystem",
      "Claude Desktop · github", // wrapped, no events yet
    ]);
    expect(within(rows[0]).getByText("Checked by DataShield")).toHaveClass("badge-ok");
    expect(within(rows[0]).getAllByRole("cell").map((c) => c.textContent)).toEqual([
      "Checked by DataShield",
      "2",
      "1",
      "1",
      "5 minutes ago",
    ]);
    expect(within(rows[1]).getByText("Not wrapped")).toHaveClass("badge-warn");
    expect(within(rows[1]).getByText("none on record")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Checked by DataShield")).toBeInTheDocument();

    const events = within(section).getByRole("table", { name: "Recent MCP proxy events" });
    const [redacted, logged, tooLarge] = within(events).getAllByRole("row").slice(1);
    expect(within(redacted).getAllByRole("cell").map((c) => c.textContent)).toEqual([
      "5 minutes ago",
      "Claude Desktop",
      "fetch-and-files",
      "fetch",
      "AWS access key ID ×2sent to the server",
      "Redacted",
    ]);
    expect(logged).toHaveTextContent("GitHub token, acme-future-rulereturned by the server");
    expect(within(logged).getByText("Logged")).toHaveClass("badge-warn");
    expect(tooLarge).toHaveTextContent("Not checked (over 16 MB)");
    expect(within(tooLarge).getByText("Too large to check")).toBeInTheDocument();

    // Something is wrapped, so no install command.
    expect(within(section).queryByText(/datashield-agent mcp install/)).not.toBeInTheDocument();
  });

  it("offers the install command to copy when no server is wrapped", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    onGet(devicePath(), () => json(200, exposure));
    onGet(mcpActivityPath(), () => json(200, mcpActivityNoneWrapped));
    renderView();

    const section = await activitySection();
    expect(await within(section).findByText(/No MCP server on this device runs through/)).toBeInTheDocument();
    // Only Claude Desktop has MCP servers; the others only have their built-in agents.
    expect(within(section).getByTestId("mcp-install-claude-desktop")).toHaveTextContent(
      "datashield-agent mcp install --tool claude-desktop --all",
    );
    expect(within(section).queryByTestId("mcp-install-cursor")).not.toBeInTheDocument();
    fireEvent.click(within(section).getByRole("button", { name: "Copy the command for Claude Desktop" }));
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith("datashield-agent mcp install --tool claude-desktop --all"),
    );
    expect(within(section).getAllByText("Not wrapped")).toHaveLength(2);
    expect(within(section).queryByRole("table", { name: "Recent MCP proxy events" })).not.toBeInTheDocument();
  });

  it("shows nothing for a backend without the MCP proxy", async () => {
    onGet(devicePath(), () => json(200, exposure));
    onGet(mcpActivityPath(), () => apiError(404, "not_found", "Not found"));
    renderView();
    await screen.findByRole("heading", { name: "AI tools and what they can reach" });
    await waitFor(() => expect(requestedPaths()).toContain(mcpActivityPath()));
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument());
    expect(screen.queryByRole("heading", { name: "AI activity" })).not.toBeInTheDocument();
  });

  it("says when the activity can't be loaded, without an alert", async () => {
    onGet(devicePath(), () => json(200, exposure));
    onGet(mcpActivityPath(), () => apiError(500, "internal", "Boom"));
    renderView();
    const section = await activitySection();
    expect(await within(section).findByText("Couldn't load the AI activity.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("picks the tools to offer the command for", () => {
    const tool = (tool_id: string, names: string[]) => ({
      tool_id,
      name: tool_id,
      servers: names.map((name) => ({ name, egress: false, reaches: [] })),
    });
    expect(installToolIds([tool("cursor", ["(built-in)"]), tool("claude-desktop", ["fs"])], null)).toEqual([
      "claude-desktop",
    ]);
    expect(installToolIds([tool("cursor", ["(built-in)"])], null)).toEqual(["cursor"]);
    expect(installToolIds([], null)).toEqual(["claude-desktop", "cursor", "claude-code"]);
    expect(installToolIds([], { ...mcpActivityNoneWrapped })).toEqual(["claude-desktop"]);
  });
});

describe("DeviceExposureView AI-005 and AI-006 risks", () => {
  function riskItem(section: HTMLElement, ruleId: string): HTMLElement {
    const item = within(section)
      .getAllByRole("listitem")
      .find((li) => li.classList.contains("risk") && li.textContent?.includes(ruleId));
    if (!item) throw new Error(`no risk ${ruleId}`);
    return item;
  }
  const detail = (item: HTMLElement, term: string) =>
    within(item).getByText(term, { selector: "dt" }).nextElementSibling as HTMLElement;

  it("lists them with the other AI rules, with counts and times but no values", async () => {
    onGet(devicePath(), () => json(200, exposureWithMcpRisks));
    onGet(mcpActivityPath(), () => json(200, mcpActivity));
    renderView();

    const section = (await screen.findByRole("heading", { level: 2, name: "Risks" })).closest("section") as HTMLElement;
    const titles = within(section)
      .getAllByRole("heading", { level: 3 })
      .map((h) => h.textContent);
    expect(titles.slice(-2)).toEqual([
      "High Secret sent to an AI tool that can send data out AI-005",
      "Low Secret blocked before reaching an AI tool AI-006",
    ]);

    const sent = riskItem(section, "AI-005");
    expect(detail(sent, "Where")).toHaveTextContent("Claude Desktop · fetch-and-files");
    expect(detail(sent, "Why")).toHaveTextContent(
      "AWS access key ID (high) found in what the AI tool sent to this server, 3 times: 2 logged, 1 redacted. MCP tool: fetch.",
    );
    expect(detail(sent, "Why")).toHaveTextContent("First seen in traffic");
    expect(detail(sent, "Fix")).toHaveTextContent("Rotate the secret");

    const blocked = riskItem(section, "AI-006");
    expect(detail(blocked, "Why")).toHaveTextContent(
      "GitHub token (high) found in what the AI tool sent to this server, 1 time: 1 blocked.",
    );
    expect(within(detail(blocked, "Why")).queryByText(/First seen in traffic/)).not.toBeInTheDocument();
    // Fix these first stays on AI-004 (files an AI tool can read and send out).
    const fixFirst = screen.getByRole("heading", { name: "Fix these first" }).closest("section") as HTMLElement;
    expect(fixFirst).not.toHaveTextContent("AWS access key ID");
  });
});
