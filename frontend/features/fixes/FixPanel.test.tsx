import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, bodyOf, calls, fetchMock, json, on, resetRoutes } from "@/features/cloud/testing";
import { CurrentOrgContext } from "@/features/orgs/OrgShell";
import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { Role } from "@/lib/types";

import { FixPanel, type FixTarget } from "./FixPanel";
import {
  ME,
  ORG,
  OTHER,
  cloudFix,
  currentUser,
  deviceFix,
  events,
  eventsPath,
  fixPath,
  mePath,
  members,
  membersPath,
  remediation,
  remediationPath,
} from "./fixtures";

const deviceTarget: FixTarget = {
  findingId: "r-2",
  title: "AI tool can read your whole home folder",
  where: "/Users/dev",
  fallbackFix: ["Give the tool only the project folders it needs."],
  source: "device",
};

const cloudTarget: FixTarget = {
  findingId: "cf-2",
  title: "Bucket is public",
  where: "Bucket acme-public",
  fallbackFix: ["Turn on Block Public Access for the bucket."],
  source: "cloud",
};

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  on("GET", membersPath, () => json(200, members));
  on("GET", mePath, () => json(200, currentUser));
  on("GET", eventsPath("rem-1"), () => json(200, events));
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

const page = (rows: unknown, next: string | null) =>
  new Response(JSON.stringify(rows), { status: 200, headers: next ? { "X-Next-Cursor": next } : {} });

function renderPanel(target: FixTarget = deviceTarget, role: Role | null = null) {
  const onClose = vi.fn();
  const onStateChange = vi.fn();
  const panel = <FixPanel orgId={ORG} target={target} onClose={onClose} onStateChange={onStateChange} />;
  const org = role ? { id: ORG, name: "Acme", slug: "acme", is_synthetic: false, role } : null;
  render(<CurrentOrgContext.Provider value={org}>{panel}</CurrentOrgContext.Provider>);
  return { onClose, onStateChange };
}

async function dialog(): Promise<HTMLElement> {
  return screen.findByRole("dialog", { name: /^Fix:/ });
}

describe("FixPanel", () => {
  it("shows the steps and the agent command with a copy button for a device finding", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    renderPanel();

    const panel = await dialog();
    const steps = await within(panel).findByRole("region", { name: "Steps" });
    expect(within(steps).getAllByRole("listitem").map((li) => li.textContent)).toEqual(deviceFix.fix!.steps);
    expect(within(panel).getByTestId("agent-command")).toHaveTextContent(deviceFix.fix!.agent_command!);
    expect(within(panel).queryByRole("region", { name: "AWS commands" })).not.toBeInTheDocument();
    expect(within(panel).getByText(/next scan no longer finds/)).toBeInTheDocument();

    fireEvent.click(within(panel).getByRole("button", { name: "Copy agent command" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(deviceFix.fix!.agent_command));
    expect(await within(panel).findByText("Copied")).toBeInTheDocument();
  });

  it("shows each cloud command with its own copy button and the run-it-yourself note", async () => {
    on("GET", fixPath("cf-2"), () => json(200, cloudFix));
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    renderPanel(cloudTarget);

    const panel = await dialog();
    const cmds = await within(panel).findByRole("region", { name: "AWS commands" });
    expect(within(cmds).getByRole("note")).toHaveTextContent(
      "DataShield never changes your AWS account; run these yourself.",
    );
    expect(within(cmds).getByTestId("cloud-command-1")).toHaveTextContent(cloudFix.fix!.cloud_commands[0]);
    expect(within(cmds).getByTestId("cloud-command-2")).toHaveTextContent(cloudFix.fix!.cloud_commands[1]);
    expect(within(panel).queryByTestId("agent-command")).not.toBeInTheDocument();

    fireEvent.click(within(cmds).getByRole("button", { name: "Copy AWS command 2" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(cloudFix.fix!.cloud_commands[1]));
  });

  it("falls back to the finding's own fix text when the server has no fixes (404)", async () => {
    on("GET", fixPath("r-2"), () => apiError(404, "not_found", "Not found"));
    renderPanel();

    const panel = await dialog();
    expect(await within(panel).findByText("No guided fix yet.")).toBeInTheDocument();
    expect(within(panel).getByText("Give the tool only the project folders it needs.")).toBeInTheDocument();
    // No tracking without the fix API.
    expect(within(panel).queryByRole("combobox", { name: "State" })).not.toBeInTheDocument();
    expect(calls("GET", membersPath)).toHaveLength(0);
  });

  it("falls back to the finding's fix text when the fix is empty, but still tracks it", async () => {
    on("GET", fixPath("r-2"), () => json(200, { ...deviceFix, fix: null }));
    renderPanel();

    const panel = await dialog();
    expect(await within(panel).findByText("No guided fix yet.")).toBeInTheDocument();
    expect(within(panel).getByText("Give the tool only the project folders it needs.")).toBeInTheDocument();
    expect(within(panel).getByRole("combobox", { name: "State" })).toHaveValue("open");
  });

  it("shows an error with Try again and still the fix text", async () => {
    let n = 0;
    on("GET", fixPath("r-2"), () => (n++ === 0 ? apiError(500, "internal", "Server error") : json(200, deviceFix)));
    renderPanel();

    const panel = await dialog();
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Couldn't load the fix: Server error");
    expect(within(panel).getByText("Give the tool only the project folders it needs.")).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: "Try again" }));
    expect(await within(panel).findByTestId("agent-command")).toBeInTheDocument();
  });

  it("starts a fix: state and assignee are saved with PUT and the row is told", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    on("PUT", remediationPath("r-2"), () =>
      json(200, remediation({ state: "in_progress", assignee: { id: ME, email: "me@example.com" }, note: null })),
    );
    const { onStateChange } = renderPanel();

    const panel = await dialog();
    const state = await within(panel).findByRole("combobox", { name: "State" });
    expect(within(state).getAllByRole("option").map((o) => o.textContent)).toEqual([
      "Open",
      "In progress",
      "Waiting for next scan",
      "Dismissed",
    ]);
    const save = within(panel).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled(); // nothing changed yet

    fireEvent.change(state, { target: { value: "in_progress" } });
    const assignee = within(panel).getByRole("combobox", { name: "Assigned to" });
    await waitFor(() =>
      expect(within(assignee).getAllByRole("option").map((o) => o.textContent)).toEqual([
        "Nobody",
        "Sam Lee (me@example.com), me",
        "alex@example.com",
      ]),
    );
    fireEvent.change(assignee, { target: { value: ME } });
    fireEvent.click(save);

    await waitFor(() => expect(calls("PUT", remediationPath("r-2"))).toHaveLength(1));
    expect(bodyOf(calls("PUT", remediationPath("r-2"))[0])).toEqual({ state: "in_progress", assignee_user_id: ME });
    expect(onStateChange).toHaveBeenCalledWith("r-2", "in_progress");
    expect(await within(panel).findByText("Saved.")).toBeInTheDocument();
    expect(panel).toHaveFocus(); // or Escape would stop working after a save
    expect(within(panel).getByRole("combobox", { name: "State" })).toHaveValue("in_progress");
    // The timeline appears once the fix exists.
    const history = await within(panel).findByRole("region", { name: "History" });
    const items = await within(history).findAllByRole("listitem");
    expect(items[1]).toHaveTextContent("alex@example.com");
    expect(items[1]).toHaveTextContent("Open → In progress: On it");
  });

  it("needs a reason to dismiss, then sends it", async () => {
    on("GET", fixPath("r-2"), () => json(200, { ...deviceFix, remediation: remediation() }));
    on("PUT", remediationPath("r-2"), () =>
      json(200, remediation({ state: "dismissed", dismissed_reason: "accepted_risk", updated_at: "2027-01-01T11:00:00Z" })),
    );
    const { onStateChange } = renderPanel(deviceTarget, "admin");

    const panel = await dialog();
    fireEvent.change(await within(panel).findByRole("combobox", { name: "State" }), { target: { value: "dismissed" } });
    const reason = within(panel).getByRole("combobox", { name: "Why dismiss it?" });
    fireEvent.click(within(panel).getByRole("button", { name: "Dismiss" }));

    expect(await within(panel).findByText("Choose why you're dismissing this fix.")).toBeInTheDocument();
    expect(reason).toHaveAttribute("aria-invalid", "true");
    expect(calls("PUT", remediationPath("r-2"))).toHaveLength(0);

    fireEvent.change(reason, { target: { value: "accepted_risk" } });
    fireEvent.change(within(panel).getByRole("textbox", { name: "Note" }), { target: { value: "Test Mac only" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Dismiss" }));

    await waitFor(() => expect(calls("PUT", remediationPath("r-2"))).toHaveLength(1));
    expect(bodyOf(calls("PUT", remediationPath("r-2"))[0])).toEqual({
      state: "dismissed",
      dismissed_reason: "accepted_risk",
      note: "Test Mac only",
    });
    expect(onStateChange).toHaveBeenCalledWith("r-2", "dismissed");
  });

  it("offers to reopen a dismissed fix and keeps the assignee and note", async () => {
    on("GET", fixPath("r-2"), () =>
      json(200, { ...deviceFix, remediation: remediation({ state: "dismissed", dismissed_reason: "false_positive" }) }),
    );
    on("PUT", remediationPath("r-2"), () => json(200, remediation({ state: "open", updated_at: "2027-01-01T12:00:00Z" })));
    renderPanel(deviceTarget, "owner");

    const panel = await dialog();
    const state = await within(panel).findByRole("combobox", { name: "State" });
    expect(state).toHaveValue("dismissed");
    expect(within(panel).getByRole("combobox", { name: "Why dismiss it?" })).toHaveValue("false_positive");
    expect(within(panel).getByRole("combobox", { name: "Assigned to" })).toHaveValue(OTHER);
    expect(within(panel).getByRole("textbox", { name: "Note" })).toHaveValue("Narrowing Cursor to the app folder.");

    fireEvent.change(state, { target: { value: "open" } });
    expect(within(panel).queryByRole("combobox", { name: "Why dismiss it?" })).not.toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls("PUT", remediationPath("r-2"))).toHaveLength(1));
    expect(bodyOf(calls("PUT", remediationPath("r-2"))[0])).toEqual({ state: "open" });
  });

  it("says who may change it when the server refuses (403)", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    on("PUT", remediationPath("r-2"), () => apiError(403, "forbidden", "Forbidden"));
    renderPanel();

    const panel = await dialog();
    fireEvent.change(await within(panel).findByRole("combobox", { name: "State" }), { target: { value: "in_progress" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Save" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent(
      "You can't change this fix. Owners, admins and the person it's assigned to can.",
    );
  });

  it("is read-only for a viewer who isn't the assignee", async () => {
    on("GET", fixPath("r-2"), () => json(200, { ...deviceFix, remediation: remediation() }));
    renderPanel(deviceTarget, "viewer");

    const panel = await dialog();
    const tracking = await within(panel).findByRole("region", { name: "Who is fixing it" });
    await waitFor(() => expect(within(tracking).getByText("alex@example.com")).toBeInTheDocument());
    expect(within(tracking).getByText("In progress")).toBeInTheDocument();
    expect(within(tracking).queryByRole("combobox")).not.toBeInTheDocument();
    expect(within(tracking).getByText(/Only owners, admins and the person/)).toBeInTheDocument();
  });

  it("lets the assignee change it even as a viewer", async () => {
    on("GET", fixPath("r-2"), () =>
      json(200, { ...deviceFix, remediation: remediation({ assignee: { id: ME, email: "me@example.com" } }) }),
    );
    renderPanel(deviceTarget, "viewer");

    const panel = await dialog();
    expect(await within(panel).findByRole("combobox", { name: "State" })).toHaveValue("in_progress");
  });

  it("shows Verified without letting anyone pick it", async () => {
    on("GET", fixPath("r-2"), () =>
      json(200, { ...deviceFix, remediation: remediation({ state: "verified", verified_at: "2027-01-01T12:00:00Z" }) }),
    );
    renderPanel();

    const panel = await dialog();
    const state = await within(panel).findByRole("combobox", { name: "State" });
    expect(state).toHaveValue("verified");
    expect(within(panel).getByText(/the last scan no longer found this problem/)).toBeInTheDocument();
  });

  it("still lets you pick Nobody or yourself when the member list fails", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    on("GET", membersPath, () => apiError(500, "internal", "Server error"));
    renderPanel();

    const panel = await dialog();
    const assignee = await within(panel).findByRole("combobox", { name: "Assigned to" });
    await waitFor(() =>
      expect(within(assignee).getAllByRole("option").map((o) => o.textContent)).toEqual(["Nobody", "Me"]),
    );
    expect(within(panel).getByText("Couldn't load the member list.")).toBeInTheDocument();
  });

  it("lists the members of every page in the assignee picker", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    const late = { ...members[0], user_id: "u-late", email: "late@example.com", full_name: null };
    on("GET", membersPath, () => page(members, "c1"));
    on("GET", `${membersPath}?cursor=c1`, () => page([members[0], late], null)); // one again
    renderPanel();

    const assignee = await within(await dialog()).findByRole("combobox", { name: "Assigned to" });
    expect(await within(assignee).findByRole("option", { name: "late@example.com" })).toBeInTheDocument();
    expect(within(assignee).getAllByRole("option")).toHaveLength(1 + members.length + 1);
    expect(screen.queryByText(/not everyone/)).not.toBeInTheDocument();
  });

  it("says so when the picker can't list everyone", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    on("GET", membersPath, () => page(members, "c1"));
    on("GET", `${membersPath}?cursor=c1`, () => apiError(500, "internal", "Server error"));
    renderPanel();

    const panel = await dialog();
    expect(
      await within(panel).findByText(`Only the first ${members.length} members are listed here, not everyone.`),
    ).toBeInTheDocument();
    const assignee = within(panel).getByRole("combobox", { name: "Assigned to" });
    expect(within(assignee).getAllByRole("option")).toHaveLength(1 + members.length);
  });

  it("closes with the Close button and with Escape", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    const { onClose } = renderPanel();
    const panel = await dialog();
    expect(within(panel).getByRole("button", { name: "Close" })).toHaveFocus();
    fireEvent.click(within(panel).getByRole("button", { name: "Close" }));
    fireEvent.keyDown(panel, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("keeps the note to 2,000 characters", async () => {
    on("GET", fixPath("r-2"), () => json(200, deviceFix));
    renderPanel();
    const panel = await dialog();
    const note = await within(panel).findByRole("textbox", { name: "Note" });
    expect(note).toHaveAttribute("maxLength", "2000");
    fireEvent.change(note, { target: { value: "x".repeat(2100) } });
    expect(note).toHaveValue("x".repeat(2000));
    expect(within(panel).getByText(/2000 of 2000 characters/)).toBeInTheDocument();
  });
});
