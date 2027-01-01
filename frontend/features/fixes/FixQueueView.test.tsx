import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, calls, fetchMock, json, on, resetRoutes } from "@/features/cloud/testing";
import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";

import { FixQueueView } from "./FixQueueView";
import { ORG, queueItem, queuePath } from "./fixtures";

const deviceItem = queueItem();
const cloudItem = queueItem({
  id: "rem-2",
  finding_id: "cf-2",
  state: "fixed_pending_verify",
  assignee: null,
  note: null,
  finding: {
    id: "cf-2",
    rule_id: "AWS-S3-001",
    title: "Bucket is public",
    subject: "arn:aws:s3:::acme-public-assets",
    source: "cloud",
    device_id: null,
    device_name: null,
    cloud_account_id: "acc-1",
    cloud_account_name: "Production",
  },
});
const dismissedItem = queueItem({
  id: "rem-3",
  finding_id: "f-3",
  state: "dismissed",
  dismissed_reason: "false_positive",
  finding: { id: "f-3", rule_id: "generic-secret-assignment", title: "", subject: "/Users/dev/app/test.env", device_id: null },
});

const all = { items: [deviceItem, cloudItem, dismissedItem], counts: { open: 3, in_progress: 1, fixed_pending_verify: 1, verified: 4, dismissed: 1 } };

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

function renderQueue() {
  return render(<FixQueueView orgId={ORG} />);
}

async function rows(): Promise<HTMLElement[]> {
  const table = await screen.findByRole("table");
  return within(table).getAllByRole("row").slice(1);
}

describe("FixQueueView", () => {
  it("shows the counts by state and a row per fix linking to its finding", async () => {
    on("GET", queuePath(), () => json(200, all));
    renderQueue();

    expect(screen.getByRole("heading", { level: 1, name: "Fix queue" })).toBeInTheDocument();
    const counts = await screen.findByRole("region", { name: "Fixes by state" });
    const cards = within(counts).getAllByRole("term").map((dt) => `${dt.textContent} ${dt.nextElementSibling?.textContent}`);
    expect(cards).toEqual(["Open 3", "In progress 1", "Waiting for next scan 1", "Verified 4", "Dismissed 1"]);

    const [device, cloud, dismissed] = await rows();
    expect(within(device).getByText("In progress")).toBeInTheDocument();
    expect(within(device).getByRole("link", { name: "AI tool can read your whole home folder" })).toHaveAttribute(
      "href",
      `/orgs/${ORG}/devices/22222222-2222-2222-2222-222222222222/exposure#finding-r-2`,
    );
    expect(within(device).getByText("Device")).toBeInTheDocument();
    expect(within(device).getByText("Dev MacBook · cursor · fs-home · /Users/dev")).toBeInTheDocument();
    expect(within(device).getByText("alex@example.com")).toBeInTheDocument();
    expect(within(device).getByText("Narrowing Cursor to the app folder.")).toBeInTheDocument();

    expect(within(cloud).getByText("Waiting for next scan")).toBeInTheDocument();
    expect(within(cloud).getByRole("link", { name: "Bucket is public" })).toHaveAttribute(
      "href",
      `/orgs/${ORG}/cloud/acc-1#finding-cf-2`,
    );
    expect(within(cloud).getByText("Cloud")).toBeInTheDocument();
    expect(within(cloud).getByText("Nobody")).toBeInTheDocument();

    // No place to link to: the rule ID stands in for the title, and there's no link.
    expect(within(dismissed).queryByRole("link")).not.toBeInTheDocument();
    expect(within(dismissed).getByRole("rowheader")).toHaveTextContent("generic-secret-assignment");
    expect(within(dismissed).getByText("Not a real problem (false positive)")).toBeInTheDocument();
  });

  it("filters by state, source and assigned to me", async () => {
    on("GET", queuePath(), () => json(200, all));
    on("GET", queuePath("state=in_progress"), () => json(200, { items: [deviceItem], counts: all.counts }));
    on("GET", queuePath("state=in_progress&source=cloud"), () => json(200, { items: [], counts: all.counts }));
    on("GET", queuePath("state=in_progress&assignee=me&source=cloud"), () => json(200, { items: [], counts: all.counts }));
    renderQueue();
    await rows();

    fireEvent.change(screen.getByRole("combobox", { name: "State" }), { target: { value: "in_progress" } });
    await waitFor(async () => expect(await rows()).toHaveLength(1));

    fireEvent.change(screen.getByRole("combobox", { name: "Where" }), { target: { value: "cloud" } });
    expect(await screen.findByText("No fixes match these filters.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("checkbox", { name: "Assigned to me" }));
    await waitFor(() => expect(calls("GET", queuePath("state=in_progress&assignee=me&source=cloud"))).toHaveLength(1));
  });

  it("filters by a state when its count is pressed, and clears it on a second press", async () => {
    on("GET", queuePath(), () => json(200, all));
    on("GET", queuePath("state=verified"), () => json(200, { items: [], counts: all.counts }));
    renderQueue();
    await rows();

    const verified = screen.getByRole("button", { name: "Show verified fixes (4)" });
    fireEvent.click(verified);
    await waitFor(() => expect(calls("GET", queuePath("state=verified"))).toHaveLength(1));
    expect(screen.getByRole("combobox", { name: "State" })).toHaveValue("verified");
    expect(screen.getByRole("button", { name: "Show verified fixes (4)" })).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(screen.getByRole("button", { name: "Show verified fixes (4)" }));
    await waitFor(() => expect(screen.getByRole("combobox", { name: "State" })).toHaveValue(""));
  });

  it("says when there are no fixes yet", async () => {
    on("GET", queuePath(), () => json(200, { items: [], counts: {} }));
    renderQueue();
    expect(await screen.findByText(/No fixes yet/)).toBeInTheDocument();
  });

  it("says when the server has no fix queue (404)", async () => {
    on("GET", queuePath(), () => apiError(404, "not_found", "Not found"));
    renderQueue();
    expect(await screen.findByText("The fix queue isn't available on this DataShield server yet.")).toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("shows an error with Try again", async () => {
    let n = 0;
    on("GET", queuePath(), () => (n++ === 0 ? apiError(500, "internal", "Server error") : json(200, all)));
    renderQueue();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the fix queue: Server error");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await rows()).toHaveLength(3);
  });
});
