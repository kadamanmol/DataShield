import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import { REACH_NOTE } from "@/lib/cloud";
import type { Role } from "@/lib/types";

import { CloudAccountView } from "./CloudAccountView";
import {
  ACCOUNT,
  ORG,
  accessPath,
  accountPath,
  finishedScan,
  inventory,
  inventoryPath,
  reportsReach,
  scanHistory,
  scannedAccount,
  scansPath,
  v1PolicyAccount,
  v2Account,
  v2Inventory,
  v2InventoryOldRole,
} from "./fixtures";
import { apiError, bodyOf, calls, fetchMock, json, on, resetRoutes } from "./testing";

const REPORTS_ARN = "arn:aws:s3:::acme-reports";

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
  on("GET", scansPath, () => json(200, scanHistory));
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function renderView(role: Role = "viewer") {
  return render(<CloudAccountView orgId={ORG} accountId={ACCOUNT} role={role} />);
}

function serve(account = v2Account, inv = v2Inventory) {
  on("GET", accountPath, () => json(200, account));
  on("GET", inventoryPath, () => json(200, inv));
}

describe("CloudAccountView schedule (wave 2)", () => {
  it("lets admins pick daily, weekly or off and shows the next scan", async () => {
    serve();
    on("PATCH", accountPath, () => json(200, { ...v2Account, scan_schedule: "weekly", next_scan_at: v2Account.next_scan_at }));
    renderView("admin");

    const select = await screen.findByRole("combobox", { name: "Automatic scans" });
    expect(select).toHaveValue("daily");
    expect(within(select).getAllByRole("option").map((o) => o.textContent)).toEqual(["Off", "Daily", "Weekly"]);
    expect(screen.getByTestId("next-scan")).toHaveTextContent("Next scan in 5 hours");
    expect(screen.getByRole("status")).toHaveTextContent(
      /Last scan Finished 30 minutes ago \(scheduled\) · 2 buckets.*Since the scan before: \+3 new, 2 resolved · 1 new asset/,
    );

    fireEvent.change(select, { target: { value: "weekly" } });
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Automatic scans" })).toHaveValue("weekly"));
    expect(calls("PATCH", accountPath).map(bodyOf)).toEqual([{ scan_schedule: "weekly" }]);
    // The inventory is kept; the account isn't loaded again.
    expect(screen.getByRole("tab", { name: "Buckets (3)" })).toBeInTheDocument();
    expect(calls("GET", inventoryPath)).toHaveLength(1);
  });

  it("says when automatic scans are off and shows an error when saving fails", async () => {
    serve({ ...v2Account, scan_schedule: "off", next_scan_at: null });
    on("PATCH", accountPath, () => apiError(403, "forbidden", "Forbidden"));
    renderView("owner");

    const select = await screen.findByRole("combobox", { name: "Automatic scans" });
    expect(screen.getByTestId("next-scan")).toHaveTextContent("Automatic scans are off. Use Scan now to scan.");
    fireEvent.change(select, { target: { value: "daily" } });
    expect(await screen.findByRole("alert")).toHaveTextContent("Only organization admins and owners can change automatic scans.");
    expect(select).toHaveValue("off");
  });

  it("shows members the schedule as text", async () => {
    serve();
    renderView("viewer");
    expect(await screen.findByText("Automatic scans: Daily")).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Automatic scans" })).not.toBeInTheDocument();
  });

  it("hides the schedule for an older backend", async () => {
    serve(scannedAccount, inventory);
    renderView("admin");
    await screen.findByRole("tab", { name: "Buckets (2)" });
    expect(screen.queryByText(/Automatic scans/)).not.toBeInTheDocument();
    expect(screen.queryByTestId("next-scan")).not.toBeInTheDocument();
  });
});

describe("CloudAccountView scan history (wave 2)", () => {
  it("lists recent scans newest first with what started them and what changed", async () => {
    serve();
    renderView();
    const section = (await screen.findByRole("heading", { name: "Scan history" })).closest("section") as HTMLElement;
    const rows = (await within(section).findAllByRole("row")).slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent("30 minutes ago");
    expect(rows[0]).toHaveTextContent("Finished");
    expect(rows[0]).toHaveTextContent("Scheduled");
    expect(rows[0]).toHaveTextContent("+3 new, 2 resolved · 1 new asset");
    expect(rows[1]).toHaveTextContent("Finished with gaps");
    expect(rows[1]).toHaveTextContent("No changes");
    expect(rows[2]).toHaveTextContent("Manual");
    expect(within(rows[2]).getAllByText("—")).toHaveLength(1); // first scan: no diff
  });

  it("shows an older backend's scans without trigger or diff", async () => {
    serve(scannedAccount, inventory);
    on("GET", scansPath, () => json(200, [finishedScan]));
    renderView();
    const section = (await screen.findByRole("heading", { name: "Scan history" })).closest("section") as HTMLElement;
    const [row] = (await within(section).findAllByRole("row")).slice(1);
    expect(within(row).getAllByText("—")).toHaveLength(2);
  });

  it("says when the history can't be loaded, without blocking the page", async () => {
    serve();
    on("GET", scansPath, () => apiError(500, "internal", "Boom"));
    renderView();
    expect(await screen.findByText("Couldn't load the scan history.")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Buckets (3)" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("CloudAccountView effective access (wave 2)", () => {
  it("shows each principal's kind, role chain, decision and confidence, under a note from the limits", async () => {
    serve();
    renderView();

    const note = await screen.findByText(/Who can reach a bucket is worked out from IAM policies/);
    expect(note).toHaveTextContent("Also checked: permission boundaries, denies in bucket policies and KMS key policies.");
    expect(note).toHaveTextContent("Organization rules (SCPs) are not available");
    expect(screen.queryByText(REACH_NOTE)).not.toBeInTheDocument();

    const reach = screen.getByRole("list", { name: "Principals that can reach acme-reports" });
    const [anyone, other, bot, service] = within(reach).getAllByRole("listitem");
    expect(anyone).toHaveTextContent("* (anyone) readinferred");
    expect(other).toHaveTextContent("Account 210987654321 (another account) read");
    expect(bot).toHaveTextContent("ci-bot (user) readwriteinferred");
    expect(bot).toHaveTextContent("via ci-bot → deploy");
    expect(within(bot).getByText("inferred")).toHaveClass("badge-warn");
    expect(service).toHaveTextContent("logging.s3.amazonaws.com (aws service) writeconditional");
    // v1-shaped entries on the same page keep their look.
    expect(screen.getByRole("list", { name: "Identities that can reach acme-data" })).toHaveTextContent(
      "ci-bot (user) readwrite",
    );
  });

  it("opens a bucket's access details from the access endpoint", async () => {
    serve();
    on("GET", accessPath(REPORTS_ARN), () => json(200, reportsReach));
    renderView();

    fireEvent.click(await screen.findByRole("button", { name: "Access details for acme-reports" }));
    const panel = (await screen.findByRole("heading", { name: "Who can reach acme-reports" })).closest(
      "section",
    ) as HTMLElement;
    expect(screen.getByRole("heading", { name: "Who can reach acme-reports" })).toHaveFocus();
    const rows = (await within(panel).findAllByRole("row")).slice(1);
    expect(rows).toHaveLength(3);

    expect(within(rows[0]).getByRole("rowheader")).toHaveTextContent("Anyone");
    expect(rows[0]).toHaveTextContent("Granted by the bucket policy");
    expect(rows[0]).toHaveTextContent("Policies: bucket/acme-reports/PublicRead");
    expect(rows[1]).toHaveTextContent("Account 210987654321arn:aws:iam::210987654321:root");
    expect(within(rows[1]).getByText("Another account")).toBeInTheDocument();

    const bot = rows[2];
    expect(within(bot).getByText("User")).toBeInTheDocument();
    expect(bot).toHaveTextContent("Role chain: ci-bot → deploy");
    expect(bot).toHaveTextContent("Granted by the identity policy");
    const limits = within(bot).getByRole("list", { name: "Limits checked for ci-bot" });
    expect(within(limits).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Permission boundary: checked",
      "Organization rules (SCPs): not available",
      "KMS key policy: checked",
      "Bucket policy deny: checked",
    ]);
    expect(within(limits).getByText("Organization rules (SCPs): not available")).toHaveClass("limit-gap");
    expect(calls("GET", accessPath(REPORTS_ARN))).toHaveLength(1);

    fireEvent.click(within(panel).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("heading", { name: "Who can reach acme-reports" })).not.toBeInTheDocument();
  });

  it("falls back to the inventory summary when the access endpoint isn't there", async () => {
    serve(scannedAccount, inventory);
    on("GET", accessPath("arn:aws:s3:::acme-data"), () => apiError(404, "not_found", "Not found"));
    renderView();

    fireEvent.click(await screen.findByRole("button", { name: "Access details for acme-data" }));
    const panel = (await screen.findByRole("heading", { name: "Who can reach acme-data" })).closest(
      "section",
    ) as HTMLElement;
    expect(await within(panel).findByRole("note")).toHaveTextContent("isn't available on this server yet");
    const rows = within(panel).getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getByRole("rowheader").textContent)).toEqual(["ci-bot", "app"]);
    expect(within(rows[1]).getByText("conditional")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Not reported")).toBeInTheDocument();
    expect(screen.getByText(REACH_NOTE)).toBeInTheDocument();
  });
});

describe("CloudAccountView databases, keys and trails (wave 2)", () => {
  it("shows tabs for databases, keys and trails, and arrow keys move through all five", async () => {
    serve();
    renderView();

    fireEvent.click(await screen.findByRole("tab", { name: "Databases (2)" }));
    let table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "RDS databases" });
    let rows = within(table).getAllByRole("row").slice(1);
    expect(rows[0]).toHaveTextContent("orders-db");
    expect(within(rows[0]).getByText("Yes")).toHaveClass("badge-high"); // reachable from the internet
    expect(within(rows[0]).getByText("No")).toHaveClass("badge-warn"); // not encrypted
    expect(within(rows[0]).getAllByText("Off")[0]).toHaveClass("badge-warn"); // no backups
    expect(rows[1]).toHaveTextContent("analytics");
    expect(rows[1]).toHaveTextContent("7 days");

    fireEvent.click(screen.getByRole("tab", { name: "Keys (2)" }));
    table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "KMS keys" });
    rows = within(table).getAllByRole("row").slice(1);
    expect(rows[0]).toHaveTextContent("alias/app");
    expect(within(rows[0]).getByText("You")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Off")).toHaveClass("badge-warn");
    expect(within(rows[0]).getByText("Anyone")).toHaveClass("badge-high");
    expect(within(rows[1]).getByText("Managed by AWS")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Trails (1)" }));
    table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "CloudTrail trails" });
    const [trail] = within(table).getAllByRole("row").slice(1);
    expect(trail).toHaveTextContent("main");
    expect(trail).toHaveTextContent("trail-logs");
    expect(within(trail).getByText("No")).toHaveClass("badge-warn"); // single region

    fireEvent.keyDown(screen.getByRole("tab", { name: "Trails (1)" }), { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "Buckets (3)" })).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(screen.getByRole("tab", { name: "Buckets (3)" }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Trails (1)" })).toHaveAttribute("aria-selected", "true");
  });

  it("names databases, keys and the account in Fix these first", async () => {
    serve();
    renderView();
    const fixFirst = await screen.findByRole("region", { name: "Fix these first" });
    expect(fixFirst).toHaveTextContent("Database orders-db");
    expect(fixFirst).toHaveTextContent("Key alias/app");
    expect(fixFirst).toHaveTextContent("Account 123456789012");
    expect(fixFirst).toHaveTextContent("Bucket acme-reports");
  });

  it("has no extra tabs for an older backend", async () => {
    serve(scannedAccount, inventory);
    renderView();
    await screen.findByRole("tab", { name: "Buckets (2)" });
    expect(screen.getAllByRole("tab")).toHaveLength(2);
  });
});

describe("CloudAccountView role update (wave 2)", () => {
  it("asks to update a v1 role and shows the v2 policy and template", async () => {
    serve(v1PolicyAccount, v2InventoryOldRole);
    renderView("admin");

    const notice = (
      await screen.findByRole("heading", { name: "Update the role to scan databases, keys and trails" })
    ).closest("section") as HTMLElement;
    expect(within(notice).getByTestId("permissions-policy-v2")).toHaveTextContent("rds:DescribeDBInstances");
    expect(within(notice).getByTestId("cloudformation-template-v2")).toHaveTextContent("# policy v2");
    expect(within(notice).getByRole("button", { name: "Copy permissions policy" })).toBeInTheDocument();
    expect(within(notice).getByRole("button", { name: "Copy CloudFormation template" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Databases (0)" }));
    expect(screen.getByText(/doesn't have the permissions to read RDS databases yet/)).toBeInTheDocument();
  });

  it("doesn't ask when the role has policy v2 or the backend doesn't say", async () => {
    serve();
    renderView("admin");
    await screen.findByRole("tab", { name: "Buckets (3)" });
    expect(screen.queryByText("Update the role to scan databases, keys and trails")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Trails (1)" }));
    fireEvent.click(screen.getByRole("tab", { name: "Databases (2)" }));
    expect(screen.queryByText(/doesn't have the permissions/)).not.toBeInTheDocument();
  });
});
