import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getRemediationEvents, listRemediations, updateRemediation } from "./api";
import { clearToken, setToken } from "./auth";
import {
  canChangeFix,
  canOpenFix,
  dismissReasonLabel,
  findingHref,
  fixSource,
  fixSubjectText,
  remediationBadge,
  remediationStateLabel,
  verifyLabel,
} from "./fixes";
import type { RemediationListItem, RemediationOut } from "./types";

const ORG = "org-1";

function item(finding: Partial<RemediationListItem["finding"]>, rest: Partial<RemediationListItem> = {}): RemediationListItem {
  return {
    id: "rem-1",
    finding_id: "f-1",
    state: "in_progress",
    assignee: null,
    note: null,
    dismissed_reason: null,
    created_at: "2027-01-01T09:00:00Z",
    updated_at: "2027-01-01T10:00:00Z",
    verified_at: null,
    ...rest,
    finding: { id: "f-1", rule_id: "AI-002", title: "t", severity: "high", status: "open", subject: null, ...finding },
  };
}

describe("fix labels", () => {
  it("names every state in plain words and keeps unknown ones", () => {
    expect(remediationStateLabel("fixed_pending_verify")).toBe("Waiting for next scan");
    expect(remediationStateLabel("in_progress")).toBe("In progress");
    expect(remediationStateLabel("future_state")).toBe("future_state");
  });

  it("shows a row badge for started fixes only", () => {
    expect(remediationBadge(null)).toBeNull();
    expect(remediationBadge(undefined)).toBeNull();
    expect(remediationBadge("open")).toBeNull();
    expect(remediationBadge("in_progress")).toEqual({ label: "In progress", className: "badge badge-warn" });
    expect(remediationBadge("fixed_pending_verify")?.label).toBe("Waiting for next scan");
    expect(remediationBadge("verified")).toEqual({ label: "Verified", className: "badge badge-ok" });
    expect(remediationBadge("dismissed")).toEqual({ label: "Dismissed", className: "badge badge-muted" });
  });

  it("labels dismiss reasons and how a fix is verified", () => {
    expect(dismissReasonLabel("false_positive")).toBe("Not a real problem (false positive)");
    expect(dismissReasonLabel(null)).toBeNull();
    expect(verifyLabel("next_scan")).toMatch(/next scan no longer finds/);
  });

  it("offers a fix on open and dismissed findings, not resolved ones", () => {
    expect(canOpenFix("open")).toBe(true);
    expect(canOpenFix("suppressed")).toBe(true);
    expect(canOpenFix("resolved")).toBe(false);
  });

  it("lets owners, admins and the assignee change a fix", () => {
    const rem = { assignee: { id: "u-2", email: "b@example.com" } } as RemediationOut;
    expect(canChangeFix("admin", null, null)).toBe(true);
    expect(canChangeFix("owner", rem, "u-1")).toBe(true);
    expect(canChangeFix("viewer", rem, "u-1")).toBe(false);
    expect(canChangeFix("analyst", rem, "u-2")).toBe(true);
    expect(canChangeFix("viewer", null, "u-2")).toBe(false);
    expect(canChangeFix(null, null, null)).toBe(true); // no org context: the server decides
  });

  it("describes a subject given as text or as a risk's subject", () => {
    expect(fixSubjectText("arn:aws:s3:::acme")).toBe("arn:aws:s3:::acme");
    expect(fixSubjectText({ kind: "server", label: "Cursor · fs", tool_id: "cursor", server: "fs" })).toBe("Cursor · fs");
    expect(fixSubjectText({ kind: "folder", path: "/Users/dev", tool_id: "cursor", server: "fs" })).toBe(
      "cursor · fs · /Users/dev",
    );
    expect(fixSubjectText(null)).toBe("");
  });

  it("works out the source and links to the finding's row", () => {
    expect(fixSource(item({ source: "cloud" }))).toBe("cloud");
    expect(fixSource(item({ device_id: "d-1" }))).toBe("device");
    expect(fixSource(item({ rule_id: "AWS-S3-001" }))).toBe("cloud");
    expect(fixSource(item({ rule_id: "aws-access-key-id" }))).toBe("device");

    expect(findingHref(ORG, item({ device_id: "d 1" }))).toBe("/orgs/org-1/devices/d%201/exposure#finding-f-1");
    expect(findingHref(ORG, item({ cloud_account_id: "acc-1" }))).toBe("/orgs/org-1/cloud/acc-1#finding-f-1");
    expect(findingHref(ORG, item({}))).toBeNull();
  });
});

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("fix API", () => {
  const fetchMock = vi.fn<typeof fetch>();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    setToken("jwt", 900);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearToken();
  });

  it("sends the queue filters and reads items and counts", async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { items: [item({})], counts: { in_progress: 1, open: 4 } }));
    const res = await listRemediations(ORG, { state: "in_progress", assignee: "me", source: "device" });
    expect(String(fetchMock.mock.calls[0][0])).toBe(
      "/api/v1/organizations/org-1/remediations?state=in_progress&assignee=me&source=device",
    );
    expect(res.items).toHaveLength(1);
    expect(res.counts).toEqual({ in_progress: 1, open: 4 });
  });

  it("accepts a bare list and counts states itself", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, [item({}), item({ id: "f-2" }, { id: "rem-2", state: "verified" }), item({ id: "f-3" }, { id: "rem-3" })]),
    );
    const res = await listRemediations(ORG);
    expect(String(fetchMock.mock.calls[0][0])).toBe("/api/v1/organizations/org-1/remediations");
    expect(res.counts).toEqual({ in_progress: 2, verified: 1 });
  });

  it("updates a remediation with PUT and only the fields given", async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { id: "rem-1", state: "dismissed" }));
    await updateRemediation(ORG, "f-1", { state: "dismissed", dismissed_reason: "accepted_risk" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("/api/v1/organizations/org-1/findings/f-1/remediation");
    expect(init?.method).toBe("PUT");
    expect(JSON.parse(String(init?.body))).toEqual({ state: "dismissed", dismissed_reason: "accepted_risk" });
  });

  it("reads timeline events in either shape", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        events: [
          { id: "e-1", created_at: "2027-01-01T09:00:00Z", user: { id: "u-1", email: "a@example.com" }, from_state: null, to_state: "open", note: null },
          { id: "e-2", at: "2027-01-01T10:00:00Z", actor: null, from_state: "open", to_state: "verified", note: "scan" },
        ],
      }),
    );
    const events = await getRemediationEvents(ORG, "rem-1");
    expect(String(fetchMock.mock.calls[0][0])).toBe("/api/v1/organizations/org-1/remediations/rem-1/events");
    expect(events).toEqual([
      { id: "e-1", at: "2027-01-01T09:00:00Z", actor: { id: "u-1", email: "a@example.com" }, from_state: null, to_state: "open", note: null },
      { id: "e-2", at: "2027-01-01T10:00:00Z", actor: null, from_state: "open", to_state: "verified", note: "scan" },
    ]);

    fetchMock.mockResolvedValueOnce(jsonResponse(200, [{ occurred_at: "2027-01-02T09:00:00Z", who: "c@example.com", to_state: "in_progress" }]));
    const [only] = await getRemediationEvents(ORG, "rem-1");
    expect(only).toEqual({ id: "0", at: "2027-01-02T09:00:00Z", actor: { id: "c@example.com", email: "c@example.com" }, from_state: null, to_state: "in_progress", note: null });
  });
});
