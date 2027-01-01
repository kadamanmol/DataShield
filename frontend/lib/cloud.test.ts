import { describe, expect, it } from "vitest";

import {
  REACH_NOTE,
  accountIdError,
  ageInDays,
  backupsLabel,
  canManageCloud,
  confidenceBadge,
  decisionBadge,
  diffCount,
  diffSummary,
  evidenceSummary,
  identityLastUsed,
  isScanActive,
  keyLabel,
  keyManagerLabel,
  keyPolicyLabel,
  limitItems,
  needsPolicyUpdate,
  normalizeAccountId,
  policyText,
  principalKind,
  principalKindLabel,
  principalName,
  reachNote,
  roleArnError,
  scheduleLabel,
  subjectLabel,
  triggerLabel,
  viaChain,
  viaParts,
  yesNo,
} from "./cloud";
import type { BucketReachEntry, CloudAccountOut, CloudBucket } from "./types";

describe("cloud helpers", () => {
  it("accepts 12-digit account IDs, with dashes or spaces", () => {
    expect(normalizeAccountId("1234-5678 9012")).toBe("123456789012");
    expect(accountIdError("123456789012")).toBeNull();
    expect(accountIdError("1234-5678-9012")).toBeNull();
    expect(accountIdError("")).toBe("Enter the 12-digit AWS account ID.");
    expect(accountIdError("1234567890123")).toBe("An AWS account ID is exactly 12 digits.");
    expect(accountIdError("12345678901x")).toBe("An AWS account ID is exactly 12 digits.");
  });

  it("accepts only an IAM role ARN in the same account", () => {
    const id = "123456789012";
    expect(roleArnError(`arn:aws:iam::${id}:role/DataShieldReadOnly`, id)).toBeNull();
    expect(roleArnError(`arn:aws:iam::${id}:role/path/to/Role_1+=,.@-`, id)).toBeNull();
    expect(roleArnError("", id)).toMatch(/Paste the ARN/);
    expect(roleArnError(`arn:aws:iam::${id}:user/bob`, id)).toMatch(/A role ARN looks like/);
    expect(roleArnError(`arn:aws:iam::${id}:role/`, id)).toMatch(/A role ARN looks like/);
    expect(roleArnError("arn:aws:iam::210987654321:role/X", id)).toMatch(/in account 210987654321, not 123456789012/);
  });

  it("lets only owners and admins change cloud accounts", () => {
    expect(canManageCloud("owner")).toBe(true);
    expect(canManageCloud("admin")).toBe(true);
    expect(canManageCloud("analyst")).toBe(false);
    expect(canManageCloud("viewer")).toBe(false);
    expect(canManageCloud(null)).toBe(false);
  });

  it("formats policies and knows active scans", () => {
    expect(policyText({ Version: "2012-10-17" })).toBe('{\n  "Version": "2012-10-17"\n}');
    expect(policyText("{}")).toBe("{}");
    expect(isScanActive("queued")).toBe(true);
    expect(isScanActive("running")).toBe(true);
    expect(isScanActive("partial")).toBe(false);
    expect(isScanActive(undefined)).toBe(false);
  });

  it("never shows more than the last 4 characters of a key ID", () => {
    expect(keyLabel("WXYZ")).toBe("…WXYZ");
    expect(keyLabel("AKIAABCDEFGHWXYZ")).toBe("…WXYZ");
    expect(evidenceSummary({ access_key_id: "AKIAABCDEFGHWXYZ", secret_key: "nope" })).toBe("Access key id: …WXYZ");
  });

  it("summarises evidence from simple values, preferring details.summary", () => {
    expect(evidenceSummary(null)).toBe("");
    expect(evidenceSummary({ summary: "Given", other: 1 })).toBe("Given");
    expect(evidenceSummary({ principal: "*", actions: ["s3:*", "iam:*"], nested: { a: 1 }, none: null })).toBe(
      "Principal: *; Actions: s3:*, iam:*",
    );
  });

  it("works out ages and the latest use", () => {
    const now = Date.parse("2027-01-10T00:00:00Z");
    expect(ageInDays("2027-01-01T00:00:00Z", now)).toBe(9);
    expect(ageInDays(null, now)).toBeNull();
    expect(
      identityLastUsed({
        password_last_used_at: "2027-01-02T00:00:00Z",
        access_keys: [{ key_id_last4: "ABCD", status: "Active", created_at: null, last_used_at: "2027-01-05T00:00:00Z" }],
      }),
    ).toBe("2027-01-05T00:00:00Z");
    expect(identityLastUsed({ access_keys: [] })).toBeNull();
  });
});

const bucketWith = (reachable_by: BucketReachEntry[]): CloudBucket => ({
  id: "b",
  name: "b",
  arn: "arn:aws:s3:::b",
  region: null,
  attributes: null,
  open_findings: { high: 0, medium: 0, low: 0 },
  reachable_by,
});

const entry = (e: Partial<BucketReachEntry> = {}): BucketReachEntry => ({
  accessor_id: "a",
  name: "app",
  type: "aws_iam_role",
  can_read: true,
  can_write: false,
  conditional: false,
  ...e,
});

describe("wave 2 cloud helpers", () => {
  it("labels schedules, triggers and scan diffs", () => {
    expect(scheduleLabel("weekly")).toBe("Weekly");
    expect(scheduleLabel(undefined)).toBe("Unknown");
    expect(triggerLabel("manual")).toBe("Manual");
    expect(triggerLabel("schedule")).toBe("Scheduled");
    expect(triggerLabel(undefined)).toBeNull();
    expect(diffCount(3)).toBe(3);
    expect(diffCount(["a", "b"])).toBe(2);
    expect(diffCount("x")).toBeNull();
    expect(diffSummary(null)).toBeNull();
    expect(diffSummary(undefined)).toBeNull();
    expect(diffSummary({ new_findings: 3, resolved_findings: 2, new_assets: 0, missing_assets: 0 })).toBe(
      "+3 new, 2 resolved",
    );
    expect(diffSummary({ new_findings: [], resolved_findings: ["f"], new_assets: 1, missing_assets: 2 })).toBe(
      "1 resolved · 1 new asset, 2 gone",
    );
    expect(diffSummary({ new_findings: 0, resolved_findings: 0, new_assets: 0, missing_assets: 0 })).toBe("No changes");
  });

  it("asks for the role update only when the account reports policy v1", () => {
    const account = { policy_version: 1 } as CloudAccountOut;
    expect(needsPolicyUpdate(account)).toBe(true);
    expect(needsPolicyUpdate({ ...account, policy_version: 2 })).toBe(false);
    expect(needsPolicyUpdate({} as CloudAccountOut)).toBe(false); // older backend: unknown
  });

  it("names principals by kind, falling back to the accessor type", () => {
    expect(principalKindLabel(principalKind({ principal_kind: "anyone", type: "aws_anyone" }))).toBe("Anyone");
    expect(principalKindLabel(principalKind({ type: "aws_external_account" }))).toBe("Another account");
    expect(principalKindLabel(principalKind({ type: "aws_iam_user" }))).toBe("User");
    expect(principalKindLabel(principalKind({ type: "aws_iam_role" }))).toBe("Role");
    expect(principalKindLabel("aws_service")).toBe("AWS service");
    expect(principalKindLabel("odd")).toBe("odd");
    expect(principalName("*")).toBe("Anyone");
    expect(principalName("arn:aws:iam::210987654321:root")).toBe("Account 210987654321");
    expect(principalName("arn:aws:iam::123456789012:role/path/deploy")).toBe("deploy");
    expect(principalName("arn:aws:iam::123456789012:user/ci-bot")).toBe("ci-bot");
    expect(principalName("cloudtrail.amazonaws.com")).toBe("cloudtrail.amazonaws.com");
  });

  it("splits via into the role chain and the granting policies", () => {
    const via = ["assumed_role:arn:aws:iam::123456789012:role/deploy", "identity_policy", "bucket_policy", "identity_policy"];
    expect(viaParts(via)).toEqual({ roles: ["deploy"], grants: ["identity policy", "bucket policy"] });
    expect(viaChain("ci-bot", via)).toBe("ci-bot → deploy");
    expect(viaChain("ci-bot", ["identity_policy"])).toBeNull();
    expect(viaChain("ci-bot", undefined)).toBeNull();
    expect(viaParts(["service_grant"]).grants).toEqual(["service grant"]);
  });

  it("lists limits in plain words and badges decisions and confidence", () => {
    expect(limitItems(null)).toEqual([]);
    expect(
      limitItems({ boundary: "none", scp: "not_available", kms: "unknown", bucket_policy_deny: "checked" }).map(
        (l) => `${l.label}: ${l.state}`,
      ),
    ).toEqual([
      "Permission boundary: none set",
      "Organization rules (SCPs): not available",
      "KMS key policy: couldn't be read",
      "Bucket policy deny: checked",
    ]);
    expect(decisionBadge("allowed").label).toBe("allowed");
    expect(decisionBadge("conditional").className).toBe("badge");
    expect(confidenceBadge("effective").className).toBe("badge badge-ok");
    expect(confidenceBadge("inferred").className).toBe("badge badge-warn");
    expect(confidenceBadge("odd").label).toBe("odd");
  });

  it("writes the reach note from the limits, keeping the v1 note for v1 data", () => {
    expect(reachNote([])).toBe(REACH_NOTE);
    expect(reachNote([bucketWith([entry()])])).toBe(REACH_NOTE);
    const note = reachNote([
      bucketWith([
        entry({ limits: { boundary: "checked", scp: "not_available", kms: "checked", bucket_policy_deny: "checked" } }),
        entry({ limits: { boundary: "unknown", scp: "not_available", kms: "not_needed", bucket_policy_deny: "checked" } }),
      ]),
    ]);
    expect(note).toContain("Also checked: permission boundaries, denies in bucket policies and KMS key policies.");
    expect(note).toContain("Organization rules (SCPs) are not available");
    expect(note).toContain("Some permission boundaries couldn't be read");
    expect(note).not.toContain("attached IAM policies only");
    const withScp = reachNote([bucketWith([entry({ limits: { scp: "checked", bucket_policy_deny: "checked" } })])]);
    expect(withScp).toContain("Also checked: denies in bucket policies and organization rules (SCPs).");
    expect(withScp).not.toContain("not available");
  });

  it("labels databases, keys and finding subjects of wave 2", () => {
    expect(yesNo(true)).toBe("Yes");
    expect(yesNo(false, "On", "Off")).toBe("Off");
    expect(yesNo(null)).toBe("Unknown");
    expect(backupsLabel({ backup_retention_days: 0 })).toBe("Off");
    expect(backupsLabel({ backup_retention_days: 7 })).toBe("7 days");
    expect(backupsLabel(null)).toBe("Unknown");
    expect(keyManagerLabel("CUSTOMER")).toBe("You");
    expect(keyPolicyLabel({ policy_summary: { principals: ["*"], has_conditions: false } })).toBe("Anyone");
    expect(keyPolicyLabel({ policy_summary: { principals: ["arn:aws:iam::123456789012:root"], has_conditions: true } })).toBe(
      "Account 123456789012, with conditions",
    );
    expect(keyPolicyLabel({ policy_summary: { principals: ["a", "b"] } })).toBe("2 principals");
    expect(keyPolicyLabel({ manager: "AWS" })).toBe("Managed by AWS");
    expect(keyPolicyLabel(null)).toBe("Unknown");

    const db = { id: "d", name: "db1", arn: "arn:aws:rds:x:1:db:db1", region: null, attributes: null, open_findings: { high: 0, medium: 0, low: 0 } };
    expect(subjectLabel(db.arn, [], [], { databases: [db] })).toEqual({ kind: "Database", name: "db1" });
    expect(subjectLabel("arn:aws:iam::123456789012:root", [], [], {}, "AWS-CT-001")).toEqual({
      kind: "Account",
      name: "123456789012",
    });
    expect(subjectLabel("123456789012", [], [])).toEqual({ kind: "Account", name: "123456789012" });
    expect(subjectLabel("arn:aws:iam::123456789012:root", [], [])).toEqual({ kind: "Account", name: "root user" });
  });
});
