import { describe, expect, it } from "vitest";

import {
  accountIdError,
  ageInDays,
  canManageCloud,
  evidenceSummary,
  identityLastUsed,
  isScanActive,
  keyLabel,
  normalizeAccountId,
  policyText,
  roleArnError,
} from "./cloud";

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
