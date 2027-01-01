// Plain-language labels and checks for the Cloud (AWS) pages.

import {
  ADMIN_ROLES,
  type BucketAttributes,
  type CloudBucket,
  type CloudFinding,
  type CloudIdentity,
  type IdentityAttributes,
  type PolicyDocument,
  type Role,
} from "./types";

/** Only owners and admins may connect, change, verify or scan an account; members may read. */
export function canManageCloud(role: Role | null | undefined): boolean {
  return role != null && ADMIN_ROLES.includes(role);
}

export const SCAN_POLL_MS = 3000;

export const REACH_NOTE =
  "Who can reach a bucket comes from attached IAM policies only. Bucket policies, permission boundaries and organization rules are not checked yet.";

// ------------------------------------------------------------------ validation

/** The AWS console shows account IDs as "1234-5678-9012"; accept that and spaces too. */
export function normalizeAccountId(input: string): string {
  return input.replace(/[\s-]/g, "");
}

export function accountIdError(input: string): string | null {
  const value = normalizeAccountId(input);
  if (!value) return "Enter the 12-digit AWS account ID.";
  if (!/^\d{12}$/.test(value)) return "An AWS account ID is exactly 12 digits.";
  return null;
}

export function accountNameError(input: string): string | null {
  const value = input.trim();
  if (!value) return "Enter a name for this account, for example Production.";
  if (value.length > 100) return "Use 100 characters or fewer.";
  return null;
}

/** The role must be an IAM role in the account being connected. */
export function roleArnError(input: string, accountId: string): string | null {
  const value = input.trim();
  if (!value) return "Paste the ARN of the role you created.";
  const match = /^arn:aws:iam::(\d{12}):role\/([\w+=,.@/-]+)$/.exec(value);
  if (!match) {
    return `A role ARN looks like arn:aws:iam::${accountId}:role/DataShieldReadOnly.`;
  }
  if (match[1] !== accountId) {
    return `This role is in account ${match[1]}, not ${accountId}. Create the role in the account you are connecting.`;
  }
  return null;
}

// ------------------------------------------------------------------ labels

export function policyText(doc: PolicyDocument | null | undefined): string {
  if (doc == null) return "";
  return typeof doc === "string" ? doc : JSON.stringify(doc, null, 2);
}

const ACCOUNT_STATUS: Record<string, { label: string; className: string }> = {
  pending: { label: "Setup not finished", className: "badge badge-warn" },
  verified: { label: "Connected", className: "badge badge-ok" },
  failed: { label: "Can't connect", className: "badge badge-high" },
  disabled: { label: "Disabled", className: "badge badge-muted" },
};

export function accountStatus(status: string): { label: string; className: string } {
  return ACCOUNT_STATUS[status] ?? { label: status, className: "badge" };
}

const SCAN_STATUS: Record<string, { label: string; className: string }> = {
  queued: { label: "Queued", className: "badge" },
  running: { label: "Running", className: "badge" },
  succeeded: { label: "Finished", className: "badge badge-ok" },
  partial: { label: "Finished with gaps", className: "badge badge-warn" },
  failed: { label: "Failed", className: "badge badge-high" },
};

export function scanStatus(status: string): { label: string; className: string } {
  return SCAN_STATUS[status] ?? { label: status, className: "badge" };
}

export function isScanActive(status: string | null | undefined): boolean {
  return status === "queued" || status === "running";
}

/** A finished scan whose results are in the inventory. */
export function scanHasResults(status: string | null | undefined): boolean {
  return status === "succeeded" || status === "partial";
}

export function identityTypeLabel(type: string): string {
  if (type === "aws_iam_user") return "User";
  if (type === "aws_iam_role") return "Role";
  return type;
}

/** "…WXYZ": never more than the last 4 characters of an access key ID. */
export function keyLabel(last4: string): string {
  return `…${last4.slice(-4)}`;
}

/** Whole days since `iso`, or null when unknown. */
export function ageInDays(iso: string | null | undefined, now: number = Date.now()): number | null {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((now - t) / 86_400_000));
}

export function daysLabel(days: number): string {
  return days === 1 ? "1 day old" : `${days} days old`;
}

/** Most recent sign-in or key use for a user; a role's own last use. */
export function identityLastUsed(attrs: IdentityAttributes | null): string | null {
  if (!attrs) return null;
  const times = [
    attrs.last_used_at,
    attrs.password_last_used_at,
    ...(attrs.access_keys ?? []).map((k) => k.last_used_at),
  ].filter((t): t is string => typeof t === "string" && !Number.isNaN(new Date(t).getTime()));
  if (times.length === 0) return null;
  return times.reduce((a, b) => (new Date(a).getTime() >= new Date(b).getTime() ? a : b));
}

export function encryptionLabel(attrs: BucketAttributes | null): string {
  const enc = attrs?.encryption;
  if (enc === undefined || enc === null) return "Unknown";
  switch (enc.algorithm) {
    case null:
      return "None";
    case "AES256":
      return "S3 managed keys";
    case "aws:kms":
      return "KMS key";
    case "aws:kms:dsse":
      return "KMS key (dual-layer)";
    default:
      return enc.algorithm;
  }
}

export function versioningLabel(attrs: BucketAttributes | null): string {
  const v = attrs?.versioning;
  if (v === undefined || v === null) return "Unknown";
  if (v === "Enabled") return "On";
  if (v === "Suspended") return "Suspended";
  return "Off";
}

export function loggingLabel(attrs: BucketAttributes | null): string {
  const v = attrs?.logging_enabled;
  if (v === undefined || v === null) return "Unknown";
  return v ? "On" : "Off";
}

export type PublicState = "public" | "not-fully-blocked" | "blocked" | "blocked-account" | "unknown";

/**
 * Whether a bucket is public. The open AWS-S3-001/002 findings decide first, since the rules
 * also know the account-level block; then the bucket's own settings.
 */
export function publicState(bucket: CloudBucket, findings: CloudFinding[]): PublicState {
  const open = findings.filter((f) => f.status === "open" && f.subject_arn === bucket.arn);
  if (open.some((f) => f.rule_id === "AWS-S3-001")) return "public";
  if (open.some((f) => f.rule_id === "AWS-S3-002")) return "not-fully-blocked";
  const a = bucket.attributes;
  const pab = a?.public_access_block;
  if (
    pab &&
    pab.block_public_acls === true &&
    pab.ignore_public_acls === true &&
    pab.block_public_policy === true &&
    pab.restrict_public_buckets === true
  ) {
    return "blocked";
  }
  if (!a || (pab == null && a.policy_is_public == null && a.acl_public == null)) return "unknown";
  // Not blocked on the bucket and no finding: the account-level setting blocks it.
  return "blocked-account";
}

export const PUBLIC_LABELS: Record<PublicState, { label: string; className: string }> = {
  public: { label: "Public", className: "badge badge-high" },
  "not-fully-blocked": { label: "Not fully blocked", className: "badge badge-warn" },
  blocked: { label: "Blocked", className: "badge badge-ok" },
  "blocked-account": { label: "Blocked by account setting", className: "badge badge-ok" },
  unknown: { label: "Unknown", className: "badge" },
};

// ------------------------------------------------------------------ findings

const SEVERITY_RANK: Record<string, number> = { high: 0, medium: 1 };

/** Open high then medium findings, keeping the API's order within a severity. */
export function fixFirstFindings(findings: CloudFinding[]): CloudFinding[] {
  return findings
    .filter((f) => f.status === "open" && f.severity in SEVERITY_RANK)
    .map((f, i) => ({ f, i }))
    .sort((a, b) => SEVERITY_RANK[a.f.severity] - SEVERITY_RANK[b.f.severity] || a.i - b.i)
    .map(({ f }) => f);
}

/** The bucket or identity a finding is about, by ARN; the ARN itself when not in the inventory. */
export function subjectLabel(
  arn: string,
  buckets: CloudBucket[],
  identities: CloudIdentity[],
): { kind: string; name: string } {
  const bucket = buckets.find((b) => b.arn === arn);
  if (bucket) return { kind: "Bucket", name: bucket.name };
  const identity = identities.find((i) => i.arn === arn);
  if (identity) return { kind: identityTypeLabel(identity.type), name: identity.name };
  if (/^arn:aws:iam::\d{12}:root$/.test(arn)) return { kind: "Account", name: "root user" };
  return { kind: "", name: arn };
}

function humanize(key: string): string {
  const words = key.replace(/_/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function valueText(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    const parts = value.map(valueText).filter((v): v is string => v !== null);
    return parts.length > 0 && parts.length === value.length ? parts.join(", ") : null;
  }
  return null;
}

/**
 * A short line from a finding's evidence. Uses `details.summary` when the backend sends one;
 * otherwise the simple top-level values ("Key last4: WXYZ; Created at: ...").
 */
export function evidenceSummary(details: Record<string, unknown> | null | undefined, max = 4): string {
  if (!details) return "";
  if (typeof details.summary === "string" && details.summary) return details.summary;
  const parts: string[] = [];
  for (const [key, value] of Object.entries(details)) {
    if (/secret|token|fingerprint/i.test(key)) continue;
    let text = valueText(value);
    if (text === null) continue;
    if (/key_id/i.test(key) && !/last4/i.test(key)) text = keyLabel(text);
    parts.push(`${humanize(key)}: ${text}`);
    if (parts.length >= max) break;
  }
  return parts.join("; ");
}

export function cloudAccountHref(orgId: string, accountId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/cloud/${encodeURIComponent(accountId)}`;
}

export function cloudHref(orgId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/cloud`;
}
