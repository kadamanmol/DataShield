// Plain-language labels and checks for the Cloud (AWS) pages.

import {
  ADMIN_ROLES,
  type BucketAttributes,
  type BucketReachEntry,
  type CloudAccountOut,
  type CloudBucket,
  type CloudFinding,
  type CloudIdentity,
  type CloudResource,
  type DatabaseAttributes,
  type IdentityAttributes,
  type KeyAttributes,
  type PolicyDocument,
  type ReachLimits,
  type Role,
  type ScanDiff,
  type ScanSchedule,
} from "./types";

/** Only owners and admins may connect, change, verify or scan an account; members may read. */
export function canManageCloud(role: Role | null | undefined): boolean {
  return role != null && ADMIN_ROLES.includes(role);
}

export const SCAN_POLL_MS = 3000;

/** The note for v1 reach (attached IAM policies only), kept for an older backend. */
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

/** Databases, keys and trails (wave 2) that a finding's subject may be. */
export interface OtherResources {
  databases?: CloudResource<unknown>[];
  keys?: CloudResource<unknown>[];
  trails?: CloudResource<unknown>[];
}

/**
 * The bucket, identity, database, key or trail a finding is about, by ARN; the ARN itself when
 * not in the inventory. Account-wide rules (AWS-CT-001) name the account by its ID.
 */
export function subjectLabel(
  arn: string,
  buckets: CloudBucket[],
  identities: CloudIdentity[],
  other: OtherResources = {},
  ruleId = "",
): { kind: string; name: string } {
  const bucket = buckets.find((b) => b.arn === arn);
  if (bucket) return { kind: "Bucket", name: bucket.name };
  const identity = identities.find((i) => i.arn === arn);
  if (identity) return { kind: identityTypeLabel(identity.type), name: identity.name };
  const database = other.databases?.find((d) => d.arn === arn);
  if (database) return { kind: "Database", name: database.name };
  const key = other.keys?.find((k) => k.arn === arn);
  if (key) return { kind: "Key", name: key.name };
  const trail = other.trails?.find((t) => t.arn === arn);
  if (trail) return { kind: "Trail", name: trail.name };
  if (/^\d{12}$/.test(arn)) return { kind: "Account", name: arn };
  const root = /^arn:aws:iam::(\d{12}):root$/.exec(arn);
  if (root) return { kind: "Account", name: ruleId.startsWith("AWS-CT-") ? root[1] : "root user" };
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

// ------------------------------------------------------------------ schedule and history (wave 2)

export const SCHEDULE_OPTIONS: { value: ScanSchedule; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];

export function scheduleLabel(schedule: string | null | undefined): string {
  return SCHEDULE_OPTIONS.find((o) => o.value === schedule)?.label ?? schedule ?? "Unknown";
}

/** "Manual" or "Scheduled"; null when the backend doesn't say (older backend). */
export function triggerLabel(trigger: string | null | undefined): string | null {
  if (trigger === "manual") return "Manual";
  if (trigger === "schedule") return "Scheduled";
  return trigger ? trigger : null;
}

/** A diff value as a count: a number, or the length of a list of IDs. */
export function diffCount(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return value.length;
  return null;
}

/**
 * What changed since the previous scan, in a few words: "+3 new, 2 resolved · 1 new asset".
 * "No changes" when every count is zero; null when the job has no diff.
 */
export function diffSummary(diff: ScanDiff | null | undefined): string | null {
  if (!diff) return null;
  const n = (v: unknown) => diffCount(v) ?? 0;
  const parts: string[] = [];
  const findings: string[] = [];
  if (n(diff.new_findings) > 0) findings.push(`+${n(diff.new_findings)} new`);
  if (n(diff.resolved_findings) > 0) findings.push(`${n(diff.resolved_findings)} resolved`);
  if (findings.length > 0) parts.push(findings.join(", "));
  const assets: string[] = [];
  if (n(diff.new_assets) > 0) assets.push(`${n(diff.new_assets)} new ${n(diff.new_assets) === 1 ? "asset" : "assets"}`);
  if (n(diff.missing_assets) > 0) assets.push(`${n(diff.missing_assets)} gone`);
  if (assets.length > 0) parts.push(assets.join(", "));
  return parts.length > 0 ? parts.join(" · ") : "No changes";
}

/** The account's role still has policy v1 (buckets and IAM only). */
export function needsPolicyUpdate(account: CloudAccountOut): boolean {
  return account.policy_version === 1;
}

// ------------------------------------------------------------------ effective access (wave 2)

const PRINCIPAL_KINDS: Record<string, string> = {
  user: "User",
  role: "Role",
  anyone: "Anyone",
  external_account: "Another account",
  aws_service: "AWS service",
};

const ACCESSOR_TYPE_KINDS: Record<string, string> = {
  aws_iam_user: "user",
  aws_iam_role: "role",
  aws_anyone: "anyone",
  aws_external_account: "external_account",
  aws_service: "aws_service",
};

/** The principal kind of a reach entry: the wave 2 field, else worked out from the accessor type. */
export function principalKind(entry: Pick<BucketReachEntry, "principal_kind" | "type">): string {
  return entry.principal_kind ?? ACCESSOR_TYPE_KINDS[entry.type] ?? entry.type;
}

/** "Anyone", "Another account", "User", "Role", "AWS service"; unknown kinds shown as they are. */
export function principalKindLabel(kind: string): string {
  return PRINCIPAL_KINDS[kind] ?? kind;
}

/** A short name for a principal ARN: "Anyone", "Account 210987654321", a role or user's name. */
export function principalName(arn: string, kind?: string): string {
  if (arn === "*" || kind === "anyone") return "Anyone";
  const root = /^arn:aws:iam::(\d{12}):root$/.exec(arn);
  if (root) return `Account ${root[1]}`;
  if (/^\d{12}$/.test(arn)) return `Account ${arn}`;
  const iam = /^arn:aws:(?:iam|sts)::\d{12}:(?:user|role|assumed-role)\/(.+)$/.exec(arn);
  if (iam) return iam[1].split("/").pop() || arn;
  return arn;
}

const VIA_LABELS: Record<string, string> = {
  identity_policy: "identity policy",
  bucket_policy: "bucket policy",
};

const ASSUMED_ROLE = "assumed_role:";

/**
 * A reach entry's via list split into the role chain (the names of the roles assumed, in order)
 * and the policies that grant it ("identity policy", "bucket policy").
 */
export function viaParts(via: string[] | null | undefined): { roles: string[]; grants: string[] } {
  const roles: string[] = [];
  const grants: string[] = [];
  for (const step of via ?? []) {
    if (step.startsWith(ASSUMED_ROLE)) {
      roles.push(principalName(step.slice(ASSUMED_ROLE.length)));
    } else {
      const label = VIA_LABELS[step] ?? step.replace(/_/g, " ");
      if (!grants.includes(label)) grants.push(label);
    }
  }
  return { roles, grants };
}

/** "ci-bot → deploy → data-reader" for a role chain; null when the access is direct. */
export function viaChain(name: string, via: string[] | null | undefined): string | null {
  const { roles } = viaParts(via);
  return roles.length > 0 ? [name, ...roles].join(" → ") : null;
}

const LIMIT_NAMES: { key: keyof ReachLimits; label: string }[] = [
  { key: "boundary", label: "Permission boundary" },
  { key: "scp", label: "Organization rules (SCPs)" },
  { key: "kms", label: "KMS key policy" },
  { key: "bucket_policy_deny", label: "Bucket policy deny" },
];

const LIMIT_STATES: Record<string, string> = {
  checked: "checked",
  none: "none set",
  unknown: "couldn't be read",
  not_available: "not available",
  not_needed: "not needed",
};

/** Each limit the engine reports, in plain words: [{label: "Organization rules (SCPs)", state: "not available"}]. */
export function limitItems(limits: ReachLimits | null | undefined): { label: string; state: string; raw: string }[] {
  if (!limits) return [];
  return LIMIT_NAMES.filter(({ key }) => typeof limits[key] === "string").map(({ key, label }) => {
    const raw = limits[key] as string;
    return { label, state: LIMIT_STATES[raw] ?? raw, raw };
  });
}

function listWords(items: string[]): string {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/**
 * The note above the bucket list, from the limits the effective access engine reports. Falls
 * back to the v1 note when no entry has limits (an older backend or a v1 inventory).
 */
export function reachNote(buckets: CloudBucket[]): string {
  const entries = buckets.flatMap((b) => b.reachable_by);
  const limits = entries.map((e) => e.limits).filter((l): l is ReachLimits => l != null);
  if (limits.length === 0) return REACH_NOTE;

  const some = (key: keyof ReachLimits, value: string) => limits.some((l) => l[key] === value);
  const checked: string[] = [];
  if (some("boundary", "checked")) checked.push("permission boundaries");
  if (some("bucket_policy_deny", "checked")) checked.push("denies in bucket policies");
  if (some("kms", "checked")) checked.push("KMS key policies");
  if (some("scp", "checked")) checked.push("organization rules (SCPs)");

  const sentences = [
    "Who can reach a bucket is worked out from IAM policies, bucket policies and roles that can be assumed.",
  ];
  if (checked.length > 0) sentences.push(`Also checked: ${listWords(checked)}.`);
  if (some("scp", "not_available")) {
    sentences.push(
      "Organization rules (SCPs) are not available: this role can't read AWS Organizations, so they were not checked and may block some of this access.",
    );
  }
  const unknown: string[] = [];
  if (some("boundary", "unknown")) unknown.push("permission boundaries");
  if (some("kms", "unknown")) unknown.push("KMS key policies");
  if (unknown.length > 0) {
    sentences.push(`Some ${listWords(unknown)} couldn't be read; access that depends on them is marked inferred.`);
  }
  sentences.push("Policy conditions are not evaluated; access that depends on one is marked conditional.");
  return sentences.join(" ");
}

const DECISIONS: Record<string, { label: string; className: string; title: string }> = {
  allowed: { label: "allowed", className: "badge badge-ok", title: "The policies allow this access" },
  conditional: {
    label: "conditional",
    className: "badge",
    title: "A policy condition DataShield doesn't evaluate decides this, so the access may be narrower",
  },
};

export function decisionBadge(decision: string): { label: string; className: string; title: string } {
  return DECISIONS[decision] ?? { label: decision, className: "badge", title: "" };
}

const CONFIDENCE: Record<string, { label: string; className: string; title: string }> = {
  effective: {
    label: "effective",
    className: "badge badge-ok",
    title: "Every limit that applies was checked: this is the access the principal really has",
  },
  inferred: {
    label: "inferred",
    className: "badge badge-warn",
    title: "A condition or a limit DataShield couldn't read may narrow this access",
  },
};

export function confidenceBadge(confidence: string): { label: string; className: string; title: string } {
  return CONFIDENCE[confidence] ?? { label: confidence, className: "badge", title: "" };
}

// ------------------------------------------------------------------ databases, keys, trails (wave 2)

/** "Yes"/"No"/"Unknown" for a scanner boolean. */
export function yesNo(value: boolean | null | undefined, yes = "Yes", no = "No"): string {
  if (value === true) return yes;
  if (value === false) return no;
  return "Unknown";
}

export function backupsLabel(attrs: DatabaseAttributes | null): string {
  const days = attrs?.backup_retention_days;
  if (days === undefined || days === null) return "Unknown";
  if (days === 0) return "Off";
  return days === 1 ? "1 day" : `${days} days`;
}

/** Who a key's policy lets use the key, from the stored summary. */
export function keyPolicyLabel(attrs: KeyAttributes | null): string {
  const summary = attrs?.policy_summary;
  if (!summary) return attrs?.manager === "AWS" ? "Managed by AWS" : "Unknown";
  const principals = summary.principals ?? [];
  const anyone = principals.some((p) => p === "*" || p === '{"AWS":"*"}');
  const text = anyone
    ? "Anyone"
    : principals.length === 0
      ? "No principals"
      : principals.length === 1
        ? principalName(principals[0])
        : `${principals.length} principals`;
  return summary.has_conditions ? `${text}, with conditions` : text;
}

export function keyManagerLabel(manager: string | null | undefined): string {
  if (manager === "CUSTOMER") return "You";
  if (manager === "AWS") return "AWS";
  return manager ?? "Unknown";
}

export function cloudAccountHref(orgId: string, accountId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/cloud/${encodeURIComponent(accountId)}`;
}

export function cloudHref(orgId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/cloud`;
}
