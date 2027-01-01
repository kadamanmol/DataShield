// Shapes returned by the DataShield control plane API (backend/app/*/schemas.py).

export type Role = "owner" | "admin" | "analyst" | "viewer";

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number; // seconds
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  is_synthetic: boolean;
  role: Role; // the caller's role in this organization
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  os_version: string | null;
  agent_version: string | null;
  status: "active" | "revoked" | string;
  enrolled_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

export interface EnrollmentToken {
  id: string;
  token: string; // shown once; the server keeps only its hash
  expires_at: string;
}

export interface ErrorDetail {
  field: string;
  message: string;
  type?: string;
}

export const ADMIN_ROLES: readonly Role[] = ["owner", "admin"];

export function canManageDevices(role: Role | null | undefined): boolean {
  return role != null && ADMIN_ROLES.includes(role);
}

// ------------------------------------------------ exposure ("What your AI can reach")
// GET /v1/organizations/{org_id}/exposure/devices and
// GET /v1/organizations/{org_id}/devices/{device_id}/exposure. Fingerprints and secret values
// are never returned.

export type Severity = "high" | "medium" | "low";
export type FindingStatus = "open" | "resolved";
/** Query parameter of the device exposure endpoint (default "open"). */
export type FindingStatusFilter = FindingStatus | "all";

export interface SeverityCounts {
  high: number;
  medium: number;
  low: number;
}

export interface ExposureDeviceSummary {
  device_id: string;
  name: string;
  platform: string;
  status: "active" | "revoked" | string;
  last_seen_at: string | null;
  last_upload_at: string | null;
  tools: number;
  folders: number;
  open_findings: number;
  by_severity: SeverityCounts;
  // AI rules (AI-001 to AI-004). Optional: an older backend doesn't send them.
  open_risks?: number;
  risks_by_severity?: SeverityCounts;
}

export interface ExposureReach {
  folder_path: string;
  write: boolean;
  how: string;
  open_findings: number;
}

export interface ExposureServer {
  name: string; // "(built-in)" is the tool's own agent
  egress: boolean; // can send data off the device
  reaches: ExposureReach[];
}

export interface ExposureTool {
  tool_id: string; // "claude-desktop" | "cursor" | "claude-code" | other
  name: string;
  egress?: boolean; // any of its servers can send data off the device
  servers: ExposureServer[];
}

export interface ExposureAccess {
  tool_id: string;
  server: string;
  write: boolean;
  egress: boolean; // this server itself can send data out
  tool_egress?: boolean; // the tool can send it out through any of its servers (e.g. fetch)
}

export interface ExposureFinding {
  id: string;
  rule_id: string;
  severity: Severity | string;
  path: string;
  line: number | null;
  folder_path: string | null;
  status: FindingStatus | string;
  first_seen_at: string;
  last_seen_at: string;
  reachable_by: ExposureAccess[];
  /** Set when the on-device AI found the finding ("ai-label") or lowered it ("likely-example"). */
  ai_note?: "ai-label" | "likely-example" | string | null;
}

export interface DeviceExposure {
  device: {
    id: string;
    name: string;
    platform: string;
    status: "active" | "revoked" | string;
    last_seen_at: string | null;
    last_upload_at: string | null;
  };
  summary: {
    tools: number;
    folders: number;
    open_findings: number; // secrets only (rule IDs not starting with "AI-")
    by_severity: SeverityCounts;
    open_risks?: number;
    risks_by_severity?: SeverityCounts;
  };
  tools: ExposureTool[];
  findings: ExposureFinding[]; // secrets only
  /** AI rule risks, filtered by the same status. Absent from an older backend. */
  risks?: ExposureRisk[];
  /** Whether the on-device AI checks ran on the last scan: "on", "off-...", or null (not reported). */
  ai_checks?: string | null;
}

// ------------------------------------------------ AI rules (risks)

export type RiskRuleId = "AI-001" | "AI-002" | "AI-003" | "AI-004";

export interface RiskSubject {
  kind: "file" | "folder";
  path: string;
  tool_id: string | null; // folder rules only
  server: string | null; // folder rules only
}

export interface RiskSecret {
  rule_id: string;
  line: number | null;
  severity: Severity | string;
}

/** AI-001 and AI-004: one secret file and every tool that can read it. */
export interface FileRiskEvidence {
  secrets: RiskSecret[];
  reachable_by: ExposureAccess[];
}

/** AI-002 and AI-003: one tool's server and one folder it reaches. */
export interface FolderRiskEvidence {
  tool_id: string;
  server: string;
  folder_path: string;
  write: boolean;
  egress: boolean; // the tool can send data out
  how: string;
  open_secrets: number;
}

export interface ExposureRisk {
  id: string;
  rule_id: RiskRuleId | string;
  title: string;
  severity: Severity | string;
  status: FindingStatus | string;
  fix: string;
  first_seen_at: string;
  last_seen_at: string;
  subject: RiskSubject;
  evidence: FileRiskEvidence | FolderRiskEvidence;
}

/** Plain-language explanations of a device's open findings (GET .../explanations). */
export interface FindingExplanation {
  finding_id: string;
  why: string;
  fixes: string[];
  source: "ai" | "standard";
}

export interface FixFirstItem {
  finding_id: string;
  title: string;
  action: string;
  severity: Severity | string;
}

export interface DeviceExplanations {
  ai_enabled: boolean;
  fix_first: FixFirstItem[];
  findings: FindingExplanation[];
}

// ------------------------------------------------ cloud accounts (AWS scanner v1)
// /v1/organizations/{org_id}/cloud-accounts, .../scans and .../inventory
// (docs/product/features/aws-scanner-v1.md, "API"). Access key IDs come as their last 4
// characters only; no secret or session token is ever returned.

export type CloudAccountStatus = "pending" | "verified" | "failed" | "disabled";
export type ScanJobStatus = "queued" | "running" | "succeeded" | "partial" | "failed";

/** One permission the verify step tried, and the feature that needs it. */
export interface CoverageItem {
  permission: string; // e.g. "s3:GetBucketPolicy"
  status: "ok" | "denied" | string;
  feature: string; // e.g. "Public bucket check"
}

/** A policy document as the API sends it: a JSON object, or already-formatted JSON text. */
export type PolicyDocument = Record<string, unknown> | string;

/** What the customer needs to create the read-only role. */
export interface CloudAccountSetup {
  role_name: string; // default "DataShieldReadOnly"
  trust_policy: PolicyDocument;
  permissions_policy: PolicyDocument;
  cloudformation_yaml: string;
}

/** scan_jobs.summary: counts of what the scan found. */
export interface ScanSummary {
  buckets?: number;
  users?: number;
  roles?: number;
  findings?: SeverityCounts;
}

/** scan_jobs.progress: free-form; the dashboard shows `stage` or `message` when present. */
export interface ScanProgress {
  stage?: string;
  message?: string;
  [key: string]: unknown;
}

export interface ScanJobOut {
  id: string;
  cloud_account_id: string;
  status: ScanJobStatus | string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  progress: ScanProgress | null;
  summary: ScanSummary | null;
  error: string | null; // sanitised: AWS error code and operation only
}

export interface CloudAccountOut {
  id: string;
  provider: "aws" | string;
  account_id: string; // 12 digits
  name: string;
  role_arn: string | null; // null until pasted
  external_id: string; // "ds-" + 32 hex characters, generated by DataShield
  status: CloudAccountStatus | string;
  last_verified_at: string | null;
  last_verify_error: string | null;
  coverage: CoverageItem[] | null;
  created_at: string;
  last_scan: ScanJobOut | null;
  setup: CloudAccountSetup;
}

export interface CloudAccountCreate {
  provider: "aws";
  account_id: string;
  name: string;
}

export interface CloudAccountUpdate {
  role_arn?: string;
  name?: string;
  regions?: string[];
}

export type CloudIdentityType = "aws_iam_user" | "aws_iam_role";

/** Bucket facts (assets.attributes). Values that could not be read are null. */
export interface BucketAttributes {
  region?: string | null;
  public_access_block?: {
    block_public_acls: boolean | null;
    ignore_public_acls: boolean | null;
    block_public_policy: boolean | null;
    restrict_public_buckets: boolean | null;
  } | null;
  policy_is_public?: boolean | null;
  acl_public?: boolean | null;
  encryption?: { algorithm: string | null; kms_key_id: string | null } | null;
  versioning?: string | null; // "Enabled" | "Suspended" | ...
  logging_enabled?: boolean | null;
  tags?: Record<string, string> | null;
}

export interface BucketReachEntry {
  accessor_id: string;
  name: string;
  type: CloudIdentityType | string;
  can_read: boolean;
  can_write: boolean;
  conditional: boolean; // the granting statement has a Condition that v1 doesn't evaluate
}

export interface CloudBucket {
  id: string;
  name: string;
  arn: string;
  region: string | null;
  attributes: BucketAttributes | null;
  open_findings: SeverityCounts;
  reachable_by: BucketReachEntry[];
}

export interface AccessKeyInfo {
  key_id_last4: string;
  status: "Active" | "Inactive" | string;
  created_at: string | null;
  last_used_at: string | null;
}

/** Identity facts (accessors.attributes). Values that could not be read are null. */
export interface IdentityAttributes {
  mfa_active?: boolean | null; // users only
  password_enabled?: boolean | null; // users only
  password_last_used_at?: string | null;
  access_keys?: AccessKeyInfo[] | null; // users only
  last_used_at?: string | null; // roles
  is_admin?: boolean | null;
  service_linked?: boolean | null;
  attached_policy_names?: string[] | null;
}

export interface CloudIdentity {
  id: string;
  name: string;
  arn: string;
  type: CloudIdentityType | string;
  attributes: IdentityAttributes | null;
  open_findings: SeverityCounts;
  can_reach_buckets: number;
}

export interface CloudFinding {
  id: string;
  rule_id: string; // "AWS-S3-001" ...
  title: string;
  severity: Severity | string;
  status: FindingStatus | string;
  subject_arn: string;
  details: Record<string, unknown> | null;
  fix: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface CloudInventoryCounts {
  buckets?: number;
  identities?: number;
  findings?: SeverityCounts;
  [key: string]: unknown;
}

export interface CloudInventory {
  buckets: CloudBucket[];
  identities: CloudIdentity[];
  findings: CloudFinding[];
  counts: CloudInventoryCounts;
}
