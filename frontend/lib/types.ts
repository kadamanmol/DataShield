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
/** Wave 3 adds "suppressed" (a dismissed fix) to the status fields; the filter keeps these. */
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
  /** Wave 3: the fix's state, or null when nobody has started one. Absent from an older backend. */
  remediation_state?: RemediationState | string | null;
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

export type RiskRuleId = "AI-001" | "AI-002" | "AI-003" | "AI-004" | "AI-005" | "AI-006";

export interface RiskSubject {
  /** "server" (AI-005, AI-006): the MCP server the events went to; path may be empty. */
  kind: "file" | "folder" | "server" | string;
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

/** Counts of proxy events by what the proxy did. */
export interface McpActionCounts {
  logged: number;
  redacted: number;
  blocked: number;
}

/**
 * AI-005 and AI-006: one MCP server and one secret rule, from the local MCP proxy's events.
 * Counts, times and the MCP tool name only; never an argument or result text. Field names are
 * those of McpEvidence in backend/app/exposure/schemas.py; optional so a partial answer shows.
 */
export interface McpRiskEvidence {
  secret_rule_id?: string; // e.g. "aws-access-key-id"
  secret_severity?: Severity | string;
  tool_id?: string;
  server?: string;
  tool_name?: string | null; // the MCP tool that was called, e.g. "fetch"
  action?: "logged" | "redacted" | "blocked" | string;
  events?: number;
  by_action?: Partial<McpActionCounts> | null;
  first_event_at?: string | null;
  last_event_at?: string | null;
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
  evidence: FileRiskEvidence | FolderRiskEvidence | McpRiskEvidence;
  /** Wave 3: the fix's state, or null when nobody has started one. Absent from an older backend. */
  remediation_state?: RemediationState | string | null;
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

export type ScanTrigger = "manual" | "schedule";

/**
 * What changed since the previous scan (wave 2). Each value is a count; a list of IDs is also
 * accepted and counted.
 */
export interface ScanDiff {
  new_findings?: number | unknown[];
  resolved_findings?: number | unknown[];
  new_assets?: number | unknown[];
  missing_assets?: number | unknown[];
}

export interface ScanJobOut {
  id: string;
  cloud_account_id: string;
  status: ScanJobStatus | string;
  /** Wave 2: who started it. Absent from an older backend. */
  trigger?: ScanTrigger | string | null;
  /** Wave 2: changes since the previous scan; null for the first scan or an unfinished one. */
  diff?: ScanDiff | null;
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
  /** Wave 2: automatic scans. Absent from an older backend. */
  scan_schedule?: ScanSchedule | string;
  next_scan_at?: string | null;
  /** Wave 2: which read-only policy the role has (1: buckets and IAM only; 2: also RDS, KMS, CloudTrail). */
  policy_version?: 1 | 2 | number | null;
}

export type ScanSchedule = "off" | "daily" | "weekly";

export interface CloudAccountCreate {
  provider: "aws";
  account_id: string;
  name: string;
}

export interface CloudAccountUpdate {
  role_arn?: string;
  name?: string;
  regions?: string[];
  scan_schedule?: ScanSchedule;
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

/** Who an accessor is in a reach row (wave 2 effective access). */
export type PrincipalKind = "user" | "role" | "anyone" | "external_account" | "aws_service";

/** Which limits the effective access engine checked for a reach row. */
export interface ReachLimits {
  boundary?: "checked" | "none" | "unknown" | string;
  scp?: "checked" | "not_available" | string;
  kms?: "checked" | "not_needed" | "unknown" | string;
  bucket_policy_deny?: "checked" | string;
}

export type ReachDecision = "allowed" | "conditional";
export type ReachConfidence = "effective" | "inferred";

export interface BucketReachEntry {
  accessor_id: string;
  name: string;
  /** aws_iam_user, aws_iam_role; wave 2 adds aws_anyone, aws_external_account (and AWS services). */
  type: CloudIdentityType | string;
  can_read: boolean;
  can_write: boolean;
  conditional: boolean; // the granting statement has a Condition that isn't evaluated
  // Wave 2 (effective access). Absent from an older backend.
  principal_kind?: PrincipalKind | string;
  /** "identity_policy", "bucket_policy", "assumed_role:<role ARN>" for each hop of a role chain. */
  via?: string[];
  decision?: ReachDecision | string;
  confidence?: ReachConfidence | string;
  limits?: ReachLimits | null;
}

/** GET /cloud-accounts/{id}/access?bucket_arn=: one effective access row (engine ReachRow). */
export interface ReachRow {
  principal_arn: string; // "*" for anyone, arn:aws:iam::<id>:root for another account
  principal_kind: PrincipalKind | string;
  bucket_arn: string;
  can_read: boolean;
  can_write: boolean;
  decision: ReachDecision | string;
  via: string[];
  policy_keys?: string[];
  limits?: ReachLimits | null;
  confidence: ReachConfidence | string;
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
  /** Wave 3: the fix's state, or null when nobody has started one. Absent from an older backend. */
  remediation_state?: RemediationState | string | null;
}

export interface CloudInventoryCounts {
  buckets?: number;
  identities?: number;
  findings?: SeverityCounts;
  [key: string]: unknown;
}

/** RDS instance facts (assets.attributes, the scanner's fields). Unknown values are null. */
export interface DatabaseAttributes {
  region?: string | null;
  engine?: string | null;
  publicly_accessible?: boolean | null;
  storage_encrypted?: boolean | null;
  kms_key_arn?: string | null;
  backup_retention_days?: number | null;
  deletion_protection?: boolean | null;
  iam_auth_enabled?: boolean | null;
  tags?: Record<string, string> | null;
}

/** The key policy as stored: who it names and whether any statement has a condition. */
export interface KeyPolicySummary {
  principals?: string[] | null;
  has_conditions?: boolean | null;
}

/** KMS key facts (assets.attributes). The key policy is only kept as a summary. */
export interface KeyAttributes {
  region?: string | null;
  id?: string | null;
  manager?: "CUSTOMER" | "AWS" | string | null;
  state?: string | null;
  rotation_enabled?: boolean | null;
  aliases?: string[] | null;
  policy_summary?: KeyPolicySummary | null;
}

/** CloudTrail trail facts (assets.attributes). */
export interface TrailAttributes {
  home_region?: string | null;
  is_multi_region?: boolean | null;
  is_logging?: boolean | null;
  log_file_validation?: boolean | null;
  kms_key_arn?: string | null;
  s3_bucket_name?: string | null;
  has_management_events?: boolean | null;
}

/** One RDS instance, KMS key or trail in the inventory (wave 2). */
export interface CloudResource<A> {
  id: string;
  name: string;
  arn: string;
  region: string | null;
  attributes: A | null;
  open_findings: SeverityCounts;
}

export type CloudDatabase = CloudResource<DatabaseAttributes>;
export type CloudKey = CloudResource<KeyAttributes>;
export type CloudTrail = CloudResource<TrailAttributes>;

export interface CloudInventory {
  buckets: CloudBucket[];
  identities: CloudIdentity[];
  findings: CloudFinding[];
  counts: CloudInventoryCounts;
  // Wave 2. Absent from an older backend.
  databases?: CloudDatabase[];
  keys?: CloudKey[];
  trails?: CloudTrail[];
}

// ------------------------------------------------ local MCP proxy (wave 2)
// GET /v1/organizations/{org_id}/devices/{device_id}/mcp-activity. Rule IDs, counts and the
// server and MCP tool names only: never an argument or result text.

export interface McpEventRule {
  rule_id: string;
  severity: Severity | string;
  count: number;
}

export interface McpEvent {
  id: string;
  at: string;
  tool_id: string;
  server_name: string;
  direction: "to_server" | "from_server" | string;
  method: string;
  tool_name: string | null;
  action: "logged" | "redacted" | "blocked" | "too_large" | string;
  rules: McpEventRule[];
}

export interface McpServerActivity {
  accessor_id: string | null;
  tool_id: string;
  server_name: string;
  can_send_out: boolean;
  wrapped: boolean;
  events_7d: McpActionCounts;
  last_event_at: string | null;
}

export interface McpActivity {
  wrapped_servers: { tool_id: string; server_name: string }[];
  servers: McpServerActivity[];
  recent: McpEvent[]; // the last 50 events
}

// ------------------------------------------------ members

/** GET /v1/organizations/{org_id}/members */
export interface Member {
  user_id: string;
  email: string;
  full_name: string | null;
  role: Role;
  joined_at: string;
}

/** GET /v1/auth/me */
export interface CurrentUser {
  id: string;
  email: string;
  full_name: string | null;
}

// ------------------------------------------------ fix-it workflows (wave 3)
// docs/product/features/wave-3-contract.md, "F1 backend". DataShield never changes a cloud
// account: cloud commands are text for the user to run themselves.

export type RemediationState = "open" | "in_progress" | "fixed_pending_verify" | "verified" | "dismissed";
export type DismissedReason = "accepted_risk" | "false_positive" | "other";

export interface RemediationUser {
  id: string;
  email: string;
}

export interface RemediationOut {
  id: string;
  finding_id: string;
  state: RemediationState | string;
  assignee: RemediationUser | null;
  note: string | null;
  dismissed_reason: DismissedReason | string | null;
  created_at: string;
  updated_at: string;
  verified_at: string | null;
}

/** The finding a fix is for. `subject` is a path or ARN, or a risk's subject object. */
export interface FixFinding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity | string;
  status: FindingStatus | string;
  subject: string | RiskSubject | Record<string, unknown> | null;
}

export interface FixGuide {
  steps: string[];
  /** The `datashield-agent fix ...` command for this finding (device findings), or null. */
  agent_command: string | null;
  /** AWS CLI commands, filled in for this finding, for the user to run themselves. */
  cloud_commands: string[];
  verify: "next_scan" | string;
}

/** GET /v1/organizations/{org_id}/findings/{finding_id}/fix */
export interface FindingFix {
  finding: FixFinding;
  fix: FixGuide | null;
  remediation: RemediationOut | null;
}

/** PUT /v1/organizations/{org_id}/findings/{finding_id}/remediation */
export interface RemediationUpdate {
  state?: RemediationState;
  assignee_user_id?: string | null;
  note?: string;
  dismissed_reason?: DismissedReason | null;
}

export type RemediationSource = "device" | "cloud";

/**
 * One row of GET /remediations. The contract says "list with the finding summary"; the fields
 * that place the finding (source, device or cloud account) are optional because the contract
 * doesn't name them.
 */
export interface RemediationListItem extends RemediationOut {
  finding: FixFinding & {
    source?: RemediationSource | string;
    device_id?: string | null;
    device_name?: string | null;
    cloud_account_id?: string | null;
    cloud_account_name?: string | null;
  };
}

export type RemediationCounts = Partial<Record<RemediationState, number>>;

export interface RemediationList {
  items: RemediationListItem[];
  counts: RemediationCounts;
}

/** GET /remediations/{id}/events: one change in the timeline (append-only). */
export interface RemediationEvent {
  id: string;
  at: string;
  actor: RemediationUser | null;
  from_state: RemediationState | string | null;
  to_state: RemediationState | string;
  note: string | null;
}

export interface RemediationListFilters {
  state?: RemediationState | "";
  assignee?: "me" | string | "";
  source?: RemediationSource | "";
}

// ------------------------------------------------ organization-wide reads
// backend/app/overview/schemas.py

export type AiNote = "likely-example" | "ai-label";

/** GET .../findings: one risk, secret or cloud finding of any device or account. */
export interface OrgFinding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity | string;
  status: "open" | "resolved" | "suppressed" | string;
  subject: { kind: string; label: string; path: string | null; tool_id: string | null; server: string | null };
  source: RemediationSource;
  device_id: string | null;
  cloud_account_id: string | null;
  device_name: string | null;
  cloud_account_name: string | null;
  tools: string[];
  line: number | null;
  ai_note: AiNote | null;
  first_seen_at: string;
  last_seen_at: string;
  remediation_state: RemediationState | null;
}

export interface OrgTool {
  tool_id: string;
  name: string;
  devices: number;
  open_risks: number;
  high_risks: number;
}

/** GET .../overview */
export interface Overview {
  devices: number;
  devices_scanned: number;
  last_upload_at: string | null;
  open_risks: SeverityCounts;
  open_secrets: SeverityCounts;
  open_cloud: SeverityCounts;
  folders: number;
  files_with_secrets: number;
  tools: OrgTool[];
  fix_first: OrgFinding[];
  fixes: Record<RemediationState, number>;
  top_devices: ExposureDeviceSummary[];
  cloud_accounts: { id: string; name: string; open_findings: SeverityCounts }[];
  mcp: {
    window_days: number;
    events: McpActionCounts;
    top_devices: { device_id: string; name: string; events: number }[];
  };
}

export interface ReachRisk {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  remediation_state: RemediationState | null;
}

export interface ReachFile {
  asset_id: string;
  path: string;
  severity: Severity;
  secrets: { finding_id: string; rule_id: string; severity: Severity; line: number | null; ai_note: AiNote | null }[];
  risks: ReachRisk[];
}

export interface ReachFolder {
  asset_id: string;
  device_id: string;
  device_name: string;
  path: string;
  write: boolean;
  egress: boolean;
  servers: string[];
  severity: Severity | null;
  risks: ReachRisk[];
  files_total: number;
  files: ReachFile[];
}

/** GET .../ai-tools/{tool_id}/reach */
export interface ToolReach {
  tool_id: string;
  folders_total: number;
  offset: number;
  folders: ReachFolder[];
}

/** GET .../mcp-activity: one row per device. */
export interface McpDeviceActivity {
  device_id: string;
  name: string;
  platform: string;
  wrapped_servers: number;
  events_7d: McpActionCounts;
  last_event_at: string | null;
}
