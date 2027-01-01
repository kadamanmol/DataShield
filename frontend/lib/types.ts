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
    open_findings: number;
    by_severity: SeverityCounts;
  };
  tools: ExposureTool[];
  findings: ExposureFinding[];
  /** Whether the on-device AI checks ran on the last scan: "on", "off-...", or null (not reported). */
  ai_checks?: string | null;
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
