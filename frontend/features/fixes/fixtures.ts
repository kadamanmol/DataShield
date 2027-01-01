// Responses in the shapes of docs/product/features/wave-3-contract.md (F1), for the fix tests.

import type { FindingFix, Member, RemediationEvent, RemediationListItem, RemediationOut } from "@/lib/types";

export const ORG = "11111111-1111-1111-1111-111111111111";
export const ME = "u-me";
export const OTHER = "u-other";

const base = `/api/v1/organizations/${ORG}`;
export const fixPath = (findingId: string) => `${base}/findings/${findingId}/fix`;
export const remediationPath = (findingId: string) => `${base}/findings/${findingId}/remediation`;
export const eventsPath = (remediationId: string) => `${base}/remediations/${remediationId}/events`;
export const membersPath = `${base}/members`;
export const mePath = "/api/v1/auth/me";
export const queuePath = (query = "") => `${base}/remediations${query ? `?${query}` : ""}`;

export const members: Member[] = [
  { user_id: ME, email: "me@example.com", full_name: "Sam Lee", role: "admin", joined_at: "2026-12-01T09:00:00Z" },
  { user_id: OTHER, email: "alex@example.com", full_name: null, role: "analyst", joined_at: "2026-12-02T09:00:00Z" },
];

export const currentUser = { id: ME, email: "me@example.com", full_name: "Sam Lee" };

export function remediation(over: Partial<RemediationOut> = {}): RemediationOut {
  return {
    id: "rem-1",
    finding_id: "r-2",
    state: "in_progress",
    assignee: { id: OTHER, email: "alex@example.com" },
    note: "Narrowing Cursor to the app folder.",
    dismissed_reason: null,
    created_at: "2027-01-01T09:00:00Z",
    updated_at: "2027-01-01T10:00:00Z",
    verified_at: null,
    ...over,
  };
}

/** AI-002 on a device: steps and an agent command. */
export const deviceFix: FindingFix = {
  finding: {
    id: "r-2",
    rule_id: "AI-002",
    title: "AI tool can read your whole home folder",
    severity: "high",
    status: "open",
    subject: { kind: "folder", path: "/Users/dev", tool_id: "cursor", server: "fs-home" },
  },
  fix: {
    steps: ["Pick the project folders Cursor needs.", "Run the command below, then restart Cursor."],
    agent_command: "datashield-agent fix narrow-folders --tool cursor --server fs-home --keep ~/code/app",
    cloud_commands: [],
    verify: "next_scan",
  },
  remediation: null,
};

/** AWS-S3-001 in a cloud account: steps and two AWS CLI commands. */
export const cloudFix: FindingFix = {
  finding: {
    id: "cf-2",
    rule_id: "AWS-S3-001",
    title: "Bucket is public",
    severity: "high",
    status: "open",
    subject: "arn:aws:s3:::acme-public",
  },
  fix: {
    steps: ["Check nothing needs public access to this bucket.", "Turn on Block Public Access."],
    agent_command: null,
    cloud_commands: [
      "aws s3api put-public-access-block --bucket acme-public --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
      "aws s3api delete-bucket-policy --bucket acme-public",
    ],
    verify: "next_scan",
  },
  remediation: null,
};

export const events: RemediationEvent[] = [
  { id: "e-1", at: "2027-01-01T09:00:00Z", actor: { id: ME, email: "me@example.com" }, from_state: null, to_state: "open", note: null },
  {
    id: "e-2",
    at: "2027-01-01T10:00:00Z",
    actor: { id: OTHER, email: "alex@example.com" },
    from_state: "open",
    to_state: "in_progress",
    note: "On it",
  },
];

export function queueItem(
  over: Omit<Partial<RemediationListItem>, "finding"> & { finding?: Partial<RemediationListItem["finding"]> } = {},
): RemediationListItem {
  const { finding, ...rest } = over;
  return {
    ...remediation(),
    ...rest,
    finding: {
      id: "r-2",
      rule_id: "AI-002",
      title: "AI tool can read your whole home folder",
      severity: "high",
      status: "open",
      subject: { kind: "folder", path: "/Users/dev", tool_id: "cursor", server: "fs-home" },
      source: "device",
      device_id: "22222222-2222-2222-2222-222222222222",
      device_name: "Dev MacBook",
      ...finding,
    },
  };
}
