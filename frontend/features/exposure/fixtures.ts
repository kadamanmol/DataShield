// Test data in the exact shape of the exposure read API (no secret values or fingerprints exist
// in that API, so none appear here).

import type { DeviceExposure, ExposureDeviceSummary, ExposureFinding } from "@/lib/types";

export const ORG = "11111111-1111-1111-1111-111111111111";
export const DEVICE = "22222222-2222-2222-2222-222222222222";

export const overviewPath = `/api/v1/organizations/${ORG}/exposure/devices`;
export const devicePath = (status = "open") =>
  `/api/v1/organizations/${ORG}/devices/${DEVICE}/exposure?status=${status}`;

const now = Date.now();
export const minutesAgo = (m: number) => new Date(now - m * 60_000).toISOString();

export const scannedMac: ExposureDeviceSummary = {
  device_id: DEVICE,
  name: "Dev MacBook",
  platform: "macos",
  status: "active",
  last_seen_at: minutesAgo(2),
  last_upload_at: minutesAgo(30),
  tools: 3,
  folders: 4,
  open_findings: 5,
  by_severity: { high: 2, medium: 2, low: 1 },
};

export const unscannedMac: ExposureDeviceSummary = {
  device_id: "33333333-3333-3333-3333-333333333333",
  name: "Spare Mac mini",
  platform: "macos",
  status: "active",
  last_seen_at: minutesAgo(10),
  last_upload_at: null,
  tools: 0,
  folders: 0,
  open_findings: 0,
  by_severity: { high: 0, medium: 0, low: 0 },
};

const projectsFinding: ExposureFinding = {
  id: "f-1",
  rule_id: "aws-secret-access-key",
  severity: "high",
  path: "/Users/dev/projects/api/.env",
  line: 3,
  folder_path: "/Users/dev/projects",
  status: "open",
  first_seen_at: "2026-12-28T09:00:00+00:00",
  last_seen_at: "2026-12-29T09:00:00+00:00",
  reachable_by: [
    { tool_id: "claude-desktop", server: "filesystem", write: true, egress: false },
    { tool_id: "claude-desktop", server: "fetch-and-files", write: false, egress: true },
  ],
};

const localOnlyHigh: ExposureFinding = {
  id: "f-2",
  rule_id: "private-key",
  severity: "high",
  path: "/Users/dev/notes/deploy_key",
  line: 1,
  folder_path: "/Users/dev/notes",
  status: "open",
  first_seen_at: "2026-12-28T09:00:00+00:00",
  last_seen_at: "2026-12-29T09:00:00+00:00",
  reachable_by: [{ tool_id: "claude-code", server: "(built-in)", write: true, egress: false }],
};

const unknownRule: ExposureFinding = {
  id: "f-3",
  rule_id: "acme-future-rule",
  severity: "low",
  path: "/Users/dev/projects/web/config.yml",
  line: null,
  folder_path: "/Users/dev/projects",
  status: "open",
  first_seen_at: "2026-12-29T08:00:00+00:00",
  last_seen_at: "2026-12-29T09:00:00+00:00",
  reachable_by: [{ tool_id: "cursor", server: "(built-in)", write: true, egress: true }],
};

export const resolvedFinding: ExposureFinding = {
  id: "f-9",
  rule_id: "github-token",
  severity: "medium",
  path: "/Users/dev/old/token.txt",
  line: 7,
  folder_path: null,
  status: "resolved",
  first_seen_at: "2026-12-20T09:00:00+00:00",
  last_seen_at: "2026-12-27T09:00:00+00:00",
  reachable_by: [],
};

export const exposure: DeviceExposure = {
  device: {
    id: DEVICE,
    name: "Dev MacBook",
    platform: "macos",
    status: "active",
    last_seen_at: minutesAgo(2),
    last_upload_at: minutesAgo(30),
  },
  summary: { tools: 3, folders: 4, open_findings: 3, by_severity: { high: 2, medium: 0, low: 1 } },
  tools: [
    {
      tool_id: "claude-code",
      name: "Claude Code",
      servers: [
        {
          name: "(built-in)",
          egress: false,
          reaches: [{ folder_path: "/Users/dev/notes", write: true, how: "claude-code-project", open_findings: 1 }],
        },
      ],
    },
    {
      tool_id: "claude-desktop",
      name: "Claude Desktop",
      servers: [
        {
          name: "fetch-and-files",
          egress: true,
          reaches: [
            { folder_path: "/Users/dev/projects", write: false, how: "mcp-filesystem-args", open_findings: 2 },
          ],
        },
        {
          name: "filesystem",
          egress: false,
          reaches: [
            { folder_path: "/Users/dev/Documents", write: true, how: "mcp-filesystem-args", open_findings: 0 },
            { folder_path: "/Users/dev/projects", write: true, how: "mcp-filesystem-args", open_findings: 2 },
          ],
        },
      ],
    },
    {
      tool_id: "cursor",
      name: "Cursor",
      servers: [
        {
          name: "(built-in)",
          egress: true,
          reaches: [
            { folder_path: "/Users/dev/projects/web", write: true, how: "cursor-workspace", open_findings: 1 },
          ],
        },
      ],
    },
  ],
  // Sorted as the API sorts: severity (high first), then path, then line.
  findings: [localOnlyHigh, projectsFinding, unknownRule],
};

export const explanationsPath = () => `/api/v1/organizations/${ORG}/devices/${DEVICE}/explanations`;

export const explanations = {
  ai_enabled: true,
  fix_first: [
    {
      finding_id: "f-1",
      title: "Cloud account key",
      action: "Turn off this key in the cloud console and create a new one",
      severity: "high",
    },
  ],
  findings: [
    {
      finding_id: "f-1",
      why: "This is a cloud account key. Claude Desktop can read this file and can send data off this Mac.",
      fixes: [
        "Turn off this key in the cloud console and create a new one",
        "Move the file out of the folders AI tools can read",
      ],
      source: "ai",
    },
    { finding_id: "f-2", why: "This is a private key.", fixes: ["Replace the key pair"], source: "standard" },
  ],
};
