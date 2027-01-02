// Test data in the exact shape of the exposure read API (no secret values or fingerprints exist
// in that API, so none appear here).

import type {
  DeviceExposure,
  ExposureDeviceSummary,
  ExposureFinding,
  ExposureRisk,
  FolderRiskEvidence,
  McpActivity,
} from "@/lib/types";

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

// ------------------------------------------------ AI rules (risks)
// `exposure` above is what an older backend (before the AI rules) sends: no `risks`, no risk counts.
// `exposureWithRisks` adds them in the exact shape of the API, sorted as the API sorts them:
// severity (high first), then rule_id, then subject.path.

export const FIX = {
  "AI-001":
    "Move the secret out of the folder, for example into the Keychain or a secret manager, or remove the folder from the tool's allowed folders.",
  "AI-002": "Give the tool only the project folders it needs instead of your whole home folder.",
  "AI-003": "Give the tool read-only access where it allows that, or move the secrets out of the folder.",
  "AI-004":
    "Move the secret out of reach, or remove the server that sends data out. If the tool may already have read the secret, rotate it.",
} as const;

const seen = { first_seen_at: "2026-12-28T09:00:00+00:00", last_seen_at: "2026-12-29T09:00:00+00:00" };

export const riskDeployKey: ExposureRisk = {
  id: "r-1",
  rule_id: "AI-001",
  title: "Secret reachable by an AI tool",
  severity: "high",
  status: "open",
  fix: FIX["AI-001"],
  ...seen,
  subject: { kind: "file", path: "/Users/dev/notes/deploy_key", tool_id: null, server: null },
  evidence: {
    secrets: [{ rule_id: "private-key", line: 1, severity: "high" }],
    reachable_by: [{ tool_id: "claude-code", server: "(built-in)", write: true, egress: false, tool_egress: false }],
  },
};

export const riskHome: ExposureRisk = {
  id: "r-2",
  rule_id: "AI-002",
  title: "AI tool can read your whole home folder",
  severity: "high",
  status: "open",
  fix: FIX["AI-002"],
  ...seen,
  subject: { kind: "folder", path: "/Users/dev", tool_id: "claude-desktop", server: "filesystem" },
  evidence: {
    tool_id: "claude-desktop",
    server: "filesystem",
    folder_path: "/Users/dev",
    write: false,
    egress: true,
    how: "mcp-filesystem-args",
    open_secrets: 3,
  },
};

export const riskWritable: ExposureRisk = {
  id: "r-3",
  rule_id: "AI-003",
  title: "AI tool can change a folder that holds secrets",
  severity: "high",
  status: "open",
  fix: FIX["AI-003"],
  ...seen,
  subject: { kind: "folder", path: "/Users/dev/notes", tool_id: "claude-code", server: "(built-in)" },
  evidence: {
    tool_id: "claude-code",
    server: "(built-in)",
    folder_path: "/Users/dev/notes",
    write: true,
    egress: false,
    how: "claude-code-project",
    open_secrets: 1,
  },
};

export const riskEnvSendOut: ExposureRisk = {
  id: "r-4",
  rule_id: "AI-004",
  title: "Secret reachable by an AI tool that can send data out",
  severity: "high",
  status: "open",
  fix: FIX["AI-004"],
  ...seen,
  subject: { kind: "file", path: "/Users/dev/projects/api/.env", tool_id: null, server: null },
  evidence: {
    secrets: [{ rule_id: "aws-secret-access-key", line: 3, severity: "high" }],
    reachable_by: [
      { tool_id: "claude-desktop", server: "fetch-and-files", write: false, egress: true, tool_egress: true },
      { tool_id: "claude-desktop", server: "filesystem", write: true, egress: false, tool_egress: true },
    ],
  },
};

export const riskConfigSendOut: ExposureRisk = {
  id: "r-5",
  rule_id: "AI-004",
  title: "Secret reachable by an AI tool that can send data out",
  severity: "medium",
  status: "open",
  fix: FIX["AI-004"],
  ...seen,
  subject: { kind: "file", path: "/Users/dev/projects/web/config.yml", tool_id: null, server: null },
  evidence: {
    secrets: [{ rule_id: "acme-future-rule", line: null, severity: "low" }],
    reachable_by: [{ tool_id: "cursor", server: "(built-in)", write: true, egress: true, tool_egress: true }],
  },
};

export const resolvedRisk: ExposureRisk = {
  ...riskWritable,
  id: "r-9",
  status: "resolved",
  subject: { kind: "folder", path: "/Users/dev/old", tool_id: "claude-code", server: "(built-in)" },
  evidence: { ...(riskWritable.evidence as FolderRiskEvidence), folder_path: "/Users/dev/old", open_secrets: 0 },
  last_seen_at: "2026-12-27T09:00:00+00:00",
};

export const openRisks: ExposureRisk[] = [riskDeployKey, riskHome, riskWritable, riskEnvSendOut, riskConfigSendOut];

export const exposureWithRisks: DeviceExposure = {
  ...exposure,
  summary: {
    ...exposure.summary,
    open_risks: 5,
    risks_by_severity: { high: 4, medium: 1, low: 0 },
  },
  risks: openRisks,
};

export const scannedMacWithRisks: ExposureDeviceSummary = {
  ...scannedMac,
  open_risks: 5,
  risks_by_severity: { high: 4, medium: 1, low: 0 },
};

export const quietMacWithRisks: ExposureDeviceSummary = {
  ...scannedMac,
  device_id: "44444444-4444-4444-4444-444444444444",
  name: "Design iMac",
  open_findings: 0,
  by_severity: { high: 0, medium: 0, low: 0 },
  open_risks: 0,
  risks_by_severity: { high: 0, medium: 0, low: 0 },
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

// ------------------------------------------------ local MCP proxy (wave 2)
// GET .../devices/{id}/mcp-activity and the AI-005/AI-006 risks. Rule IDs, counts and names
// only: the API has no argument or result text, so none appears here.

export const mcpActivityPath = () => `/api/v1/organizations/${ORG}/devices/${DEVICE}/mcp-activity`;

export const mcpActivity: McpActivity = {
  wrapped_servers: [
    { tool_id: "claude-desktop", server_name: "fetch-and-files" },
    { tool_id: "claude-desktop", server_name: "github" },
  ],
  servers: [
    {
      accessor_id: "acc-1",
      tool_id: "claude-desktop",
      server_name: "fetch-and-files",
      can_send_out: true,
      wrapped: true,
      events_7d: { logged: 2, redacted: 1, blocked: 1 },
      last_event_at: minutesAgo(5),
    },
    {
      accessor_id: "acc-2",
      tool_id: "claude-desktop",
      server_name: "filesystem",
      can_send_out: false,
      wrapped: false,
      events_7d: { logged: 0, redacted: 0, blocked: 0 },
      last_event_at: null,
    },
  ],
  recent: [
    {
      id: "e-1",
      at: minutesAgo(5),
      tool_id: "claude-desktop",
      server_name: "fetch-and-files",
      direction: "to_server",
      method: "tools/call",
      tool_name: "fetch",
      action: "redacted",
      rules: [{ rule_id: "aws-access-key-id", severity: "high", count: 2 }],
    },
    {
      id: "e-2",
      at: minutesAgo(60),
      tool_id: "claude-desktop",
      server_name: "fetch-and-files",
      direction: "from_server",
      method: "tools/call",
      tool_name: "read_file",
      action: "logged",
      rules: [
        { rule_id: "github-token", severity: "high", count: 1 },
        { rule_id: "acme-future-rule", severity: "low", count: 1 },
      ],
    },
    {
      id: "e-3",
      at: minutesAgo(120),
      tool_id: "claude-desktop",
      server_name: "fetch-and-files",
      direction: "to_server",
      method: "tools/call",
      tool_name: null,
      action: "too_large",
      rules: [],
    },
  ],
};

/** Nothing wrapped yet: the page offers the install command. */
export const mcpActivityNoneWrapped: McpActivity = {
  wrapped_servers: [],
  servers: mcpActivity.servers.map((s) => ({ ...s, wrapped: false, events_7d: { logged: 0, redacted: 0, blocked: 0 }, last_event_at: null })),
  recent: [],
};

export const riskSecretSent: ExposureRisk = {
  id: "r-11",
  rule_id: "AI-005",
  title: "Secret sent to an AI tool that can send data out",
  severity: "high",
  status: "open",
  fix: "Rotate the secret, and set the proxy to redact or block.",
  ...seen,
  subject: { kind: "server", path: "", tool_id: "claude-desktop", server: "fetch-and-files" },
  evidence: {
    tool_id: "claude-desktop",
    server: "fetch-and-files",
    secret_rule_id: "aws-access-key-id",
    secret_severity: "high",
    events: 3,
    by_action: { logged: 2, redacted: 1 },
    first_event_at: "2026-12-28T10:00:00+00:00",
    last_event_at: "2026-12-29T10:00:00+00:00",
    tool_name: "fetch",
    action: "logged",
  },
};

export const riskSecretBlocked: ExposureRisk = {
  id: "r-12",
  rule_id: "AI-006",
  title: "Secret blocked before reaching an AI tool",
  severity: "low",
  status: "open",
  fix: "Nothing to do: DataShield stopped it. Find out why the secret was in the request.",
  ...seen,
  subject: { kind: "server", path: "", tool_id: "claude-desktop", server: "fetch-and-files" },
  evidence: {
    tool_id: "claude-desktop",
    server: "fetch-and-files",
    secret_rule_id: "github-token",
    secret_severity: "high",
    events: 1,
    by_action: { blocked: 1 },
    action: "blocked",
    first_event_at: null,
    last_event_at: null,
    tool_name: null,
  },
};

export const exposureWithMcpRisks: DeviceExposure = {
  ...exposureWithRisks,
  risks: [...openRisks, riskSecretSent, riskSecretBlocked],
};
