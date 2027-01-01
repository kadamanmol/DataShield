// Plain-language labels for the exposure ("What your AI can reach") pages.

import type {
  ExposureAccess,
  ExposureFinding,
  ExposureRisk,
  ExposureTool,
  FileRiskEvidence,
  FolderRiskEvidence,
  McpActionCounts,
  McpRiskEvidence,
  Severity,
} from "./types";

/** Secret rule IDs from the agent's scanner (docs: interfaces, internal/secrets). */
const RULE_NAMES: Record<string, string> = {
  "aws-access-key-id": "AWS access key ID",
  "aws-secret-access-key": "AWS secret access key",
  "github-token": "GitHub token",
  "slack-token": "Slack token",
  "stripe-secret-key": "Stripe secret key",
  "openai-api-key": "OpenAI API key",
  "anthropic-api-key": "Anthropic API key",
  "private-key": "Private key (PEM)",
  "gcp-service-account-key": "Google Cloud service account key",
  "generic-secret-assignment": "Password, token or secret in a settings file",
  "card-number": "Payment card number",
  "aadhaar-number": "Aadhaar number",
  "passport-mrz": "Passport page (machine-readable lines)",
  "pan-number": "PAN number",
  "passport-number": "Passport number",
  "sensitive-file-name": "File named like an ID or card document",
  "confidential-payroll": "Payroll document",
  "confidential-medical": "Medical document",
  "confidential-personal-data": "List of people's personal details",
  "confidential-legal": "Legal document",
  "confidential-hr": "HR document",
  "confidential-financial": "Financial document",
  "confidential-business": "Confidential business document",
};

/** Rules that find personal documents (cards and IDs) rather than credentials. */
const PERSONAL_DOCUMENT_RULES = new Set([
  "card-number",
  "aadhaar-number",
  "passport-mrz",
  "pan-number",
  "passport-number",
  "sensitive-file-name",
]);

export function isPersonalDocument(ruleId: string): boolean {
  return PERSONAL_DOCUMENT_RULES.has(ruleId);
}

/** Confidential documents found by the on-device AI, which judges a whole file. */
export function isWholeDocument(ruleId: string): boolean {
  return ruleId.startsWith("confidential-");
}

/** The badge for a finding the on-device AI found or lowered, or null. */
export function aiNoteLabel(note: string | null | undefined): string | null {
  if (note === "ai-label") return "Found by AI";
  if (note === "likely-example") return "AI: likely an example";
  return null;
}

/** Why the on-device AI checks did not run on the last scan, or null when they ran or weren't reported. */
export function aiChecksOffReason(status: string | null | undefined): string | null {
  switch (status) {
    case null:
    case undefined:
    case "on":
      return null;
    case "off-settings":
      return 'they are turned off in the agent\'s settings file ("ai": false).';
    case "off-helper-missing":
      return "the datashield-ml helper is not installed next to the agent.";
    case "off-not-supported":
      return "this Mac can't run Apple's on-device model (it needs Apple silicon and macOS 26 or later).";
    case "off-apple-intelligence":
      return "Apple Intelligence is turned off in System Settings.";
    case "off-model-not-ready":
      return "Apple's on-device model was still downloading.";
    default:
      return "the helper failed, so the scan used its rules alone.";
  }
}

/** File-name hints are about the file's name only; they have no meaningful line. */
export function isNameOnly(ruleId: string): boolean {
  return ruleId === "sensitive-file-name";
}

/**
 * Where in the file a finding is. The agent reads the text of PDF, Word and Excel files, and
 * for those the line is a page, a paragraph or a row.
 */
export function lineLabel(f: { rule_id: string; path: string; line: number | null }): string {
  if (isNameOnly(f.rule_id)) return "name only";
  if (isWholeDocument(f.rule_id)) return "whole file";
  if (f.line == null) return "—";
  const ext = f.path.toLowerCase().match(/\.([a-z]+)$/)?.[1];
  switch (ext) {
    case "pdf":
      return `page ${f.line}`;
    case "docx":
    case "docm":
      return `paragraph ${f.line}`;
    case "xlsx":
    case "xlsm":
      return `row ${f.line}`;
    case "jpg":
    case "jpeg":
    case "png":
    case "heic":
    case "heif":
    case "webp":
    case "tif":
    case "tiff":
      return "photo";
    default:
      return String(f.line);
  }
}

/** A readable name for a scanner rule; unknown IDs are shown as they are. */
export function ruleName(ruleId: string): string {
  return RULE_NAMES[ruleId] ?? ruleId;
}

const TOOL_NAMES: Record<string, string> = {
  "claude-desktop": "Claude Desktop",
  cursor: "Cursor",
  "claude-code": "Claude Code",
};

/** Tool name from the device's tool list, then the known IDs, then the raw ID. */
export function toolName(toolId: string, tools: ExposureTool[] = []): string {
  return tools.find((t) => t.tool_id === toolId)?.name ?? TOOL_NAMES[toolId] ?? toolId;
}

export const BUILT_IN_SERVER = "(built-in)";

/** "(built-in)" is the tool's own agent, not an MCP server. */
export function serverLabel(server: string): string {
  return server === BUILT_IN_SERVER ? "Built-in agent" : server;
}

const HOW_LABELS: Record<string, string> = {
  "mcp-filesystem-args": "Folder given to a file server",
  "claude-code-project": "Claude Code project",
  "claude-code-additional-dir": "Extra folder added to Claude Code",
  "cursor-workspace": "Folder opened in Cursor",
};

/** How the tool got access to a folder, in plain words; unknown values shown as they are. */
export function howLabel(how: string): string {
  return HOW_LABELS[how] ?? how;
}

const SEVERITY_LABELS: Record<Severity, string> = { high: "High", medium: "Medium", low: "Low" };

export function severityLabel(severity: string): string {
  return SEVERITY_LABELS[severity as Severity] ?? severity;
}

/**
 * True when the AI tool that can read the file can also send it off the device: through the
 * same server, or through another of its servers (one reads the secret, another such as fetch
 * sends it).
 */
export function canSendOut(access: ExposureAccess): boolean {
  return access.egress || access.tool_egress === true;
}

/** The worst case: an open high-severity secret that an AI tool able to send data out can read. */
export function isWorstCase(finding: ExposureFinding): boolean {
  return finding.status === "open" && finding.severity === "high" && finding.reachable_by.some(canSendOut);
}

/** The rule that fires for an open secret an AI tool can read and send out (it replaces AI-001). */
export const SEND_OUT_RULE = "AI-004";

const SEVERITY_RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };

/** Open AI-004 risks, high first (stable, so the API's order is kept within a severity). */
export function fixFirstRisks(risks: ExposureRisk[]): ExposureRisk[] {
  return risks
    .filter((r) => r.status === "open" && r.rule_id === SEND_OUT_RULE)
    .map((r, i) => ({ r, i }))
    .sort((a, b) => (SEVERITY_RANK[a.r.severity] ?? 3) - (SEVERITY_RANK[b.r.severity] ?? 3) || a.i - b.i)
    .map(({ r }) => r);
}

export function isFileEvidence(e: ExposureRisk["evidence"]): e is FileRiskEvidence {
  return Array.isArray((e as FileRiskEvidence).secrets);
}

export function isFolderEvidence(e: ExposureRisk["evidence"]): e is FolderRiskEvidence {
  return typeof (e as FolderRiskEvidence).folder_path === "string";
}

// ------------------------------------------------------------------ local MCP proxy (wave 2)

/** AI-005 (secret sent to an AI tool that can send data out) and AI-006 (secret blocked). */
export const MCP_RISK_RULES = new Set(["AI-005", "AI-006"]);

/** Evidence from the MCP proxy's events: anything that isn't file or folder evidence. */
export function isMcpEvidence(e: ExposureRisk["evidence"] | null | undefined): e is McpRiskEvidence {
  return e != null && typeof e === "object" && !isFileEvidence(e) && !isFolderEvidence(e);
}

/** The counts in AI-005/AI-006 evidence by action; a single `count` is put under `action`. */
export function mcpEvidenceCounts(e: McpRiskEvidence): Partial<McpActionCounts> {
  if (e.counts && typeof e.counts === "object") return e.counts;
  if (typeof e.count === "number") {
    const key = e.action === "redacted" || e.action === "blocked" ? e.action : "logged";
    return { [key]: e.count };
  }
  return {};
}

const ACTION_LABELS: Record<string, string> = {
  logged: "Logged",
  redacted: "Redacted",
  blocked: "Blocked",
  too_large: "Too large to check",
};

/** What the MCP proxy did with a message, in plain words; unknown values shown as they are. */
export function mcpActionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

/** Sent by the AI tool to the server, or returned by the server to the tool. */
export function mcpDirectionLabel(direction: string): string {
  if (direction === "to_server") return "sent to the server";
  if (direction === "from_server") return "returned by the server";
  return direction;
}

/** The command that puts every local MCP server of a tool behind DataShield's proxy. */
export function mcpInstallCommand(toolId: string): string {
  return `datashield-agent mcp install --tool ${toolId} --all`;
}

export function pluralize(count: number, one: string, many: string = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

export function deviceExposureHref(orgId: string, deviceId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/devices/${encodeURIComponent(deviceId)}/exposure`;
}
