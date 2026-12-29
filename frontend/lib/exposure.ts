// Plain-language labels for the exposure ("What your AI can reach") pages.

import type {
  DeviceExposure,
  ExposureAccess,
  ExposureFinding,
  ExposureRisk,
  ExposureTool,
  FileRiskEvidence,
  FolderRiskEvidence,
  RiskSecret,
  RiskSubject,
  Severity,
  SeverityCounts,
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
};

/** A readable name for a scanner rule; unknown IDs are shown as they are. */
export function ruleName(ruleId: string): string {
  if (typeof ruleId !== "string" || ruleId === "") return "Unknown secret type";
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

/** Known severities in words; another value as it is; a missing or empty one as "Unknown". */
export function severityLabel(severity: string): string {
  if (typeof severity !== "string" || severity.trim() === "") return "Unknown";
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

export function isFileEvidence(e: ExposureRisk["evidence"] | null | undefined): e is FileRiskEvidence {
  return isObject(e) && (Array.isArray(e.secrets) || Array.isArray(e.reachable_by));
}

export function isFolderEvidence(e: ExposureRisk["evidence"] | null | undefined): e is FolderRiskEvidence {
  return isObject(e) && typeof e.folder_path === "string";
}

// ------------------------------------------------ defensive reading of the API's answer
// The page must not crash or mislead on a partial or malformed answer (an older or newer backend,
// a proxy rewriting the body). These fill what is missing with safe, visible defaults.

type Loose = Record<string, unknown>;

function isObject(v: unknown): v is Loose {
  return typeof v === "object" && v !== null;
}

function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

const ZERO_COUNTS: SeverityCounts = { high: 0, medium: 0, low: 0 };

/** Severity counts with every key a number (a missing key counts 0); null when there are none. */
export function severityCounts(v: unknown): SeverityCounts | null {
  if (!isObject(v)) return null;
  const n = (x: unknown) => (typeof x === "number" && Number.isFinite(x) ? x : 0);
  return { high: n(v.high), medium: n(v.medium), low: n(v.low) };
}

function normalizeAccess(v: unknown): ExposureAccess | null {
  if (!isObject(v)) return null;
  return {
    tool_id: str(v.tool_id, "unknown"),
    server: str(v.server, "unknown"),
    write: v.write === true,
    egress: v.egress === true,
    tool_egress: v.tool_egress === true,
  };
}

function normalizeAccessList(v: unknown): ExposureAccess[] {
  return arr(v)
    .map(normalizeAccess)
    .filter((a): a is ExposureAccess => a !== null);
}

function normalizeSecret(v: unknown): RiskSecret | null {
  if (!isObject(v)) return null;
  return {
    rule_id: str(v.rule_id),
    line: typeof v.line === "number" && Number.isFinite(v.line) ? v.line : null,
    severity: str(v.severity),
  };
}

/** One risk with every field the page reads present and of the right type. */
export function normalizeRisk(v: unknown, index: number): ExposureRisk {
  const r = isObject(v) ? v : {};
  const rawEvidence = r.evidence;
  const rawSubject = isObject(r.subject) ? r.subject : {};

  let evidence: ExposureRisk["evidence"] | null = null;
  if (isFileEvidence(rawEvidence as ExposureRisk["evidence"])) {
    const e = rawEvidence as Loose;
    evidence = {
      secrets: arr(e.secrets)
        .map(normalizeSecret)
        .filter((s): s is RiskSecret => s !== null),
      reachable_by: normalizeAccessList(e.reachable_by),
    };
  } else if (isFolderEvidence(rawEvidence as ExposureRisk["evidence"])) {
    const e = rawEvidence as Loose;
    evidence = {
      tool_id: str(e.tool_id),
      server: str(e.server),
      folder_path: str(e.folder_path),
      write: e.write === true,
      egress: e.egress === true,
      how: str(e.how),
      open_secrets: typeof e.open_secrets === "number" ? e.open_secrets : 0,
    };
  }

  const kind: RiskSubject["kind"] =
    rawSubject.kind === "file" || rawSubject.kind === "folder"
      ? rawSubject.kind
      : isFolderEvidence(evidence)
        ? "folder"
        : "file";
  const subject: RiskSubject = {
    kind,
    path: str(rawSubject.path, isFolderEvidence(evidence) ? evidence.folder_path : ""),
    tool_id: typeof rawSubject.tool_id === "string" ? rawSubject.tool_id : null,
    server: typeof rawSubject.server === "string" ? rawSubject.server : null,
  };
  const ruleId = str(r.rule_id);
  return {
    id: typeof r.id === "string" || typeof r.id === "number" ? String(r.id) : `risk-${index}`,
    rule_id: ruleId,
    title: str(r.title) || ruleId || "Risk",
    severity: str(r.severity),
    status: str(r.status),
    fix: str(r.fix),
    first_seen_at: str(r.first_seen_at),
    last_seen_at: str(r.last_seen_at),
    subject,
    // null when the API sent no usable evidence: the page then says "No details."
    evidence: evidence as ExposureRisk["evidence"],
  };
}

/**
 * The device exposure answer, safe to render. `risks` stays undefined when the backend predates
 * the AI rules (absent or null), so the page falls back to working out the worst case itself.
 */
export function normalizeExposure(raw: DeviceExposure): DeviceExposure {
  const d = isObject(raw) ? (raw as unknown as Loose) : {};
  // Without the device the answer is unusable: the page shows its error with "Try again".
  if (!isObject(d.device) || typeof d.device.id !== "string") throw new Error("malformed exposure answer");
  const summary = isObject(d.summary) ? d.summary : {};
  const openRisks = summary.open_risks;
  const findings = arr(d.findings)
    .filter(isObject)
    .map((f) => ({ ...(f as unknown as ExposureFinding), reachable_by: normalizeAccessList(f.reachable_by) }));
  return {
    ...(raw as DeviceExposure),
    summary: {
      ...(summary as unknown as DeviceExposure["summary"]),
      by_severity: severityCounts(summary.by_severity) ?? ZERO_COUNTS,
      open_risks: typeof openRisks === "number" ? openRisks : undefined,
      risks_by_severity: severityCounts(summary.risks_by_severity) ?? undefined,
    },
    tools: arr(d.tools)
      .filter(isObject)
      .map((t) => ({
        ...(t as unknown as ExposureTool),
        tool_id: str(t.tool_id, "unknown"),
        name: str(t.name) || str(t.tool_id, "Unknown tool"),
        servers: arr(t.servers)
          .filter(isObject)
          .map((sv) => ({
            ...(sv as unknown as ExposureTool["servers"][number]),
            name: str(sv.name, "unknown"),
            egress: sv.egress === true,
            reaches: arr(sv.reaches).filter(isObject) as unknown as ExposureTool["servers"][number]["reaches"],
          })),
      })),
    findings,
    risks: Array.isArray(d.risks) ? d.risks.map(normalizeRisk) : undefined,
  };
}

/**
 * React keys for a list that may repeat an id: the id itself the first time, then "id#2", "id#3".
 * Keeps keys stable when the list is the same, without React's duplicate-key warnings.
 */
export function uniqueKeys<T>(items: readonly T[], key: (item: T) => string): string[] {
  const used = new Set<string>();
  return items.map((item) => {
    const base = key(item);
    let k = base;
    for (let n = 2; used.has(k); n++) k = `${base}#${n}`;
    used.add(k);
    return k;
  });
}

export function pluralize(count: number, one: string, many: string = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

export function deviceExposureHref(orgId: string, deviceId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/devices/${encodeURIComponent(deviceId)}/exposure`;
}
