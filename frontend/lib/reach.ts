// Helpers for the organization-wide pages (Overview, AI access, Findings).

import { ruleName, toolName } from "./exposure";
import { SECRET_FALLBACK_FIX } from "./fixes";
import type { OrgFinding, ReachFile, ReachFolder } from "./types";

/** "~/code/app" for a path in someone's home folder. */
export function shortPath(path: string): string {
  return path.replace(/^(\/Users|\/home)\/[^/]+(?=\/|$)/, "~").replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/, "~");
}

/** A file's path as seen from the folder it is listed under. */
export function pathInFolder(path: string, folder: string): string {
  const separator = folder.startsWith("/") ? "/" : "\\";
  const prefix = folder.endsWith(separator) ? folder : folder + separator;
  return path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

/** Cuts a long name so that its end stays visible when the start is shortened. */
export function splitEnd(text: string, tail: number): [string, string] {
  return text.length <= tail ? [text, ""] : [text.slice(0, -tail), text.slice(-tail)];
}

/** The finding to open the fix for: the risk when there is one, else the worst secret. */
export function fixOfFile(file: ReachFile): { id: string; title: string; rule: string; state: string | null } | null {
  const risk = file.risks[0];
  if (risk) return { id: risk.finding_id, title: risk.title, rule: risk.rule_id, state: risk.remediation_state };
  const secret = file.secrets[0];
  return secret ? { id: secret.finding_id, title: ruleName(secret.rule_id), rule: secret.rule_id, state: null } : null;
}

export function fixOfFolder(folder: ReachFolder) {
  const risk = folder.risks[0];
  return risk ? { id: risk.finding_id, title: risk.title, rule: risk.rule_id, state: risk.remediation_state } : null;
}

/** Secrets are named by what was found; risks and cloud findings by their title. */
export function findingTitle(f: OrgFinding): string {
  return f.source === "device" && !f.rule_id.startsWith("AI-") ? ruleName(f.rule_id) : f.title;
}

export function findingPlace(f: OrgFinding): string {
  if (f.subject.kind === "server" && f.subject.tool_id) {
    return `${f.subject.server ?? "MCP server"} in ${toolName(f.subject.tool_id)}`;
  }
  return shortPath(f.subject.label);
}

export function fixTarget(f: OrgFinding) {
  return {
    findingId: f.id,
    title: findingTitle(f),
    where: f.subject.label,
    fallbackFix: [SECRET_FALLBACK_FIX],
    source: f.source,
  };
}
