import { describe, expect, it } from "vitest";

import {
  aiChecksOffReason,
  aiNoteLabel,
  deviceExposureHref,
  howLabel,
  isNameOnly,
  lineLabel,
  isFileEvidence,
  isFolderEvidence,
  isPersonalDocument,
  isMcpEvidence,
  isWorstCase,
  mcpActionLabel,
  mcpDirectionLabel,
  mcpEvidenceCounts,
  mcpInstallCommand,
  normalizeExposure,
  normalizeRisk,
  ruleName,
  serverLabel,
  severityCounts,
  severityLabel,
  toolName,
  uniqueKeys,
} from "./exposure";
import type { ExposureFinding } from "./types";

describe("personal documents", () => {
  it("marks card and ID rules, and file-name hints as name only", () => {
    expect(isPersonalDocument("card-number")).toBe(true);
    expect(isPersonalDocument("sensitive-file-name")).toBe(true);
    expect(isPersonalDocument("github-token")).toBe(false);
    expect(isNameOnly("sensitive-file-name")).toBe(true);
    expect(isNameOnly("card-number")).toBe(false);
  });

  it("says page, paragraph or row for PDF, Word and Excel files", () => {
    const at = (path: string, line: number | null, rule_id = "card-number") => lineLabel({ path, line, rule_id });
    expect(at("/Users/a/Documents/statement.PDF", 2)).toBe("page 2");
    expect(at("/Users/a/kyc.docx", 3)).toBe("paragraph 3");
    expect(at("/Users/a/cards.xlsx", 5)).toBe("row 5");
    expect(at("/Users/a/.env", 7)).toBe("7");
    expect(at("/Users/a/notes", null)).toBe("—");
    expect(at("/Users/a/Aadhaar.pdf", 1, "sensitive-file-name")).toBe("name only");
  });
});

describe("exposure labels", () => {
  it("names all sixteen scanner rules in plain language", () => {
    const ids = [
      "aws-access-key-id",
      "aws-secret-access-key",
      "github-token",
      "slack-token",
      "stripe-secret-key",
      "openai-api-key",
      "anthropic-api-key",
      "private-key",
      "gcp-service-account-key",
      "generic-secret-assignment",
      "card-number",
      "aadhaar-number",
      "passport-mrz",
      "pan-number",
      "passport-number",
      "sensitive-file-name",
    ];
    const names = ids.map(ruleName);
    expect(names).toEqual([
      "AWS access key ID",
      "AWS secret access key",
      "GitHub token",
      "Slack token",
      "Stripe secret key",
      "OpenAI API key",
      "Anthropic API key",
      "Private key (PEM)",
      "Google Cloud service account key",
      "Password, token or secret in a settings file",
      "Payment card number",
      "Aadhaar number",
      "Passport page (machine-readable lines)",
      "PAN number",
      "Passport number",
      "File named like an ID or card document",
    ]);
  });

  it("shows unknown rule IDs, tools and access kinds as they are", () => {
    expect(ruleName("new-rule")).toBe("new-rule");
    expect(toolName("windsurf")).toBe("windsurf");
    expect(howLabel("something-new")).toBe("something-new");
  });

  it("prefers the tool name the API sent, then the known names", () => {
    expect(toolName("cursor", [{ tool_id: "cursor", name: "Cursor (beta)", servers: [] }])).toBe("Cursor (beta)");
    expect(toolName("claude-code")).toBe("Claude Code");
    expect(serverLabel("(built-in)")).toBe("Built-in agent");
    expect(serverLabel("filesystem")).toBe("filesystem");
  });

  it("only calls an open high finding with an egress path the worst case", () => {
    const base: ExposureFinding = {
      id: "f",
      rule_id: "github-token",
      severity: "high",
      path: "/p",
      line: 1,
      folder_path: "/",
      status: "open",
      first_seen_at: "2026-12-29T09:00:00+00:00",
      last_seen_at: "2026-12-29T09:00:00+00:00",
      reachable_by: [{ tool_id: "cursor", server: "web", write: false, egress: true }],
    };
    expect(isWorstCase(base)).toBe(true);
    expect(isWorstCase({ ...base, severity: "medium" })).toBe(false);
    expect(isWorstCase({ ...base, status: "resolved" })).toBe(false);
    expect(isWorstCase({ ...base, reachable_by: [{ ...base.reachable_by[0], egress: false }] })).toBe(false);
    // A local server whose tool can send data out through another server is still the worst case.
    expect(
      isWorstCase({ ...base, reachable_by: [{ ...base.reachable_by[0], egress: false, tool_egress: true }] }),
    ).toBe(true);
  });

  it("builds encoded device exposure links", () => {
    expect(deviceExposureHref("o 1", "d/2")).toBe("/orgs/o%201/devices/d%2F2/exposure");
  });

  it("labels the on-device AI's notes and its status", () => {
    expect(aiNoteLabel("ai-label")).toBe("Found by AI");
    expect(aiNoteLabel("likely-example")).toBe("AI: likely an example");
    expect(aiNoteLabel(null)).toBeNull();
    expect(aiNoteLabel("something-new")).toBeNull();
    expect(aiChecksOffReason("on")).toBeNull();
    expect(aiChecksOffReason(null)).toBeNull();
    expect(aiChecksOffReason(undefined)).toBeNull();
    expect(aiChecksOffReason("off-settings")).toContain('"ai": false');
    expect(aiChecksOffReason("off-something-new")).toContain("rules alone");
    expect(ruleName("confidential-hr")).toBe("HR document");
  });

  it("says a finding in a photo is in the photo", () => {
    expect(lineLabel({ rule_id: "card-number", path: "/Users/a/Desktop/IMG_2041.HEIC", line: 1 })).toBe("photo");
    expect(lineLabel({ rule_id: "aadhaar-number", path: "/Users/a/scan.pdf", line: 1 })).toBe("page 1");
  });
});

describe("MCP proxy labels (wave 2)", () => {
  it("builds the install command and names actions and directions", () => {
    expect(mcpInstallCommand("claude-desktop")).toBe("datashield-agent mcp install --tool claude-desktop --all");
    expect(mcpActionLabel("redacted")).toBe("Redacted");
    expect(mcpActionLabel("too_large")).toBe("Too large to check");
    expect(mcpActionLabel("other")).toBe("other");
    expect(mcpDirectionLabel("to_server")).toBe("sent to the server");
    expect(mcpDirectionLabel("from_server")).toBe("returned by the server");
  });

  it("tells MCP evidence from file and folder evidence and reads its counts", () => {
    expect(isMcpEvidence({ secrets: [], reachable_by: [] })).toBe(false);
    expect(
      isMcpEvidence({ tool_id: "c", server: "s", folder_path: "/x", write: false, egress: false, how: "", open_secrets: 0 }),
    ).toBe(false);
    expect(isMcpEvidence({ secret_rule_id: "github-token", by_action: { logged: 2 } })).toBe(true);
    expect(isMcpEvidence(null)).toBe(false);
    expect(mcpEvidenceCounts({ by_action: { logged: 2, redacted: 1 } })).toEqual({ logged: 2, redacted: 1 });
    expect(mcpEvidenceCounts({ events: 3, action: "blocked" })).toEqual({ blocked: 3 });
    expect(mcpEvidenceCounts({ events: 3 })).toEqual({ logged: 3 });
    expect(mcpEvidenceCounts({})).toEqual({});
  });
});

describe("defensive helpers (retest)", () => {
  it("uniqueKeys keeps first ids and never repeats, even against ids that look like suffixes", () => {
    const keys = uniqueKeys(["a", "a", "a#2", "b", "a"], (x) => x);
    expect(keys[0]).toBe("a");
    expect(new Set(keys).size).toBe(5);
  });

  it("severityLabel and ruleName never return an empty label", () => {
    expect(severityLabel("")).toBe("Unknown");
    expect(severityLabel(undefined as never)).toBe("Unknown");
    expect(severityLabel("critical")).toBe("critical");
    expect(ruleName("")).toBe("Unknown secret type");
    expect(ruleName(undefined as never)).toBe("Unknown secret type");
  });

  it("severityCounts fills missing keys and rejects non-objects", () => {
    expect(severityCounts({ high: 2 })).toEqual({ high: 2, medium: 0, low: 0 });
    expect(severityCounts({ high: "2", low: Number.NaN })).toEqual({ high: 0, medium: 0, low: 0 });
    expect(severityCounts(null)).toBeNull();
  });

  it("normalizeRisk turns junk into a renderable risk", () => {
    const r = normalizeRisk(null, 3);
    expect(r.id).toBe("risk-3");
    expect(r.subject).toEqual({ kind: "file", path: "", tool_id: null, server: null });
    expect(r.evidence).toBeNull();
    const f = normalizeRisk({ id: 1, evidence: { folder_path: "/Users/x" } }, 0);
    expect(f.subject.kind).toBe("folder");
    expect(f.subject.path).toBe("/Users/x");
    expect(isFolderEvidence(f.evidence)).toBe(true);
    const e = normalizeRisk({ evidence: { secrets: [null, { rule_id: "x", line: "3" }] } }, 0);
    expect(isFileEvidence(e.evidence) && e.evidence).toEqual({
      secrets: [{ rule_id: "x", line: null, severity: "" }],
      reachable_by: [],
    });
  });

  it("normalizeExposure keeps risks undefined for an older backend and rejects an answer without a device", () => {
    const base = { device: { id: "d" }, summary: {}, tools: [], findings: [] } as never;
    expect(normalizeExposure(base).risks).toBeUndefined();
    expect(normalizeExposure({ ...(base as object), risks: null } as never).risks).toBeUndefined();
    expect(normalizeExposure({ ...(base as object), risks: [] } as never).risks).toEqual([]);
    expect(() => normalizeExposure({} as never)).toThrow();
  });
});
