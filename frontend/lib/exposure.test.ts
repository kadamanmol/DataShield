import { describe, expect, it } from "vitest";

import { deviceExposureHref, howLabel, isWorstCase, ruleName, serverLabel, toolName } from "./exposure";
import type { ExposureFinding } from "./types";

describe("exposure labels", () => {
  it("names all ten scanner rules in plain language", () => {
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
});
