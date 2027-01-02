import { describe, expect, it } from "vitest";

import { findingPlace, findingTitle, fixOfFile, pathInFolder, shortPath, splitEnd } from "./reach";
import type { OrgFinding, ReachFile } from "./types";

describe("paths", () => {
  it("shortens home folders on every system, and nothing else", () => {
    expect(shortPath("/Users/maya/code")).toBe("~/code");
    expect(shortPath("/home/ravi")).toBe("~");
    expect(shortPath("C:\\Users\\lena\\docs")).toBe("~\\docs");
    expect(shortPath("/Users")).toBe("/Users");
    expect(shortPath("/srv/Users/maya")).toBe("/srv/Users/maya");
    expect(shortPath("arn:aws:s3:::bucket")).toBe("arn:aws:s3:::bucket");
  });

  it("shows a file from its folder, but never cuts a lookalike folder", () => {
    expect(pathInFolder("/a/b/c.env", "/a/b")).toBe("c.env");
    expect(pathInFolder("/a/b.env", "/")).toBe("a/b.env");
    expect(pathInFolder("C:\\w\\x.env", "C:\\w")).toBe("x.env");
    expect(pathInFolder("/a/bc/d.env", "/a/b")).toBe("/a/bc/d.env");
  });

  it("splits only names longer than the tail", () => {
    expect(splitEnd("abc", 5)).toEqual(["abc", ""]);
    expect(splitEnd("abcdefgh", 3)).toEqual(["abcde", "fgh"]);
  });
});

describe("findings", () => {
  const file: ReachFile = { asset_id: "f", path: "/x", severity: "high", secrets: [], risks: [] };

  it("fixes the risk of a file first, then its secret, else nothing", () => {
    const secret = { finding_id: "s", rule_id: "github-token", severity: "high" as const, line: 1, ai_note: null };
    const risk = { finding_id: "r", rule_id: "AI-004", title: "T", severity: "high" as const, remediation_state: null };
    expect(fixOfFile(file)).toBeNull();
    expect(fixOfFile({ ...file, secrets: [secret] })?.id).toBe("s");
    expect(fixOfFile({ ...file, secrets: [secret], risks: [risk] })?.id).toBe("r");
  });

  it("names secrets by what was found and server risks by the server", () => {
    const f = {
      rule_id: "github-token", source: "device", title: "raw",
      subject: { kind: "server", label: "cursor/fetch", path: null, tool_id: "cursor", server: "fetch" },
    } as OrgFinding;
    expect(findingTitle(f)).toBe("GitHub token");
    expect(findingTitle({ ...f, rule_id: "AI-005" })).toBe("raw");
    expect(findingPlace(f)).toBe("fetch in Cursor");
  });
});
