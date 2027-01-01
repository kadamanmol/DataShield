package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"datashield/agent/internal/discovery"
)

// An AI tool that rewrites its config after `mcp install` (Claude Code does, while it runs)
// drops the wrapper; status and a dry-run scan must say so, and uninstall must forget it.
func TestMCPStatusWarnsWhenAToolUndoesTheInstall(t *testing.T) {
	isolate(t)
	useAgentPath(t)
	home, _ := fakeHome(t)
	cfg := discovery.MCPConfigPath(home, discovery.ToolClaudeDesktop)
	orig, _ := os.ReadFile(cfg)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"mcp", "install", "--tool", "claude-desktop", "--server", "filesystem", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("install: %d %s", code, errOut.String())
	}
	out.Reset()
	if realMain([]string{"mcp", "status", "--home", home}, &out, &errOut); strings.Contains(out.String(), "Warning:") {
		t.Fatalf("warned while still wrapped:\n%s", out.String())
	}

	// The tool writes its old settings back.
	if err := os.WriteFile(cfg, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	want := `Warning: Claude Desktop no longer runs "filesystem" through DataShield`
	out.Reset()
	realMain([]string{"mcp", "status", "--home", home}, &out, &errOut)
	if !strings.Contains(out.String(), want) ||
		!strings.Contains(out.String(), "datashield-agent mcp install --tool claude-desktop --server filesystem") {
		t.Fatalf("status did not warn:\n%s", out.String())
	}
	out.Reset()
	if code := realMain([]string{"scan", "--dry-run", "--home", home}, &out, &errOut); code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("scan did not warn: %d\n%s\n%s", code, out.String(), errOut.String())
	}

	// Installing again clears the warning; uninstalling forgets the server.
	out.Reset()
	realMain([]string{"mcp", "install", "--tool", "claude-desktop", "--server", "filesystem", "--home", home}, &out, &errOut)
	realMain([]string{"mcp", "uninstall", "--tool", "claude-desktop", "--server", "filesystem", "--home", home}, &out, &errOut)
	out.Reset()
	realMain([]string{"mcp", "status", "--home", home}, &out, &errOut)
	if strings.Contains(out.String(), "Warning:") {
		t.Fatalf("warned after uninstall:\n%s", out.String())
	}
}

// Claude Code keeps servers of project folders that were deleted; they can never start, so
// status marks them and install leaves them alone.
func TestMCPSkipsServersOfDeletedProjects(t *testing.T) {
	isolate(t)
	useAgentPath(t)
	home := t.TempDir()
	live := filepath.Join(home, "code", "live")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(home, "code", "gone")
	cj := `{"projects": {
  "` + jsonString(live) + `": {"mcpServers": {"yt": {"command": "node", "args": ["server.js"]}}},
  "` + jsonString(gone) + `": {"mcpServers": {"yt": {"command": "node", "args": ["server.js"]}}}
}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cj), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := realMain([]string{"mcp", "status", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("status: %d %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "(project "+gone+")  project folder deleted") {
		t.Fatalf("deleted project not marked:\n%s", out.String())
	}
	out.Reset()
	if code := realMain([]string{"mcp", "install", "--tool", "claude-code", "--all", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("install: %d %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "its project folder no longer exists") ||
		!strings.Contains(out.String(), "Quit every Claude Code session first") {
		t.Fatalf("install output:\n%s", out.String())
	}
	b, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if strings.Count(string(b), "mcp") < 1 || strings.Count(string(b), `"server.js"`) != 2 {
		t.Fatalf("unexpected config:\n%s", b)
	}
	goneAt := strings.Index(string(b), jsonString(gone))
	if goneAt < 0 {
		t.Fatalf("deleted project missing:\n%s", b)
	}
	if !strings.Contains(string(b[:goneAt]), testAgent) {
		t.Fatalf("live project not wrapped:\n%s", b)
	}
	if strings.Contains(string(b[goneAt:]), testAgent) {
		t.Fatalf("deleted project was wrapped:\n%s", b)
	}
}
