package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"datashield/agent/internal/mcpwrap"
)

// A server wrapped by the MCP proxy is reported as the real server behind it, with Wrapped set.
func TestDiscoverSeesThroughWrappedServers(t *testing.T) {
	home := t.TempDir()
	code := filepath.Join(home, "code")
	if err := os.MkdirAll(code, 0o755); err != nil {
		t.Fatal(err)
	}
	agent := "/Applications/DataShield/datashield-agent"
	wrap := func(server, cmd string, args ...string) map[string]any {
		return map[string]any{"command": agent, "args": mcpwrap.Args(mcpwrap.Wrapped{
			ToolID: ToolClaudeDesktop, Server: server, Command: cmd, Args: args})}
	}
	cfg := map[string]any{"mcpServers": map[string]any{
		"fs":        wrap("fs", "npx", "-y", "@modelcontextprotocol/server-filesystem", "~/code"),
		"fetch":     wrap("fetch", "uvx", "mcp-server-fetch"),
		"plain-fs":  map[string]any{"command": "npx", "args": []string{"-y", "@modelcontextprotocol/server-filesystem", code}},
		"broken":    map[string]any{"command": agent, "args": []string{"mcp", "run", "--tool", "x"}},
		"inline":    wrap("inline", "npx -y @modelcontextprotocol/server-filesystem", code),
		"agent-cli": map[string]any{"command": agent, "args": []string{"scan"}},
	}}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(home, claudeDesktopConfig)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Discover(Env{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Server{}
	for _, s := range r.Tools[0].Servers {
		got[s.Name] = s
	}
	fsReach := []Reach{{Path: code, Write: true, How: HowFilesystemArgs}}
	want := map[string]Server{
		"fs":        {Name: "fs", Command: "npx", Reaches: fsReach, Egress: false, Wrapped: true},
		"fetch":     {Name: "fetch", Command: "uvx", Reaches: []Reach{}, Egress: true, Wrapped: true},
		"plain-fs":  {Name: "plain-fs", Command: "npx", Reaches: fsReach, Egress: false},
		"broken":    {Name: "broken", Command: agent, Reaches: []Reach{}, Egress: true},
		"inline":    {Name: "inline", Command: "npx", Reaches: fsReach, Egress: false, Wrapped: true},
		"agent-cli": {Name: "agent-cli", Command: agent, Reaches: []Reach{}, Egress: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	out, _ := r.JSON()
	if n := strings.Count(string(out), `"wrapped":true`); n != 3 {
		t.Errorf("wrapped:true appears %d times in %s", n, out)
	}
	if strings.Contains(string(out), "mcp-server-fetch") || strings.Contains(string(out), `"--server"`) {
		t.Errorf("args leaked into the report: %s", out)
	}
}

func TestDescribeServer(t *testing.T) {
	home := t.TempDir()
	s := DescribeServer(home, "fs", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem", "./data"}, home)
	if s.Egress || len(s.Reaches) != 1 || s.Reaches[0].Path != filepath.Join(home, "data") {
		t.Errorf("filesystem: %+v", s)
	}
	if s := DescribeServer(home, "f", "uvx", []string{"mcp-server-fetch"}, ""); !s.Egress {
		t.Errorf("fetch: %+v", s)
	}
	if s := DescribeServer(home, "e", "", nil, ""); !s.Egress {
		t.Errorf("empty command must count as egress: %+v", s)
	}
}
