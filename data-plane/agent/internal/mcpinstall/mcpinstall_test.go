package mcpinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/mcpwrap"
)

// agent is an absolute agent path on the host OS: Install refuses a relative one, and
// "/Applications/..." is not absolute on Windows.
var agent = func() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\DataShield\datashield-agent.exe`
	}
	return "/Applications/DataShield.app/Contents/MacOS/datashield-agent"
}()

// homeRE finds @HOME@ placeholders, with the rest of their path, inside the configs' JSON.
var homeRE = regexp.MustCompile(`@HOME@(/[^"]*)?`)

// expandHome turns "@HOME@/code/api" into the real folder, with the host's separators.
func expandHome(s, home string) string {
	if !strings.HasPrefix(s, "@HOME@") {
		return s
	}
	return filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(s, "@HOME@")))
}

// withHome fills in a config's @HOME@ placeholders as a tool would write them: the real path,
// escaped for a JSON string (a Windows path has backslashes).
func withHome(config, home string) string {
	return homeRE.ReplaceAllStringFunc(config, func(m string) string {
		return jsonString(expandHome(m, home))
	})
}

var fixedNow = func() time.Time { return time.Date(2027, 1, 1, 9, 30, 0, 0, time.UTC) }

// Configs as each tool writes them: pretty and compact, odd spacing, escapes, remote servers,
// servers without args, env blocks, Claude Code's project-local servers.
var configs = map[string]string{
	discovery.ToolClaudeDesktop: `{
  "globalShortcut": "Cmd+Shift+Space",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "~/code"
      ],
      "env": { "API_TOKEN": "placeholder-token-value" }
    },
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch"] },
    "caf\u00e9 \"q\"": { "command": "\/usr\/local\/bin\/cafe-server" },
    "--": {"command":"node","args":[ ]},
    "remote": { "url": "https://mcp.example.com/sse?key=placeholder-query" },
    "typed-remote": { "type": "sse" },
    "weird-args": { "command": "node", "args": ["a", 1] },
    "inline": {"command": "npx -y @modelcontextprotocol/server-memory", "args": []}
  }
}
`,
	discovery.ToolCursor: "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\"]},\t\"b\":{\"type\":\"sse\",\"url\":\"https://x.example\"},\"c\":{\"args\":[\"--port\",\"3\"],\"command\":\"python3\"}}}",
	discovery.ToolClaudeCode: `{
  "numStartups": 42,
  "oauthAccount": {"emailAddress": "placeholder@example.com"},
  "mcpServers": {
    "github": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "placeholder-token-value"}
    }
  },
  "projects": {
    "@HOME@/code/api": {
      "allowedTools": [],
      "mcpServers": {
        "sqlite": {"type": "stdio", "command": "uvx", "args": ["mcp-server-sqlite", "--db-path", "/tmp/x.db"], "env": {}}
      },
      "history": [{"display": "mcpServers command args"}]
    },
    "@HOME@/code/web": {"mcpServers": {}}
  }
}
`,
}

func writeConfig(t *testing.T, home, toolID string) string {
	t.Helper()
	path := discovery.MCPConfigPath(home, toolID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Claude Code's projects must exist: servers of deleted project folders are left alone.
	for _, p := range []string{"api", "web"} {
		if err := os.MkdirAll(filepath.Join(home, "code", p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte(withHome(configs[toolID], home)), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func actions(res Result) map[string]string {
	out := map[string]string{}
	for _, c := range res.Changes {
		out[c.Project+"|"+c.Server] = c.Action
	}
	return out
}

func TestInstallUninstallRoundTrip(t *testing.T) {
	wantWrapped := map[string][]string{
		discovery.ToolClaudeDesktop: {"filesystem", "fetch", "café \"q\"", "--", "inline"},
		discovery.ToolCursor:        {"a", "c"},
		discovery.ToolClaudeCode:    {"github", "sqlite"},
	}
	for _, tool := range discovery.ToolIDs() {
		t.Run(tool, func(t *testing.T) {
			home := t.TempDir()
			path := writeConfig(t, home, tool)
			origBytes, _ := os.ReadFile(path)
			orig := string(origBytes)
			res, err := Install(Options{Home: home, ToolID: tool, All: true, AgentPath: agent, Now: fixedNow})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range res.Changes {
				if c.Action == ActionWrapped {
					got = append(got, c.Server)
				}
			}
			if !reflect.DeepEqual(got, wantWrapped[tool]) {
				t.Fatalf("wrapped %v, want %v (changes %+v)", got, wantWrapped[tool], res.Changes)
			}
			// Backup: the original bytes, owner-only.
			if want := path + ".datashield-backup-20270101T093000Z"; res.Backup != want {
				t.Fatalf("backup %q", res.Backup)
			}
			if b, _ := os.ReadFile(res.Backup); string(b) != orig {
				t.Fatal("backup differs from the original")
			}
			if fi, _ := os.Stat(res.Backup); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
				t.Fatalf("backup mode %v", fi.Mode())
			}
			wrapped, _ := os.ReadFile(path)
			if !json.Valid(wrapped) {
				t.Fatalf("not JSON:\n%s", wrapped)
			}
			if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
				t.Fatalf("config mode changed to %v", fi.Mode())
			}
			checkWrappers(t, tool, wrapped, wantWrapped[tool])

			// A second install changes nothing.
			again, err := Install(Options{Home: home, ToolID: tool, All: true, AgentPath: agent, Now: fixedNow})
			if err != nil || again.Backup != "" {
				t.Fatalf("second install: %+v %v", again, err)
			}
			for _, c := range again.Changes {
				if c.Action == ActionWrapped {
					t.Fatalf("wrapped twice: %+v", c)
				}
			}

			un, err := Uninstall(Options{Home: home, ToolID: tool, All: true, Now: func() time.Time { return fixedNow().Add(time.Second) }})
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(strings.Join(mapValues(actions(un)), ","), ActionUnwrapped); n != len(wantWrapped[tool]) {
				t.Fatalf("unwrapped %d: %+v", n, un.Changes)
			}
			back, _ := os.ReadFile(path)
			if string(back) != orig {
				t.Fatalf("not restored byte for byte:\n%s\nwant\n%s", back, orig)
			}
		})
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// checkWrappers reads the wrapped config like the tool would and checks each wrapper.
func checkWrappers(t *testing.T, tool string, raw []byte, names []string) {
	t.Helper()
	var f struct {
		MCPServers map[string]struct {
			Command string `json:"command"`
			Args    []any  `json:"args"`
		} `json:"mcpServers"`
		Projects map[string]struct {
			MCPServers map[string]struct {
				Command string `json:"command"`
				Args    []any  `json:"args"`
			} `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	all := f.MCPServers
	for _, p := range f.Projects {
		for k, v := range p.MCPServers {
			all[k] = v
		}
	}
	for _, n := range names {
		s := all[n]
		var args []string
		for _, a := range s.Args {
			args = append(args, a.(string))
		}
		w, ok := mcpwrap.Parse(s.Command, args)
		if !ok || s.Command != agent || w.ToolID != tool || w.Server != n {
			t.Errorf("%s: %+v", n, s)
		}
	}
}

func TestDiscoverySeesThroughInstalledWrappers(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "code"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, home, discovery.ToolClaudeDesktop)
	before, _ := discovery.Discover(discovery.Env{Home: home})
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolClaudeDesktop, All: true, AgentPath: agent, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	after, _ := discovery.Discover(discovery.Env{Home: home})
	strip := func(r discovery.Report) []discovery.Server {
		var out []discovery.Server
		for _, s := range r.Tools[0].Servers {
			s.Wrapped = false
			out = append(out, s)
		}
		return out
	}
	if !reflect.DeepEqual(strip(before), strip(after)) {
		t.Fatalf("discovery changed:\nbefore %+v\nafter  %+v", strip(before), strip(after))
	}
	wrapped := 0
	for _, s := range after.Tools[0].Servers {
		if s.Wrapped {
			wrapped++
		}
	}
	if wrapped != 5 {
		t.Fatalf("%d wrapped servers", wrapped)
	}
}

func TestUninstallKeepsLaterEdits(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolClaudeDesktop)
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolClaudeDesktop, All: true, AgentPath: agent, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	edited := strings.Replace(string(raw), `"Cmd+Shift+Space"`, `"Cmd+Alt+Space"`, 1)
	edited = strings.Replace(edited, `"~/code"`, `"~/code",
        "~/notes"`, 1)
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall(Options{Home: home, ToolID: discovery.ToolClaudeDesktop, All: true, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	back, _ := os.ReadFile(path)
	want := strings.Replace(configs[discovery.ToolClaudeDesktop], `"Cmd+Shift+Space"`, `"Cmd+Alt+Space"`, 1)
	want = strings.Replace(want, `"~/code"`, `"~/code",
        "~/notes"`, 1)
	if string(back) != want {
		t.Fatalf("got\n%s\nwant\n%s", back, want)
	}
	// Two backups (install, uninstall) in the same second get different names.
	matches, _ := filepath.Glob(path + BackupSuffix + "*")
	if len(matches) != 2 {
		t.Fatalf("backups %v", matches)
	}
}

func TestInstallOneServerAndErrors(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolCursor)
	res, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, Server: "c", AgentPath: agent, Now: fixedNow})
	if err != nil || len(res.Changes) != 1 || res.Changes[0].Action != ActionWrapped {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = Install(Options{Home: home, ToolID: discovery.ToolCursor, Server: "b", AgentPath: agent, Now: fixedNow})
	if err != nil || res.Changes[0].Action != ActionSkipped || !strings.Contains(res.Changes[0].Reason, "remote") {
		t.Fatalf("remote: %+v %v", res, err)
	}
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, Server: "nope", AgentPath: agent}); err == nil {
		t.Fatal("unknown server")
	}
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, AgentPath: agent}); err == nil {
		t.Fatal("neither --server nor --all")
	}
	if _, err := Install(Options{Home: home, ToolID: "vscode", All: true, AgentPath: agent}); err == nil {
		t.Fatal("unknown tool")
	}
	for _, bad := range []string{"datashield-agent", "/tmp/mcpinstall.test"} {
		if _, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, All: true, AgentPath: bad}); err == nil {
			t.Fatalf("agent path %q accepted", bad)
		}
	}
	if _, err := Install(Options{Home: t.TempDir(), ToolID: discovery.ToolCursor, All: true, AgentPath: agent}); err == nil {
		t.Fatal("missing config")
	}
	before, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(`{"mcpServers": {`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, All: true, AgentPath: agent}); err == nil {
		t.Fatal("broken JSON")
	}
	if b, _ := os.ReadFile(path); string(b) != `{"mcpServers": {` {
		t.Fatal("a broken config was changed")
	}
	_ = before
}

func TestStatus(t *testing.T) {
	home := t.TempDir()
	writeConfig(t, home, discovery.ToolCursor)
	writeConfig(t, home, discovery.ToolClaudeCode)
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolClaudeCode, Server: "sqlite", AgentPath: agent, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	st, err := Status(home, discovery.ToolIDs())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range st {
		got = append(got, s.ToolID+"|"+s.Project+"|"+s.Server+"|"+s.State)
	}
	want := []string{
		"cursor||a|not wrapped", "cursor||b|remote (url)", "cursor||c|not wrapped",
		"claude-code||github|not wrapped", "claude-code|" + filepath.Join(home, "code", "api") + "|sqlite|wrapped",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if _, err := Status(home, []string{"nope"}); err == nil {
		t.Fatal("unknown tool")
	}
}

func TestSymlinkedConfigStaysALink(t *testing.T) {
	home := t.TempDir()
	dots := filepath.Join(t.TempDir(), "dotfiles", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(dots), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dots, []byte(configs[discovery.ToolCursor]), 0o600); err != nil {
		t.Fatal(err)
	}
	link := discovery.MCPConfigPath(home, discovery.ToolCursor)
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink(dots, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("creating symlinks needs extra rights on Windows")
		}
		t.Fatal(err)
	}
	if _, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, All: true, AgentPath: agent, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced by a file")
	}
	if b, _ := os.ReadFile(dots); !strings.Contains(string(b), jsonString(agent)) {
		t.Fatal("the linked file was not changed")
	}
}

// jsonString is s as written inside a JSON string, without the quotes.
func jsonString(s string) string {
	q, _ := json.Marshal(s)
	return string(q[1 : len(q)-1])
}
