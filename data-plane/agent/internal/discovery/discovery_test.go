package discovery

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// placeholders are the stand-in secrets in the test configs (env values, headers, URL paths and
// queries, unknown args, account details). None may ever appear in a report.
var placeholders = []string{
	"xxx-placeholder-desktop", "placeholder-token-value", "secret-path", "placeholder-query",
	"placeholder-header", "placeholder-arg-secret", "placeholder-inline-env", "placeholder@example.com",
	"placeholder-mcpjson-header", "placeholder-malformed", "API_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN",
}

// fakeHome copies testdata/discovery/<name>/home into a temporary folder, replacing @HOME@ in
// every file with that folder's path, and returns the path.
func fakeHome(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", "discovery", name, "home")
	dst := filepath.Join(t.TempDir(), "home")
	err := filepath.WalkDir(src, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, rel)
		if e.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(out, bytes.ReplaceAll(b, []byte("@HOME@"), []byte(dst)), 0o600)
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
	return dst
}

func TestDiscover(t *testing.T) {
	type want struct {
		tools        []Tool
		warnContains []string
		warnLacks    []string
		noWarnings   bool
	}
	cases := []struct {
		name        string
		projectDirs func(home string) []string
		want        func(home string) want
	}{
		{
			name: "full",
			projectDirs: func(h string) []string {
				// ~ and $HOME are expanded; webapp is also listed by Claude Code (deduped).
				return []string{"~/code/api", "$HOME/code/other", filepath.Join(h, "code", "webapp")}
			},
			want: func(h string) want {
				j := func(p ...string) string { return filepath.Join(append([]string{h}, p...)...) }
				return want{
					tools: []Tool{
						{
							ID: ToolClaudeCode, Name: "Claude Code", ConfigPath: j(".claude.json"),
							Servers: []Server{
								{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
									{Path: j("code", "lib"), Write: true, How: HowClaudeCodeAddDir},
									{Path: j("code", "webapp"), Write: true, How: HowClaudeCodeProj},
									{Path: j("shared"), Write: true, How: HowClaudeCodeAddDir},
								}},
								{Name: "fs-root", Command: "npx", Egress: false, Reaches: []Reach{
									{Path: "/", Write: true, How: HowFilesystemArgs},
								}},
								{Name: "git", Command: "uvx", Egress: false, Reaches: []Reach{
									{Path: j("code", "webapp"), Write: true, How: HowGitRepository},
								}},
								{Name: "remote-http", Command: "https://api.example.com", Egress: true, Reaches: []Reach{}},
							},
						},
						{
							ID: ToolClaudeDesktop, Name: "Claude Desktop",
							ConfigPath: j("Library", "Application Support", "Claude", "claude_desktop_config.json"),
							Servers: []Server{
								{Name: "custom", Command: "node", Egress: true, Reaches: []Reach{
									{Path: j("notes"), Write: true, How: HowPathArg},
								}},
								{Name: "docker-fs", Command: "docker", Egress: false, Reaches: []Reach{
									{Path: j("Music"), Write: true, How: HowDockerMount},
									{Path: j("Pictures"), Write: false, How: HowDockerMount},
								}},
								{Name: "everything", Command: "npx", Egress: true, Reaches: []Reach{}},
								{Name: "fetch", Command: "uvx", Egress: true, Reaches: []Reach{}},
								{Name: "filesystem", Command: "npx", Egress: false, Reaches: []Reach{
									{Path: j("Desktop"), Write: true, How: HowFilesystemArgs},
									{Path: j("Documents"), Write: true, How: HowFilesystemArgs},
									{Path: j("Downloads"), Write: true, How: HowFilesystemArgs},
								}},
								{Name: "github", Command: "npx", Egress: true, Reaches: []Reach{}},
								{Name: "memory", Command: "npx", Egress: false, Reaches: []Reach{}},
								{Name: "remote-notes", Command: "https://mcp.example.com", Egress: true, Reaches: []Reach{}},
								{Name: "sqlite", Command: "uvx", Egress: false, Reaches: []Reach{}},
							},
						},
						{
							ID: ToolCursor, Name: "Cursor", ConfigPath: j(".cursor", "mcp.json"),
							Servers: []Server{
								{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
									{Path: j("code", "api"), Write: true, How: HowCursorWorkspace},
									{Path: j("code", "webapp"), Write: true, How: HowCursorWorkspace},
								}},
								{Name: "browser", Command: "npx", Egress: true, Reaches: []Reach{}},
								{Name: "fs-home", Command: "npx", Egress: false, Reaches: []Reach{
									{Path: h, Write: true, How: HowFilesystemArgs},
								}},
								{Name: "proj-fs", Command: "npx", Egress: false, Reaches: []Reach{
									{Path: j("code", "webapp", "docs"), Write: true, How: HowFilesystemArgs},
								}},
							},
						},
					},
					warnContains: []string{
						// code/service is in ~/.claude.json but the folder was deleted: left out.
						`/code/service" no longer exists, its MCP servers and folder left out`,
						`cursor server "fs-home" can reach the whole home folder`,
						`claude-code server "fs-root" can reach the whole disk`,
						`MCP server "proj-fs": allowed directory "./relative" skipped: relative path`,
						`additional directory "../outside" skipped: relative path`,
						`MCP server "broken" is not a valid entry, skipped`,
						`MCP server "nocmd" has neither a command nor a url, skipped`,
					},
				}
			},
		},
		{
			name: "malformed",
			want: func(h string) want {
				return want{
					tools: []Tool{
						{ID: ToolClaudeCode, Name: "Claude Code", ConfigPath: filepath.Join(h, ".claude.json"), Servers: []Server{
							{Name: "clock", Command: "uvx", Egress: false, Reaches: []Reach{}},
						}},
						{ID: ToolClaudeDesktop, Name: "Claude Desktop", ConfigPath: filepath.Join(h, "Library", "Application Support", "Claude", "claude_desktop_config.json"), Servers: []Server{}},
						{ID: ToolCursor, Name: "Cursor", ConfigPath: filepath.Join(h, ".cursor", "mcp.json"), Servers: []Server{}},
					},
					warnContains: []string{
						"claude_desktop_config.json: not valid JSON",
						".cursor/mcp.json: mcpServers is not an object",
						".claude.json: projects is not an object",
						"settings.json: permissions.additionalDirectories is not a list of strings",
					},
				}
			},
		},
		{
			name: "empty",
			want: func(string) want { return want{tools: []Tool{}, noWarnings: true} },
		},
		{
			name:        "cursor-only",
			projectDirs: func(string) []string { return []string{"~/proj", "~/does-not-exist"} },
			want: func(h string) want {
				return want{
					tools: []Tool{{ID: ToolCursor, Name: "Cursor", ConfigPath: filepath.Join(h, ".cursor"), Servers: []Server{
						{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
							{Path: filepath.Join(h, "proj"), Write: true, How: HowCursorWorkspace},
						}},
					}}},
					noWarnings: true,
				}
			},
		},
		{
			// Folders known only from Cursor's workspaceStorage: a percent-encoded folder URI, a
			// .code-workspace file (JSON with comments) with two existing folders, a remote URI, a
			// malformed workspace.json, a folder and a workspace file that no longer exist, an
			// empty window and a folder value of the wrong type.
			name: "cursor-workspaces",
			want: func(h string) want {
				j := func(p ...string) string { return filepath.Join(append([]string{h}, p...)...) }
				return want{
					tools: []Tool{{ID: ToolCursor, Name: "Cursor", ConfigPath: j("My Projects", "site", ".cursor", "mcp.json"), Servers: []Server{
						{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
							{Path: j("My Projects", "site"), Write: true, How: HowCursorWorkspace},
							{Path: j("shared lib"), Write: true, How: HowCursorWorkspace},
							{Path: j("team", "frontend"), Write: true, How: HowCursorWorkspace},
						}},
						{Name: "site-docs", Command: "npx", Egress: false, Reaches: []Reach{
							{Path: j("My Projects", "site", "docs"), Write: true, How: HowFilesystemArgs},
						}},
					}}},
					warnContains: []string{
						filepath.Join("d4", "workspace.json") + ": not valid JSON",
						filepath.Join("h8", "workspace.json") + ": folder is not a URI string, skipped",
					},
					// Remote URIs, missing folders and missing workspace files are skipped quietly.
					warnLacks: []string{"c3", "e5", "f6", "g7", "team", "gone", "missing-dir", "vscode"},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := fakeHome(t, tc.name)
			env := Env{Home: home, os: unixOS(t, "darwin")} // these homes are laid out as on a Mac
			if tc.projectDirs != nil {
				env.ProjectDirs = tc.projectDirs(home)
			}
			r, err := Discover(env)
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			w := tc.want(home)
			if !reflect.DeepEqual(r.Tools, w.tools) {
				got, _ := json.MarshalIndent(r.Tools, "", "  ")
				exp, _ := json.MarshalIndent(w.tools, "", "  ")
				t.Errorf("tools differ\n got: %s\nwant: %s", got, exp)
			}
			all := strings.Join(r.Warnings, "\n")
			for _, s := range w.warnContains {
				if !strings.Contains(all, s) {
					t.Errorf("no warning containing %q in:\n%s", s, all)
				}
			}
			for _, s := range w.warnLacks {
				if strings.Contains(all, s) {
					t.Errorf("unexpected warning containing %q in:\n%s", s, all)
				}
			}
			if w.noWarnings && len(r.Warnings) > 0 {
				t.Errorf("unexpected warnings: %q", r.Warnings)
			}

			js, err := r.JSON()
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}
			t.Logf("report: %s", js)
			for _, p := range placeholders {
				if bytes.Contains(js, []byte(p)) {
					t.Errorf("report JSON contains placeholder secret %q", p)
				}
			}

			// Same input, same bytes.
			r2, err := Discover(env)
			if err != nil {
				t.Fatal(err)
			}
			js2, _ := r2.JSON()
			if !bytes.Equal(js, js2) {
				t.Errorf("JSON not deterministic:\n%s\n%s", js, js2)
			}
		})
	}
}

func TestDiscoverNeedsHome(t *testing.T) {
	if _, err := Discover(Env{}); err == nil {
		t.Fatal("want an error without a home folder")
	}
}

// jsonPath is a slash path with the host's separators (reach paths are cleaned for the host
// OS), as a JSON string.
func jsonPath(p string) string {
	b, _ := json.Marshal(filepath.FromSlash(p))
	return string(b)
}

func TestJSONShapeAndOrder(t *testing.T) {
	r := Report{Tools: []Tool{
		{ID: "cursor", Name: "Cursor", ConfigPath: "/h/.cursor/mcp.json", Servers: []Server{
			{Name: "z", Command: "npx", Egress: true},
			{Name: "a", Command: "npx", Reaches: []Reach{
				{Path: filepath.FromSlash("/h/b/"), Write: false, How: HowFilesystemArgs},
				{Path: filepath.FromSlash("/h/a"), Write: true, How: HowFilesystemArgs},
				{Path: filepath.FromSlash("/h/b"), Write: true, How: HowFilesystemArgs},
			}},
			{Name: "z", Command: "npx", Egress: true}, // exact duplicate, dropped
		}},
		{ID: "claude-code", Name: "Claude Code", ConfigPath: "/h/.claude.json"},
	}, Warnings: []string{"b", "a", "b"}}

	js, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"tools":[` +
		`{"id":"claude-code","name":"Claude Code","config_path":"/h/.claude.json","servers":[]},` +
		`{"id":"cursor","name":"Cursor","config_path":"/h/.cursor/mcp.json","servers":[` +
		`{"name":"a","command":"npx","reaches":[{"path":` + jsonPath("/h/a") + `,"write":true,"how":"mcp-filesystem-args"},{"path":` + jsonPath("/h/b") + `,"write":true,"how":"mcp-filesystem-args"}],"egress":false},` +
		`{"name":"z","command":"npx","reaches":[],"egress":true}]}],` +
		`"warnings":["a","b"]}`
	if string(js) != want {
		t.Errorf("JSON\n got: %s\nwant: %s", js, want)
	}
	// The original report is not changed by JSON().
	if r.Tools[0].ID != "cursor" || len(r.Tools[0].Servers) != 3 {
		t.Error("JSON() changed its receiver")
	}

	empty, _ := Report{}.JSON()
	if string(empty) != `{"tools":[]}` {
		t.Errorf("empty report JSON = %s", empty)
	}
}

func TestExpand(t *testing.T) {
	unixOS(t, "darwin")
	d := &discoverer{home: "/Users/u"}
	cases := []struct {
		in, want string
		pc       pathCtx
		bad      bool
	}{
		{in: "~", want: "/Users/u"},
		{in: "~/Docs/", want: "/Users/u/Docs"},
		{in: "$HOME/a/../b", want: "/Users/u/b"},
		{in: "${HOME}/x", want: "/Users/u/x"},
		{in: "${HOME:-/tmp}/x", want: "/Users/u/x"},
		{in: "${userHome}", want: "/Users/u"},
		{in: "${workspaceFolder}/docs", pc: pathCtx{workspace: "/w"}, want: "/w/docs"},
		{in: "${workspaceFolder}", bad: true},
		{in: "/abs//path/", want: "/abs/path"},
		{in: "rel", pc: pathCtx{cwd: "/c"}, want: "/c/rel"},
		{in: "rel", bad: true},
		{in: "$PROJECT_ROOT/x", bad: true},
		{in: "${env:DATA}/x", bad: true},
		{in: "~other/x", bad: true},
		{in: "  ", bad: true},
	}
	for _, c := range cases {
		got, err := d.expand(c.in, c.pc)
		if c.bad {
			if err == nil {
				t.Errorf("expand(%q) = %q, want an error", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("expand(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestEgressAndKinds(t *testing.T) {
	unixOS(t, "darwin")
	d := &discoverer{home: "/Users/u"}
	src := serverSource{file: "cfg"}
	cases := []struct {
		name   string
		rs     rawServer
		egress bool
	}{
		{"filesystem", rawServer{Command: "npx", Args: json.RawMessage(`["-y","@modelcontextprotocol/server-filesystem@1.0.0","/x"]`)}, false},
		{"filesystem via --package", rawServer{Command: "npx", Args: json.RawMessage(`["--package=@modelcontextprotocol/server-filesystem","mcp-server-filesystem","/x"]`)}, false},
		{"filesystem binary", rawServer{Command: "/usr/local/bin/mcp-server-filesystem", Args: json.RawMessage(`["/x"]`)}, false},
		{"sqlite", rawServer{Command: "uvx", Args: json.RawMessage(`["mcp-server-sqlite==0.6.2"]`)}, false},
		{"memory", rawServer{Command: "npx", Args: json.RawMessage(`["@modelcontextprotocol/server-memory"]`)}, false},
		{"fetch", rawServer{Command: "uvx", Args: json.RawMessage(`["mcp-server-fetch"]`)}, true},
		{"puppeteer", rawServer{Command: "npx", Args: json.RawMessage(`["-y","@modelcontextprotocol/server-puppeteer"]`)}, true},
		{"slack", rawServer{Command: "npx", Args: json.RawMessage(`["-y","@modelcontextprotocol/server-slack"]`)}, true},
		{"unknown", rawServer{Command: "python", Args: json.RawMessage(`["server.py"]`)}, true},
		{"mcp-remote", rawServer{Command: "npx", Args: json.RawMessage(`["mcp-remote","https://x.example/sse"]`)}, true},
		{"sse type, url", rawServer{Type: "sse", URL: "https://x.example/sse"}, true},
		{"serverUrl", rawServer{ServerURL: "https://x.example/mcp"}, true},
		{"http type, no url", rawServer{Type: "http"}, true},
		{"docker unknown image", rawServer{Command: "docker", Args: json.RawMessage(`["run","-i","ghcr.io/x/y"]`)}, true},
		{"docker known image", rawServer{Command: "docker", Args: json.RawMessage(`["run","-i","--rm","mcp/sqlite:latest"]`)}, false},
		{"docker no network", rawServer{Command: "docker", Args: json.RawMessage(`["run","--network=none","ghcr.io/x/y"]`)}, false},
		{"filesystem name, fetch package", rawServer{Command: "uvx", Args: json.RawMessage(`["mcp-server-fetch"]`)}, true},
		{"non-string args", rawServer{Command: "npx", Args: json.RawMessage(`[1, true, "@modelcontextprotocol/server-memory"]`)}, false},
	}
	for _, c := range cases {
		s, ok := d.buildServer(c.name, c.rs, src)
		if !ok {
			t.Errorf("%s: skipped", c.name)
			continue
		}
		if s.Egress != c.egress {
			t.Errorf("%s: egress = %v, want %v", c.name, s.Egress, c.egress)
		}
	}
}

func TestRemoteCommandHidesPathAndQuery(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pw@mcp.example.com:8443/t0ken/sse?key=v": "https://mcp.example.com:8443",
		"HTTPS://Mcp.Example.com/mcp":                          "https://mcp.example.com",
		"not a url":                                            "remote",
	} {
		if got := remoteCommand(in); got != want {
			t.Errorf("remoteCommand(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{
		"@modelcontextprotocol/server-filesystem@2025.1.0": "@modelcontextprotocol/server-filesystem",
		"@modelcontextprotocol/server-filesystem":          "@modelcontextprotocol/server-filesystem",
		"mcp-server-git@latest":                            "mcp-server-git",
		"mcp-server-sqlite==0.6.2":                         "mcp-server-sqlite",
		"docker.io/mcp/filesystem:latest":                  "mcp/filesystem",
		"MCP/Git":                                          "mcp/git",
	} {
		if got := normalizeName(in); got != want {
			t.Errorf("normalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCommandNeverHoldsInlineEnvOrArgs(t *testing.T) {
	unixOS(t, "darwin")
	if got := commandFields("FOO=placeholder BAR=x npx -y pkg --token placeholder"); !reflect.DeepEqual(got, []string{"npx", "-y", "pkg", "--token", "placeholder"}) {
		t.Errorf("commandFields = %q", got)
	}
	d := &discoverer{home: "/Users/u"}
	s, ok := d.buildServer("x", rawServer{Command: "SECRET=placeholder npx --token placeholder"}, serverSource{file: "cfg"})
	if !ok || s.Command != "npx" {
		t.Errorf("Command = %q, want npx", s.Command)
	}
}

func TestIsBroadReach(t *testing.T) {
	unixOS(t, "darwin")
	for _, c := range []struct {
		p    string
		want bool
	}{{"/", true}, {"/Users/u", true}, {"/Users/u/", true}, {"/Users/u/x", false}, {"/Users", false}} {
		if got := IsBroadReach(c.p, "/Users/u"); got != c.want {
			t.Errorf("IsBroadReach(%q) = %v", c.p, got)
		}
	}
}
