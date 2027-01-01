package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"datashield/agent/internal/discovery"
)

// fixHome makes a home with code/app, code/api and notes, and writes one tool's config.
func fixHome(t *testing.T, tool, config string) (home, cfg string) {
	t.Helper()
	home = t.TempDir()
	for _, d := range []string{"code/app", "code/api", "notes"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg = discovery.MCPConfigPath(home, tool)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(withHome(config, home)), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, cfg
}

// homeRE finds @HOME@ placeholders, with the rest of their path, inside a JSON config.
var homeRE = regexp.MustCompile(`@HOME@(/[^"]*)?`)

// withHome fills in @HOME@ placeholders as a tool would write them: the real folder, with the
// host's separators, escaped for a JSON string (a Windows path has backslashes).
func withHome(config, home string) string {
	return homeRE.ReplaceAllStringFunc(config, func(m string) string {
		return jsonString(filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(m, "@HOME@"))))
	})
}

// jsonString is s as written inside a JSON string, without the quotes.
func jsonString(s string) string {
	q, _ := json.Marshal(s)
	return string(q[1 : len(q)-1])
}

const desktopConfig = `{
  "globalShortcut": "",
  "mcpServers": {
    "fs-home": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "~",
        "@HOME@/notes"
      ],
      "env": { "API_TOKEN": "placeholder-value-never-printed" }
    },
    "remote": { "url": "https://mcp.example.com/sse" },
    "weird": { "command": "node", "args": ["a", 1] },
    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}
  }
}
`

func run(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = realMain(args, &o, &e)
	return code, o.String(), e.String()
}

var backupLine = regexp.MustCompile(`Undo: datashield-agent fix undo --backup '?([^'\n]+)'?`)

func TestFixNarrowDryRunThenUndo(t *testing.T) {
	isolate(t)
	home, cfg := fixHome(t, discovery.ToolClaudeDesktop, desktopConfig)
	orig, _ := os.ReadFile(cfg)
	app := filepath.Join(home, "code", "app")
	args := []string{"fix", "narrow-folders", "--tool", "claude-desktop", "--server", "fs-home", "--keep", app, "--keep", "~/code/api", "--home", home}

	code, out, errOut := run(t, append(args, "--dry-run")...)
	if code != 0 || !strings.Contains(out, "Dry run: nothing changed.") || !strings.Contains(out, "Before:\n  {\n    \"command\": \"npx\"") ||
		!strings.Contains(out, `"`+jsonString(app)+`"`) || !strings.Contains(out, `"(hidden)"`) || strings.Contains(out, "placeholder-value") ||
		strings.Contains(out, "Restart") {
		t.Fatalf("dry run: %d\n%s%s", code, out, errOut)
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(now, orig) {
		t.Fatal("dry run changed the config")
	}
	if m, _ := filepath.Glob(cfg + ".datashield-backup-*"); len(m) != 0 {
		t.Fatal("dry run wrote a backup")
	}

	code, out, errOut = run(t, args...)
	if code != 0 {
		t.Fatalf("narrow: %d %s", code, errOut)
	}
	for _, want := range []string{`Narrowed server "fs-home"`, "Folders it reaches now: " + app + ", " + filepath.Join(home, "code", "api"),
		"No longer reaches: " + home + ", " + filepath.Join(home, "notes"), "Restart Claude Desktop to use the change."} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Quit every Claude Code") || strings.Contains(out, "placeholder-value") {
		t.Fatalf("output:\n%s", out)
	}
	now, _ := os.ReadFile(cfg)
	want := strings.Replace(string(orig), "        \"~\",\n        \""+jsonString(filepath.Join(home, "notes"))+"\"",
		"        \""+jsonString(app)+"\",\n        \""+jsonString(filepath.Join(home, "code", "api"))+"\"", 1)
	if string(now) != want {
		t.Fatalf("config:\n%s\nwant\n%s", now, want)
	}
	m := backupLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no undo line:\n%s", out)
	}
	if b, _ := os.ReadFile(m[1]); !bytes.Equal(b, orig) {
		t.Fatal("backup is not the original")
	}

	// Narrowing again to the same folders changes nothing.
	if code, out, _ := run(t, args...); code != 0 || !strings.Contains(out, "Nothing to change") {
		t.Fatalf("again: %d %s", code, out)
	}

	if code, out, _ := run(t, "fix", "undo", "--backup", m[1], "--home", home, "--dry-run"); code != 0 || !strings.Contains(out, "would put") {
		t.Fatalf("undo dry run: %d %s", code, out)
	}
	if n, _ := os.ReadFile(cfg); string(n) != want {
		t.Fatal("undo dry run changed the config")
	}
	code, out, errOut = run(t, "fix", "undo", "--backup", m[1], "--home", home)
	if code != 0 || !strings.Contains(out, "Put "+cfg+" back") || !strings.Contains(out, "Restart Claude Desktop") {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	if back, _ := os.ReadFile(cfg); !bytes.Equal(back, orig) {
		t.Fatalf("undo is not byte for byte:\n%s", back)
	}
}

func TestFixRefusals(t *testing.T) {
	isolate(t)
	home, cfg := fixHome(t, discovery.ToolClaudeDesktop, desktopConfig)
	orig, _ := os.ReadFile(cfg)
	app := filepath.Join(home, "code", "app")
	narrow := func(server string, keeps ...string) []string {
		a := []string{"fix", "narrow-folders", "--tool", "claude-desktop", "--server", server, "--home", home}
		for _, k := range keeps {
			a = append(a, "--keep", k)
		}
		return a
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"fix"}, 2, "Usage"},
		{[]string{"fix", "bogus"}, 2, "unknown fix command"},
		{[]string{"fix", "list", "extra"}, 2, "Usage"},
		{narrow("fs-home"), 1, "at least one --keep"},
		{narrow("fs-home", home), 1, "your home folder"},
		{narrow("fs-home", "/"), 1, "the whole disk"},
		{narrow("fs-home", filepath.Join(home, "missing")), 1, "does not exist"},
		{narrow("fs-home", os.TempDir()), 1, "not inside a folder"},
		{narrow("remote", app), 1, "remote server"},
		{narrow("weird", app), 1, "can't be read"},
		{narrow("fetch", app), 1, "finds no folders"},
		{narrow("nope", app), 1, "no server named"},
		{[]string{"fix", "remove-server", "--tool", "vim", "--server", "x", "--home", home}, 1, "unknown tool"},
		{[]string{"fix", "remove-server", "--tool", "cursor", "--home", home}, 1, "give --tool and --server"},
		{[]string{"fix", "remove-server", "--tool", "cursor", "--server", "x", "--home", home}, 1, "no MCP config file"},
		{[]string{"fix", "wrap-server", "--tool", "claude-desktop", "--server", "remote", "--home", home}, 1, "local servers only"},
		{[]string{"fix", "undo", "--home", home}, 1, "give --backup"},
		{[]string{"fix", "undo", "--backup", cfg, "--home", home}, 1, "not a DataShield backup"},
	} {
		code, out, errOut := run(t, c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%v: %d, want %d with %q\n%s%s", c.args, code, c.code, c.want, out, errOut)
		}
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(now, orig) {
		t.Fatal("a refusal changed the config")
	}
}

// Removing a wrapped server drops it from the install record, so status does not warn that the
// tool undid the install; undo brings both back.
func TestFixRemoveWrappedServerKeepsInstallRecord(t *testing.T) {
	isolate(t)
	useAgentPath(t)
	home, cfg := fixHome(t, discovery.ToolCursor, `{"mcpServers":{"a":{"command":"npx","args":["-y","pkg","@HOME@/code"]},"b":{"command":"uvx","args":["mcp-server-time"]}}}`)
	if code, _, errOut := run(t, "mcp", "install", "--tool", "cursor", "--server", "a", "--home", home); code != 0 {
		t.Fatal(errOut)
	}
	rp, _ := installedPath()
	if l := loadInstalled(rp); len(l) != 1 || l[0].Server != "a" {
		t.Fatalf("record: %+v", l)
	}
	wrapped, _ := os.ReadFile(cfg)

	code, out, errOut := run(t, "fix", "remove-server", "--tool", "cursor", "--server", "a", "--home", home, "--dry-run")
	if code != 0 || !strings.Contains(out, "(removed)") || !strings.Contains(out, testAgent) {
		t.Fatalf("dry run: %d %s %s", code, out, errOut)
	}
	code, out, errOut = run(t, "fix", "remove-server", "--tool", "cursor", "--server", "a", "--home", home)
	if code != 0 || !strings.Contains(out, `Removed server "a"`) || !strings.Contains(out, "Restart Cursor to use the change.") {
		t.Fatalf("remove: %d %s %s", code, out, errOut)
	}
	if now, _ := os.ReadFile(cfg); string(now) != `{"mcpServers":{"b":{"command":"uvx","args":["mcp-server-time"]}}}` {
		t.Fatalf("config: %s", now)
	}
	if l := loadInstalled(rp); len(l) != 0 {
		t.Fatalf("record after remove: %+v", l)
	}
	if _, out, _ := run(t, "mcp", "status", "--home", home); strings.Contains(out, "Warning") {
		t.Fatalf("status warns:\n%s", out)
	}
	m := backupLine.FindStringSubmatch(out)
	if code, _, errOut := run(t, "fix", "undo", "--backup", m[1], "--home", home); code != 0 {
		t.Fatal(errOut)
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(now, wrapped) {
		t.Fatal("undo is not byte for byte")
	}
	if l := loadInstalled(rp); len(l) != 1 || l[0].Server != "a" {
		t.Fatalf("record after undo: %+v", l)
	}
}

const claudeCodeConfig = `{
  "numStartups": 3,
  "mcpServers": {
    "gh": {"command": "docker", "args": ["run", "-i", "--rm", "-v", "@HOME@:/w", "ghcr.io/github/github-mcp-server"]}
  },
  "projects": {
    "@HOME@/code/app": {
      "mcpServers": {
        "gh": {"command": "uvx", "args": ["mcp-server-fetch"]}
      }
    },
    "@HOME@/deleted": {"mcpServers": {"old": {"command": "uvx", "args": ["mcp-server-fetch"]}}}
  }
}
`

func TestFixClaudeCodeWrapNarrowAndProjects(t *testing.T) {
	isolate(t)
	useAgentPath(t)
	home, cfg := fixHome(t, discovery.ToolClaudeCode, claudeCodeConfig)
	orig, _ := os.ReadFile(cfg)
	base := []string{"--tool", "claude-code", "--server", "gh", "--home", home}

	// Two servers are named gh: the user must choose.
	code, _, errOut := run(t, append([]string{"fix", "wrap-server"}, base...)...)
	if code != 1 || !strings.Contains(errOut, "--project user or --project "+filepath.Join(home, "code", "app")) {
		t.Fatalf("ambiguous: %d %s", code, errOut)
	}

	code, out, errOut := run(t, append([]string{"fix", "wrap-server", "--project", "~/code/app", "--dry-run"}, base...)...)
	if code != 0 || !strings.Contains(out, "After:\n  {\"command\": \""+testAgent+"\"") {
		t.Fatalf("wrap dry run: %d %s %s", code, out, errOut)
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(now, orig) {
		t.Fatal("dry run changed the config")
	}
	code, out, errOut = run(t, append([]string{"fix", "wrap-server", "--project", filepath.Join(home, "code", "app")}, base...)...)
	if code != 0 || !strings.Contains(out, "Quit every Claude Code session first") || !strings.Contains(out, "Restart Claude Code to use the change.") ||
		!strings.Contains(out, "(project "+filepath.Join(home, "code", "app")+")") {
		t.Fatalf("wrap: %d %s %s", code, out, errOut)
	}
	rp, _ := installedPath()
	if l := loadInstalled(rp); len(l) != 1 || l[0].Project != filepath.Join(home, "code", "app") {
		t.Fatalf("record: %+v", l)
	}
	if code, out, _ := run(t, append([]string{"fix", "wrap-server", "--project", filepath.Join(home, "code", "app")}, base...)...); code != 0 || !strings.Contains(out, "already runs through") {
		t.Fatalf("wrap again: %s", out)
	}
	wrapped, _ := os.ReadFile(cfg)

	// The user-level docker server: narrow its bind mount of the whole home folder.
	code, out, errOut = run(t, append([]string{"fix", "narrow-folders", "--project", "user", "--keep", filepath.Join(home, "notes")}, base...)...)
	if code != 0 || !strings.Contains(out, "Quit every Claude Code session first") {
		t.Fatalf("narrow: %d %s %s", code, out, errOut)
	}
	now, _ := os.ReadFile(cfg)
	want := strings.Replace(string(wrapped), `"`+jsonString(home)+`:/w"`, `"`+jsonString(filepath.Join(home, "notes"))+`:/w/notes"`, 1)
	if string(now) != want {
		t.Fatalf("config:\n%s\nwant\n%s", now, want)
	}

	// A deleted project's server can be removed, not narrowed.
	code, _, errOut = run(t, "fix", "narrow-folders", "--tool", "claude-code", "--server", "old", "--keep", filepath.Join(home, "notes"), "--home", home)
	if code != 1 || !strings.Contains(errOut, "no longer exists") {
		t.Fatalf("gone: %d %s", code, errOut)
	}
	if code, out, errOut := run(t, "fix", "remove-server", "--tool", "claude-code", "--server", "old", "--home", home); code != 0 || !strings.Contains(out, "Removed") {
		t.Fatalf("remove gone: %d %s", code, errOut)
	}

	// Undo the wrap from its backup: the record follows.
	var wrapBackup string
	for _, l := range strings.Split(string(mustGlob(t, cfg)), "\n") {
		if b, _ := os.ReadFile(l); bytes.Equal(b, orig) {
			wrapBackup = l
		}
	}
	if code, out, errOut := run(t, "fix", "undo", "--backup", wrapBackup, "--home", home); code != 0 || !strings.Contains(out, "Quit every Claude Code session first") {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(now, orig) {
		t.Fatal("undo is not byte for byte")
	}
	if l := loadInstalled(rp); len(l) != 0 {
		t.Fatalf("record after undo: %+v", l)
	}
}

func mustGlob(t *testing.T, cfg string) []byte {
	t.Helper()
	m, err := filepath.Glob(cfg + ".datashield-backup-*")
	if err != nil || len(m) == 0 {
		t.Fatalf("no backups: %v", err)
	}
	return []byte(strings.Join(m, "\n"))
}

func TestFixList(t *testing.T) {
	isolate(t)
	home, _ := fixHome(t, discovery.ToolClaudeDesktop, desktopConfig)
	code, out, errOut := run(t, "fix", "list", "--home", home)
	if code != 0 {
		t.Fatal(errOut)
	}
	for _, want := range []string{
		`Claude Desktop, server "fs-home" [AI-002]: reaches your whole home folder (` + home + `)`,
		"  datashield-agent fix narrow-folders --tool claude-desktop --server fs-home --keep <folder>",
		"  datashield-agent fix wrap-server --tool claude-desktop --server fetch",
		"Replace <folder> with a folder the server needs",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "remote") || strings.Contains(out, "weird") {
		t.Fatalf("list names servers it can't fix:\n%s", out)
	}
	code, out, _ = run(t, "fix", "list", "--json", "--home", home)
	var j struct {
		Fixes []struct {
			ToolID, Server, Action, Command string
			RuleIDs                         []string `json:"rule_ids"`
		} `json:"fixes"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &j) != nil || len(j.Fixes) != 2 || j.Fixes[0].Action != "narrow-folders" || j.Fixes[1].Action != "wrap-server" {
		t.Fatalf("json: %d %s", code, out)
	}
	empty := t.TempDir()
	if code, out, _ := run(t, "fix", "list", "--home", empty); code != 0 || !strings.Contains(out, "No fixes to suggest") {
		t.Fatalf("empty: %s", out)
	}
	if code, out, _ := run(t, "fix", "list", "--json", "--home", empty); code != 0 || !strings.Contains(out, `"fixes": []`) {
		t.Fatalf("empty json: %s", out)
	}
}

func TestFixHelp(t *testing.T) {
	code, out, _ := run(t, "fix", "help")
	if code != 0 || !strings.Contains(out, "fix narrow-folders --tool TOOL --server NAME --keep DIR") || !strings.Contains(out, "fix undo --backup PATH") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := run(t, "fix", "remove-server", "--help"); code != 0 {
		t.Fatalf("--help: %d", code)
	}
}
