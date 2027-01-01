package mcpinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"datashield/agent/internal/discovery"
)

// checkRemoved checks that out is orig without one member: the server's key, its value, one
// comma and the spaces around them, and nothing else.
func checkRemoved(t *testing.T, orig, out []byte, tool, project, server string) {
	t.Helper()
	entries, err := parseEntries(orig, "x", tool)
	if err != nil {
		t.Fatal(err)
	}
	var e *entry
	for _, x := range entries {
		if x.name == server && x.project == project {
			e = x
		}
	}
	if e == nil || e.key == nil {
		t.Fatalf("no entry %q", server)
	}
	cut := len(orig) - len(out)
	for a := e.key.Start; a >= 0 && a >= e.key.Start-64; a-- {
		b := a + cut
		if b < e.obj.End || string(out[:a]) != string(orig[:a]) || string(out[a:]) != string(orig[b:]) {
			continue
		}
		around := string(orig[a:e.key.Start]) + string(orig[e.obj.End:b])
		if strings.Count(around, ",") <= 1 && strings.Trim(around, " \t\r\n,") == "" {
			return
		}
	}
	t.Fatalf("not a clean removal of %q:\n%s", server, out)
}

// entrySpan finds a server entry's text in the original file.
func entrySpan(t *testing.T, raw []byte, tool, project, server string) (int, int) {
	t.Helper()
	entries, err := parseEntries(raw, "x", tool)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.name == server && e.project == project {
			return e.obj.Start, e.obj.End
		}
	}
	t.Fatalf("no entry %q/%q", project, server)
	return 0, 0
}

// One server per tool config in configs, with its project.
var removeCases = []struct{ tool, project, server string }{
	{discovery.ToolClaudeDesktop, "", "filesystem"}, // first member
	{discovery.ToolClaudeDesktop, "", "inline"},     // last member
	{discovery.ToolClaudeDesktop, "", "café \"q\""}, // escaped key
	{discovery.ToolCursor, "", "a"},
	{discovery.ToolCursor, "", "c"},
	{discovery.ToolClaudeCode, "", "github"},                // only member
	{discovery.ToolClaudeCode, "@HOME@/code/api", "sqlite"}, // a project's only member
}

func TestRemoveServerEachFormatByteExactElsewhere(t *testing.T) {
	for _, c := range removeCases {
		t.Run(c.tool+"/"+c.server, func(t *testing.T) {
			home := t.TempDir()
			path := writeConfig(t, home, c.tool)
			orig, _ := os.ReadFile(path)
			project := expandHome(c.project, home)
			opt := Options{Home: home, ToolID: c.tool, Server: c.server, OnlyProject: true, Project: project, Now: fixedNow}

			dry := opt
			dry.DryRun = true
			ed, err := RemoveServer(dry)
			if err != nil || !ed.Changed || ed.After != "" || ed.Backup != "" {
				t.Fatalf("dry run: %+v %v", ed, err)
			}
			if now, _ := os.ReadFile(path); string(now) != string(orig) {
				t.Fatal("dry run changed the file")
			}
			if m, _ := filepath.Glob(path + BackupSuffix + "*"); len(m) != 0 {
				t.Fatalf("dry run wrote a backup: %v", m)
			}

			ed, err = RemoveServer(opt)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := os.ReadFile(path)
			if !json.Valid(out) {
				t.Fatalf("not JSON:\n%s", out)
			}
			s, e := entrySpan(t, orig, c.tool, project, c.server)
			if ed.Before != string(orig[s:e]) {
				t.Fatalf("before %q", ed.Before)
			}
			checkRemoved(t, orig, out, c.tool, project, c.server)
			// Semantically: the same file without that one server.
			var before, after map[string]any
			_ = json.Unmarshal(orig, &before)
			_ = json.Unmarshal(out, &after)
			servers := before["mcpServers"].(map[string]any)
			if project != "" {
				servers = before["projects"].(map[string]any)[project].(map[string]any)["mcpServers"].(map[string]any)
			}
			delete(servers, c.server)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("file differs beyond the server:\n%s", out)
			}
			if b, _ := os.ReadFile(ed.Backup); string(b) != string(orig) {
				t.Fatal("backup differs from the original")
			}

			// Undo from the backup: byte for byte, and the removed config is saved too.
			r, err := Restore(home, ed.Backup, false, func() time.Time { return fixedNow().Add(time.Minute) })
			if err != nil || !r.Changed || r.ToolID != c.tool {
				t.Fatalf("restore: %+v %v", r, err)
			}
			if back, _ := os.ReadFile(path); string(back) != string(orig) {
				t.Fatal("restore is not byte for byte")
			}
			if saved, _ := os.ReadFile(r.Saved); string(saved) != string(out) {
				t.Fatal("restore did not save the config it replaced")
			}
		})
	}
}

func TestRemoveOnlyMemberLeavesEmptyObject(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolClaudeCode)
	if _, err := RemoveServer(Options{Home: home, ToolID: discovery.ToolClaudeCode, Server: "github", OnlyProject: true, Now: fixedNow}); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(path)
	if !strings.Contains(string(out), `"mcpServers": {},`) {
		t.Fatalf("want an empty mcpServers object:\n%s", out)
	}
}

func TestSetArgsEachFormat(t *testing.T) {
	for _, c := range []struct {
		tool, project, server string
		args                  []string
		wantArgs              string
	}{
		{discovery.ToolClaudeDesktop, "", "filesystem", []string{"-y", "@modelcontextprotocol/server-filesystem", "/a", "/b"},
			"[\n        \"-y\",\n        \"@modelcontextprotocol/server-filesystem\",\n        \"/a\",\n        \"/b\"\n      ]"},
		{discovery.ToolClaudeDesktop, "", "--", []string{"/x"}, `["/x"]`},
		{discovery.ToolCursor, "", "c", []string{"--port"}, `["--port"]`},
		{discovery.ToolClaudeCode, "@HOME@/code/api", "sqlite", []string{"mcp-server-sqlite", "--db-path", "/tmp/y.db"},
			`["mcp-server-sqlite", "--db-path", "/tmp/y.db"]`},
	} {
		t.Run(c.tool+"/"+c.server, func(t *testing.T) {
			home := t.TempDir()
			path := writeConfig(t, home, c.tool)
			orig, _ := os.ReadFile(path)
			project := expandHome(c.project, home)
			opt := Options{Home: home, ToolID: c.tool, Server: c.server, OnlyProject: true, Project: project, Now: fixedNow}
			ed, err := SetArgs(opt, c.args)
			if err != nil || !ed.Changed {
				t.Fatalf("%+v %v", ed, err)
			}
			out, _ := os.ReadFile(path)
			s, e := entrySpan(t, orig, c.tool, project, c.server)
			if string(out[:s]) != string(orig[:s]) || string(out[len(out)-(len(orig)-e):]) != string(orig[e:]) {
				t.Fatalf("bytes outside the entry changed:\n%s", out)
			}
			if !strings.Contains(ed.After, `"args": `+c.wantArgs) && !strings.Contains(ed.After, `"args":`+c.wantArgs) {
				t.Fatalf("after:\n%s\nwant args %s", ed.After, c.wantArgs)
			}
			got := entryArgs(t, out, c.tool, project, c.server)
			if !reflect.DeepEqual(got, c.args) {
				t.Fatalf("args %v", got)
			}
		})
	}
}

func entryArgs(t *testing.T, raw []byte, tool, project, server string) []string {
	t.Helper()
	entries, err := parseEntries(raw, "x", tool)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.name == server && e.project == project {
			var a []string
			_ = json.Unmarshal(e.decoded.Args, &a)
			return a
		}
	}
	t.Fatalf("no entry %q", server)
	return nil
}

// A wrapped server's real args change inside the wrapper; uninstall then restores the real
// server with its new args.
func TestSetArgsInsideTheWrapper(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolClaudeDesktop)
	opt := Options{Home: home, ToolID: discovery.ToolClaudeDesktop, Server: "filesystem", AgentPath: agent, Now: fixedNow}
	if _, err := Install(opt); err != nil {
		t.Fatal(err)
	}
	e, err := Select(opt)
	if err != nil || e.State != StateWrapped || !reflect.DeepEqual(e.Args, []string{"-y", "@modelcontextprotocol/server-filesystem", "~/code"}) || e.Command != "npx" {
		t.Fatalf("select: %+v %v", e, err)
	}
	ed, err := SetArgs(opt, []string{"-y", "@modelcontextprotocol/server-filesystem", "/p"})
	if err != nil || !ed.WasWrapped {
		t.Fatalf("%+v %v", ed, err)
	}
	if _, err := Uninstall(opt); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(path)
	want := strings.Replace(configs[discovery.ToolClaudeDesktop], `"~/code"`, `"/p"`, 1)
	if string(out) != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
}

func TestSelect(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolClaudeCode)
	// A user-level server and a project server with the same name.
	raw, _ := os.ReadFile(path)
	raw = []byte(strings.Replace(string(raw), `"sqlite": {`, `"github": {"command": "x"}, "sqlite": {`, 1))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	opt := Options{Home: home, ToolID: discovery.ToolClaudeCode, Server: "github"}
	if _, err := Select(opt); err == nil || !strings.Contains(err.Error(), "--project user or --project "+filepath.Join(home, "code", "api")) {
		t.Fatalf("ambiguous: %v", err)
	}
	opt.OnlyProject = true
	if e, err := Select(opt); err != nil || e.Project != "" || e.Command != "docker" {
		t.Fatalf("user level: %+v %v", e, err)
	}
	opt.Project = filepath.Join(home, "code", "api") + "/"
	if e, err := Select(opt); err != nil || e.Project != filepath.Join(home, "code", "api") || e.Command != "x" {
		t.Fatalf("project: %+v %v", e, err)
	}
	opt.Server = "nope"
	if _, err := Select(opt); err == nil || !strings.Contains(err.Error(), "no server named") {
		t.Fatalf("missing: %v", err)
	}
	if _, err := Select(Options{Home: home, ToolID: "vim", Server: "x"}); err == nil {
		t.Fatal("unknown tool accepted")
	}
	if e, err := Select(Options{Home: home, ToolID: discovery.ToolClaudeCode, Server: "sqlite"}); err != nil || !e.HasArgs ||
		!reflect.DeepEqual(e.Args, []string{"mcp-server-sqlite", "--db-path", "/tmp/x.db"}) {
		t.Fatalf("sqlite: %+v %v", e, err)
	}
}

func TestEntriesStates(t *testing.T) {
	home := t.TempDir()
	writeConfig(t, home, discovery.ToolClaudeDesktop)
	es, err := Entries(home, discovery.ToolClaudeDesktop)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range es {
		got[e.Server] = e.State
	}
	want := map[string]string{"filesystem": StateNotWrapped, "fetch": StateNotWrapped, "café \"q\"": StateNotWrapped, "--": StateNotWrapped,
		"remote": StateRemote, "typed-remote": StateRemote, "weird-args": StateUnusable, "inline": StateNotWrapped}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if _, err := Entries(home, discovery.ToolCursor); err != ErrNoConfig {
		t.Fatalf("no config: %v", err)
	}
}

func TestInstallDryRun(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolCursor)
	orig, _ := os.ReadFile(path)
	res, err := Install(Options{Home: home, ToolID: discovery.ToolCursor, Server: "a", AgentPath: agent, DryRun: true})
	if err != nil || res.Backup != "" || len(res.Changes) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	c := res.Changes[0]
	if c.Before != `{"command":"npx","args":["-y","pkg"]}` || !strings.Contains(c.After, jsonString(agent)) {
		t.Fatalf("%+v", c)
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Fatal("dry run changed the file")
	}
}

func TestRestoreRefusals(t *testing.T) {
	home := t.TempDir()
	path := writeConfig(t, home, discovery.ToolCursor)
	other := filepath.Join(home, "notes.json")
	_ = os.WriteFile(other+BackupSuffix+"x", []byte(`{}`), 0o600)
	bad := path + BackupSuffix + "bad"
	_ = os.WriteFile(bad, []byte(`{nope`), 0o600)
	for _, c := range []struct{ backup, want string }{
		{path, "not a DataShield backup"},
		{other + BackupSuffix + "x", "does not belong"},
		{path + BackupSuffix + "missing", "does not exist"},
		{bad, "not valid JSON"},
	} {
		if _, err := Restore(home, c.backup, false, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.backup, err, c.want)
		}
	}
	// A dry run and a restore of identical bytes change nothing.
	same := path + BackupSuffix + "same"
	orig, _ := os.ReadFile(path)
	_ = os.WriteFile(same, orig, 0o600)
	if r, err := Restore(home, same, false, nil); err != nil || r.Changed || r.Saved != "" {
		t.Fatalf("same: %+v %v", r, err)
	}
	_ = os.WriteFile(same, []byte(`{"mcpServers":{}}`), 0o600)
	if r, err := Restore(home, same, true, nil); err != nil || !r.Changed || r.Saved != "" {
		t.Fatalf("dry: %+v %v", r, err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Fatal("dry run restored")
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"fs-home": "fs-home", "a b": "'a b'", "it's": `'it'\''s'`, "": "''", "/Users/x/p": "/Users/x/p",
		`C:\x`: `'C:\x'`} {
		if got := quoteFor(in, false); got != want {
			t.Errorf("POSIX %q: %q", in, got)
		}
	}
	for in, want := range map[string]string{"fs-home": "fs-home", `C:\Users\RUNNER~1\code\api`: `C:\Users\RUNNER~1\code\api`,
		`C:\Program Files\x`: `"C:\Program Files\x"`, "it's": `"it's"`, "": `""`, "a $b": `'a $b'`, "it's $x": `'it''s $x'`,
		"a,b": `"a,b"`} {
		if got := quoteFor(in, true); got != want {
			t.Errorf("Windows %q: %q", in, got)
		}
	}
	if got, want := ShellQuote("a b"), quoteFor("a b", runtime.GOOS == "windows"); got != want {
		t.Errorf("ShellQuote uses another OS's quoting: %q", got)
	}
}
