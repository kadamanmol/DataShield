package fix

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/mcpinstall"
)

// home makes a home folder with code/app, code/api, code/api/sub, notes and a file.
func home(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	for _, d := range []string{"code/app", "code/api/sub", "notes"} {
		if err := os.MkdirAll(filepath.Join(h, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h, "file.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCheckKeep(t *testing.T) {
	h := home(t)
	if got, err := CheckKeep(h, "~/code/app"); err != nil || got != filepath.Join(h, "code", "app") {
		t.Fatalf("~: %q %v", got, err)
	}
	if got, err := CheckKeep(h, "~"+string(filepath.Separator)+filepath.Join("code", "app")); err != nil || got != filepath.Join(h, "code", "app") {
		t.Fatalf("~ with the host separator: %q %v", got, err)
	}
	if got, err := CheckKeep(h, filepath.Join(h, "code", "app")+"/"); err != nil || got != filepath.Join(h, "code", "app") {
		t.Fatalf("slash: %q %v", got, err)
	}
	for keep, want := range map[string]string{
		"~":                                "home folder",
		h:                                  "home folder",
		h + "/code/..":                     "home folder",
		"/":                                "whole disk",
		"":                                 "needs a folder",
		filepath.Join(h, "missing"):        "does not exist",
		filepath.Join(h, "file.txt"):       "not a folder",
		filepath.Join(h, "code", "..", ""): "home folder",
	} {
		_, err := CheckKeep(h, keep)
		var r *RefusedError
		if !errors.As(err, &r) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", keep, err, want)
		}
	}
}

func TestNarrowForms(t *testing.T) {
	h := home(t)
	app, api, sub, notes := filepath.Join(h, "code", "app"), filepath.Join(h, "code", "api"), filepath.Join(h, "code", "api", "sub"), filepath.Join(h, "notes")
	code := filepath.Join(h, "code")
	for _, c := range []struct {
		name    string
		command string
		args    []string
		keeps   []string
		want    []string
		after   []string
		removed []string
		notes   bool
	}{
		{"filesystem positional, ~ and absolute", "npx",
			[]string{"-y", "@modelcontextprotocol/server-filesystem", "~", notes},
			[]string{app, api},
			[]string{"-y", "@modelcontextprotocol/server-filesystem", app, api},
			[]string{app, api}, []string{h, notes}, false},
		{"filesystem keeps one folder as it is", "npx",
			[]string{"-y", "@modelcontextprotocol/server-filesystem@1.2", code, notes},
			[]string{notes},
			[]string{"-y", "@modelcontextprotocol/server-filesystem@1.2", notes},
			[]string{notes}, []string{code}, false},
		{"filesystem program with a flag, most specific folder wins", "mcp-server-filesystem",
			[]string{"--verbose", h, code},
			[]string{sub},
			[]string{"--verbose", sub},
			[]string{sub}, []string{h, code}, false},
		{"filesystem duplicates collapse", "npx",
			[]string{"@modelcontextprotocol/server-filesystem", code, code},
			[]string{app},
			[]string{"@modelcontextprotocol/server-filesystem", app},
			[]string{app}, []string{code}, false},
		{"npx --package=", "npx",
			[]string{"--package=@modelcontextprotocol/server-filesystem", "mcp-server-filesystem", h},
			[]string{app},
			[]string{"--package=@modelcontextprotocol/server-filesystem", "mcp-server-filesystem", app},
			[]string{app}, []string{h}, false},
		{"docker -v pair keeps options and container paths", "docker",
			[]string{"run", "-i", "--rm", "-v", h + ":/projects:ro", "mcp/filesystem", "/projects"},
			[]string{app, notes},
			[]string{"run", "-i", "--rm", "-v", app + ":/projects/code/app:ro", "-v", notes + ":/projects/notes:ro", "mcp/filesystem", "/projects"},
			[]string{app, notes}, []string{h}, false},
		{"docker --volume= and --mount pair", "docker",
			[]string{"run", "--volume=" + notes + ":/n", "--mount", "type=bind,src=" + code + ",dst=/code,readonly", "mcp/filesystem", "/code"},
			[]string{api},
			[]string{"run", "--mount", "type=bind,src=" + api + ",dst=/code/api,readonly", "mcp/filesystem", "/code"},
			[]string{api}, []string{code, notes}, false},
		{"docker --mount= and ~ host", "podman",
			[]string{"run", "--mount=type=bind,source=~/code,target=/w", "-v", "named-volume:/data", "img"},
			[]string{app},
			[]string{"run", "--mount=type=bind,source=" + app + ",target=/w/app", "-v", "named-volume:/data", "img"},
			[]string{app}, []string{code}, false},
		{"unknown server: path args and --flag=", "node",
			[]string{"server.js", "--root=" + code, notes, "--port=3"},
			[]string{app, sub},
			[]string{"server.js", "--root=" + app, "--root=" + sub, "--port=3"},
			[]string{app, sub}, []string{code, notes}, true},
		{"git --repository", "uvx",
			[]string{"mcp-server-git", "--repository", code},
			[]string{api},
			[]string{"mcp-server-git", "--repository", api},
			[]string{api}, []string{code}, false},
		{"git --repository=", "uvx",
			[]string{"mcp-server-git", "--repository=" + code},
			[]string{app},
			[]string{"mcp-server-git", "--repository=" + app},
			[]string{app}, []string{code}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Narrow(Server{Home: h, Name: "s", Command: c.command, Args: c.args}, c.keeps)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.Args, c.want) {
				t.Fatalf("args\n%q\nwant\n%q", p.Args, c.want)
			}
			if !sameSet(p.After, c.after) || !sameSet(p.Removed, c.removed) {
				t.Fatalf("after %v removed %v", p.After, p.Removed)
			}
			if (len(p.Notes) > 0) != c.notes {
				t.Fatalf("notes %v", p.Notes)
			}
		})
	}
}

// A project server's relative folders resolve against the project, as in discovery.
func TestNarrowRelativeInProject(t *testing.T) {
	h := home(t)
	proj := filepath.Join(h, "code")
	p, err := Narrow(Server{Home: h, Name: "s", Command: "npx", Args: []string{"@modelcontextprotocol/server-filesystem", "."}, Cwd: proj},
		[]string{filepath.Join(proj, "app")})
	if err != nil || !reflect.DeepEqual(p.Args, []string{"@modelcontextprotocol/server-filesystem", filepath.Join(proj, "app")}) {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestNarrowRefusals(t *testing.T) {
	h := home(t)
	code, app, notes := filepath.Join(h, "code"), filepath.Join(h, "code", "app"), filepath.Join(h, "notes")
	for _, c := range []struct {
		name    string
		command string
		args    []string
		keeps   []string
		want    string
	}{
		{"no folders", "uvx", []string{"mcp-server-fetch"}, []string{app}, "finds no folders"},
		{"filesystem without dirs", "npx", []string{"@modelcontextprotocol/server-filesystem"}, []string{app}, "finds no folders"},
		{"keep outside", "npx", []string{"@modelcontextprotocol/server-filesystem", code}, []string{notes}, "not inside a folder"},
		{"folder in the command", "npx -y @modelcontextprotocol/server-filesystem " + code, []string{notes}, []string{app}, "can't change"},
		{"git two keeps", "uvx", []string{"mcp-server-git", "-r", code}, []string{app, filepath.Join(h, "code", "api")}, "one repository"},
		{"git no keep in its repo", "uvx", []string{"mcp-server-git", "-r", code, "--repository", notes}, []string{app}, "needs its repository"},
		{"mount without dst", "docker", []string{"run", "--mount", "type=bind,src=" + code, "img"}, []string{app}, "no container folder"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Narrow(Server{Home: h, Name: "s", Command: c.command, Args: c.args}, c.keeps)
			var r *RefusedError
			if !errors.As(err, &r) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
}

func sameSet(a, b []string) bool {
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestList(t *testing.T) {
	h := home(t)
	code := filepath.Join(h, "code")
	gone := filepath.Join(h, "deleted")
	entries := []mcpinstall.Entry{
		{ToolID: discovery.ToolClaudeDesktop, Server: "fs-home", State: mcpinstall.StateNotWrapped, Command: "npx",
			Args: []string{"-y", "@modelcontextprotocol/server-filesystem", "~"}},
		{ToolID: discovery.ToolCursor, Server: "custom tool", State: mcpinstall.StateNotWrapped, Command: "node",
			Args: []string{"s.js", code}},
		{ToolID: discovery.ToolCursor, Server: "fetch", State: mcpinstall.StateWrapped, Command: "uvx", Args: []string{"mcp-server-fetch"}},
		{ToolID: discovery.ToolCursor, Server: "remote", State: mcpinstall.StateRemote},
		{ToolID: discovery.ToolClaudeCode, Server: "gh", State: mcpinstall.StateNotWrapped, Command: "docker",
			Args: []string{"run", "-v", "/:/host", "ghcr.io/github/github-mcp-server"}},
		{ToolID: discovery.ToolClaudeCode, Project: code, Server: "gh", State: mcpinstall.StateWrapped, Command: "uvx",
			Args: []string{"mcp-server-fetch"}},
		{ToolID: discovery.ToolClaudeCode, Project: gone, ProjectGone: true, Server: "old", State: mcpinstall.StateNotWrapped, Command: "uvx"},
	}
	var got []string
	for _, s := range List(h, entries) {
		got = append(got, strings.Join(s.RuleIDs, ",")+" "+s.Command)
	}
	custom := mcpinstall.ShellQuote("custom tool") // 'custom tool', or "custom tool" on Windows
	want := []string{
		"AI-002 datashield-agent fix narrow-folders --tool claude-desktop --server fs-home --keep <folder>",
		"AI-004,AI-005 datashield-agent fix wrap-server --tool cursor --server " + custom,
		"AI-004 datashield-agent fix remove-server --tool cursor --server " + custom,
		"AI-002 datashield-agent fix narrow-folders --tool claude-code --server gh --project user --keep <folder>",
		"AI-004,AI-005 datashield-agent fix wrap-server --tool claude-code --server gh --project user",
		"AI-004 datashield-agent fix remove-server --tool claude-code --server gh --project user",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if l := List(h, nil); l != nil {
		t.Fatalf("empty: %v", l)
	}
}

// A Windows -v host folder starts with a drive letter whose colon is not a separator.
func TestSplitVolume(t *testing.T) {
	for _, c := range []struct {
		val     string
		windows bool
		want    []string
	}{
		{`C:\Users\ana:/projects:ro`, true, []string{`C:\Users\ana`, "/projects", "ro"}},
		{`c:/Users/ana:/projects`, true, []string{`c:/Users/ana`, "/projects"}},
		{`/home/ana:/projects:ro`, true, []string{"/home/ana", "/projects", "ro"}},
		{`named:/data`, true, []string{"named", "/data"}},
		{`c:/data:ro`, false, []string{"c", "/data", "ro"}}, // elsewhere "c" is a named volume
	} {
		if got := splitVolume(c.val, c.windows); !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitVolume(%q, %v) = %q, want %q", c.val, c.windows, got, c.want)
		}
	}
}
