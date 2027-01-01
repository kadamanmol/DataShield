package discovery

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	cases := []struct {
		name, in string
		want     any
	}{
		{"line comment", "{\"a\": 1 // c\n}", map[string]any{"a": 1.0}},
		{"block comment", "/* x */ {\"a\": /* y\n z */ 2}", map[string]any{"a": 2.0}},
		{"trailing commas", "{\"a\": [1, 2, ], \"b\": {\"c\": 3,\n},\n}", map[string]any{"a": []any{1.0, 2.0}, "b": map[string]any{"c": 3.0}}},
		{"comma hidden by comment", "{\"a\": 1, // last\n}", map[string]any{"a": 1.0}},
		{"slashes in strings", `{"u": "http://x//y", "v": "/* no */", "w": "a\"//b"}`, map[string]any{"u": "http://x//y", "v": "/* no */", "w": `a"//b`}},
		{"comma in string", `{"a": ",}"}`, map[string]any{"a": ",}"}},
		{"unterminated block comment", "{\"a\": 1} /* open", map[string]any{"a": 1.0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := stripJSONC([]byte(tc.in))
			if len(out) != len(tc.in) {
				t.Errorf("length changed: %d -> %d", len(tc.in), len(out))
			}
			var got any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("not JSON after strip: %v\n%s", err, out)
			}
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(tc.want)
			if string(gj) != string(wj) {
				t.Errorf("got %s, want %s", gj, wj)
			}
		})
	}
}

func TestFileURIPath(t *testing.T) {
	unixOS(t, "darwin")
	cases := []struct {
		in, want string
		ok, warn bool
	}{
		{in: "file:///Users/me/My%20Projects/site", want: "/Users/me/My Projects/site", ok: true},
		{in: "file://localhost/Users/me/a/../b", want: "/Users/me/b", ok: true},
		{in: "FILE:///tmp/x", want: "/tmp/x", ok: true},
		{in: "file:///Users/me/%C3%A9t%C3%A9", want: "/Users/me/été", ok: true},
		{in: "vscode-remote://ssh-remote%2Bbox/home/u/p"},
		{in: "vscode-vfs://github/org/repo"},
		{in: "untitled:Untitled-1"},
		{in: "/Users/me/not-a-uri"},
		{in: "file://fileserver/share/x"},
		{in: "file:///bad%zzescape", warn: true},
		{in: "file:relative/path", warn: true},
	}
	for _, tc := range cases {
		d := &discoverer{home: "/Users/me"}
		got, ok := d.fileURIPath(tc.in, "/f/workspace.json", "folder")
		if ok != tc.ok || got != tc.want {
			t.Errorf("fileURIPath(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
		if (len(d.warnings) > 0) != tc.warn {
			t.Errorf("fileURIPath(%q) warnings = %q, want warning: %v", tc.in, d.warnings, tc.warn)
		}
		for _, w := range d.warnings {
			if strings.Contains(w, tc.in) {
				t.Errorf("warning repeats the URI: %q", w)
			}
		}
	}
}

// TestM6FixtureCursorReach builds the M6 synthetic home (synthetic-environment/device) and checks
// that every reach the fixture expects for Cursor is found, with the expected write flag, how and
// egress.
func TestM6FixtureCursorReach(t *testing.T) {
	py := findPython(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "synthetic-environment", "device", "build_fixture.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("fixture builder not found: %v", err)
	}
	out := t.TempDir()
	cmd := exec.Command(py, "-I", script, out) // #nosec G204 -- fixed script from this repository
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(filepath.Join(out, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exp struct {
		Home  string `json:"home"`
		Reach []struct {
			Tool   string  `json:"tool"`
			Server *string `json:"server"`
			Path   string  `json:"path"`
			Write  bool    `json:"write"`
			Egress bool    `json:"egress"`
			How    string  `json:"how"`
		} `json:"reach"`
		Servers []struct {
			Tool   string `json:"tool"`
			Server string `json:"server"`
			Egress bool   `json:"egress"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatalf("expected.json: %v", err)
	}

	// No ProjectDirs: Cursor's folders must come from the files Cursor itself writes.
	// The fixture is a Mac home; its layout is read the same way on any computer.
	r, err := Discover(Env{Home: exp.Home, os: &osLayer{goos: "darwin"}})
	if err != nil {
		t.Fatal(err)
	}
	var cursor *Tool
	for i := range r.Tools {
		if r.Tools[i].ID == ToolCursor {
			cursor = &r.Tools[i]
		}
	}
	if cursor == nil {
		t.Fatalf("Cursor not discovered; report tools: %+v", r.Tools)
	}
	checked := 0
	for _, want := range exp.Reach {
		if want.Tool != ToolCursor {
			continue
		}
		checked++
		server := BuiltinServerName
		if want.Server != nil {
			server = *want.Server
		}
		found := false
		for _, s := range cursor.Servers {
			if s.Name != server {
				continue
			}
			for _, re := range s.Reaches {
				if re.Path == filepath.Clean(want.Path) && re.How == want.How {
					found = true
					if re.Write != want.Write || s.Egress != want.Egress {
						t.Errorf("cursor %s reach %s: write=%v egress=%v, want write=%v egress=%v",
							server, want.Path, re.Write, s.Egress, want.Write, want.Egress)
					}
				}
			}
		}
		if !found {
			t.Errorf("cursor server %q: reach %s (%s) not found", server, want.Path, want.How)
		}
	}
	for _, want := range exp.Servers {
		if want.Tool != ToolCursor {
			continue
		}
		found := false
		for _, s := range cursor.Servers {
			if s.Name == want.Server {
				found = true
				if s.Egress != want.Egress {
					t.Errorf("cursor server %q: egress=%v, want %v", want.Server, s.Egress, want.Egress)
				}
			}
		}
		if !found {
			t.Errorf("cursor server %q not found", want.Server)
		}
	}
	if checked == 0 {
		t.Fatal("fixture expects no Cursor reach; test would prove nothing")
	}
	t.Logf("checked %d expected Cursor reaches; warnings: %q", checked, r.Warnings)
}
