package discovery

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The Windows tests run everywhere: on Windows with the real file system and path/filepath, on
// Linux and macOS through the simulated Windows (Windows paths, files under a temporary root).
// Tests of a macOS or Linux layout need Unix paths and are skipped on Windows, where the Windows
// layout tests cover the same code.

// unixOS is the layout of a Unix goos on this computer, skipping the test on Windows.
func unixOS(t *testing.T, goos string) *osLayer {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix paths and layout; the Windows layout is tested by the *Windows tests")
	}
	return &osLayer{goos: goos}
}

// winOS is a Windows layout: the real one on Windows, the simulated one elsewhere (files under
// root).
func winOS(t *testing.T, env map[string]string) *osLayer {
	t.Helper()
	o := &osLayer{goos: "windows", getenv: func(k string) string { return env[k] }}
	if runtime.GOOS != "windows" {
		o.root = t.TempDir()
	}
	return o
}

// winFakeHome copies testdata/discovery/<name>/home to a Windows home folder and returns its
// path: C:\Users\dana in the simulation, a temporary folder on Windows. Placeholders in the files:
// @HOME@ the home as written inside a JSON string (C:\\Users\\dana), @HOME_FWD@ with forward
// slashes (C:/Users/dana), @HOME_URI@ as in Cursor's file URIs (c%3A/Users/dana) and @HOME_DOCKER@
// as Docker Desktop writes it (/c/Users/dana).
func winFakeHome(t *testing.T, o *osLayer, name string) string {
	t.Helper()
	home := `C:\Users\dana`
	if !o.simulated() {
		home = filepath.Join(t.TempDir(), "home")
	}
	fwd := strings.ReplaceAll(home, `\`, "/")
	drive := strings.ToLower(home[:1])
	repl := strings.NewReplacer(
		"@HOME@", strings.ReplaceAll(home, `\`, `\\`),
		"@HOME_FWD@", fwd,
		"@HOME_URI@", drive+"%3A"+fwd[2:],
		"@HOME_DOCKER@", "/"+drive+fwd[2:],
	)
	copyTree(t, filepath.Join("..", "..", "testdata", "discovery", name, "home"), o.host(home), repl)
	return home
}

func copyTree(t *testing.T, src, dst string, repl *strings.Replacer) {
	t.Helper()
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
		return os.WriteFile(out, []byte(repl.Replace(string(b))), 0o600)
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
}

func TestDiscoverWindows(t *testing.T) {
	o := winOS(t, nil)
	h := winFakeHome(t, o, "windows")
	j := func(p ...string) string { return o.join(append([]string{h}, p...)...) }
	r, err := Discover(Env{Home: h, os: o})
	if err != nil {
		t.Fatal(err)
	}
	none := []Reach{}
	want := []Tool{
		{
			ID: ToolClaudeCode, Name: "Claude Code", ConfigPath: j(".claude.json"),
			Servers: []Server{
				{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
					{Path: j("code", "webapp"), Write: true, How: HowClaudeCodeProj},
					{Path: j("shared"), Write: true, How: HowClaudeCodeAddDir},
				}},
				{Name: "fs-root", Command: "npx", Reaches: []Reach{{Path: `C:\`, Write: true, How: HowFilesystemArgs}}},
				{Name: "git", Command: "uvx", Reaches: []Reach{{Path: j("code", "webapp"), Write: true, How: HowGitRepository}}},
			},
		},
		{
			ID: ToolClaudeDesktop, Name: "Claude Desktop",
			ConfigPath: j("AppData", "Roaming", "Claude", "claude_desktop_config.json"),
			Servers: []Server{
				{Name: "custom", Command: "node", Egress: true, Reaches: []Reach{{Path: j("notes"), Write: true, How: HowPathArg}}},
				{Name: "docker-fs", Command: "docker.exe", Reaches: []Reach{
					{Path: j("Music"), Write: true, How: HowDockerMount},
					{Path: j("Pictures"), Write: false, How: HowDockerMount},
				}},
				{Name: "everything", Command: "npx", Egress: true, Reaches: none},
				{Name: "filesystem", Command: "npx", Reaches: []Reach{
					{Path: j("Desktop"), Write: true, How: HowFilesystemArgs},
					{Path: j("Documents"), Write: true, How: HowFilesystemArgs},
					{Path: j("Downloads"), Write: true, How: HowFilesystemArgs},
					{Path: j("Music"), Write: true, How: HowFilesystemArgs},
					{Path: j("Videos"), Write: true, How: HowFilesystemArgs},
				}},
				{Name: "fs-drive", Command: "npx.cmd", Reaches: []Reach{{Path: `D:\`, Write: true, How: HowFilesystemArgs}}},
				{Name: "fs-exe", Command: `C:\tools\mcp-server-filesystem.exe`, Reaches: []Reach{
					{Path: j("exe-reach"), Write: true, How: HowFilesystemArgs},
				}},
				{Name: "remote-notes", Command: "https://mcp.example.com", Egress: true, Reaches: none},
			},
		},
		{
			ID: ToolCursor, Name: "Cursor", ConfigPath: j(".cursor", "mcp.json"),
			Servers: []Server{
				{Name: BuiltinServerName, Egress: true, Reaches: []Reach{
					{Path: j("code", "webapp"), Write: true, How: HowCursorWorkspace},
				}},
				{Name: "fs-home", Command: "npx", Reaches: []Reach{{Path: h, Write: true, How: HowFilesystemArgs}}},
				{Name: "proj-fs", Command: "npx", Reaches: []Reach{
					{Path: j("code", "webapp", "docs"), Write: true, How: HowFilesystemArgs},
				}},
			},
		},
	}
	if !reflect.DeepEqual(r.Tools, want) {
		got, _ := json.MarshalIndent(r.Tools, "", "  ")
		exp, _ := json.MarshalIndent(want, "", "  ")
		t.Errorf("tools differ\n got: %s\nwant: %s", got, exp)
	}
	all := strings.Join(r.Warnings, "\n")
	for _, s := range []string{
		`cursor server "fs-home" can reach the whole home folder`,
		`claude-code server "fs-root" can reach the whole disk (C:\)`,
		`claude-desktop server "fs-drive" can reach the whole disk (D:\)`,
		`code/gone" no longer exists`,
		`allowed directory "%PROJECTS%\\x" skipped: uses an environment variable`,
		`additional directory "..\\outside" skipped: relative path`,
		`additional directory "D:relative" skipped: a drive-relative path`,
	} {
		if !strings.Contains(all, s) {
			t.Errorf("no warning containing %q in:\n%s", s, all)
		}
	}
	if strings.Contains(all, "wsl") {
		t.Errorf("a remote (WSL) folder gave a warning:\n%s", all)
	}
	js, _ := r.JSON()
	for _, p := range placeholders {
		if bytes.Contains(js, []byte(p)) {
			t.Errorf("report JSON contains placeholder secret %q", p)
		}
	}
	if got := o.mcpConfigPath(h, ToolClaudeDesktop); got != want[1].ConfigPath {
		t.Errorf("mcpConfigPath = %q", got)
	}
}

func TestDiscoverLinux(t *testing.T) {
	o := unixOS(t, "linux")
	h := fakeHome(t, "linux")
	r, err := Discover(Env{Home: h, os: o})
	if err != nil {
		t.Fatal(err)
	}
	j := func(p ...string) string { return filepath.Join(append([]string{h}, p...)...) }
	want := []Tool{
		{ID: ToolClaudeCode, Name: "Claude Code", ConfigPath: j(".claude.json"), Servers: []Server{
			{Name: BuiltinServerName, Egress: true, Reaches: []Reach{{Path: j("code", "app"), Write: true, How: HowClaudeCodeProj}}},
		}},
		{ID: ToolClaudeDesktop, Name: "Claude Desktop", ConfigPath: j(".config", "Claude", "claude_desktop_config.json"), Servers: []Server{
			{Name: "fetch", Command: "uvx", Egress: true, Reaches: []Reach{}},
			{Name: "filesystem", Command: "npx", Reaches: []Reach{
				{Path: "/", Write: true, How: HowFilesystemArgs},
				{Path: j("notes"), Write: true, How: HowFilesystemArgs},
			}},
		}},
		{ID: ToolCursor, Name: "Cursor", ConfigPath: j(".cursor", "mcp.json"), Servers: []Server{
			{Name: BuiltinServerName, Egress: true, Reaches: []Reach{{Path: j("code", "app"), Write: true, How: HowCursorWorkspace}}},
			{Name: "browser", Command: "npx", Egress: true, Reaches: []Reach{}},
		}},
	}
	if !reflect.DeepEqual(r.Tools, want) {
		got, _ := json.MarshalIndent(r.Tools, "", "  ")
		exp, _ := json.MarshalIndent(want, "", "  ")
		t.Errorf("tools differ (the macOS config under Library must be ignored)\n got: %s\nwant: %s", got, exp)
	}
	if !strings.Contains(strings.Join(r.Warnings, "\n"), `server "filesystem" can reach the whole disk (/)`) {
		t.Errorf("warnings: %q", r.Warnings)
	}
}

func TestLayoutPerOS(t *testing.T) {
	t.Run("windows", func(t *testing.T) {
		o := winOS(t, nil)
		h := `C:\Users\dana`
		if !o.simulated() {
			h = filepath.Join(t.TempDir(), "home")
		}
		lay := o.layout(h)
		if lay.claudeDesktopConfig != o.join(h, "AppData", "Roaming", "Claude", "claude_desktop_config.json") ||
			lay.cursorUserDir != o.join(h, "AppData", "Roaming", "Cursor", "User") ||
			lay.cursorGlobalConfig != o.join(h, ".cursor", "mcp.json") ||
			lay.claudeCodeState != o.join(h, ".claude.json") ||
			lay.claudeCodeSettings != o.join(h, ".claude", "settings.json") {
			t.Errorf("default layout: %+v", lay)
		}
		// %APPDATA% counts only for the user's own home (%USERPROFILE%).
		own := winOS(t, map[string]string{"USERPROFILE": strings.ToUpper(h), "APPDATA": `e:\Roaming`})
		if got := own.layout(h).claudeDesktopConfig; got != `E:\Roaming\Claude\claude_desktop_config.json` {
			t.Errorf("own home with APPDATA: %q", got)
		}
		other := winOS(t, map[string]string{"USERPROFILE": `C:\Users\someone`, "APPDATA": `E:\Roaming`})
		if got := other.layout(h).cursorUserDir; got != o.join(h, "AppData", "Roaming", "Cursor", "User") {
			t.Errorf("another home must ignore APPDATA: %q", got)
		}
		if got := own.localAppData(h); got != o.join(h, "AppData", "Local") {
			t.Errorf("LOCALAPPDATA default: %q", got)
		}
	})
	t.Run("linux", func(t *testing.T) {
		o := unixOS(t, "linux")
		lay := o.layout("/home/u")
		if lay.claudeDesktopConfig != "/home/u/.config/Claude/claude_desktop_config.json" ||
			lay.cursorUserDir != "/home/u/.config/Cursor/User" || lay.claudeCodeState != "/home/u/.claude.json" {
			t.Errorf("default layout: %+v", lay)
		}
		xdg := &osLayer{goos: "linux", getenv: func(k string) string {
			return map[string]string{"HOME": "/home/u/", "XDG_CONFIG_HOME": "/home/u/.cfg"}[k]
		}}
		if got := xdg.layout("/home/u").cursorUserDir; got != "/home/u/.cfg/Cursor/User" {
			t.Errorf("XDG_CONFIG_HOME: %q", got)
		}
		if got := xdg.layout("/tmp/fake").claudeDesktopConfig; got != "/tmp/fake/.config/Claude/claude_desktop_config.json" {
			t.Errorf("another home must ignore XDG_CONFIG_HOME: %q", got)
		}
		rel := &osLayer{goos: "linux", getenv: func(k string) string {
			return map[string]string{"HOME": "/home/u", "XDG_CONFIG_HOME": "relative"}[k]
		}}
		if got := rel.layout("/home/u").cursorUserDir; got != "/home/u/.config/Cursor/User" {
			t.Errorf("a relative XDG_CONFIG_HOME must be ignored: %q", got)
		}
	})
	t.Run("darwin", func(t *testing.T) {
		o := unixOS(t, "darwin")
		if got := o.mcpConfigPath("/Users/u", ToolClaudeDesktop); got != "/Users/u/Library/Application Support/Claude/claude_desktop_config.json" {
			t.Errorf("claude desktop: %q", got)
		}
		if got := o.layout("/Users/u").cursorUserDir; got != "/Users/u/Library/Application Support/Cursor/User" {
			t.Errorf("cursor: %q", got)
		}
		if o.mcpConfigPath("/Users/u", "nope") != "" {
			t.Error("unknown tool must give an empty path")
		}
	})
}

// The simulated Windows path functions agree with path/filepath on Windows: on Windows CI both
// are checked against the same table.
func TestWindowsPathSyntax(t *testing.T) {
	clean := map[string]string{
		`C:\Users\u\`:        `C:\Users\u`,
		`C:/Users/u/a/../b`:  `C:\Users\u\b`,
		`C:\`:                `C:\`,
		`C:/`:                `C:\`,
		`C:\..\x`:            `C:\x`,
		`c:\Users\\u\.\x`:    `c:\Users\u\x`,
		`rel\..\..\x`:        `..\x`,
		`\\srv\share\a\..\b`: `\\srv\share\b`,
		``:                   `.`,
		`C:`:                 `C:.`,
	}
	for in, want := range clean {
		if got := winClean(in); got != want {
			t.Errorf("winClean(%q) = %q, want %q", in, got, want)
		}
		if runtime.GOOS == "windows" {
			if got := filepath.Clean(in); got != want {
				t.Errorf("filepath.Clean(%q) = %q; the table is wrong for Windows", in, got)
			}
		}
	}
	abs := map[string]bool{`C:\x`: true, `C:/x`: true, `c:\`: true, `C:x`: false, `C:`: false, `\x`: false,
		`x\y`: false, `\\srv\share\x`: true, `/x`: false}
	for in, want := range abs {
		if got := winIsAbs(in); got != want {
			t.Errorf("winIsAbs(%q) = %v", in, got)
		}
		if runtime.GOOS == "windows" && filepath.IsAbs(in) != want {
			t.Errorf("filepath.IsAbs(%q) = %v; the table is wrong for Windows", in, !want)
		}
	}
	for in, want := range map[string]string{`C:\a\b.exe`: "b.exe", `C:\a\b\`: "b", `C:/a/b`: "b", `b`: "b", `C:\`: `\`} {
		if got := winBase(in); got != want {
			t.Errorf("winBase(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{`C:\a\b`: `C:\a`, `C:\a`: `C:\`, `a\b`: `a`, `b`: `.`} {
		if got := winDir(in); got != want {
			t.Errorf("winDir(%q) = %q, want %q", in, got, want)
		}
		if runtime.GOOS == "windows" && filepath.Dir(in) != want {
			t.Errorf("filepath.Dir(%q) = %q; the table is wrong for Windows", in, filepath.Dir(in))
		}
	}
	if got := winJoin(`C:\Users`, "", "u", `..\v`); got != `C:\Users\v` {
		t.Errorf("winJoin = %q", got)
	}
}

func TestExpandWindows(t *testing.T) {
	o := winOS(t, nil)
	d := newDiscoverer(*o, `C:\Users\u`) // string work only: the folders need not exist
	cases := []struct {
		in, want string
		pc       pathCtx
		bad      bool
	}{
		{in: "~", want: `C:\Users\u`},
		{in: `~\Docs\`, want: `C:\Users\u\Docs`},
		{in: "~/Docs", want: `C:\Users\u\Docs`},
		{in: `%USERPROFILE%\Music`, want: `C:\Users\u\Music`},
		{in: `%userprofile%`, want: `C:\Users\u`},
		{in: `%APPDATA%\Claude`, want: `C:\Users\u\AppData\Roaming\Claude`},
		{in: `%LocalAppData%\x`, want: `C:\Users\u\AppData\Local\x`},
		{in: `$HOME\x`, want: `C:\Users\u\x`},
		{in: `${HOME}/x`, want: `C:\Users\u\x`},
		{in: `c:/data/../db`, want: `C:\db`},
		{in: `d:`, want: `D:\`},
		{in: `\shared\x`, want: `C:\shared\x`},
		{in: `C:\$Recycle.Bin`, want: `C:\$Recycle.Bin`},
		{in: `C:\100%\x`, want: `C:\100%\x`},
		{in: `${workspaceFolder}\docs`, pc: pathCtx{workspace: `C:\w`}, want: `C:\w\docs`},
		{in: `rel\x`, pc: pathCtx{cwd: `C:\c`}, want: `C:\c\rel\x`},
		{in: `\\srv\share\x`, want: `\\srv\share\x`},
		{in: `rel`, bad: true},
		{in: `C:rel`, bad: true},
		{in: `%PROJECTS%\x`, bad: true},
		{in: `$env:USERPROFILE\x`, bad: true},
		{in: `${env:DATA}\x`, bad: true},
		{in: `~other\x`, bad: true},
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

func TestIsBroadReachWindows(t *testing.T) {
	o := winOS(t, nil)
	for _, c := range []struct {
		p    string
		want bool
	}{
		{`C:\`, true}, {`D:\`, true}, {`c:/`, true}, {`C:\Users\U`, true}, {`c:\users\u\`, true},
		{`C:\Users`, false}, {`C:\Users\u\x`, false}, {`\\srv\share`, true}, {`\\srv\share\x`, false},
	} {
		if got := o.isBroadReach(c.p, `C:\Users\u`); got != c.want {
			t.Errorf("isBroadReach(%q) = %v, want %v", c.p, got, c.want)
		}
	}
	u := unixOS(t, "linux")
	if !u.isBroadReach("/", "/home/u") || u.isBroadReach(`C:\`, "/home/u") {
		t.Error("Unix: only / is the whole disk")
	}
}

func TestFileURIPathWindows(t *testing.T) {
	o := winOS(t, nil)
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"file:///c%3A/Users/me/My%20Projects/site", `C:\Users\me\My Projects\site`, true},
		{"file:///C:/Users/me/a/../b", `C:\Users\me\b`, true},
		{"file:///d%3A/", `D:\`, true},
		{"file://server/share/x", "", false},
		{"vscode-remote://wsl%2Bubuntu/home/u", "", false},
		{"file:///no-drive/x", "", false},
	} {
		d := newDiscoverer(*o, `C:\Users\me`)
		got, ok := d.fileURIPath(c.in, `C:\f\workspace.json`, "folder")
		if ok != c.ok || got != c.want {
			t.Errorf("fileURIPath(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestDockerAndProgramsWindows(t *testing.T) {
	o := winOS(t, nil)
	d := newDiscoverer(*o, `C:\Users\u`)
	s, ok := d.buildServer("d", rawServer{Command: `C:\Docker\docker.exe`, Args: json.RawMessage(
		`["run","-v","C:\\data:/data:ro","-v","/c/Users/u/x:/x","--mount","type=bind,source=//d/sets,target=/s","-v","named:/n","mcp/filesystem"]`)},
		serverSource{file: "cfg"})
	want := []Reach{
		{Path: `C:\Users\u\x`, Write: true, How: HowDockerMount},
		{Path: `C:\data`, Write: false, How: HowDockerMount},
		{Path: `D:\sets`, Write: true, How: HowDockerMount},
	}
	if !ok || s.Egress || !reflect.DeepEqual(dedupeReachesWin(s.Reaches), dedupeReachesWin(want)) {
		t.Errorf("docker on Windows: %+v", s)
	}
	for cmd, egress := range map[string]bool{
		`C:\bin\mcp-server-git.EXE`: false, "uvx.exe": true, `mcp-server-sqlite.cmd`: false, "node.exe": true,
	} {
		s, _ := d.buildServer("x", rawServer{Command: cmd}, serverSource{file: "cfg"})
		if s.Egress != egress {
			t.Errorf("%s: egress = %v, want %v", cmd, s.Egress, egress)
		}
	}
	if !d.looksLikePath(`D:\x`) || !d.looksLikePath(`%USERPROFILE%\x`) || d.looksLikePath(`\\srv\share`) || d.looksLikePath("x") {
		t.Error("looksLikePath on Windows")
	}
}

// dedupeReachesWin sorts reaches the way reports do, for comparing in any order.
func dedupeReachesWin(in []Reach) []Reach {
	out := append([]Reach(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].Path < out[i].Path {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// findPython returns a Python 3 for the fixture builder, skipping the test without one. Windows
// installs it as python, not python3.
func findPython(t *testing.T) string {
	t.Helper()
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			if out, err := exec.Command(p, "-c", "import sys; print(sys.version_info[0])").Output(); err == nil && strings.TrimSpace(string(out)) == "3" { // #nosec G204 -- test helper
				return p
			}
		}
	}
	t.Skip("Python 3 not on PATH")
	return ""
}
