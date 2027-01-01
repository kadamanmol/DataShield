package service

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the golden file (go test -run %s -update to rewrite it):\n%s", name, t.Name(), got)
	}
}

// reply is a stub command's answer.
type reply struct {
	out  string
	code int
	err  error
}

// stubRunner records every command and answers from a script: the first rule whose prefix
// matches the command line wins; each rule can answer differently on each call.
type stubRunner struct {
	calls  []string
	rules  []stubRule
	onCall func(args []string)
}

type stubRule struct {
	prefix  string
	replies []reply
	n       int
}

func (s *stubRunner) on(prefix string, replies ...reply) *stubRunner {
	s.rules = append(s.rules, stubRule{prefix: prefix, replies: replies})
	return s
}

func (s *stubRunner) Run(name string, args ...string) ([]byte, int, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	s.calls = append(s.calls, line)
	if s.onCall != nil {
		s.onCall(append([]string{name}, args...))
	}
	for i := range s.rules {
		r := &s.rules[i]
		if strings.HasPrefix(line, r.prefix) && len(r.replies) > 0 {
			rep := r.replies[min(r.n, len(r.replies)-1)]
			r.n++
			return []byte(rep.out), rep.code, rep.err
		}
	}
	return nil, 0, nil
}

// testEnv is a fake user with a real agent binary outside the (fake) temporary folders.
func testEnv(t *testing.T, goos string, r Runner) (Env, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "DataShield Agent", "datashield-agent")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return Env{GOOS: goos, Home: home, UID: 501, User: `LAPTOP\ana`, TempDirs: []string{"/no-such-temp"},
		Runner: r, Sleep: func(time.Duration) {}}, bin
}

func mustNew(t *testing.T, env Env) Service {
	t.Helper()
	s, err := New(env)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewPicksTheSystem(t *testing.T) {
	for goos, want := range map[string]string{"darwin": "*service.Launchd", "linux": "*service.Systemd", "windows": "*service.Schtasks"} {
		s, err := New(Env{GOOS: goos, Home: "/h"})
		if err != nil {
			t.Fatal(err)
		}
		if got := typeName(s); got != want {
			t.Errorf("%s: %s", goos, got)
		}
	}
	if _, err := New(Env{GOOS: "plan9", Home: "/h"}); err == nil {
		t.Fatal("plan9 has no service")
	}
	if _, err := New(Env{GOOS: "linux"}); err == nil {
		t.Fatal("a home folder is needed")
	}
}

func typeName(s Service) string {
	switch s.(type) {
	case *Launchd:
		return "*service.Launchd"
	case *Systemd:
		return "*service.Systemd"
	case *Schtasks:
		return "*service.Schtasks"
	}
	return "?"
}

func TestCheckBinary(t *testing.T) {
	env, bin := testEnv(t, "linux", nil)
	if err := CheckBinary(env, bin); err != nil {
		t.Fatalf("good binary refused: %v", err)
	}
	notExec := filepath.Join(filepath.Dir(bin), "plain")
	if err := os.WriteFile(notExec, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A temporary folder reached through a link still counts (where links can be made).
	tmp := t.TempDir()
	link := filepath.Join(t.TempDir(), "tmp-link")
	if err := os.Symlink(tmp, link); err != nil {
		link = tmp
	}
	inTemp := filepath.Join(tmp, "go-build123", "datashield-agent")
	if err := os.MkdirAll(filepath.Dir(inTemp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inTemp, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	tempEnv := env
	tempEnv.TempDirs = []string{link}
	cases := map[string]struct {
		env  Env
		path string
		want string
	}{
		"relative":   {env, "datashield-agent", "not absolute"},
		"missing":    {env, filepath.Join(filepath.Dir(bin), "gone"), "not at"},
		"folder":     {env, filepath.Dir(bin), "not a file"},
		"not exec":   {env, notExec, "not executable"},
		"temp":       {tempEnv, inTemp, "temporary folder"},
		"line break": {env, bin + "\nx", "control character"},
		"empty":      {env, "", "not absolute"},
	}
	if runtime.GOOS == "windows" {
		c := cases["not exec"] // Windows has no executable bit: any file will do
		c.want = ""
		cases["not exec"] = c
	}
	for name, c := range cases {
		err := CheckBinary(c.env, c.path)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		path, dir  string
		fold, want bool
	}{
		{"/tmp/a/b", "/tmp", false, true},
		{"/tmp", "/tmp/", false, true},
		{"/tmpfoo/a", "/tmp", false, false},
		{"/Private/Var/Folders/x/T/a", "/private/var/folders", true, true},
		{"/Private/Var/Folders/x", "/private/var/folders", false, false},
		{`C:\Users\ana\AppData\Local\Temp\a.exe`, `c:\users\ana\appdata\local\temp`, true, true},
		{"/a", "/", false, false}, // the whole disk is never a temporary folder
		{"/a", "", false, false},
	}
	for _, c := range cases {
		if got := within(c.path, c.dir, c.fold); got != c.want {
			t.Errorf("within(%q, %q, %v) = %v", c.path, c.dir, c.fold, got)
		}
	}
}

// root (or SYSTEM) is refused before anything is written or run, on every system.
func TestInstallRefusesPrivilegedUser(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		r := &stubRunner{}
		env, bin := testEnv(t, goos, r)
		env.Privileged = true
		err := mustNew(t, env).Install(bin, Options{})
		if err == nil || !strings.Contains(err.Error(), "not as root") {
			t.Fatalf("%s: %v", goos, err)
		}
		if len(r.calls) != 0 {
			t.Fatalf("%s: ran %v", goos, r.calls)
		}
		if entries, _ := os.ReadDir(env.Home); len(entries) != 0 {
			t.Fatalf("%s: wrote into home", goos)
		}
	}
}

func TestExecRunner(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	out, code, err := ExecRunner{}.Run("/bin/sh", "-c", "echo hi; exit 3")
	if err != nil || code != 3 || strings.TrimSpace(string(out)) != "hi" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	if _, _, err := (ExecRunner{}).Run("/no/such/program"); err == nil {
		t.Fatal("a missing program is an error")
	}
}

var errNoTool = errors.New("executable file not found")
