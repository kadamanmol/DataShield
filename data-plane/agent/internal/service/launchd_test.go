package service

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The LaunchAgent template is the packaging copy that install.sh uses, byte for byte.
func TestPlistTemplateIsThePackagingCopy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "macos", Label+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != plistTemplate {
		t.Fatal("internal/service/dev.datashield.agent.plist differs from packaging/macos/dev.datashield.agent.plist; keep them the same")
	}
}

func TestPlistGolden(t *testing.T) {
	got := Plist("/Applications/DataShield Agent/datashield-agent", "/Users/ana/Library/Logs/DataShield")
	golden(t, "dev.datashield.agent.plist", got)
}

func TestPlistEscapesAndReadsBack(t *testing.T) {
	odd := `/Users/a&b/<x> "q"/datashield-agent`
	got := Plist(odd, "/Users/a&b/Library/Logs/DataShield")
	if err := xmlWellFormed(got); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, got)
	}
	if p := plistProgram(got); p != odd {
		t.Fatalf("read back %q", p)
	}
	if bytes.Contains(got, []byte("__")) {
		t.Fatal("a placeholder was left")
	}
}

func xmlWellFormed(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				return nil
			}
			return err
		}
	}
}

func TestLaunchdInstall(t *testing.T) {
	r := (&stubRunner{}).on("launchctl bootout", reply{out: "Boot-out failed: 3: No such process", code: 3})
	env, bin := testEnv(t, "darwin", r)
	l := mustNew(t, env).(*Launchd)
	if err := l.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"launchctl bootout gui/501/dev.datashield.agent",
		"launchctl bootstrap gui/501 " + l.PlistPath(),
	}
	if strings.Join(r.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(r.calls, "\n"))
	}
	raw, err := os.ReadFile(l.PlistPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, Plist(bin, l.LogDir())) {
		t.Fatal("plist content")
	}
	// Windows has no Unix permission bits (Go reports 0666/0777 there), so the modes are
	// checked only where they exist; the log folder must exist everywhere.
	fi, err := os.Stat(l.LogDir())
	if err != nil || !fi.IsDir() {
		t.Fatalf("log folder: %v", err)
	}
	if runtime.GOOS != "windows" {
		if pfi, _ := os.Stat(l.PlistPath()); pfi.Mode().Perm() != 0o644 {
			t.Fatalf("plist mode %v", pfi.Mode())
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("log folder mode %v", fi.Mode())
		}
	}
	if filepath.Dir(l.PlistPath()) != filepath.Join(env.Home, "Library", "LaunchAgents") {
		t.Fatal(l.PlistPath())
	}
}

func TestLaunchdInstallRetriesBootstrap(t *testing.T) {
	r := (&stubRunner{}).on("launchctl bootstrap",
		reply{out: "Bootstrap failed: 5: Input/output error", code: 5}, reply{code: 5}, reply{})
	env, bin := testEnv(t, "darwin", r)
	slept := 0
	env.Sleep = func(time.Duration) { slept++ }
	if err := mustNew(t, env).Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	if slept != 2 || len(r.calls) != 4 {
		t.Fatalf("slept %d, calls %v", slept, r.calls)
	}
}

func TestLaunchdInstallFailureLeavesNoPlist(t *testing.T) {
	r := (&stubRunner{}).on("launchctl bootstrap", reply{out: "Bootstrap failed: 125: Domain does not support specified action", code: 125})
	env, bin := testEnv(t, "darwin", r)
	l := mustNew(t, env).(*Launchd)
	err := l.Install(bin, Options{})
	if err == nil || !strings.Contains(err.Error(), "Domain does not support") || !strings.Contains(err.Error(), "ssh") {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(l.PlistPath()); !os.IsNotExist(err) {
		t.Fatal("plist left behind")
	}
}

func TestLaunchdInstallWithoutLaunchctl(t *testing.T) {
	r := (&stubRunner{}).on("launchctl", reply{err: errNoTool})
	env, bin := testEnv(t, "darwin", r)
	if err := mustNew(t, env).Install(bin, Options{}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("error %v", err)
	}
}

func TestLaunchdDryRunChangesNothing(t *testing.T) {
	r := &stubRunner{}
	env, bin := testEnv(t, "darwin", r)
	var out bytes.Buffer
	l := mustNew(t, env).(*Launchd)
	if err := l.Install(bin, Options{DryRun: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("ran %v", r.calls)
	}
	if _, err := os.Stat(l.PlistPath()); !os.IsNotExist(err) {
		t.Fatal("wrote the plist")
	}
	s := out.String()
	if !strings.Contains(s, "<string>dev.datashield.agent</string>") || !strings.Contains(s, "launchctl bootstrap gui/501") {
		t.Fatal(s)
	}
}

const launchctlPrint = `gui/501/dev.datashield.agent = {
	active count = 1
	path = /Users/ana/Library/LaunchAgents/dev.datashield.agent.plist
	type = LaunchAgent
	state = running

	program = /Applications/DataShield Agent/datashield-agent
	arguments = {
		/Applications/DataShield Agent/datashield-agent
		run
	}

	job state = running
	pid = 4242
	immediate reason = speculative
	endpoints = {
		"x" = {
			state = waiting
			pid = 1
		}
	}
}
`

func TestLaunchdStatus(t *testing.T) {
	r := (&stubRunner{}).on("launchctl print", reply{out: "Could not find service", code: 113})
	env, bin := testEnv(t, "darwin", r)
	l := mustNew(t, env).(*Launchd)
	st, err := l.Status()
	if err != nil || st.Installed || st.Loaded || st.Running || st.Detail != "not loaded" {
		t.Fatalf("%+v %v", st, err)
	}

	r.rules = nil
	r.on("launchctl print", reply{out: launchctlPrint})
	if err := l.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	st, err = l.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || !st.Loaded || !st.Running || st.PID != 4242 || st.Binary != bin ||
		st.Logs != filepath.Join(env.Home, "Library/Logs/DataShield/agent.log") || st.Kind != "LaunchAgent" {
		t.Fatalf("%+v", st)
	}
}

func TestLaunchdUninstall(t *testing.T) {
	r := &stubRunner{}
	env, bin := testEnv(t, "darwin", r)
	l := mustNew(t, env).(*Launchd)
	if err := l.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := l.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.PlistPath()); !os.IsNotExist(err) {
		t.Fatal("plist still there")
	}
	if len(r.calls) != 1 || r.calls[0] != "launchctl bootout gui/501/dev.datashield.agent" {
		t.Fatal(r.calls)
	}
	// A second uninstall (nothing loaded, no file) is fine.
	r.on("launchctl bootout", reply{code: 113})
	if err := l.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.LogDir()); err != nil {
		t.Fatal("logs must stay")
	}
}

func TestParseLaunchctlPrintStopped(t *testing.T) {
	state, pid := parseLaunchctlPrint([]byte("gui/501/dev.datashield.agent = {\n\tstate = not running\n\tlast exit code = 0\n}\n"))
	if state != "not running" || pid != 0 {
		t.Fatal(state, pid)
	}
}
