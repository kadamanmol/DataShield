package service

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnitGolden(t *testing.T) {
	golden(t, "datashield-agent.service", Unit("/opt/DataShield Agent/datashield-agent"))
}

func TestUnitQuotesAndReadsBack(t *testing.T) {
	for _, p := range []string{
		"/opt/datashield-agent",
		`/home/ana/My "Tools"/100% $HOME\x/datashield-agent`,
		"/home/ana/%h%%/$$/agent",
	} {
		unit := Unit(p)
		if got := systemdProgram(unit); got != p {
			t.Errorf("%q read back as %q\n%s", p, got, unit)
		}
	}
	if !bytes.Contains(Unit("/a/100%/b"), []byte(`ExecStart="/a/100%%/b" run`)) {
		t.Fatal("% must be doubled")
	}
	if got := systemdProgram([]byte("[Service]\nExecStart=/usr/bin/agent run\n")); got != "/usr/bin/agent" {
		t.Fatal(got)
	}
}

func TestSystemdInstallFirstTime(t *testing.T) {
	r := (&stubRunner{}).on("systemctl --user is-active", reply{code: 3})
	env, bin := testEnv(t, "linux", r)
	s := mustNew(t, env).(*Systemd)
	if err := s.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemctl --user is-active --quiet datashield-agent.service",
		"systemctl --user daemon-reload",
		"systemctl --user enable --now datashield-agent.service",
	}
	if strings.Join(r.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(r.calls, "\n"))
	}
	if s.UnitPath() != filepath.Join(env.Home, ".config", "systemd", "user", "datashield-agent.service") {
		t.Fatal(s.UnitPath())
	}
	raw, err := os.ReadFile(s.UnitPath())
	if err != nil || !bytes.Equal(raw, Unit(bin)) {
		t.Fatalf("unit: %v", err)
	}
}

func TestSystemdReinstallRestarts(t *testing.T) {
	r := &stubRunner{} // is-active answers 0: running
	env, bin := testEnv(t, "linux", r)
	env.ConfigHome = filepath.Join(env.Home, "xdg")
	s := mustNew(t, env).(*Systemd)
	if err := s.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	if last := r.calls[len(r.calls)-1]; last != "systemctl --user restart datashield-agent.service" {
		t.Fatal(r.calls)
	}
	if !strings.HasPrefix(s.UnitPath(), env.ConfigHome) {
		t.Fatal(s.UnitPath())
	}
}

func TestSystemdInstallWithoutUserBus(t *testing.T) {
	r := (&stubRunner{}).on("systemctl --user is-active", reply{code: 1}).
		on("systemctl --user daemon-reload", reply{out: "Failed to connect to bus: No medium found", code: 1})
	env, bin := testEnv(t, "linux", r)
	s := mustNew(t, env).(*Systemd)
	err := s.Install(bin, Options{})
	if err == nil || !strings.Contains(err.Error(), "No medium found") || !strings.Contains(err.Error(), "login session") {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(s.UnitPath()); !os.IsNotExist(err) {
		t.Fatal("unit left behind")
	}
}

func TestSystemdDryRun(t *testing.T) {
	r := &stubRunner{}
	env, bin := testEnv(t, "linux", r)
	var out bytes.Buffer
	s := mustNew(t, env).(*Systemd)
	if err := s.Install(bin, Options{DryRun: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 || !strings.Contains(out.String(), "systemctl --user enable --now datashield-agent.service") {
		t.Fatalf("%v\n%s", r.calls, out.String())
	}
	if _, err := os.Stat(s.UnitPath()); !os.IsNotExist(err) {
		t.Fatal("wrote the unit")
	}
}

func TestSystemdStatus(t *testing.T) {
	r := (&stubRunner{}).on("systemctl --user show",
		reply{out: "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=\n"})
	env, bin := testEnv(t, "linux", r)
	s := mustNew(t, env).(*Systemd)
	st, err := s.Status()
	if err != nil || st.Installed || st.Loaded || st.Running || st.Detail != "inactive (dead)" {
		t.Fatalf("%+v %v", st, err)
	}
	if err := s.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	r.rules = nil
	r.on("systemctl --user show", reply{out: "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=777\nUnitFileState=enabled\n"})
	st, err = s.Status()
	if err != nil || !st.Installed || !st.Loaded || !st.Running || st.PID != 777 || st.Binary != bin ||
		st.Detail != "active (running)" || !strings.Contains(st.Logs, "journalctl --user") {
		t.Fatalf("%+v %v", st, err)
	}
	r.rules = nil
	r.on("systemctl --user show", reply{out: "Failed to connect to bus", code: 1})
	if _, err := s.Status(); err == nil {
		t.Fatal("a failed systemctl is an error")
	}
}

func TestSystemdUninstall(t *testing.T) {
	r := &stubRunner{}
	env, bin := testEnv(t, "linux", r)
	s := mustNew(t, env).(*Systemd)
	if err := s.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	r.on("systemctl --user disable", reply{code: 1}) // fine: maybe never enabled
	if err := s.Uninstall(); err != nil {
		t.Fatal(err)
	}
	want := "systemctl --user disable --now datashield-agent.service\nsystemctl --user daemon-reload"
	if strings.Join(r.calls, "\n") != want {
		t.Fatal(r.calls)
	}
	if _, err := os.Stat(s.UnitPath()); !os.IsNotExist(err) {
		t.Fatal("unit still there")
	}
}
