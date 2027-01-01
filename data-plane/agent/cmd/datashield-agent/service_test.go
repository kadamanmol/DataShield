package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"datashield/agent/internal/config"
	"datashield/agent/internal/service"
)

// fakeService records what the command asked for.
type fakeService struct {
	installed   string
	opts        service.Options
	uninstalled int
	state       service.State
	installErr  error
}

func (f *fakeService) Install(bin string, opts service.Options) error {
	if f.installErr != nil {
		return f.installErr
	}
	f.installed, f.opts = bin, opts
	if opts.DryRun {
		_, _ = opts.Out.Write([]byte("Would write the plist\n"))
		return nil
	}
	f.state.Installed, f.state.Loaded, f.state.Running, f.state.Binary = true, true, true, bin
	return nil
}

func (f *fakeService) Uninstall() error {
	f.uninstalled++
	f.state = service.State{Kind: f.state.Kind, Name: f.state.Name, Logs: f.state.Logs}
	return nil
}

func (f *fakeService) Status() (service.State, error) { return f.state, nil }

// serviceSetup points the settings file at a temporary home and the command at a fake service
// and a fake agent binary.
func serviceSetup(t *testing.T, enrolled bool) (*fakeService, string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("USERPROFILE", home)
	cfgPath, err := config.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if enrolled {
		scan := &config.ScanSettings{IntervalHours: 2}
		if err := config.Save(cfgPath, config.Config{ServerURL: "https://x.example", DeviceID: "d", CredentialID: "c", Scan: scan}); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(home, "DataShield Agent", "datashield-agent")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "agent-link")
	if err := os.Symlink(bin, link); err != nil {
		link = bin // no links here (Windows without developer mode)
	}
	f := &fakeService{state: service.State{Kind: "LaunchAgent", Name: "dev.datashield.agent", Logs: "/logs/agent.log"}}
	oldNew, oldExe := newService, executable
	newService = func() (service.Service, error) { return f, nil }
	executable = func() (string, error) { return link, nil }
	t.Cleanup(func() { newService, executable = oldNew, oldExe })
	return f, bin, cfgPath
}

func TestServiceInstallPointsAtThisBinary(t *testing.T) {
	f, bin, cfgPath := serviceSetup(t, true)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"service", "install"}, &out, &errOut); code != 0 {
		t.Fatalf("code %d: %s", code, errOut.String())
	}
	realBin, _ := filepath.EvalSymlinks(bin)
	if f.installed != realBin || f.opts.DryRun {
		t.Fatalf("installed %q (want the link followed to %q)", f.installed, realBin)
	}
	s := out.String()
	for _, want := range []string{"Installed the LaunchAgent dev.datashield.agent", "/logs/agent.log", "every 2 hours", cfgPath} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestServiceInstallNeedsEnrollmentExceptDryRun(t *testing.T) {
	f, _, _ := serviceSetup(t, false)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"service", "install"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "not enrolled") {
		t.Fatalf("code %d: %s", code, errOut.String())
	}
	if f.installed != "" {
		t.Fatal("installed without enrollment")
	}
	out.Reset()
	if code := realMain([]string{"service", "install", "--dry-run"}, &out, &errOut); code != 0 || !f.opts.DryRun ||
		!strings.Contains(out.String(), "Would write") || strings.Contains(out.String(), "Installed") {
		t.Fatalf("dry run: code %d, %s", code, out.String())
	}
}

func TestServiceInstallError(t *testing.T) {
	f, _, _ := serviceSetup(t, true)
	f.installErr = errors.New("the agent is in a temporary folder")
	var out, errOut bytes.Buffer
	if code := realMain([]string{"service", "install"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "temporary folder") {
		t.Fatalf("code %d: %s", code, errOut.String())
	}
}

func TestServiceStatusAndUninstall(t *testing.T) {
	f, bin, _ := serviceSetup(t, true)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"service", "status"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "not installed") {
		t.Fatalf("code %d: %s", code, out.String())
	}
	out.Reset()
	if code := realMain([]string{"service", "uninstall"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "nothing to remove") {
		t.Fatalf("code %d: %s", code, out.String())
	}

	if code := realMain([]string{"service", "install"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	f.state.PID, f.state.Definition = 4242, "/h/Library/LaunchAgents/dev.datashield.agent.plist"
	out.Reset()
	if code := realMain([]string{"service", "status"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	s := out.String()
	for _, want := range []string{"running (pid 4242)", "dev.datashield.agent.plist", "run\n", "/logs/agent.log"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "Warning") || strings.Contains(s, "another copy") {
		t.Fatalf("unexpected note:\n%s", s)
	}
	// The program moved: status says so.
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_ = realMain([]string{"service", "status"}, &out, &errOut)
	if !strings.Contains(out.String(), "program it runs is gone") {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := realMain([]string{"service", "uninstall"}, &out, &errOut); code != 0 || f.uninstalled != 2 ||
		!strings.Contains(out.String(), "Removed the LaunchAgent") {
		t.Fatalf("code %d: %s", code, out.String())
	}
}

func TestServiceUsage(t *testing.T) {
	serviceSetup(t, true)
	var out, errOut bytes.Buffer
	for _, args := range [][]string{{"service"}, {"service", "nope"}, {"service", "status", "x"}, {"service", "install", "x"}} {
		errOut.Reset()
		if code := realMain(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "service install") {
			t.Errorf("%v: code %d", args, code)
		}
	}
	out.Reset()
	if code := realMain([]string{"service", "help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Scheduled Task") {
		t.Fatalf("help: %d", code)
	}
	if code := realMain([]string{"service", "install", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("install -h: %d", code)
	}
}
