package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"datashield/agent/internal/config"
	"datashield/agent/internal/service"
)

const serviceUsage = `Run the agent in the background, as you, from login on.

Usage:
  datashield-agent service install [--dry-run]   start "datashield-agent run" at login, and now
  datashield-agent service uninstall             stop it and stop starting it at login
  datashield-agent service status                show whether it is installed and running

The service runs this copy of the agent where it is (nothing is copied), so install the agent in
a lasting place first (on a Mac, the DataShield Agent package puts it in
/Applications/DataShield Agent). Enroll before installing. Never use sudo: the service runs as
you. --dry-run prints the service file and the commands and changes nothing.

  macOS    LaunchAgent dev.datashield.agent, logs in ~/Library/Logs/DataShield/agent.log
  Linux    systemd user unit datashield-agent.service, logs in journalctl --user
  Windows  Scheduled Task "DataShield Agent", started when you log on
`

// Replaceable in tests, so they never touch launchd, systemd or the Task Scheduler.
var (
	newService = service.Default
	executable = os.Executable
)

// serviceMain runs `datashield-agent service ...` and returns the exit code.
func serviceMain(args []string, stdout, stderr io.Writer) int {
	err := cmdService(args, stdout, stderr)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errServiceUsage):
		return 2
	}
	fmt.Fprintln(stderr, "error:", err)
	return 1
}

func cmdService(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, serviceUsage)
		return errServiceUsage
	}
	switch args[0] {
	case "install":
		return cmdServiceInstall(args[1:], stdout, stderr)
	case "uninstall", "status":
		if len(args) > 1 {
			fmt.Fprint(stderr, serviceUsage)
			return errServiceUsage
		}
		svc, err := newService()
		if err != nil {
			return err
		}
		if args[0] == "uninstall" {
			return serviceUninstall(svc, stdout)
		}
		return serviceStatus(svc, stdout)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, serviceUsage)
		return nil
	}
	fmt.Fprintf(stderr, "unknown service command %q\n\n%s", args[0], serviceUsage)
	return errServiceUsage
}

// errServiceUsage means the service usage was printed: exit 2.
var errServiceUsage = errors.New("service usage")

func cmdServiceInstall(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("service install", stderr)
	dryRun := fs.Bool("dry-run", false, "print the service file and the commands; change nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fmt.Fprint(stderr, serviceUsage)
		return errServiceUsage
	}
	bin, err := thisBinary()
	if err != nil {
		return err
	}
	cfgPath, err := config.DefaultPath()
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	switch {
	case errors.Is(err, config.ErrNotEnrolled) && !*dryRun:
		return fmt.Errorf("this device is not enrolled yet, so the agent would stop at once; first run: %q enroll --server URL --token TOKEN", bin)
	case err != nil && !errors.Is(err, config.ErrNotEnrolled):
		return err
	}
	svc, err := newService()
	if err != nil {
		return err
	}
	if err := svc.Install(bin, service.Options{DryRun: *dryRun, Out: stdout}); err != nil {
		return err
	}
	if *dryRun {
		return nil
	}
	st, err := svc.Status()
	if err != nil {
		fmt.Fprintln(stdout, "Installed the background agent; it starts at login.")
		return nil
	}
	fmt.Fprintf(stdout, "Installed the %s %s: the agent starts at login and was started now.\n", st.Kind, st.Name)
	fmt.Fprintf(stdout, "Program: %s\nLogs:    %s\n", bin, st.Logs)
	var settings config.ScanSettings
	if cfg.Scan != nil {
		settings = *cfg.Scan
	}
	every, _ := settings.ScanInterval()
	fmt.Fprintf(stdout, "It sends a heartbeat every 5 minutes and scans at start and every %s "+
		`("scan": {"interval_hours": N} in %s changes it).`+"\n", hours(every.Hours()), cfgPath)
	if runtime.GOOS == "linux" {
		fmt.Fprintln(stdout, "systemd stops user services when you log out; to keep it running, run: loginctl enable-linger")
	}
	return nil
}

func hours(h float64) string {
	if h == 1 {
		return "hour"
	}
	return fmt.Sprintf("%g hours", h)
}

// thisBinary is the running agent's absolute path, with links followed, so the service keeps
// working when a link to it changes.
func thisBinary() (string, error) {
	p, err := executable()
	if err != nil {
		return "", fmt.Errorf("could not find this program's path: %w", err)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Abs(p)
}

func serviceUninstall(svc service.Service, stdout io.Writer) error {
	before, err := svc.Status()
	if err != nil {
		return err
	}
	if err := svc.Uninstall(); err != nil {
		return err
	}
	if !before.Installed && !before.Loaded {
		fmt.Fprintln(stdout, "The background agent was not installed; nothing to remove.")
		return nil
	}
	fmt.Fprintf(stdout, "Removed the %s %s: the agent stopped and no longer starts at login.\n", before.Kind, before.Name)
	fmt.Fprintln(stdout, "Enrollment, keys, settings and logs are kept; \"service install\" starts it again.")
	return nil
}

func serviceStatus(svc service.Service, stdout io.Writer) error {
	st, err := svc.Status()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Service: %s %s\n", st.Kind, st.Name)
	if !st.Installed && !st.Loaded {
		fmt.Fprintln(stdout, "State:   not installed (datashield-agent service install)")
		return nil
	}
	if st.Definition != "" {
		fmt.Fprintf(stdout, "File:    %s\n", st.Definition)
	}
	if st.Binary != "" {
		fmt.Fprintf(stdout, "Runs:    %s run\n", st.Binary)
	}
	state := st.Detail
	switch {
	case st.Running && st.PID > 0:
		state = fmt.Sprintf("running (pid %d)", st.PID)
	case st.Running:
		state = "running"
	case st.Installed && !st.Loaded && st.Kind == "LaunchAgent":
		state = "installed, not loaded (it starts at the next login, or run service install again)"
	case state == "":
		state = "not running"
	}
	fmt.Fprintf(stdout, "State:   %s\n", state)
	fmt.Fprintf(stdout, "Logs:    %s\n", st.Logs)
	if st.Binary != "" {
		if _, err := os.Stat(st.Binary); err != nil {
			fmt.Fprintln(stdout, "Warning: the program it runs is gone; run \"service install\" again from where the agent is now.")
		} else if me, err := thisBinary(); err == nil && !samePath(me, st.Binary) {
			fmt.Fprintf(stdout, "Note:    it runs another copy of the agent than this one (%s).\n", me)
		}
	}
	return nil
}

func samePath(a, b string) bool {
	if a == b {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}
