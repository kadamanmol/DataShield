package service

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Systemd is the Linux systemd user unit.
type Systemd struct{ Env Env }

// UnitPath is ~/.config/systemd/user/datashield-agent.service ($XDG_CONFIG_HOME when set).
func (s *Systemd) UnitPath() string {
	base := s.Env.ConfigHome
	if base == "" {
		base = filepath.Join(s.Env.Home, ".config")
	}
	return filepath.Join(base, "systemd", "user", UnitName)
}

// Unit is the user unit that runs `binary run` when the user's session starts. Like the
// LaunchAgent it always restarts the agent if it exits (Restart=always): the agent is meant to run
// continuously and retries transient failures, including refused credentials, on its own rather
// than exiting, so any exit should recover. RestartSec throttles a crash loop; `systemctl --user
// stop` (service uninstall) still stops it.
func Unit(binary string) []byte {
	return []byte(`# DataShield device agent for this user. Written by "datashield-agent service install";
# remove it with "datashield-agent service uninstall".
[Unit]
Description=DataShield device agent

[Service]
Type=simple
ExecStart=` + systemdQuote(binary) + ` run
Restart=always
RestartSec=60
Nice=10
NoNewPrivileges=true

[Install]
WantedBy=default.target
`)
}

// systemdQuote quotes a path for ExecStart: double quotes with \\ and \" escaped, and % and $
// doubled so systemd takes them as they are.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(s) + `"`
}

// systemdProgram reads the program back from a unit's ExecStart line, or "".
func systemdProgram(unit []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(unit))
	for sc.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "ExecStart=")
		if !ok {
			continue
		}
		if !strings.HasPrefix(v, `"`) {
			prog, _, _ := strings.Cut(v, " ")
			return prog
		}
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			c := v[i]
			switch {
			case c == '\\' && i+1 < len(v):
				i++
				b.WriteByte(v[i])
			case (c == '%' || c == '$') && i+1 < len(v) && v[i+1] == c:
				i++
				b.WriteByte(c)
			case c == '"':
				return b.String()
			default:
				b.WriteByte(c)
			}
		}
		return ""
	}
	return ""
}

func (s *Systemd) systemctl(args ...string) []string {
	return append([]string{"systemctl", "--user"}, args...)
}

// Install writes the unit, reloads systemd and enables and starts it (restarting an agent that
// was already running, so it picks up the new binary path).
func (s *Systemd) Install(binary string, opts Options) error {
	if err := checkInstall(s.Env, binary); err != nil {
		return err
	}
	unit := Unit(binary)
	reload := s.systemctl("daemon-reload")
	enable := s.systemctl("enable", "--now", UnitName)
	restart := s.systemctl("restart", UnitName)
	if opts.DryRun {
		printDryRun(opts.Out, s.UnitPath(), unit, [][]string{reload, enable, restart})
		return nil
	}
	_, wasActive, err := s.Env.Runner.Run("systemctl", "--user", "is-active", "--quiet", UnitName)
	if err != nil {
		return fmt.Errorf("systemctl: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.UnitPath()), 0o755); err != nil { // #nosec G301 -- systemd's usual mode for unit folders
		return err
	}
	if err := writeFileAtomic(s.UnitPath(), unit, 0o644); err != nil {
		return err
	}
	steps := [][]string{reload, enable}
	if wasActive == 0 {
		steps = append(steps, restart)
	}
	for _, c := range steps {
		if _, err := run(s.Env.Runner, c[0], c[1:]...); err != nil {
			if c[2] == "daemon-reload" {
				_ = os.Remove(s.UnitPath())
				return fmt.Errorf("%w (systemctl --user needs your own login session: not sudo or su)", err)
			}
			return err
		}
	}
	return nil
}

// Uninstall disables and stops the unit, removes it and reloads systemd.
func (s *Systemd) Uninstall() error {
	if _, _, err := s.Env.Runner.Run("systemctl", "--user", "disable", "--now", UnitName); err != nil {
		return fmt.Errorf("systemctl: %w", err)
	}
	if err := os.Remove(s.UnitPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, _, _ = s.Env.Runner.Run("systemctl", "--user", "daemon-reload")
	return nil
}

// Status reads the unit file and `systemctl --user show`.
func (s *Systemd) Status() (State, error) {
	st := State{Kind: "systemd user unit", Name: UnitName, Definition: s.UnitPath(),
		Logs: "journalctl --user -u " + UnitName}
	raw, err := os.ReadFile(s.UnitPath())
	switch {
	case err == nil:
		st.Installed = true
		st.Binary = systemdProgram(raw)
	case !errors.Is(err, os.ErrNotExist):
		return st, err
	}
	out, code, err := s.Env.Runner.Run("systemctl", "--user", "show", UnitName,
		"--property=LoadState,ActiveState,SubState,MainPID,UnitFileState")
	if err != nil {
		return st, fmt.Errorf("systemctl: %w", err)
	}
	if code != 0 {
		return st, cmdError("systemctl --user show", out, code)
	}
	props := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			props[k] = strings.TrimSpace(v)
		}
	}
	st.Loaded = props["UnitFileState"] == "enabled"
	st.Running = props["ActiveState"] == "active"
	st.Detail = props["ActiveState"]
	if sub := props["SubState"]; sub != "" && sub != st.Detail {
		st.Detail += " (" + sub + ")"
	}
	if pid, err := strconv.Atoi(props["MainPID"]); err == nil {
		st.PID = pid
	}
	return st, nil
}
