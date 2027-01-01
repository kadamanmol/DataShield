package service

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// plistTemplate is packaging/macos/dev.datashield.agent.plist (a test keeps the two the same);
// __AGENT_PATH__ and __LOG_DIR__ are filled in.
//
//go:embed dev.datashield.agent.plist
var plistTemplate string

// Launchd is the macOS LaunchAgent.
type Launchd struct{ Env Env }

// PlistPath is ~/Library/LaunchAgents/dev.datashield.agent.plist.
func (l *Launchd) PlistPath() string {
	return filepath.Join(l.Env.Home, "Library", "LaunchAgents", Label+".plist")
}

// LogDir is ~/Library/Logs/DataShield.
func (l *Launchd) LogDir() string { return filepath.Join(l.Env.Home, "Library", "Logs", "DataShield") }

func (l *Launchd) domain() string  { return fmt.Sprintf("gui/%d", l.Env.UID) }
func (l *Launchd) service() string { return l.domain() + "/" + Label }

// Plist is the LaunchAgent that runs `binary run` at login and logs to logDir/agent.log.
func Plist(binary, logDir string) []byte {
	r := strings.NewReplacer("__AGENT_PATH__", xmlText(binary), "__LOG_DIR__", xmlText(logDir))
	return []byte(r.Replace(plistTemplate))
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Install writes the plist and loads it into the user's login session (launchctl bootstrap).
func (l *Launchd) Install(binary string, opts Options) error {
	if err := checkInstall(l.Env, binary); err != nil {
		return err
	}
	plist := Plist(binary, l.LogDir())
	bootout := []string{"launchctl", "bootout", l.service()}
	bootstrap := []string{"launchctl", "bootstrap", l.domain(), l.PlistPath()}
	if opts.DryRun {
		printDryRun(opts.Out, l.PlistPath(), plist, [][]string{bootout, bootstrap})
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.PlistPath()), 0o755); err != nil { // #nosec G301 -- ~/Library/LaunchAgents is normally 0755
		return err
	}
	if err := os.MkdirAll(l.LogDir(), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(l.PlistPath(), plist, 0o644); err != nil {
		return err
	}
	// Unload an earlier copy first (it may point at another binary); "not loaded" is fine.
	if _, _, err := l.Env.Runner.Run(bootout[0], bootout[1:]...); err != nil {
		return fmt.Errorf("launchctl: %w", err)
	}
	// launchd can refuse a bootstrap for a moment right after a bootout, so try three times.
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			l.Env.Sleep(time.Second)
		}
		if _, err = run(l.Env.Runner, bootstrap[0], bootstrap[1:]...); err == nil {
			return nil
		}
	}
	// Don't leave a plist that would start at the next login after a failed install.
	_ = os.Remove(l.PlistPath())
	return fmt.Errorf("%w (run this from a terminal in your own login session, not over ssh or with sudo)", err)
}

// Uninstall stops the agent (launchctl bootout) and removes the plist. Logs stay.
func (l *Launchd) Uninstall() error {
	if _, _, err := l.Env.Runner.Run("launchctl", "bootout", l.service()); err != nil {
		return fmt.Errorf("launchctl: %w", err)
	}
	if err := os.Remove(l.PlistPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Status reads the plist and `launchctl print gui/<uid>/dev.datashield.agent`.
func (l *Launchd) Status() (State, error) {
	st := State{Kind: "LaunchAgent", Name: Label, Definition: l.PlistPath(),
		Logs: filepath.Join(l.LogDir(), "agent.log")}
	raw, err := os.ReadFile(l.PlistPath())
	switch {
	case err == nil:
		st.Installed = true
		st.Binary = plistProgram(raw)
	case !errors.Is(err, os.ErrNotExist):
		return st, err
	}
	out, code, err := l.Env.Runner.Run("launchctl", "print", l.service())
	if err != nil {
		return st, fmt.Errorf("launchctl: %w", err)
	}
	if code != 0 {
		st.Detail = "not loaded"
		return st, nil
	}
	st.Loaded = true
	st.Detail, st.PID = parseLaunchctlPrint(out)
	st.Running = st.Detail == "running"
	return st, nil
}

// parseLaunchctlPrint reads the service's own "state = ..." and "pid = ..." lines (one tab in;
// deeper lines belong to nested sections).
func parseLaunchctlPrint(out []byte) (state string, pid int) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "\t\t") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		switch k {
		case "state":
			if state == "" {
				state = v
			}
		case "pid":
			if n, err := strconv.Atoi(v); err == nil && pid == 0 {
				pid = n
			}
		}
	}
	return state, pid
}

// plistProgram is the first string of ProgramArguments, or "".
func plistProgram(raw []byte) string {
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.Strict = false
	var key, elem string
	inArgs := false
	for {
		tok, err := d.Token()
		if err == io.EOF || err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			elem = t.Name.Local
			if elem == "array" && key == "ProgramArguments" {
				inArgs = true
			}
		case xml.EndElement:
			if t.Name.Local == "array" && inArgs {
				return ""
			}
			elem = ""
		case xml.CharData:
			switch {
			case elem == "key":
				key = string(t)
			case elem == "string" && inArgs:
				return string(t)
			}
		}
	}
}
