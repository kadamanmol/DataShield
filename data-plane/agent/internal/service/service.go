// Package service starts the agent (`datashield-agent run`) in the background for the signed-in
// user, at login, on each operating system:
//
//   - macOS: the LaunchAgent dev.datashield.agent in ~/Library/LaunchAgents, loaded with
//     `launchctl bootstrap gui/<uid>`; logs in ~/Library/Logs/DataShield/agent.log.
//   - Linux: the systemd user unit datashield-agent.service in ~/.config/systemd/user, started
//     with `systemctl --user enable --now`; logs in the user journal.
//   - Windows: the per-user Scheduled Task "DataShield Agent", started at logon, made with
//     `schtasks.exe /Create /XML`.
//
// The service always runs as the user, never as root or SYSTEM, and points at the agent binary
// where it is (nothing is copied). The three implementations build on every system, so their
// files are tested everywhere; the build-tagged platform_*.go files pick the one for this
// system and read who is running it. Every command goes through an injectable Runner.
package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Names of the service on each system.
const (
	Label    = "dev.datashield.agent"     // macOS LaunchAgent
	UnitName = "datashield-agent.service" // Linux systemd user unit
	TaskName = "DataShield Agent"         // Windows Scheduled Task
)

// Service installs, removes and reports the background agent.
type Service interface {
	// Install writes the service definition for binary (an absolute path to the agent) and
	// starts it. Installing again replaces the definition and restarts the agent.
	Install(binary string, opts Options) error
	// Uninstall stops the agent and removes the definition. Nothing installed is not an error.
	Uninstall() error
	// Status reads the definition and asks the system whether the agent runs.
	Status() (State, error)
}

// Options change one Install.
type Options struct {
	// DryRun prints the definition and the commands to Out and changes nothing.
	DryRun bool
	Out    io.Writer
}

// State is what Status found.
type State struct {
	Kind       string // "LaunchAgent", "systemd user unit" or "Scheduled Task"
	Name       string // Label, UnitName or TaskName
	Definition string // the plist or unit file; "" for the Scheduled Task
	Installed  bool   // the definition exists
	Binary     string // the program it starts, read from the definition ("" if unknown)
	Loaded     bool   // the system knows the service (launchd loaded it, systemd enabled it, the task exists)
	Running    bool
	PID        int    // 0 when unknown
	Detail     string // the system's own word for the state, for example "running" or "inactive"
	Logs       string // where the agent's log goes
}

// Runner runs a system command. err is set only when the command could not run at all; a
// command that ran and failed gives its exit code.
type Runner interface {
	Run(name string, args ...string) (out []byte, code int, err error)
}

// ExecRunner runs commands for real.
type ExecRunner struct{}

// Run runs name with args and returns its combined output.
func (ExecRunner) Run(name string, args ...string) ([]byte, int, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed system tools with arguments built here
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out, exit.ExitCode(), nil
	}
	if err != nil {
		return out, -1, err
	}
	return out, 0, nil
}

// Env is who and where the service is installed for. Default fills it in for this system.
type Env struct {
	GOOS       string
	Home       string
	ConfigHome string // Linux: $XDG_CONFIG_HOME, default Home/.config
	UID        int    // macOS: the gui/<uid> domain
	User       string // Windows: DOMAIN\user, the task's principal
	// Privileged is true for root (macOS, Linux) and for SYSTEM or a service account (Windows):
	// Install refuses, because the service must run as the user.
	Privileged bool
	// TempDirs are folders the binary must not be in (a download or `go run` folder would
	// disappear and take the service with it).
	TempDirs []string
	Runner   Runner
	// Sleep waits between retries; replaceable in tests.
	Sleep func(time.Duration)
}

// New returns the implementation for env.GOOS.
func New(env Env) (Service, error) {
	if env.Runner == nil {
		env.Runner = ExecRunner{}
	}
	if env.Sleep == nil {
		env.Sleep = time.Sleep
	}
	if env.Home == "" {
		return nil, errors.New("no home folder")
	}
	switch env.GOOS {
	case "darwin":
		return &Launchd{Env: env}, nil
	case "linux":
		return &Systemd{Env: env}, nil
	case "windows":
		return &Schtasks{Env: env}, nil
	}
	return nil, fmt.Errorf("a background service is not supported on %s", env.GOOS)
}

// Default returns the implementation for this system and user.
func Default() (Service, error) {
	env, err := defaultEnv()
	if err != nil {
		return nil, err
	}
	return New(env)
}

// defaultTempDirs lists the usual temporary folders of every system, plus this process's.
func defaultTempDirs() []string {
	dirs := []string{os.TempDir(), "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp",
		"/var/folders", "/private/var/folders", "/dev/shm"}
	for _, v := range []string{"TMPDIR", "TEMP", "TMP"} {
		if d := os.Getenv(v); d != "" {
			dirs = append(dirs, d)
		}
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			dirs = append(dirs, filepath.Join(d, "Temp"))
		}
		if d := os.Getenv("SystemRoot"); d != "" {
			dirs = append(dirs, filepath.Join(d, "Temp"))
		}
	}
	return dirs
}

// CheckBinary refuses a binary the service can't rely on: not absolute, missing, not a file,
// not executable, inside a temporary folder, or with a line break or control character in its
// path (it goes into the service file).
func CheckBinary(env Env, binary string) error {
	if binary == "" || !filepath.IsAbs(binary) {
		return fmt.Errorf("the agent's path %q is not absolute", binary)
	}
	for _, r := range binary {
		if r < 0x20 || r == 0x7f {
			return errors.New("the agent's path has a control character in it; move the agent to a plain folder")
		}
	}
	fi, err := os.Stat(binary)
	if err != nil {
		return fmt.Errorf("the agent is not at %s: %w", binary, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", binary)
	}
	// The file system here decides: Windows has no executable bit, and macOS and Windows
	// compare names without case by default.
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", binary)
	}
	fold := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	for _, p := range pathForms(binary) {
		for _, d := range env.TempDirs {
			for _, dd := range pathForms(d) {
				if within(p, dd, fold) {
					return fmt.Errorf("the agent is in a temporary folder (%s), which the system may empty; "+
						"move it to a lasting place (on a Mac, install the DataShield Agent package) and run this again from there", d)
				}
			}
		}
	}
	return nil
}

// pathForms is p cleaned and, when it resolves, with its links followed (/tmp is
// /private/tmp on a Mac).
func pathForms(p string) []string {
	if p == "" {
		return nil
	}
	out := []string{filepath.Clean(p)}
	if r, err := filepath.EvalSymlinks(p); err == nil && r != out[0] {
		out = append(out, r)
	}
	return out
}

// within reports whether path is dir or inside it.
func within(path, dir string, fold bool) bool {
	if fold {
		path, dir = strings.ToLower(path), strings.ToLower(dir)
	}
	dir = strings.TrimRight(dir, `/\`)
	if dir == "" {
		return false // never treat the whole disk as a temporary folder
	}
	return path == dir || strings.HasPrefix(path, dir+"/") || strings.HasPrefix(path, dir+`\`)
}

func checkInstall(env Env, binary string) error {
	if env.Privileged {
		return errors.New("run this as yourself, not as root or an administrator service account (no sudo): " +
			"the agent runs as you and reads only what you can read")
	}
	return CheckBinary(env, binary)
}

// writeFileAtomic writes data to path through a temporary file in the same folder.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".datashield-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // #nosec G104 -- gone already after the rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// cmdError describes a failed command with its output, trimmed.
func cmdError(what string, out []byte, code int) error {
	msg := strings.TrimSpace(string(out))
	if len(msg) > 500 {
		msg = msg[:500] + "..."
	}
	if msg == "" {
		return fmt.Errorf("%s failed (exit %d)", what, code)
	}
	return fmt.Errorf("%s failed (exit %d): %s", what, code, msg)
}

// run runs a command and turns a non-zero exit into an error.
func run(r Runner, name string, args ...string) ([]byte, error) {
	out, code, err := r.Run(name, args...)
	if err != nil {
		return out, fmt.Errorf("%s: %w", name, err)
	}
	if code != 0 {
		return out, cmdError(name+" "+strings.Join(args, " "), out, code)
	}
	return out, nil
}

// printDryRun shows what Install would do.
func printDryRun(w io.Writer, file string, content []byte, commands [][]string) {
	if w == nil {
		w = io.Discard
	}
	if file != "" {
		fmt.Fprintf(w, "Would write %s:\n\n%s\n", file, content)
	} else {
		fmt.Fprintf(w, "Would register:\n\n%s\n", content)
	}
	fmt.Fprintln(w, "Then run:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %s\n", quoteCommand(c))
	}
}

func quoteCommand(c []string) string {
	parts := make([]string, len(c))
	for i, a := range c {
		if a == "" || strings.ContainsAny(a, " \t\"'\\$") {
			parts[i] = fmt.Sprintf("%q", a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}
