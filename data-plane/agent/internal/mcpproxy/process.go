package mcpproxy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"
)

// drainWait is how long the proxy keeps passing the server's output on after the server exits
// (a process it started may still hold its output open).
const drainWait = 2 * time.Second

// Command is the real MCP server the proxy starts.
type Command struct {
	Path string   // as written in the tool's config; may be a whole command line (see Resolve)
	Args []string // its args
	Env  []string // nil: this process's environment
}

// Resolve turns a config "command" that holds a whole command line ("npx -y pkg", as some
// configs write it) into a program and args, the way discovery reads it: leading VAR=value
// words become environment settings. A command that names an existing file or a program on
// PATH is left alone.
func (c Command) Resolve() Command {
	p := strings.TrimSpace(c.Path)
	if !strings.ContainsAny(p, " \t") {
		return c
	}
	if _, err := os.Stat(p); err == nil {
		return c
	}
	if _, err := exec.LookPath(p); err == nil {
		return c
	}
	fields := strings.Fields(p)
	out := Command{Args: nil, Env: c.Env}
	for len(fields) > 0 && strings.Contains(fields[0], "=") {
		if out.Env == nil {
			out.Env = os.Environ()
		}
		out.Env = append(out.Env, fields[0])
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return c
	}
	out.Path = fields[0]
	out.Args = append(append([]string{}, fields[1:]...), c.Args...)
	return out
}

// notifySignals asks for the signals Run passes on to the server; tests replace it.
var notifySignals = func(c chan<- os.Signal) { signal.Notify(c, forwardedSignals...) }

// Run starts the server as a child, pumps messages through p between the streams and the child,
// passes the child's stderr through, passes signals on to it and returns the child's exit code
// (on Unix 128 + the signal's number when a signal ended it). A server that can't be started
// gives 127 and the error.
//
// Signals: on Unix SIGINT, SIGTERM, SIGHUP and SIGQUIT are forwarded to the child. Windows has no
// such signals: the server runs in its own process group and job object; Ctrl-C, Ctrl-Break or a
// console close sends it Ctrl-Break, and if it is still running a few seconds later its whole
// process tree is ended. When the proxy exits (or is killed) on Windows, whatever the server
// started and left running is ended too.
func Run(p *Proxy, c Command, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	c = c.Resolve()
	cmd := exec.Command(c.Path, c.Args...) // #nosec G204 -- the MCP server the user configured in their AI tool
	cmd.Env = c.Env
	cmd.Stderr = stderr
	prepareCommand(cmd)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return 127, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return 127, err
	}
	cmd.Stdout = outW
	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return 127, fmt.Errorf("cannot start the MCP server: %w", err)
	}
	_ = outW.Close() // the child holds its own copy; EOF comes when it (and its children) close it
	tree := newChildTree(cmd)
	defer tree.close()

	sigs := make(chan os.Signal, 4)
	notifySignals(sigs)
	defer signal.Stop(sigs)
	stopSignals := make(chan struct{})
	defer close(stopSignals)
	go func() {
		for {
			select {
			case s := <-sigs:
				tree.signal(s)
			case <-stopSignals:
				return
			}
		}
	}()

	pumped := make(chan error, 1)
	go func() { pumped <- p.Pump(stdin, stdout, serverIn, outR) }()
	waitErr := cmd.Wait()
	select {
	case <-pumped:
	case <-time.After(drainWait):
	}
	_ = outR.Close()
	if waitErr != nil {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) {
			return 1, waitErr
		}
	}
	return exitCode(cmd.ProcessState), nil
}
