//go:build unix

package mcpproxy

import (
	"os"
	"os/exec"
	"syscall"
)

var forwardedSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

func prepareCommand(*exec.Cmd) {}

// childTree forwards signals to the server; on Unix the server handles its own children.
type childTree struct{ cmd *exec.Cmd }

func newChildTree(cmd *exec.Cmd) *childTree { return &childTree{cmd: cmd} }

func (t *childTree) signal(s os.Signal) { _ = t.cmd.Process.Signal(s) }

func (t *childTree) close() {}
