//go:build !unix && !windows

package mcpproxy

import (
	"os"
	"os/exec"
)

var forwardedSignals = []os.Signal{os.Interrupt}

func prepareCommand(*exec.Cmd) {}

// childTree ends the server on an interrupt where signals can't be forwarded.
type childTree struct{ cmd *exec.Cmd }

func newChildTree(cmd *exec.Cmd) *childTree { return &childTree{cmd: cmd} }

func (t *childTree) signal(os.Signal) { _ = t.cmd.Process.Kill() }

func (t *childTree) close() {}
