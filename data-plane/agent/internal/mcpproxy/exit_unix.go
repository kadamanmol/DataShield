//go:build unix

package mcpproxy

import (
	"os"
	"syscall"
)

// exitCode is the child's exit code, or 128 + the signal's number when a signal ended it, as a
// shell reports it.
func exitCode(st *os.ProcessState) int {
	if st == nil {
		return 1
	}
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return st.ExitCode()
}
