//go:build !unix

package mcpproxy

import "os"

func exitCode(st *os.ProcessState) int {
	if st == nil || st.ExitCode() < 0 {
		return 1
	}
	return st.ExitCode()
}
