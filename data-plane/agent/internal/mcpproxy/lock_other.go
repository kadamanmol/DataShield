//go:build !unix && !windows

package mcpproxy

import "sync"

var lockMu sync.Mutex

// lockPath is a process-wide lock where file locks aren't available (the agent ships for macOS).
func lockPath(string) (func(), error) {
	lockMu.Lock()
	return lockMu.Unlock, nil
}
