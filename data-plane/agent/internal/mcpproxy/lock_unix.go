//go:build unix

package mcpproxy

import (
	"os"
	"syscall"
)

// lockPath takes an exclusive lock on a lock file (made 0600 if missing), so the proxy
// processes of several servers and an upload don't write the queue at the same time.
func lockPath(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- the agent's own lock file
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits an int
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115
		_ = f.Close()
	}, nil
}
