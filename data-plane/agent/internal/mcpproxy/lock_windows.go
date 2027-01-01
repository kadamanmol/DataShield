//go:build windows

package mcpproxy

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	procLockFileEx   = modkernel32.NewProc("LockFileEx")
	procUnlockFileEx = modkernel32.NewProc("UnlockFileEx")
)

const lockfileExclusiveLock = 0x2 // LOCKFILE_EXCLUSIVE_LOCK; without LOCKFILE_FAIL_IMMEDIATELY it waits

// lockPath takes an exclusive lock on a lock file (made 0600 if missing) with LockFileEx, so the
// proxy processes of several servers and an upload don't write the queue at the same time. The
// lock covers the file's first byte, which nothing writes; Windows drops it if the process dies.
func lockPath(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- the agent's own lock file
	if err != nil {
		return nil, err
	}
	ol := new(syscall.Overlapped)
	r, _, e := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(ol)))
	if r == 0 {
		_ = f.Close()
		return nil, e
	}
	return func() {
		_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(ol)))
		_ = f.Close()
	}, nil
}
