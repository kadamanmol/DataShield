//go:build unix

package secrets

import (
	"io/fs"
	"syscall"
)

// fileID identifies a file or folder independently of the path used to reach it.
type fileID struct {
	dev, ino uint64
	path     string
}

func idOf(path string, info fs.FileInfo) fileID {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)} // #nosec G115 -- device numbers are non-negative
	}
	return pathID(path)
}
