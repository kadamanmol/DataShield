//go:build !unix

package secrets

import "io/fs"

// fileID identifies a file or folder independently of the path used to reach it.
type fileID struct {
	dev, ino uint64
	path     string
}

func idOf(path string, _ fs.FileInfo) fileID { return pathID(path) }
