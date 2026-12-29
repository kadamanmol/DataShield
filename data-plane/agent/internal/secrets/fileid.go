package secrets

import "path/filepath"

// pathID falls back to the fully resolved path when the platform gives no inode.
func pathID(path string) fileID {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return fileID{path: path}
}
