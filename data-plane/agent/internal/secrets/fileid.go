package secrets

import (
	"path/filepath"
	"runtime"
	"strings"
)

// pathID falls back to the fully resolved path when the platform gives no inode. Windows paths
// are compared without case, as its file systems do.
func pathID(path string) fileID {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return fileID{path: path}
}
