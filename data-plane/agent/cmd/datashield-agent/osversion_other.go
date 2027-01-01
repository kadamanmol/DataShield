//go:build !windows

package main

import (
	"os"
	"runtime"
)

// otherOSVersion names a Linux distribution from /etc/os-release ("Ubuntu 24.04.1 LTS"); ""
// elsewhere (macOS reads sw_vers in main.go).
func otherOSVersion() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		f, err := os.Open(p) // #nosec G304 -- fixed system file
		if err != nil {
			continue
		}
		v := parseOSRelease(f)
		_ = f.Close()
		if v != "" {
			return v
		}
	}
	return "Linux"
}
