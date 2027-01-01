//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"runtime"
)

// defaultEnv is this user on macOS or Linux. root is marked Privileged, so Install refuses it.
func defaultEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	env := Env{
		GOOS:       runtime.GOOS,
		Home:       home,
		UID:        os.Getuid(),
		Privileged: os.Geteuid() == 0,
		TempDirs:   defaultTempDirs(),
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(x) {
		env.ConfigHome = x
	}
	return env, nil
}
