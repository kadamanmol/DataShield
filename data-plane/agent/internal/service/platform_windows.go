//go:build windows

package service

import (
	"os"
	"os/user"
	"runtime"
)

// Well-known SIDs of accounts that are not a person: SYSTEM, LOCAL SERVICE, NETWORK SERVICE.
var serviceSIDs = map[string]bool{"S-1-5-18": true, "S-1-5-19": true, "S-1-5-20": true}

// defaultEnv is this Windows user. SYSTEM and the service accounts are marked Privileged, so
// Install refuses them; an administrator's own account is fine, because the task runs with the
// least privileges.
func defaultEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	u, err := user.Current()
	if err != nil {
		return Env{}, err
	}
	return Env{
		GOOS:       runtime.GOOS,
		Home:       home,
		UID:        -1,
		User:       u.Username,
		Privileged: serviceSIDs[u.Uid],
		TempDirs:   defaultTempDirs(),
	}, nil
}
