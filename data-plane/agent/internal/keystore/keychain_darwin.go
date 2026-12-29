//go:build darwin

package keystore

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os/exec"
	"strings"
)

const (
	service = "dev.datashield.agent"
	account = "device-key"
)

// Keychain stores the key's seed as a generic password item in the user's login Keychain.
type Keychain struct{}

// Default returns the platform key store.
func Default() Store { return Keychain{} }

func (Keychain) Save(key ed25519.PrivateKey) error {
	seed := base64.StdEncoding.EncodeToString(key.Seed())
	// -U updates an existing item; -T "" means no other app gets silent access.
	// #nosec G204 -- fixed binary and arguments; the seed is passed as an argument, never to a shell.
	cmd := exec.Command("/usr/bin/security", "add-generic-password",
		"-U", "-s", service, "-a", account, "-T", "", "-w", seed)
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New("keychain: could not save device key: " + strings.TrimSpace(string(out)))
	}
	return nil
}

func (Keychain) Load() (ed25519.PrivateKey, error) {
	// #nosec G204 -- fixed binary and arguments.
	out, err := exec.Command("/usr/bin/security", "find-generic-password",
		"-s", service, "-a", account, "-w").Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 44 { // errSecItemNotFound
			return nil, ErrNotFound
		}
		return nil, errors.New("keychain: could not read device key")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, errors.New("keychain: stored device key is not valid")
	}
	return seedToKey(seed)
}

func (Keychain) Delete() error {
	// #nosec G204 -- fixed binary and arguments.
	err := exec.Command("/usr/bin/security", "delete-generic-password",
		"-s", service, "-a", account).Run()
	var exitErr *exec.ExitError
	if err != nil && !(errors.As(err, &exitErr) && exitErr.ExitCode() == 44) {
		return errors.New("keychain: could not delete device key")
	}
	return nil
}
