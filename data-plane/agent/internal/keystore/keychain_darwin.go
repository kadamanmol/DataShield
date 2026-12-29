//go:build darwin

package keystore

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os/exec"
	"strings"
	"time"
)

const (
	service            = "dev.datashield.agent"
	account            = "device-key"
	fingerprintAccount = "fingerprint-key"
)

// Keychain stores the device key's seed and the fingerprint key as two generic password items
// in the user's login Keychain (service dev.datashield.agent, accounts device-key and
// fingerprint-key).
type Keychain struct{}

// Default returns the platform key store.
func Default() Store { return Keychain{} }

// DefaultFingerprintKeys returns the platform store for the fingerprint key.
func DefaultFingerprintKeys() FingerprintKeys { return Keychain{} }

func (Keychain) Save(key ed25519.PrivateKey) error {
	if err := keychainSave(account, key.Seed()); err != nil {
		return errors.New("keychain: could not save device key: " + err.Error())
	}
	return nil
}

func (Keychain) Load() (ed25519.PrivateKey, error) {
	seed, err := keychainLoad(account)
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, errors.New("keychain: could not read device key")
	}
	return seedToKey(seed)
}

func (Keychain) Delete() error {
	if err := keychainDelete(account); err != nil {
		return errors.New("keychain: could not delete device key")
	}
	return nil
}

func (Keychain) SaveFingerprintKey(key []byte) error {
	if len(key) != FingerprintKeySize {
		return errBadFingerprintKey
	}
	if err := keychainSave(fingerprintAccount, key); err != nil {
		return errors.New("keychain: could not save fingerprint key: " + err.Error())
	}
	return nil
}

func (Keychain) LoadFingerprintKey() ([]byte, error) {
	key, err := keychainLoad(fingerprintAccount)
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNoFingerprintKey
	}
	if err != nil {
		return nil, errors.New("keychain: could not read fingerprint key")
	}
	if len(key) != FingerprintKeySize {
		return nil, errBadFingerprintKey
	}
	return key, nil
}

func (Keychain) DeleteFingerprintKey() error {
	if err := keychainDelete(fingerprintAccount); err != nil {
		return errors.New("keychain: could not delete fingerprint key")
	}
	return nil
}

var errItemNotFound = errors.New("keychain: item not found")

// securityTimeout bounds every call to the `security` tool. A locked keychain or an unanswered
// access prompt must never hang the agent (or a test run).
const securityTimeout = 20 * time.Second

var errKeychainTimeout = errors.New("keychain: no answer (it may be locked or waiting for an access prompt)")

// security runs /usr/bin/security with fixed arguments and a timeout.
func security(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), securityTimeout)
	defer cancel()
	// #nosec G204 -- fixed binary; arguments are passed directly, never to a shell.
	out, err := exec.CommandContext(ctx, "/usr/bin/security", args...).Output()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, errKeychainTimeout
	}
	return out, err
}

// keychainSave stores raw bytes (base64) under acct. -U updates an existing item. -T names the only
// program macOS lets read the item without asking: /usr/bin/security, which the agent uses to read
// it back. (An empty -T list made macOS ask the user on every read, and blocked headless runs.)
// Any program the user runs can call /usr/bin/security too, so this protects the key at rest and
// from other users, not from malware running as the same user; moving to the Security framework in
// a signed build is the follow-up.
func keychainSave(acct string, raw []byte) error {
	_, err := security("add-generic-password", "-U", "-s", service, "-a", acct,
		"-T", "/usr/bin/security", "-w", base64.StdEncoding.EncodeToString(raw))
	if errors.Is(err, errKeychainTimeout) {
		return err
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return errors.New("keychain: could not save item: " + strings.TrimSpace(string(exitErr.Stderr)))
		}
		return err
	}
	return nil
}

func keychainLoad(acct string) ([]byte, error) {
	out, err := security("find-generic-password", "-s", service, "-a", acct, "-w")
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 44 { // errSecItemNotFound
			return nil, errItemNotFound
		}
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, errors.New("keychain: stored item is not valid")
	}
	return raw, nil
}

func keychainDelete(acct string) error {
	_, err := security("delete-generic-password", "-s", service, "-a", acct)
	var exitErr *exec.ExitError
	if err != nil && !(errors.As(err, &exitErr) && exitErr.ExitCode() == 44) {
		return err
	}
	return nil
}
