//go:build !darwin && !windows && !linux

package keystore

import (
	"crypto/ed25519"
	"errors"
)

var errUnsupported = errors.New("keystore: only macOS, Windows and Linux are supported")

type unsupported struct{}

// Default returns the platform key store. This system has none.
func Default() Store { return unsupported{} }

// DefaultFingerprintKeys returns the platform store for the fingerprint key. This system has none.
func DefaultFingerprintKeys() FingerprintKeys { return unsupported{} }

// DefaultPlace names where Default keeps the keys, for messages.
func DefaultPlace() string { return "nowhere (unsupported system)" }

func (unsupported) Save(ed25519.PrivateKey) error     { return errUnsupported }
func (unsupported) Load() (ed25519.PrivateKey, error) { return nil, errUnsupported }
func (unsupported) Delete() error                     { return errUnsupported }

func (unsupported) SaveFingerprintKey([]byte) error     { return errUnsupported }
func (unsupported) LoadFingerprintKey() ([]byte, error) { return nil, errUnsupported }
func (unsupported) DeleteFingerprintKey() error         { return errUnsupported }
