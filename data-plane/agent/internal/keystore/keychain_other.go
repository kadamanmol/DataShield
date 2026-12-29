//go:build !darwin

package keystore

import (
	"crypto/ed25519"
	"errors"
)

var errUnsupported = errors.New("keystore: only macOS is supported in this release")

type unsupported struct{}

// Default returns the platform key store. Only macOS has one for now.
func Default() Store { return unsupported{} }

// DefaultFingerprintKeys returns the platform store for the fingerprint key. Only macOS has one.
func DefaultFingerprintKeys() FingerprintKeys { return unsupported{} }

func (unsupported) Save(ed25519.PrivateKey) error     { return errUnsupported }
func (unsupported) Load() (ed25519.PrivateKey, error) { return nil, errUnsupported }
func (unsupported) Delete() error                     { return errUnsupported }

func (unsupported) SaveFingerprintKey([]byte) error     { return errUnsupported }
func (unsupported) LoadFingerprintKey() ([]byte, error) { return nil, errUnsupported }
func (unsupported) DeleteFingerprintKey() error         { return errUnsupported }
