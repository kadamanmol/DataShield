// Package keystore keeps the device's Ed25519 private key and its fingerprint key.
//
// On macOS the keys are stored in the login Keychain through the system `security` tool, so they are
// encrypted at rest and never written to the settings file. Other platforms are not supported
// yet; tests use the in-memory store.
package keystore

import (
	"crypto/ed25519"
	"errors"
	"sync"
)

// ErrNotFound means no key is stored.
var ErrNotFound = errors.New("keystore: no device key stored")

// Store saves and loads the device key.
type Store interface {
	Save(key ed25519.PrivateKey) error
	Load() (ed25519.PrivateKey, error)
	Delete() error
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu    sync.Mutex
	key   ed25519.PrivateKey
	fpKey []byte
}

func (m *Memory) Save(key ed25519.PrivateKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = append(ed25519.PrivateKey(nil), key...)
	return nil
}

func (m *Memory) Load() (ed25519.PrivateKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == nil {
		return nil, ErrNotFound
	}
	return append(ed25519.PrivateKey(nil), m.key...), nil
}

func (m *Memory) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = nil
	return nil
}

// seedToKey rebuilds a private key from its 32-byte seed, which is all we store.
func seedToKey(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("keystore: stored key has the wrong length")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
