// Package keystore keeps the device's Ed25519 private key and its fingerprint key. They are never
// written to the settings file.
//
//   - macOS: the login Keychain, through the system `security` tool (keychain_darwin.go).
//   - Windows: the user's Credential Manager, through advapi32 (credman_windows.go).
//   - Linux: the Secret Service (GNOME Keyring, KWallet) through `secret-tool` when it is
//     installed and answers; otherwise a file readable only by the user, keys.json next to the
//     settings file, with a one-time warning that it is less protected (secretstore.go).
//
// Other systems are not supported; tests use the in-memory store.
package keystore

import (
	"crypto/ed25519"
	"errors"
	"sync"
)

// Names of the two stored items (Keychain accounts, Credential Manager and Secret Service names).
const (
	service            = "dev.datashield.agent"
	account            = "device-key"
	fingerprintAccount = "fingerprint-key"
)

var errItemNotFound = errors.New("keystore: item not found")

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
