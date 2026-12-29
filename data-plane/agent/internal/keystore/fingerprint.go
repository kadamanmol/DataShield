package keystore

import (
	"crypto/rand"
	"errors"
	"sync"
)

// FingerprintKeySize is the length of the per-device key for secret fingerprints.
const FingerprintKeySize = 32

// ErrNoFingerprintKey means no fingerprint key is stored yet.
var ErrNoFingerprintKey = errors.New("keystore: no fingerprint key stored")

var errBadFingerprintKey = errors.New("keystore: fingerprint key has the wrong length")

// FingerprintKeys keeps the device's fingerprint key: 32 random bytes that key the HMAC
// fingerprints of the secrets the scanner finds, so the same secret is recognised across scans
// without its value ever leaving the device. On macOS it is a second login Keychain item
// (account "fingerprint-key"); it is never written to the settings file.
type FingerprintKeys interface {
	SaveFingerprintKey(key []byte) error
	LoadFingerprintKey() ([]byte, error)
	DeleteFingerprintKey() error
}

var createMu sync.Mutex

// LoadOrCreateFingerprintKey returns the stored fingerprint key, making and saving a new random
// one the first time. created is true when a new key was made.
func LoadOrCreateFingerprintKey(s FingerprintKeys) (key []byte, created bool, err error) {
	createMu.Lock()
	defer createMu.Unlock()
	key, err = s.LoadFingerprintKey()
	if err == nil {
		return key, false, nil
	}
	if !errors.Is(err, ErrNoFingerprintKey) {
		return nil, false, err
	}
	key = make([]byte, FingerprintKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, false, err
	}
	if err := s.SaveFingerprintKey(key); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// SaveFingerprintKey implements FingerprintKeys for the in-memory store.
func (m *Memory) SaveFingerprintKey(key []byte) error {
	if len(key) != FingerprintKeySize {
		return errBadFingerprintKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fpKey = append([]byte(nil), key...)
	return nil
}

// LoadFingerprintKey implements FingerprintKeys for the in-memory store.
func (m *Memory) LoadFingerprintKey() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fpKey == nil {
		return nil, ErrNoFingerprintKey
	}
	return append([]byte(nil), m.fpKey...), nil
}

// DeleteFingerprintKey implements FingerprintKeys for the in-memory store.
func (m *Memory) DeleteFingerprintKey() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fpKey = nil
	return nil
}
