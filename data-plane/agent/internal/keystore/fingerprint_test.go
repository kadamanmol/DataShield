package keystore

import (
	"bytes"
	"errors"
	"testing"
)

func TestFingerprintKeyCreatedOnceAndReused(t *testing.T) {
	var m Memory
	if _, err := m.LoadFingerprintKey(); !errors.Is(err, ErrNoFingerprintKey) {
		t.Fatalf("want ErrNoFingerprintKey, got %v", err)
	}
	k1, created, err := LoadOrCreateFingerprintKey(&m)
	if err != nil || !created || len(k1) != FingerprintKeySize {
		t.Fatalf("first call: created=%v len=%d err=%v", created, len(k1), err)
	}
	k2, created, err := LoadOrCreateFingerprintKey(&m)
	if err != nil || created || !bytes.Equal(k1, k2) {
		t.Fatalf("second call must reuse the key: created=%v err=%v", created, err)
	}
	if bytes.Equal(k1, make([]byte, FingerprintKeySize)) {
		t.Fatal("key is all zeros")
	}
}

func TestFingerprintKeyIndependentOfDeviceKey(t *testing.T) {
	var m Memory
	if _, _, err := LoadOrCreateFingerprintKey(&m); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatal("making a fingerprint key must not create a device key")
	}
	_ = m.Delete()
	if _, err := m.LoadFingerprintKey(); err != nil {
		t.Fatal("deleting the device key must keep the fingerprint key")
	}
	if err := m.SaveFingerprintKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("a short fingerprint key was accepted")
	}
	_ = m.DeleteFingerprintKey()
	if _, err := m.LoadFingerprintKey(); !errors.Is(err, ErrNoFingerprintKey) {
		t.Fatal("fingerprint key still present after delete")
	}
}

type failingKeys struct{}

func (failingKeys) SaveFingerprintKey([]byte) error     { return errors.New("save failed") }
func (failingKeys) LoadFingerprintKey() ([]byte, error) { return nil, errors.New("locked") }
func (failingKeys) DeleteFingerprintKey() error         { return nil }

func TestLoadOrCreateDoesNotOverwriteOnReadError(t *testing.T) {
	// A Keychain read error (for example a locked Keychain) must not make a new key, which
	// would change every fingerprint.
	if _, _, err := LoadOrCreateFingerprintKey(failingKeys{}); err == nil {
		t.Fatal("want the read error")
	}
}
