//go:build darwin

package keystore

import (
	"crypto/ed25519"
	"os"
	"testing"
)

// Runs only where a login Keychain is available (set DATASHIELD_KEYCHAIN_TEST=1, as CI does).
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("DATASHIELD_KEYCHAIN_TEST") != "1" {
		t.Skip("set DATASHIELD_KEYCHAIN_TEST=1 to touch the real Keychain")
	}
	k := Keychain{}
	_ = k.Delete()
	_, key, _ := ed25519.GenerateKey(nil)
	if err := k.Save(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Delete() })
	got, err := k.Load()
	if err != nil || !got.Equal(key) {
		t.Fatalf("keychain round trip failed: %v", err)
	}
}

func TestKeychainFingerprintKeyRoundTrip(t *testing.T) {
	if os.Getenv("DATASHIELD_KEYCHAIN_TEST") != "1" {
		t.Skip("set DATASHIELD_KEYCHAIN_TEST=1 to touch the real Keychain")
	}
	k := Keychain{}
	_ = k.DeleteFingerprintKey()
	t.Cleanup(func() { _ = k.DeleteFingerprintKey() })
	key, created, err := LoadOrCreateFingerprintKey(k)
	if err != nil || !created {
		t.Fatalf("create: %v", err)
	}
	again, created, err := LoadOrCreateFingerprintKey(k)
	if err != nil || created || string(again) != string(key) {
		t.Fatalf("reuse failed: %v", err)
	}
}
