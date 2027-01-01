//go:build windows

package keystore

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// Runs only where Credential Manager is usable (set DATASHIELD_CREDMAN_TEST=1, as CI does). It
// uses its own names, never the agent's real items.
func TestCredentialManagerRoundTrip(t *testing.T) {
	if os.Getenv("DATASHIELD_CREDMAN_TEST") != "1" {
		t.Skip("set DATASHIELD_CREDMAN_TEST=1 to touch the real Credential Manager")
	}
	c := CredentialManager{Target: "DataShield Agent test"}
	_ = c.Delete()
	_ = c.DeleteFingerprintKey()
	t.Cleanup(func() { _ = c.Delete(); _ = c.DeleteFingerprintKey() })
	if _, err := c.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	if err := c.Save(key); err != nil {
		if strings.Contains(err.Error(), syscall.Errno(1312).Error()) { // ERROR_NO_SUCH_LOGON_SESSION
			t.Skipf("no logon session for Credential Manager here: %v", err)
		}
		t.Fatal(err)
	}
	if got, err := c.Load(); err != nil || !got.Equal(key) {
		t.Fatalf("round trip: %v", err)
	}
	fp, created, err := LoadOrCreateFingerprintKey(c)
	if err != nil || !created {
		t.Fatalf("fingerprint key: %v", err)
	}
	if again, _, err := LoadOrCreateFingerprintKey(c); err != nil || !bytes.Equal(again, fp) {
		t.Fatalf("fingerprint round trip: %v", err)
	}
	if err := c.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := c.Delete(); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
}
