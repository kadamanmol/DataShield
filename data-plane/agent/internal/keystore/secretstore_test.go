package keystore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type exitErr int

func (e exitErr) Error() string { return "exit status " + string(rune('0'+int(e))) }
func (e exitErr) ExitCode() int { return int(e) }

// fakeSecretTool keeps items in a map and answers like secret-tool. broken makes every call fail
// the way secret-tool does without a running keyring.
type fakeSecretTool struct {
	items  map[string]string
	broken bool
	calls  []string
}

func (f *fakeSecretTool) run(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, args[0])
	if f.broken {
		return nil, []byte("Cannot autolaunch D-Bus without X11 $DISPLAY"), exitErr(1)
	}
	key := strings.Join(args[len(args)-4:], " ")
	switch args[0] {
	case "store":
		f.items[key] = string(stdin)
		return nil, nil, nil
	case "lookup":
		v, ok := f.items[key]
		if !ok {
			return nil, nil, exitErr(1)
		}
		return []byte(v), nil, nil
	case "clear":
		if _, ok := f.items[key]; !ok {
			return nil, nil, exitErr(1)
		}
		delete(f.items, key)
		return nil, nil, nil
	}
	return nil, []byte("unknown command"), exitErr(2)
}

func newTestStore(t *testing.T, tool *fakeSecretTool) (*SecretStore, *bytes.Buffer) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Linux key store checks Unix file permissions")
	}
	var warn bytes.Buffer
	s := &SecretStore{KeyFile: filepath.Join(t.TempDir(), "cfg", "keys.json"), Warn: &warn}
	if tool != nil {
		s.SecretTool = "secret-tool"
		s.run = tool.run
	}
	return s, &warn
}

func roundTrip(t *testing.T, s *SecretStore) {
	t.Helper()
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	if _, err := s.LoadFingerprintKey(); !errors.Is(err, ErrNoFingerprintKey) {
		t.Fatalf("empty store: %v", err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	fp, created, err := LoadOrCreateFingerprintKey(s)
	if err != nil || !created {
		t.Fatalf("fingerprint key: %v", err)
	}
	if got, err := s.Load(); err != nil || !got.Equal(key) {
		t.Fatalf("device key round trip: %v", err)
	}
	if again, created, err := LoadOrCreateFingerprintKey(s); err != nil || created || !bytes.Equal(again, fp) {
		t.Fatalf("fingerprint key round trip: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFingerprintKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
}

func TestSecretStoreFileOnly(t *testing.T) {
	s, warn := newTestStore(t, nil)
	_, key, _ := ed25519.GenerateKey(nil)
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.KeyFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if dir, _ := os.Stat(filepath.Dir(s.KeyFile)); dir.Mode().Perm() != 0o700 {
		t.Errorf("key folder mode %v", dir.Mode().Perm())
	}
	if !strings.Contains(warn.String(), "secret-tool is not installed") || !strings.Contains(warn.String(), s.KeyFile) {
		t.Errorf("warning: %q", warn.String())
	}
	raw, _ := os.ReadFile(s.KeyFile)
	if bytes.Contains(raw, key.Seed()) {
		t.Error("raw seed in the file (want base64 JSON)")
	}
	warn.Reset()
	if err := s.SaveFingerprintKey(bytes.Repeat([]byte{7}, FingerprintKeySize)); err != nil {
		t.Fatal(err)
	}
	if warn.Len() != 0 {
		t.Errorf("warned twice: %q", warn.String())
	}
	_ = s.Delete()
	_ = s.DeleteFingerprintKey()
	if _, err := os.Stat(s.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("empty key file left behind: %v", err)
	}
	roundTrip(t, s)
}

func TestSecretStoreSecretService(t *testing.T) {
	tool := &fakeSecretTool{items: map[string]string{}}
	s, warn := newTestStore(t, tool)
	_, key, _ := ed25519.GenerateKey(nil)
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key file was written although the Secret Service works: %v", err)
	}
	if warn.Len() != 0 {
		t.Errorf("warning with a working Secret Service: %q", warn.String())
	}
	if _, ok := tool.items["service dev.datashield.agent account device-key"]; !ok {
		t.Errorf("items: %v", tool.items)
	}
	_ = s.Delete()
	roundTrip(t, s)
}

func TestSecretStoreFallsBackWhenSecretServiceFails(t *testing.T) {
	tool := &fakeSecretTool{items: map[string]string{}, broken: true}
	s, warn := newTestStore(t, tool)
	_, key, _ := ed25519.GenerateKey(nil)
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), "the Secret Service did not answer") {
		t.Errorf("warning: %q", warn.String())
	}
	if got, err := s.Load(); err != nil || !got.Equal(key) {
		t.Fatalf("load from the file: %v", err)
	}
	if _, err := s.LoadFingerprintKey(); err == nil || !strings.Contains(err.Error(), "D-Bus") {
		t.Errorf("a missing key with a broken Secret Service must say why: %v", err)
	}
	// Once the Secret Service works, saving there removes the file copy.
	tool.broken = false
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file copy kept: %v", err)
	}
	if got, err := s.Load(); err != nil || !got.Equal(key) {
		t.Fatalf("load from the Secret Service: %v", err)
	}
}

func TestSecretStoreRefusesReadableFile(t *testing.T) {
	s, _ := newTestStore(t, nil)
	_, key, _ := ed25519.GenerateKey(nil)
	if err := s.Save(key); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.KeyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// Runs against the real Secret Service only when asked: DATASHIELD_SECRET_SERVICE_TEST=1 with
// secret-tool installed and an unlocked keyring.
func TestSecretStoreRealSecretService(t *testing.T) {
	if os.Getenv("DATASHIELD_SECRET_SERVICE_TEST") != "1" {
		t.Skip("set DATASHIELD_SECRET_SERVICE_TEST=1 to touch the real Secret Service")
	}
	p, err := exec.LookPath("secret-tool")
	if err != nil {
		t.Skip("secret-tool not installed")
	}
	var warn bytes.Buffer
	s := &SecretStore{SecretTool: p, KeyFile: filepath.Join(t.TempDir(), "keys.json"), Warn: &warn,
		Service: "dev.datashield.agent.test"}
	t.Cleanup(func() { _ = s.Delete(); _ = s.DeleteFingerprintKey() })
	roundTrip(t, s)
	if warn.Len() != 0 {
		t.Errorf("fell back to the file: %s", warn.String())
	}
}
