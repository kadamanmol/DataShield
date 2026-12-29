package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTripAndPermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "agent.json")
	want := Config{ServerURL: "https://api.example.com", DeviceID: "d", CredentialID: "c", OrganizationID: "o"}
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("settings file mode %v, want 0600", info.Mode().Perm())
	}
}

func TestLoadMissingMeansNotEnrolled(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("want ErrNotEnrolled, got %v", err)
	}
}

func TestValidateServerURL(t *testing.T) {
	ok := map[string]string{
		"https://api.datashield.dev/":    "https://api.datashield.dev",
		"http://localhost:8000":          "http://localhost:8000",
		"http://127.0.0.1:8000/v1?x=1#f": "http://127.0.0.1:8000",
	}
	for in, want := range ok {
		got, err := ValidateServerURL(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://api.datashield.dev", "ftp://x", "not a url", ""} {
		if _, err := ValidateServerURL(bad); err == nil {
			t.Errorf("%s: expected error", bad)
		}
	}
}
