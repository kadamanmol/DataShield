package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 { // Windows has no Unix modes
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
		"https://api.datashield.dev/": "https://api.datashield.dev",
		"http://localhost:8000":       "http://localhost:8000",
		// A path prefix is kept (the API base may live under a path); only a trailing slash and
		// any query/fragment are trimmed.
		"https://gateway.example.com/datashield":  "https://gateway.example.com/datashield",
		"https://gateway.example.com/datashield/": "https://gateway.example.com/datashield",
		"  https://api.datashield.dev/api  ":      "https://api.datashield.dev/api",
		"http://127.0.0.1:8000/v1?x=1#f":          "http://127.0.0.1:8000/v1",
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
	// A bare host with no scheme gets a clear error that suggests https:// rather than a vague
	// "not a valid URL".
	_, err := ValidateServerURL("api.example.com")
	if err == nil || !strings.Contains(err.Error(), "https://api.example.com") {
		t.Errorf("bare host: want a suggestion to use https://, got %v", err)
	}
}

func TestLoadScanSettings(t *testing.T) {
	dir := t.TempDir()
	if s, err := LoadScanSettings(filepath.Join(dir, "missing.json")); err != nil || len(s.SkipDirs) != 0 || s.NoDefaultSkips {
		t.Fatalf("missing file: %+v, %v", s, err)
	}
	p := filepath.Join(dir, "agent.json")
	// Not enrolled, only a scan section: a dry run still gets the settings.
	if err := os.WriteFile(p, []byte(`{"scan":{"skip_dirs":["vendor"],"no_default_skips":true,"skip_documents":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScanSettings(p)
	if err != nil || len(s.SkipDirs) != 1 || s.SkipDirs[0] != "vendor" || !s.NoDefaultSkips || !s.SkipDocuments {
		t.Fatalf("got %+v, %v", s, err)
	}
	if _, err := Load(p); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Load: %v, want ErrNotEnrolled", err)
	}
	if err := os.WriteFile(p, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScanSettings(p); err == nil {
		t.Fatal("invalid file: no error")
	}
	// Save keeps the scan section.
	c := Config{ServerURL: "https://api.example.com", DeviceID: "d", CredentialID: "c",
		Scan: &ScanSettings{SkipDirs: []string{"vendor"}}}
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got.Scan == nil || got.Scan.SkipDirs[0] != "vendor" {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
}

func TestAISwitch(t *testing.T) {
	dir := t.TempDir()
	for body, off := range map[string]bool{`{}`: false, `{"ai": true}`: false, `{"ai": false}`: true, `{"ai": false, "scan": {"skip_documents": true}}`: true} {
		p := filepath.Join(dir, "agent.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := LoadScanSettings(p)
		if err != nil || s.AIOff != off {
			t.Errorf("%s: AIOff %v, err %v", body, s.AIOff, err)
		}
	}
}

func TestLoadMCPProxySettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if got, err := LoadMCPProxySettings(path); err != nil || got != DefaultMCPProxySettings {
		t.Fatalf("missing file: %+v %v", got, err)
	}
	cases := []struct {
		body    string
		want    MCPProxySettings
		wantErr bool
	}{
		{`{"server_url":"https://x"}`, DefaultMCPProxySettings, false},
		{`{"mcp_proxy":{}}`, DefaultMCPProxySettings, false},
		{`{"mcp_proxy":{"mode":"redact"}}`, MCPProxySettings{Mode: "redact", BlockMinSeverity: "high"}, false},
		{`{"mcp_proxy":{"mode":"block","block_min_severity":"medium"}}`, MCPProxySettings{Mode: "block", BlockMinSeverity: "medium"}, false},
		{`{"mcp_proxy":{"mode":"panic"}}`, DefaultMCPProxySettings, true},
		{`{"mcp_proxy":{"mode":"block","block_min_severity":"urgent"}}`, DefaultMCPProxySettings, true},
		{`not json`, DefaultMCPProxySettings, true},
	}
	for _, c := range cases {
		if err := os.WriteFile(path, []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadMCPProxySettings(path)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: got %+v, %v", c.body, got, err)
		}
	}
}

func TestScanInterval(t *testing.T) {
	cases := []struct {
		hours    int
		want     time.Duration
		adjusted bool
	}{
		{0, 6 * time.Hour, false},
		{1, time.Hour, false},
		{12, 12 * time.Hour, false},
		{-3, time.Hour, true},
		{MaxScanIntervalHours + 1, MaxScanIntervalHours * time.Hour, true},
		{1 << 40, MaxScanIntervalHours * time.Hour, true},
	}
	for _, c := range cases {
		got, adjusted := ScanSettings{IntervalHours: c.hours}.ScanInterval()
		if got != c.want || adjusted != c.adjusted {
			t.Errorf("%d hours: got %v %v", c.hours, got, adjusted)
		}
	}
}

func TestLoadScanSettingsReadsInterval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"scan":{"interval_hours":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScanSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ScanInterval(); got != 2*time.Hour {
		t.Fatalf("interval %v", got)
	}
}
