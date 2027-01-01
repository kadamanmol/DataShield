package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"datashield/agent/internal/config"
	"datashield/agent/internal/ai"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/runner"
	"datashield/agent/internal/upload/contracttest"
)

// fakeHome makes a home with a Claude Desktop config whose filesystem server reaches one folder
// holding one fake secret (built at test time).
func fakeHome(t *testing.T) (home, secret string) {
	t.Helper()
	home = t.TempDir()
	proj := filepath.Join(home, "projects")
	cfgDir := filepath.Dir(discovery.MCPConfigPath(home, discovery.ToolClaudeDesktop)) // this computer's layout
	for _, d := range []string{proj, cfgDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	conf, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{
		"filesystem": map[string]any{"command": "npx", "args": []string{"-y", "@modelcontextprotocol/server-filesystem", proj}},
	}})
	if err := os.WriteFile(filepath.Join(cfgDir, "claude_desktop_config.json"), conf, 0o600); err != nil {
		t.Fatal(err)
	}
	secret = "ghp" + "_" + strings.Repeat("Q9w", 12)
	if err := os.WriteFile(filepath.Join(proj, ".env"), []byte("GITHUB_TOKEN="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, secret
}

// isolate points the settings file at a temporary folder and the fingerprint key at memory.
func isolate(t *testing.T) *keystore.Memory {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("APPDATA", dir)     // Windows: os.UserConfigDir
	t.Setenv("USERPROFILE", dir) // Windows: os.UserHomeDir
	mem := &keystore.Memory{}
	old := fingerprintKeys
	fingerprintKeys = func() keystore.FingerprintKeys { return mem }
	t.Cleanup(func() { fingerprintKeys = old })
	return mem
}

func TestUsageListsNewCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := realMain([]string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help: %d", code)
	}
	for _, want := range []string{"discover", "scan [--dry-run] [--json]", "every 6 hours"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("usage lacks %q", want)
		}
	}
	errOut.Reset()
	if code := realMain([]string{"scan", "--help"}, &out, &errOut); code != 0 || !strings.Contains(errOut.String(), "-dry-run") {
		t.Fatalf("scan --help: %d %q", code, errOut.String())
	}
	if code := realMain([]string{"scan", "--bogus"}, &out, &errOut); code != 1 {
		t.Fatalf("unknown flag: %d", code)
	}
	if code := realMain([]string{"scan", "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("extra argument: %d", code)
	}
}

func TestDiscoverPrintsJSON(t *testing.T) {
	isolate(t)
	home, secret := fakeHome(t)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"discover", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("discover: %d %s", code, errOut.String())
	}
	var rep struct {
		Tools []struct {
			ID      string `json:"id"`
			Servers []struct {
				Reaches []struct {
					Path string `json:"path"`
				} `json:"reaches"`
			} `json:"servers"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(rep.Tools) != 1 || rep.Tools[0].ID != "claude-desktop" || rep.Tools[0].Servers[0].Reaches[0].Path != filepath.Join(home, "projects") {
		t.Fatalf("report %s", out.String())
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("discover printed file contents")
	}
}

func TestScanDryRunNeedsNoEnrollmentAndPrintsCountsOnly(t *testing.T) {
	mem := isolate(t)
	home, secret := fakeHome(t)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"scan", "--dry-run", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("scan --dry-run: %d %s", code, errOut.String())
	}
	s := out.String()
	for _, want := range []string{"Secrets found: 1 (high 1, medium 0, low 0)", "Claude Desktop", "Dry run: nothing was sent", "temporary"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, secret) || strings.Contains(s, home) || strings.Contains(s, ".env") {
		t.Fatalf("human output shows a value or a path:\n%s", s)
	}
	if _, err := mem.LoadFingerprintKey(); err == nil {
		t.Fatal("dry run stored a fingerprint key")
	}

	out.Reset()
	if code := realMain([]string{"scan", "--dry-run", "--json", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("scan --dry-run --json: %d", code)
	}
	var j struct {
		DryRun  bool `json:"dry_run"`
		Summary struct {
			Findings int `json:"findings"`
		} `json:"summary"`
		Batch json.RawMessage `json:"batch"`
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || !j.DryRun || j.Summary.Findings != 1 {
		t.Fatalf("json %s (%v)", out.String(), err)
	}
	if _, err := contracttest.Validate(j.Batch); err != nil {
		t.Fatalf("dry-run batch breaks the contract: %v", err)
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("JSON output holds the secret value")
	}
}

func TestScanWithoutEnrollmentFails(t *testing.T) {
	isolate(t)
	home, _ := fakeHome(t)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"scan", "--home", home}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "not enrolled") {
		t.Fatalf("code %d %q", code, errOut.String())
	}
}

func TestScanUploads(t *testing.T) {
	mem := isolate(t)
	old := deviceKeys
	deviceKeys = func() keystore.Store { return mem }
	t.Cleanup(func() { deviceKeys = old })

	pub, key, _ := ed25519.GenerateKey(nil)
	_ = mem.Save(key)
	cs := &contracttest.Server{Pub: pub}
	srv := httptest.NewServer(cs.Handler())
	defer srv.Close()
	cfgPath, _ := config.DefaultPath()
	if err := config.Save(cfgPath, config.Config{ServerURL: srv.URL, DeviceID: "dev-1", CredentialID: "cred-1", OrganizationID: "org-1"}); err != nil {
		t.Fatal(err)
	}
	home, secret := fakeHome(t)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"scan", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("scan: %d %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Upload: accepted") || !strings.Contains(out.String(), "Made this device's fingerprint key") {
		t.Fatalf("output:\n%s", out.String())
	}
	_, _, bodies, accepted := cs.Snapshot()
	if accepted != 1 || bytes.Contains(bodies[0], []byte(secret)) {
		t.Fatal("upload missing, or it holds the secret value")
	}
	// The second scan reuses the key and uploads a new batch.
	out.Reset()
	if code := realMain([]string{"scan", "--json", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("second scan: %d %s", code, errOut.String())
	}
	var j struct {
		Upload struct {
			Status string `json:"status"`
		} `json:"upload"`
		Batch json.RawMessage `json:"batch"`
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || j.Upload.Status != "accepted" || j.Batch != nil {
		t.Fatalf("json %s", out.String())
	}
	if strings.Contains(out.String(), "fingerprint\"") {
		t.Fatal("a real scan's JSON must not print fingerprints")
	}
	_, _, bodies, _ = cs.Snapshot()
	fp := func(b []byte) string {
		var x struct {
			Findings []struct {
				Fingerprint string `json:"fingerprint"`
			} `json:"findings"`
		}
		_ = json.Unmarshal(b, &x)
		return x.Findings[0].Fingerprint
	}
	if fp(bodies[0]) != fp(bodies[1]) {
		t.Fatal("the same secret got a different fingerprint on the second scan")
	}
}

func TestRelativeHomeIsMadeAbsolute(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.MkdirAll(filepath.Join(dir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	fs := newFlagSet("scan", io.Discard)
	env := envFlags(fs)
	if err := fs.Parse([]string{"--home", "home"}); err != nil {
		t.Fatal(err)
	}
	e, err := env()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(e.Home) || filepath.Base(e.Home) != "home" {
		t.Errorf("Home = %q, want an absolute path ending in home", e.Home)
	}
}

func TestMacOSOnlyLines(t *testing.T) {
	off := runner.ScanOutcome{NotMacOS: true, Photos: runner.PhotosOffOS, AIChecks: ai.StatusOffDevice}
	if got := photoLine(off); got != "Photos: not read (macOS only)." {
		t.Errorf("photo line: %q", got)
	}
	if got := aiLine(off); got != "AI checks: off (macOS only)." {
		t.Errorf("AI line: %q", got)
	}
	mac := runner.ScanOutcome{AIChecks: ai.StatusOffDevice}
	if got := aiLine(mac); !strings.Contains(got, "Apple silicon") {
		t.Errorf("a Mac that can't run the model: %q", got)
	}
}
