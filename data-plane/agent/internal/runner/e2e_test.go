package runner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/upload"
)

// TestAgainstRealBackend enrolls and sends heartbeats against a running backend.
// Set DATASHIELD_E2E_URL (for example http://localhost:8000) and DATASHIELD_E2E_TOKEN (a fresh
// enrollment token) to run it; otherwise it is skipped.
func TestAgainstRealBackend(t *testing.T) {
	url, token := os.Getenv("DATASHIELD_E2E_URL"), os.Getenv("DATASHIELD_E2E_TOKEN")
	if url == "" || token == "" {
		t.Skip("set DATASHIELD_E2E_URL and DATASHIELD_E2E_TOKEN to run against a real backend")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, ks := client.New(url), &keystore.Memory{}
	cfg, err := Enroll(ctx, c, ks, filepath.Join(t.TempDir(), "agent.json"), url, token,
		Device{Name: "e2e-mac", Platform: "macos", OSVersion: "macOS 15.2", AgentVersion: "e2e"}, false)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	key, _ := ks.Load()
	h := &Heartbeater{Client: c, Key: key, Config: cfg, Device: Device{AgentVersion: "e2e"}}
	for i := 0; i < 2; i++ { // two tokens in a row, each with its own jti
		if err := h.Once(ctx); err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
	}
	// The token is single use.
	if _, err := Enroll(ctx, c, &keystore.Memory{}, filepath.Join(t.TempDir(), "b.json"), url, token,
		Device{Name: "second", Platform: "macos"}, false); err == nil {
		t.Fatal("a used enrollment token was accepted twice")
	}
	t.Log("enrolled device", cfg.DeviceID)
}

// TestScanAgainstRealBackend enrolls, then scans a fake home folder (for example the M6 fixture:
// python3 synthetic-environment/device/build_fixture.py DIR, then DATASHIELD_E2E_HOME=DIR/home)
// and uploads the batch to a running backend; a resend of the same batch must be a duplicate.
// Set DATASHIELD_E2E_URL, DATASHIELD_E2E_TOKEN (a fresh enrollment token) and DATASHIELD_E2E_HOME.
func TestScanAgainstRealBackend(t *testing.T) {
	url, token, home := os.Getenv("DATASHIELD_E2E_URL"), os.Getenv("DATASHIELD_E2E_TOKEN"), os.Getenv("DATASHIELD_E2E_HOME")
	if url == "" || token == "" || home == "" {
		t.Skip("set DATASHIELD_E2E_URL, DATASHIELD_E2E_TOKEN and DATASHIELD_E2E_HOME to run against a real backend")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, ks := client.New(url), &keystore.Memory{}
	cfg, err := Enroll(ctx, c, ks, filepath.Join(t.TempDir(), "agent.json"), url, token,
		Device{Name: "e2e-scan-mac", Platform: "macos", OSVersion: "macOS 15.2", AgentVersion: "e2e"}, false)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	key, _ := ks.Load()
	s := &Scanner{
		Env:  discovery.Env{Home: home},
		Keys: ks,
		Uploader: &upload.Uploader{Client: c, Key: key, CredentialID: cfg.CredentialID, DeviceID: cfg.DeviceID,
			Retry: upload.Retry{Attempts: 2, First: time.Second, Max: time.Second}},
	}
	out, err := s.Once(ctx, ScanOptions{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	r := out.Result.Response
	if r.Status != "accepted" || r.Counts.Findings != out.Prepared.Summary.Findings || out.Result.Attempts != 1 {
		t.Fatalf("first upload: %+v (summary %s)", r, out.Prepared.Summary)
	}
	t.Logf("device %s: %s; server counts %+v", cfg.DeviceID, out.Prepared.Summary, r.Counts)

	// Resending the same batch (fresh token, same batch_id) changes nothing.
	again, err := s.Uploader.Send(ctx, out.Prepared)
	if err != nil || again.Response.Status != "duplicate" || again.Response.Counts != r.Counts {
		t.Fatalf("resend: %+v %v", again, err)
	}
	// A second full scan is a new batch with the same findings: nothing resolves.
	out2, err := s.Once(ctx, ScanOptions{})
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if r2 := out2.Result.Response; r2.Status != "accepted" || r2.Counts.ResolvedFindings != 0 || out2.KeyCreated {
		t.Fatalf("second upload: %+v created=%v", r2, out2.KeyCreated)
	}
	if path := os.Getenv("DATASHIELD_E2E_DEVICE_ID_FILE"); path != "" {
		if err := os.WriteFile(path, []byte(cfg.DeviceID), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
