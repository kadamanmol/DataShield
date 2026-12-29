package runner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/keystore"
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
		Device{Name: "e2e-mac", Platform: "macos", OSVersion: "macOS 15.2", AgentVersion: "e2e"})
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
		Device{Name: "second", Platform: "macos"}); err == nil {
		t.Fatal("a used enrollment token was accepted twice")
	}
	t.Log("enrolled device", cfg.DeviceID)
}
