package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/keystore"
)

// fakeServer imitates the device API: it accepts one enrollment token and verifies heartbeat
// signatures against the enrolled public key.
type fakeServer struct {
	mu         sync.Mutex
	token      string
	pub        ed25519.PublicKey
	revoked    bool
	failNext   int // answer 503 this many times
	heartbeats int
	statuses   []int
}

func (f *fakeServer) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req client.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.EnrollmentToken != f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.token = "" // single use
		raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		f.pub = raw
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"device_id":"dev-1","credential_id":"cred-1","organization_id":"org-1"}`)
	})
	mux.HandleFunc("POST /v1/devices/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		code := http.StatusOK
		switch {
		case f.failNext > 0:
			f.failNext--
			code = http.StatusServiceUnavailable
		case f.revoked || !f.verify(r.Header.Get("Authorization")):
			code = http.StatusUnauthorized
		}
		f.statuses = append(f.statuses, code)
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		f.heartbeats++
		_, _ = io.WriteString(w, `{"status":"ok","server_time":"2026-12-29T00:00:00Z"}`)
	})
	return mux
}

func (f *fakeServer) verify(auth string) bool {
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || f.pub == nil {
		return false
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	return err == nil && ed25519.Verify(f.pub, []byte(parts[0]+"."+parts[1]), sig)
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func setup(t *testing.T) (*fakeServer, *client.Client, *keystore.Memory, string) {
	t.Helper()
	f := &fakeServer{token: "dsenr_good"}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return f, client.New(srv.URL), &keystore.Memory{}, filepath.Join(t.TempDir(), "agent.json")
}

func TestEnrollSavesKeyAndSettings(t *testing.T) {
	f, c, ks, cfgPath := setup(t)
	cfg, err := Enroll(context.Background(), c, ks, cfgPath, c.BaseURL, "dsenr_good", Device{Name: "mac", Platform: "macos"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DeviceID != "dev-1" || cfg.CredentialID != "cred-1" {
		t.Fatalf("bad config %+v", cfg)
	}
	key, err := ks.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !f.pub.Equal(key.Public()) {
		t.Fatal("server got a different public key than the one stored")
	}
	if saved, err := config.Load(cfgPath); err != nil || saved != cfg {
		t.Fatalf("settings not saved: %+v %v", saved, err)
	}
}

func TestEnrollWithBadTokenLeavesNothingBehind(t *testing.T) {
	_, c, ks, cfgPath := setup(t)
	if _, err := Enroll(context.Background(), c, ks, cfgPath, c.BaseURL, "dsenr_wrong", Device{Name: "mac", Platform: "macos"}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := ks.Load(); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatal("key was stored after a refused enrollment")
	}
	if _, err := config.Load(cfgPath); !errors.Is(err, config.ErrNotEnrolled) {
		t.Fatal("settings were saved after a refused enrollment")
	}
}

func enrolled(t *testing.T) (*fakeServer, *Heartbeater, *[]time.Duration, context.CancelFunc, context.Context) {
	t.Helper()
	f, c, ks, cfgPath := setup(t)
	cfg, err := Enroll(context.Background(), c, ks, cfgPath, c.BaseURL, "dsenr_good", Device{Name: "mac", Platform: "macos"})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ks.Load()
	ctx, cancel := context.WithCancel(context.Background())
	waits := &[]time.Duration{}
	h := &Heartbeater{Client: c, Key: key, Config: cfg, Device: Device{AgentVersion: "test"}, Log: quietLog()}
	return f, h, waits, cancel, ctx
}

func TestRunSendsHeartbeatsOnInterval(t *testing.T) {
	f, h, waits, cancel, ctx := enrolled(t)
	h.Sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		if len(*waits) == 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if f.heartbeats != 3 {
		t.Fatalf("want 3 heartbeats, got %d", f.heartbeats)
	}
	for _, w := range *waits {
		if w != DefaultInterval {
			t.Fatalf("wait %v, want %v", w, DefaultInterval)
		}
	}
}

func TestRunBacksOffOnServerErrors(t *testing.T) {
	f, h, waits, cancel, ctx := enrolled(t)
	f.failNext = 4
	h.Sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		if len(*waits) == 5 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// 30s, 1m, 2m, 4m (each with up to 10% jitter), then back to the 5 min interval.
	base := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, DefaultInterval}
	for i, w := range *waits {
		if w < base[i] || w > base[i]+base[i]/10 {
			t.Fatalf("wait %d = %v, want about %v", i, w, base[i])
		}
	}
	if f.heartbeats != 1 {
		t.Fatalf("want 1 successful heartbeat after recovery, got %d", f.heartbeats)
	}
}

func TestRunStopsWhenRevoked(t *testing.T) {
	f, h, _, cancel, ctx := enrolled(t)
	defer cancel()
	f.revoked = true
	h.Sleep = func(context.Context, time.Duration) error { return nil }
	if err := h.Run(ctx); !errors.Is(err, ErrRevoked) {
		t.Fatalf("want ErrRevoked, got %v", err)
	}
	if len(f.statuses) != 2 {
		t.Fatalf("want exactly 2 attempts before stopping, got %d", len(f.statuses))
	}
}

func TestOneRefusalThenSuccessKeepsRunning(t *testing.T) {
	f, h, waits, cancel, ctx := enrolled(t)
	f.revoked = true
	h.Sleep = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		f.mu.Lock()
		f.revoked = false
		f.mu.Unlock()
		if len(*waits) == 2 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := h.Run(ctx); err != nil {
		t.Fatalf("want normal stop, got %v", err)
	}
	if f.heartbeats != 1 || (*waits)[0] != FirstRetry {
		t.Fatalf("heartbeats %d, waits %v", f.heartbeats, *waits)
	}
}
