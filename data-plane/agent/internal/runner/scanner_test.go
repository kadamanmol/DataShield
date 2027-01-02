package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"datashield/agent/internal/ai"
	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/secrets"
	"datashield/agent/internal/upload"
	"datashield/agent/internal/upload/contracttest"
)

// fakeClock is a clock that moves only when told.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// testHome is an absolute path on every system (C:\h on Windows); hp joins a slash path to it.
var testHome = func() string {
	if runtime.GOOS == "windows" {
		return `C:\h`
	}
	return "/h"
}()

func hp(rel string) string { return filepath.Join(testHome, filepath.FromSlash(rel)) }

var stubReport = discovery.Report{Tools: []discovery.Tool{{
	ID: "claude-desktop", Name: "Claude Desktop", ConfigPath: hp("config.json"),
	Servers: []discovery.Server{{Name: "filesystem", Command: "npx", Reaches: []discovery.Reach{
		{Path: hp("projects"), Write: true, How: "mcp-filesystem-args"},
		{Path: hp("projects") + string(filepath.Separator), Write: false, How: "mcp-path-arg"}, // same folder, scanned once
	}}},
}}}

func stubFinding(key []byte) secrets.Finding {
	return secrets.Finding{Path: hp("projects/.env"), Line: 2, RuleID: "github-token",
		Fingerprint: strings.Repeat("ab", 32), Severity: "high"}
}

type scanSetup struct {
	s      *Scanner
	srv    *contracttest.Server
	keys   *keystore.Memory
	clock  *fakeClock
	waits  *[]time.Duration
	keysIn *[][]byte
	roots  *[][]string
}

func newScanSetup(t *testing.T) *scanSetup {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	cs := &contracttest.Server{Pub: pub}
	srv := httptest.NewServer(cs.Handler())
	t.Cleanup(srv.Close)
	clock := &fakeClock{t: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)}
	st := &scanSetup{srv: cs, keys: &keystore.Memory{}, clock: clock,
		waits: &[]time.Duration{}, keysIn: &[][]byte{}, roots: &[][]string{}}
	st.s = &Scanner{
		Env:  discovery.Env{Home: testHome},
		Keys: st.keys,
		Uploader: &upload.Uploader{Client: client.New(srv.URL), Key: key, CredentialID: "cred-1", DeviceID: "dev-1",
			Log: quietLog(), Sleep: func(context.Context, time.Duration) error { return nil }},
		Log:      quietLog(),
		Now:      clock.Now,
		Discover: func(discovery.Env) (discovery.Report, error) { return stubReport, nil },
		ScanFiles: func(_ context.Context, roots []string, opt secrets.Options) ([]secrets.Finding, error) {
			*st.keysIn = append(*st.keysIn, opt.FingerprintKey)
			*st.roots = append(*st.roots, roots)
			clock.Advance(10 * time.Minute) // a scan takes ten minutes
			return []secrets.Finding{stubFinding(opt.FingerprintKey)}, nil
		},
	}
	return st
}

func TestScanOnceUploadsOneCompleteBatch(t *testing.T) {
	st := newScanSetup(t)
	out, err := st.s.Once(context.Background(), ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Result == nil || out.Result.Response.Status != "accepted" || !out.Prepared.Batch.Complete {
		t.Fatalf("outcome %+v", out)
	}
	if !out.KeyCreated || len((*st.keysIn)[0]) != keystore.FingerprintKeySize {
		t.Fatal("fingerprint key not made on first scan")
	}
	if got := (*st.roots)[0]; len(got) != 1 || got[0] != hp("projects") {
		t.Fatalf("roots %v", got)
	}
	if out.Took != 10*time.Minute {
		t.Fatalf("took %v", out.Took)
	}
}

func TestFingerprintKeyMadeOnceAndReused(t *testing.T) {
	st := newScanSetup(t)
	for i := 0; i < 2; i++ {
		out, err := st.s.Once(context.Background(), ScanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if out.KeyCreated != (i == 0) {
			t.Fatalf("scan %d: KeyCreated=%v", i, out.KeyCreated)
		}
	}
	stored, _ := st.keys.LoadFingerprintKey()
	if !bytes.Equal((*st.keysIn)[0], (*st.keysIn)[1]) || !bytes.Equal(stored, (*st.keysIn)[0]) {
		t.Fatal("the two scans used different fingerprint keys")
	}
	if _, err := st.keys.Load(); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatal("scanning must not touch the device key")
	}
}

func TestDryRunSendsNothingAndSavesNoKey(t *testing.T) {
	st := newScanSetup(t)
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Result != nil || !out.TemporaryKey || out.Prepared.Summary.Findings != 1 {
		t.Fatalf("outcome %+v", out)
	}
	if _, statuses, _, _ := st.srv.Snapshot(); len(statuses) != 0 {
		t.Fatalf("dry run sent %d requests", len(statuses))
	}
	if _, err := st.keys.LoadFingerprintKey(); !errors.Is(err, keystore.ErrNoFingerprintKey) {
		t.Fatal("dry run saved a fingerprint key")
	}
	// With a stored key, a dry run uses it.
	_, _, _ = keystore.LoadOrCreateFingerprintKey(st.keys)
	out, _ = st.s.Once(context.Background(), ScanOptions{DryRun: true})
	stored, _ := st.keys.LoadFingerprintKey()
	if out.TemporaryKey || !bytes.Equal((*st.keysIn)[1], stored) {
		t.Fatal("dry run ignored the stored key")
	}
}

func TestScansNeverOverlap(t *testing.T) {
	st := newScanSetup(t)
	inside, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	st.s.ScanFiles = func(context.Context, []string, secrets.Options) ([]secrets.Finding, error) {
		once.Do(func() { close(inside) })
		<-release
		return nil, nil
	}
	done := make(chan error)
	go func() { _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); done <- err }()
	<-inside
	if _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); !errors.Is(err, ErrScanInProgress) {
		t.Fatalf("second scan: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); err != nil {
		t.Fatalf("scan after the first ended: %v", err)
	}
}

func TestRunScansAtStartAndEverySixHours(t *testing.T) {
	st := newScanSetup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var starts []time.Time
	scan := st.s.ScanFiles
	st.s.ScanFiles = func(ctx context.Context, roots []string, opt secrets.Options) ([]secrets.Finding, error) {
		starts = append(starts, st.clock.Now())
		if len(starts) == 3 {
			st.clock.Advance(7 * time.Hour) // the third scan overruns the interval
		}
		return scan(ctx, roots, opt)
	}
	st.s.Sleep = func(_ context.Context, d time.Duration) error {
		*st.waits = append(*st.waits, d)
		st.clock.Advance(d)
		if len(*st.waits) == 4 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := st.s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{ScanInterval - 10*time.Minute, ScanInterval - 10*time.Minute, 0, ScanInterval - 10*time.Minute}
	for i, w := range *st.waits {
		if w != want[i] {
			t.Fatalf("waits %v, want %v", *st.waits, want)
		}
	}
	if starts[1].Sub(starts[0]) != ScanInterval || starts[2].Sub(starts[1]) != ScanInterval {
		t.Fatalf("scan starts %v", starts)
	}
	if _, _, _, accepted := st.srv.Snapshot(); accepted != 4 {
		t.Fatalf("want 4 uploads, got %d", accepted)
	}
}

// "interval_hours" sets the schedule, and the MCP proxy's events are sent after every scheduled
// scan, right after its upload.
func TestRunUsesIntervalHoursAndSendsEventsAfterEachScan(t *testing.T) {
	st := newScanSetup(t)
	st.s.Settings.IntervalHours = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var order []string
	scan := st.s.ScanFiles
	st.s.ScanFiles = func(ctx context.Context, roots []string, opt secrets.Options) ([]secrets.Finding, error) {
		order = append(order, "scan")
		return scan(ctx, roots, opt)
	}
	st.s.AfterUpload = func(context.Context, discovery.Report) (string, error) {
		_, _, _, accepted := st.srv.Snapshot()
		order = append(order, fmt.Sprintf("events after upload %d", accepted))
		return "", nil
	}
	st.s.Sleep = func(_ context.Context, d time.Duration) error {
		*st.waits = append(*st.waits, d)
		st.clock.Advance(d)
		if len(*st.waits) == 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := st.s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range *st.waits {
		if w != time.Hour-10*time.Minute {
			t.Fatalf("waits %v", *st.waits)
		}
	}
	want := "scan,events after upload 1,scan,events after upload 2,scan,events after upload 3"
	if got := strings.Join(order, ","); got != want {
		t.Fatalf("order %s", got)
	}
}

// An interval below one hour is raised to one hour.
func TestRunKeepsAtLeastOneHourBetweenScans(t *testing.T) {
	st := newScanSetup(t)
	st.s.Settings.IntervalHours = -5
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.s.Sleep = func(_ context.Context, d time.Duration) error {
		*st.waits = append(*st.waits, d)
		cancel()
		return context.Canceled
	}
	if err := st.s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := (*st.waits)[0]; got != 50*time.Minute {
		t.Fatalf("wait %v", got)
	}
}

// Regression for the clock-skew bug on the scan side: a refused upload (a 401 that may be a
// transient skew rather than a real revocation) must not stop the scanner. It reschedules and
// keeps running, so the agent recovers on its own once the token or clock settles.
func TestRunKeepsGoingWhenUploadIsRefused(t *testing.T) {
	st := newScanSetup(t)
	st.srv.SetRevoked(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.s.Sleep = func(_ context.Context, d time.Duration) error {
		st.clock.Advance(d)
		*st.waits = append(*st.waits, d)
		if len(*st.waits) == 3 { // three refused scans, each rescheduled — never a fatal stop
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := st.s.Run(ctx); err != nil {
		t.Fatalf("a refused upload must not stop the scanner; got %v", err)
	}
	if _, _, _, accepted := st.srv.Snapshot(); accepted != 0 {
		t.Fatalf("accepted %d, want 0 (the server refuses every upload)", accepted)
	}
	if len(*st.waits) != 3 {
		t.Fatalf("scanner should keep rescheduling; waits %v", *st.waits)
	}
}

func TestRunKeepsGoingAfterAFailedUpload(t *testing.T) {
	st := newScanSetup(t)
	st.s.Uploader.Retry = upload.Retry{Attempts: 2, First: time.Second, Max: time.Second}
	st.srv.FailNext = []int{503, 503}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.s.Sleep = func(_ context.Context, d time.Duration) error {
		st.clock.Advance(d)
		*st.waits = append(*st.waits, d)
		if len(*st.waits) == 2 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := st.s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, statuses, _, accepted := st.srv.Snapshot(); accepted != 1 || len(statuses) != 3 {
		t.Fatalf("statuses %v accepted %d", statuses, accepted)
	}
}

// With both heartbeats and uploads refused (revoked, or a clock skew that looks identical), RunAll
// must keep both jobs alive and retrying and return cleanly only when ctx ends — never a fatal
// stop that would let launchd/systemd leave the agent down.
func TestRunAllKeepsBothJobsAliveWhenRefused(t *testing.T) {
	f := &fakeServer{token: "dsenr_good", revoked: true}
	cs := &contracttest.Server{}
	cs.SetRevoked(true)
	mux := http.NewServeMux()
	mux.Handle("POST /v1/devices/findings", cs.Handler())
	mux.Handle("/", f.handler(t))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, ks := client.New(srv.URL), &keystore.Memory{}
	cfg, err := Enroll(context.Background(), c, ks, filepath.Join(t.TempDir(), "a.json"), srv.URL, "dsenr_good", Device{Name: "m", Platform: "macos"}, false)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ks.Load()
	cs.Pub = key.Public().(ed25519.PublicKey)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	hb, sc := 0, 0
	// Let each job loop a few times through the refusals, then end cleanly via ctx.
	stop := func(n *int) func(context.Context, time.Duration) error {
		return func(context.Context, time.Duration) error {
			mu.Lock()
			*n++
			done := hb >= 2 && sc >= 2
			mu.Unlock()
			if done {
				cancel()
				return context.Canceled
			}
			return nil
		}
	}
	h := &Heartbeater{Client: c, Key: key, Config: cfg, Log: quietLog(), Sleep: stop(&hb)}
	s := &Scanner{Env: discovery.Env{Home: testHome}, Keys: ks, Log: quietLog(),
		Uploader: &upload.Uploader{Client: c, Key: key, CredentialID: cfg.CredentialID, DeviceID: cfg.DeviceID, Log: quietLog(), Sleep: func(context.Context, time.Duration) error { return nil }},
		Discover: func(discovery.Env) (discovery.Report, error) { return stubReport, nil },
		ScanFiles: func(_ context.Context, _ []string, opt secrets.Options) ([]secrets.Finding, error) {
			return []secrets.Finding{stubFinding(opt.FingerprintKey)}, nil
		},
		Sleep: stop(&sc),
	}
	if err := RunAll(ctx, h, s); err != nil {
		t.Fatalf("RunAll must not return a fatal error when refused; got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hb < 2 || sc < 2 {
		t.Fatalf("jobs did not keep retrying: heartbeats=%d scans=%d", hb, sc)
	}
}

// A real discovery and a real scan of a small fake home make a batch the contract accepts.
func TestRealDiscoveryAndScanMatchContract(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "projects")
	cfgDir := filepath.Dir(discovery.MCPConfigPath(home, discovery.ToolClaudeDesktop))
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
	// A fake token, built at test time so no secret-shaped literal is committed.
	fake := "ghp" + "_" + strings.Repeat("Z7q", 12)
	if err := os.WriteFile(filepath.Join(proj, ".env"), []byte("X=1\nGITHUB_TOKEN="+fake+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := newScanSetup(t)
	st.s.Env = discovery.Env{Home: home}
	st.s.Discover, st.s.ScanFiles, st.s.Now = nil, nil, nil
	out, err := st.s.Once(context.Background(), ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Result.Response.Status != "accepted" || out.Prepared.Summary.Findings < 1 || out.Prepared.Summary.Folders != 1 {
		t.Fatalf("summary %+v", out.Prepared.Summary)
	}
	_, _, bodies, _ := st.srv.Snapshot()
	if bytes.Contains(bodies[0], []byte(fake)) || bytes.Contains(bodies[0], []byte("Z7qZ7q")) {
		t.Fatal("the secret value was uploaded")
	}
}

func TestScanPassesHomeAndSkipSettings(t *testing.T) {
	st := newScanSetup(t)
	var got secrets.Options
	st.s.Settings = config.ScanSettings{SkipDirs: []string{"vendor"}}
	st.s.ScanFiles = func(_ context.Context, _ []string, opt secrets.Options) ([]secrets.Finding, error) {
		got = opt
		opt.OnSkip(hp(".cache/uv"), secrets.SkipDownloaded)
		opt.OnSkip(hp("projects/.git"), secrets.SkipHousekeeping)
		opt.OnSkip(hp("projects/vendor"), secrets.SkipCustom)
		return nil, nil
	}
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.Home != testHome || got.SkipDirs != nil || len(got.ExtraSkipDirs) != 1 || got.ExtraSkipDirs[0] != "vendor" {
		t.Fatalf("options %+v", got)
	}
	if len(out.Skipped) != 3 || out.SkippedCount(secrets.SkipDownloaded) != 1 || out.SkippedCount(secrets.SkipCustom) != 1 {
		t.Fatalf("skipped %+v", out.Skipped)
	}

	st.s.Settings.NoDefaultSkips = true
	if _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if got.SkipDirs == nil || len(got.SkipDirs) != 0 {
		t.Fatalf("no_default_skips: SkipDirs %v, want empty and not nil", got.SkipDirs)
	}
	if got.SkipDocuments {
		t.Fatal("documents skipped without skip_documents")
	}
	st.s.Settings.SkipDocuments = true
	if _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if !got.SkipDocuments {
		t.Fatal("skip_documents not passed to the scan")
	}
}

// AfterUpload runs only after an accepted upload, and its failure never fails the scan.
func TestAfterUploadRunsAfterTheUploadAndCannotFailTheScan(t *testing.T) {
	st := newScanSetup(t)
	calls := 0
	st.s.AfterUpload = func(_ context.Context, r discovery.Report) (string, error) {
		calls++
		if len(r.Tools) != 1 {
			t.Errorf("report %+v", r)
		}
		return "MCP proxy events: not sent", errors.New("server unreachable")
	}
	out, err := st.s.Once(context.Background(), ScanOptions{})
	if err != nil || out.Result == nil || calls != 1 || out.AfterUpload != "MCP proxy events: not sent" {
		t.Fatalf("err %v, calls %d, outcome line %q", err, calls, out.AfterUpload)
	}
	if _, err := st.s.Once(context.Background(), ScanOptions{DryRun: true}); err != nil || calls != 1 {
		t.Fatalf("a dry run must not send: %v, %d", err, calls)
	}
	st.srv.SetRevoked(true)
	if _, err := st.s.Once(context.Background(), ScanOptions{}); err == nil || calls != 1 {
		t.Fatalf("a failed upload must not be followed by AfterUpload: %v, %d", err, calls)
	}
}

// Photos and the AI checks use Apple's frameworks: on Windows and Linux they are off without
// looking for their helpers, and the outcome says why.
func TestPhotosAndAIAreMacOSOnly(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		st := newScanSetup(t)
		st.s.goos = goos
		out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		if !out.NotMacOS || out.Photos != PhotosOffOS || out.AIChecks != ai.StatusOffDevice {
			t.Errorf("%s: NotMacOS=%v photos=%s ai=%s", goos, out.NotMacOS, out.Photos, out.AIChecks)
		}
	}
	st := newScanSetup(t)
	st.s.goos = "darwin"
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.NotMacOS || out.Photos == PhotosOffOS {
		t.Errorf("darwin: NotMacOS=%v photos=%s", out.NotMacOS, out.Photos)
	}
	// Settings still win, and injected helpers still run (tests of the AI layer use them).
	st = newScanSetup(t)
	st.s.goos = "linux"
	st.s.Settings.SkipPhotos = true
	st.s.Settings.AIOff = true
	if out, _ := st.s.Once(context.Background(), ScanOptions{DryRun: true}); out.Photos != PhotosOffConfig || out.AIChecks != ai.StatusOffSettings {
		t.Errorf("settings: photos=%s ai=%s", out.Photos, out.AIChecks)
	}
}
