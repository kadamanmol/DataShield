package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"sort"
	"sync/atomic"
	"time"

	"datashield/agent/internal/ai"
	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/secrets"
	"datashield/agent/internal/upload"
	"datashield/agent/internal/vision"
)

// ScanInterval is the default time between the starts of two scans in `run`; the settings
// file's "scan": {"interval_hours": N} changes it (see config.ScanSettings.ScanInterval).
const ScanInterval = config.DefaultScanIntervalHours * time.Hour

// ErrScanInProgress means another scan is still running in this process.
var ErrScanInProgress = errors.New("a scan is already running")

// Scanner finds the AI tools on this device, scans the folders they reach for secrets and
// uploads one complete findings batch.
type Scanner struct {
	Env      discovery.Env
	Keys     keystore.FingerprintKeys // the fingerprint key; made on the first scan
	Uploader *upload.Uploader         // nil is fine for dry runs
	Log      *slog.Logger
	Settings config.ScanSettings // folders to skip as well, or none of the defaults

	// Replaceable in tests.
	Now       func() time.Time
	Sleep     func(ctx context.Context, d time.Duration) error
	Discover  func(discovery.Env) (discovery.Report, error)
	ScanFiles func(ctx context.Context, roots []string, opt secrets.Options) ([]secrets.Finding, error)
	// StartAI starts the on-device model for one scan; nil runs the datashield-ml helper.
	// It returns a nil model with the reason when the AI checks can't run.
	StartAI func(ctx context.Context) (ai.Model, ai.Status, func())

	// AICachePath keeps the on-device AI's answers between scans ("" keeps none).
	AICachePath string
	// StartVision starts the photo text reader for one scan; nil runs datashield-vision.
	StartVision func(ctx context.Context) (vision.Reader, PhotoStatus, func())
	// PhotoCachePath keeps each photo's findings (never its text) between scans.
	PhotoCachePath string
	// AfterUpload, when set, runs after each accepted findings upload (the MCP proxy's events
	// are sent then). It returns a line for the summary ("" for none). Its error is logged and
	// never fails the scan.
	AfterUpload func(ctx context.Context, report discovery.Report) (string, error)

	goos    string // "" is this computer's; tests set another to check the macOS-only parts
	running atomic.Bool
}

func (s *Scanner) notMacOS() bool {
	goos := s.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	return goos != "darwin"
}

// ScanOptions change one scan.
type ScanOptions struct {
	// DryRun discovers and scans but sends nothing. When no fingerprint key is stored yet (or the
	// store can't be read) it uses a temporary key and saves nothing.
	DryRun bool
}

// ScanOutcome is what one scan did.
type ScanOutcome struct {
	Prepared     upload.Prepared
	Report       discovery.Report
	Roots        []string // folders scanned
	Result       *upload.Result
	KeyCreated   bool // the fingerprint key was made by this scan
	TemporaryKey bool // dry run without a stored key: fingerprints won't match real uploads
	Took         time.Duration
	Skipped      []SkippedDir // folders the scan did not walk into
	AIChecks     ai.Status    // whether the on-device AI checks ran, and if not, why
	AILabelled   int          // documents the AI found confidential
	AILowered    int          // unclear secrets the AI judged likely examples
	Photos       PhotoStatus  // whether photos and scanned PDFs were read
	PhotosLeft   int          // photos left for the next scan by the per-scan limits
	AfterUpload  string       // AfterUpload's summary line
	// NotMacOS: photos and the AI checks use Apple's frameworks, so they are off on Windows and
	// Linux (Photos is PhotosOffOS, AIChecks is ai.StatusOffDevice).
	NotMacOS bool
}

// PhotoStatus says whether a scan read the text in photos, and if not, why.
type PhotoStatus string

const (
	PhotosOn        PhotoStatus = "on"
	PhotosOffConfig PhotoStatus = "off-settings"       // "skip_photos": true
	PhotosNoHelper  PhotoStatus = "off-helper-missing" // datashield-vision isn't installed
	PhotosError     PhotoStatus = "off-error"          // the helper didn't start
	PhotosOffOS     PhotoStatus = "off-not-macos"      // the reader uses Apple's Vision: macOS only
)

// PhotoLibraryCount counts the photos in the skipped Photos libraries, on the device only.
func (o ScanOutcome) PhotoLibraryCount() int {
	n := 0
	for _, d := range o.Skipped {
		if d.Reason == secrets.SkipPhotoLibrary {
			n += secrets.CountPhotos(d.Path)
		}
	}
	return n
}

// SkippedDir is a folder a scan did not walk into, and why. It stays on the device.
type SkippedDir struct {
	Path   string             `json:"path"`
	Reason secrets.SkipReason `json:"reason"`
}

// SkippedCount counts the skipped folders with this reason.
func (o ScanOutcome) SkippedCount(why secrets.SkipReason) int {
	n := 0
	for _, d := range o.Skipped {
		if d.Reason == why {
			n++
		}
	}
	return n
}

// Once runs one scan: discover, scan the reached folders, build the batch and, unless DryRun,
// upload it. Only one scan runs at a time; a second call meanwhile gets ErrScanInProgress.
func (s *Scanner) Once(ctx context.Context, opt ScanOptions) (ScanOutcome, error) {
	if !s.running.CompareAndSwap(false, true) {
		return ScanOutcome{}, ErrScanInProgress
	}
	defer s.running.Store(false)
	var out ScanOutcome
	out.NotMacOS = s.notMacOS()

	key, err := s.fingerprintKey(opt, &out)
	if err != nil {
		return out, err
	}
	now := s.now
	started := now()
	discover := s.Discover
	if discover == nil {
		discover = discovery.Discover
	}
	report, err := discover(s.Env)
	if err != nil {
		return out, err
	}
	out.Report = report
	out.Roots = ScanRoots(report, s.Env.Home)
	scan := s.ScanFiles
	if scan == nil {
		scan = secrets.Scan
	}
	sopt := secrets.Options{
		FingerprintKey: key,
		Home:           s.Env.Home,
		ExtraSkipDirs:  s.Settings.SkipDirs,
		SkipDocuments:  s.Settings.SkipDocuments,
		OnSkip: func(dir string, why secrets.SkipReason) {
			out.Skipped = append(out.Skipped, SkippedDir{Path: dir, Reason: why})
		},
	}
	if s.Settings.NoDefaultSkips {
		sopt.SkipDirs = []string{}
	}
	reader, photos, stopVision := s.startVision(ctx)
	defer stopVision()
	out.Photos = photos
	if reader != nil {
		sopt.Vision = reader
		sopt.PhotoCachePath = s.PhotoCachePath
		sopt.OnPhotosDeferred = func(n int) { out.PhotosLeft = n }
	}
	model, status, stop := s.startAI(ctx)
	defer stop()
	out.AIChecks = status
	if model != nil {
		sopt.AI = model
		sopt.AICachePath = s.AICachePath
	}
	findings, err := scan(ctx, out.Roots, sopt)
	if err != nil {
		return out, err // only a cancelled context; an incomplete scan is never uploaded
	}
	finished := now()
	out.Took = finished.Sub(started)
	for _, f := range findings {
		switch f.AINote {
		case secrets.AINoteLabel:
			out.AILabelled++
		case secrets.AINoteLikelyExample:
			out.AILowered++
		}
	}
	out.Prepared, err = upload.Build(upload.Input{
		StartedAt: started, FinishedAt: finished, Report: report, Findings: findings,
		AIChecks: string(status),
	})
	if err != nil || opt.DryRun {
		return out, err
	}
	if s.Uploader == nil {
		return out, errors.New("no uploader configured")
	}
	res, err := s.Uploader.Send(ctx, out.Prepared)
	if err != nil {
		return out, err
	}
	out.Result = &res
	if s.AfterUpload != nil {
		line, err := s.AfterUpload(ctx, report)
		if err != nil {
			s.log().Warn("sending after the findings upload failed; the scan itself succeeded", "error", err.Error())
		}
		out.AfterUpload = line
	}
	return out, nil
}

func (s *Scanner) startVision(ctx context.Context) (vision.Reader, PhotoStatus, func()) {
	if s.Settings.SkipPhotos {
		return nil, PhotosOffConfig, func() {}
	}
	if s.StartVision != nil {
		return s.StartVision(ctx)
	}
	if s.notMacOS() {
		return nil, PhotosOffOS, func() {}
	}
	path, err := vision.FindHelper()
	if err != nil {
		return nil, PhotosNoHelper, func() {}
	}
	h, err := vision.Start(ctx, path)
	if err != nil {
		return nil, PhotosError, func() {}
	}
	return h, PhotosOn, h.Close
}

func (s *Scanner) startAI(ctx context.Context) (ai.Model, ai.Status, func()) {
	if s.Settings.AIOff {
		return nil, ai.StatusOffSettings, func() {}
	}
	if s.StartAI != nil {
		return s.StartAI(ctx)
	}
	if s.notMacOS() {
		return nil, ai.StatusOffDevice, func() {}
	}
	path, err := ai.FindHelper()
	if err != nil {
		return nil, ai.StatusOffNoHelper, func() {}
	}
	h, status := ai.Start(ctx, path)
	if h == nil {
		return nil, status, func() {}
	}
	return h, status, h.Close
}

func (s *Scanner) fingerprintKey(opt ScanOptions, out *ScanOutcome) ([]byte, error) {
	if opt.DryRun {
		if s.Keys != nil {
			if key, err := s.Keys.LoadFingerprintKey(); err == nil {
				return key, nil
			}
		}
		out.TemporaryKey = true
		key := make([]byte, keystore.FingerprintKeySize)
		_, err := randRead(key)
		return key, err
	}
	if s.Keys == nil {
		return nil, errors.New("no fingerprint key store")
	}
	key, created, err := keystore.LoadOrCreateFingerprintKey(s.Keys)
	if err != nil {
		return nil, fmt.Errorf("fingerprint key: %w", err)
	}
	out.KeyCreated = created
	return key, nil
}

// Run scans now and then every interval_hours from the settings (6 hours by default; measured
// from the start of the previous scan; a scan that overruns is followed at once by the next, so
// two never run at the same time) until ctx ends. After each accepted upload, AfterUpload sends
// the MCP proxy's events. Upload errors are retried
// by the uploader with growing waits; if it still fails, the next scheduled scan makes a new
// batch. A refused upload (even a 401) is retried at the next scheduled scan, never fatal: as in
// the heartbeat loop, a 401 may be a transient clock skew or an expired token rather than a real
// revocation, so the scanner keeps running and recovers on its own.
func (s *Scanner) Run(ctx context.Context) error {
	sleep := s.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	log := s.log()
	interval, adjusted := s.Settings.ScanInterval()
	if adjusted {
		log.Warn("scan.interval_hours is out of range; using the nearest allowed value",
			"set", s.Settings.IntervalHours, "using_hours", int(interval/time.Hour))
	}
	log.Info("scan schedule", "every", interval.String())
	for {
		start := s.now()
		out, err := s.Once(ctx, ScanOptions{})
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, client.ErrUnauthorized):
			log.Warn("upload refused (clock skew, an expired token, or a revoked device); will try again at the next scheduled scan")
		case err != nil:
			log.Warn("scan failed; will try again at the next scheduled scan", "error", err.Error())
		default:
			log.Info("scan uploaded", "status", out.Result.Response.Status,
				"summary", out.Prepared.Summary.String(), "took", out.Took.Round(time.Second).String())
		}
		wait := max(start.Add(interval).Sub(s.now()), 0)
		if err := sleep(ctx, wait); err != nil {
			return nil
		}
	}
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Scanner) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// ScanRoots lists the folders to scan: every folder any server reaches, cleaned and without
// repeats. A reach of the whole disk is scanned as the home folder instead (the scanner would
// otherwise walk the system); the reach itself is still reported as the whole disk.
func ScanRoots(r discovery.Report, home string) []string {
	seen := map[string]bool{}
	var roots []string
	for _, t := range r.Tools {
		for _, srv := range t.Servers {
			for _, reach := range srv.Reaches {
				p := filepath.Clean(reach.Path)
				if discovery.IsDiskRoot(p) { // / or C:\: the home folder stands for it
					if home == "" {
						continue
					}
					p = filepath.Clean(home)
				}
				if !filepath.IsAbs(p) || seen[p] {
					continue
				}
				seen[p] = true
				roots = append(roots, p)
			}
		}
	}
	sort.Strings(roots)
	return roots
}

// RunAll runs the heartbeat and the scan schedule side by side until ctx ends. Neither job exits
// on its own any more (a 401 is retried, not fatal), so in practice both return only when ctx
// ends; if one ever returns an error, the other is stopped and the first error is returned.
func RunAll(ctx context.Context, h *Heartbeater, s *Scanner) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- h.Run(ctx) }()
	go func() { errs <- s.Run(ctx) }()
	first := <-errs
	cancel()
	second := <-errs
	if first != nil {
		return first
	}
	return second
}
