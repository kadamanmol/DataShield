package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"datashield/agent/internal/ai"
	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/runner"
	"datashield/agent/internal/secrets"
	"datashield/agent/internal/upload"
)

var errUsage = errors.New("usage")

// Replaceable in tests, so they never touch the real Keychain.
var (
	fingerprintKeys = keystore.DefaultFingerprintKeys
	deviceKeys      = keystore.Default
)

// cliRetry is shorter than the background agent's: someone is waiting at the terminal.
var cliRetry = upload.Retry{Attempts: 3, First: 5 * time.Second, Max: 20 * time.Second}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// envFlags adds --home and --project to fs.
func envFlags(fs *flag.FlagSet) func() (discovery.Env, error) {
	home := fs.String("home", "", "home folder to look in (default: yours)")
	var projects stringList
	fs.Var(&projects, "project", "also check this project folder for per-project AI tool settings (repeatable)")
	return func() (discovery.Env, error) {
		h := *home
		if h == "" {
			var err error
			if h, err = os.UserHomeDir(); err != nil {
				return discovery.Env{}, err
			}
		}
		// An absolute home folder, so a relative --home matches the absolute paths that
		// discovery reports (the scanner's home-relative skips and severities rely on it).
		abs, err := filepath.Abs(h)
		if err != nil {
			return discovery.Env{}, err
		}
		return discovery.Env{Home: abs, ProjectDirs: projects}, nil
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func cmdDiscover(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("discover", stderr)
	env := envFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	e, err := env()
	if err != nil {
		return err
	}
	report, err := discovery.Discover(e)
	if err != nil {
		return err
	}
	if report.Tools == nil {
		report.Tools = []discovery.Tool{}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// scanJSON is the --json output: counts, and the upload's answer. A dry run also prints the
// batch it would have sent.
type scanJSON struct {
	DryRun       bool                     `json:"dry_run"`
	MCPEvents    string                   `json:"mcp_events,omitempty"`
	TemporaryKey bool                     `json:"temporary_fingerprint_key,omitempty"`
	Summary      upload.Summary           `json:"summary"`
	Upload       *client.FindingsResponse `json:"upload,omitempty"`
	Batch        *upload.Batch            `json:"batch,omitempty"`
	Skipped      []runner.SkippedDir      `json:"skipped_dirs,omitempty"`
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("scan", stderr)
	dryRun := fs.Bool("dry-run", false, "scan but send nothing")
	asJSON := fs.Bool("json", false, "print JSON instead of a summary")
	env := envFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	e, err := env()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	settings, err := scanSettings()
	if err != nil {
		return err
	}
	s := &runner.Scanner{Env: e, Keys: fingerprintKeys(), Log: log, Settings: settings, AICachePath: aiCachePath(), PhotoCachePath: cacheFile("photo-cache.json")}
	if !*dryRun {
		cfg, ks, err := load()
		if err != nil {
			return err
		}
		key, err := ks.Load()
		if err != nil {
			return fmt.Errorf("%w (enroll again to make a new key)", err)
		}
		s.Uploader = &upload.Uploader{
			Client: client.New(cfg.ServerURL), Key: key,
			CredentialID: cfg.CredentialID, DeviceID: cfg.DeviceID,
			Retry: cliRetry, Log: log,
		}
		s.AfterUpload = afterScanUpload(cfg, key, log)
	}
	out, err := s.Once(ctx, runner.ScanOptions{DryRun: *dryRun})
	if errors.Is(err, client.ErrUnauthorized) {
		return errors.New("the server did not accept this device (revoked, or this computer's clock is off)")
	}
	if err != nil {
		return err
	}
	if *asJSON {
		j := scanJSON{DryRun: *dryRun, TemporaryKey: out.TemporaryKey, Summary: out.Prepared.Summary, Skipped: out.Skipped, MCPEvents: out.AfterUpload}
		if out.Result != nil {
			j.Upload = &out.Result.Response
		}
		if *dryRun {
			j.Batch = &out.Prepared.Batch
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(j)
	}
	printSummary(stdout, out, *dryRun)
	if rp, err := installedPath(); err == nil {
		printUndone(stdout, undoneInstalls(e.Home, rp))
	}
	return nil
}

func folders(n int) string {
	if n == 1 {
		return "1 folder"
	}
	return fmt.Sprintf("%d folders", n)
}

// scanSettings reads the optional "scan" section of the settings file.
func scanSettings() (config.ScanSettings, error) {
	path, err := config.DefaultPath()
	if err != nil {
		return config.ScanSettings{}, nil
	}
	return config.LoadScanSettings(path)
}

// printSummary writes counts only: never a secret value, a fingerprint or a path.
func printSummary(w io.Writer, out runner.ScanOutcome, dryRun bool) {
	s := out.Prepared.Summary
	fmt.Fprintf(w, "Scanned %d folders reached by %d AI tools (%d servers) in %s.\n",
		len(out.Roots), s.Tools, s.Servers, out.Took.Round(time.Second))
	fmt.Fprintf(w, "Secrets found: %d (high %d, medium %d, low %d)\n",
		s.Findings, s.BySeverity.High, s.BySeverity.Medium, s.BySeverity.Low)
	if len(s.ByTool) > 0 {
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "AI tool\tServers\tFolders\tSecrets in reach\tHigh\tMedium\tLow")
		for _, t := range s.ByTool {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", t.Name, t.Servers, t.Folders, t.Findings,
				t.BySeverity.High, t.BySeverity.Medium, t.BySeverity.Low)
		}
		_ = tw.Flush()
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, aiLine(out))
	fmt.Fprintln(w, photoLine(out))
	if n := out.PhotoLibraryCount(); n > 0 {
		fmt.Fprintf(w, "Skipped the Photos library: %d photos there were not checked.\n", n)
	}
	if n := out.SkippedCount(secrets.SkipDownloaded); n > 0 {
		fmt.Fprintf(w, "Skipped %s of downloaded code (packages, caches, editor extensions, SDKs).\n", folders(n))
	}
	if n := out.SkippedCount(secrets.SkipCustom); n > 0 {
		fmt.Fprintf(w, "Skipped %s listed in the settings file.\n", folders(n))
	}
	if s.Dropped > 0 {
		fmt.Fprintf(w, "Left out %d entries the server cannot accept (for example relative paths).\n", s.Dropped)
	}
	if s.Truncated > 0 {
		fmt.Fprintf(w, "Left out %d entries over the upload limits; sent as a partial batch, so nothing earlier is marked resolved.\n", s.Truncated)
	}
	if out.KeyCreated {
		fmt.Fprintf(w, "Made this device's fingerprint key (stored in %s).\n", keystore.DefaultPlace())
	}
	switch {
	case dryRun && out.TemporaryKey:
		fmt.Fprintln(w, "Dry run: nothing was sent. No fingerprint key is stored yet, so a temporary one was used.")
	case dryRun:
		fmt.Fprintln(w, "Dry run: nothing was sent.")
	case out.Result != nil:
		r := out.Result.Response
		fmt.Fprintf(w, "Upload: %s (batch %s): %d findings, %d resolved since the last scan.\n",
			r.Status, r.BatchID, r.Counts.Findings, r.Counts.ResolvedFindings)
	}
	if out.AfterUpload != "" {
		fmt.Fprintln(w, out.AfterUpload)
	}
}

// aiCachePath is ai-cache.json next to the settings file; "" when there is no such folder.
func aiCachePath() string { return cacheFile("ai-cache.json") }

// cacheFile is a file next to the settings file; "" when there is no such folder.
func cacheFile(name string) string {
	p, err := config.DefaultPath()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(p), name)
}

// photoLine says whether photos and scanned PDFs were read, in counts only.
func photoLine(out runner.ScanOutcome) string {
	switch out.Photos {
	case runner.PhotosOn:
		if out.PhotosLeft > 0 {
			return fmt.Sprintf("Photos: read; %d more are left for the next scan.", out.PhotosLeft)
		}
		return "Photos: read (text in photos and scanned PDFs checked)."
	case runner.PhotosOffConfig:
		return `Photos: not read ("skip_photos": true in the settings file).`
	case runner.PhotosNoHelper:
		return "Photos: not read (datashield-vision is not installed next to the agent)."
	case runner.PhotosOffOS:
		return "Photos: not read (macOS only)."
	default:
		return "Photos: not read (the photo reader failed to start)."
	}
}

// aiLine says whether the on-device AI checks ran, in counts only.
func aiLine(out runner.ScanOutcome) string {
	switch out.AIChecks {
	case ai.StatusOn:
		return fmt.Sprintf("AI checks: on (%d confidential documents found, %d unclear secrets judged likely examples).",
			out.AILabelled, out.AILowered)
	case ai.StatusOffSettings:
		return `AI checks: off ("ai": false in the settings file).`
	case ai.StatusOffNoHelper:
		return "AI checks: off (datashield-ml is not installed next to the agent)."
	case ai.StatusOffDevice:
		if out.NotMacOS {
			return "AI checks: off (macOS only)."
		}
		return "AI checks: off (this Mac can't run Apple's on-device model: it needs Apple silicon and macOS 26)."
	case ai.StatusOffAppleIntel:
		return "AI checks: off (turn on Apple Intelligence in System Settings to use them)."
	case ai.StatusOffNotReady:
		return "AI checks: off (Apple's model is still downloading; try again later)."
	default:
		return "AI checks: off (the helper failed; the scan used its rules alone)."
	}
}
