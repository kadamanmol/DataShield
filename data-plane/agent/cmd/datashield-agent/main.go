// Command datashield-agent is the DataShield device agent.
//
//	datashield-agent enroll --server https://api.example.com --token dsenr_...
//	datashield-agent run
//	datashield-agent discover
//	datashield-agent scan [--dry-run] [--json]
//	datashield-agent status
//	datashield-agent service install|uninstall|status
//	datashield-agent mcp install|uninstall|status|upload|run ...
//	datashield-agent version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/runner"
	"datashield/agent/internal/upload"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `DataShield device agent

Usage:
  datashield-agent enroll --server URL [--token TOKEN] [--name NAME]
  datashield-agent run
  datashield-agent discover [--home DIR] [--project DIR]...
  datashield-agent scan [--dry-run] [--json] [--home DIR] [--project DIR]...
  datashield-agent status
  datashield-agent service install|uninstall|status
  datashield-agent mcp install|uninstall|status|upload|run ...
  datashield-agent version

Commands:
  enroll    register this device with your organization (once)
  run       send a heartbeat every 5 minutes and scan at start and then every 6 hours
            ("scan": {"interval_hours": N} in the settings file changes it; at least 1)
  discover  print the AI tools found on this device and the folders they reach, as JSON
            (nothing is sent)
  scan      find the AI tools, scan the folders they reach for secrets and upload the result;
            prints counts only. --dry-run sends nothing; --json prints JSON instead
  status    show whether the server accepts this device
  service   run the agent in the background from login on, as you (see datashield-agent
            service help)
  mcp       run AI tools' local MCP servers through the DataShield proxy, which checks tool
            calls for secrets (see datashield-agent mcp help)

The enrollment token can also be given in DATASHIELD_ENROLLMENT_TOKEN, which keeps it out of
your shell history. A scan never sends secret values: only the rule that matched, the file
path and line, and a keyed fingerprint. Folder and file paths are sent as they are.
`

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "enroll":
		err = cmdEnroll(ctx, args[1:], stdout)
	case "run":
		err = cmdRun(ctx, stderr)
	case "discover":
		err = cmdDiscover(args[1:], stdout, stderr)
	case "scan":
		err = cmdScan(ctx, args[1:], stdout, stderr)
	case "status":
		err = cmdStatus(ctx, stdout)
	case "service":
		return serviceMain(args[1:], stdout, stderr)
	case "mcp":
		var code int
		code, err = cmdMCP(ctx, args[1:], stdout, stderr)
		if err == nil && code != 0 {
			return code
		}
	case "fix":
		return fixMain(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if errors.Is(err, runner.ErrRevoked) {
		fmt.Fprintln(stderr, err)
		return 0 // a clean stop: launchd must not restart a revoked agent
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func cmdEnroll(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := fs.String("server", "", "control plane URL, for example https://api.example.com")
	token := fs.String("token", "", "one-time enrollment token from your admin")
	name := fs.String("name", "", "device name shown to admins (default: this computer's name)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		*token = os.Getenv("DATASHIELD_ENROLLMENT_TOKEN")
	}
	if *server == "" || *token == "" {
		return errors.New("enroll needs --server and an enrollment token (--token or DATASHIELD_ENROLLMENT_TOKEN)")
	}
	serverURL, err := config.ValidateServerURL(*server)
	if err != nil {
		return err
	}
	cfgPath, err := config.DefaultPath()
	if err != nil {
		return err
	}
	d := thisDevice()
	if *name != "" {
		d.Name = *name
	}
	cfg, err := runner.Enroll(ctx, client.New(serverURL), keystore.Default(), cfgPath, serverURL, *token, d)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Enrolled %q as device %s.\nSettings: %s\n", d.Name, cfg.DeviceID, cfgPath)
	return nil
}

func load() (config.Config, keystore.Store, error) {
	cfgPath, err := config.DefaultPath()
	if err != nil {
		return config.Config{}, nil, err
	}
	cfg, err := config.Load(cfgPath)
	return cfg, deviceKeys(), err
}

func cmdRun(ctx context.Context, stderr io.Writer) error {
	cfg, ks, err := load()
	if err != nil {
		return err
	}
	key, err := ks.Load()
	if err != nil {
		return fmt.Errorf("%w (enroll again to make a new key)", err)
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	c := client.New(cfg.ServerURL)
	h := &runner.Heartbeater{
		Client: c,
		Key:    key,
		Config: cfg,
		Device: thisDevice(),
		Log:    log,
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var settings config.ScanSettings
	if cfg.Scan != nil {
		settings = *cfg.Scan
	}
	settings.AIOff = cfg.AI != nil && !*cfg.AI
	s := &runner.Scanner{
		Settings:       settings,
		AICachePath:    aiCachePath(),
		PhotoCachePath: cacheFile("photo-cache.json"),
		Env:            discovery.Env{Home: home},
		Keys:           fingerprintKeys(),
		Uploader: &upload.Uploader{
			Client: c, Key: key, CredentialID: cfg.CredentialID, DeviceID: cfg.DeviceID,
			Retry: upload.DefaultRetry, Log: log,
		},
		AfterUpload: afterScanUpload(cfg, key, log),
		Log:         log,
	}
	return runner.RunAll(ctx, h, s)
}

func cmdStatus(ctx context.Context, stdout io.Writer) error {
	cfg, ks, err := load()
	if errors.Is(err, config.ErrNotEnrolled) {
		fmt.Fprintln(stdout, "Not enrolled.")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Server:  %s\nDevice:  %s\n", cfg.ServerURL, cfg.DeviceID)
	key, err := ks.Load()
	if err != nil {
		fmt.Fprintln(stdout, "Key:     missing (enroll again)")
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	h := &runner.Heartbeater{Client: client.New(cfg.ServerURL), Key: key, Config: cfg, Device: thisDevice()}
	switch err := h.Once(ctx); {
	case err == nil:
		fmt.Fprintln(stdout, "Status:  connected")
	case errors.Is(err, client.ErrUnauthorized):
		fmt.Fprintln(stdout, "Status:  not accepted (revoked, or this computer's clock is off)")
	default:
		fmt.Fprintf(stdout, "Status:  server unreachable (%v)\n", err)
	}
	return nil
}

func thisDevice() runner.Device {
	name, _ := os.Hostname()
	return runner.Device{
		Name:         strings.TrimSuffix(name, ".local"),
		Platform:     platform(),
		OSVersion:    osVersion(),
		AgentVersion: version,
	}
}

func platform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func osVersion() string {
	if runtime.GOOS != "darwin" {
		return otherOSVersion() // osversion_*.go
	}
	out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output() // #nosec G204 -- fixed command
	if err != nil {
		return ""
	}
	return "macOS " + strings.TrimSpace(string(out))
}
