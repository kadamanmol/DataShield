// Package config reads and writes the agent's settings file.
//
// The file holds no secrets: only the server address and the ids the server gave at enrollment.
// The private key lives in the key store (the macOS Keychain).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is what the agent remembers between runs.
type Config struct {
	ServerURL      string `json:"server_url"`
	DeviceID       string `json:"device_id"`
	CredentialID   string `json:"credential_id"`
	OrganizationID string `json:"organization_id"`
	// Scan changes which folders a scan skips. It is optional and set by hand.
	Scan *ScanSettings `json:"scan,omitempty"`
	// AI, when false, turns off the on-device AI checks (confidential documents and the
	// review of unclear secrets). They are on when the Mac can run Apple's model.
	AI *bool `json:"ai,omitempty"`
	// MCPProxy is the policy of the local MCP proxy (`datashield-agent mcp run`). Optional.
	MCPProxy *MCPProxySettings `json:"mcp_proxy,omitempty"`
}

// MCP proxy modes.
const (
	MCPModeLog    = "log"    // forward unchanged, record an event
	MCPModeRedact = "redact" // replace each matched value with [REDACTED:<rule_id>]
	MCPModeBlock  = "block"  // refuse requests with a serious secret to servers that can send data out
)

// MCPProxySettings is the optional "mcp_proxy" section of the settings file.
type MCPProxySettings struct {
	Mode             string `json:"mode,omitempty"`               // log (default), redact or block
	BlockMinSeverity string `json:"block_min_severity,omitempty"` // high (default), medium or low
}

// DefaultMCPProxySettings is the policy when the settings file has none.
var DefaultMCPProxySettings = MCPProxySettings{Mode: MCPModeLog, BlockMinSeverity: "high"}

// Normalized fills in defaults and checks the values. An unknown mode or severity is an
// error; the caller decides whether to fall back to the defaults.
func (m MCPProxySettings) Normalized() (MCPProxySettings, error) {
	out := m
	if out.Mode == "" {
		out.Mode = DefaultMCPProxySettings.Mode
	}
	if out.BlockMinSeverity == "" {
		out.BlockMinSeverity = DefaultMCPProxySettings.BlockMinSeverity
	}
	switch out.Mode {
	case MCPModeLog, MCPModeRedact, MCPModeBlock:
	default:
		return DefaultMCPProxySettings, fmt.Errorf("mcp_proxy.mode %q is not log, redact or block", m.Mode)
	}
	switch out.BlockMinSeverity {
	case "high", "medium", "low":
	default:
		return DefaultMCPProxySettings, fmt.Errorf("mcp_proxy.block_min_severity %q is not high, medium or low", m.BlockMinSeverity)
	}
	return out, nil
}

// LoadMCPProxySettings reads only the "mcp_proxy" section, normalized. A missing file or section
// gives the defaults. A file that can't be read or parsed, or values that aren't known, give the
// defaults and an error, so the proxy keeps working (in log mode) and can say why.
func LoadMCPProxySettings(path string) (MCPProxySettings, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the agent's own settings file
	if errors.Is(err, os.ErrNotExist) {
		return DefaultMCPProxySettings, nil
	}
	if err != nil {
		return DefaultMCPProxySettings, err
	}
	var c struct {
		MCPProxy *MCPProxySettings `json:"mcp_proxy"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return DefaultMCPProxySettings, fmt.Errorf("settings file %s is not valid JSON", path)
	}
	if c.MCPProxy == nil {
		return DefaultMCPProxySettings, nil
	}
	return c.MCPProxy.Normalized()
}

// ScanSettings is the optional "scan" section of the settings file.
type ScanSettings struct {
	// SkipDirs are skipped as well as the default folders: a folder name ("vendor") or the
	// end of a path ("Library/Containers/com.example.app").
	SkipDirs []string `json:"skip_dirs,omitempty"`
	// NoDefaultSkips scans the default folders too (downloaded code, .git and so on).
	NoDefaultSkips bool `json:"no_default_skips,omitempty"`
	// SkipDocuments stops reading the text of PDF, Word and Excel files.
	SkipDocuments bool `json:"skip_documents,omitempty"`
	// SkipPhotos stops reading the text in photos and scanned PDFs (their names are still
	// checked).
	SkipPhotos bool `json:"skip_photos,omitempty"`
	// IntervalHours is the time between the starts of two scans in `run` (default 6, at
	// least 1).
	IntervalHours int `json:"interval_hours,omitempty"`
	// AIOff is copied from the top-level "ai": false.
	AIOff bool `json:"-"`
}

// Scan schedule limits for "interval_hours".
const (
	DefaultScanIntervalHours = 6
	MinScanIntervalHours     = 1
	MaxScanIntervalHours     = 24 * 30
)

// ScanInterval is the time between the starts of two scheduled scans: "interval_hours", or 6
// hours when it is missing or 0. Values are kept between 1 hour and 30 days; adjusted says a
// value was moved into that range.
func (s ScanSettings) ScanInterval() (interval time.Duration, adjusted bool) {
	h := s.IntervalHours
	switch {
	case h == 0:
		h = DefaultScanIntervalHours
	case h < MinScanIntervalHours:
		h, adjusted = MinScanIntervalHours, true
	case h > MaxScanIntervalHours:
		h, adjusted = MaxScanIntervalHours, true
	}
	return time.Duration(h) * time.Hour, adjusted
}

// LoadScanSettings reads only the "scan" section, so a dry run works on a device that is not
// enrolled. A missing file gives empty settings.
func LoadScanSettings(path string) (ScanSettings, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the agent's own settings file
	if errors.Is(err, os.ErrNotExist) {
		return ScanSettings{}, nil
	}
	if err != nil {
		return ScanSettings{}, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return ScanSettings{}, fmt.Errorf("settings file %s is not valid: %w", path, err)
	}
	var out ScanSettings
	if c.Scan != nil {
		out = *c.Scan
	}
	out.AIOff = c.AI != nil && !*c.AI
	return out, nil
}

// ErrNotEnrolled means there is no settings file yet.
var ErrNotEnrolled = errors.New("this device is not enrolled; run `datashield-agent enroll`")

// DefaultPath is ~/Library/Application Support/DataShield/agent.json on macOS
// (os.UserConfigDir picks the right folder on each platform).
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "DataShield", "agent.json"), nil
}

// Load reads the settings file.
func Load(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the agent's own settings file
	if errors.Is(err, os.ErrNotExist) {
		return c, ErrNotEnrolled
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("settings file %s is not valid: %w", path, err)
	}
	if c.DeviceID == "" || c.CredentialID == "" || c.ServerURL == "" {
		return c, ErrNotEnrolled
	}
	return c, nil
}

// Save writes the settings file atomically with owner-only permissions.
func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Remove deletes the settings file. A missing file is not an error.
func Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ValidateServerURL accepts https URLs, and plain http only for localhost (local development).
// A path prefix is kept (the API base URL may live under a path, for example
// https://gateway.example.com/datashield), only a trailing slash and any query or fragment are
// trimmed so the base joins cleanly with the "/v1/..." request paths. A bare host with no scheme
// gets a clear error that suggests https:// rather than a vague "not a valid URL".
func ValidateServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("server URL %q is not a valid URL: %w", raw, err)
	}
	if u.Host == "" {
		// A bare host like "api.example.com" (or "api.example.com/prefix") parses with no scheme
		// and an empty Host: everything lands in Opaque or Path. Point at the missing scheme.
		if u.Scheme == "" && raw != "" {
			return "", fmt.Errorf("server URL %q needs a scheme; write it as https://%s", raw, raw)
		}
		return "", fmt.Errorf("server URL %q is not a valid URL (no host)", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return "", errors.New("server URL must use https (http is allowed only for localhost)")
		}
	default:
		return "", errors.New("server URL must start with https://")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}
