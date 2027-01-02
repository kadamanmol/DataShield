// Package runner holds the agent's jobs: enroll once, then send heartbeats and scan until stopped.
package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/devicetoken"
	"datashield/agent/internal/keystore"
)

// ErrAlreadyEnrolled means a config already exists for this device. Enroll refuses to replace it
// unless force is set, so a second enrollment can't silently register a duplicate server device
// and throw the old key away.
var ErrAlreadyEnrolled = errors.New("this device is already enrolled; run `datashield-agent enroll --force` to replace the enrollment with a new device and key")

// Defaults from the M2 design.
const (
	DefaultInterval = 5 * time.Minute
	FirstRetry      = 30 * time.Second
)

// Device describes this machine for enrollment and heartbeats.
type Device struct {
	Name         string
	Platform     string
	OSVersion    string
	AgentVersion string
}

// Enroll makes a new key, registers it with the server, and saves the key and settings.
//
// If a config already exists it refuses unless force is set, so re-running enroll by mistake can't
// register a duplicate server device and discard the working key (pass force to rotate on purpose).
//
// Ordering keeps a partial failure from stranding an orphan server device: the key is stored
// before the server call, because the key doesn't depend on the device ID and a keystore failure
// (a locked Keychain, say) must happen before any device is registered. If the server then refuses
// enrollment, the new key is rolled back (the previous key, if any, is restored) so a failed
// enrollment leaves the earlier state intact. The only write left after the server call is the
// config file, whose failure is also rolled back; the registered device itself can't be undone
// from the agent, which is inherent without a server-side delete.
func Enroll(ctx context.Context, c *client.Client, ks keystore.Store, cfgPath, serverURL, enrollmentToken string, d Device, force bool) (config.Config, error) {
	switch _, err := config.Load(cfgPath); {
	case err == nil:
		if !force {
			return config.Config{}, ErrAlreadyEnrolled
		}
	case errors.Is(err, config.ErrNotEnrolled):
		// not enrolled yet: go ahead
	default:
		return config.Config{}, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return config.Config{}, err
	}

	// Remember any existing key so a failed (re-)enrollment can be undone.
	oldKey, hadKey := ks.Load()
	restore := func() {
		if hadKey == nil {
			_ = ks.Save(oldKey)
		} else {
			_ = ks.Delete()
		}
	}
	if err := ks.Save(priv); err != nil {
		return config.Config{}, fmt.Errorf("store device key: %w", err)
	}

	resp, err := c.Enroll(ctx, client.EnrollRequest{
		EnrollmentToken: enrollmentToken,
		PublicKey:       base64.StdEncoding.EncodeToString(pub),
		Name:            d.Name,
		Platform:        d.Platform,
		OSVersion:       d.OSVersion,
		AgentVersion:    d.AgentVersion,
	})
	if errors.Is(err, client.ErrUnauthorized) {
		restore()
		return config.Config{}, errors.New("the enrollment token was not accepted (it may be wrong, used or expired); ask your admin for a new one")
	}
	if err != nil {
		restore()
		return config.Config{}, err
	}
	cfg := config.Config{
		ServerURL:      serverURL,
		DeviceID:       resp.DeviceID,
		CredentialID:   resp.CredentialID,
		OrganizationID: resp.OrganizationID,
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		restore()
		return config.Config{}, err
	}
	return cfg, nil
}

// Heartbeater sends signed heartbeats.
type Heartbeater struct {
	Client   *client.Client
	Key      ed25519.PrivateKey
	Config   config.Config
	Device   Device
	Interval time.Duration
	Log      *slog.Logger
	// Sleep waits for d or until ctx ends; replaceable in tests.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Once sends one heartbeat with a fresh token.
func (h *Heartbeater) Once(ctx context.Context) error {
	tok, err := devicetoken.New(h.Key, h.Config.CredentialID, h.Config.DeviceID)
	if err != nil {
		return err
	}
	_, err = h.Client.Heartbeat(ctx, tok, client.HeartbeatRequest{
		OSVersion: h.Device.OSVersion, AgentVersion: h.Device.AgentVersion,
	})
	return err
}

// Run sends a heartbeat now and then every Interval until ctx ends. Errors are retried with
// growing waits (30 s, 1 min, 2 min, ... up to Interval); Run returns only when ctx ends.
//
// A 401 is never treated as a permanent, fatal revocation. The agent can't tell a real revocation
// from a transient refusal — a clock skew (the server rejects a token whose iat is too far ahead)
// or a token that expired in flight both look the same, and the device token lives only a couple
// of minutes. Exiting on a 401 used to kill the background service for good (launchd/systemd saw a
// clean exit and didn't restart it), so a brief clock skew took the agent down permanently. Now a
// 401 just backs off and retries like any other error: if the clock, the network or the server
// settles, the agent recovers on its own; if the device really was revoked, heartbeats keep
// failing but the service stays alive instead of dying silently.
func (h *Heartbeater) Run(ctx context.Context) error {
	interval := h.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	sleep := h.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	log := h.Log
	if log == nil {
		log = slog.Default()
	}
	retry := FirstRetry
	for {
		err := h.Once(ctx)
		wait := interval
		switch {
		case ctx.Err() != nil:
			return nil // context ended: a normal stop
		case err == nil:
			retry = FirstRetry
			log.Info("heartbeat sent")
		case errors.Is(err, client.ErrUnauthorized):
			wait = jitter(retry)
			log.Warn("device credentials refused (clock skew, an expired token, or a revoked device); will keep retrying",
				"wait", wait.String())
			retry = min(retry*2, interval)
		default:
			wait = jitter(retry)
			log.Warn("heartbeat failed; will retry", "error", err.Error(), "wait", wait.String())
			retry = min(retry*2, interval)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil // context ended: a normal stop
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var randRead = rand.Read

// jitter returns d plus up to 10% so many devices don't retry in step.
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/10)+1))
	if err != nil {
		return d
	}
	return d + time.Duration(n.Int64())
}
