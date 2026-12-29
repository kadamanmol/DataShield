// Package runner holds the agent's jobs: enroll once, then send heartbeats and scan until stopped.
package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"math/big"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/devicetoken"
	"datashield/agent/internal/keystore"
)

// ErrRevoked means the server refused the device's credentials twice in a row. The agent stops
// and the user must enroll again with a new token.
var ErrRevoked = errors.New("this device was revoked or its key is no longer accepted; enroll again with a new token")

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
// The key is saved only after the server accepts it, so a failed enrollment leaves nothing behind.
func Enroll(ctx context.Context, c *client.Client, ks keystore.Store, cfgPath, serverURL, enrollmentToken string, d Device) (config.Config, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return config.Config{}, err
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
		return config.Config{}, errors.New("the enrollment token was not accepted (it may be wrong, used or expired); ask your admin for a new one")
	}
	if err != nil {
		return config.Config{}, err
	}
	if err := ks.Save(priv); err != nil {
		return config.Config{}, err
	}
	cfg := config.Config{
		ServerURL:      serverURL,
		DeviceID:       resp.DeviceID,
		CredentialID:   resp.CredentialID,
		OrganizationID: resp.OrganizationID,
	}
	if err := config.Save(cfgPath, cfg); err != nil {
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

// Run sends a heartbeat now and then every Interval until ctx ends or the device is revoked.
// Network and server errors are retried with growing waits (30 s, 1 min, 2 min, ... up to
// Interval). Two 401 answers in a row mean the device was revoked.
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
	unauthorized := 0
	for {
		err := h.Once(ctx)
		wait := interval
		switch {
		case err == nil:
			unauthorized, retry = 0, FirstRetry
			log.Info("heartbeat sent")
		case errors.Is(err, client.ErrUnauthorized):
			unauthorized++
			if unauthorized >= 2 {
				log.Error("device credentials refused twice; stopping")
				return ErrRevoked
			}
			// One retry soon, in case it was a clock jump or a server restart.
			wait = FirstRetry
			log.Warn("device credentials refused; retrying once")
		default:
			if ctx.Err() != nil {
				return nil
			}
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
