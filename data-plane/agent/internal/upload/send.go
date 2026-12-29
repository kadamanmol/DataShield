package upload

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/devicetoken"
)

// Retry says how often and how long to retry a failed upload.
type Retry struct {
	Attempts int           // total tries, the first included (0: DefaultRetry.Attempts)
	First    time.Duration // first wait; it doubles after each failure (0: DefaultRetry.First)
	Max      time.Duration // longest wait (0: DefaultRetry.Max)
}

// DefaultRetry is used by the long-running agent: waits of 30 s, 1, 2, 4, 8, 16 and 30 minutes
// (plus up to 10% jitter), about an hour in all, then the upload waits for the next scan.
var DefaultRetry = Retry{Attempts: 8, First: 30 * time.Second, Max: 30 * time.Minute}

// RateLimitWait is the least wait after a 429 (the server sends Retry-After: 60).
const RateLimitWait = 60 * time.Second

// Uploader sends prepared batches with a fresh device token for every attempt.
type Uploader struct {
	Client       *client.Client
	Key          ed25519.PrivateKey
	CredentialID string
	DeviceID     string
	Retry        Retry
	Log          *slog.Logger
	// Sleep waits for d or until ctx ends; replaceable in tests.
	Sleep func(ctx context.Context, d time.Duration) error
	// NewToken signs a device token; nil uses devicetoken.New with Key. Replaceable in tests.
	NewToken func() (string, error)
}

// Result is the server's answer and how many tries it took.
type Result struct {
	Response client.FindingsResponse `json:"response"`
	Attempts int                     `json:"attempts"`
}

// Send uploads p. Every attempt signs a new token (the server accepts each token once) and sends
// the same body, so a batch that did arrive answers "duplicate" instead of being stored twice.
//
// It retries network errors, 5xx and 429 with growing waits. One 401 gets one retry after
// Retry.First (a clock jump or a server restart); two in a row return client.ErrUnauthorized,
// which means the device was revoked. 413 and 422 are returned at once: the same body can never
// succeed.
func (u *Uploader) Send(ctx context.Context, p Prepared) (Result, error) {
	r := u.Retry
	if r.Attempts <= 0 {
		r.Attempts = DefaultRetry.Attempts
	}
	if r.First <= 0 {
		r.First = DefaultRetry.First
	}
	if r.Max <= 0 {
		r.Max = DefaultRetry.Max
	}
	sleep := u.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	log := u.Log
	if log == nil {
		log = slog.Default()
	}
	if len(p.Body) == 0 {
		return Result{}, errors.New("upload: empty batch")
	}

	wait := r.First
	unauthorized := 0
	var lastErr error
	for attempt := 1; ; attempt++ {
		resp, err := u.once(ctx, p)
		if err == nil {
			if resp.BatchID != p.Batch.BatchID || (resp.Status != "accepted" && resp.Status != "duplicate") {
				return Result{Attempts: attempt}, fmt.Errorf("upload: unexpected answer (status %q)", resp.Status)
			}
			return Result{Response: resp, Attempts: attempt}, nil
		}
		if ctx.Err() != nil {
			return Result{Attempts: attempt}, ctx.Err()
		}
		lastErr = err
		next := jitter(wait)
		var rejected *client.RejectedError
		switch {
		case errors.Is(err, client.ErrTooLarge), errors.As(err, &rejected):
			return Result{Attempts: attempt}, err
		case errors.Is(err, client.ErrUnauthorized):
			unauthorized++
			if unauthorized >= 2 {
				return Result{Attempts: attempt}, client.ErrUnauthorized
			}
			next = r.First
		case errors.Is(err, client.ErrRateLimited):
			unauthorized = 0
			next = max(next, RateLimitWait)
		default:
			unauthorized = 0
		}
		if attempt >= r.Attempts {
			return Result{Attempts: attempt}, fmt.Errorf("upload failed after %d attempts: %w", attempt, lastErr)
		}
		log.Warn("findings upload failed; will retry", "error", err.Error(), "wait", next.String(), "attempt", attempt)
		if serr := sleep(ctx, next); serr != nil {
			return Result{Attempts: attempt}, serr
		}
		if !errors.Is(err, client.ErrUnauthorized) {
			wait = min(wait*2, r.Max)
		}
	}
}

func (u *Uploader) once(ctx context.Context, p Prepared) (client.FindingsResponse, error) {
	var tok string
	var err error
	if u.NewToken != nil {
		tok, err = u.NewToken()
	} else {
		tok, err = devicetoken.New(u.Key, u.CredentialID, u.DeviceID)
	}
	if err != nil {
		return client.FindingsResponse{}, err
	}
	return u.Client.UploadFindings(ctx, tok, p.Body)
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

// jitter returns d plus up to 10% so many devices don't retry in step.
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/10)+1))
	if err != nil {
		return d
	}
	return d + time.Duration(n.Int64())
}
