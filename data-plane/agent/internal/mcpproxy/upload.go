package mcpproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"sort"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/devicetoken"
	"datashield/agent/internal/upload"
)

// MaxEventsPerBatch is the most events in one upload (the server's limit).
const MaxEventsPerBatch = 1000

// WrappedServer names a server that runs through the proxy.
type WrappedServer struct {
	ToolID     string `json:"tool_id"`
	ServerName string `json:"server_name"`
}

// Batch is the body of POST /v1/devices/mcp-events.
type Batch struct {
	SchemaVersion  int             `json:"schema_version"`
	DeviceTime     string          `json:"device_time"`
	WrappedServers []WrappedServer `json:"wrapped_servers"`
	Events         []Event         `json:"events"`
}

// Sender uploads the queue with the device's signed tokens, like the findings upload.
type Sender struct {
	Client       *client.Client
	Key          ed25519.PrivateKey
	CredentialID string
	DeviceID     string
	Retry        upload.Retry // 0s: 3 tries, 5 s then 20 s
	Log          *slog.Logger
	// Replaceable in tests.
	Sleep    func(ctx context.Context, d time.Duration) error
	NewToken func() (string, error)
	Now      func() time.Time
}

// UploadResult says what an upload did.
type UploadResult struct {
	Sent     int // events the server took (new or replayed)
	Accepted int // events the server stored as new
	Batches  int
	Dropped  int // queued entries the server could never accept (left out)
}

var (
	slugRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	controlRe = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// cleanEvent makes an event fit the server's schema, or reports that it can't.
func cleanEvent(ev Event) (Event, bool) {
	if !uuidRe.MatchString(ev.ID) || !slugRe.MatchString(ev.ToolID) {
		return ev, false
	}
	if _, err := time.Parse(time.RFC3339, ev.At); err != nil {
		return ev, false
	}
	ev.ServerName = upload.CleanServerName(ev.ServerName)
	ev.ToolName = cleanToolName(ev.ToolName)
	if ev.Method != "" && !methodOK.MatchString(ev.Method) {
		ev.Method = ""
	}
	switch ev.Direction {
	case ToServer, FromServer:
	default:
		return ev, false
	}
	switch ev.Action {
	case ActionLogged, ActionRedacted, ActionTooLarge:
	case ActionBlocked:
		if ev.Direction != ToServer {
			return ev, false
		}
	default:
		return ev, false
	}
	rules := make([]RuleHit, 0, len(ev.Rules))
	for _, r := range ev.Rules {
		if !slugRe.MatchString(r.RuleID) || r.Count < 1 {
			continue
		}
		switch r.Severity {
		case "high", "medium", "low":
		default:
			continue
		}
		rules = append(rules, RuleHit{RuleID: r.RuleID, Severity: r.Severity, Count: min(r.Count, maxRuleCount)})
	}
	if len(rules) > 50 {
		rules = rules[:50]
	}
	ev.Rules = rules
	if ev.Action != ActionTooLarge && len(rules) == 0 {
		return ev, false
	}
	return ev, true
}

// cleanWrapped drops entries the server can't take and repeats, and sorts the rest.
func cleanWrapped(in []WrappedServer) []WrappedServer {
	seen := map[WrappedServer]bool{}
	out := []WrappedServer{}
	for _, w := range in {
		w.ServerName = upload.CleanServerName(w.ServerName)
		if !slugRe.MatchString(w.ToolID) || controlRe.MatchString(w.ServerName) || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ToolID != out[j].ToolID {
			return out[i].ToolID < out[j].ToolID
		}
		return out[i].ServerName < out[j].ServerName
	})
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}

// Upload sends everything queued in batches of at most MaxEventsPerBatch, each with the wrapped
// servers, and removes each batch from the queue once the server answers 200. With nothing
// queued it still sends one batch, so the server learns which servers are wrapped. A failed
// batch stops the upload; it and the rest stay queued (the server ignores replayed ids).
func (s *Sender) Upload(ctx context.Context, q *Queue, wrapped []WrappedServer) (UploadResult, error) {
	var res UploadResult
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		return res, err
	}
	unlock, err := lockPath(q.path(uploadLock))
	if err != nil {
		return res, err
	}
	defer unlock()
	queued, err := q.take()
	if err != nil {
		return res, err
	}
	var events []Event
	for _, ev := range queued {
		if c, ok := cleanEvent(ev); ok {
			events = append(events, c)
		} else {
			res.Dropped++
		}
	}
	if res.Dropped > 0 {
		if err := q.keep(events); err != nil {
			return res, err
		}
	}
	ws := cleanWrapped(wrapped)
	for first := true; first || len(events) > 0; first = false {
		n := min(len(events), MaxEventsPerBatch)
		batch := Batch{SchemaVersion: 1, DeviceTime: s.now().UTC().Format(time.RFC3339), WrappedServers: ws, Events: events[:n]}
		if batch.Events == nil {
			batch.Events = []Event{}
		}
		body, err := json.Marshal(batch)
		if err != nil {
			return res, err
		}
		resp, err := s.send(ctx, body)
		if err != nil {
			return res, err
		}
		res.Batches++
		res.Sent += n
		res.Accepted += resp.Accepted
		events = events[n:]
		if err := q.keep(events); err != nil {
			return res, err
		}
	}
	if len(ws) > 0 {
		_ = os.WriteFile(q.path(reportedFile), nil, 0o600)
	} else {
		_ = os.Remove(q.path(reportedFile))
	}
	return res, nil
}

// ShouldUpload reports whether an upload after a scan has anything to say: events are waiting,
// servers are wrapped, or the last upload listed wrapped servers (so the server learns that
// none are left).
func ShouldUpload(q *Queue, wrapped []WrappedServer) bool {
	if len(wrapped) > 0 || q.Pending() > 0 {
		return true
	}
	_, err := os.Stat(q.path(reportedFile))
	return err == nil
}

// send posts one body, retrying network errors, 5xx and 429. One 401 gets one retry; a second
// returns client.ErrUnauthorized. 413 and 422 are returned at once.
func (s *Sender) send(ctx context.Context, body []byte) (client.MCPEventsResponse, error) {
	r := s.Retry
	if r.Attempts <= 0 {
		r.Attempts = 3
	}
	if r.First <= 0 {
		r.First = 5 * time.Second
	}
	if r.Max <= 0 {
		r.Max = 20 * time.Second
	}
	sleep := s.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	wait := r.First
	unauthorized := 0
	for attempt := 1; ; attempt++ {
		tok, err := s.token()
		if err != nil {
			return client.MCPEventsResponse{}, err
		}
		resp, err := s.Client.UploadMCPEvents(ctx, tok, body)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return resp, ctx.Err()
		}
		var rejected *client.RejectedError
		next := wait
		switch {
		case errors.Is(err, client.ErrTooLarge), errors.As(err, &rejected):
			return resp, err
		case errors.Is(err, client.ErrUnauthorized):
			unauthorized++
			if unauthorized >= 2 {
				return resp, client.ErrUnauthorized
			}
		case errors.Is(err, client.ErrRateLimited):
			unauthorized = 0
			next = max(next, upload.RateLimitWait)
		default:
			unauthorized = 0
		}
		if attempt >= r.Attempts {
			return resp, fmt.Errorf("MCP events upload failed after %d attempts: %w", attempt, err)
		}
		if s.Log != nil {
			s.Log.Warn("MCP events upload failed; will retry", "error", err.Error(), "wait", next.String())
		}
		if err := sleep(ctx, next); err != nil {
			return resp, err
		}
		wait = min(wait*2, r.Max)
	}
}

func (s *Sender) token() (string, error) {
	if s.NewToken != nil {
		return s.NewToken()
	}
	return devicetoken.New(s.Key, s.CredentialID, s.DeviceID)
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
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
