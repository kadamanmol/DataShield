// Package contracttest is a test helper: a strict stand-in for POST /v1/devices/findings that
// checks requests the way the backend does (docs/contracts/device-findings-v1.md and
// backend/app/devices/findings_schemas.py): unknown fields rejected, required fields present,
// strict types, patterns, limits, times with an offset, one use per device token.
// Only tests import it.
package contracttest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	slugRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	howRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,29}$`)
	fpRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	winAbsRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	ctrlRe   = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	// RFC 3339 with an explicit offset (Z or +hh:mm).
	tsRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$`)
)

var aiChecks = map[string]bool{
	"on": true, "off-settings": true, "off-helper-missing": true, "off-not-supported": true,
	"off-apple-intelligence": true, "off-model-not-ready": true, "off-error": true,
}

// Pointer fields detect missing required keys.
type upload struct {
	SchemaVersion  *int       `json:"schema_version"`
	BatchID        *string    `json:"batch_id"`
	ScanStartedAt  *string    `json:"scan_started_at"`
	ScanFinishedAt *string    `json:"scan_finished_at"`
	Tools          *[]tool    `json:"tools"`
	Findings       *[]finding `json:"findings"`
	Complete       *bool      `json:"complete"`
	AIChecks       *string    `json:"ai_checks"`
}

type tool struct {
	ID         *string   `json:"id"`
	Name       *string   `json:"name"`
	ConfigPath *string   `json:"config_path"`
	Servers    *[]server `json:"servers"`
}

type server struct {
	Name    *string  `json:"name"`
	Command *string  `json:"command"`
	Reaches *[]reach `json:"reaches"`
	Egress  *bool    `json:"egress"`
}

type reach struct {
	Path  *string `json:"path"`
	Write *bool   `json:"write"`
	How   *string `json:"how"`
}

type finding struct {
	Path        *string `json:"path"`
	Line        *int    `json:"line"`
	RuleID      *string `json:"rule_id"`
	Fingerprint *string `json:"fingerprint"`
	Severity    *string `json:"severity"`
	AINote      *string `json:"ai_note"`
}

// Parsed is a request body that passed Validate.
type Parsed struct {
	BatchID  string
	Complete bool
	Tools    int
	Servers  int
	Reaches  int
	Findings int
}

// Validate checks body against the contract and returns the first problem.
func Validate(body []byte) (Parsed, error) {
	if len(body) > 2*1024*1024 {
		return Parsed{}, errors.New("body over 2 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var u upload
	if err := dec.Decode(&u); err != nil {
		return Parsed{}, err
	}
	if dec.More() {
		return Parsed{}, errors.New("trailing data")
	}
	if u.SchemaVersion == nil || (*u.SchemaVersion != 1 && *u.SchemaVersion != 2) {
		return Parsed{}, errors.New("schema_version must be 1 or 2")
	}
	v2 := *u.SchemaVersion == 2
	if u.AIChecks != nil && (!v2 || !aiChecks[*u.AIChecks]) {
		return Parsed{}, errors.New("ai_checks")
	}
	if u.BatchID == nil || !uuidRe.MatchString(*u.BatchID) {
		return Parsed{}, errors.New("batch_id must be a UUID")
	}
	start, err := ts("scan_started_at", u.ScanStartedAt)
	if err != nil {
		return Parsed{}, err
	}
	end, err := ts("scan_finished_at", u.ScanFinishedAt)
	if err != nil {
		return Parsed{}, err
	}
	if end.Before(start) {
		return Parsed{}, errors.New("scan_finished_at is before scan_started_at")
	}
	if u.Tools == nil || u.Findings == nil || u.Complete == nil {
		return Parsed{}, errors.New("tools, findings and complete are required")
	}
	p := Parsed{BatchID: *u.BatchID, Complete: *u.Complete, Tools: len(*u.Tools), Findings: len(*u.Findings)}
	if p.Tools > 200 {
		return Parsed{}, errors.New("more than 200 tools")
	}
	if p.Findings > 5000 {
		return Parsed{}, errors.New("more than 5000 findings")
	}
	for i, t := range *u.Tools {
		if t.ID == nil || !slugRe.MatchString(*t.ID) {
			return Parsed{}, fmt.Errorf("tools.%d.id", i)
		}
		if err := text(t.Name, 1, 200); err != nil {
			return Parsed{}, fmt.Errorf("tools.%d.name: %w", i, err)
		}
		if err := absPath(t.ConfigPath); err != nil {
			return Parsed{}, fmt.Errorf("tools.%d.config_path: %w", i, err)
		}
		if t.Servers == nil {
			continue // default []
		}
		if len(*t.Servers) > 200 {
			return Parsed{}, fmt.Errorf("tools.%d.servers: more than 200", i)
		}
		for j, s := range *t.Servers {
			p.Servers++
			if err := text(s.Name, 1, 100); err != nil {
				return Parsed{}, fmt.Errorf("tools.%d.servers.%d.name: %w", i, j, err)
			}
			if s.Command != nil {
				if err := text(s.Command, 0, 1000); err != nil {
					return Parsed{}, fmt.Errorf("tools.%d.servers.%d.command: %w", i, j, err)
				}
			}
			if s.Egress == nil {
				return Parsed{}, fmt.Errorf("tools.%d.servers.%d.egress is required", i, j)
			}
			if s.Reaches == nil {
				continue
			}
			if len(*s.Reaches) > 500 {
				return Parsed{}, fmt.Errorf("tools.%d.servers.%d.reaches: more than 500", i, j)
			}
			for k, r := range *s.Reaches {
				p.Reaches++
				if err := absPath(r.Path); err != nil {
					return Parsed{}, fmt.Errorf("reach %d.%d.%d path: %w", i, j, k, err)
				}
				if r.Write == nil || r.How == nil || !howRe.MatchString(*r.How) {
					return Parsed{}, fmt.Errorf("reach %d.%d.%d: write/how", i, j, k)
				}
			}
		}
	}
	if p.Servers > 1000 || p.Reaches > 5000 {
		return Parsed{}, errors.New("too many servers or reaches")
	}
	for i, f := range *u.Findings {
		if err := absPath(f.Path); err != nil {
			return Parsed{}, fmt.Errorf("findings.%d.path: %w", i, err)
		}
		if f.Line == nil || *f.Line < 1 || *f.Line > 10_000_000 {
			return Parsed{}, fmt.Errorf("findings.%d.line", i)
		}
		if f.RuleID == nil || !slugRe.MatchString(*f.RuleID) {
			return Parsed{}, fmt.Errorf("findings.%d.rule_id", i)
		}
		if f.Fingerprint == nil || !fpRe.MatchString(*f.Fingerprint) {
			return Parsed{}, fmt.Errorf("findings.%d.fingerprint", i)
		}
		if f.Severity == nil || (*f.Severity != "high" && *f.Severity != "medium" && *f.Severity != "low") {
			return Parsed{}, fmt.Errorf("findings.%d.severity", i)
		}
		if f.AINote != nil && (!v2 || (*f.AINote != "likely-example" && *f.AINote != "ai-label")) {
			return Parsed{}, fmt.Errorf("findings.%d.ai_note", i)
		}
	}
	return p, nil
}

func ts(name string, v *string) (time.Time, error) {
	if v == nil || !tsRe.MatchString(*v) {
		return time.Time{}, fmt.Errorf("%s must be RFC 3339 with an offset", name)
	}
	t, err := time.Parse(time.RFC3339Nano, *v)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", name, err)
	}
	return t, nil
}

func text(v *string, minLen, maxLen int) error {
	if v == nil {
		return errors.New("required")
	}
	n := utf8.RuneCountInString(*v)
	if n < minLen || n > maxLen || ctrlRe.MatchString(*v) {
		return errors.New("bad length or control characters")
	}
	return nil
}

func absPath(v *string) error {
	if err := text(v, 1, 4096); err != nil {
		return err
	}
	if !strings.HasPrefix(*v, "/") && !winAbsRe.MatchString(*v) {
		return errors.New("not absolute")
	}
	return nil
}

// Server imitates the findings endpoint: it verifies the device token against Pub, refuses a
// reused jti with 401, validates the body with Validate (422 on failure) and keeps a receipt per
// batch_id ("duplicate" on resend).
type Server struct {
	Pub ed25519.PublicKey

	mu sync.Mutex
	// FailNext answers this status (for example 503) to the next len(FailNext) requests, in order,
	// before anything else is checked (the token is still used up, as on the real server).
	FailNext []int
	Revoked  bool
	Jtis     []string // every jti seen, in order
	Bodies   [][]byte // every body received, in order
	Statuses []int    // every status answered, in order
	Batches  map[string]Parsed
	Accepted int

	// POST /v1/devices/mcp-events (mcpevents.go).
	MCPFailNext  []int      // like FailNext, for the events endpoint
	MCPBodies    [][]byte   // every events body received, in order
	MCPStatuses  []int      // every status the events endpoint answered, in order
	MCPEventIDs  []string   // every event id stored (replays are not stored twice)
	MCPLast      *MCPParsed // the last accepted events batch
	mcpEventSeen map[string]bool
}

// Handler serves POST /v1/devices/findings and POST /v1/devices/mcp-events.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices/findings", s.serve)
	mux.HandleFunc("POST /v1/devices/mcp-events", s.serveMCP)
	return mux
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 3*1024*1024))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Bodies = append(s.Bodies, body)
	answer := func(code int, payload string) {
		s.Statuses = append(s.Statuses, code)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, payload)
	}
	if r.Header.Get("Content-Type") != "application/json" {
		answer(415, `{}`)
		return
	}
	if len(body) > 2*1024*1024 {
		answer(413, `{}`)
		return
	}
	jti, ok := s.verify(r.Header.Get("Authorization"))
	if ok {
		for _, seen := range s.Jtis {
			if seen == jti {
				ok = false // replay
			}
		}
		s.Jtis = append(s.Jtis, jti)
	}
	if len(s.FailNext) > 0 {
		code := s.FailNext[0]
		s.FailNext = s.FailNext[1:]
		answer(code, `{}`)
		return
	}
	if !ok || s.Revoked {
		answer(401, `{"error":{"code":"unauthorized"}}`)
		return
	}
	p, err := Validate(body)
	if err != nil {
		msg, _ := json.Marshal(err.Error())
		answer(422, `{"error":{"code":"validation_error","details":[{"field":"body","message":`+string(msg)+`}]}}`)
		return
	}
	status := "duplicate"
	if s.Batches == nil {
		s.Batches = map[string]Parsed{}
	}
	first, seen := s.Batches[p.BatchID]
	if !seen {
		s.Batches[p.BatchID] = p
		s.Accepted++
		status, first = "accepted", p
	}
	answer(200, fmt.Sprintf(`{"batch_id":%q,"status":%q,"counts":{"tools":%d,"mcp_servers":%d,"folders":0,"access_edges":%d,"files":0,"findings":%d,"resolved_findings":0,"resolved_access_edges":0,"not_observed_assets":0}}`,
		p.BatchID, status, first.Tools, first.Servers, first.Reaches, first.Findings))
}

// Snapshot returns copies of what the server saw so far.
func (s *Server) Snapshot() (jtis []string, statuses []int, bodies [][]byte, accepted int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Jtis...), append([]int(nil), s.Statuses...), append([][]byte(nil), s.Bodies...), s.Accepted
}

// SetRevoked changes whether tokens are refused.
func (s *Server) SetRevoked(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Revoked = v
}

func (s *Server) verify(auth string) (string, bool) {
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || s.Pub == nil {
		return "", false
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(s.Pub, []byte(parts[0]+"."+parts[1]), sig) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var c struct {
		Jti string `json:"jti"`
		Exp int64  `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Jti == "" || time.Unix(c.Exp, 0).Before(time.Now()) {
		return "", false
	}
	return c.Jti, true
}
