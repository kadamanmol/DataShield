package contracttest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
)

// The events endpoint of the local MCP proxy (docs/product/features/wave-2-contract.md, track
// 3), checked the way the backend's McpEventsUpload model does: strict types, unknown keys
// refused, closed sets and narrow patterns so an event can't carry free text.

var (
	toolNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{0,128}$`)
	methodRe   = regexp.MustCompile(`^([a-z][A-Za-z0-9_/]{0,63})?$`)
)

type mcpUpload struct {
	SchemaVersion  *int          `json:"schema_version"`
	DeviceTime     *string       `json:"device_time"`
	WrappedServers *[]mcpWrapped `json:"wrapped_servers"`
	Events         *[]mcpEvent   `json:"events"`
}

type mcpWrapped struct {
	ToolID     *string `json:"tool_id"`
	ServerName *string `json:"server_name"`
}

type mcpEvent struct {
	ID         *string    `json:"id"`
	At         *string    `json:"at"`
	ToolID     *string    `json:"tool_id"`
	ServerName *string    `json:"server_name"`
	Direction  *string    `json:"direction"`
	Method     *string    `json:"method"`
	ToolName   *string    `json:"tool_name"`
	Action     *string    `json:"action"`
	Rules      *[]mcpRule `json:"rules"`
}

type mcpRule struct {
	RuleID   *string `json:"rule_id"`
	Severity *string `json:"severity"`
	Count    *int    `json:"count"`
}

// MCPParsed is an events body that passed ValidateMCPEvents.
type MCPParsed struct {
	EventIDs []string
	Wrapped  []string // "tool_id/server_name"
	Actions  map[string]int
}

// ValidateMCPEvents checks an events upload body and returns the first problem.
func ValidateMCPEvents(body []byte) (MCPParsed, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var u mcpUpload
	if err := dec.Decode(&u); err != nil {
		return MCPParsed{}, err
	}
	if dec.More() {
		return MCPParsed{}, errors.New("trailing data")
	}
	if u.SchemaVersion == nil || *u.SchemaVersion != 1 {
		return MCPParsed{}, errors.New("schema_version must be 1")
	}
	if _, err := ts("device_time", u.DeviceTime); err != nil {
		return MCPParsed{}, err
	}
	if u.WrappedServers == nil || u.Events == nil {
		return MCPParsed{}, errors.New("wrapped_servers and events are required")
	}
	if len(*u.WrappedServers) > 1000 || len(*u.Events) > 1000 {
		return MCPParsed{}, errors.New("more than 1000 wrapped servers or events")
	}
	p := MCPParsed{Actions: map[string]int{}}
	for i, w := range *u.WrappedServers {
		if w.ToolID == nil || !slugRe.MatchString(*w.ToolID) {
			return p, fmt.Errorf("wrapped_servers.%d.tool_id", i)
		}
		if err := text(w.ServerName, 1, 100); err != nil {
			return p, fmt.Errorf("wrapped_servers.%d.server_name: %w", i, err)
		}
		p.Wrapped = append(p.Wrapped, *w.ToolID+"/"+*w.ServerName)
	}
	for i, e := range *u.Events {
		if e.ID == nil || !uuidRe.MatchString(*e.ID) {
			return p, fmt.Errorf("events.%d.id", i)
		}
		if _, err := ts(fmt.Sprintf("events.%d.at", i), e.At); err != nil {
			return p, err
		}
		if e.ToolID == nil || !slugRe.MatchString(*e.ToolID) {
			return p, fmt.Errorf("events.%d.tool_id", i)
		}
		if err := text(e.ServerName, 1, 100); err != nil {
			return p, fmt.Errorf("events.%d.server_name: %w", i, err)
		}
		if e.Direction == nil || (*e.Direction != "to_server" && *e.Direction != "from_server") {
			return p, fmt.Errorf("events.%d.direction", i)
		}
		if e.Method == nil || !methodRe.MatchString(*e.Method) {
			return p, fmt.Errorf("events.%d.method", i)
		}
		if e.ToolName == nil || !toolNameRe.MatchString(*e.ToolName) {
			return p, fmt.Errorf("events.%d.tool_name", i)
		}
		switch {
		case e.Action == nil:
			return p, fmt.Errorf("events.%d.action is required", i)
		case *e.Action == "blocked" && *e.Direction != "to_server":
			return p, fmt.Errorf("events.%d: only requests to a server can be blocked", i)
		case *e.Action != "logged" && *e.Action != "redacted" && *e.Action != "blocked" && *e.Action != "too_large":
			return p, fmt.Errorf("events.%d.action", i)
		}
		if e.Rules == nil {
			return p, fmt.Errorf("events.%d.rules is required", i) // the backend defaults it; the agent always sends it
		}
		if len(*e.Rules) > 50 || (*e.Action != "too_large" && len(*e.Rules) == 0) {
			return p, fmt.Errorf("events.%d.rules", i)
		}
		for j, r := range *e.Rules {
			if r.RuleID == nil || !slugRe.MatchString(*r.RuleID) || r.Severity == nil ||
				(*r.Severity != "high" && *r.Severity != "medium" && *r.Severity != "low") ||
				r.Count == nil || *r.Count < 1 || *r.Count > 1_000_000 {
				return p, fmt.Errorf("events.%d.rules.%d", i, j)
			}
		}
		p.EventIDs = append(p.EventIDs, *e.ID)
		p.Actions[*e.Action]++
	}
	return p, nil
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 3*1024*1024))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.MCPBodies = append(s.MCPBodies, body)
	answer := func(code int, payload string) {
		s.MCPStatuses = append(s.MCPStatuses, code)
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
				ok = false
			}
		}
		s.Jtis = append(s.Jtis, jti)
	}
	if len(s.MCPFailNext) > 0 {
		code := s.MCPFailNext[0]
		s.MCPFailNext = s.MCPFailNext[1:]
		answer(code, `{}`)
		return
	}
	if !ok || s.Revoked {
		answer(401, `{"error":{"code":"unauthorized"}}`)
		return
	}
	p, err := ValidateMCPEvents(body)
	if err != nil {
		msg, _ := json.Marshal(err.Error())
		answer(422, `{"error":{"code":"validation_error","details":[{"field":"body","message":`+string(msg)+`}]}}`)
		return
	}
	if s.mcpEventSeen == nil {
		s.mcpEventSeen = map[string]bool{}
	}
	n := 0
	for _, id := range p.EventIDs {
		if !s.mcpEventSeen[id] {
			s.mcpEventSeen[id] = true
			s.MCPEventIDs = append(s.MCPEventIDs, id)
			n++
		}
	}
	s.MCPLast = &p
	answer(200, fmt.Sprintf(`{"accepted":%d}`, n))
}

// MCPSnapshot returns copies of what the events endpoint saw so far.
func (s *Server) MCPSnapshot() (statuses []int, bodies [][]byte, eventIDs []string, last *MCPParsed) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.MCPStatuses...), append([][]byte(nil), s.MCPBodies...), append([]string(nil), s.MCPEventIDs...), s.MCPLast
}

// SetMCPFailNext makes the events endpoint answer these statuses first.
func (s *Server) SetMCPFailNext(codes ...int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.MCPFailNext = append(s.MCPFailNext, codes...)
}
