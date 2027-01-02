// Package mcpproxy is the local MCP proxy: it sits between an AI tool and a stdio MCP server,
// passes every JSON-RPC message through unchanged, and checks `tools/call` requests (tool to
// server) and their results (server to tool) with the agent's secret rules. By policy it logs,
// redacts or blocks (docs/product/features/wave-2-contract.md, track 3).
//
// It never keeps or writes argument or result text: an event holds the server, the tool name,
// the rule ids with counts and what the proxy did.
package mcpproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"datashield/agent/internal/config"
	"datashield/agent/internal/jsonraw"
	"datashield/agent/internal/secrets"
)

// MaxMessageBytes: larger messages pass through unchecked and are recorded as too_large.
const MaxMessageBytes = 16 << 20

// BlockCode is the JSON-RPC error code of a blocked request.
const BlockCode = -32001

// Directions and actions of an event.
const (
	ToServer   = "to_server"
	FromServer = "from_server"

	ActionLogged   = "logged"
	ActionRedacted = "redacted"
	ActionBlocked  = "blocked"
	ActionTooLarge = "too_large"
)

const methodToolsCall = "tools/call"

// Event is one message the proxy found a secret in (or could not check). It holds no argument
// or result text.
type Event struct {
	ID         string    `json:"id"`
	At         string    `json:"at"`
	ToolID     string    `json:"tool_id"`
	ServerName string    `json:"server_name"`
	Direction  string    `json:"direction"`
	Method     string    `json:"method"`
	ToolName   string    `json:"tool_name"`
	Action     string    `json:"action"`
	Rules      []RuleHit `json:"rules"`
}

// Proxy checks the messages between one AI tool and one MCP server.
type Proxy struct {
	ToolID     string
	ServerName string
	// Egress: the server can send data off the device. Only such servers get requests blocked.
	Egress bool
	Policy config.MCPProxySettings // normalized
	// Record gets each event; nil drops them.
	Record func(Event)
	// MaxMessage overrides MaxMessageBytes (tests).
	MaxMessage int
	// AllowOversized keeps the old behaviour of forwarding messages too large to scan even on a
	// blocking egress server. Default false: such messages are blocked (default-safe).
	AllowOversized bool
	// Now and NewID are replaceable in tests.
	Now   func() time.Time
	NewID func() string

	mu      sync.Mutex
	pending map[string]string // JSON-RPC id of a forwarded tools/call -> its tool name
}

// maxPending bounds the ids waiting for an answer (a client may cancel requests).
const maxPending = 4096

// Pump runs the proxy until the server's output ends: client input goes to the server (closing
// serverIn when the client's input ends), server output goes to the client. Block answers are
// written to the client between whole lines of the server's output.
func (p *Proxy) Pump(clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	out := &lineWriter{w: clientOut}
	go func() {
		_ = p.Upstream(clientIn, serverIn, out)
		_ = serverIn.Close()
	}()
	return p.Downstream(serverOut, out)
}

// lineWriter serializes whole messages to the client.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) writeLine(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(b)
	return err
}

// Upstream copies client messages to the server, checking tools/call requests.
func (p *Proxy) Upstream(clientIn io.Reader, serverIn io.Writer, clientOut *lineWriter) error {
	return p.forEachLine(clientIn, ToServer, func(line []byte) error {
		out, reply := p.request(line)
		if reply != nil {
			if len(reply) == 0 {
				return nil // a blocked notification: nothing to forward or answer
			}
			return clientOut.writeLine(reply)
		}
		_, err := serverIn.Write(out)
		return err
	}, func(br *bufio.Reader, buf []byte, lastErr error) error {
		return p.oversizedToServer(br, buf, lastErr, serverIn, clientOut)
	})
}

// Downstream copies server messages to the client, checking the results of tools/call.
func (p *Proxy) Downstream(serverOut io.Reader, clientOut *lineWriter) error {
	return p.forEachLine(serverOut, FromServer, func(line []byte) error {
		return clientOut.writeLine(p.response(line))
	}, func(br *bufio.Reader, buf []byte, lastErr error) error {
		// Server results are never blocked; pass an over-long one through under the client lock.
		clientOut.mu.Lock()
		defer clientOut.mu.Unlock()
		return p.passTooLarge(br, buf, lastErr, clientOut.w, FromServer)
	})
}

// forEachLine reads newline-ended messages and hands each (with its line ending) to fn. A line
// longer than the limit is handed to tooLarge, which either streams it through unchecked
// (recording too_large) or, on an egress server in block mode, drains and blocks it.
func (p *Proxy) forEachLine(r io.Reader, dir string, fn func([]byte) error, tooLarge func(*bufio.Reader, []byte, error) error) error {
	limit := p.MaxMessage
	if limit <= 0 {
		limit = MaxMessageBytes
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case err == nil && len(buf) == 0 && len(chunk) <= limit:
			if ferr := fn(chunk); ferr != nil {
				return ferr
			}
			continue
		case err == nil || errors.Is(err, bufio.ErrBufferFull) || (errors.Is(err, io.EOF) && len(chunk) > 0):
			buf = append(buf, chunk...)
		case errors.Is(err, io.EOF):
			if len(buf) > 0 {
				if ferr := fn(buf); ferr != nil {
					return ferr
				}
			}
			return nil
		default:
			return err
		}
		if len(buf) > limit {
			if serr := tooLarge(br, buf, err); serr != nil {
				return serr
			}
			buf = buf[:0]
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if ferr := fn(buf); ferr != nil {
			return ferr
		}
		buf = buf[:0]
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// passTooLarge writes what was read of an over-long line to w and the rest of it as it comes, and
// records too_large. lastErr is the error of the read that made buf too long (ErrBufferFull: the
// line goes on).
func (p *Proxy) passTooLarge(br *bufio.Reader, buf []byte, lastErr error, w io.Writer, dir string) error {
	sniff := append([]byte(nil), buf[:min(len(buf), 4096)]...)
	if _, err := w.Write(buf); err != nil {
		return err
	}
	err := lastErr
	for errors.Is(err, bufio.ErrBufferFull) {
		var chunk []byte
		chunk, err = br.ReadSlice('\n')
		if _, werr := w.Write(chunk); werr != nil {
			return werr
		}
	}
	p.record(Event{Direction: dir, Method: sniffMethod(sniff), Action: ActionTooLarge})
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// oversizedToServer handles an over-long client message. Normally it is streamed through
// unchecked (too_large), but a message too large to scan can smuggle a secret past a blocking
// egress server, so on such a server it is drained (not forwarded), recorded as blocked, and a
// JSON-RPC error is returned to the client.
func (p *Proxy) oversizedToServer(br *bufio.Reader, buf []byte, lastErr error, serverIn io.Writer, clientOut *lineWriter) error {
	sniff := append([]byte(nil), buf[:min(len(buf), 4096)]...)
	method := sniffMethod(sniff)
	if !p.blockOversized(method) {
		return p.passTooLarge(br, buf, lastErr, serverIn, ToServer)
	}
	drainErr := drainLine(br, lastErr)
	p.record(Event{Direction: ToServer, Method: method, Action: ActionBlocked})
	if id := sniffID(sniff); len(id) > 0 {
		if werr := clientOut.writeLine(append(p.oversizedBlockReply(id), '\n')); werr != nil {
			return werr
		}
	}
	return drainErr
}

// blockOversized decides whether an over-long client message is blocked rather than forwarded. On
// an egress server in block mode a tools/call (or a message whose method can't be read) could
// carry a secret the proxy can't scan, so it is blocked by default; AllowOversized restores the
// old pass-through behaviour.
func (p *Proxy) blockOversized(method string) bool {
	if p.AllowOversized || p.Policy.Mode != config.MCPModeBlock || !p.Egress {
		return false
	}
	return method == methodToolsCall || method == ""
}

// drainLine reads and discards the rest of an over-long line, so the next message stays aligned.
func drainLine(br *bufio.Reader, lastErr error) error {
	err := lastErr
	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = br.ReadSlice('\n')
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

var idRe = regexp.MustCompile(`"id"\s*:\s*(-?\d+|"[^"\\]{0,128}")`)

// sniffID finds a JSON-RPC id near the start of a message too large to parse, so a blocked
// oversized request can still be answered. "" (nil) when none is found in the prefix.
func sniffID(prefix []byte) json.RawMessage {
	m := idRe.FindSubmatch(prefix)
	if m == nil {
		return nil
	}
	return json.RawMessage(m[1])
}

func (p *Proxy) oversizedBlockReply(id json.RawMessage) []byte {
	return errorReply(id, "Blocked by DataShield: request too large to scan for secrets")
}

var (
	methodRe   = regexp.MustCompile(`"method"\s*:\s*"([^"\\]{1,64})"`)
	methodOK   = regexp.MustCompile(`^[a-z][A-Za-z0-9_/]{0,63}$`)
	toolNameOK = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// sniffMethod finds the method of a message too large to parse, from its start; "" when it
// can't tell or the name isn't a plain method name.
func sniffMethod(prefix []byte) string {
	m := methodRe.FindSubmatch(prefix)
	if m == nil || !methodOK.Match(m[1]) {
		return ""
	}
	return string(m[1])
}

// cleanToolName keeps an MCP tool name only when it is a plain name (letters, digits, _ . -).
func cleanToolName(s string) string {
	if toolNameOK.MatchString(s) {
		return s
	}
	return ""
}

// rpcMessage is the part of a JSON-RPC message the proxy reads.
type rpcMessage struct {
	Method string          `json:"method"`
	ID     json.RawMessage `json:"id"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// request checks one client message. It returns what to send to the server, or (when the request
// is blocked) the answer to send back to the client instead.
func (p *Proxy) request(line []byte) (out, reply []byte) {
	if !bytes.Contains(line, []byte("tools/call")) && !bytes.Contains(line, []byte(`tools\/call`)) {
		return line, nil
	}
	body, ending := splitEnding(line)
	if first := firstByte(body); first == '[' {
		return p.requestBatch(body, ending)
	}
	o, r := p.requestOne(body)
	if r != nil {
		if len(r) == 0 {
			return nil, r
		}
		return nil, append(r, '\n')
	}
	if o == nil {
		return line, nil
	}
	return append(o, ending...), nil
}

// requestOne checks one request object. out is nil when the message passes unchanged; reply is
// set when it is blocked.
func (p *Proxy) requestOne(body []byte) (out, reply []byte) {
	var msg rpcMessage
	if json.Unmarshal(body, &msg) != nil || msg.Method != methodToolsCall {
		return nil, nil
	}
	var params struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(msg.Params, &params)
	toolName := cleanToolName(params.Name)
	var toks []jsonraw.Token
	if jsonraw.Walk(body, func(t jsonraw.Token) {
		if (t.Kind == jsonraw.String || t.Kind == jsonraw.Number) && len(t.Path) >= 1 && t.Path[0].Obj && t.Path[0].Key == "params" {
			toks = append(toks, t)
		}
	}) != nil {
		return nil, nil
	}
	st, err := buildScanText(body, toks)
	if err != nil {
		return nil, nil
	}
	ms := secrets.ScanText(st.text)
	if len(ms) == 0 {
		p.remember(msg.ID, toolName)
		return nil, nil
	}
	hs := hits(ms)
	ev := Event{Direction: ToServer, Method: methodToolsCall, ToolName: toolName, Rules: hs}
	switch {
	case p.Policy.Mode == config.MCPModeBlock && p.Egress && len(p.blocking(hs)) > 0:
		ev.Action = ActionBlocked
		p.record(ev)
		return nil, p.blockReply(msg.ID, hs)
	case p.Policy.Mode == config.MCPModeRedact:
		ev.Action = ActionRedacted
		out = redact(body, st, ms)
	default:
		ev.Action = ActionLogged
	}
	p.record(ev)
	p.remember(msg.ID, toolName)
	return out, nil
}

// requestBatch checks a JSON-RPC batch. If any request in it is blocked, none is forwarded and
// every request in it gets the block answer (so the client gets one answer for its batch).
func (p *Proxy) requestBatch(body, ending []byte) (out, reply []byte) {
	var items []json.RawMessage
	if json.Unmarshal(body, &items) != nil {
		return append(body, ending...), nil
	}
	changed := false
	var replies []json.RawMessage
	for i, it := range items {
		o, r := p.requestOne(it)
		if r != nil {
			replies = append(replies, r)
			continue
		}
		if o != nil {
			items[i] = o
			changed = true
		}
	}
	if len(replies) > 0 {
		var msg []string
		for _, r := range replies {
			var e struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(r, &e) == nil && e.Error.Message != "" && !slices.Contains(msg, e.Error.Message) {
				msg = append(msg, e.Error.Message)
			}
		}
		all := make([]json.RawMessage, 0, len(items))
		for _, it := range items {
			var m rpcMessage
			if json.Unmarshal(it, &m) == nil && len(m.ID) > 0 && m.Method != "" {
				p.forget(m.ID)
				all = append(all, errorReply(m.ID, strings.Join(msg, "; ")))
			}
		}
		if len(all) == 0 {
			return nil, []byte{} // notifications only: nothing to answer
		}
		b, _ := json.Marshal(all)
		return nil, append(b, '\n')
	}
	if !changed {
		return append(body, ending...), nil
	}
	b, _ := json.Marshal(items)
	return append(b, ending...), nil
}

// response checks one server message; it returns what to send to the client.
func (p *Proxy) response(line []byte) []byte {
	if !p.hasPending() {
		return line
	}
	body, ending := splitEnding(line)
	if firstByte(body) == '[' {
		var items []json.RawMessage
		if json.Unmarshal(body, &items) != nil {
			return line
		}
		changed := false
		for i, it := range items {
			if o := p.responseOne(it); o != nil {
				items[i], changed = o, true
			}
		}
		if !changed {
			return line
		}
		b, _ := json.Marshal(items)
		return append(b, ending...)
	}
	if o := p.responseOne(body); o != nil {
		return append(o, ending...)
	}
	return line
}

// responseOne checks one message from the server: if it answers a tools/call, the text items of
// its result are checked. Results are never blocked. nil means unchanged.
func (p *Proxy) responseOne(body []byte) []byte {
	var msg rpcMessage
	if json.Unmarshal(body, &msg) != nil || msg.Method != "" || len(msg.ID) == 0 {
		return nil
	}
	toolName, ok := p.take(msg.ID)
	if !ok || len(msg.Result) == 0 {
		return nil
	}
	cp := func(t jsonraw.Token) jsonraw.Token {
		t.Path = append([]jsonraw.PathElem(nil), t.Path...)
		return t
	}
	var toks, contentText []jsonraw.Token
	types := map[int]string{}
	if jsonraw.Walk(body, func(t jsonraw.Token) {
		p := t.Path
		// result.content[i].type records the content block's kind, to gate its .text below.
		if !t.IsKey && t.IsString() && jsonraw.PathIs(p, "result", "content", nil, "type") {
			if s, err := jsonraw.DecodeString(body[t.Start:t.End]); err == nil {
				types[p[2].Index] = s
			}
			return
		}
		if !t.IsString() && t.Kind != jsonraw.Number {
			return
		}
		switch {
		case !t.IsKey && t.IsString() && jsonraw.PathIs(p, "result", "content", nil, "text"):
			contentText = append(contentText, cp(t)) // kept only for type == "text"
		case !t.IsKey && t.IsString() && jsonraw.PathIs(p, "result", "content", nil, "resource", "text"):
			toks = append(toks, cp(t)) // embedded resource text
		case underResultKey(p, "structuredContent"):
			toks = append(toks, cp(t)) // structured tool output, keys and values at any depth
		}
	}) != nil {
		return nil
	}
	for _, t := range contentText {
		if types[t.Path[2].Index] == "text" {
			toks = append(toks, t)
		}
	}
	if len(toks) == 0 {
		return nil
	}
	sort.Slice(toks, func(i, j int) bool { return toks[i].Start < toks[j].Start }) // document order
	st, err := buildScanText(body, toks)
	if err != nil {
		return nil
	}
	ms := secrets.ScanText(st.text)
	if len(ms) == 0 {
		return nil
	}
	ev := Event{Direction: FromServer, Method: methodToolsCall, ToolName: toolName, Rules: hits(ms), Action: ActionLogged}
	var out []byte
	if p.Policy.Mode == config.MCPModeRedact {
		ev.Action = ActionRedacted
		out = redact(body, st, ms)
	}
	p.record(ev)
	return out
}

// underResultKey reports that a token sits at or below result.<key> (e.g. result.structuredContent),
// so every string and number nested there is scanned, whatever its shape.
func underResultKey(p []jsonraw.PathElem, key string) bool {
	return len(p) >= 2 && p[0].Obj && p[0].Key == "result" && p[1].Obj && p[1].Key == key
}

// blocking lists the rules at or above the block threshold.
func (p *Proxy) blocking(hs []RuleHit) []RuleHit {
	minRank := secrets.SeverityRank(p.Policy.BlockMinSeverity)
	if minRank == 0 {
		minRank = secrets.SeverityRank("high")
	}
	var out []RuleHit
	for _, h := range hs {
		if secrets.SeverityRank(h.Severity) >= minRank {
			out = append(out, h)
		}
	}
	return out
}

// blockReply is the JSON-RPC error for a blocked request, or nil for a notification (no id).
func (p *Proxy) blockReply(id json.RawMessage, hs []RuleHit) []byte {
	if len(id) == 0 || string(id) == "null" {
		return []byte{} // nothing to answer, but nothing is forwarded either
	}
	var titles []string
	for _, h := range p.blocking(hs) {
		titles = append(titles, secrets.RuleTitle(h.RuleID))
	}
	sort.Strings(titles)
	return errorReply(id, "Blocked by DataShield: "+strings.Join(titles, ", ")+" found in the request")
}

func errorReply(id json.RawMessage, message string) []byte {
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id, Error: struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{BlockCode, message}})
	return b
}

// splitEnding separates a line from its line ending ("\n" or "\r\n").
func splitEnding(line []byte) (body, ending []byte) {
	n := len(line)
	if n > 0 && line[n-1] == '\n' {
		n--
		if n > 0 && line[n-1] == '\r' {
			n--
		}
	}
	return line[:n:n], line[n:]
}

func firstByte(b []byte) byte {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return c
	}
	return 0
}

// idKey is a JSON-RPC id in a comparable form (1 and "1" stay different).
func idKey(id json.RawMessage) string {
	var b bytes.Buffer
	if json.Compact(&b, id) != nil {
		return string(id)
	}
	return b.String()
}

func (p *Proxy) remember(id json.RawMessage, toolName string) {
	if len(id) == 0 || string(id) == "null" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil {
		p.pending = map[string]string{}
	}
	if len(p.pending) >= maxPending {
		for k := range p.pending { // drop one: an answer that never came
			delete(p.pending, k)
			break
		}
	}
	p.pending[idKey(id)] = toolName
}

func (p *Proxy) forget(id json.RawMessage) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pending, idKey(id))
}

func (p *Proxy) take(id json.RawMessage) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := idKey(id)
	name, ok := p.pending[k]
	delete(p.pending, k)
	return name, ok
}

func (p *Proxy) hasPending() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending) > 0
}

func (p *Proxy) record(ev Event) {
	if p.Record == nil {
		return
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	newID := NewUUID
	if p.NewID != nil {
		newID = p.NewID
	}
	ev.ID = newID()
	ev.At = now().UTC().Format(time.RFC3339)
	ev.ToolID, ev.ServerName = p.ToolID, p.ServerName
	if ev.Rules == nil {
		ev.Rules = []RuleHit{}
	}
	p.Record(ev)
}
