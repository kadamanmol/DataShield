// Package upload turns a scan (the discovery report and the scanner's findings) into one
// findings batch, as docs/contracts/device-findings-v1.md defines it, and sends it to the control
// plane.
//
// The batch carries what AI tools can reach (tool, MCP server, folder path, read/write, egress)
// and, per secret found, its file path, line, rule id, severity and keyed fingerprint. It never
// carries a secret value, an env block or command-line arguments: the wire types below have no
// field that could hold them, and the server rejects unknown fields.
package upload

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/secrets"
)

// Limits from the contract (device-findings-v1).
const (
	SchemaVersion       = 2 // 2 adds ai_note and ai_checks; the server still takes 1
	MaxBodyBytes        = 2 * 1024 * 1024
	MaxTools            = 200
	MaxFindings         = 5000
	MaxServersPerTool   = 200
	MaxReachesPerServer = 500
	MaxServersTotal     = 1000
	MaxReachesTotal     = 5000
	MaxPathChars        = 4096
	MaxToolNameChars    = 200
	MaxServerNameChars  = 100
	MaxCommandChars     = 1000
	MaxLine             = 10_000_000
)

// ErrTooLarge means even a batch with no findings is over MaxBodyBytes.
var ErrTooLarge = errors.New("upload: the discovery report alone is larger than the 2 MiB upload limit")

// Batch is the request body. Field names and types follow the contract exactly.
type Batch struct {
	SchemaVersion  int       `json:"schema_version"`
	BatchID        string    `json:"batch_id"`
	ScanStartedAt  string    `json:"scan_started_at"`
	ScanFinishedAt string    `json:"scan_finished_at"`
	Tools          []Tool    `json:"tools"`
	Findings       []Finding `json:"findings"`
	Complete       bool      `json:"complete"`
	AIChecks       string    `json:"ai_checks,omitempty"` // whether the on-device AI checks ran
}

// Tool is one AI tool.
type Tool struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	ConfigPath string   `json:"config_path"`
	Servers    []Server `json:"servers"`
}

// Server is one MCP server (or a tool's built-in agent).
type Server struct {
	Name    string  `json:"name"`
	Command string  `json:"command"`
	Reaches []Reach `json:"reaches"`
	Egress  bool    `json:"egress"`
}

// Reach is one folder a server can read, and maybe write.
type Reach struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
	How   string `json:"how"`
}

// Finding is one secret found in a file: where, which rule, and a keyed fingerprint. Never the value.
type Finding struct {
	Path        string `json:"path"`
	Line        int    `json:"line"`
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	AINote      string `json:"ai_note,omitempty"` // "likely-example" or "ai-label"
}

// Input is one finished scan.
type Input struct {
	BatchID    string // empty: a new random UUID
	StartedAt  time.Time
	FinishedAt time.Time
	Report     discovery.Report
	Findings   []secrets.Finding
	AIChecks   string // ai.Status of this scan; empty leaves it out
}

// Prepared is a batch ready to send: the encoded body (resent byte for byte on retry) and a
// summary in counts only.
type Prepared struct {
	Batch   Batch
	Body    []byte
	Summary Summary
}

// Summary describes a batch in counts only: no paths, values or fingerprints.
type Summary struct {
	BatchID    string        `json:"batch_id"`
	Complete   bool          `json:"complete"`
	Tools      int           `json:"tools"`
	Servers    int           `json:"mcp_servers"`
	Folders    int           `json:"folders"`
	Findings   int           `json:"findings"`
	BySeverity Severities    `json:"by_severity"`
	ByTool     []ToolSummary `json:"by_tool"`
	// Dropped counts entries left out because they broke the contract's rules (a relative path,
	// a bad rule id, ...); the server could never accept them. Truncated counts entries left out
	// to stay within the contract's limits; when it is not 0 the batch is sent with
	// complete=false, so nothing stored earlier is wrongly marked resolved.
	Dropped   int `json:"dropped"`
	Truncated int `json:"truncated"`
	BodyBytes int `json:"body_bytes"`
}

// Severities counts findings by severity.
type Severities struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

// ToolSummary is one tool's share: its servers, the folders they reach and the findings in them.
type ToolSummary struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Servers    int        `json:"mcp_servers"`
	Folders    int        `json:"folders"`
	Findings   int        `json:"findings"`
	BySeverity Severities `json:"by_severity"`
}

var (
	slugRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	howRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,29}$`)
	fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	windowsAbsRe  = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
)

var severityRank = map[string]int{"high": 0, "medium": 1, "low": 2}

// NewBatchID returns a random (version 4) UUID.
func NewBatchID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Timestamp formats t as RFC 3339 in UTC with millisecond precision ("2026-12-29T10:00:00.000Z").
func Timestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// Build makes one batch from a scan. complete is true unless something had to be left out to
// stay within the contract's limits. Findings are kept most severe first when they must be cut.
func Build(in Input) (Prepared, error) {
	id := in.BatchID
	if id == "" {
		var err error
		if id, err = NewBatchID(); err != nil {
			return Prepared{}, err
		}
	}
	finished := in.FinishedAt
	if finished.Before(in.StartedAt) {
		finished = in.StartedAt
	}
	var sum Summary
	b := Batch{
		SchemaVersion:  SchemaVersion,
		BatchID:        id,
		ScanStartedAt:  Timestamp(in.StartedAt),
		ScanFinishedAt: Timestamp(finished),
		Tools:          buildTools(in.Report.Tools, &sum),
		Findings:       buildFindings(in.Findings, &sum),
		AIChecks:       in.AIChecks,
	}

	body, err := encode(&b, sum.Truncated == 0)
	if err != nil {
		return Prepared{}, err
	}
	if len(body) > MaxBodyBytes {
		// Keep as many findings (most severe first) as fit.
		all := b.Findings
		n := sort.Search(len(all)+1, func(n int) bool {
			b.Findings = all[:n]
			raw, _ := encode(&b, false)
			return len(raw) > MaxBodyBytes
		}) - 1
		if n < 0 {
			return Prepared{}, ErrTooLarge
		}
		sum.Truncated += len(all) - n
		b.Findings = all[:n]
		if body, err = encode(&b, false); err != nil {
			return Prepared{}, err
		}
	}
	summarize(&b, &sum)
	sum.BodyBytes = len(body)
	return Prepared{Batch: b, Body: body, Summary: sum}, nil
}

func encode(b *Batch, complete bool) ([]byte, error) {
	b.Complete = complete
	return json.Marshal(b)
}

func buildTools(in []discovery.Tool, sum *Summary) []Tool {
	tools := []Tool{}
	servers, reaches := 0, 0
	for _, t := range in {
		configPath, ok := cleanPath(t.ConfigPath)
		if !slugRe.MatchString(t.ID) || !ok {
			sum.Dropped++
			continue
		}
		if len(tools) == MaxTools {
			sum.Truncated++
			continue
		}
		out := Tool{ID: t.ID, Name: cleanText(t.Name, MaxToolNameChars, t.ID), ConfigPath: configPath, Servers: []Server{}}
		for _, s := range t.Servers {
			if len(out.Servers) == MaxServersPerTool || servers == MaxServersTotal {
				sum.Truncated++
				continue
			}
			srv := Server{
				Name:    cleanText(s.Name, MaxServerNameChars, "(unnamed)"),
				Command: cleanText(s.Command, MaxCommandChars, ""),
				Egress:  s.Egress,
				Reaches: []Reach{},
			}
			for _, r := range s.Reaches {
				p, ok := cleanPath(r.Path)
				if !ok || !howRe.MatchString(r.How) {
					sum.Dropped++
					continue
				}
				if len(srv.Reaches) == MaxReachesPerServer || reaches == MaxReachesTotal {
					sum.Truncated++
					continue
				}
				srv.Reaches = append(srv.Reaches, Reach{Path: p, Write: r.Write, How: r.How})
				reaches++
			}
			out.Servers = append(out.Servers, srv)
			servers++
		}
		tools = append(tools, out)
	}
	return tools
}

func buildFindings(in []secrets.Finding, sum *Summary) []Finding {
	out := []Finding{}
	for _, f := range in {
		p, ok := cleanPath(f.Path)
		_, sevOK := severityRank[f.Severity]
		if !ok || !sevOK || f.Line < 1 || f.Line > MaxLine || !slugRe.MatchString(f.RuleID) || !fingerprintRe.MatchString(f.Fingerprint) {
			sum.Dropped++
			continue
		}
		out = append(out, Finding{Path: p, Line: f.Line, RuleID: f.RuleID, Fingerprint: f.Fingerprint, Severity: f.Severity, AINote: aiNote(f.AINote)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	if len(out) > MaxFindings {
		sum.Truncated += len(out) - MaxFindings
		out = out[:MaxFindings]
	}
	return out
}

// cleanText makes s valid for a name or command field: valid UTF-8, control characters replaced,
// at most max characters. An empty result becomes fallback.
// CleanServerName is a server name as the findings upload sends it, so other uploads (MCP proxy
// events) name the same server the same way.
func CleanServerName(s string) string { return cleanText(s, MaxServerNameChars, "(unnamed)") }

func cleanText(s string, max int, fallback string) string {
	s = replaceControl(strings.ToValidUTF8(s, "\uFFFD"))
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	if s == "" {
		return fallback
	}
	return s
}

// cleanPath returns p ready for a path field, or false when the server could never accept it
// (not absolute, too long).
func cleanPath(p string) (string, bool) {
	p = replaceControl(strings.ToValidUTF8(p, "\uFFFD"))
	if p == "" || utf8.RuneCountInString(p) > MaxPathChars {
		return "", false
	}
	if !strings.HasPrefix(p, "/") && !windowsAbsRe.MatchString(p) {
		return "", false
	}
	return p, true
}

func replaceControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '\uFFFD'
		}
		return r
	}, s)
}

func summarize(b *Batch, sum *Summary) {
	sum.BatchID = b.BatchID
	sum.Complete = b.Complete
	sum.Tools = len(b.Tools)
	sum.Findings = len(b.Findings)
	for _, f := range b.Findings {
		sum.BySeverity.add(f.Severity)
	}
	allFolders := map[string]bool{}
	sum.ByTool = []ToolSummary{}
	for _, t := range b.Tools {
		ts := ToolSummary{ID: t.ID, Name: t.Name, Servers: len(t.Servers)}
		folders := map[string]bool{}
		for _, s := range t.Servers {
			for _, r := range s.Reaches {
				folders[r.Path] = true
				allFolders[r.Path] = true
			}
		}
		ts.Folders = len(folders)
		for _, f := range b.Findings {
			for dir := range folders {
				if isUnder(f.Path, dir) {
					ts.Findings++
					ts.BySeverity.add(f.Severity)
					break
				}
			}
		}
		sum.Servers += ts.Servers
		sum.ByTool = append(sum.ByTool, ts)
	}
	sum.Folders = len(allFolders)
}

func (s *Severities) add(sev string) {
	switch sev {
	case "high":
		s.High++
	case "medium":
		s.Medium++
	case "low":
		s.Low++
	}
}

// isUnder reports whether path is inside dir (or is dir).
func isUnder(path, dir string) bool {
	dir = filepath.Clean(dir)
	path = filepath.Clean(path)
	if path == dir {
		return true
	}
	if !strings.HasSuffix(dir, string(filepath.Separator)) {
		dir += string(filepath.Separator)
	}
	return strings.HasPrefix(path, dir)
}

// String is a one-line description, for logs.
func (s Summary) String() string {
	return fmt.Sprintf("tools=%d servers=%d folders=%d findings=%d (high=%d medium=%d low=%d) complete=%t dropped=%d truncated=%d",
		s.Tools, s.Servers, s.Folders, s.Findings, s.BySeverity.High, s.BySeverity.Medium, s.BySeverity.Low,
		s.Complete, s.Dropped, s.Truncated)
}

// aiNote passes only the notes the contract knows.
func aiNote(n string) string {
	if n == secrets.AINoteLikelyExample || n == secrets.AINoteLabel {
		return n
	}
	return ""
}
