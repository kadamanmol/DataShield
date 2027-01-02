package secrets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"datashield/agent/internal/ai"
)

// AI layer on the Mac (A1 confidential documents, A2 fewer false alarms). Both are off unless
// Options.AI is set. The model sees no secret value: A2 gets the value's shape and the nearby
// lines with every secret-looking value hidden; A1 gets a document's name and the start of its
// text, which stays on the Mac like everything else the scanner reads.

// AI notes on a finding, uploaded with it.
const (
	AINoteLikelyExample = "likely-example" // A2 lowered it to low
	AINoteLabel         = "ai-label"       // A1 found it
)

// Limits on AI work in one scan. Work past them is left to the rules, and A1 carries on
// with the next scan thanks to the cache.
var (
	MaxAIReviewsPerScan = 200
	MaxAILabelsPerScan  = 300
	MaxAITimePerScan    = 10 * time.Minute
)

// labelRules maps an A1 label to its finding rule and severity.
var labelRules = map[string]struct{ rule, severity string }{
	"payroll":       {"confidential-payroll", "high"},
	"medical":       {"confidential-medical", "high"},
	"personal-data": {"confidential-personal-data", "high"},
	"legal":         {"confidential-legal", "medium"},
	"hr":            {"confidential-hr", "medium"},
	"financial":     {"confidential-financial", "medium"},
	"business":      {"confidential-business", "medium"},
}

// LabelRuleIDs lists the finding rules A1 can report.
func LabelRuleIDs() []string {
	out := make([]string, 0, len(labelRules))
	for _, v := range labelRules {
		out = append(out, v.rule)
	}
	return out
}

const (
	labelTextChars = 6000 // the start of a document the model reads
	labelMinChars  = 200  // shorter files are skipped
)

// labelFileExts are the text files A1 reads besides PDF, Word and Excel.
var labelFileExts = map[string]bool{".txt": true, ".md": true, ".markdown": true, ".rtf": true, ".csv": true}

// aiState is the AI work of one scan.
type aiState struct {
	model    ai.Model
	home     string
	deadline time.Time
	reviews  int
	labels   int
	cache    *aiCache
}

func newAIState(opt Options) *aiState {
	if opt.AI == nil {
		return nil
	}
	return &aiState{
		model:    opt.AI,
		home:     opt.Home,
		deadline: time.Now().Add(MaxAITimePerScan),
		cache:    loadAICache(opt.AICachePath),
	}
}

func (a *aiState) timeLeft() bool { return time.Now().Before(a.deadline) }

func (a *aiState) rel(path string) string {
	if a.home != "" {
		if r, err := filepath.Rel(a.home, path); err == nil && !strings.HasPrefix(r, "..") {
			return r
		}
	}
	return filepath.Base(path)
}

// review asks whether an unclear broad-rule finding is an example. It reports true only for
// the verdicts example and test.
func (a *aiState) review(ctx context.Context, path string, mt match) bool {
	if mt.review == nil {
		return false
	}
	key := "review|" + path + "|" + mt.fp
	if v, ok := a.cache.get(key); ok {
		return v == ai.VerdictExample || v == ai.VerdictTest
	}
	if a.reviews >= MaxAIReviewsPerScan || !a.timeLeft() {
		return false
	}
	a.reviews++
	res, err := a.model.Review(ctx, ai.ReviewInput{
		Path:    a.rel(path),
		Setting: mt.review.setting,
		Lines:   mt.review.lines(),
	})
	if err != nil {
		return false
	}
	a.cache.put(key, res.Verdict)
	return res.Verdict == ai.VerdictExample || res.Verdict == ai.VerdictTest
}

// wantsLabel reports whether A1 reads this file at all.
func wantsLabel(path string, isDocument bool) bool {
	if isDocument {
		return true
	}
	return labelFileExts[strings.ToLower(filepath.Ext(path))]
}

// label returns the A1 finding for a document, if the model says it is confidential with high
// confidence. text is the start of the document's text.
func (a *aiState) label(ctx context.Context, fpKey []byte, path string, info os.FileInfo, text string) *Finding {
	text = strings.TrimSpace(text)
	if len(text) < labelMinChars {
		return nil
	}
	if len(text) > labelTextChars {
		text = text[:labelTextChars]
	}
	sum := sha256.Sum256([]byte(text))
	hash := hex.EncodeToString(sum[:])
	key := fmt.Sprintf("label|%s|%d|%d|%s", path, info.Size(), info.ModTime().UnixNano(), hash)
	var lab ai.LabelResult
	if v, ok := a.cache.get(key); ok {
		_ = json.Unmarshal([]byte(v), &lab)
	} else {
		if a.labels >= MaxAILabelsPerScan || !a.timeLeft() {
			return nil
		}
		a.labels++
		res, err := a.model.Label(ctx, ai.LabelInput{Name: filepath.Base(path), Text: text})
		if err != nil {
			return nil
		}
		lab = res
		raw, _ := json.Marshal(res)
		a.cache.put(key, string(raw))
	}
	lr, ok := labelRules[lab.Label]
	if !ok || lab.Confidence != "high" {
		return nil
	}
	return &Finding{
		Path:        path,
		Line:        1,
		RuleID:      lr.rule,
		Fingerprint: fingerprint(fpKey, lr.rule, []byte(hash)),
		Severity:    lr.severity,
		AINote:      AINoteLabel,
	}
}

// --- the nearby lines of a broad-rule finding, values hidden (A2) ---------------------------

const reviewContextLines = 3

// reviewContext holds a finding's masked line and up to three masked lines on each side.
type reviewContext struct {
	setting string
	before  []string
	line    string
	after   []string
}

func (r *reviewContext) lines() []string {
	out := append([]string{}, r.before...)
	out = append(out, r.line)
	return append(out, r.after...)
}

var (
	// Any long token: keys, hashes, base64 and the like.
	longToken = regexp.MustCompile(`[A-Za-z0-9+/=_.\-]{16,}`)
	// The value after a secret-looking setting name, in env, YAML, JSON or code style.
	secretAssign = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|client[_-]?secret)[A-Za-z0-9_\-]*["']?\s*[:=]\s*["']?)([^"'\s,;]+)`)
	// Words that suggest an example, kept visible inside a value's shape.
	placeholderWord = regexp.MustCompile(`(?i)example|sample|dummy|fake|test|your|changeme|placeholder|demo|xxx|todo`)
)

// shape describes a hidden value without revealing it.
func shape(v []byte) string {
	var letters, digits, others int
	for _, c := range v {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		default:
			others++
		}
	}
	var kinds []string
	if letters > 0 {
		kinds = append(kinds, "letters")
	}
	if digits > 0 {
		kinds = append(kinds, "digits")
	}
	if others > 0 {
		kinds = append(kinds, "symbols")
	}
	desc := strings.Join(kinds, " and ")
	if len(kinds) == 3 {
		desc = "letters, digits and symbols"
	}
	if isHex(v) && len(v) >= 16 {
		desc = "hex digits"
	}
	s := fmt.Sprintf("<%d %s", len(v), desc)
	if w := placeholderWord.Find(v); w != nil {
		s += fmt.Sprintf(`, contains "%s"`, strings.ToLower(string(w)))
	}
	return s + ">"
}

// lowerName reports a lower-case name like other_secret_key or app.settings.module, which a
// random secret almost never is.
func lowerName(v []byte) bool {
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func isHex(v []byte) bool {
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return len(v) > 0
}

// maskLine hides secret-looking values on a line before it goes to the AI review: values the
// secret rules actually match (any length), assigned values, and long tokens. The rule-match pass
// is what catches a short or spaced secret — e.g. a card number written with spaces, which has no
// 16+ char run and no key=value, so the heuristics alone would leave it for the model to read.
func maskLine(line []byte) string {
	var spans []maskSpan
	// Values the secret rules match on this line, regardless of length. This covers the kinds of
	// secret a finding is (cards, IDs, keys) when their context sits on the same line.
	for _, tm := range ScanText(line) {
		spans = append(spans, maskSpan{tm.Start, tm.End})
	}
	// The value after a secret-looking setting name.
	for _, sub := range secretAssign.FindAllSubmatchIndex(line, -1) {
		spans = append(spans, maskSpan{sub[4], sub[5]})
	}
	// Any long token: keys, hashes, base64 and the like (lower-case names are not secrets).
	for _, loc := range longToken.FindAllIndex(line, -1) {
		if !lowerName(line[loc[0]:loc[1]]) {
			spans = append(spans, maskSpan{loc[0], loc[1]})
		}
	}
	s := applyMask(line, spans)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// maskSpan is a half-open byte range of a line to replace with its shape.
type maskSpan struct{ start, end int }

// applyMask replaces every (merged) span with shape() of the original bytes and leaves the rest
// as it was. Overlapping spans merge, so a value caught by more than one detector is shaped once
// over its union.
func applyMask(line []byte, spans []maskSpan) string {
	if len(spans) == 0 {
		return string(line)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	pos := 0
	for i := 0; i < len(spans); {
		cur := spans[i]
		for i++; i < len(spans) && spans[i].start <= cur.end; i++ {
			if spans[i].end > cur.end {
				cur.end = spans[i].end
			}
		}
		if cur.start < pos { // fully inside an already-emitted span
			continue
		}
		b.Write(line[pos:cur.start])
		b.WriteString(shape(line[cur.start:cur.end]))
		pos = cur.end
	}
	b.Write(line[pos:])
	return b.String()
}

// maskFinding hides the found value (by its span) and everything else secret-looking.
func maskFinding(line []byte, s, e int) string {
	out := maskLine(line[:s]) + shape(line[s:e]) + maskLine(line[e:])
	if len(out) > 300 {
		out = out[:300]
	}
	return out
}

// --- a small cache of AI answers, kept on the Mac ---------------------------------------------

type aiCache struct {
	path    string
	entries map[string]string
	dirty   bool
}

const maxAICacheEntries = 20000

func loadAICache(path string) *aiCache {
	c := &aiCache{path: path, entries: map[string]string{}}
	if path == "" {
		return c
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the agent's own cache file
	if err != nil {
		return c
	}
	var file struct {
		Version int               `json:"version"`
		Entries map[string]string `json:"entries"`
	}
	if json.Unmarshal(raw, &file) == nil && file.Version == 1 && file.Entries != nil {
		c.entries = file.Entries
	}
	return c
}

func (c *aiCache) get(k string) (string, bool) {
	v, ok := c.entries[k]
	return v, ok
}

func (c *aiCache) put(k, v string) {
	if len(c.entries) >= maxAICacheEntries {
		c.entries = map[string]string{} // start over rather than grow without bound
	}
	c.entries[k] = v
	c.dirty = true
}

// save writes the cache (0600) if it changed.
func (c *aiCache) save() {
	if c == nil || !c.dirty || c.path == "" {
		return
	}
	raw, err := json.Marshal(map[string]any{"version": 1, "entries": c.entries})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, c.path)
	}
}
