package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"datashield/agent/internal/doctext"
	"encoding/hex"
	"errors"
	"io"
)

const (
	binarySniffBytes = 8 << 10 // a NUL byte in the first 8 KiB marks a binary file
	maxLineBytes     = 1 << 20 // a longer line ends the scan of that file
	maxPEMBodyBytes  = 64 << 10
	maxPEMLines      = 1000
	ctxCheckLines    = 4096
)

var pemEnd = []byte("-----END")

// maxContextLines: how many earlier lines a rule's context words may sit on.
const maxContextLines = 3

// match is one accepted detection inside a file. It holds the fingerprint, never the value.
type match struct {
	line     int
	rule     *rule
	fp       string
	severity string // overrides the rule's severity when set (a published test card is low)
	// start and end are the byte offsets of the matched text (for ScanText's redaction);
	// they count from lineOff, which only ScanText sets.
	start, end int
	review     *reviewContext // broad-rule matches when AI checks are on: nearby lines, values hidden
}

// fileMatcher runs the rules over the lines of one file.
type fileMatcher struct {
	key       []byte
	rules     []*rule
	keywords  *keywordIndex // finds the rules whose keywords are on a line
	codeFile  bool          // a source file: see rejectCodeValue
	capture   bool          // keep masked nearby lines of broad-rule matches for the AI review (A2)
	rawRing   [reviewContextLines][]byte
	pending   []*reviewContext // contexts still collecting lines after their match
	matches   []match
	satisfied map[*rule]bool

	// the last few lines, lower-cased, for context words; the last line as read, for
	// rules that look at the line before (a passport's first MRZ line)
	prevLower [maxContextLines][]byte
	prevRaw   []byte
	curLower  []byte // this line, lower-cased, once processLine has made it

	// Which rules have a context word on this line and on the lines before (bit = rule.idx),
	// and which of those bits are known yet: each line is searched once per rule.
	ctxCur, ctxCurKnown   uint64
	ctxPrev, ctxPrevKnown [maxContextLines]uint64

	// state of a multi-line PEM block being read
	pemRule  *rule
	pemLine  int
	pemBody  []byte
	pemLines int
	// offsets of the block being read: from its BEGIN line to the end of what belongs to it
	pemStart, pemEnd int

	// lineOff is the offset of the current line in the whole text (ScanText only).
	lineOff int
}

func newFileMatcher(key []byte, rules []*rule) *fileMatcher {
	kw := compiledKeywords
	if len(rules) != len(compiledRules) || (len(rules) > 0 && rules[0] != compiledRules[0]) {
		kw = newKeywordIndex(rules)
	}
	return &fileMatcher{key: key, rules: rules, keywords: kw, satisfied: map[*rule]bool{}}
}

// fingerprint is hex(HMAC-SHA256(key, ruleID + ":" + value)).
func fingerprint(key []byte, ruleID string, value []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(ruleID))
	h.Write([]byte{':'})
	h.Write(value)
	return hex.EncodeToString(h.Sum(nil))
}

// errBinary means the reader holds a binary file; it is skipped.
var errBinary = errors.New("binary file")

// scanReader reads r line by line and returns the matches. It stops early (keeping
// what it found) at a line longer than maxLineBytes. It returns errBinary for binary
// input and the context's error when ctx is cancelled.
func (m *fileMatcher) scanReader(ctx context.Context, r io.Reader) ([]match, error) {
	br := bufio.NewReaderSize(r, binarySniffBytes)
	head, _ := br.Peek(binarySniffBytes)
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, errBinary
	}
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo%ctxCheckLines == 0 {
			if err := ctx.Err(); err != nil {
				m.resetPEM()
				return nil, err
			}
		}
		m.processLine(lineNo, sc.Bytes())
	}
	// bufio.ErrTooLong (line > 1 MiB) or a read error: keep what was found so far.
	return m.finish(), nil
}

// scanLines runs the rules over lines already taken out of a document, each with its own
// number (a page, paragraph or row; several lines can share one).
func (m *fileMatcher) scanLines(ctx context.Context, lines []doctext.Line) ([]match, error) {
	for i, l := range lines {
		if i%ctxCheckLines == ctxCheckLines-1 {
			if err := ctx.Err(); err != nil {
				m.resetPEM()
				return nil, err
			}
		}
		m.processLine(l.N, []byte(l.Text))
	}
	return m.finish(), nil
}

// remember keeps a copy of a line for the context and previous-line checks of later lines.
func (m *fileMatcher) remember(line []byte) {
	if m.capture {
		last := m.rawRing[reviewContextLines-1][:0]
		copy(m.rawRing[1:], m.rawRing[:reviewContextLines-1])
		m.rawRing[0] = append(last, line...)
	}
	last := m.prevLower[maxContextLines-1][:0]
	copy(m.prevLower[1:], m.prevLower[:maxContextLines-1])
	lower := m.curLower
	if lower == nil {
		lower = bytes.ToLower(line)
	}
	m.prevLower[0] = append(last, lower...)
	m.prevRaw = append(m.prevRaw[:0], line...)
	m.curLower = nil
	copy(m.ctxPrev[1:], m.ctxPrev[:maxContextLines-1])
	copy(m.ctxPrevKnown[1:], m.ctxPrevKnown[:maxContextLines-1])
	m.ctxPrev[0], m.ctxPrevKnown[0] = m.ctxCur, m.ctxCurKnown
	m.ctxCur, m.ctxCurKnown = 0, 0
}

// hasContext reports whether a context word of r is on this line or one of the lines before.
func (m *fileMatcher) hasContext(r *rule, lower []byte) bool {
	bit := uint64(1) << r.idx
	if m.ctxCurKnown&bit == 0 {
		m.ctxCurKnown |= bit
		if r.ctxWords.in(lower) {
			m.ctxCur |= bit
		}
	}
	if m.ctxCur&bit != 0 {
		return true
	}
	for i := 0; i < r.ContextLines && i < maxContextLines; i++ {
		if m.ctxPrevKnown[i]&bit == 0 {
			m.ctxPrevKnown[i] |= bit
			if r.ctxWords.in(m.prevLower[i]) {
				m.ctxPrev[i] |= bit
			}
		}
		if m.ctxPrev[i]&bit != 0 {
			return true
		}
	}
	return false
}

func (m *fileMatcher) processLine(lineNo int, line []byte) {
	defer m.remember(line)
	if len(m.pending) > 0 {
		kept := m.pending[:0]
		for _, rc := range m.pending {
			rc.after = append(rc.after, maskLine(line))
			if len(rc.after) < reviewContextLines {
				kept = append(kept, rc)
			}
		}
		m.pending = kept
	}
	if m.pemRule != nil {
		if i := bytes.Index(line, pemEnd); i >= 0 {
			m.pemBody = append(m.pemBody, line[:i]...)
			m.pemEnd = m.lineOff + pemMarkerEnd(line, i)
			m.finishPEM()
			return
		}
		if isPEMBodyLine(line) && len(m.pemBody)+len(line) <= maxPEMBodyBytes && m.pemLines < maxPEMLines {
			m.pemBody = append(m.pemBody, line...)
			m.pemLines++
			m.pemEnd = m.lineOff + len(line)
			return
		}
		// The block ended without an END marker; this line is ordinary text.
		m.finishPEM()
	}

	lower := bytes.ToLower(line)
	m.curLower = lower
	for _, r := range m.rules {
		if r.requiresRe != nil && !m.satisfied[r] && hasKeyword(lower, r.reqKw) && r.requiresRe.Match(line) {
			m.satisfied[r] = true
		}
	}

	// Spans that specific rules matched (accepted or rejected as placeholders);
	// fallback rules do not look inside them.
	var spans [][2]int
	withKeyword := m.keywords.rulesIn(lower)
	for pass := 0; pass < 2; pass++ {
		fallback := pass == 1
		for _, r := range m.rules {
			if r.Fallback != fallback || r.Kind == "file_name" || (len(r.keywords) > 0 && withKeyword&(1<<r.idx) == 0) {
				continue
			}
			if len(r.contextKw) > 0 && !m.hasContext(r, lower) {
				continue
			}
			if r.prevRe != nil && !r.prevRe.Match(m.prevRaw) {
				continue
			}
			g := r.SecretGroup
			for _, loc := range r.re.FindAllSubmatchIndex(line, -1) {
				s, e := loc[2*g], loc[2*g+1]
				if s < 0 || !boundaryOK(r.Boundary, line, s, e) {
					continue
				}
				if fallback {
					if overlaps(spans, s, e) {
						continue
					}
				} else {
					spans = append(spans, [2]int{s, e})
				}
				if r.Kind == "pem_block" {
					rest := line[e:]
					if i := bytes.Index(rest, pemEnd); i >= 0 {
						// whole block on one line (e.g. a JSON string)
						m.emit(r, lineNo, rest[:i], m.lineOff+s, m.lineOff+pemMarkerEnd(line, e+i))
					} else if m.pemRule == nil {
						m.pemRule, m.pemLine, m.pemLines = r, lineNo, 0
						m.pemStart, m.pemEnd = m.lineOff+s, m.lineOff+len(line)
						m.pemBody = append(m.pemBody[:0], rest...)
					}
					continue
				}
				if ng := r.NameGroup; ng > 0 && len(r.RejectNameSuffixes) > 0 && loc[2*ng] >= 0 &&
					hasNameSuffix(line[loc[2*ng]:loc[2*ng+1]], r.RejectNameSuffixes) {
					continue
				}
				quoted := s > 0 && (line[s-1] == '"' || line[s-1] == '\'')
				if r.RejectCodeValues && rejectCodeValue(line[s:e], m.codeFile, quoted) {
					continue
				}
				if r.Validate != "" && !validators[r.Validate](line[s:e]) {
					continue
				}
				before := len(m.matches)
				m.emit(r, lineNo, line[s:e], m.lineOff+s, m.lineOff+e)
				if m.capture && r.Fallback && len(m.matches) > before {
					m.matches[len(m.matches)-1].review = m.contextFor(r, loc, line, s, e)
				}
			}
		}
	}
}

// contextFor keeps a broad-rule match's masked line and the masked lines before it; the
// lines after it are added as they are read.
func (m *fileMatcher) contextFor(r *rule, loc []int, line []byte, s, e int) *reviewContext {
	rc := &reviewContext{line: maskFinding(line, s, e)}
	if ng := r.NameGroup; ng > 0 && loc[2*ng] >= 0 {
		rc.setting = string(line[loc[2*ng]:loc[2*ng+1]])
		if len(rc.setting) > 80 {
			rc.setting = rc.setting[:80]
		}
	}
	for i := reviewContextLines - 1; i >= 0; i-- {
		if m.rawRing[i] != nil {
			rc.before = append(rc.before, maskLine(m.rawRing[i]))
		}
	}
	m.pending = append(m.pending, rc)
	return rc
}

// hasNameSuffix reports whether a setting name ends in one of the words, case ignored.
func hasNameSuffix(name []byte, suffixes []string) bool {
	lower := bytes.ToLower(name)
	for _, sfx := range suffixes {
		if bytes.HasSuffix(lower, []byte(sfx)) {
			return true
		}
	}
	return false
}

func overlaps(spans [][2]int, s, e int) bool {
	for _, sp := range spans {
		if s < sp[1] && sp[0] < e {
			return true
		}
	}
	return false
}

// emit filters a candidate value and records its fingerprint. The value is not kept.
func (m *fileMatcher) emit(r *rule, lineNo int, value []byte, start, end int) {
	if r.Normalize == "pem" {
		body := normalizePEM(value)
		defer wipe(body)
		if len(body) < minPEMBody {
			return
		}
		value = body
	}
	severity := ""
	if r.Normalize == "digits" {
		value = digitsOnly(value)
		if r.Validate == "card" && knownTestCards[string(value)] {
			severity = "low"
		}
	}
	// A value that passed a check-digit test is not a placeholder. An ID number found next
	// to its context word is checked only for the usual made-up examples (A1234567).
	switch {
	case r.Validate != "":
	case len(r.contextKw) > 0:
		if looksLikeExampleID(value) {
			return
		}
	case isPlaceholder(value):
		return
	}
	if r.RejectReferences && looksLikeReference(value) {
		return
	}
	if r.MinEntropy > 0 && shannonEntropy(value) < r.MinEntropy {
		return
	}
	m.matches = append(m.matches, match{line: lineNo, rule: r, fp: fingerprint(m.key, r.ID, value), severity: severity, start: start, end: end})
}

func (m *fileMatcher) finishPEM() {
	if m.pemRule != nil {
		m.emit(m.pemRule, m.pemLine, m.pemBody, m.pemStart, m.pemEnd)
	}
	m.resetPEM()
}

// pemMarkerEnd is the offset just past the END marker that starts at i: its closing dashes
// ("-----END RSA PRIVATE KEY-----"), or the end of the line when they are missing.
func pemMarkerEnd(line []byte, i int) int {
	from := i + len(pemEnd)
	if j := bytes.Index(line[from:], []byte("-----")); j >= 0 {
		return from + j + len("-----")
	}
	return len(line)
}

func (m *fileMatcher) resetPEM() {
	wipe(m.pemBody)
	m.pemBody = m.pemBody[:0]
	m.pemRule, m.pemLine, m.pemLines = nil, 0, 0
}

// finish closes an open PEM block and applies the file-level conditions
// (requires_in_file and supersedes).
func (m *fileMatcher) finish() []match {
	m.finishPEM()
	type lineRule struct {
		line int
		id   string
	}
	superseded := map[lineRule]bool{}
	kept := m.matches[:0]
	for _, mt := range m.matches {
		if mt.rule.requiresRe != nil && !m.satisfied[mt.rule] {
			continue
		}
		kept = append(kept, mt)
		for _, id := range mt.rule.Supersedes {
			superseded[lineRule{mt.line, id}] = true
		}
	}
	out := kept[:0]
	for _, mt := range kept {
		if !superseded[lineRule{mt.line, mt.rule.ID}] {
			out = append(out, mt)
		}
	}
	m.matches = nil
	return out
}
