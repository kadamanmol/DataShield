package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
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

// match is one accepted detection inside a file. It holds the fingerprint, never the value.
type match struct {
	line int
	rule *rule
	fp   string
}

// fileMatcher runs the rules over the lines of one file.
type fileMatcher struct {
	key       []byte
	rules     []*rule
	codeFile  bool // a source file: see rejectCodeValue
	matches   []match
	satisfied map[*rule]bool

	// state of a multi-line PEM block being read
	pemRule  *rule
	pemLine  int
	pemBody  []byte
	pemLines int
}

func newFileMatcher(key []byte, rules []*rule) *fileMatcher {
	return &fileMatcher{key: key, rules: rules, satisfied: map[*rule]bool{}}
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

func (m *fileMatcher) processLine(lineNo int, line []byte) {
	if m.pemRule != nil {
		if i := bytes.Index(line, pemEnd); i >= 0 {
			m.pemBody = append(m.pemBody, line[:i]...)
			m.finishPEM()
			return
		}
		if isPEMBodyLine(line) && len(m.pemBody)+len(line) <= maxPEMBodyBytes && m.pemLines < maxPEMLines {
			m.pemBody = append(m.pemBody, line...)
			m.pemLines++
			return
		}
		// The block ended without an END marker; this line is ordinary text.
		m.finishPEM()
	}

	lower := bytes.ToLower(line)
	for _, r := range m.rules {
		if r.requiresRe != nil && !m.satisfied[r] && hasKeyword(lower, r.reqKw) && r.requiresRe.Match(line) {
			m.satisfied[r] = true
		}
	}

	// Spans that specific rules matched (accepted or rejected as placeholders);
	// fallback rules do not look inside them.
	var spans [][2]int
	for pass := 0; pass < 2; pass++ {
		fallback := pass == 1
		for _, r := range m.rules {
			if r.Fallback != fallback || !hasKeyword(lower, r.keywords) {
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
						m.emit(r, lineNo, rest[:i]) // whole block on one line (e.g. a JSON string)
					} else if m.pemRule == nil {
						m.pemRule, m.pemLine, m.pemLines = r, lineNo, 0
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
				m.emit(r, lineNo, line[s:e])
			}
		}
	}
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
func (m *fileMatcher) emit(r *rule, lineNo int, value []byte) {
	if r.Normalize == "pem" {
		body := normalizePEM(value)
		defer wipe(body)
		if len(body) < minPEMBody {
			return
		}
		value = body
	}
	if isPlaceholder(value) {
		return
	}
	if r.RejectReferences && looksLikeReference(value) {
		return
	}
	if r.MinEntropy > 0 && shannonEntropy(value) < r.MinEntropy {
		return
	}
	m.matches = append(m.matches, match{line: lineNo, rule: r, fp: fingerprint(m.key, r.ID, value)})
}

func (m *fileMatcher) finishPEM() {
	if m.pemRule != nil {
		m.emit(m.pemRule, m.pemLine, m.pemBody)
	}
	m.resetPEM()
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
