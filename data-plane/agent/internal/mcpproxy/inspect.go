package mcpproxy

import (
	"bytes"
	"sort"
	"strings"

	"datashield/agent/internal/jsonraw"
	"datashield/agent/internal/secrets"
)

// RuleHit is how often one secret rule matched in one message. Never the value.
type RuleHit struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// segment is one token's text inside the scan text.
type segment struct {
	start, end   int // the token's raw span in the message
	tStart, tEnd int // its text's span in the scan text
	text         string
}

// scanText is the text the rules run over, built from a message's tokens, and where each token
// landed in it.
type scanText struct {
	text []byte
	segs []segment
}

// buildScanText lays the tokens out as lines: an object member whose value is a string or number
// becomes "key: value" on one line (so rules that look for a setting name next to its value
// work as they do in a file), every other token gets a line of its own. A string with line
// breaks spans several lines, as a file would.
func buildScanText(raw []byte, toks []jsonraw.Token) (scanText, error) {
	var st scanText
	var b bytes.Buffer
	openKey := false // the last token was a key whose line is still open
	keyDepth := 0
	for _, t := range toks {
		var text string
		if t.IsString() {
			s, err := jsonraw.DecodeString(raw[t.Start:t.End])
			if err != nil {
				return st, err
			}
			text = s
		} else {
			text = string(raw[t.Start:t.End])
		}
		if openKey && (t.IsKey || len(t.Path) != keyDepth+1) {
			b.WriteByte('\n') // the key's value was an object or array
			openKey = false
		}
		seg := segment{start: t.Start, end: t.End, tStart: b.Len(), text: text}
		b.WriteString(text)
		seg.tEnd = b.Len()
		st.segs = append(st.segs, seg)
		if t.IsKey {
			b.WriteString(": ")
			openKey, keyDepth = true, len(t.Path)
		} else {
			b.WriteByte('\n')
			openKey = false
		}
	}
	st.text = b.Bytes()
	return st, nil
}

// hits counts matches per rule (worst severity kept), sorted by rule id.
func hits(ms []secrets.TextMatch) []RuleHit {
	idx := map[string]int{}
	var out []RuleHit
	for _, m := range ms {
		i, ok := idx[m.RuleID]
		if !ok {
			idx[m.RuleID] = len(out)
			out = append(out, RuleHit{RuleID: m.RuleID, Severity: m.Severity})
			i = len(out) - 1
		}
		if secrets.SeverityRank(m.Severity) > secrets.SeverityRank(out[i].Severity) {
			out[i].Severity = m.Severity
		}
		if out[i].Count < maxRuleCount {
			out[i].Count++
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}

const maxRuleCount = 1_000_000

// span is a part of one segment's text to replace, and the rule that found it.
type span struct {
	start, end int
	rule       string
}

// redact replaces every matched value in the message with [REDACTED:<rule_id>]. Only the tokens
// that held a match change; every other byte of raw stays as it was. A match that runs across
// tokens (rare: rules match inside one line) is cut at each token's edge.
func redact(raw []byte, st scanText, ms []secrets.TextMatch) []byte {
	per := map[int][]span{}
	for _, m := range ms {
		// The segments are in text order, so find the first that ends after the match starts.
		i := sort.Search(len(st.segs), func(i int) bool { return st.segs[i].tEnd > m.Start })
		for ; i < len(st.segs) && st.segs[i].tStart < m.End; i++ {
			sg := st.segs[i]
			s, e := max(m.Start, sg.tStart)-sg.tStart, min(m.End, sg.tEnd)-sg.tStart
			if s < e {
				per[i] = append(per[i], span{s, e, m.RuleID})
			}
		}
	}
	if len(per) == 0 {
		return raw
	}
	edits := make([]jsonraw.Edit, 0, len(per))
	for i, sp := range per {
		sg := st.segs[i]
		edits = append(edits, jsonraw.Edit{Start: sg.start, End: sg.end, New: jsonraw.EncodeString(replaceSpans(sg.text, sp))})
	}
	return jsonraw.Splice(raw, edits)
}

// replaceSpans merges overlapping spans and replaces each with its label.
func replaceSpans(text string, spans []span) string {
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	pos := 0
	for i := 0; i < len(spans); {
		cur := spans[i]
		for i++; i < len(spans) && spans[i].start < cur.end; i++ {
			cur.end = max(cur.end, spans[i].end)
		}
		b.WriteString(text[pos:cur.start])
		b.WriteString("[REDACTED:" + cur.rule + "]")
		pos = cur.end
	}
	b.WriteString(text[pos:])
	return b.String()
}
