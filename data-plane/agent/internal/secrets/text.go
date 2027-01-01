package secrets

import (
	"bytes"
	"sort"
)

// TextMatch is one secret found by ScanText: which rule, how severe and where it is in the
// text (byte offsets, end exclusive). It never holds the value; the caller already has the text
// and uses the offsets only to redact it.
type TextMatch struct {
	RuleID   string
	Severity string
	Start    int
	End      int
}

// textKey keys the fingerprints ScanText computes and throws away. A fixed key is fine: no
// fingerprint leaves this file.
var textKey = []byte("datashield-scan-text")

// ScanText runs the content rules over text that is not a file (for example the arguments of an
// MCP tool call). Lines are split on '\n'. File-name rules, the place-based severities and the
// source-file checks do not apply; every other rule and filter does, including the file-level
// conditions (a Google service account key needs "type": "service_account" in the same text).
// Matches are sorted by Start, then rule id.
func ScanText(text []byte) []TextMatch {
	if len(text) == 0 {
		return nil
	}
	m := newFileMatcher(textKey, compiledRules)
	lineNo := 0
	for off := 0; off <= len(text); {
		end := bytes.IndexByte(text[off:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += off
		}
		lineNo++
		m.lineOff = off
		m.processLine(lineNo, text[off:end])
		off = end + 1
	}
	found := m.finish()
	if len(found) == 0 {
		return nil
	}
	out := make([]TextMatch, 0, len(found))
	for _, f := range found {
		sev := f.severity
		if sev == "" {
			sev = f.rule.Severity
		}
		out = append(out, TextMatch{RuleID: f.rule.ID, Severity: sev, Start: f.start, End: f.end})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// RuleTitle is a rule's short name ("GitHub token"), or the id itself for an unknown rule.
func RuleTitle(id string) string {
	for _, r := range compiledRules {
		if r.ID == id {
			return r.Title
		}
	}
	return id
}

// SeverityRank orders severities: low 1, medium 2, high 3; anything else 0.
func SeverityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	}
	return 0
}
