package secrets

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
)

//go:embed rules.json
var rulesJSON []byte

// RulesVersion is the version of the embedded rule file. It changes whenever a rule is
// added, removed or changes what it matches.
var RulesVersion int

// Rule describes one detection rule, for docs and the dashboard.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"` // a short name for messages ("GitHub token")
	Description string `json:"description"`
	Severity    string `json:"severity"`
}

// ruleSpec is one entry of rules.json.
type ruleSpec struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Regex       string   `json:"regex"`
	Keywords    []string `json:"keywords"`
	SecretGroup int      `json:"secret_group"`
	MinEntropy  float64  `json:"min_entropy"`
	// Boundary: "token" = the secret must not touch [A-Za-z0-9_-] on either side;
	// "base64_end" = the secret must not be followed by [A-Za-z0-9/+=]; "" = no check.
	Boundary string `json:"boundary"`
	// Kind: "" = single line; "pem_block" = the regex finds a BEGIN line and the key body
	// is read from the following lines (or from the same line when the block is inline);
	// "file_name" = the regex runs on the lower-cased name of image, PDF and office files.
	Kind string `json:"kind"`
	// Normalize: "pem" = the fingerprinted value is the key body without markers,
	// whitespace or \n escapes, so the same key gives the same fingerprint wherever it is;
	// "digits" = only the digits (a card written with or without spaces is the same card).
	Normalize string `json:"normalize"`
	// RequiresInFile: the finding counts only if some line of the same file matches it.
	RequiresInFile   string   `json:"requires_in_file"`
	RequiresKeywords []string `json:"requires_keywords"`
	// Supersedes: findings of these rules on the same line are dropped when this rule fires.
	Supersedes []string `json:"supersedes"`
	// Fallback: runs only on parts of a line that no specific rule matched.
	Fallback bool `json:"fallback"`
	// RejectReferences: skip values that look like variable references or code.
	RejectReferences bool `json:"reject_references"`
	// RejectCodeValues: also skip unquoted values in source files, code names, values made
	// only of words and values with non-ASCII letters (see rejectCodeValue).
	RejectCodeValues bool `json:"reject_code_values"`
	// NameGroup: the regex group holding the setting's name (0 = none).
	NameGroup int `json:"name_group"`
	// RejectNameSuffixes: skip a match whose setting name ends in one of these words, case
	// ignored (secret_fingerprint, token_hash): those settings hold a hash of a secret.
	RejectNameSuffixes []string `json:"reject_name_suffixes"`
	// Validate: a check the value must pass ("card", "verhoeff", "mrz-td3"; documents.go).
	Validate string `json:"validate"`
	// ContextKeywords: one of these words must start at a word boundary on the line or on one
	// of the ContextLines lines before it ("card number", "aadhaar").
	ContextKeywords []string `json:"context_keywords"`
	ContextLines    int      `json:"context_lines"`
	// PreviousLine: the line before must match this regex (a passport's first MRZ line).
	PreviousLine string `json:"previous_line"`
}

type ruleFile struct {
	Version int        `json:"version"`
	Rules   []ruleSpec `json:"rules"`
}

type rule struct {
	ruleSpec
	re         *regexp.Regexp
	keywords   [][]byte
	requiresRe *regexp.Regexp
	reqKw      [][]byte
	contextKw  [][]byte
	ctxWords   wordSet // contextKw, for a one-pass search
	idx        int     // position in the rule file (a bit in fileMatcher's context cache)
	prevRe     *regexp.Regexp
}

var compiledRules = mustLoadRules(rulesJSON)

func mustLoadRules(raw []byte) []*rule {
	rules, version, err := loadRules(raw)
	if err != nil {
		panic("secrets: embedded rules.json is invalid: " + err.Error())
	}
	RulesVersion = version
	return rules
}

func loadRules(raw []byte) ([]*rule, int, error) {
	var f ruleFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, 0, err
	}
	if f.Version < 1 {
		return nil, 0, fmt.Errorf("version must be >= 1")
	}
	seen := map[string]bool{}
	var out []*rule
	for _, s := range f.Rules {
		if s.ID == "" || len(s.ID) > 64 {
			return nil, 0, fmt.Errorf("rule id %q must be 1..64 characters", s.ID)
		}
		if s.Title == "" {
			s.Title = s.ID
		}
		if seen[s.ID] {
			return nil, 0, fmt.Errorf("duplicate rule id %q", s.ID)
		}
		seen[s.ID] = true
		switch s.Severity {
		case "high", "medium", "low":
		default:
			return nil, 0, fmt.Errorf("rule %s: bad severity %q", s.ID, s.Severity)
		}
		switch s.Boundary {
		case "", "token", "base64_end":
		default:
			return nil, 0, fmt.Errorf("rule %s: bad boundary %q", s.ID, s.Boundary)
		}
		switch s.Kind {
		case "", "pem_block", "file_name":
		default:
			return nil, 0, fmt.Errorf("rule %s: bad kind %q", s.ID, s.Kind)
		}
		switch s.Normalize {
		case "", "pem", "digits":
		default:
			return nil, 0, fmt.Errorf("rule %s: bad normalize %q", s.ID, s.Normalize)
		}
		re, err := regexp.Compile(s.Regex)
		if err != nil {
			return nil, 0, fmt.Errorf("rule %s: %w", s.ID, err)
		}
		if s.SecretGroup < 0 || s.SecretGroup > re.NumSubexp() {
			return nil, 0, fmt.Errorf("rule %s: secret_group %d out of range", s.ID, s.SecretGroup)
		}
		if s.NameGroup < 0 || s.NameGroup > re.NumSubexp() || (len(s.RejectNameSuffixes) > 0 && s.NameGroup == 0) {
			return nil, 0, fmt.Errorf("rule %s: name_group %d out of range or missing", s.ID, s.NameGroup)
		}
		if s.Validate != "" && validators[s.Validate] == nil {
			return nil, 0, fmt.Errorf("rule %s: bad validate %q", s.ID, s.Validate)
		}
		if s.ContextLines < 0 || s.ContextLines > maxContextLines {
			return nil, 0, fmt.Errorf("rule %s: context_lines must be 0..%d", s.ID, maxContextLines)
		}
		if len(out) == 64 {
			return nil, 0, fmt.Errorf("at most 64 rules")
		}
		r := &rule{ruleSpec: s, re: re, idx: len(out)}
		for _, k := range s.ContextKeywords {
			r.contextKw = append(r.contextKw, bytes.ToLower([]byte(k)))
		}
		r.ctxWords = newWordSet(r.contextKw)
		if s.PreviousLine != "" {
			if r.prevRe, err = regexp.Compile(s.PreviousLine); err != nil {
				return nil, 0, fmt.Errorf("rule %s previous_line: %w", s.ID, err)
			}
		}
		for _, k := range s.Keywords {
			r.keywords = append(r.keywords, bytes.ToLower([]byte(k)))
		}
		if s.RequiresInFile != "" {
			if r.requiresRe, err = regexp.Compile(s.RequiresInFile); err != nil {
				return nil, 0, fmt.Errorf("rule %s requires_in_file: %w", s.ID, err)
			}
			for _, k := range s.RequiresKeywords {
				r.reqKw = append(r.reqKw, bytes.ToLower([]byte(k)))
			}
		}
		out = append(out, r)
	}
	for _, r := range out {
		for _, id := range r.Supersedes {
			if !seen[id] {
				return nil, 0, fmt.Errorf("rule %s supersedes unknown rule %q", r.ID, id)
			}
		}
	}
	return out, f.Version, nil
}

// Rules lists the detection rules (id, description, severity) in rule-file order.
func Rules() []Rule {
	out := make([]Rule, 0, len(compiledRules))
	for _, r := range compiledRules {
		out = append(out, Rule{ID: r.ID, Title: r.Title, Description: r.Description, Severity: r.Severity})
	}
	return out
}

// hasKeyword reports whether the lower-cased line holds one of the keywords.
// A rule with no keywords always runs.
func hasKeyword(lower []byte, kws [][]byte) bool {
	if len(kws) == 0 {
		return true
	}
	for _, k := range kws {
		if bytes.Contains(lower, k) {
			return true
		}
	}
	return false
}

// keywordIndex finds, in one pass over a line, which rules have a keyword in it (the same answer
// as hasKeyword for each rule, as a bit per rule.idx). Keywords are looked up only at bytes that
// start one of them.
type keywordIndex struct {
	first [256][]keywordEntry
}

type keywordEntry struct {
	word  []byte
	rules uint64
}

func newKeywordIndex(rules []*rule) *keywordIndex {
	k := &keywordIndex{}
	for _, r := range rules {
		for _, w := range r.keywords {
			if len(w) == 0 {
				continue
			}
			list := k.first[w[0]]
			found := false
			for i := range list {
				if bytes.Equal(list[i].word, w) {
					list[i].rules |= 1 << r.idx
					found = true
				}
			}
			if !found {
				list = append(list, keywordEntry{word: w, rules: 1 << r.idx})
			}
			k.first[w[0]] = list
		}
	}
	return k
}

// rulesIn returns the bits of the rules with a keyword in the lower-cased line.
func (k *keywordIndex) rulesIn(lower []byte) uint64 {
	var mask uint64
	for i, c := range lower {
		for _, e := range k.first[c] {
			if mask&e.rules != e.rules && bytes.HasPrefix(lower[i:], e.word) {
				mask |= e.rules
			}
		}
	}
	return mask
}

var compiledKeywords = newKeywordIndex(compiledRules)
