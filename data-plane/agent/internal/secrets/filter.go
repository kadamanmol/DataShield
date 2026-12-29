package secrets

import (
	"bytes"
	"math"
	"regexp"
)

// Placeholder filtering. A value is skipped (not reported) when it looks like a
// documentation example or template rather than a real secret. See README.md.

// placeholderWords are matched case-insensitively in values up to longValue bytes.
var placeholderWords = [][]byte{
	[]byte("xxxx"),
	[]byte("example"),
	[]byte("your"),
	[]byte("placeholder"),
	[]byte("changeme"),
	[]byte("change_me"),
	[]byte("redacted"),
	[]byte("..."),
	[]byte("<"),
	[]byte(">"),
	[]byte("${"),
	[]byte("{{"),
	[]byte("12345678"),
	[]byte("abcdefgh"),
}

// longValue: above this length (PEM key bodies) the word check is case-sensitive,
// so a random base64 body does not hit a short word by chance.
const longValue = 256

// minPEMBody is the shortest key body (base64 characters) reported as a private key.
const minPEMBody = 64

// sameCharRun: this many identical characters in a row marks a placeholder.
const sameCharRun = 6

func isPlaceholder(v []byte) bool {
	if len(v) <= longValue {
		lower := bytes.ToLower(v)
		for _, w := range placeholderWords {
			if bytes.Contains(lower, w) {
				return true
			}
		}
	} else {
		for _, w := range placeholderWords {
			if bytes.Contains(v, w) || bytes.Contains(v, bytes.ToUpper(w)) {
				return true
			}
		}
	}
	return hasRun(v, sameCharRun)
}

func hasRun(v []byte, n int) bool {
	run := 1
	for i := 1; i < len(v); i++ {
		if v[i] == v[i-1] {
			run++
			if run >= n {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

var (
	// a.b.c style references such as process.env.API_TOKEN or settings.secret_key
	dottedRef = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)
	// CONSTANT_NAME references
	constName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// snake_case words with no digits, e.g. a function or setting name
	snakeWords = regexp.MustCompile(`^[a-z]+(?:_[a-z]+)+$`)
)

// looksLikeReference reports values that name something instead of holding a secret:
// variable references, code, file paths and URLs.
func looksLikeReference(v []byte) bool {
	switch {
	case bytes.HasPrefix(v, []byte("$")), bytes.HasPrefix(v, []byte("%")),
		bytes.HasPrefix(v, []byte("/")), bytes.HasPrefix(v, []byte("./")),
		bytes.HasPrefix(v, []byte("../")), bytes.HasPrefix(v, []byte("~")):
		return true
	}
	lower := bytes.ToLower(v)
	if bytes.HasPrefix(lower, []byte("http://")) || bytes.HasPrefix(lower, []byte("https://")) ||
		bytes.Contains(lower, []byte("getenv")) || bytes.Contains(lower, []byte("environ")) ||
		bytes.ContainsAny(v, "()[]") {
		return true
	}
	return dottedRef.Match(v) || constName.Match(v) || snakeWords.Match(v)
}

// shannonEntropy returns the Shannon entropy of v in bits per byte.
func shannonEntropy(v []byte) float64 {
	if len(v) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range v {
		counts[b]++
	}
	n := float64(len(v))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func isTokenChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

func isBase64Char(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '/' || b == '+' || b == '='
}

// boundaryOK checks the characters around line[s:e] for the rule's boundary mode.
func boundaryOK(mode string, line []byte, s, e int) bool {
	switch mode {
	case "token":
		if s > 0 && isTokenChar(line[s-1]) {
			return false
		}
		if e < len(line) && isTokenChar(line[e]) {
			return false
		}
	case "base64_end":
		if e < len(line) && isBase64Char(line[e]) {
			return false
		}
	}
	return true
}

var pemMarker = regexp.MustCompile(`-----(?:BEGIN|END)[A-Z0-9 ]*-----`)

// normalizePEM returns the key body: markers, whitespace, quotes and \n / \r escapes removed.
func normalizePEM(v []byte) []byte {
	v = pemMarker.ReplaceAll(v, nil)
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\\' && i+1 < len(v) && (v[i+1] == 'n' || v[i+1] == 'r') {
			i++
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r', '"', '\'', ',':
			continue
		}
		out = append(out, c)
	}
	return out
}

// isPEMBodyLine reports whether a line can be part of a PEM block body:
// base64, a "Name: value" header, or blank.
func isPEMBodyLine(line []byte) bool {
	t := bytes.TrimSpace(line)
	if len(t) == 0 {
		return true
	}
	if i := bytes.IndexByte(t, ':'); i > 0 && bytes.IndexByte(t[:i], ' ') < 0 {
		return true // header such as Proc-Type: 4,ENCRYPTED or Version: x
	}
	for _, c := range t {
		if !isBase64Char(c) {
			return false
		}
	}
	return true
}

// wipe overwrites a buffer that held secret material.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
