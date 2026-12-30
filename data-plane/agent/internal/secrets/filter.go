package secrets

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

// Placeholder filtering. A value is skipped (not reported) when its shape is that of a
// documentation example or template rather than a real secret. See README.md.
//
// The checks look at the shape of the whole value, not at any substring: real keys are
// random, and a short word such as "your" or "xxxx" turns up inside random text now and
// then (about 1 in 4,000 keys of 150 characters). So a short word counts only when it
// stands as a word of its own, and runs of identical or consecutive characters count
// only when they are long or make up most of the value. TestFiltersKeepRandomValues
// checks that random values in every rule's shape are kept.

// strongWords are long enough (7+ letters) that random text never holds them by chance
// (below 1e-9 per value), so they count anywhere in the value, in any case. The AWS
// documentation keys end in EXAMPLE and EXAMPLEKEY.
var strongWords = [][]byte{
	[]byte("example"),
	[]byte("placeholder"),
	[]byte("changeme"),
	[]byte("change_me"),
	[]byte("redacted"),
}

// shortWords count only as a word of their own: a segment between non-alphanumeric
// characters, a camelCase part ("YourApiKey"), or the start of a one-case segment
// ("YOURAPIKEY", "your_key").
var shortWords = [][]byte{
	[]byte("your"),
	[]byte("xxxx"),
}

// templateMarkers are template or substitution syntax; key alphabets never hold them.
var templateMarkers = [][]byte{
	[]byte("${"),
	[]byte("{{"),
}

// longValue: above this length (PEM key bodies) only the strong words (in lower or upper
// case), template markers and repetitive shapes count, so a random base64 body of a few
// thousand characters is never dropped by chance.
const longValue = 256

// minPEMBody is the shortest key body (base64 characters) reported as a private key.
const minPEMBody = 64

// sameCharRun: this many identical characters in a row mark a placeholder ("XXXXXXXX").
// Digits need sameDigitRun: random digit groups (Slack ids) hold 8 identical digits
// about once in 400,000 tokens, 6 about once in 3,000.
const (
	sameCharRun  = 8
	sameDigitRun = 12
)

// trivialRun: runs of identical or consecutive characters ("aaaa", "1234", "abcd") at
// least this long count toward the trivial share of a value.
const trivialRun = 4

func isPlaceholder(v []byte) bool {
	if len(v) <= longValue {
		lower := bytes.ToLower(v)
		for _, w := range strongWords {
			if bytes.Contains(lower, w) {
				return true
			}
		}
		if hasShortWord(v) || hasAnglePlaceholder(v) {
			return true
		}
	} else {
		for _, w := range strongWords {
			if bytes.Contains(v, w) || bytes.Contains(v, bytes.ToUpper(w)) {
				return true
			}
		}
	}
	for _, m := range templateMarkers {
		if bytes.Contains(v, m) {
			return true
		}
	}
	return isTruncated(v) || hasRun(v) || mostlyTrivial(v)
}

func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func isLower(b byte) bool { return b >= 'a' && b <= 'z' }
func isUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

// hasShortWord reports whether a short placeholder word stands as a word of its own.
func hasShortWord(v []byte) bool {
	for i := 0; i < len(v); {
		if !isAlnum(v[i]) {
			i++
			continue
		}
		j := i
		for j < len(v) && isAlnum(v[j]) {
			j++
		}
		if segmentHasShortWord(v[i:j]) {
			return true
		}
		i = j
	}
	return false
}

// segmentHasShortWord checks one alphanumeric segment: whole camelCase parts, or the
// start of a segment written in one case.
func segmentHasShortWord(seg []byte) bool {
	hasLower, hasUpper := false, false
	for _, c := range seg {
		hasLower = hasLower || isLower(c)
		hasUpper = hasUpper || isUpper(c)
	}
	if !(hasLower && hasUpper) {
		for _, w := range shortWords {
			if len(seg) >= len(w) && bytes.EqualFold(seg[:len(w)], w) {
				return true
			}
		}
		return false
	}
	// Mixed case: only a camelCase segment (at most a third of its letters upper case;
	// random text has about 40%) is split into words, before an upper-case letter that
	// follows a lower-case one.
	upper, letters := 0, 0
	for _, c := range seg {
		if isUpper(c) {
			upper++
		}
		if isUpper(c) || isLower(c) {
			letters++
		}
	}
	if 3*upper > letters {
		return false
	}
	start := 0
	for k := 1; k <= len(seg); k++ {
		if k == len(seg) || isLower(seg[k-1]) && isUpper(seg[k]) {
			part := seg[start:k]
			for _, w := range shortWords {
				if bytes.EqualFold(part, w) {
					return true
				}
			}
			start = k
		}
	}
	return false
}

// isTruncated reports a value shortened in documentation: it starts or ends with "..."
// ("sk-ant-api03-...", "eyJhbGciOi..."), or has "..." between key characters
// ("sk-proj-abc...xyz", a PEM body with "..." for the middle lines). Key alphabets never
// hold ".", so a key is never dropped by chance; a password with symbols that has "..."
// inside is kept.
func isTruncated(v []byte) bool {
	dots := []byte("...")
	if bytes.HasPrefix(v, dots) || bytes.HasSuffix(v, dots) {
		return true
	}
	if !bytes.Contains(v, dots) {
		return false
	}
	for _, c := range v {
		if !isAlnum(c) && !bytes.ContainsRune([]byte("_-+/=."), rune(c)) {
			return false
		}
	}
	return true
}

// hasAnglePlaceholder reports "<your-api-key>"-style values: a one-case word in angle
// brackets that makes up at least half of the value.
func hasAnglePlaceholder(v []byte) bool {
	for i := 0; i < len(v); i++ {
		if v[i] != '<' {
			continue
		}
		j := bytes.IndexByte(v[i+1:], '>')
		if j < 3 {
			continue
		}
		inner := v[i+1 : i+1+j]
		hasLower, hasUpper, ok := false, false, true
		for _, c := range inner {
			switch {
			case isLower(c):
				hasLower = true
			case isUpper(c):
				hasUpper = true
			case c >= '0' && c <= '9', c == '_', c == '-', c == ' ', c == '.':
			default:
				ok = false
			}
		}
		if ok && !(hasLower && hasUpper) && (hasLower || hasUpper) && 2*(j+2) >= len(v) {
			return true
		}
	}
	return false
}

// hasRun reports sameCharRun identical characters in a row (sameDigitRun for digits).
func hasRun(v []byte) bool {
	run := 1
	for i := 1; i < len(v); i++ {
		if v[i] == v[i-1] {
			run++
			if run >= sameDigitRun || run >= sameCharRun && (v[i] < '0' || v[i] > '9') {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

// mostlyTrivial reports values where at least half of the characters sit in runs of
// trivialRun or more identical or consecutive characters ("xxxx-xxxx-xxxx",
// "1234567890abcdef", "abcdefghijkl"). Random values have almost no such runs.
func mostlyTrivial(v []byte) bool {
	if len(v) == 0 {
		return false
	}
	trivial := 0
	countRuns := func(step func(a, b byte) bool) int {
		n, run := 0, 1
		for i := 1; i <= len(v); i++ {
			if i < len(v) && step(v[i-1], v[i]) {
				run++
				continue
			}
			if run >= trivialRun {
				n += run
			}
			run = 1
		}
		return n
	}
	trivial += countRuns(func(a, b byte) bool { return a == b })
	trivial += countRuns(func(a, b byte) bool {
		return isAlnum(a) && isAlnum(b) && (b == a+1 || isLower(a) && b == a+1-32 || isUpper(a) && b == a+1+32)
	})
	return 2*trivial >= len(v)
}

var (
	// a.b.c style references such as process.env.API_TOKEN or settings.secret_key
	dottedRef = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)
	// CONSTANT_NAME references (with an underscore: a random upper-case key is not one)
	constName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	// snake_case words with no digits, e.g. a function or setting name
	snakeWords = regexp.MustCompile(`^[a-z]+(?:_[a-z]+)+$`)
	// $VAR, ${VAR...}, $(command), %VAR%
	shellRef = regexp.MustCompile(`^(?:\$\{[^}]+\}|\$\([^)]+\)|\$[A-Za-z_][A-Za-z0-9_]*$|%[A-Za-z_][A-Za-z0-9_]*%(?:$|[\\/]))`)
	// file paths: /dir/..., ./x, ../x, ~/x; the first folder name is a plain lower-case word
	pathRef = regexp.MustCompile(`^(?:~|\.\.?)?/[a-z0-9._-]{2,}(?:/|$)`)
)

// randomLooking reports a name part that is long and mixes upper case, lower case and
// digits: a key or a token segment, not an identifier.
func randomLooking(part []byte) bool {
	if len(part) < 16 {
		return false
	}
	var lower, upper, digit bool
	for _, c := range part {
		switch {
		case isLower(c):
			lower = true
		case isUpper(c):
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return lower && upper && digit
}

var (
	snakeOrLower = regexp.MustCompile(`^[a-z_$][a-z0-9_]*$`)
	upperConst   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	pascalCase   = regexp.MustCompile(`^[A-Z][a-z]+(?:[A-Z][a-z]+)*[0-9]*$`)
	camelCase    = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[A-Z][a-z]+[0-9]*)*$`)
)

// identifierLike reports a part of a dotted name that reads like code (process, env,
// GITHUB_TOKEN, apiKey, Settings) rather than random characters.
func identifierLike(part []byte) bool {
	if snakeOrLower.Match(part) || upperConst.Match(part) || pascalCase.Match(part) {
		return true
	}
	if !camelCase.Match(part) {
		return false
	}
	upper, digit := 0, 0
	for _, c := range part {
		if isUpper(c) {
			upper++
		} else if c >= '0' && c <= '9' {
			digit++
		}
	}
	return 4*upper <= len(part) && digit <= 2
}

// looksLikeReference reports values that name something instead of holding a secret:
// variable references, code, file paths and URLs. Like the placeholder checks it looks
// at the shape of the whole value, so random keys (upper-case keys, JWTs, base64 that
// starts with "/") are not taken for references.
func looksLikeReference(v []byte) bool {
	if shellRef.Match(v) || pathRef.Match(v) {
		for _, part := range bytes.FieldsFunc(v, func(r rune) bool { return r < 128 && !isAlnum(byte(r)) && r != '_' }) {
			if randomLooking(part) {
				return false
			}
		}
		return true
	}
	lower := bytes.ToLower(v)
	if bytes.HasPrefix(lower, []byte("http://")) || bytes.HasPrefix(lower, []byte("https://")) ||
		bytes.Contains(lower, []byte("getenv")) || bytes.Contains(lower, []byte("environ")) ||
		bytes.ContainsAny(v, "()[]") {
		return true
	}
	if dottedRef.Match(v) {
		for _, part := range bytes.Split(v, []byte(".")) {
			if !identifierLike(part) {
				return false // a JWT or another dotted token
			}
		}
		return true
	}
	return constName.Match(v) || snakeWords.Match(v)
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

// Checks of the broad rule (reject_code_values). Each one comes from false alarms seen in
// public code (README.md, "Broad rule"): a value that a check drops is code, a name or text,
// not a secret. Random values pass every check (TestFiltersKeepRandomValues).

var (
	// a code name: snake_case with an underscore, or camelCase / PascalCase (checked below)
	snakeName   = regexp.MustCompile(`^[a-z]+[0-9]{0,2}(?:_[a-z]+[0-9]{0,2})+$`)
	camelName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	camelFirst  = regexp.MustCompile(`^[a-z]{2,}[0-9]{0,2}$`)
	camelWord   = regexp.MustCompile(`^[A-Z][a-z]{2,}[0-9]{0,2}$`)
	camelDigits = regexp.MustCompile(`^[A-Z][0-9]{1,2}$`)
	// one word of a value made of plain words: lower case, Title case or a short upper-case
	// word, with at most two digits after it; or a group of at most four digits
	plainWord = regexp.MustCompile(`^(?:(?:[a-z]{1,20}|[A-Z][a-z]{1,19}|[A-Z]{1,8})[0-9]{0,2}|[0-9]{1,4}|[a-z]{1,3}[0-9][a-z]{1,3})$`)
	// printf-style placeholders: %s, %d, %v, %x
	formatVerb = regexp.MustCompile(`%[sd]`)
	upperOnly  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	lowerWord  = regexp.MustCompile(`^[a-z]{1,20}[0-9]{0,2}$`)
)

// rejectCodeValue reports a value of the broad rule that is not a secret: an unquoted value in a
// source file, a code name, a value made only of words, or text with non-ASCII letters.
func rejectCodeValue(v []byte, codeFile, quoted bool) bool {
	if codeFile && !quoted {
		return true // a variable or an expression; a hard-coded secret is a string literal
	}
	for _, c := range v {
		if c >= 0x80 {
			return true // translated interface text
		}
	}
	return looksLikeCodeName(v) || madeOfWords(v) || relativePath(v)
}

// relativePath reports src/app/redesign/tokens: lower-case words with a vowel, joined by /
// (and - _ . inside the folder names).
func relativePath(v []byte) bool {
	if bytes.IndexByte(v, '/') < 0 {
		return false
	}
	parts := bytes.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("/-_.", r) })
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if !lowerWord.Match(p) || !hasVowel(p) {
			return false
		}
	}
	return true
}

// looksLikeCodeName reports identifiers, optional chains, JSX expressions and format strings:
// startingRouteToken, _compressor_max_tokens, config.remote?.token, {setApiKeyDraft},
// V1LocalObjectReference, HERMES%dEND.
func looksLikeCodeName(v []byte) bool {
	t := bytes.TrimRight(v, ",;)}]")
	if len(t) == 0 {
		return true
	}
	// {name}, <Name>, _private_name, a.b?.c and NAME%dEND: code once the punctuation goes.
	if formatVerb.Match(t) {
		rest := formatVerb.ReplaceAll(t, nil)
		if upperOnly.Match(rest) || snakeName.Match(rest) {
			return true
		}
	}
	if t[0] == '{' || t[0] == '<' || t[0] == '_' || bytes.Contains(t, []byte("?.")) {
		if codeParts(bytes.TrimLeft(t, "{<_")) {
			return true
		}
	}
	if snakeName.Match(t) && readsLikeWords(t, 25) {
		return true
	}
	return camelOrPascal(t)
}

// codeParts reports a value whose parts between . and ? all read like names in code.
func codeParts(v []byte) bool {
	parts := bytes.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '?' })
	if len(parts) == 0 {
		return true
	}
	for _, p := range parts {
		if randomLooking(p) || !(lowerWord.Match(p) || snakeName.Match(p) || camelOrPascal(p) || upperOnly.Match(p)) {
			return false
		}
	}
	return true
}

// camelOrPascal reports startingRouteToken, AccountTokenService or V1LocalObjectReference:
// letters and digits only, split before each upper-case letter into words that all read like
// words (an upper-case letter followed by two or more lower-case ones, an optional lower-case
// first word, a letter with one or two digits), at least two words of 4.5 letters on average,
// with a vowel in each word of four letters or more. Random keys almost
// always hold two upper-case letters in a row or an upper-case letter with fewer than two
// lower-case letters after it, so they fail.
// camelShort are two-letter words that camelCase names use.
var camelShort = map[string]bool{"In": true, "On": true, "Of": true, "To": true, "By": true, "At": true, "Is": true, "Or": true, "As": true, "Id": true, "Up": true}

// hasVowel: a word of four or more letters in a name has a vowel; random letter runs often
// don't. Shorter words (Xml, Rpc, Ssh) are let through.
func hasVowel(w []byte) bool {
	letters := 0
	for _, c := range w {
		if isUpper(c) || isLower(c) {
			letters++
			if bytes.IndexByte([]byte("aeiouAEIOU"), c) >= 0 {
				return true
			}
		}
	}
	return letters < 4
}

// readsLikeWords: at least minVowelPct percent of the letters are vowels (a e i o u; English
// names have about 40%, random letters about 20%) and no five consonants stand in a row.
func readsLikeWords(t []byte, minVowelPct int) bool {
	letters, vowels, run := 0, 0, 0
	for _, c := range t {
		if !isUpper(c) && !isLower(c) {
			run = 0
			continue
		}
		letters++
		if bytes.IndexByte([]byte("aeiouAEIOU"), c) >= 0 {
			vowels++
			run = 0
			continue
		}
		if run++; run >= 5 {
			return false
		}
	}
	return letters > 0 && 100*vowels >= minVowelPct*letters
}

func camelOrPascal(t []byte) bool {
	if !camelName.Match(t) {
		return false
	}
	words, letters, start := 0, 0, 0
	for k := 1; k <= len(t); k++ {
		if k < len(t) && !isUpper(t[k]) {
			continue
		}
		part := t[start:k]
		first, last := start == 0, k == len(t)
		start = k
		if !last && !camelDigits.Match(part) && bytes.ContainsAny(part, "0123456789") {
			return false // digits end a name (tokenV2, Base64), not a word inside it
		}
		ok := camelWord.Match(part) || camelDigits.Match(part) || camelShort[string(part)] ||
			(first && camelFirst.Match(part))
		if !ok || !hasVowel(part) {
			return false
		}
		words++
		for _, c := range part {
			if isUpper(c) || isLower(c) {
				letters++
			}
		}
	}
	// Words in names average five or more letters; random runs split this way average about
	// three, so ask for at least 4.5. Names also read like words: about 40% vowels and no long
	// runs of consonants, where random letters have about 20% vowels.
	return words >= 2 && 2*letters >= 9*words && readsLikeWords(t, 30)
}

// madeOfWords reports two or more plain words joined by - _ . : or @, such as
// moa-virtual-provider, x-raft-bridge-token or gateway-connection-tokens.json.
func madeOfWords(v []byte) bool {
	parts := bytes.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("-_.:@", r) })
	if len(parts) < 2 {
		return false
	}
	letters := 0
	for _, p := range parts {
		if !plainWord.Match(p) || !hasVowel(p) {
			return false
		}
		for _, c := range p {
			if isUpper(c) || isLower(c) {
				letters++
			}
		}
	}
	// Words average 3.5 letters or more (x-raft-bridge-token: 3.75); random runs split on
	// - and _ are shorter.
	return 2*letters >= 7*len(parts) && readsLikeWords(v, 25)
}
