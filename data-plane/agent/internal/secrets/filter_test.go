package secrets

import (
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
)

// randomShapes draws values in the shapes real keys have (vendor prefix + random body),
// with no re-drawing, so a filter that rejects random values by chance shows up here.
var randomShapes = []struct {
	name    string
	rule    string // rule whose value filters are applied
	make    func(r *rand.Rand) string
	generic bool // also apply the reference filter (generic rule only)
}{
	{"aws key id (A-Z0-9)", "aws-access-key-id", func(r *rand.Rand) string { return "AK" + "IA" + rs(r, upperDigits, 16) }, false},
	{"aws secret key", "aws-secret-access-key", func(r *rand.Rand) string { return rs(r, b64, 40) }, false},
	{"github classic", "github-token", func(r *rand.Rand) string { return "gh" + "p_" + rs(r, alnum, 36) }, false},
	{"slack user token", "slack-token", func(r *rand.Rand) string {
		return "xo" + "xp-" + rs(r, digits, 11) + "-" + rs(r, digits, 12) + "-" + rs(r, digits, 12) + "-" + rs(r, hexChars, 32)
	}, false},
	{"stripe live", "stripe-secret-key", func(r *rand.Rand) string { return "sk" + "_live_" + rs(r, alnum, 34) }, false},
	{"openai project", "openai-api-key", func(r *rand.Rand) string {
		return "sk-" + "proj-" + rs(r, alnum+"-_", 74) + "T3Blb" + "kFJ" + rs(r, alnum+"-_", 74)
	}, false},
	{"anthropic", "anthropic-api-key", func(r *rand.Rand) string { return "sk-" + "ant-" + "api03-" + rs(r, alnum+"-_", 93) + "AA" }, false},
	{"generic alnum password", "generic-secret-assignment", func(r *rand.Rand) string { return rs(r, alnum, 16+r.IntN(24)) }, true},
	{"generic upper+digits key", "generic-secret-assignment", func(r *rand.Rand) string { return rs(r, upperDigits, 20+r.IntN(20)) }, true},
	{"generic hex token", "generic-secret-assignment", func(r *rand.Rand) string { return rs(r, hexChars, 32) }, true},
	{"generic symbols password", "generic-secret-assignment", func(r *rand.Rand) string { return rs(r, alnum+"!@%^&*<>.", 20+r.IntN(20)) }, true},
	{"generic JWT-like", "generic-secret-assignment", func(r *rand.Rand) string {
		return "ey" + rs(r, alnum, 34) + "." + "ey" + rs(r, alnum, 60) + "." + rs(r, alnum, 43)
	}, true},
	{"pem body", "private-key", func(r *rand.Rand) string { return rs(r, b64, 1600) }, false},
}

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	hexChars    = "0123456789abcdef"
)

func rs(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// dropped reports whether the scanner's value filters would drop v for the rule.
func dropped(v string, generic bool) bool {
	b := []byte(v)
	return isPlaceholder(b) || (generic && looksLikeReference(b))
}

// TestFiltersKeepRandomValues checks that the placeholder and reference filters never
// drop random values in real key shapes. DATASHIELD_FILTER_DRAWS sets the draws per
// shape (default 20000) for a longer measurement.
func TestFiltersKeepRandomValues(t *testing.T) {
	n := 20000
	if s := os.Getenv("DATASHIELD_FILTER_DRAWS"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 {
			n = v
		}
	}
	if testing.Short() {
		n = 2000
	}
	for i, sh := range randomShapes {
		r := rand.New(rand.NewPCG(uint64(i)+1, 0x5eed))
		hits := 0
		for j := 0; j < n; j++ {
			if dropped(sh.make(r), sh.generic) {
				hits++
			}
		}
		t.Logf("%-26s dropped %d of %d", sh.name, hits, n)
		// At most 1 in 50,000. Key alphabets never hold ".", so key shapes must have no
		// drops at all; a random password whose alphabet has "." holds the documentation
		// truncation marker "..." (at an end, or with no other symbol) about once in
		// 70,000 draws, which is accepted.
		if hits*50000 > n {
			t.Errorf("%s: filters dropped %d of %d random values", sh.name, hits, n)
		}
	}
}

// TestPlaceholderShapes lists values that are placeholders or references (dropped) and
// look-alikes that are real-looking values (kept).
func TestPlaceholderShapes(t *testing.T) {
	g := newGen(77)
	drop := []string{
		"YOUR_API_KEY",
		"your_api_key_goes_here",
		"<your-anthropic-api-key>",
		"xo" + "xb-your-bot-token-here",
		"YourApiKeyHere123",
		"YOURAPIKEYHERE",
		"${GITHUB_TOKEN}",
		"{{ secrets.token }}",
		"sk-" + "ant-api03-...",
		"sk-" + "proj-abc...wxyz",
		"MIIEvQ" + g.s(b64, 46) + "..." + g.s(b64, 32), // PEM body with elided lines
		"AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
		"example-token-0001",
		"changeme",
		"Change_Me_Please_2024",
		"REDACTED",
		"placeholder-value-here",
		"sk" + "_live_" + strings.Repeat("X", 24),
		"sk" + "_live_" + strings.Repeat("0", 24),
		strings.Repeat("x", 40),
		"xxxx-xxxx-xxxx-xxxx",
		"XXXX" + g.s(alnum, 4) + "XXXXXXXXXXXX",
		"1234567890abcdef1234",
		"abcdefghijklmnopqrstuvwx",
	}
	for _, v := range drop {
		if !isPlaceholder([]byte(v)) {
			t.Errorf("not dropped as placeholder: %q", v)
		}
	}
	keep := []string{
		// placeholder words inside random text, not as words of their own
		"aB3x" + "your" + "Q9zT" + g.s(alnum, 20),
		"Kq7" + "xxxx" + "Zp2" + g.s(alnum, 20),
		"AK" + "IA" + "Q7" + "YOUR" + "Z3" + "MK2PQ7RT",
		"9fG" + "12345678" + "Lp" + g.s(alnum, 12),
		"Wn4" + "abcdefgh" + "T7" + g.s(alnum, 12),
		"pw" + "<" + g.s(alnum, 18),
		g.s(alnum, 10) + "000000" + g.s(alnum, 10), // six of a kind inside a long random value
	}
	for _, v := range keep {
		if isPlaceholder([]byte(v)) {
			t.Errorf("random-looking value dropped as placeholder: len %d", len(v))
		}
	}
}

func TestReferenceShapes(t *testing.T) {
	g := newGen(78)
	refs := []string{
		"process.env.GITHUB_TOKEN_VALUE",
		"settings.secret_key",
		"os.environ.get",
		"GITHUB_TOKEN_FROM_ENV",
		"read_secret_from_vault",
		"$DB_PASSWORD",
		"https://auth.example.org/oauth/token",
		"./secrets/token.txt",
		"getenv(SECRET)",
	}
	for _, v := range refs {
		if !looksLikeReference([]byte(v)) {
			t.Errorf("not treated as a reference: %q", v)
		}
	}
	notRefs := []string{
		g.s(upperDigits, 24), // random upper-case key, not a CONSTANT_NAME
		"ey" + g.s(alnum, 34) + "." + "ey" + g.s(alnum, 60) + "." + g.s(alnum, 43), // JWT-like
	}
	for _, v := range notRefs {
		if looksLikeReference([]byte(v)) {
			t.Errorf("random-looking value treated as a reference: len %d", len(v))
		}
	}
}
