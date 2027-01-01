package secrets

import (
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every secret-shaped test value is built at run time from pieces, so no secret-shaped
// literal is ever committed (GitHub push protection would reject it).

const (
	alnum     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper32   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	digits    = "0123456789"
	b64       = alnum + "+/"
	hexDigits = "0123456789abcdef"
)

// gen builds n pseudo-random characters from alphabet with a fixed seed. Values are not
// re-drawn when a filter would reject them: random values must pass the filters as they
// are (see TestFiltersKeepRandomValues).
type gen struct{ r *rand.Rand }

func newGen(seed uint64) *gen { return &gen{rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

func (g *gen) s(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[g.r.IntN(len(alphabet))]
	}
	return string(b)
}

// fakeSecrets holds one realistic value per rule.
type fakeSecrets struct {
	awsID, awsSecret, githubClassic, githubPAT, slack, stripe string
	openaiProj, openaiLegacy, anthropic                       string
	pemBody                                                   []string // 64-char lines
	genericValue                                              string
}

func newFakeSecrets(seed uint64) fakeSecrets {
	g := newGen(seed)
	f := fakeSecrets{
		awsID:         "AK" + "IA" + g.s(upper32, 16),
		awsSecret:     g.s(b64, 40),
		githubClassic: "gh" + "p_" + g.s(alnum, 36),
		githubPAT:     "github" + "_pat_" + g.s(alnum, 22) + "_" + g.s(alnum, 59),
		slack:         "xo" + "xb-" + g.s(digits, 12) + "-" + g.s(digits, 13) + "-" + g.s(alnum, 24),
		stripe:        "sk" + "_live_" + g.s(alnum, 24),
		openaiProj:    "sk-" + "proj-" + g.s(alnum+"_-", 20) + g.s(alnum, 60),
		openaiLegacy:  "sk-" + g.s(alnum, 20) + "T3Blb" + "kFJ" + g.s(alnum, 20),
		anthropic:     "sk-" + "ant-" + "api03-" + g.s(alnum+"_-", 40) + g.s(alnum, 53) + "AA",
		genericValue:  g.s(alnum+"!@%^&*", 28),
	}
	for i := 0; i < 12; i++ {
		f.pemBody = append(f.pemBody, g.s(b64, 64))
	}
	return f
}

// values lists every planted secret (and each PEM body line) for leak checks.
func (f fakeSecrets) values() []string {
	v := []string{f.awsID, f.awsSecret, f.githubClassic, f.githubPAT, f.slack, f.stripe,
		f.openaiProj, f.openaiLegacy, f.anthropic, f.genericValue}
	v = append(v, f.pemBody...)
	v = append(v, strings.Join(f.pemBody, ""))
	return v
}

func pemBegin(kind string) string {
	if kind != "" {
		kind += " "
	}
	return "-----BEGIN " + kind + "PRIV" + "ATE KEY-----"
}

func pemEndLine(kind string) string {
	if kind != "" {
		kind += " "
	}
	return "-----END " + kind + "PRIV" + "ATE KEY-----"
}

func (f fakeSecrets) pemFile(kind string) string {
	return pemBegin(kind) + "\n" + strings.Join(f.pemBody, "\n") + "\n" + pemEndLine(kind) + "\n"
}

func (f fakeSecrets) gcpJSON(withType bool) string {
	inline := pemBegin("") + `\n` + strings.Join(f.pemBody, `\n`) + `\n` + pemEndLine("") + `\n`
	typ := ""
	if withType {
		typ = `  "type": "service_account",` + "\n"
	}
	return "{\n" + typ +
		`  "project_id": "demo-project",` + "\n" +
		`  "private_key_id": "0",` + "\n" +
		`  "private_key": "` + inline + `",` + "\n" +
		`  "client_email": "svc@demo-project.iam.gserviceaccount.com"` + "\n}\n"
}

func writeFile(t testing.TB, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// relSlash is path relative to base with forward slashes, so expectations read the same on
// every OS.
func relSlash(base, path string) string {
	rel, _ := filepath.Rel(base, path)
	return filepath.ToSlash(rel)
}

var testKey = []byte("test-device-fingerprint-key-0001")

func scanDir(t testing.TB, opt Options, roots ...string) []Finding {
	t.Helper()
	if opt.FingerprintKey == nil {
		opt.FingerprintKey = testKey
	}
	f, err := Scan(context.Background(), roots, opt)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return f
}

func ruleIDs(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}

// docGen makes card numbers, Aadhaar numbers, PANs, passport numbers and passport MRZ lines
// with valid check digits from a fixed seed. None is a real card or document.
type docGen struct{ g *gen }

const upperLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

func newDocGen(seed uint64) docGen { return docGen{newGen(seed)} }

// luhn returns n digits starting with prefix whose last digit makes the Luhn check pass.
func (d docGen) luhn(prefix string, n int) string {
	body := prefix + d.g.s(digits, n-1-len(prefix))
	for c := byte('0'); c <= '9'; c++ {
		if v := body + string(c); luhnValid([]byte(v)) {
			return v
		}
	}
	panic("no Luhn digit")
}

// card is a Luhn-valid number that is not one of the published test cards.
func (d docGen) card(prefix string, n int) string {
	for {
		if v := d.luhn(prefix, n); !knownTestCards[v] {
			return v
		}
	}
}

func (d docGen) aadhaar() string {
	body := d.g.s("23456789", 1) + d.g.s(digits, 10)
	for c := byte('0'); c <= '9'; c++ {
		if v := body + string(c); verhoeffValid([]byte(v)) {
			return v
		}
	}
	panic("no Verhoeff digit")
}

func (d docGen) pan() string {
	return d.g.s(upperLetters, 3) + d.g.s("PCHFATBLJG", 1) + d.g.s(upperLetters, 1) + d.g.s(digits, 4) + d.g.s(upperLetters, 1)
}

func (d docGen) passport() string { return d.g.s(upperLetters, 1) + d.g.s(digits, 7) }

// mrzDigit is the ICAO 9303 check digit of a field.
func mrzDigit(field string) string {
	for c := byte('0'); c <= '9'; c++ {
		if mrzCheck([]byte(field), c) {
			return string(c)
		}
	}
	panic("no MRZ digit")
}

// mrz returns the two machine-readable lines of a made-up passport page (TD3, 44 each).
func (d docGen) mrz() (string, string) {
	pad := func(s string, n int) string { return s + strings.Repeat("<", n-len(s)) }
	l1 := pad("P<IND"+d.g.s(upperLetters, 6)+"<<"+d.g.s(upperLetters, 5), 44)
	doc := d.passport() + "<"
	dob := "9" + d.g.s(digits, 1) + "0" + d.g.s("123456789", 1) + "1" + d.g.s(digits, 1) // YYMMDD
	exp := "3" + d.g.s(digits, 1) + "0" + d.g.s("123456789", 1) + "2" + d.g.s(digits, 1)
	personal := strings.Repeat("<", 14)
	l2 := doc + mrzDigit(doc) + "IND" + dob + mrzDigit(dob) + "M" + exp + mrzDigit(exp) + personal + "<"
	composite := l2[0:10] + l2[13:20] + l2[21:43]
	return l1, l2 + mrzDigit(composite)
}

// spaced writes digits in groups: spaced("1234567890123456", 4, 4, 4, 4).
func spaced(v string, groups ...int) string {
	var parts []string
	for _, n := range groups {
		parts = append(parts, v[:n])
		v = v[n:]
	}
	return strings.Join(parts, " ")
}
