package secrets

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestDocumentSeverity: published test cards are low, project tests are low, and a file-name
// hint is found even in a file too large or too binary to read.
func TestDocumentSeverity(t *testing.T) {
	home := t.TempDir()
	d := newDocGen(21)
	test := "42" + "42" + strings.Repeat("4242", 3)
	files := map[string]string{
		"notes/cards.txt":                 "Credit card: " + spaced(d.card("51", 16), 4, 4, 4, 4) + "\n",
		"notes/stripe-test.txt":           "test card " + spaced(test, 4, 4, 4, 4) + "\n",
		"code/shop/tests/test_payment.py": "card = '" + d.card("4", 16) + "'\n",
		"Documents/ids/PAN card.png":      "\x00" + strings.Repeat("x", 2<<20),
	}
	for rel, body := range files {
		writeFile(t, filepath.Join(home, rel), body)
	}
	writeFile(t, filepath.Join(home, "code/shop/pyproject.toml"), "[project]\n")
	var got []string
	for _, f := range scanDir(t, Options{Home: home}, home) {
		rel, _ := filepath.Rel(home, f.Path)
		got = append(got, rel+" "+f.RuleID+" "+f.Severity)
	}
	sort.Strings(got)
	want := []string{
		"Documents/ids/PAN card.png sensitive-file-name low",
		"code/shop/tests/test_payment.py card-number low",
		"notes/cards.txt card-number high",
		"notes/stripe-test.txt card-number low",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestNoDocumentsWithoutContext: card-shaped and Aadhaar-shaped numbers that pass their check
// digits are not reported without a card or Aadhaar word nearby (order ids, phone numbers,
// timestamps and other long numbers in logs and code).
func TestNoDocumentsWithoutContext(t *testing.T) {
	d := newDocGen(33)
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		b.WriteString("order id " + d.card("4", 16) + " ref " + d.aadhaar() + " at " + d.g.s(digits, 13) + "\n")
		if i%2000 == 1999 {
			b.WriteString("\n\n\n") // keep any context window from spanning chunks
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "orders.log"), b.String())
	if got := scanDir(t, Options{}, dir); len(got) != 0 {
		t.Errorf("got %d findings in order logs, want 0", len(got))
	}
}

func TestCardChecks(t *testing.T) {
	for v, want := range map[string]bool{
		"4111 1111 1111 1111": true, "4111-1111-1111-1111": true, "4111111111111111": true,
		"4111 1111 1111 1112": false, "4111-1111 1111 1111": false, "41111 111 1111 1111": false,
		"3782 822463 10005": true, "1234 5678 9012 3456": false,
	} {
		if got := validCard([]byte(v)); got != want {
			t.Errorf("validCard(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{"A1234567": true, "Z7777777": true, "I2512343": false, "O2345998": false} {
		if got := looksLikeExampleID([]byte(v)); got != want {
			t.Errorf("looksLikeExampleID(%q) = %v, want %v", v, got, want)
		}
	}
	// Verhoeff: a published example number with its check digit.
	if !verhoeffValid([]byte("2363")) || verhoeffValid([]byte("2364")) {
		t.Error("verhoeffValid fails the published example 236 / 3")
	}
}
