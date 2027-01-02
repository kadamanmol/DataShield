package secrets

import (
	"strings"
	"testing"
)

// TestMaskLineHidesShortSpacedSecret covers the fix for a short or spaced secret leaking on a
// context line. The generic heuristics miss a spaced card number (no 16+ char run, no key=value),
// but the secret rules match it, so maskLine now masks it.
func TestMaskLineHidesShortSpacedSecret(t *testing.T) {
	card := "4111 1111 1111 1111"
	line := []byte("Card on file: " + card)
	got := maskLine(line)
	if strings.Contains(got, card) {
		t.Fatalf("maskLine still shows the spaced card: %q", got)
	}
	if !strings.HasPrefix(got, "Card on file: ") {
		t.Fatalf("maskLine mangled the label: %q", got)
	}
	// Plain prose is left alone.
	if got := maskLine([]byte("please bring the usual paperwork")); got != "please bring the usual paperwork" {
		t.Fatalf("plain text changed: %q", got)
	}
}

// TestReviewContextMasksSpacedCards scans a file whose broad-rule finding has spaced card numbers
// on the context lines before and after it, and checks the card digits never reach the review
// input.
func TestReviewContextMasksSpacedCards(t *testing.T) {
	secret := "Q8jV2LmN4rT6wY0zB3cE5gH7" // 24 mixed chars: a broad generic-secret-assignment hit
	beforeCard := "4111 1111 1111 1111"
	afterCard := "5500 0000 0000 0004"
	lines := []string{
		"Card on file: " + beforeCard, // before-context line
		"api_token: " + secret,        // the broad-rule finding that gets a review context
		"mastercard " + afterCard,     // after-context line
	}
	m := newFileMatcher(textKey, compiledRules)
	m.capture = true
	for i, l := range lines {
		m.processLine(i+1, []byte(l))
	}
	found := m.finish()

	var rc *reviewContext
	for _, f := range found {
		if f.rule.ID == "generic-secret-assignment" && f.review != nil {
			rc = f.review
			break
		}
	}
	if rc == nil {
		t.Fatalf("no broad-rule finding with a review context among %d findings", len(found))
	}
	joined := strings.Join(rc.lines(), "\n")
	for _, v := range []string{beforeCard, afterCard, secret} {
		if strings.Contains(joined, v) {
			t.Fatalf("review context leaks %q:\n%s", v, joined)
		}
	}
	if len(rc.before) == 0 || len(rc.after) == 0 {
		t.Fatalf("expected before and after context lines, got before=%v after=%v", rc.before, rc.after)
	}
}
