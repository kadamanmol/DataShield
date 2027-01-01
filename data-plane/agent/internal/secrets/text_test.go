package secrets

import (
	"strings"
	"testing"
)

func TestScanTextOffsets(t *testing.T) {
	f := newFakeSecrets(41)
	text := "first line\ntoken " + f.githubClassic + " and " + f.awsID + "\n" +
		"export SERVICE_PASSWORD=" + f.genericValue + "\n" + f.pemFile("RSA") + "tail"
	got := ScanText([]byte(text))
	want := map[string]string{
		"github-token":              f.githubClassic,
		"aws-access-key-id":         f.awsID,
		"generic-secret-assignment": f.genericValue,
		"private-key":               pemBegin("RSA") + "\n" + strings.Join(f.pemBody, "\n") + "\n" + pemEndLine("RSA"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %d matches %+v, want %d", len(got), got, len(want))
	}
	for i, m := range got {
		if i > 0 && got[i-1].Start > m.Start {
			t.Fatalf("not sorted: %+v", got)
		}
		if w, ok := want[m.RuleID]; !ok || text[m.Start:m.End] != w {
			t.Errorf("%s: span %q, want %q", m.RuleID, text[m.Start:m.End], w)
		}
		if m.Severity == "" {
			t.Errorf("%s: no severity", m.RuleID)
		}
	}
}

func TestScanTextInlinePEMAndFileConditions(t *testing.T) {
	f := newFakeSecrets(42)
	with := ScanText([]byte(f.gcpJSON(true)))
	if len(with) != 1 || with[0].RuleID != "gcp-service-account-key" {
		t.Fatalf("service account JSON: %+v", with)
	}
	text := f.gcpJSON(true)
	if s := text[with[0].Start:with[0].End]; !strings.HasPrefix(s, pemBegin("")) || !strings.Contains(s, pemEndLine("")) {
		t.Errorf("inline block span %q", s)
	}
	without := ScanText([]byte(f.gcpJSON(false)))
	if len(without) != 1 || without[0].RuleID != "private-key" {
		t.Fatalf("plain JSON key: %+v", without)
	}
}

func TestScanTextUnterminatedPEMEndsAtLastBodyLine(t *testing.T) {
	f := newFakeSecrets(43)
	text := pemBegin("") + "\n" + strings.Join(f.pemBody, "\n") + "\nnot base64 here!"
	got := ScanText([]byte(text))
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	if want := len(text) - len("\nnot base64 here!"); got[0].End != want || got[0].Start != 0 {
		t.Fatalf("span %d..%d, want 0..%d", got[0].Start, got[0].End, want)
	}
}

func TestScanTextNothing(t *testing.T) {
	for _, s := range []string{"", "hello\nworld", "api_key=your_api_key_here"} {
		if got := ScanText([]byte(s)); got != nil {
			t.Errorf("%q: %+v", s, got)
		}
	}
}

func TestRuleTitleAndRank(t *testing.T) {
	if RuleTitle("github-token") != "GitHub token" || RuleTitle("nope") != "nope" {
		t.Fatal("titles")
	}
	if !(SeverityRank("high") > SeverityRank("medium") && SeverityRank("medium") > SeverityRank("low") && SeverityRank("x") == 0) {
		t.Fatal("ranks")
	}
}
