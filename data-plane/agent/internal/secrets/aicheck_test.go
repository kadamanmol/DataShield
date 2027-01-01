package secrets

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"datashield/agent/internal/ai"
)

// fakeModel stands in for the on-device model helper.
type fakeModel struct {
	mu      sync.Mutex
	reviews []ai.ReviewInput
	labels  []ai.LabelInput
	verdict func(ai.ReviewInput) string
	label   func(ai.LabelInput) ai.LabelResult
	fail    bool
}

func (f *fakeModel) Review(_ context.Context, in ai.ReviewInput) (ai.ReviewResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reviews = append(f.reviews, in)
	if f.fail {
		return ai.ReviewResult{}, errors.New("model down")
	}
	v := ai.VerdictUnsure
	if f.verdict != nil {
		v = f.verdict(in)
	}
	return ai.ReviewResult{Verdict: v, Reason: "other"}, nil
}

func (f *fakeModel) Label(_ context.Context, in ai.LabelInput) (ai.LabelResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels = append(f.labels, in)
	if f.fail {
		return ai.LabelResult{}, errors.New("model down")
	}
	if f.label != nil {
		return f.label(in), nil
	}
	return ai.LabelResult{Label: "none", Confidence: "high"}, nil
}

func byKeyword(in ai.LabelInput) ai.LabelResult {
	t := strings.ToLower(in.Text)
	switch {
	case strings.Contains(t, "salary"):
		return ai.LabelResult{Label: "payroll", Confidence: "high"}
	case strings.Contains(t, "non-disclosure"):
		return ai.LabelResult{Label: "legal", Confidence: "high"}
	case strings.Contains(t, "diagnosis"):
		return ai.LabelResult{Label: "medical", Confidence: "medium"} // not sure enough
	}
	return ai.LabelResult{Label: "none", Confidence: "high"}
}

func TestShapeAndMasking(t *testing.T) {
	for v, want := range map[string]string{
		"hunter2hunter2hunter2":            "<21 letters and digits>",
		"0123456789abcdef0123456789abcdef": "<32 hex digits>",
		"your_api_key_goes_here":           `<22 letters and symbols, contains "your">`,
		"Zx9!Zx9!Zx9!Zx9!":                 "<16 letters, digits and symbols>",
	} {
		if got := shape([]byte(v)); got != want {
			t.Errorf("shape(%q) = %q, want %q", v, got, want)
		}
	}
	secret := "q8Jv2LmN4rT6wY0zB3cE5gH7"
	line := []byte(`DB_PASSWORD=` + secret + ` # prod`)
	got := maskFinding(line, len("DB_PASSWORD="), len("DB_PASSWORD=")+len(secret))
	if got != "DB_PASSWORD=<24 letters and digits> # prod" {
		t.Errorf("maskFinding = %q", got)
	}
	for _, l := range []string{
		`token: "short1"`,
		`  "client_secret": "abcDEF123"`,
		`curl -H "Authorization: Bearer ` + secret + `"`,
		`aws_access_key_id = AKIA` + strings.Repeat("Q", 16),
	} {
		m := maskLine([]byte(l))
		for _, v := range []string{"short1", "abcDEF123", secret, strings.Repeat("Q", 16)} {
			if strings.Contains(m, v) {
				t.Errorf("maskLine(%q) = %q still shows %q", l, m, v)
			}
		}
	}
	if m := maskLine([]byte("# see the docs for setup")); m != "# see the docs for setup" {
		t.Errorf("plain text changed: %q", m)
	}
}

// TestAIReview: unclear broad-rule findings go to the model with every value hidden; an
// "example" verdict lowers them to low with a note; keys in known formats, high findings and
// project tests are never sent; answers are cached between scans.
func TestAIReview(t *testing.T) {
	home := t.TempDir()
	d := newDocGen(9)
	realPW := d.g.s("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 24)
	otherPW := d.g.s("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 24)
	awsID := "AKIA" + d.g.s("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	writeFile(t, filepath.Join(home, "Documents/app/settings.yaml"),
		"# staging\nuser: deploy\napi_token: "+realPW+"\nother_secret_key: "+otherPW+"\nregion: eu\n")
	writeFile(t, filepath.Join(home, "Documents/app/sample.conf"), "db_password = "+otherPW+"\n")
	writeFile(t, filepath.Join(home, "Documents/app/.env"), "STRIPE_TOKEN="+realPW+"\n") // high: .env
	writeFile(t, filepath.Join(home, "Documents/app/keys.txt"), "aws id "+awsID+"\n")
	writeFile(t, filepath.Join(home, "code/svc/tests/conf.py"), "api_token = '"+realPW+"'\n")
	writeFile(t, filepath.Join(home, "code/svc/go.mod"), "module svc\n")

	m := &fakeModel{verdict: func(in ai.ReviewInput) string {
		if strings.HasSuffix(in.Path, "sample.conf") {
			return ai.VerdictExample
		}
		return ai.VerdictReal
	}}
	cache := filepath.Join(t.TempDir(), "ai-cache.json")
	opt := Options{Home: home, AI: m, AICachePath: cache}
	got := map[string]string{}
	for _, f := range scanDir(t, opt, home) {
		rel, _ := filepath.Rel(home, f.Path)
		got[rel+" "+f.RuleID] = f.Severity + " " + f.AINote
	}
	want := map[string]string{
		"Documents/app/settings.yaml generic-secret-assignment": "medium ",
		"Documents/app/sample.conf generic-secret-assignment":   "low likely-example",
		"Documents/app/.env generic-secret-assignment":          "high ",
		"Documents/app/keys.txt aws-access-key-id":              "medium ",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(m.reviews) != 3 { // two in settings.yaml, one in sample.conf
		t.Fatalf("got %d reviews, want 3: %+v", len(m.reviews), m.reviews)
	}
	for _, r := range m.reviews {
		joined := strings.Join(r.Lines, "\n") + r.Setting
		for _, v := range []string{realPW, otherPW, awsID} {
			if strings.Contains(joined, v) {
				t.Fatalf("review input shows a secret: %+v", r)
			}
		}
	}
	var first ai.ReviewInput
	for _, r := range m.reviews {
		if strings.HasSuffix(r.Path, "settings.yaml") {
			first = r
			break
		}
	}
	if first.Path != filepath.Join("Documents", "app", "settings.yaml") || first.Setting != "api_token" {
		t.Errorf("review path/setting = %q / %q", first.Path, first.Setting)
	}
	wantLines := []string{"# staging", "user: deploy", "api_token: <24 letters and digits>", "other_secret_key: <24 letters and digits>", "region: eu"}
	if strings.Join(first.Lines, "|") != strings.Join(wantLines, "|") {
		t.Errorf("review lines = %q", first.Lines)
	}

	// A second scan asks nothing: the answers are cached.
	m.reviews = nil
	scanDir(t, opt, home)
	if len(m.reviews) != 0 {
		t.Errorf("second scan asked %d times", len(m.reviews))
	}
}

func TestAIReviewFailureKeepsRuleResult(t *testing.T) {
	home := t.TempDir()
	pw := newDocGen(3).g.s("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 24)
	writeFile(t, filepath.Join(home, "Documents/x.yaml"), "api_token: "+pw+"\n")
	fs := scanDir(t, Options{Home: home, AI: &fakeModel{fail: true}}, home)
	if len(fs) != 1 || fs[0].Severity != "medium" || fs[0].AINote != "" {
		t.Fatalf("got %+v", fs)
	}
}

// TestAILabels: confidential documents are reported with their label's rule and severity,
// only at high confidence; code projects and short files are skipped; unchanged files are
// not asked twice; a changed file is.
func TestAILabels(t *testing.T) {
	home := t.TempDir()
	long := strings.Repeat("The rest of this document is ordinary text. ", 10)
	writeFile(t, filepath.Join(home, "Documents/offer.txt"), "Offer of employment. Annual salary: INR 24,00,000. "+long)
	writeFile(t, filepath.Join(home, "Documents/nda.docx"), testDOCX(t, "Mutual non-disclosure agreement", long))
	writeFile(t, filepath.Join(home, "Documents/report.md"), "Lab report. Diagnosis: seasonal allergy. "+long)
	writeFile(t, filepath.Join(home, "Documents/recipe.txt"), "Dal tadka recipe. "+long)
	writeFile(t, filepath.Join(home, "Documents/short.txt"), "salary 10")
	writeFile(t, filepath.Join(home, "code/hr-app/docs/salary-sample.md"), "Example salary sheet. "+long)
	writeFile(t, filepath.Join(home, "code/hr-app/package.json"), "{}\n")
	writeFile(t, filepath.Join(home, "Documents/main.go"), "package main // salary "+long)

	m := &fakeModel{label: byKeyword}
	cache := filepath.Join(t.TempDir(), "ai-cache.json")
	opt := Options{Home: home, AI: m, AICachePath: cache}
	var got []string
	for _, f := range scanDir(t, opt, home) {
		rel, _ := filepath.Rel(home, f.Path)
		got = append(got, fmt.Sprintf("%s %s %s %s %d", rel, f.RuleID, f.Severity, f.AINote, f.Line))
	}
	sort.Strings(got)
	want := []string{
		"Documents/nda.docx confidential-legal medium ai-label 1",
		"Documents/offer.txt confidential-payroll high ai-label 1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var asked []string
	for _, l := range m.labels {
		asked = append(asked, l.Name)
	}
	sort.Strings(asked)
	if strings.Join(asked, ",") != "nda.docx,offer.txt,recipe.txt,report.md" {
		t.Errorf("asked about %v", asked)
	}
	for _, l := range m.labels {
		if len(l.Text) > labelTextChars {
			t.Errorf("%s: sent %d characters", l.Name, len(l.Text))
		}
	}

	m.labels = nil
	again := scanDir(t, opt, home)
	if len(m.labels) != 0 || len(again) != 2 {
		t.Fatalf("second scan: %d questions, %d findings", len(m.labels), len(again))
	}
	writeFile(t, filepath.Join(home, "Documents/recipe.txt"), "Updated recipe with salary of the cook. "+long)
	scanDir(t, opt, home)
	if len(m.labels) != 1 || m.labels[0].Name != "recipe.txt" {
		t.Errorf("after a change, asked %v", m.labels)
	}
}

func TestAILimits(t *testing.T) {
	home := t.TempDir()
	long := strings.Repeat("Ordinary text for the document budget test. ", 10)
	for i := 0; i < 12; i++ {
		writeFile(t, filepath.Join(home, fmt.Sprintf("Documents/n%02d.txt", i)), long)
	}
	old := MaxAILabelsPerScan
	MaxAILabelsPerScan = 5
	defer func() { MaxAILabelsPerScan = old }()
	m := &fakeModel{}
	scanDir(t, Options{Home: home, AI: m}, home)
	if len(m.labels) != 5 {
		t.Fatalf("asked %d times, want 5", len(m.labels))
	}
}

func TestNoAIByDefault(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "Documents/offer.txt"), "Annual salary "+strings.Repeat("text ", 80))
	if fs := scanDir(t, Options{Home: home}, home); len(fs) != 0 {
		t.Fatalf("got %+v", fs)
	}
}
