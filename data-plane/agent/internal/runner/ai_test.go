package runner

import (
	"context"
	"strings"
	"testing"

	"datashield/agent/internal/ai"
	"datashield/agent/internal/secrets"
	"datashield/agent/internal/upload/contracttest"
)

type nopModel struct{}

func (nopModel) Review(context.Context, ai.ReviewInput) (ai.ReviewResult, error) {
	return ai.ReviewResult{Verdict: ai.VerdictUnsure}, nil
}
func (nopModel) Label(context.Context, ai.LabelInput) (ai.LabelResult, error) {
	return ai.LabelResult{Label: "none", Confidence: "low"}, nil
}

func TestScanRunsAIChecksAndReportsThem(t *testing.T) {
	st := newScanSetup(t)
	stopped := false
	st.s.AICachePath = "/tmp/cache.json"
	st.s.StartAI = func(context.Context) (ai.Model, ai.Status, func()) {
		return nopModel{}, ai.StatusOn, func() { stopped = true }
	}
	var got secrets.Options
	st.s.ScanFiles = func(_ context.Context, _ []string, opt secrets.Options) ([]secrets.Finding, error) {
		got = opt
		fp := strings.Repeat("cd", 32)
		return []secrets.Finding{
			{Path: "/h/projects/offer.pdf", Line: 1, RuleID: "confidential-payroll", Fingerprint: fp, Severity: "high", AINote: secrets.AINoteLabel},
			{Path: "/h/projects/a.yaml", Line: 2, RuleID: "generic-secret-assignment", Fingerprint: fp, Severity: "low", AINote: secrets.AINoteLikelyExample},
		}, nil
	}
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.AI == nil || got.AICachePath != "/tmp/cache.json" || !stopped {
		t.Fatalf("AI not passed or not stopped: %+v %v", got, stopped)
	}
	if out.AIChecks != ai.StatusOn || out.AILabelled != 1 || out.AILowered != 1 {
		t.Fatalf("outcome %+v", out)
	}
	body := string(out.Prepared.Body)
	for _, want := range []string{`"schema_version":2`, `"ai_checks":"on"`, `"ai_note":"ai-label"`, `"ai_note":"likely-example"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s", want)
		}
	}
	if _, err := contracttest.Validate(out.Prepared.Body); err != nil {
		t.Fatalf("contract: %v", err)
	}
}

func TestAIOffInSettings(t *testing.T) {
	st := newScanSetup(t)
	st.s.Settings.AIOff = true
	st.s.StartAI = func(context.Context) (ai.Model, ai.Status, func()) {
		t.Fatal("started although the settings turn AI off")
		return nil, "", nil
	}
	var got secrets.Options
	st.s.ScanFiles = func(_ context.Context, _ []string, opt secrets.Options) ([]secrets.Finding, error) {
		got = opt
		return nil, nil
	}
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.AI != nil || out.AIChecks != ai.StatusOffSettings || !strings.Contains(string(out.Prepared.Body), `"ai_checks":"off-settings"`) {
		t.Fatalf("got %+v, %s", out.AIChecks, out.Prepared.Body)
	}
}

func TestNoHelperScansWithRules(t *testing.T) {
	t.Setenv("DATASHIELD_ML_HELPER", "")
	st := newScanSetup(t)
	out, err := st.s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.AIChecks != ai.StatusOffNoHelper {
		t.Fatalf("got %s", out.AIChecks)
	}
}
