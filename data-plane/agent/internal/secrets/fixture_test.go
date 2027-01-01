package secrets

import (
	"context"
	"datashield/agent/internal/ai"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// TestFixtureSeeds builds the M6 fake home folder (synthetic-environment/device) for many
// seeds, scans every folder an AI tool reaches and compares with its expected.json:
// every expected finding is reported (path, rule and line), nothing is reported that is
// neither expected nor in may_report, and nothing under a must_not_report path.
//
// The fixture's secrets are random strings drawn fresh for each seed, so this is where a
// filter that drops random-looking values by chance (or a rule that is too narrow for
// the shape the fixture uses) shows up. Skipped when python3 or the build script is
// missing. DATASHIELD_FIXTURE_SEEDS sets the number of seeds (default 25, plus seed 42).

const defaultFixtureSeeds = 25

var fixtureScript = filepath.Join("..", "..", "..", "..", "synthetic-environment", "device", "build_fixture.py")

type fixtureExpected struct {
	Home  string `json:"home"`
	Reach []struct {
		Path string `json:"path"`
	} `json:"reach"`
	Findings []struct {
		Path     string `json:"path"`
		RuleID   string `json:"rule_id"`
		Line     int    `json:"line"`
		Severity string `json:"severity"` // checked when set
	} `json:"findings"`
	MayReport []struct {
		Path   string `json:"path"`
		RuleID string `json:"rule_id"`
	} `json:"may_report"`
	MustNotReport []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"must_not_report"`
	AILabels []struct {
		Path     string `json:"path"`
		RuleID   string `json:"rule_id"`
		Severity string `json:"severity"`
	} `json:"ai_labels"`
	AINotLabelled []struct {
		Path string `json:"path"`
	} `json:"ai_not_labelled"`
}

// fixtureResult counts one seed's outcome; the problems are descriptions without values.
type fixtureResult struct {
	expected, found, wrongLine, wrongSeverity, missed, falseAlarms int
	problems                                                       []string
}

func buildFixture(t *testing.T, python, script string, seed int) (fixtureExpected, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fx")
	cmd := exec.Command(python, "-I", script, out, "--seed", fmt.Sprint(seed)) // #nosec G204 -- test helper, fixed script
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed %d: build_fixture.py: %v\n%s", seed, err, b)
	}
	raw, err := os.ReadFile(filepath.Join(out, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exp fixtureExpected
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}
	return exp, out
}

func checkFixture(exp fixtureExpected, got []Finding) fixtureResult {
	type pr struct{ path, rule string }
	var res fixtureResult
	type prl struct {
		path, rule string
		line       int
	}
	reported := map[pr][]int{}
	severity := map[prl]string{}
	for _, f := range got {
		reported[pr{f.Path, f.RuleID}] = append(reported[pr{f.Path, f.RuleID}], f.Line)
		severity[prl{f.Path, f.RuleID, f.Line}] = f.Severity
	}
	allowed := map[pr]bool{}
	for _, m := range exp.MayReport {
		allowed[pr{m.Path, m.RuleID}] = true
	}
	for _, e := range exp.Findings {
		k := pr{e.Path, e.RuleID}
		allowed[k] = true
		res.expected++
		lines, ok := reported[k]
		switch {
		case !ok:
			res.missed++
			res.problems = append(res.problems, fmt.Sprintf("missed %s in %s line %d", e.RuleID, e.Path, e.Line))
		case !containsInt(lines, e.Line):
			res.found++
			res.wrongLine++
			res.problems = append(res.problems, fmt.Sprintf("found %s in %s at %v, want line %d", e.RuleID, e.Path, lines, e.Line))
		default:
			res.found++
			if s := severity[prl{e.Path, e.RuleID, e.Line}]; e.Severity != "" && s != e.Severity {
				res.wrongSeverity++
				res.problems = append(res.problems, fmt.Sprintf("found %s in %s line %d as %s, want %s", e.RuleID, e.Path, e.Line, s, e.Severity))
			}
		}
	}
	for _, f := range got {
		reason := ""
		for _, m := range exp.MustNotReport {
			if f.Path == m.Path || strings.HasPrefix(f.Path, m.Path+string(filepath.Separator)) {
				reason = m.Reason
			}
		}
		if reason == "" && !allowed[pr{f.Path, f.RuleID}] {
			reason = "not expected"
		}
		if reason != "" {
			res.falseAlarms++
			res.problems = append(res.problems, fmt.Sprintf("false alarm %s in %s line %d (%s)", f.RuleID, f.Path, f.Line, reason))
		}
	}
	return res
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestFixtureSeeds(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	script, err := filepath.Abs(fixtureScript)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("fixture build script not found: %v", err)
	}
	nSeeds := defaultFixtureSeeds
	if v, err := strconv.Atoi(os.Getenv("DATASHIELD_FIXTURE_SEEDS")); err == nil && v > 0 {
		nSeeds = v
	}
	if testing.Short() {
		nSeeds = 3
	}
	seeds := make([]int, 0, nSeeds+1)
	for s := 1; s <= nSeeds; s++ {
		seeds = append(seeds, s)
	}
	seeds = append(seeds, 42) // the README's default seed

	var mu sync.Mutex
	var total fixtureResult
	t.Cleanup(func() {
		t.Logf("fixture, %d seeds: expected %d, found %d (wrong line %d, wrong severity %d), missed %d, false alarms %d",
			len(seeds), total.expected, total.found, total.wrongLine, total.wrongSeverity, total.missed, total.falseAlarms)
	})
	t.Run("seeds", func(t *testing.T) {
		for _, seed := range seeds {
			t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
				t.Parallel()
				exp, _ := buildFixture(t, python, script, seed)
				if len(exp.Findings) == 0 || len(exp.Reach) == 0 {
					t.Fatal("expected.json has no findings or no reach")
				}
				var roots []string
				for _, r := range exp.Reach {
					roots = append(roots, r.Path)
				}
				key := []byte(fmt.Sprintf("fixture-key-%d", seed))
				got, err := Scan(context.Background(), roots, Options{FingerprintKey: key, Home: exp.Home})
				if err != nil {
					t.Fatal(err)
				}
				res := checkFixture(exp, got)
				mu.Lock()
				total.expected += res.expected
				total.found += res.found
				total.wrongLine += res.wrongLine
				total.wrongSeverity += res.wrongSeverity
				total.missed += res.missed
				total.falseAlarms += res.falseAlarms
				mu.Unlock()
				sort.Strings(res.problems)
				for _, p := range res.problems {
					t.Error(p)
				}
			})
		}
	})
}

// TestFixtureWithAI runs the fixture with a stand-in model that labels by keyword: the rule
// findings stay exactly as without AI, and the AI findings are exactly the ai_labels.
func TestFixtureWithAI(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	script, err := filepath.Abs(fixtureScript)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("fixture build script not found: %v", err)
	}
	exp, _ := buildFixture(t, python, script, 42)
	if len(exp.AILabels) == 0 || len(exp.AINotLabelled) == 0 {
		t.Fatal("expected.json has no ai_labels or ai_not_labelled")
	}
	var roots []string
	for _, r := range exp.Reach {
		roots = append(roots, r.Path)
	}
	m := &fakeModel{label: func(in ai.LabelInput) ai.LabelResult {
		r := byKeyword(in)
		if r.Label != "none" {
			r.Confidence = "high"
		}
		return r
	}}
	got, err := Scan(context.Background(), roots, Options{FingerprintKey: testKey, Home: exp.Home, AI: m})
	if err != nil {
		t.Fatal(err)
	}
	var rules []Finding
	labelled := map[string]string{}
	for _, f := range got {
		if f.AINote == AINoteLabel {
			labelled[f.Path] = f.RuleID + " " + f.Severity
			continue
		}
		if f.AINote != "" {
			t.Errorf("the unsure stand-in changed %s in %s", f.RuleID, f.Path)
		}
		rules = append(rules, f)
	}
	res := checkFixture(exp, rules)
	for _, p := range res.problems {
		t.Error(p)
	}
	for _, l := range exp.AILabels {
		if labelled[l.Path] != l.RuleID+" "+l.Severity {
			t.Errorf("%s: labelled %q, want %s %s", l.Path, labelled[l.Path], l.RuleID, l.Severity)
		}
		delete(labelled, l.Path)
	}
	for p, v := range labelled {
		t.Errorf("unexpected AI finding %s in %s", v, p)
	}
	asked := map[string]bool{}
	for _, in := range m.labels {
		asked[in.Name] = true
	}
	for _, n := range exp.AINotLabelled {
		if !asked[filepath.Base(n.Path)] {
			t.Errorf("%s was never shown to the model", n.Path)
		}
	}
}
