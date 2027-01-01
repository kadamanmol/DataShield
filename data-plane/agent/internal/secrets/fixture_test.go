package secrets

import (
	"context"
	"datashield/agent/internal/ai"
	"datashield/agent/internal/vision"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	PhotoFindings []struct {
		Path     string `json:"path"`
		RuleID   string `json:"rule_id"`
		Line     int    `json:"line"`
		Severity string `json:"severity"`
	} `json:"photo_findings"`
}

// fixtureResult counts one seed's outcome; the problems are descriptions without values.
type fixtureResult struct {
	expected, found, wrongLine, wrongSeverity, missed, falseAlarms int
	problems                                                       []string
}

// fixturePython returns a Python 3 for the fixture builder, skipping the test without one.
// Windows installs it as python, not python3.
func fixturePython(t *testing.T) string {
	t.Helper()
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			out, err := exec.Command(p, "-c", "import sys; print(sys.version_info[0])").Output() // #nosec G204 -- test helper
			if err == nil && strings.TrimSpace(string(out)) == "3" {
				return p
			}
		}
	}
	t.Skip("Python 3 not on PATH")
	return ""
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
	python := fixturePython(t)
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
	python := fixturePython(t)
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

// fixtureVision stands in for Apple's Vision on the fixture's pictures: the fixture writes the
// drawn text into a PNG tEXt chunk and a PDF comment, which a real Mac ignores.
type fixtureVision struct{}

func (fixtureVision) Image(_ context.Context, path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) < 8 {
		return nil, vision.ErrSkipped
	}
	for i := 8; i+12 <= len(raw); {
		n := int(binary.BigEndian.Uint32(raw[i:]))
		if i+12+n > len(raw) {
			break
		}
		if string(raw[i+4:i+8]) == "tEXt" {
			if k, v, ok := strings.Cut(string(raw[i+8:i+8+n]), "\x00"); ok && k == "datashield-fixture-text" {
				return strings.Split(v, " | "), nil
			}
		}
		i += 12 + n
	}
	return nil, vision.ErrSkipped
}

func (fixtureVision) PDF(_ context.Context, path string, _ int) ([][]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	const mark = "%datashield-fixture-text: "
	i := strings.Index(string(raw), mark)
	if i < 0 {
		return [][]string{{}}, nil
	}
	line, _, _ := strings.Cut(string(raw[i+len(mark):]), "\n")
	return [][]string{strings.Split(line, " | ")}, nil
}

// TestFixtureWithPhotos: with photos read, the rule findings stay as they are and the photo
// findings are exactly photo_findings (a grouped order number without an expiry stays quiet).
func TestFixtureWithPhotos(t *testing.T) {
	python := fixturePython(t)
	script, err := filepath.Abs(fixtureScript)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("fixture build script not found: %v", err)
	}
	exp, _ := buildFixture(t, python, script, 42)
	if len(exp.PhotoFindings) == 0 {
		t.Fatal("expected.json has no photo_findings")
	}
	var roots []string
	for _, r := range exp.Reach {
		roots = append(roots, r.Path)
	}
	got, err := Scan(context.Background(), roots, Options{FingerprintKey: testKey, Home: exp.Home, Vision: fixtureVision{}})
	if err != nil {
		t.Fatal(err)
	}
	photo := map[string]bool{}
	for _, p := range exp.PhotoFindings {
		photo[p.Path+" "+p.RuleID] = true
	}
	var rules []Finding
	found := map[string]string{}
	for _, f := range got {
		if photo[f.Path+" "+f.RuleID] {
			found[f.Path+" "+f.RuleID] = fmt.Sprintf("%d %s", f.Line, f.Severity)
			continue
		}
		rules = append(rules, f)
	}
	for _, p := range checkFixture(exp, rules).problems {
		t.Error(p)
	}
	for _, p := range exp.PhotoFindings {
		if want := fmt.Sprintf("%d %s", p.Line, p.Severity); found[p.Path+" "+p.RuleID] != want {
			t.Errorf("%s %s: got %q, want %s", p.Path, p.RuleID, found[p.Path+" "+p.RuleID], want)
		}
	}
}

// TestRealVisionFixture runs the fake home through the real datashield-vision helper (Apple's
// Vision). It runs only where DATASHIELD_VISION_HELPER names a built helper: a Mac.
func TestRealVisionFixture(t *testing.T) {
	path := os.Getenv("DATASHIELD_VISION_HELPER")
	if path == "" {
		t.Skip("DATASHIELD_VISION_HELPER not set (needs a Mac and a built helper)")
	}
	python := fixturePython(t)
	script, _ := filepath.Abs(fixtureScript)
	exp, _ := buildFixture(t, python, script, 42)
	h, err := vision.Start(context.Background(), path)
	if err != nil {
		t.Fatalf("start helper: %v", err)
	}
	defer h.Close()
	for _, p := range exp.PhotoFindings {
		if strings.HasSuffix(p.Path, ".pdf") {
			pages, err := h.PDF(context.Background(), p.Path, 3)
			t.Logf("%s: %d pages read, err %v, first page %d lines", filepath.Base(p.Path), len(pages), err, lenFirst(pages))
		} else {
			lines, err := h.Image(context.Background(), p.Path)
			t.Logf("%s: %d lines read, err %v", filepath.Base(p.Path), len(lines), err)
			if p.RuleID == "passport-mrz" {
				// Made-up values from the fake home, shown so a miss can be understood.
				for i, l := range lines {
					t.Logf("  line %d: %q", i+1, l)
				}
			}
		}
	}
	var roots []string
	for _, r := range exp.Reach {
		roots = append(roots, r.Path)
	}
	got, err := Scan(context.Background(), roots, Options{FingerprintKey: testKey, Home: exp.Home, Vision: h})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range got {
		found[f.Path+" "+f.RuleID] = true
	}
	for _, p := range exp.PhotoFindings {
		if !found[p.Path+" "+p.RuleID] {
			t.Errorf("Vision: missed %s in %s", p.RuleID, filepath.Base(p.Path))
		}
	}
}

func lenFirst(pages [][]string) int {
	if len(pages) == 0 {
		return 0
	}
	return len(pages[0])
}
