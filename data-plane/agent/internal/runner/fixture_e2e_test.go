package runner

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"datashield/agent/internal/ai"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/vision"
)

// TestFixtureScanEndToEnd builds the M6 fake home (synthetic-environment/device) in the layout of
// the computer the test runs on (macOS, Linux or Windows), then runs a real scan on it: real
// discovery finds the AI tools and their folders, the real secret scanner reads those folders.
// The folders scanned must be exactly the fixture's reached folders, every expected finding must
// be reported, and nothing else (apart from may_report) and nothing under a must_not_report path.
// Photos and the AI checks are off (their helpers are macOS only and tested elsewhere).
func TestFixtureScanEndToEnd(t *testing.T) {
	python := fixturePython(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "synthetic-environment", "device", "build_fixture.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("fixture build script not found: %v", err)
	}
	layout := map[string]string{"darwin": "macos", "windows": "windows"}[runtime.GOOS]
	if layout == "" {
		layout = "linux"
	}
	out := filepath.Join(t.TempDir(), "fx")
	cmd := exec.Command(python, "-I", script, out, "--layout", layout) // #nosec G204 -- fixed script from this repository
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build_fixture.py: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(filepath.Join(out, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exp struct {
		Home  string `json:"home"`
		Reach []struct {
			Path string `json:"path"`
		} `json:"reach"`
		Findings []struct {
			Path   string `json:"path"`
			RuleID string `json:"rule_id"`
			Line   int    `json:"line"`
		} `json:"findings"`
		MayReport []struct {
			Path   string `json:"path"`
			RuleID string `json:"rule_id"`
		} `json:"may_report"`
		MustNotReport []struct {
			Path string `json:"path"`
		} `json:"must_not_report"`
		PhotoFindings []struct {
			Path   string `json:"path"`
			RuleID string `json:"rule_id"`
		} `json:"photo_findings"`
	}
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}

	s := &Scanner{
		Env:  discovery.Env{Home: exp.Home},
		Keys: &keystore.Memory{},
		Log:  quietLog(),
		StartAI: func(context.Context) (ai.Model, ai.Status, func()) {
			return nil, ai.StatusOffSettings, func() {}
		},
		StartVision: func(context.Context) (vision.Reader, PhotoStatus, func()) {
			return nil, PhotosOffConfig, func() {}
		},
	}
	res, err := s.Once(context.Background(), ScanOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}

	var wantRoots []string
	for _, r := range exp.Reach {
		wantRoots = append(wantRoots, filepath.Clean(r.Path))
	}
	wantRoots = uniqueStrings(wantRoots)
	if strings.Join(res.Roots, "\n") != strings.Join(wantRoots, "\n") {
		t.Errorf("folders scanned:\n%s\nwant the fixture's reached folders:\n%s\nwarnings: %q",
			strings.Join(res.Roots, "\n"), strings.Join(wantRoots, "\n"), res.Report.Warnings)
	}

	type pr struct{ path, rule string }
	reported := map[pr][]int{}
	for _, f := range res.Prepared.Batch.Findings {
		reported[pr{f.Path, f.RuleID}] = append(reported[pr{f.Path, f.RuleID}], f.Line)
	}
	allowed := map[pr]bool{}
	for _, m := range exp.MayReport {
		allowed[pr{m.Path, m.RuleID}] = true
	}
	for _, m := range exp.PhotoFindings { // found only by reading photos, which is off here
		allowed[pr{m.Path, m.RuleID}] = true
	}
	missed := 0
	for _, e := range exp.Findings {
		k := pr{e.Path, e.RuleID}
		allowed[k] = true
		if !containsLine(reported[k], e.Line) {
			missed++
			t.Errorf("missed %s in %s line %d (reported at %v)", e.RuleID, e.Path, e.Line, reported[k])
		}
	}
	for k, lines := range reported {
		for _, m := range exp.MustNotReport {
			if k.path == m.Path || strings.HasPrefix(k.path, m.Path+string(filepath.Separator)) {
				t.Errorf("reported %s in %s (lines %v), a must-not-report path", k.rule, k.path, lines)
			}
		}
		if !allowed[k] {
			t.Errorf("false alarm %s in %s (lines %v)", k.rule, k.path, lines)
		}
	}
	t.Logf("%s layout: %d folders, %d expected findings, %d missed, %d reported (path, rule) pairs",
		layout, len(res.Roots), len(exp.Findings), missed, len(reported))
}

func containsLine(lines []int, want int) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

func uniqueStrings(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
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
