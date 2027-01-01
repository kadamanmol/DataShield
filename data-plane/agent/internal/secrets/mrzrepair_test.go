package secrets

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestMRZRepair(t *testing.T) {
	d := newDocGen(5)
	l1, l2 := d.mrz()
	k := func(s string) string { return strings.ReplaceAll(s, "<<<<", "KKKK") }
	cases := map[string][]string{
		"exact":            {"REPUBLIC OF INDIA", l1, l2},
		"split first line": {"REPUBLIC OF INDIA", l1[:18], l1[18:], l2},
		"fillers as K":     {k(l1), k(l2)},
		"guillemets":       {strings.ReplaceAll(l1, "<<", "«"), l2},
		"spaces":           {strings.Join(strings.SplitAfter(l1, "<<"), " "), strings.Replace(l2, "<", " < ", 3)},
		"one filler short": {strings.Replace(l1, "<<<", "<<", 1), strings.Replace(l2, "<<<", "<<", 1)},
		"one filler extra": {l1 + "<", strings.Replace(l2, "<<<", "<<<<", 1)},
		"zero read as O":   {l1, l2[:13] + strings.ReplaceAll(l2[13:20], "0", "O") + l2[20:]},
		"lower case fuzz":  {strings.ToLower(l1), l2},
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			writeFile(t, filepath.Join(home, "IMG_1.png"), "\x89PNG\x00")
			fv := &fakeVision{text: map[string][]string{"IMG_1.png": lines}}
			fs := scanDir(t, Options{Home: home, Vision: fv}, home)
			if len(fs) != 1 || fs[0].RuleID != "passport-mrz" {
				t.Fatalf("got %+v", fs)
			}
		})
	}
	// A broken check digit stays broken: the repair can't make one up.
	bad := []byte(l2)
	bad[9] = '0' + (bad[9]-'0'+1)%10
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "IMG_1.png"), "\x89PNG\x00")
	fv := &fakeVision{text: map[string][]string{"IMG_1.png": {l1, string(bad)}}}
	if fs := scanDir(t, Options{Home: home, Vision: fv}, home); len(fs) != 0 {
		t.Fatalf("a bad check digit was found: %+v", fs)
	}
}
