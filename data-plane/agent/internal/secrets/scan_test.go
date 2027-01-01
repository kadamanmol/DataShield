package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// allSecretsFile plants one secret per rule, each on a known line.
func allSecretsFile(f fakeSecrets) string {
	return strings.Join([]string{
		"# config",                                 // 1
		"aws_access_key_id = " + f.awsID,           // 2
		"aws_secret_access_key = " + f.awsSecret,   // 3
		"GITHUB_TOKEN=" + f.githubClassic,          // 4
		"GH_FINE=" + f.githubPAT,                   // 5
		"SLACK_BOT=" + f.slack,                     // 6
		"STRIPE=" + f.stripe,                       // 7
		"OPENAI_API_KEY=" + f.openaiProj,           // 8
		"OPENAI_OLD=" + f.openaiLegacy,             // 9
		"ANTHROPIC_API_KEY=" + f.anthropic,         // 10
		"DB_PASSWORD=" + f.genericValue,            // 11
		strings.TrimSuffix(f.pemFile("RSA"), "\n"), // 12..25
		"",
	}, "\n")
}

func TestScanFindsEverythingWithoutLeakingValues(t *testing.T) {
	f := newFakeSecrets(10)
	dir := t.TempDir()
	envPath := writeFile(t, filepath.Join(dir, "project", ".env"), allSecretsFile(f))
	gcpPath := writeFile(t, filepath.Join(dir, "project", "sa.json"), f.gcpJSON(true))

	got := scanDir(t, Options{}, dir)
	type lr struct {
		path string
		line int
		rule string
	}
	var have []lr
	for _, g := range got {
		have = append(have, lr{g.Path, g.Line, g.RuleID})
		if len(g.Fingerprint) != 64 {
			t.Errorf("fingerprint %q is not 64 hex chars", g.Fingerprint)
		}
		if !filepath.IsAbs(g.Path) {
			t.Errorf("path %q is not absolute", g.Path)
		}
	}
	want := []lr{
		{envPath, 2, "aws-access-key-id"},
		{envPath, 3, "aws-secret-access-key"},
		{envPath, 4, "github-token"},
		{envPath, 5, "github-token"},
		{envPath, 6, "slack-token"},
		{envPath, 7, "stripe-secret-key"},
		{envPath, 8, "openai-api-key"},
		{envPath, 9, "openai-api-key"},
		{envPath, 10, "anthropic-api-key"},
		{envPath, 11, "generic-secret-assignment"},
		{envPath, 12, "private-key"},
		{gcpPath, 5, "gcp-service-account-key"},
	}
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("findings:\n got %v\nwant %v", have, want)
	}

	// No field of any finding may contain a planted value or a long piece of one.
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range f.values() {
		for _, piece := range []string{v, v[len(v)/2:], v[:len(v)/2]} {
			if len(piece) >= 8 && strings.Contains(string(raw), piece) {
				t.Errorf("findings leak a secret value (len %d)", len(piece))
			}
		}
	}
	for _, g := range got {
		for _, v := range f.values() {
			if g.Fingerprint == v || strings.Contains(v, g.Fingerprint) {
				t.Error("fingerprint equals a secret value")
			}
		}
	}

	// JSON keys follow the interface.
	var objs []map[string]any
	if err := json.Unmarshal(raw, &objs); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range objs[0] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"fingerprint", "line", "path", "rule_id", "severity"}) {
		t.Fatalf("json keys = %v", keys)
	}
}

func TestFingerprint(t *testing.T) {
	f := newFakeSecrets(11)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.env"), "GITHUB_TOKEN="+f.githubClassic+"\n")
	writeFile(t, filepath.Join(dir, "b.env"), "\n\ntoken: "+f.githubClassic+"\n")

	a := scanDir(t, Options{FingerprintKey: []byte("key-one")}, dir)
	b := scanDir(t, Options{FingerprintKey: []byte("key-one")}, dir)
	c := scanDir(t, Options{FingerprintKey: []byte("key-two")}, dir)
	if len(a) != 2 || len(b) != 2 || len(c) != 2 {
		t.Fatalf("want 2 findings each, got %d %d %d", len(a), len(b), len(c))
	}
	if a[0].Fingerprint != b[0].Fingerprint {
		t.Error("fingerprint not stable for the same key")
	}
	if a[0].Fingerprint != a[1].Fingerprint {
		t.Error("same secret in two files should share a fingerprint")
	}
	if a[0].Fingerprint == c[0].Fingerprint {
		t.Error("fingerprint should change with the key")
	}
	if want := fingerprint([]byte("key-one"), "github-token", []byte(f.githubClassic)); a[0].Fingerprint != want {
		t.Error("fingerprint is not HMAC-SHA256(key, rule_id:value)")
	}
	if strings.Contains(a[0].Fingerprint, f.githubClassic[4:12]) {
		t.Error("fingerprint contains part of the value")
	}
}

func TestEmptyKeyIsAnError(t *testing.T) {
	_, err := Scan(context.Background(), []string{t.TempDir()}, Options{})
	if !errors.Is(err, ErrNoFingerprintKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestDedupeWithinFile(t *testing.T) {
	f := newFakeSecrets(12)
	dir := t.TempDir()
	p := writeFile(t, filepath.Join(dir, "x.txt"), "a "+f.stripe+"\nb "+f.stripe+" "+f.stripe+"\n")
	got := scanDir(t, Options{}, dir)
	if len(got) != 1 || got[0].Path != p || got[0].Line != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestBinaryFileSkipped(t *testing.T) {
	f := newFakeSecrets(13)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "blob.bin"), "\x00\x01\x02 token "+f.githubClassic+"\n")
	writeFile(t, filepath.Join(dir, "late-nul.txt"), strings.Repeat("a", 9000)+"\x00\n"+f.githubClassic+"\n")
	got := scanDir(t, Options{}, dir)
	if len(got) != 1 || filepath.Base(got[0].Path) != "late-nul.txt" {
		t.Fatalf("only the file with a NUL after the first 8 KiB should be scanned, got %+v", got)
	}
}

func TestLargeFileSkipped(t *testing.T) {
	f := newFakeSecrets(14)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "big.txt"), f.githubClassic+"\n"+strings.Repeat("filler line\n", 200))
	writeFile(t, filepath.Join(dir, "small.txt"), f.githubClassic+"\n")
	got := scanDir(t, Options{MaxFileBytes: 1000}, dir)
	if len(got) != 1 || filepath.Base(got[0].Path) != "small.txt" {
		t.Fatalf("got %+v", got)
	}
	// Default limit is 1 MiB.
	writeFile(t, filepath.Join(dir, "huge.txt"), f.githubClassic+"\n"+strings.Repeat("z", int(DefaultMaxFileBytes)))
	got = scanDir(t, Options{}, dir)
	for _, g := range got {
		if filepath.Base(g.Path) == "huge.txt" {
			t.Fatal("file over 1 MiB scanned")
		}
	}
}

func TestLongLineStopsFile(t *testing.T) {
	f := newFakeSecrets(15)
	dir := t.TempDir()
	content := f.githubClassic + "\n" + strings.Repeat("y", maxLineBytes+10) + "\n" + f.stripe + "\n"
	writeFile(t, filepath.Join(dir, "long.txt"), content)
	got := scanDir(t, Options{MaxFileBytes: 4 << 20}, dir)
	if len(got) != 1 || got[0].RuleID != "github-token" {
		t.Fatalf("got %+v", got)
	}
}

func TestSymlinksNotFollowed(t *testing.T) {
	f := newFakeSecrets(16)
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	writeFile(t, filepath.Join(outside, "secret.env"), "GITHUB_TOKEN="+f.githubClassic+"\n")
	root := filepath.Join(base, "root")
	writeFile(t, filepath.Join(root, "readme.txt"), "nothing here\n")
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skip("symlinks not supported:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.env"), filepath.Join(root, "linkfile.env")); err != nil {
		t.Fatal(err)
	}
	if got := scanDir(t, Options{}, root); len(got) != 0 {
		t.Fatalf("followed a symlink: %+v", got)
	}

	// A root that is itself a symlink is walked, with paths under the root's name.
	rootLink := filepath.Join(base, "rootlink")
	if err := os.Symlink(outside, rootLink); err != nil {
		t.Fatal(err)
	}
	got := scanDir(t, Options{}, rootLink)
	if len(got) != 1 || got[0].Path != filepath.Join(rootLink, "secret.env") {
		t.Fatalf("got %+v", got)
	}
}

func TestSkipDirs(t *testing.T) {
	f := newFakeSecrets(17)
	root := t.TempDir()
	line := "GITHUB_TOKEN=" + f.githubClassic + "\n"
	writeFile(t, filepath.Join(root, "node_modules", "pkg", "a.env"), line)
	writeFile(t, filepath.Join(root, ".git", "config"), line)
	writeFile(t, filepath.Join(root, "Library", "Caches", "app", "c.env"), line)
	writeFile(t, filepath.Join(root, "Library", "Prefs", "d.env"), line)
	writeFile(t, filepath.Join(root, "src", "e.env"), line)

	got := scanDir(t, Options{goos: "darwin"}, root) // Library/Caches is skipped without a home on macOS
	var names []string
	for _, g := range got {
		names = append(names, filepath.Base(g.Path))
	}
	if !reflect.DeepEqual(names, []string{"d.env", "e.env"}) {
		t.Fatalf("default skips: got %v", names)
	}
	if got := scanDir(t, Options{SkipDirs: []string{}}, root); len(got) != 5 {
		t.Fatalf("empty SkipDirs should scan everything, got %d", len(got))
	}
	if got := scanDir(t, Options{SkipDirs: []string{"src"}}, root); len(got) != 4 {
		t.Fatalf("custom SkipDirs: got %d", len(got))
	}
	// A root named like a skip dir is still scanned.
	if got := scanDir(t, Options{}, filepath.Join(root, "node_modules")); len(got) != 1 {
		t.Fatalf("root in skip list: got %d", len(got))
	}
}

func TestOverlappingRootsScannedOnce(t *testing.T) {
	f := newFakeSecrets(18)
	base := t.TempDir()
	root := filepath.Join(base, "home")
	p1 := writeFile(t, filepath.Join(root, "a.env"), "GITHUB_TOKEN="+f.githubClassic+"\n")
	p2 := writeFile(t, filepath.Join(root, "sub", "b.env"), "STRIPE="+f.stripe+"\n")
	link := filepath.Join(base, "alias")
	linkOK := os.Symlink(root, link) == nil

	roots := []string{filepath.Join(root, "sub"), root, root + "/./"}
	if linkOK {
		roots = append(roots, link)
	}
	got := scanDir(t, Options{}, roots...)
	if len(got) != 2 || got[0].Path != p1 || got[1].Path != p2 {
		t.Fatalf("got %+v", got)
	}
}

// cancelAfter is a context whose Err turns to Canceled after n calls.
type cancelAfter struct {
	context.Context
	n atomic.Int64
}

func (c *cancelAfter) Err() error {
	if c.n.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func TestContextCancelStopsWalk(t *testing.T) {
	f := newFakeSecrets(19)
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		writeFile(t, filepath.Join(root, fmt.Sprintf("d%02d", i), "s.env"), "GITHUB_TOKEN="+f.githubClassic+"\n")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Scan(ctx, []string{root}, Options{FingerprintKey: testKey})
	if !errors.Is(err, context.Canceled) || len(got) != 0 {
		t.Fatalf("pre-cancelled: %d findings, err %v", len(got), err)
	}

	c := &cancelAfter{Context: context.Background()}
	c.n.Store(20)
	got, err = Scan(c, []string{root}, Options{FingerprintKey: testKey})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(got) == 0 || len(got) >= 50 {
		t.Fatalf("expected a partial result, got %d findings", len(got))
	}
}

func TestDeterministicOrder(t *testing.T) {
	f := newFakeSecrets(20)
	root := t.TempDir()
	for _, n := range []string{"z.env", "a.env", "m/x.env"} {
		writeFile(t, filepath.Join(root, n), "SLACK="+f.slack+"\nGITHUB_TOKEN="+f.githubClassic+" "+f.stripe+"\n")
	}
	first := scanDir(t, Options{}, root)
	for i := 0; i < 3; i++ {
		if again := scanDir(t, Options{}, root); !reflect.DeepEqual(first, again) {
			t.Fatal("order changed between scans")
		}
	}
	if !sort.SliceIsSorted(first, func(i, j int) bool {
		a, b := first[i], first[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	}) {
		t.Fatal("findings not sorted by path, line, rule id")
	}
	if len(first) != 9 {
		t.Fatalf("got %d findings, want 9", len(first))
	}
}

func TestMissingRootIgnored(t *testing.T) {
	if got := scanDir(t, Options{}, filepath.Join(t.TempDir(), "nope")); len(got) != 0 {
		t.Fatal("findings from a missing root")
	}
}

func TestSingleFileRoot(t *testing.T) {
	f := newFakeSecrets(21)
	p := writeFile(t, filepath.Join(t.TempDir(), "one.env"), "GITHUB_TOKEN="+f.githubClassic+"\n")
	got := scanDir(t, Options{}, p)
	if len(got) != 1 || got[0].Path != p {
		t.Fatalf("got %+v", got)
	}
}

func BenchmarkScan(b *testing.B) {
	f := newFakeSecrets(30)
	root := b.TempDir()
	filler := strings.Repeat("func handler(w http.ResponseWriter, r *http.Request) { log.Printf(\"request %s\", r.URL) }\n", 400)
	for i := 0; i < 100; i++ {
		content := filler
		if i%10 == 0 {
			content += allSecretsFile(f)
		}
		writeFile(b, filepath.Join(root, fmt.Sprintf("pkg%d", i%7), fmt.Sprintf("f%03d.go", i)), content)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Scan(context.Background(), []string{root}, Options{FingerprintKey: testKey}); err != nil {
			b.Fatal(err)
		}
	}
}
