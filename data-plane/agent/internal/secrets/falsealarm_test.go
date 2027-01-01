package secrets

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Lines the broad rule reported in public code (Python packages, editor extensions and an
// open-source agent repo) before the reject_code_values checks. None holds a secret.
var publicCodeFalseAlarms = []struct{ file, line string }{
	{"a.py", "    max_tokens=_compressor_max_tokens, compressor_cls=ContextCompressor,"},
	{"a.py", "    tokens=_preflight_tokens, threshold=_compressor.threshold_tokens"},
	{"a.py", "        token = _windows_gateway_resume"},
	{"a.py", "    has_configured_password = _configured_password is not None"},
	{"a.py", `_STREAK_TOKENS_ATTR = "_empty_streak_input_tokens"`},
	{"a.py", `REQUEST_REASONING_TOKENS = "_replayed_reasoning_tokens"`},
	{"a.py", `    "token": "current-password",`},
	{"a.py", `    "api_key": "moa-virtual-provider", "api_mode": "chat_completions"}`},
	{"a.py", `        self.api_key = "moa-virtual-provider"`},
	{"a.py", `ANON_SECRET_HEADER = "x-anonymous-api-secret"`},
	{"a.py", `BRIDGE_TOKEN_HEADER = "x-raft-bridge-token"`},
	{"a.py", `TOKENS_NAME = "gateway-connection-tokens.json"`},
	{"a.py", `_ROOM_GRANT_SECRET_FILE = ".room-link-grant-secret"`},
	{"a.py", `    raw_secret = "gitlab-legacy-token"`},
	{"a.py", `    api_key="local-fixture-key", enabled_toolsets=["terminal"], max_iterations=1,`},
	{"a.py", `_TEX_DISPLAY_TOKEN = "HERMESTEXDISPLAY%dHERMESTEXEND"`},
	{"a.py", `    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",`},
	{"a.py", `SERVICE_ACCOUNT_TOKEN_TYPE = "urn:k8s:params:oauth:token-type:serviceaccount"`},
	{"a.py", `    "node_publish_secret_ref": "nodePublishSecretRef",`},
	{"a.py", `    "image_pull_secrets": "imagePullSecrets",`},
	{"a.py", `    "service_account_token_in_secrets": "serviceAccountTokenInSecrets",`},
	{"a.py", `    "secret_ref": "V1LocalObjectReference",`},
	{"a.py", `    "account_tokens": "AccountTokenService"`},
	{"a.py", `    "confirmation_secret": ConfirmationSecret,`},
	{"a.py", `    secret: _CookieSecretTypes,`},
	{"a.py", `    special_tokens: SpecialTokensConfig | None`},
	{"a.py", `    input_tokens_details: InputTokensDetails`},
	{"a.ts", `  token: config.remote?.token,`},
	{"a.ts", `  token: profileConfig?.token`},
	{"a.ts", `  tokenPreview: saved?.tokenPreview ?? null`},
	{"a.ts", `  clearTokens: _clearNativeTokens,`},
	{"a.ts", `  storeTokens: _storeNativeTokens,`},
	{"a.ts", `  startRouteToken: startingRouteToken,`},
	{"a.ts", `  cancellationToken: packager?.info?.cancellationToken,`},
	{"a.tsx", `        onApiKeyDraftChange={setApiKeyDraft}`},
	{"a.tsx", `  onSecretSubmit={actions.answerSecret}`},
	{"a.tsx", `  reasoningTokens={msg.thinkingTokens}`},
	{"a.ts", `  tokens: Pick<NativeTokenSet, 'expiresAt'>,`},
	{"a.ts", "  redactSecrets: '\u691c\u51fa\u3057\u305f\u30b7\u30fc\u30af\u30ec\u30c3\u30c8\u3092\u3001\u53ef\u80fd\u306a\u9650\u308a\u30e2\u30c7\u30eb\u304b\u3089',"},
	{"a.json", `  "tokensIntro": "src/app/redesign/tokens \u4e2d\u7684\u5168\u90e8\u4ee4\u724c",`},
}

func TestBroadRuleSkipsPublicCodeFalseAlarms(t *testing.T) {
	dir := t.TempDir()
	for i, c := range publicCodeFalseAlarms {
		writeFile(t, filepath.Join(dir, string(rune('a'+i/26))+string(rune('a'+i%26)), c.file), c.line+"\n")
	}
	for _, f := range scanDir(t, Options{}, dir) {
		b, _ := os.ReadFile(f.Path)
		t.Errorf("%s reported on %q", f.RuleID, strings.TrimSpace(string(b)))
	}
}

func TestBroadRuleStillFindsSecrets(t *testing.T) {
	f := newFakeSecrets(7)
	g := newGen(8)
	mixed := g.s(alnum, 32)
	dir := t.TempDir()
	cases := map[string]string{
		".env":                "DB_PASSWORD=" + mixed + "\n",
		"deploy.sh":           "export DB_PASSWORD=" + mixed + "\n",
		"config.yaml":         "  api_key: " + mixed + "\n",
		"settings.json":       `  "client_secret": "` + mixed + `",` + "\n",
		"app/settings.py":     `SECRET_KEY = "` + f.genericValue + `"` + "\n",
		"web/src/client.ts":   `  apiToken: '` + mixed + `',` + "\n",
		"notes/passwords.txt": "vpn_password: " + mixed + "\n",
	}
	for rel, content := range cases {
		writeFile(t, filepath.Join(dir, rel), content)
	}
	got := map[string]bool{}
	for _, fd := range scanDir(t, Options{}, dir) {
		if fd.RuleID == "generic-secret-assignment" {
			rel, _ := filepath.Rel(dir, fd.Path)
			got[rel] = true
		}
	}
	for rel := range cases {
		if !got[rel] {
			t.Errorf("%s: secret not found", rel)
		}
	}
}

// Random values in the shapes the broad rule sees must never be dropped by the new checks,
// quoted or not, in source files or not (unquoted values in source files are the one
// exception, by design).
func TestCodeValueChecksKeepRandomValues(t *testing.T) {
	shapes := []struct {
		name     string
		alphabet string
	}{
		{"alnum", alnum},
		{"alnum+symbols", alnum + "!@%^&*#"},
		{"base64", b64},
		{"base64url", alnum + "-_"},
		{"hex lower", "0123456789abcdef"},
		{"lower+digits", "abcdefghijklmnopqrstuvwxyz0123456789"},
	}
	n := 20000
	if v, err := strconv.Atoi(os.Getenv("DATASHIELD_FILTER_DRAWS")); err == nil && v > 0 {
		n = v
	}
	if testing.Short() {
		n = 2000
	}
	for i, sh := range shapes {
		r := rand.New(rand.NewPCG(uint64(i)+101, 0x5eed))
		hits := 0
		var example string
		for k := 0; k < n; k++ {
			b := make([]byte, 16+r.IntN(49))
			for j := range b {
				b[j] = sh.alphabet[r.IntN(len(sh.alphabet))]
			}
			if rejectCodeValue(b, true, true) || rejectCodeValue(b, false, false) {
				hits++
				example = string(b)
			}
		}
		if hits > 0 {
			t.Errorf("%s: %d of %d random values dropped (for example %q)", sh.name, hits, n, example)
		}
	}
}

// The macOS lists; TestDefaultSkipsPerOS covers Linux and Windows.
func TestDefaultSkipsDownloadedCode(t *testing.T) {
	home := t.TempDir()
	mixed := newGen(9).s(alnum, 32)
	secret := "DB_PASSWORD=" + mixed + "\n"
	skipped := []string{
		".cache/uv/archive-v0/x/pkg/conf.env",
		".cache/pip/http/conf.env",
		".cache/huggingface/hub/models--x/conf.env",
		".local/share/uv/python/lib/conf.env",
		".pyenv/versions/3.12.0/lib/conf.env",
		"anaconda3/pkgs/x/conf.env",
		".npm/_cacache/conf.env",
		"go/pkg/mod/example.com/x/conf.env",
		".cargo/registry/src/x/conf.env",
		".gradle/caches/x/conf.env",
		".m2/repository/x/conf.env",
		".lmstudio/extensions/backends/x/conf.env",
		"Library/Android/sdk/tools/conf.env",
		"Library/Arduino15/packages/x/conf.env",
		"Library/Developer/Xcode/conf.env",
		"Library/Caches/x/conf.env",
		".vscode/extensions/ms-python.python/conf.env",
		".antigravity-ide/extensions/ms-python.python/conf.env",
		"code/app/.venv/lib/python3.12/site-packages/x/conf.env",
		"code/app/node_modules/x/conf.env",
		".codex/.tmp/plugins/plugins/x/conf.env",
		".claude/plugins/marketplaces/x/plugins/y/conf.env",
		".claude/plugins/cache/x/conf.env",
		".hermes/hermes-agent/agent/conf.env",
		"Library/Application Support/Google/Chrome/Default/Extensions/abc/1.0_0/conf.env",
		"Library/Application Support/BraveSoftware/Brave-Browser/Profile 2/Extensions/abc/conf.env",
		"Library/Application Support/Firefox/Profiles/p.default/extensions/x/conf.env",
	}
	kept := []string{
		".cache/huggingface/token.env",
		".cache/other-tool/conf.env",
		".config/gh/conf.env",
		".android/conf.env",
		".aws/conf.env",
		"Library/Containers/com.example.vpn/Data/conf.env",
		"Library/Application Support/x/conf.env",
		".cursor/extensions/conf.env", // no extensions.json: not an editor extensions folder
		"code/app/conf.env",
		".codex/conf.env",
		".claude/plugins/conf.env",
		".hermes/conf.env",
		"Library/Application Support/Google/Chrome/Default/Local Extension Settings/abc/conf.env",
		"Library/Application Support/Other/Extensions/conf.env", // no browser profile next to it
	}
	for _, rel := range append(append([]string{}, skipped...), kept...) {
		writeFile(t, filepath.Join(home, rel), secret)
	}
	writeFile(t, filepath.Join(home, ".vscode/extensions/extensions.json"), "[]\n")
	writeFile(t, filepath.Join(home, ".antigravity-ide/extensions/extensions.json"), "[]\n")
	writeFile(t, filepath.Join(home, "Library/Application Support/Google/Chrome/Default/Preferences"), "{}\n")
	writeFile(t, filepath.Join(home, "Library/Application Support/BraveSoftware/Brave-Browser/Profile 2/Preferences"), "{}\n")
	writeFile(t, filepath.Join(home, "Library/Application Support/Firefox/Profiles/p.default/prefs.js"), "// prefs\n")

	var reasons []string
	opt := Options{goos: "darwin", Home: home, OnSkip: func(dir string, why SkipReason) {
		rel, _ := filepath.Rel(home, dir)
		reasons = append(reasons, rel+"="+string(why))
	}}
	got := relPaths(home, scanDir(t, opt, home))
	sort.Strings(kept)
	if strings.Join(got, "\n") != strings.Join(kept, "\n") {
		t.Errorf("found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(kept, "\n"))
	}
	for _, r := range reasons {
		if !strings.HasSuffix(r, "="+string(SkipDownloaded)) {
			t.Errorf("skip reason %s, want %s", r, SkipDownloaded)
		}
	}
	if len(reasons) == 0 {
		t.Error("OnSkip was never called")
	}

	// A root inside a skipped folder is still scanned.
	root := filepath.Join(home, ".cache/uv/archive-v0")
	if got := scanDir(t, Options{goos: "darwin", Home: home}, root); len(got) != 1 {
		t.Errorf("root inside a skipped folder: got %d findings, want 1", len(got))
	}
	// An empty SkipDirs scans everything, downloaded code included.
	if got := scanDir(t, Options{goos: "darwin", Home: home, SkipDirs: []string{}}, home); len(got) != len(skipped)+len(kept) {
		t.Errorf("empty SkipDirs: got %d findings, want %d", len(got), len(skipped)+len(kept))
	}
	// ExtraSkipDirs adds to the defaults and is reported as custom.
	var custom int
	opt = Options{goos: "darwin", Home: home, ExtraSkipDirs: []string{"Library/Containers"}, OnSkip: func(_ string, why SkipReason) {
		if why == SkipCustom {
			custom++
		}
	}}
	if got := scanDir(t, opt, home); len(got) != len(kept)-1 || custom != 1 {
		t.Errorf("ExtraSkipDirs: got %d findings and %d custom skips, want %d and 1", len(got), custom, len(kept)-1)
	}
}

func TestTestAndDocsFilesInProjects(t *testing.T) {
	f := newFakeSecrets(11)
	mixed := newGen(12).s(alnum, 32)
	home := t.TempDir()
	proj := filepath.Join(home, "code", "agent")
	writeFile(t, filepath.Join(proj, "pyproject.toml"), "[project]\nname = \"agent\"\n")
	pem := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + strings.Join(f.pemBody, "\n") + "\n-----END " + "OPENSSH PRIVATE KEY-----\n"

	writeFile(t, filepath.Join(proj, "tests", "gateway", "test_slack.py"), `TOKEN = "`+f.slack+`"`+"\n")
	writeFile(t, filepath.Join(proj, "src", "client.test.ts"), `const key = "`+f.openaiProj+`";`+"\n")
	writeFile(t, filepath.Join(proj, "docs", "setup.md"), "OPENAI_API_KEY="+f.openaiProj+"\nDB_PASSWORD="+mixed+"\n")
	writeFile(t, filepath.Join(proj, "tests", "fixtures", "id_test"), pem)
	writeFile(t, filepath.Join(proj, "src", "app.env"), "SLACK_TOKEN="+f.slack+"\n")
	// Personal notes, not in a project: full severity, broad rule on.
	writeFile(t, filepath.Join(home, "Desktop", "notes", "docs", "todo.md"), "slack "+f.slack+"\nDB_PASSWORD="+mixed+"\n")

	type key struct{ rel, rule, sev string }
	var got []key
	for _, fd := range scanDir(t, Options{Home: home}, home) {
		rel, _ := filepath.Rel(home, fd.Path)
		got = append(got, key{filepath.ToSlash(rel), fd.RuleID, fd.Severity})
	}
	want := []key{
		{"Desktop/notes/docs/todo.md", "generic-secret-assignment", "medium"},
		{"Desktop/notes/docs/todo.md", "slack-token", "high"},
		{"code/agent/docs/setup.md", "openai-api-key", "low"},
		{"code/agent/src/app.env", "slack-token", "high"},
		{"code/agent/src/client.test.ts", "openai-api-key", "low"},
		{"code/agent/tests/fixtures/id_test", "private-key", "high"},
		{"code/agent/tests/gateway/test_slack.py", "slack-token", "low"},
	}
	sort.Slice(got, func(i, j int) bool {
		if got[i].rel != got[j].rel {
			return got[i].rel < got[j].rel
		}
		return got[i].rule < got[j].rule
	})
	if len(got) != len(want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

// TestSeverityByPlace: AI-tool login files and .env files make broad-rule findings high,
// Jupyter's runtime folder makes every finding low, and fingerprint-style names are skipped.
func TestSeverityByPlace(t *testing.T) {
	home := t.TempDir()
	g := newGen(11)
	v := func() string { return g.s(alnum, 32) }
	openai := "sk-proj-" + g.s(alnum, 48) + "T3BlbkFJ" + g.s(alnum, 48)
	files := map[string]string{
		".codex/auth.json":                "{\n  \"tokens\": {\n    \"access_token\": \"" + v() + "\"\n  }\n}\n",
		".hermes/auth.json":               "{\n  \"refresh_token\": \"" + v() + "\",\n  \"secret_fingerprint\": \"" + g.s(hexDigits, 64) + "\"\n}\n",
		"code/app/.env":                   "API_TOKEN=" + v() + "\n",
		"code/app/.env.local":             "API_TOKEN=" + v() + "\n",
		"code/app/.env.example":           "API_TOKEN=" + v() + "\n",
		"notes/conf.env":                  "API_TOKEN=" + v() + "\n",
		"notes/state.json":                "{\"token_hash\": \"" + g.s(hexDigits, 64) + "\"}\n",
		"Library/Jupyter/runtime/jp.json": "{\n  \"token\": \"" + g.s(hexDigits, 48) + "\",\n  \"OPENAI_API_KEY\": \"" + openai + "\"\n}\n",
	}
	for rel, body := range files {
		writeFile(t, filepath.Join(home, rel), body)
	}
	writeFile(t, filepath.Join(home, "code/app/package.json"), "{}\n")

	sev := func(fs []Finding) []string {
		var out []string
		for _, f := range fs {
			rel, _ := filepath.Rel(home, f.Path)
			out = append(out, rel+" "+f.RuleID+" "+f.Severity)
		}
		sort.Strings(out)
		return out
	}
	want := []string{
		".codex/auth.json generic-secret-assignment high",
		".hermes/auth.json generic-secret-assignment high",
		"Library/Jupyter/runtime/jp.json generic-secret-assignment low",
		"Library/Jupyter/runtime/jp.json openai-api-key low",
		"code/app/.env generic-secret-assignment high",
		"code/app/.env.example generic-secret-assignment medium",
		"code/app/.env.local generic-secret-assignment high",
		"notes/conf.env generic-secret-assignment medium",
	}
	if got := sev(scanDir(t, Options{Home: home}, home)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Without a home folder the login-file and Jupyter lists can't apply; .env still does.
	got := sev(scanDir(t, Options{}, home))
	for _, line := range got {
		if strings.HasPrefix(line, ".codex/auth.json") && !strings.HasSuffix(line, " medium") {
			t.Errorf("no home: %s, want medium", line)
		}
		if strings.HasPrefix(line, "code/app/.env ") && !strings.HasSuffix(line, " high") {
			t.Errorf("no home: %s, want high", line)
		}
	}
}

func TestIsEnvFile(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, ".env.local": true, ".env.production": true, ".ENV": true,
		".env.example": false, ".env.sample": false, ".env.template": false, ".env.dist": false,
		"local.env": false, "conf.env": false, ".envrc": false, ".env.": false,
	} {
		if got := isEnvFile(filepath.Join("/x", name)); got != want {
			t.Errorf("isEnvFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func relPaths(base string, fs []Finding) []string {
	var out []string
	for _, f := range fs {
		rel, _ := filepath.Rel(base, f.Path)
		out = append(out, filepath.ToSlash(rel))
	}
	sort.Strings(out)
	return out
}
