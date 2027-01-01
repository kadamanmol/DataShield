package secrets

import (
	"path/filepath"
	"strings"
)

// Where a file sits can change how much a broad-rule finding matters (see README.md,
// "Severity by place"):
//   - AI-tool login files and .env files hold live keys, so broad-rule findings there are high;
//   - Jupyter's runtime folder holds tokens for a local server that stop working when it
//     closes, so every finding there is low.
// Project tests and docs come first (context.go): a .env under tests/ keeps their rules.

// aiLoginFiles are the login files AI tools keep under the home folder.
var aiLoginFiles = []string{
	".codex/auth.json",
	".hermes/auth.json",
	".claude/.credentials.json",
	".gemini/oauth_creds.json",
	".qwen/oauth_creds.json",
}

// lowSeverityHomeDirs: every finding under these folders is low.
var lowSeverityHomeDirs = []string{
	"Library/Jupyter/runtime",
	".local/share/jupyter/runtime",
	"AppData/Roaming/jupyter/runtime",
}

// envExampleStages are .env.<stage> names that hold examples, not keys.
var envExampleStages = map[string]bool{"example": true, "sample": true, "template": true, "dist": true}

// isEnvFile reports .env and .env.<stage> (.env.local, .env.production), but not .env.example.
func isEnvFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if base == ".env" {
		return true
	}
	stage, ok := strings.CutPrefix(base, ".env.")
	return ok && stage != "" && !envExampleStages[stage]
}

// placeSeverity holds the home-relative lists as absolute paths.
type placeSeverity struct {
	loginFiles map[string]bool
	lowDirs    []string
}

func newPlaceSeverity(home string) placeSeverity {
	ps := placeSeverity{loginFiles: map[string]bool{}}
	if home == "" {
		return ps
	}
	for _, f := range aiLoginFiles {
		ps.loginFiles[filepath.Join(home, filepath.FromSlash(f))] = true
	}
	for _, d := range lowSeverityHomeDirs {
		ps.lowDirs = append(ps.lowDirs, filepath.Join(home, filepath.FromSlash(d)))
	}
	return ps
}

// broadRuleHigh reports a file where broad-rule findings are high.
func (ps placeSeverity) broadRuleHigh(path string) bool {
	return ps.loginFiles[path] || isEnvFile(path)
}

// allLow reports a file where every finding is low.
func (ps placeSeverity) allLow(path string) bool {
	for _, d := range ps.lowDirs {
		if strings.HasPrefix(path, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
