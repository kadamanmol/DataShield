package secrets

import (
	"os"
	"path/filepath"
	"strings"
)

// Test and documentation files inside a code project hold many made-up keys. In them the
// broad rule (generic-secret-assignment) is off and the other rules report low, except
// private keys, which stay at their own severity (see README.md). Personal notes are not
// covered: a file counts only when a folder above it holds a project marker.

var testDocDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "fixtures": true,
	"testdata": true, "docs": true, "examples": true, "samples": true, "i18n": true, "locales": true,
}

// projectMarkers make a folder (and everything under it) a code project.
var projectMarkers = []string{".git", "package.json", "pyproject.toml", "go.mod", "Cargo.toml"}

// keepSeverityInTests: rules whose findings keep their severity in test and docs files.
var keepSeverityInTests = map[string]bool{"private-key": true, "gcp-service-account-key": true}

// isTestFileName reports test_*.py, *_test.go, *.test.ts, *.spec.js and the like.
func isTestFileName(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "test_") {
		return true
	}
	ext := filepath.Ext(lower)
	base := strings.TrimSuffix(lower, ext)
	return ext != "" && (strings.HasSuffix(base, "_test") || strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".spec"))
}

// testDocPath reports whether a file path looks like a test or documentation file
// (a folder named in testDocDirs, or a test file name), without the project check.
func testDocPath(path string) bool {
	if isTestFileName(filepath.Base(path)) {
		return true
	}
	for _, part := range strings.Split(filepath.Dir(path), string(filepath.Separator)) {
		if testDocDirs[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

// projectCache remembers which folders are inside a code project.
type projectCache map[string]bool

// inProject reports whether dir or a folder above it holds a project marker. The search stops
// at stop (the home folder) when it is set, and never goes above the file system root.
func (c projectCache) inProject(dir, stop string) bool {
	var walked []string
	result := false
	for d := dir; ; {
		if v, ok := c[d]; ok {
			result = v
			break
		}
		walked = append(walked, d)
		if hasProjectMarker(d) {
			result = true
			break
		}
		parent := filepath.Dir(d)
		if parent == d || (stop != "" && d == stop) {
			break
		}
		d = parent
	}
	for _, d := range walked {
		c[d] = result
	}
	return result
}

func hasProjectMarker(dir string) bool {
	for _, m := range projectMarkers {
		if _, err := os.Lstat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

// codeExtensions are source files where a hard-coded secret is a quoted literal; an unquoted
// value there is a variable or an expression.
var codeExtensions = map[string]bool{
	".py": true, ".pyi": true, ".ts": true, ".tsx": true, ".js": true, ".mjs": true, ".cjs": true,
	".jsx": true, ".java": true, ".go": true, ".rb": true, ".kt": true, ".kts": true, ".swift": true,
	".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".rs": true, ".cs": true,
	".php": true, ".scala": true, ".dart": true,
}

func isCodeFile(path string) bool {
	return codeExtensions[strings.ToLower(filepath.Ext(path))]
}
