package secrets

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Downloaded code: folders a package manager, editor, app or SDK filled with other people's code.
// Secrets the user made don't live there, and these folders hold most of the files on a
// developer's computer, so they are skipped when Options.SkipDirs is nil (see README.md). Some
// lists depend on the operating system: where caches, trash, temporary files and browser
// profiles live differs between macOS, Windows and Linux.

// defaultSkipNames are skipped wherever they appear (a whole folder name): git's own data and
// Python's byte code, then installed packages.
var (
	housekeepingSkipNames = []string{".git", "__pycache__"}
	downloadedSkipNames   = []string{"node_modules", ".venv", "venv", "site-packages", "dist-packages"}
	defaultSkipNames      = append(append([]string{}, housekeepingSkipNames...), downloadedSkipNames...)
)

// commonSkipHomePaths are skipped on every system when they sit at this path under the home
// folder. Folders where real keys live (.config, .ssh, .aws, .android, Library/Containers,
// Library/Application Support, AppData/Roaming) are deliberately not listed.
var commonSkipHomePaths = []string{
	// Python packages and tools
	".local/share/uv", ".local/pipx/venvs", ".pyenv/versions",
	"anaconda3/pkgs", "miniconda3/pkgs", ".conda/pkgs",
	// package caches
	".cache/uv", ".cache/pip", ".cache/pypoetry", ".cache/huggingface/hub", ".cache/go-build",
	".cache/ms-playwright", ".npm", ".pnpm-store", ".yarn/cache", "go/pkg/mod", ".cargo/registry",
	".rustup", ".gradle/caches", ".m2/repository",
	// app extensions that are not VS Code style
	".lmstudio/extensions",
	// AI tools' plugin downloads and installed code (their settings and logins stay scanned)
	".codex/.tmp", ".claude/plugins/marketplaces", ".claude/plugins/cache", ".hermes/hermes-agent",
}

// osSkipHomePaths are skipped under the home folder on one system only. On macOS only named
// parts of ~/.cache are skipped (the rest may hold a tool's keys); Linux and Windows programs use
// ~/.cache for caches only (XDG), so it is skipped whole there.
var osSkipHomePaths = map[string][]string{
	"darwin": {
		"Library/Caches",
		// SDKs
		"Library/Android/sdk", "Library/Arduino15/packages", "Library/Developer",
	},
	"linux": {
		".cache", ".local/share/Trash",
		// snap and flatpak apps' own folders and installed runtimes
		"snap", ".var/app", ".local/share/flatpak",
		// SDKs
		"Android/Sdk",
	},
	"windows": {
		"AppData/Local/Temp", ".cache",
		// package caches
		"AppData/Local/npm-cache", "AppData/Local/pip/Cache", "AppData/Local/uv/cache",
		"AppData/Local/pypoetry/Cache", "AppData/Local/go-build", "AppData/Local/Yarn/Cache",
		"AppData/Local/pnpm/store", "AppData/Local/pnpm-cache", "AppData/Local/ms-playwright",
		"AppData/Local/NuGet", ".nuget/packages", "scoop/apps", "scoop/cache",
		// installed programs (Cursor, VS Code, ...) and Store app stubs
		"AppData/Local/Programs", "AppData/Local/Microsoft/WindowsApps",
		// SDKs
		"AppData/Local/Android/Sdk",
	},
}

// editorExtensionsMarker marks a VS Code style extensions folder (VS Code, Cursor, Windsurf,
// Antigravity and other forks): <home>/.<editor>/extensions/extensions.json.
const editorExtensionsMarker = "extensions.json"

// browserSupportDirs hold browser profiles, per system. A browser's extension code sits in
// Extensions next to a Chromium profile's Preferences file (Chrome, Brave, Edge, Arc, Vivaldi,
// Chromium), or in extensions next to a Firefox profile's prefs.js. Extension storage (Local
// Extension Settings) is not skipped: extensions keep tokens there.
var browserSupportDirs = map[string][]string{
	"darwin":  {"Library/Application Support"},
	"linux":   {".config", ".mozilla"},
	"windows": {"AppData/Local", "AppData/Roaming"},
}

var browserExtensionDirs = map[string]string{"Extensions": "Preferences", "extensions": "prefs.js"}

// SkipReason says why a folder was skipped; it is reported by Options.OnSkip.
type SkipReason string

const (
	SkipDownloaded   SkipReason = "downloaded-code" // packages, caches, editor extensions, SDKs
	SkipHousekeeping SkipReason = "housekeeping"    // .git, __pycache__
	SkipCustom       SkipReason = "custom"          // Options.SkipDirs or Options.ExtraSkipDirs
	SkipPhotoLibrary SkipReason = "photos-library"  // the Photos app's library (*.photoslibrary)
)

type skipper struct {
	housekeep []string // whole folder names
	names     []string // whole folder names or path suffixes ("Library/Caches")
	homePaths []string // absolute paths
	home      string   // cleaned home folder; "" when unknown
	editorExt bool     // skip <home>/.<editor>/extensions holding extensions.json
	browsers  []string // absolute folders holding browser profiles; none when home is unknown
	foldCase  bool     // Windows: paths compare without case
	custom    []string // suffixes from the user; reported as SkipCustom
	photosLib bool     // skip *.photoslibrary packages (on with the default skips)
}

// defaultSkipHomePaths are the home-relative folders skipped by default on goos.
func defaultSkipHomePaths(goos string) []string {
	return append(append([]string{}, commonSkipHomePaths...), osSkipHomePaths[goos]...)
}

func newSkipper(opt Options) *skipper {
	goos := opt.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	s := &skipper{foldCase: goos == "windows"}
	if opt.Home != "" {
		s.home = filepath.Clean(opt.Home)
	}
	if opt.SkipDirs == nil {
		s.photosLib = true
		s.housekeep = normalizeSkipDirs(housekeepingSkipNames)
		s.names = normalizeSkipDirs(downloadedSkipNames)
		if s.home != "" {
			for _, p := range defaultSkipHomePaths(goos) {
				s.homePaths = append(s.homePaths, filepath.Join(s.home, filepath.FromSlash(p)))
			}
			s.editorExt = true
			for _, d := range browserSupportDirs[goos] {
				s.browsers = append(s.browsers, filepath.Join(s.home, filepath.FromSlash(d)))
			}
		} else if goos == "darwin" {
			// Without a home folder, keep the old behaviour for Library/Caches.
			s.names = append(s.names, normalizeSkipDirs([]string{"Library/Caches"})...)
		}
	} else {
		s.custom = normalizeSkipDirs(opt.SkipDirs)
	}
	s.custom = append(s.custom, normalizeSkipDirs(opt.ExtraSkipDirs)...)
	return s
}

func hasSuffixDir(path, d string) bool {
	return path == d || strings.HasSuffix(path, string(filepath.Separator)+d)
}

// skip reports whether a folder (never a root) is skipped, and why.
func (s *skipper) skip(path string) (bool, SkipReason) {
	for _, d := range s.custom {
		if hasSuffixDir(path, d) {
			return true, SkipCustom
		}
	}
	for _, d := range s.housekeep {
		if hasSuffixDir(path, d) {
			return true, SkipHousekeeping
		}
	}
	if s.photosLib && strings.HasSuffix(strings.ToLower(path), ".photoslibrary") {
		return true, SkipPhotoLibrary
	}
	for _, d := range s.names {
		if hasSuffixDir(path, d) {
			return true, SkipDownloaded
		}
	}
	for _, p := range s.homePaths {
		if path == p || (s.foldCase && strings.EqualFold(path, p)) {
			return true, SkipDownloaded
		}
	}
	if s.editorExt && s.home != "" && filepath.Base(path) == "extensions" {
		parent := filepath.Dir(path)
		if filepath.Dir(parent) == s.home && strings.HasPrefix(filepath.Base(parent), ".") {
			if fi, err := os.Stat(filepath.Join(path, editorExtensionsMarker)); err == nil && fi.Mode().IsRegular() {
				return true, SkipDownloaded
			}
		}
	}
	for _, b := range s.browsers {
		if isBrowserExtensions(path, b) {
			return true, SkipDownloaded
		}
	}
	return false, ""
}

// isBrowserExtensions reports a browser profile's extension code folder under support.
func isBrowserExtensions(path, support string) bool {
	marker, ok := browserExtensionDirs[filepath.Base(path)]
	if !ok || !strings.HasPrefix(path, support+string(filepath.Separator)) {
		return false
	}
	fi, err := os.Stat(filepath.Join(filepath.Dir(path), marker))
	return err == nil && fi.Mode().IsRegular()
}
