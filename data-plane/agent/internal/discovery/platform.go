package discovery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// osLayer is what discovery knows about the computer it looks at: its operating system (which
// decides where each tool keeps its files and how paths are written), its environment and its
// files. Production code always uses hostOS(). Tests inject another one so the Windows layout
// runs on Linux and macOS too: Windows paths are then handled by winClean and friends below, and
// files are read from under root, where C:\Users\u stands at <root>/C/Users/u.
type osLayer struct {
	goos   string              // "darwin", "linux", "windows", ...
	getenv func(string) string // the environment; nil reads none
	root   string              // simulated Windows only: the host folder standing for all drives
}

func hostOS() osLayer { return osLayer{goos: runtime.GOOS, getenv: os.Getenv} }

func (o osLayer) windows() bool { return o.goos == "windows" }

// winSyntax: paths are Windows paths, either because the layout is Windows or because this
// computer is (tests read a Mac layout on Windows too).
func (o osLayer) winSyntax() bool { return o.windows() || runtime.GOOS == "windows" }

// simulated: Windows paths on a computer that is not Windows (tests only).
func (o osLayer) simulated() bool { return o.windows() && runtime.GOOS != "windows" }

func (o osLayer) env(name string) string {
	if o.getenv == nil {
		return ""
	}
	return strings.TrimSpace(o.getenv(name))
}

// Path syntax. On the real operating system these are path/filepath's; a simulated Windows uses
// the win* functions, which follow filepath's Windows rules for the paths configs hold.

func (o osLayer) sep() string {
	if o.windows() {
		return `\`
	}
	return string(filepath.Separator)
}

func (o osLayer) join(elem ...string) string {
	if o.simulated() {
		return winJoin(elem...)
	}
	return filepath.Join(elem...)
}

func (o osLayer) clean(p string) string {
	if o.simulated() {
		return winClean(p)
	}
	return filepath.Clean(p)
}

func (o osLayer) isAbs(p string) bool {
	if o.simulated() {
		return winIsAbs(p)
	}
	return filepath.IsAbs(p)
}

func (o osLayer) base(p string) string {
	if o.windows() {
		return winBase(p) // also right on real Windows, and splits on both / and \
	}
	return filepath.Base(p)
}

func (o osLayer) dir(p string) string {
	if o.simulated() {
		return winDir(p)
	}
	return filepath.Dir(p)
}

func (o osLayer) abs(p string) (string, error) {
	if o.simulated() {
		if !winIsAbs(p) {
			return "", errors.New("not an absolute Windows path")
		}
		return winClean(p), nil
	}
	return filepath.Abs(p)
}

// canon is clean plus, on Windows, an upper-case drive letter: configs and Cursor's URIs write
// c: and C: for the same folder, and reports must not list it twice.
func (o osLayer) canon(p string) string {
	p = o.clean(p)
	if o.winSyntax() && len(p) >= 2 && p[1] == ':' && isLetter(p[0]) {
		p = strings.ToUpper(p[:1]) + p[1:]
	}
	return p
}

// samePath compares two cleaned paths the way the file system does: without case on Windows.
func (o osLayer) samePath(a, b string) bool {
	if o.windows() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// isRoot reports whether p is the root of a disk: / or, on Windows, C:\ (any drive) or a share.
func (o osLayer) isRoot(p string) bool {
	p = o.clean(p)
	if !o.windows() {
		return p == string(filepath.Separator)
	}
	v := winVolume(p)
	return v != "" && (p == v+`\` || (strings.HasPrefix(v, `\\`) && p == v))
}

// File access.

// host is the path to open for p: p itself, or in a simulated Windows the file under root.
func (o osLayer) host(p string) string {
	if !o.simulated() {
		return p
	}
	p = winClean(p)
	v := winVolume(p)
	rest := strings.TrimPrefix(p[len(v):], `\`)
	var top string
	switch {
	case len(v) == 2 && v[1] == ':':
		top = strings.ToUpper(v[:1])
	case strings.HasPrefix(v, `\\`):
		top = filepath.Join("UNC", filepath.FromSlash(strings.ReplaceAll(v[2:], `\`, "/")))
	default:
		return filepath.Join(o.root, "relative", filepath.FromSlash(strings.ReplaceAll(p, `\`, "/")))
	}
	return filepath.Join(o.root, top, filepath.FromSlash(strings.ReplaceAll(rest, `\`, "/")))
}

func (o osLayer) stat(p string) (fs.FileInfo, error) { return os.Stat(o.host(p)) }

func (o osLayer) open(p string) (*os.File, error) {
	return os.Open(o.host(p)) // #nosec G304 -- a known AI tool config path under the user's home or a project
}

func (o osLayer) readDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(o.host(p)) }

func (o osLayer) isDir(p string) bool {
	fi, err := o.stat(p)
	return err == nil && fi.IsDir()
}

// Windows path syntax, for the simulation. It covers drive paths (C:\x, C:/x), shares
// (\\server\share\x) and relative paths; \\?\ paths are not needed for configs.

func isLetter(c byte) bool { return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') }

func isWinSep(c byte) bool { return c == '\\' || c == '/' }

// winVolume returns "C:" or \\server\share (with \ separators), or "".
func winVolume(p string) string {
	if len(p) >= 2 && p[1] == ':' && isLetter(p[0]) {
		return p[:2]
	}
	if len(p) >= 3 && isWinSep(p[0]) && isWinSep(p[1]) && !isWinSep(p[2]) {
		// \\server\share
		rest := p[2:]
		i := strings.IndexAny(rest, `\/`)
		if i < 0 {
			return ""
		}
		j := strings.IndexAny(rest[i+1:], `\/`)
		end := len(rest)
		if j >= 0 {
			end = i + 1 + j
		}
		if end == i+1 {
			return ""
		}
		return `\\` + rest[:i] + `\` + rest[i+1:end]
	}
	return ""
}

func winIsAbs(p string) bool {
	v := winVolume(p)
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, `\\`) {
		return true
	}
	return len(p) > 2 && isWinSep(p[2])
}

// winClean is filepath.Clean's Windows behaviour: / becomes \, . and .. are resolved, and
// separators are not doubled.
func winClean(p string) string {
	if p == "" {
		return "."
	}
	v := winVolume(p)
	rest := strings.ReplaceAll(p[len(v):], "/", `\`)
	rooted := strings.HasPrefix(rest, `\`) || strings.HasPrefix(v, `\\`)
	var parts []string
	for _, s := range strings.Split(rest, `\`) {
		switch s {
		case "", ".":
		case "..":
			if len(parts) > 0 && parts[len(parts)-1] != ".." {
				parts = parts[:len(parts)-1]
			} else if !rooted {
				parts = append(parts, "..")
			}
		default:
			parts = append(parts, s)
		}
	}
	out := strings.Join(parts, `\`)
	switch {
	case rooted:
		return v + `\` + out
	case out == "":
		return v + "."
	default:
		return v + out
	}
}

func winJoin(elem ...string) string {
	var keep []string
	for _, e := range elem {
		if e != "" {
			keep = append(keep, e)
		}
	}
	if len(keep) == 0 {
		return ""
	}
	return winClean(strings.Join(keep, `\`))
}

func winBase(p string) string {
	if p == "" {
		return "."
	}
	p = p[len(winVolume(p)):]
	for len(p) > 0 && isWinSep(p[len(p)-1]) {
		p = p[:len(p)-1]
	}
	if p == "" {
		return `\`
	}
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

func winDir(p string) string {
	v := winVolume(p)
	rest := p[len(v):]
	i := strings.LastIndexAny(rest, `\/`)
	if i < 0 {
		return winClean(v + ".")
	}
	d := rest[:i+1]
	return winClean(v + d)
}
