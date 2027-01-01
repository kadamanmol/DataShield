// Package fix plans the config changes behind `datashield-agent fix`: which of a server's
// arguments name the folders it reaches, what they become when the server is narrowed to a few
// kept folders, and which fixes apply to the servers on this computer.
//
// It never decides on its own what a server reaches: every answer comes from discovery's own
// recognisers (discovery.DescribeServer), so fix and the scan agree on what a server can read.
// To find which argument sets a folder, each argument is swapped in turn for a probe folder and
// the server is described again; the argument is a folder argument when the probe shows up as a
// reach of the same kind.
package fix

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"datashield/agent/internal/discovery"
)

// folderHows are the reaches that come from a server's own arguments.
var folderHows = map[string]bool{
	discovery.HowFilesystemArgs: true,
	discovery.HowGitRepository:  true,
	discovery.HowDockerMount:    true,
	discovery.HowPathArg:        true,
}

// Server is the command line of the server to narrow.
type Server struct {
	Home    string   // the user's home folder
	Name    string   // the server's name in its config
	Command string   // the real server's command (behind the DataShield proxy, if wrapped)
	Args    []string // its args
	Cwd     string   // where relative paths resolve ("" for user-level servers)
}

// Plan is a narrowing: the new args and the folders before and after.
type Plan struct {
	Args    []string
	Before  []string // folders the server reaches now
	After   []string // folders it will reach
	Removed []string // folders it will no longer reach
	Notes   []string // things the user should check
}

// RefusedError is a narrowing DataShield won't make; the message says why.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return e.Reason }

func refuse(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...)}
}

// form is how an argument names its folder.
type form int

const (
	formWhole      form = iota // the whole argument is the folder
	formFlagValue              // --flag=FOLDER
	formDockerVol              // -v HOST:CONTAINER[:opts] (value in this argument, or after -v=)
	formDockerMnt              // --mount type=bind,src=HOST,dst=CONTAINER[,...]
	formDockerPair             // -v / --volume / --mount with its value in the next argument
)

// folderArg is one argument that sets a folder.
type folderArg struct {
	index int
	form  form
	how   string
	path  string // the folder on this computer it names
}

// CheckKeep checks one --keep folder: it must exist, be a folder and be neither the home folder
// nor the whole disk. It returns the folder's absolute, cleaned path (~ is the home folder).
func CheckKeep(home, keep string) (string, error) {
	k := strings.TrimSpace(keep)
	switch {
	case k == "":
		return "", refuse("--keep needs a folder")
	case k == "~":
		k = home
	case strings.HasPrefix(k, "~/") || strings.HasPrefix(k, "~"+string(filepath.Separator)): // ~\ on Windows
		k = filepath.Join(home, k[2:])
	}
	abs, err := filepath.Abs(k)
	if err != nil {
		return "", err
	}
	// discovery.IsBroadReach is what the scan calls the whole disk or home folder (AI-002).
	if discovery.IsBroadReach(abs, home) && !samePath(abs, home) || samePath(abs, string(filepath.Separator)) {
		return "", refuse("--keep %s is the whole disk: keep only the project folders the server needs", keep)
	}
	if samePath(abs, home) || discovery.IsBroadReach(abs, home) {
		return "", refuse("--keep %s is your home folder: keep only the project folders the server needs", keep)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", refuse("--keep %s does not exist", keep)
	}
	if !fi.IsDir() {
		return "", refuse("--keep %s is not a folder", keep)
	}
	return abs, nil
}

// Narrow plans replacing a server's folder arguments with only the kept folders (already checked
// with CheckKeep). Each kept folder must be inside (or be) one of the folders the server reaches
// now; folders with nothing kept inside them are removed.
func Narrow(s Server, keeps []string) (Plan, error) {
	base := reaches(s, s.Args)
	if len(base) == 0 {
		return Plan{}, refuse("DataShield finds no folders in server %q's command line, so there is nothing to narrow", s.Name)
	}
	var p Plan
	for _, r := range base {
		p.Before = appendUnique(p.Before, r.Path)
	}
	for _, k := range keeps {
		if !insideAny(k, p.Before) {
			return Plan{}, refuse("--keep %s is not inside a folder server %q reaches now (%s)", k, s.Name, strings.Join(p.Before, ", "))
		}
	}

	args, err := locate(s, base)
	if err != nil {
		return Plan{}, err
	}

	// Each kept folder goes to the most specific folder argument that holds it.
	keepsOf := map[int][]string{}
	for _, k := range keeps {
		best := -1
		for i, a := range args {
			if inside(k, a.path) && (best < 0 || len(a.path) > len(args[best].path)) {
				best = i
			}
		}
		if best < 0 {
			return Plan{}, refuse("--keep %s is inside a folder that is not set by server %q's args; edit it by hand", k, s.Name)
		}
		if !contains(keepsOf[best], k) {
			keepsOf[best] = append(keepsOf[best], k)
		}
	}

	byIndex := map[int]int{}
	for i, a := range args {
		byIndex[a.index] = i
	}
	var out []string
	for i := 0; i < len(s.Args); i++ {
		ai, ok := byIndex[i]
		if !ok {
			out = append(out, s.Args[i])
			continue
		}
		a := args[ai]
		ks := keepsOf[ai]
		if a.how == discovery.HowGitRepository && len(ks) != 1 {
			if len(ks) == 0 {
				return Plan{}, refuse("server %q is a git server: it needs its repository %s; keep one folder inside it, or remove the server", s.Name, a.path)
			}
			return Plan{}, refuse("server %q is a git server: it takes one repository, so keep only one folder inside %s", s.Name, a.path)
		}
		switch a.form {
		case formWhole:
			out = append(out, ks...)
		case formFlagValue:
			flag, _, _ := strings.Cut(s.Args[i], "=")
			for _, k := range ks {
				out = append(out, flag+"="+k)
			}
		case formDockerVol, formDockerMnt:
			flag, _, _ := strings.Cut(s.Args[i], "=")
			for _, k := range ks {
				v, err := dockerValue(a, flagValue(s.Args[i]), k)
				if err != nil {
					return Plan{}, refuse("server %q: %v", s.Name, err)
				}
				out = append(out, flag+"="+v)
			}
		case formDockerPair:
			form := formDockerVol
			if f := s.Args[i]; f == "--mount" {
				form = formDockerMnt
			}
			a.form = form
			for _, k := range ks {
				v, err := dockerValue(a, s.Args[i+1], k)
				if err != nil {
					return Plan{}, refuse("server %q: %v", s.Name, err)
				}
				out = append(out, s.Args[i], v)
			}
			i++ // the value went with its flag
		}
	}
	p.Args = out

	// Check the result with discovery itself: the server must reach exactly the kept folders.
	after := reaches(s, out)
	for _, r := range after {
		p.After = appendUnique(p.After, r.Path)
	}
	for _, r := range after {
		if !containsSame(keeps, r.Path) {
			return Plan{}, refuse("server %q would still reach %s, which is set in a way DataShield can't change (for example inside its \"command\"); edit it by hand", s.Name, r.Path)
		}
	}
	for _, k := range keeps {
		if !containsSame(p.After, k) {
			return Plan{}, refuse("DataShield could not narrow server %q to %s; edit it by hand", s.Name, k)
		}
	}
	for _, b := range p.Before {
		if !containsSame(p.After, b) {
			p.Removed = append(p.Removed, b)
		}
	}
	for _, r := range base {
		if r.How == discovery.HowPathArg {
			p.Notes = append(p.Notes, "DataShield does not know this server; check that it still starts with the new folders.")
			break
		}
	}
	return p, nil
}

// reaches describes the server with discovery and keeps the folders set by its args.
func reaches(s Server, args []string) []discovery.Reach {
	d := discovery.DescribeServer(s.Home, s.Name, s.Command, args, s.Cwd)
	var out []discovery.Reach
	for _, r := range d.Reaches {
		if folderHows[r.How] {
			out = append(out, r)
		}
	}
	return out
}

// locate finds the argument behind each folder in base.
func locate(s Server, base []discovery.Reach) ([]folderArg, error) {
	probe, err := os.MkdirTemp("", "datashield-fix-probe-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(probe)
	hows := map[string]bool{}
	for _, r := range base {
		hows[r.How] = true
	}
	baseSet := reachSet(base)
	docker := isDocker(s.Command)

	var cands []folderArg
	for i, a := range s.Args {
		var tries []folderArg
		switch {
		case docker && (a == "-v" || a == "--volume" || a == "--mount") && i+1 < len(s.Args):
			tries = append(tries, folderArg{index: i, form: formDockerPair})
		case docker && (strings.HasPrefix(a, "-v=") || strings.HasPrefix(a, "--volume=")):
			tries = append(tries, folderArg{index: i, form: formDockerVol})
		case docker && strings.HasPrefix(a, "--mount="):
			tries = append(tries, folderArg{index: i, form: formDockerMnt})
		case strings.HasPrefix(a, "-"):
			if strings.Contains(a, "=") {
				tries = append(tries, folderArg{index: i, form: formFlagValue})
			}
		default:
			tries = append(tries, folderArg{index: i, form: formWhole})
		}
		for _, c := range tries {
			got := reaches(s, substitute(s.Args, c, probe))
			how, ok := probeReach(got, probe, hows, baseSet)
			if ok {
				c.how = how
				cands = append(cands, c)
			}
		}
	}
	// Each candidate's own folder: describe with every other candidate swapped for the probe.
	var out []folderArg
	for i, c := range cands {
		args := append([]string(nil), s.Args...)
		for j, o := range cands {
			if j != i {
				args = substitute(args, o, probe)
			}
		}
		for _, r := range reaches(s, args) {
			if r.Path != probe && r.How == c.how {
				c.path = r.Path
				break
			}
		}
		if c.path != "" {
			out = append(out, c)
		}
	}
	for _, r := range base {
		found := false
		for _, c := range out {
			if c.path == r.Path && c.how == r.How {
				found = true
				break
			}
		}
		if !found {
			return nil, refuse("server %q reaches %s in a way DataShield can't change (for example inside its \"command\"); edit it by hand", s.Name, r.Path)
		}
	}
	return out, nil
}

// probeReach reports whether a description shows the probe folder as a reach of a kind the
// server already has, with nothing else new (so the swap did not change what the server is).
func probeReach(got []discovery.Reach, probe string, hows, base map[string]bool) (string, bool) {
	how := ""
	for _, r := range got {
		if r.Path == probe {
			if !hows[r.How] {
				return "", false
			}
			how = r.How
			continue
		}
		if !base[r.Path+"\x00"+r.How] {
			return "", false
		}
	}
	return how, how != ""
}

// substitute swaps the folder that argument c names for dir.
func substitute(args []string, c folderArg, dir string) []string {
	out := append([]string(nil), args...)
	a := out[c.index]
	switch c.form {
	case formWhole:
		out[c.index] = dir
	case formFlagValue:
		flag, _, _ := strings.Cut(a, "=")
		out[c.index] = flag + "=" + dir
	case formDockerVol, formDockerMnt:
		flag, _, _ := strings.Cut(a, "=")
		out[c.index] = flag + "=" + swapHost(flagValue(a), c.form, dir)
	case formDockerPair:
		f := formDockerVol
		if a == "--mount" {
			f = formDockerMnt
		}
		out[c.index+1] = swapHost(out[c.index+1], f, dir)
	}
	return out
}

// flagValue is what follows the first "=" of --flag=value.
func flagValue(arg string) string {
	_, v, _ := strings.Cut(arg, "=")
	return v
}

// swapHost replaces the host folder of a -v or --mount value.
func swapHost(val string, f form, dir string) string {
	if f == formDockerVol {
		parts := splitVolume(val, runtime.GOOS == "windows")
		if len(parts) < 2 {
			return val
		}
		parts[0] = dir
		return strings.Join(parts, ":")
	}
	kvs := strings.Split(val, ",")
	for i, kv := range kvs {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToLower(k) {
		case "src", "source":
			kvs[i] = k + "=" + dir
		}
	}
	return strings.Join(kvs, ",")
}

// dockerValue rewrites a -v or --mount value for one kept folder: the host side becomes the kept
// folder and the container side the same place inside the old mount, so paths the server uses
// inside the container keep working.
func dockerValue(a folderArg, val, keep string) (string, error) {
	rel, err := relInside(keep, a.path)
	if err != nil {
		return "", err
	}
	if a.form == formDockerVol {
		parts := splitVolume(val, runtime.GOOS == "windows")
		if len(parts) < 2 {
			return "", fmt.Errorf("mount %s could not be read", a.path)
		}
		parts[0] = keep
		parts[1] = path.Join(parts[1], rel)
		return strings.Join(parts, ":"), nil
	}
	kvs := strings.Split(val, ",")
	dst := false
	for i, kv := range kvs {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToLower(k) {
		case "src", "source":
			kvs[i] = k + "=" + keep
		case "dst", "destination", "target":
			kvs[i] = k + "=" + path.Join(v, rel)
			dst = true
		}
	}
	if !dst {
		return "", fmt.Errorf("mount %s has no container folder (dst)", a.path)
	}
	return strings.Join(kvs, ","), nil
}

// splitVolume splits a -v value host:container[:options]. On Windows the host folder may start
// with a drive letter (C:\data:/data), whose colon is not a separator; discovery reads it the
// same way.
func splitVolume(val string, windows bool) []string {
	parts := strings.Split(val, ":")
	if windows && len(parts) >= 3 && len(parts[0]) == 1 && isLetter(parts[0][0]) &&
		parts[1] != "" && (parts[1][0] == '\\' || parts[1][0] == '/') {
		parts = append([]string{parts[0] + ":" + parts[1]}, parts[2:]...)
	}
	return parts
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func isDocker(command string) bool {
	f := strings.Fields(command)
	if len(f) == 0 {
		return false
	}
	p := strings.ToLower(filepath.Base(f[0]))
	return p == "docker" || p == "podman"
}

func reachSet(rs []discovery.Reach) map[string]bool {
	m := map[string]bool{}
	for _, r := range rs {
		m[r.Path+"\x00"+r.How] = true
	}
	return m
}

// inside reports whether p is dir or inside it (symlinks resolved when the plain paths differ).
func inside(p, dir string) bool {
	_, err := relInside(p, dir)
	return err == nil
}

// relInside is p's path inside dir, with / separators ("." for dir itself).
func relInside(p, dir string) (string, error) {
	try := func(p, dir string) (string, bool) {
		r, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
			return "", false
		}
		return filepath.ToSlash(r), true
	}
	if r, ok := try(p, dir); ok {
		return r, nil
	}
	rp, err1 := filepath.EvalSymlinks(p)
	rd, err2 := filepath.EvalSymlinks(dir)
	if err1 == nil && err2 == nil {
		if r, ok := try(rp, rd); ok {
			return r, nil
		}
	}
	return "", errors.New(p + " is not inside " + dir)
}

func insideAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if inside(p, d) {
			return true
		}
	}
	return false
}

func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}

func containsSame(list []string, p string) bool {
	for _, x := range list {
		if samePath(x, p) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	if contains(list, s) {
		return list
	}
	return append(list, s)
}
