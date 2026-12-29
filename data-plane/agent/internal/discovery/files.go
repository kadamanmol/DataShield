package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxConfigBytes caps how much of one config file is read. ~/.claude.json grows with use but stays
// far below this.
const maxConfigBytes = 64 << 20

// readJSONObject reads a tool's config file as a JSON object, keeping each top-level value raw so
// that only the keys discovery needs are ever decoded. exists is false when there is no file (not
// a warning). A file that exists but cannot be read or parsed gives a warning and exists=true.
func (d *discoverer) readJSONObject(path string) (obj map[string]json.RawMessage, exists bool) {
	fi, err := os.Stat(path) // follows symlinks: dotfile managers often link these files
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		d.warnf("%s: cannot read: %v", path, errors.Unwrap(err))
		return nil, true
	}
	if !fi.Mode().IsRegular() {
		d.warnf("%s: not a regular file, skipped", path)
		return nil, true
	}
	f, err := os.Open(path) // #nosec G304 -- a known AI tool config path under the user's home or a project
	if err != nil {
		d.warnf("%s: cannot read: %v", path, errors.Unwrap(err))
		return nil, true
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		d.warnf("%s: cannot read: %v", path, err)
		return nil, true
	}
	if len(raw) > maxConfigBytes {
		d.warnf("%s: larger than %d bytes, skipped", path, maxConfigBytes)
		return nil, true
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]json.RawMessage{}, true // an empty file is a config with nothing in it
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		// Never include the decoder's message: some messages quote a piece of the input.
		var se *json.SyntaxError
		if errors.As(err, &se) {
			d.warnf("%s: not valid JSON (at byte %d), skipped", path, se.Offset)
		} else {
			d.warnf("%s: not a JSON object, skipped", path)
		}
		return nil, true
	}
	if obj == nil { // the file was the JSON literal null
		obj = map[string]json.RawMessage{}
	}
	return obj, true
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// pathCtx is what a path in a config may refer to.
type pathCtx struct {
	workspace string // project folder, for ${workspaceFolder} (Cursor project configs)
	cwd       string // folder relative paths resolve against; empty means relative paths are refused
}

var errRelative = errors.New("relative path with no working folder to resolve it against")

// expand turns a path from a config into an absolute, cleaned path. It understands ~, $HOME,
// ${HOME}, ${HOME:-...}, Cursor's ${userHome} and ${workspaceFolder}. Any other variable cannot be
// resolved on the agent's side (it lives in the tool's environment), so the path is refused.
func (d *discoverer) expand(raw string, pc pathCtx) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("empty path")
	}
	p = strings.ReplaceAll(p, "${userHome}", d.home)
	p = strings.ReplaceAll(p, "${HOME}", d.home)
	if i := strings.Index(p, "${HOME:-"); i >= 0 {
		if j := strings.Index(p[i:], "}"); j >= 0 {
			p = p[:i] + d.home + p[i+j+1:]
		}
	}
	if strings.Contains(p, "${workspaceFolder}") {
		if pc.workspace == "" {
			return "", errors.New("uses ${workspaceFolder} outside a project config")
		}
		p = strings.ReplaceAll(p, "${workspaceFolder}", pc.workspace)
	}
	if p == "$HOME" || strings.HasPrefix(p, "$HOME/") {
		p = d.home + p[len("$HOME"):]
	}
	if strings.Contains(p, "$") {
		return "", errors.New("uses an environment variable that cannot be resolved")
	}
	switch {
	case p == "~":
		p = d.home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(d.home, p[2:])
	case strings.HasPrefix(p, "~"):
		return "", errors.New("refers to another user's home folder")
	}
	if !filepath.IsAbs(p) {
		if pc.cwd == "" {
			return "", errRelative
		}
		p = filepath.Join(pc.cwd, p)
	}
	return filepath.Clean(p), nil
}

// quote shortens a value for a warning. It is used only for paths, never for args or env values.
func quote(s string) string {
	const max = 200
	if len(s) > max {
		s = s[:max] + "..."
	}
	return fmt.Sprintf("%q", s)
}
