package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// maxConfigBytes caps how much of one config file is read. ~/.claude.json grows with use but stays
// far below this.
const maxConfigBytes = 64 << 20

// readJSONObject reads a tool's config file as a JSON object, keeping each top-level value raw so
// that only the keys discovery needs are ever decoded. exists is false when there is no file (not
// a warning). A file that exists but cannot be read or parsed gives a warning and exists=true.
func (d *discoverer) readJSONObject(path string) (obj map[string]json.RawMessage, exists bool) {
	return d.readObject(path, false)
}

// readJSONCObject is readJSONObject for files that VS Code-based editors write as JSON with
// comments and trailing commas (.code-workspace files).
func (d *discoverer) readJSONCObject(path string) (obj map[string]json.RawMessage, exists bool) {
	return d.readObject(path, true)
}

func (d *discoverer) readObject(path string, jsonc bool) (obj map[string]json.RawMessage, exists bool) {
	fi, err := d.os.stat(path) // follows symlinks: dotfile managers often link these files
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
	f, err := d.os.open(path)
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
	if jsonc {
		raw = stripJSONC(raw)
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

// stripJSONC turns JSON with comments (// and /* */) and trailing commas into plain JSON. Text
// inside strings is left alone. Removed bytes become spaces, so byte offsets in later syntax
// errors still point at the original file.
func stripJSONC(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	// Pass 1 blanks comments; pass 2 blanks trailing commas (which comments may have hidden).
	walkOutsideStrings(out, func(i int) int {
		if out[i] != '/' || i+1 >= len(out) {
			return i
		}
		switch out[i+1] {
		case '/':
			for ; i < len(out) && out[i] != '\n'; i++ {
				out[i] = ' '
			}
			return i - 1
		case '*':
			stop := len(out)
			if end := bytes.Index(out[i+2:], []byte("*/")); end >= 0 {
				stop = i + 2 + end + 2
			}
			for ; i < stop; i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
			return i - 1
		}
		return i
	})
	walkOutsideStrings(out, func(i int) int {
		if out[i] != ',' {
			return i
		}
		j := i + 1
		for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
			j++
		}
		if j < len(out) && (out[j] == '}' || out[j] == ']') {
			out[i] = ' '
		}
		return i
	})
	return out
}

// walkOutsideStrings calls f for each byte index outside a JSON string. f returns the index of
// the last byte it consumed.
func walkOutsideStrings(b []byte, f func(i int) int) {
	inString, escaped := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		i = f(i)
	}
}

// pathCtx is what a path in a config may refer to.
type pathCtx struct {
	workspace string // project folder, for ${workspaceFolder} (Cursor project configs)
	cwd       string // folder relative paths resolve against; empty means relative paths are refused
}

var errRelative = errors.New("relative path with no working folder to resolve it against")

// expand turns a path from a config into an absolute, cleaned path. It understands ~, $HOME,
// ${HOME}, ${HOME:-...}, Cursor's ${userHome} and ${workspaceFolder}, and on Windows %USERPROFILE%,
// %APPDATA% and %LOCALAPPDATA%. Any other variable cannot be resolved on the agent's side (it lives
// in the tool's environment), so the path is refused. On Windows, / and \ both separate folders,
// and a path without a drive (\code\x) is on the home folder's drive.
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
	if p == "$HOME" || strings.HasPrefix(p, "$HOME/") || (d.os.windows() && strings.HasPrefix(p, `$HOME\`)) {
		p = d.home + p[len("$HOME"):]
	}
	if d.os.windows() {
		var err error
		if p, err = d.expandWindowsVars(p); err != nil {
			return "", err
		}
		// $ is an ordinary character in Windows folder names (C:\$Recycle.Bin); only shell
		// variable forms are refused.
		if strings.Contains(p, "${") || strings.HasPrefix(p, "$") {
			return "", errors.New("uses an environment variable that cannot be resolved")
		}
	} else if strings.Contains(p, "$") {
		return "", errors.New("uses an environment variable that cannot be resolved")
	}
	switch {
	case p == "~":
		p = d.home
	case strings.HasPrefix(p, "~/") || (d.os.windows() && strings.HasPrefix(p, `~\`)):
		p = d.os.join(d.home, p[2:])
	case strings.HasPrefix(p, "~"):
		return "", errors.New("refers to another user's home folder")
	}
	if d.os.windows() && !d.os.isAbs(p) {
		switch v := winVolume(p); {
		case len(v) == 2 && len(p) == 2: // "D:" names the drive
			p += `\`
		case len(v) == 2:
			return "", errors.New("a drive-relative path (no folder after the drive letter)")
		case len(p) > 0 && isWinSep(p[0]): // \code\x: rooted on the current drive
			p = winVolume(d.home) + p
		}
	}
	if !d.os.isAbs(p) {
		if pc.cwd == "" {
			return "", errRelative
		}
		p = d.os.join(pc.cwd, p)
	}
	return d.os.canon(p), nil
}

// expandWindowsVars replaces %USERPROFILE%, %APPDATA% and %LOCALAPPDATA% (any case). Another
// %NAME% is refused.
func (d *discoverer) expandWindowsVars(p string) (string, error) {
	var b strings.Builder
	for {
		i := strings.IndexByte(p, '%')
		if i < 0 {
			b.WriteString(p)
			return b.String(), nil
		}
		j := strings.IndexByte(p[i+1:], '%')
		if j < 0 {
			b.WriteString(p)
			return b.String(), nil
		}
		name := p[i+1 : i+1+j]
		if !isEnvName(name) {
			// 100% and the like: not a variable
			b.WriteString(p[:i+1])
			p = p[i+1:]
			continue
		}
		v, ok := d.os.windowsEnvDir(d.home, name)
		if !ok {
			return "", errors.New("uses an environment variable that cannot be resolved")
		}
		b.WriteString(p[:i])
		b.WriteString(v)
		p = p[i+1+j+1:]
	}
}

func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isLetter(c) || c == '_' || (i > 0 && '0' <= c && c <= '9')) {
			return false
		}
	}
	return true
}

// quote shortens a value for a warning. It is used only for paths, never for args or env values.
func quote(s string) string {
	const max = 200
	if len(s) > max {
		s = s[:max] + "..."
	}
	return fmt.Sprintf("%q", s)
}
