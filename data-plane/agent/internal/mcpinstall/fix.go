package mcpinstall

// Edits for `datashield-agent fix`: find one server entry, remove it, replace its args, or put a
// config back from a backup. Every change is made on the file's bytes like install's: only the
// chosen entry changes, the result must be valid JSON, and a backup is written next to the
// config first.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/jsonraw"
)

// Entry is one server entry of a tool's user-level config, as `fix` sees it.
type Entry struct {
	ToolID      string
	ConfigPath  string
	Project     string // Claude Code: the project a local server belongs to ("" for user-level)
	ProjectGone bool   // that project's folder no longer exists
	Server      string
	State       string // StateWrapped, StateNotWrapped, StateRemote or StateUnusable
	Reason      string
	// Command and Args are the real server's command line: for a wrapped server, the one behind
	// the proxy. Empty for remote and unusable servers.
	Command string
	Args    []string
	HasArgs bool   // the entry has an "args" list (a wrapped server: the real server had one)
	Text    string // the entry's JSON text as it is in the file
}

// Edited is what a fix edit did (or would do, on a dry run).
type Edited struct {
	ConfigPath string
	Project    string
	Server     string
	Before     string // the entry's JSON text before
	After      string // after ("" when the entry was removed)
	Changed    bool
	Backup     string // "" on a dry run or when nothing changed
	WasWrapped bool   // the entry ran through the DataShield proxy before the change
}

// Entries lists the server entries of one tool's user-level config, in file order.
func Entries(home, toolID string) ([]Entry, error) {
	path := discovery.MCPConfigPath(home, toolID)
	if path == "" {
		return nil, unknownTool(toolID)
	}
	raw, entries, err := readEntries(path, toolID)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, describeEntry(raw, path, toolID, e))
	}
	return out, nil
}

func describeEntry(raw []byte, path, toolID string, e *entry) Entry {
	state, reason, w := classify(e)
	x := Entry{ToolID: toolID, ConfigPath: path, Project: e.project, ProjectGone: projectGone(e), Server: e.name,
		State: state, Reason: reason, Text: string(raw[e.obj.Start:e.obj.End])}
	switch state {
	case StateWrapped:
		x.Command, x.Args, x.HasArgs = w.Command, w.Args, !w.NoArgs
	case StateNotWrapped:
		_ = json.Unmarshal(e.decoded.Command, &x.Command)
		if len(e.decoded.Args) > 0 && string(e.decoded.Args) != "null" {
			_ = json.Unmarshal(e.decoded.Args, &x.Args)
		}
		x.HasArgs = e.args != nil
	}
	return x
}

func unknownTool(id string) error {
	return fmt.Errorf("unknown tool %q (known: %s)", id, strings.Join(discovery.ToolIDs(), ", "))
}

// Select finds the one entry opt names (Server, and Project when OnlyProject). More than one
// entry with that name (Claude Code: user-level and project servers) is an error that lists them.
func Select(opt Options) (Entry, error) {
	path := discovery.MCPConfigPath(opt.Home, opt.ToolID)
	if path == "" {
		return Entry{}, unknownTool(opt.ToolID)
	}
	raw, entries, err := readEntries(path, opt.ToolID)
	if err != nil {
		return Entry{}, fmt.Errorf("%s: %w", path, err)
	}
	var match []*entry
	for _, e := range entries {
		if e.name == opt.Server && (!opt.OnlyProject || sameProject(e.project, opt.Project)) {
			match = append(match, e)
		}
	}
	switch len(match) {
	case 1:
		return describeEntry(raw, path, opt.ToolID, match[0]), nil
	case 0:
		where := ""
		if opt.OnlyProject {
			where = " at user level"
			if opt.Project != "" {
				where = " in project " + opt.Project
			}
		}
		return Entry{}, fmt.Errorf("no server named %q%s in %s (servers in a project's shared .mcp.json or .cursor/mcp.json are not changed by DataShield: edit that file yourself)", opt.Server, where, path)
	}
	var scopes []string
	for _, e := range match {
		if e.project == "" {
			scopes = append(scopes, "--project user")
		} else {
			scopes = append(scopes, "--project "+shellQuote(e.project))
		}
	}
	return Entry{}, fmt.Errorf("%d servers are named %q in %s; choose one with %s", len(match), opt.Server, path, strings.Join(scopes, " or "))
}

// RemoveServer removes the entry opt names (give OnlyProject and Project from Select).
func RemoveServer(opt Options) (Edited, error) {
	return editOne(opt, func(raw []byte, e *entry) ([]jsonraw.Edit, error) {
		if e.key == nil {
			return nil, errors.New("its entry could not be read")
		}
		return []jsonraw.Edit{removeEntry(raw, *e.key, e.obj.End)}, nil
	})
}

// SetArgs replaces the real server's args of the entry opt names (inside the wrapper when the
// server runs through the proxy). Args that stay keep their bytes; new ones are written as JSON
// strings, joined the way the list already is.
func SetArgs(opt Options, args []string) (Edited, error) {
	return editOne(opt, func(raw []byte, e *entry) ([]jsonraw.Edit, error) {
		state, _, w := classify(e)
		var real []string
		switch state {
		case StateWrapped:
			real = w.Args
		case StateNotWrapped:
			_ = json.Unmarshal(e.decoded.Args, &real)
		default:
			return nil, errors.New("its args can't be changed")
		}
		if e.args == nil {
			return nil, errors.New("it has no args list")
		}
		items := append([]jsonraw.Token(nil), e.argItems...)
		sort.Slice(items, func(i, j int) bool { return items[i].Start < items[j].Start })
		if len(items) < len(real) {
			return nil, errors.New("its args could not be read")
		}
		off := len(items) - len(real)
		oldRaw := map[string][]string{} // decoded value -> raw spellings, in order
		for _, it := range items[off:] {
			v, err := jsonraw.DecodeString(raw[it.Start:it.End])
			if err != nil || it.Kind != jsonraw.String {
				return nil, errors.New("its args could not be read")
			}
			oldRaw[v] = append(oldRaw[v], string(raw[it.Start:it.End]))
		}
		news := make([]string, 0, len(args))
		for _, a := range args {
			if r := oldRaw[a]; len(r) > 0 {
				news = append(news, r[0])
				oldRaw[a] = r[1:]
				continue
			}
			news = append(news, string(jsonraw.EncodeString(a)))
		}
		// Join new args the way the real args are joined (not the wrapper's own ", ").
		sep := ", "
		switch {
		case len(items)-off >= 2:
			sep = string(raw[items[off].End:items[off+1].Start])
		case off > 0 && off < len(items):
			sep = string(raw[items[off-1].End:items[off].Start])
		case len(items) >= 2:
			sep = string(raw[items[0].End:items[1].Start])
		}
		joined := strings.Join(news, sep)
		switch {
		case off < len(items): // replace the old real args
			start, end := items[off].Start, items[len(items)-1].End
			if len(news) == 0 {
				if off > 0 {
					start = items[off-1].End
				} else {
					start, end = e.args.Start+1, e.args.End-1
				}
			}
			return []jsonraw.Edit{{Start: start, End: end, New: []byte(joined)}}, nil
		case len(news) == 0:
			return nil, nil
		case off > 0: // after the wrapper's args
			at := items[off-1].End
			return []jsonraw.Edit{{Start: at, End: at, New: []byte(sep + joined)}}, nil
		default: // an empty list
			return []jsonraw.Edit{{Start: e.args.Start + 1, End: e.args.End - 1, New: []byte(joined)}}, nil
		}
	})
}

// editOne applies fn to the one entry opt names and writes the file (unless DryRun).
func editOne(opt Options, fn func(raw []byte, e *entry) ([]jsonraw.Edit, error)) (Edited, error) {
	path := discovery.MCPConfigPath(opt.Home, opt.ToolID)
	if path == "" {
		return Edited{}, unknownTool(opt.ToolID)
	}
	raw, entries, err := readEntries(path, opt.ToolID)
	if err != nil {
		return Edited{}, fmt.Errorf("%s: %w", path, err)
	}
	var target *entry
	for _, e := range entries {
		if e.name == opt.Server && (!opt.OnlyProject || sameProject(e.project, opt.Project)) {
			if target != nil {
				return Edited{}, fmt.Errorf("more than one server is named %q in %s", opt.Server, path)
			}
			target = e
		}
	}
	if target == nil {
		return Edited{}, fmt.Errorf("no server named %q in %s", opt.Server, path)
	}
	state, _, _ := classify(target)
	res := Edited{ConfigPath: path, Project: target.project, Server: target.name,
		Before: string(raw[target.obj.Start:target.obj.End]), WasWrapped: state == StateWrapped}
	edits, err := fn(raw, target)
	if err != nil {
		return Edited{}, fmt.Errorf("server %q: %w", target.name, err)
	}
	out := jsonraw.Splice(raw, edits)
	if string(out) == string(raw) {
		res.After = res.Before
		return res, nil
	}
	if !json.Valid(out) {
		return Edited{}, fmt.Errorf("%s: the rewritten config would not be valid JSON; not changed", path)
	}
	res.Changed = true
	res.After = entryTexts(out, path, opt.ToolID)[jsonraw.PathString(target.path)]
	if opt.DryRun {
		return res, nil
	}
	now := time.Now
	if opt.Now != nil {
		now = opt.Now
	}
	if res.Backup, err = writeBackup(path, raw, now()); err != nil {
		return Edited{}, err
	}
	if err := writeInPlace(path, out); err != nil {
		return Edited{}, err
	}
	return res, nil
}

// entryTexts maps each server entry's path to its JSON text.
func entryTexts(raw []byte, path, toolID string) map[string]string {
	out := map[string]string{}
	entries, err := parseEntries(raw, path, toolID)
	if err != nil {
		return out
	}
	for _, e := range entries {
		out[jsonraw.PathString(e.path)] = string(raw[e.obj.Start:e.obj.End])
	}
	return out
}

// removeEntry removes an object member like removeMember; when it is the object's only member,
// the object becomes {} (no blank line left behind).
func removeEntry(raw []byte, key jsonraw.Token, valueEnd int) jsonraw.Edit {
	i := key.Start - 1
	for i >= 0 && isSpace(raw[i]) {
		i--
	}
	j := skipSpace(raw, valueEnd)
	if i >= 0 && raw[i] == '{' && j < len(raw) && raw[j] == '}' {
		return jsonraw.Edit{Start: i + 1, End: j}
	}
	return removeMember(raw, key, valueEnd)
}

// Restored is what Restore did (or would do, on a dry run).
type Restored struct {
	ToolID     string
	ConfigPath string
	Backup     string // the backup the config was put back from
	Saved      string // a backup of the config as it was just before ("" on a dry run)
	Changed    bool   // false when the config already matched the backup
}

// BackupTarget returns the tool and config a backup belongs to. Only backups that DataShield
// writes next to a tool's user-level config under home are accepted, so an undo can never write
// anywhere else.
func BackupTarget(home, backup string) (toolID, config string, err error) {
	abs, err := filepath.Abs(backup)
	if err != nil {
		return "", "", err
	}
	i := strings.LastIndex(abs, BackupSuffix)
	if i < 0 {
		return "", "", fmt.Errorf("%s is not a DataShield backup (its name has no %q)", backup, BackupSuffix)
	}
	cfg := abs[:i]
	if filepath.Dir(cfg) != filepath.Dir(abs) {
		return "", "", fmt.Errorf("%s is not a DataShield backup", backup)
	}
	for _, id := range discovery.ToolIDs() {
		if filepath.Clean(discovery.MCPConfigPath(home, id)) == cfg {
			return id, cfg, nil
		}
	}
	return "", "", fmt.Errorf("%s does not belong to an AI tool config under %s", backup, home)
}

// Restore puts a tool's config back from a backup written by install or fix. The config as it
// is now is backed up first, so the undo can be undone too.
func Restore(home, backup string, dryRun bool, now func() time.Time) (Restored, error) {
	toolID, cfg, err := BackupTarget(home, backup)
	if err != nil {
		return Restored{}, err
	}
	fi, err := os.Lstat(backup)
	if errors.Is(err, fs.ErrNotExist) {
		return Restored{}, fmt.Errorf("backup %s does not exist", backup)
	}
	if err != nil {
		return Restored{}, err
	}
	if !fi.Mode().IsRegular() {
		return Restored{}, fmt.Errorf("backup %s is not a regular file", backup)
	}
	data, err := os.ReadFile(backup) // #nosec G304 -- a DataShield backup next to an AI tool config (checked above)
	if err != nil {
		return Restored{}, err
	}
	if !json.Valid(data) {
		return Restored{}, fmt.Errorf("backup %s is not valid JSON; nothing restored", backup)
	}
	res := Restored{ToolID: toolID, ConfigPath: cfg, Backup: backup}
	cur, err := os.ReadFile(cfg) // #nosec G304 -- an AI tool's config file under the user's home
	if err != nil {
		return Restored{}, fmt.Errorf("%s: %w (restore needs the config to exist; copy the backup back yourself)", cfg, err)
	}
	if string(cur) == string(data) {
		return res, nil
	}
	res.Changed = true
	if dryRun {
		return res, nil
	}
	if now == nil {
		now = time.Now
	}
	if res.Saved, err = writeBackup(cfg, cur, now()); err != nil {
		return Restored{}, err
	}
	if err := writeInPlace(cfg, data); err != nil {
		return Restored{}, err
	}
	return res, nil
}

// sameProject compares two Claude Code project keys ("" is the user level).
func sameProject(a, b string) bool {
	return a == b || (a != "" && b != "" && filepath.Clean(a) == filepath.Clean(b))
}

// shellQuote quotes s, when it needs it, for the shell of this computer.
func shellQuote(s string) string { return quoteFor(s, runtime.GOOS == "windows") }

// quoteFor quotes s for a POSIX shell, or on Windows for PowerShell and cmd.exe. Windows shells
// take a path's \ and ~ as they are and don't understand POSIX quoting ('C:\x' is passed to the
// agent with its quotes by cmd.exe), so a plain path stays bare there; anything else is put in
// double quotes, which both read the same, or PowerShell's single quotes when it holds
// characters that double quotes would expand.
func quoteFor(s string, windows bool) string {
	safe := "-_./~:@+=,"
	if windows {
		safe = `-_./\~:`
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(safe, r))
	}) < 0 {
		return s
	}
	if !windows {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	if !strings.ContainsAny(s, "\"$`%") {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ShellQuote quotes s for this computer's shell when it needs it, for commands printed to the
// user.
func ShellQuote(s string) string { return shellQuote(s) }
