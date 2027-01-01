// Package mcpinstall rewrites an AI tool's MCP config so its stdio servers run through the
// DataShield proxy (`datashield-agent mcp run`), and puts them back.
//
// Edits are made in place on the file's bytes: only each wrapped server's "command" value and
// the start of its "args" list change (or an "args" list is added after "command"), so every
// other byte of the file stays as it was. Uninstall reads the original command and args back
// from the wrapper's own args, not from a backup, so edits made to the file since survive.
//
// Files covered: Claude Desktop's claude_desktop_config.json, Cursor's ~/.cursor/mcp.json and
// Claude Code's ~/.claude.json (user servers and each project's local servers). Project files
// shared through git (.mcp.json, a project's .cursor/mcp.json) are left alone: the agent's path
// on this Mac means nothing on a teammate's.
package mcpinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/jsonraw"
	"datashield/agent/internal/mcpwrap"
)

// Server states and change actions.
const (
	StateWrapped    = "wrapped"
	StateNotWrapped = "not wrapped"
	StateRemote     = "remote (url)"
	StateUnusable   = "can't wrap"
	StateGone       = "project folder deleted"

	ActionWrapped   = "wrapped"
	ActionUnwrapped = "unwrapped"
	ActionSkipped   = "skipped"
)

// Options say what to change.
type Options struct {
	Home      string
	ToolID    string
	Server    string // one server by name; "" with All for every server
	All       bool
	AgentPath string // absolute path of the agent binary (install only)
	Now       func() time.Time

	// OnlyProject limits the change to the server entries of one scope: Project "" is the
	// user-level mcpServers, otherwise a Claude Code project's key. Without it, every entry named
	// Server changes.
	OnlyProject bool
	Project     string
	// DryRun computes the change (Change.Before and After) and writes nothing, no backup either.
	DryRun bool
}

// Change is what happened to one server.
type Change struct {
	ToolID     string `json:"tool_id"`
	ConfigPath string `json:"config_path"`
	Project    string `json:"project,omitempty"` // Claude Code: the project a local server belongs to
	Server     string `json:"server"`
	Action     string `json:"action"`
	Reason     string `json:"reason,omitempty"`
	// Before and After are the server's entry as JSON text, before and after the change ("" when
	// skipped). They can hold env values, so they are printed only to the user at the terminal.
	Before string `json:"-"`
	After  string `json:"-"`
}

// Result of Install or Uninstall.
type Result struct {
	Changes []Change
	Backup  string // the backup written before the file changed ("" when nothing changed)
}

// ServerStatus is one server in a tool's config.
type ServerStatus struct {
	ToolID     string `json:"tool_id"`
	ConfigPath string `json:"config_path"`
	Project    string `json:"project,omitempty"`
	Server     string `json:"server"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
}

// ErrNoConfig means the tool's config file does not exist.
var ErrNoConfig = errors.New("no MCP config file")

// entry is one server in a config file, with where its pieces sit in the raw bytes.
type entry struct {
	name     string
	project  string // the key under "projects" (Claude Code local servers)
	path     []jsonraw.PathElem
	key      *jsonraw.Token // the server's name, as a key of its mcpServers object
	obj      jsonraw.Token  // the server's object
	command  *jsonraw.Token // its "command" value, when a string
	argsKey  *jsonraw.Token // the "args" key
	args     *jsonraw.Token // its "args" value, when an array
	argItems []jsonraw.Token
	decoded  rawEntry
}

type rawEntry struct {
	Command   json.RawMessage `json:"command"`
	Args      json.RawMessage `json:"args"`
	URL       string          `json:"url"`
	ServerURL string          `json:"serverUrl"`
	Type      string          `json:"type"`
	Transport string          `json:"transport"`
}

// blockPaths: where the mcpServers objects sit in each tool's file (nil = any one step).
func blockPaths(toolID string) [][]any {
	if toolID == discovery.ToolClaudeCode {
		return [][]any{{"mcpServers"}, {"projects", nil, "mcpServers"}}
	}
	return [][]any{{"mcpServers"}}
}

// readEntries reads a config file and finds its servers, in file order.
func readEntries(path, toolID string) ([]byte, []*entry, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- an AI tool's config file under the user's home
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ErrNoConfig
	}
	if err != nil {
		return nil, nil, err
	}
	entries, err := parseEntries(raw, path, toolID)
	if err != nil {
		return nil, nil, err
	}
	return raw, entries, nil
}

// parseEntries finds the servers in a config file's bytes, in file order.
func parseEntries(raw []byte, path, toolID string) ([]*entry, error) {
	invalid := fmt.Errorf("%s is not valid JSON; not changed", path)
	if !json.Valid(raw) {
		return nil, invalid
	}
	isServer := func(p []jsonraw.PathElem) bool {
		if len(p) < 2 || !p[len(p)-1].Obj {
			return false
		}
		for _, b := range blockPaths(toolID) {
			if jsonraw.PathIs(p[:len(p)-1], b...) {
				return true
			}
		}
		return false
	}
	var toks []jsonraw.Token
	byPath := map[string]*entry{}
	var order []*entry
	keys := map[string]jsonraw.Token{}
	err := jsonraw.Walk(raw, func(t jsonraw.Token) {
		tc := t
		tc.Path = append([]jsonraw.PathElem(nil), t.Path...)
		if t.IsKey {
			if k, err := jsonraw.DecodeString(raw[t.Start:t.End]); err == nil {
				kp := append(append([]jsonraw.PathElem(nil), tc.Path...), jsonraw.PathElem{Key: k, Obj: true})
				if isServer(kp) {
					keys[jsonraw.PathString(kp)] = tc
				}
			}
		}
		if t.Kind == jsonraw.Object && isServer(tc.Path) {
			e := &entry{name: tc.Path[len(tc.Path)-1].Key, path: tc.Path, obj: tc}
			if len(tc.Path) == 4 {
				e.project = tc.Path[1].Key
			}
			byPath[jsonraw.PathString(tc.Path)] = e
			order = append(order, e)
			return
		}
		if len(tc.Path) >= 2 {
			toks = append(toks, tc)
		}
	})
	if err != nil {
		return nil, invalid
	}
	for _, e := range order {
		if k, ok := keys[jsonraw.PathString(e.path)]; ok {
			e.key = &k
		}
	}
	for _, t := range toks {
		for n := len(t.Path); n >= 2; n-- {
			e := byPath[jsonraw.PathString(t.Path[:n])]
			if e == nil {
				continue
			}
			attach(raw, e, t, t.Path[n:])
			break
		}
	}
	for _, e := range order {
		if json.Unmarshal(raw[e.obj.Start:e.obj.End], &e.decoded) != nil {
			e.decoded = rawEntry{}
		}
	}
	return order, nil
}

// attach records a token of server e that install or uninstall edits. rel is the token's path
// inside the server's object.
func attach(raw []byte, e *entry, t jsonraw.Token, rel []jsonraw.PathElem) {
	switch {
	case t.IsKey && len(rel) == 0:
		if k, err := jsonraw.DecodeString(raw[t.Start:t.End]); err == nil && k == "args" {
			e.argsKey = &t
		}
	case t.IsKey:
	case len(rel) == 1 && rel[0].Obj && rel[0].Key == "command" && t.Kind == jsonraw.String:
		e.command = &t
	case len(rel) == 1 && rel[0].Obj && rel[0].Key == "args" && t.Kind == jsonraw.Array:
		e.args = &t
	case len(rel) == 2 && rel[0].Obj && rel[0].Key == "args" && !rel[1].Obj:
		e.argItems = append(e.argItems, t)
	}
}

// classify says whether a server can be wrapped, is wrapped (and how), or neither.
func classify(e *entry) (state, reason string, w mcpwrap.Wrapped) {
	d := e.decoded
	if d.URL != "" || d.ServerURL != "" {
		return StateRemote, "", w
	}
	var command string
	if len(d.Command) == 0 || json.Unmarshal(d.Command, &command) != nil || strings.TrimSpace(command) == "" {
		if isRemoteType(d.Type) || isRemoteType(d.Transport) {
			return StateRemote, "", w
		}
		return StateUnusable, "no command", w
	}
	if e.command == nil {
		return StateUnusable, "no command", w
	}
	var args []string
	if len(d.Args) > 0 && string(d.Args) != "null" {
		if json.Unmarshal(d.Args, &args) != nil || e.args == nil {
			return StateUnusable, "its args are not a list of strings", w
		}
	} else if e.argsKey != nil {
		return StateUnusable, "its args are not a list of strings", w // "args": null
	}
	if pw, ok := mcpwrap.Parse(command, args); ok {
		return StateWrapped, "", pw
	}
	if mcpwrap.IsAgent(command) {
		return StateUnusable, "it runs the DataShield agent itself", w
	}
	return StateNotWrapped, "", w
}

// projectGone reports whether a Claude Code local server's project folder no longer exists.
// Claude Code keeps such entries, but their servers never start again.
func projectGone(e *entry) bool {
	if e.project == "" {
		return false
	}
	fi, err := os.Stat(e.project)
	return err != nil || !fi.IsDir()
}

func isRemoteType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "http", "sse", "streamable-http", "streamablehttp", "streamable_http", "ws", "websocket":
		return true
	}
	return false
}

// Status lists the servers in each tool's config and whether each is wrapped. Tools without a
// config file are left out.
func Status(home string, toolIDs []string) ([]ServerStatus, error) {
	var out []ServerStatus
	for _, id := range toolIDs {
		path := discovery.MCPConfigPath(home, id)
		if path == "" {
			return nil, fmt.Errorf("unknown tool %q (known: %s)", id, strings.Join(discovery.ToolIDs(), ", "))
		}
		_, entries, err := readEntries(path, id)
		if errors.Is(err, ErrNoConfig) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			state, reason, _ := classify(e)
			if projectGone(e) {
				state, reason = StateGone, "its servers never start; left out of scans"
			}
			out = append(out, ServerStatus{ToolID: id, ConfigPath: path, Project: e.project, Server: e.name, State: state, Reason: reason})
		}
	}
	return out, nil
}

// Install wraps the chosen stdio servers of one tool. It writes a backup next to the config
// before changing it, skips remote servers and servers already wrapped, and reports each.
func Install(opt Options) (Result, error) {
	if !filepath.IsAbs(opt.AgentPath) || !mcpwrap.IsAgent(opt.AgentPath) {
		return Result{}, fmt.Errorf("the agent's path %q must be absolute and end in datashield-agent, so discovery and uninstall recognize the wrapper", opt.AgentPath)
	}
	return edit(opt, func(raw []byte, e *entry, res *[]jsonraw.Edit) (string, string) {
		if projectGone(e) {
			return ActionSkipped, "its project folder no longer exists"
		}
		state, reason, _ := classify(e)
		switch state {
		case StateWrapped:
			return ActionSkipped, "already wrapped"
		case StateRemote:
			return ActionSkipped, "remote server (url): the proxy wraps local servers only"
		case StateUnusable:
			return ActionSkipped, reason
		}
		*res = append(*res, wrapEdits(raw, e, opt)...)
		return ActionWrapped, ""
	})
}

// Uninstall puts the chosen wrapped servers of one tool back, from the wrapper's own args.
func Uninstall(opt Options) (Result, error) {
	return edit(opt, func(raw []byte, e *entry, res *[]jsonraw.Edit) (string, string) {
		state, _, w := classify(e)
		if state != StateWrapped {
			return ActionSkipped, "not wrapped"
		}
		edits, err := unwrapEdits(raw, e, w)
		if err != nil {
			return ActionSkipped, err.Error()
		}
		*res = append(*res, edits...)
		return ActionUnwrapped, ""
	})
}

// edit runs fn on each chosen server of one tool's config, then writes the file once (after a
// backup) if anything changed.
func edit(opt Options, fn func(raw []byte, e *entry, edits *[]jsonraw.Edit) (action, reason string)) (Result, error) {
	path := discovery.MCPConfigPath(opt.Home, opt.ToolID)
	if path == "" {
		return Result{}, fmt.Errorf("unknown tool %q (known: %s)", opt.ToolID, strings.Join(discovery.ToolIDs(), ", "))
	}
	if opt.Server == "" && !opt.All {
		return Result{}, errors.New("name a server with --server, or use --all")
	}
	raw, entries, err := readEntries(path, opt.ToolID)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", path, err)
	}
	var res Result
	var edits []jsonraw.Edit
	found := false
	var changed []*entry
	for _, e := range entries {
		if !opt.All && e.name != opt.Server {
			continue
		}
		if opt.OnlyProject && !sameProject(e.project, opt.Project) {
			continue
		}
		found = true
		n := len(edits)
		action, reason := fn(raw, e, &edits)
		res.Changes = append(res.Changes, Change{ToolID: opt.ToolID, ConfigPath: path, Project: e.project, Server: e.name, Action: action, Reason: reason})
		if len(edits) > n {
			changed = append(changed, e)
		} else {
			changed = append(changed, nil)
		}
	}
	if !found && !opt.All {
		return res, fmt.Errorf("no server named %q in %s", opt.Server, path)
	}
	if len(edits) == 0 {
		return res, nil
	}
	out := jsonraw.Splice(raw, edits)
	if !json.Valid(out) {
		return Result{}, fmt.Errorf("%s: the rewritten config would not be valid JSON; not changed", path)
	}
	after := entryTexts(out, path, opt.ToolID)
	for i, e := range changed {
		if e != nil {
			res.Changes[i].Before = string(raw[e.obj.Start:e.obj.End])
			res.Changes[i].After = after[jsonraw.PathString(e.path)]
		}
	}
	if opt.DryRun {
		return res, nil
	}
	now := time.Now
	if opt.Now != nil {
		now = opt.Now
	}
	if res.Backup, err = writeBackup(path, raw, now()); err != nil {
		return Result{}, err
	}
	if err := writeInPlace(path, out); err != nil {
		return Result{}, err
	}
	return res, nil
}

// wrapEdits turns "command": "X", "args": [A...] into
// "command": "<agent>", "args": ["mcp", "run", "--tool", T, "--server", S, "--", "X",A...].
// The original command's raw token is moved as it is, and the original args keep their bytes,
// so uninstall can put back exactly what was there.
func wrapEdits(raw []byte, e *entry, opt Options) []jsonraw.Edit {
	prefix := []string{}
	for _, a := range []string{"mcp", "run", "--tool", opt.ToolID, "--server", e.name} {
		prefix = append(prefix, string(jsonraw.EncodeString(a)))
	}
	cmdRaw := string(raw[e.command.Start:e.command.End])
	edits := []jsonraw.Edit{{Start: e.command.Start, End: e.command.End, New: jsonraw.EncodeString(opt.AgentPath)}}
	if e.args == nil {
		items := append(prefix, `"`+mcpwrap.NoArgsFlag+`"`, `"--"`, cmdRaw)
		edits = append(edits, jsonraw.Edit{Start: e.command.End, End: e.command.End,
			New: []byte(`, "args": [` + strings.Join(items, ", ") + `]`)})
		return edits
	}
	var n []json.RawMessage
	_ = json.Unmarshal(e.decoded.Args, &n)
	insert := strings.Join(append(prefix, `"--"`, cmdRaw), ", ")
	if len(n) > 0 {
		insert += ","
	}
	at := e.args.Start + 1
	return append(edits, jsonraw.Edit{Start: at, End: at, New: []byte(insert)})
}

// unwrapEdits reverses wrapEdits from the wrapper's args as they are in the file now.
func unwrapEdits(raw []byte, e *entry, w mcpwrap.Wrapped) ([]jsonraw.Edit, error) {
	items := e.argItems
	sort.Slice(items, func(i, j int) bool { return items[i].Start < items[j].Start })
	// The "--" that ends the wrapper's flags is where ParseRunFlags stopped (a server may even
	// be named "--").
	strs := make([]string, len(items))
	for i, it := range items {
		if it.Kind != jsonraw.String {
			return nil, errors.New("its wrapper args could not be read")
		}
		strs[i], _ = jsonraw.DecodeString(raw[it.Start:it.End])
	}
	dash := -1
	if len(strs) > 2 {
		if _, rest, ok := mcpwrap.ParseRunFlags(strs[2:]); ok {
			dash = len(strs) - len(rest) - 1
		}
	}
	if dash < 0 || dash+1 >= len(items) || e.args == nil || e.argsKey == nil {
		return nil, errors.New("its wrapper args could not be read")
	}
	cmd := items[dash+1]
	edits := []jsonraw.Edit{{Start: e.command.Start, End: e.command.End, New: raw[cmd.Start:cmd.End]}}
	if w.NoArgs && len(items) == dash+2 {
		return append(edits, removeMember(raw, *e.argsKey, e.args.End)), nil
	}
	end := cmd.End
	if dash+2 < len(items) {
		end = skipSpace(raw, cmd.End)
		if end < len(raw) && raw[end] == ',' {
			end++
		}
	}
	return append(edits, jsonraw.Edit{Start: e.args.Start + 1, End: end}), nil
}

// removeMember removes an object member (from its key to its value's end) and one comma.
func removeMember(raw []byte, key jsonraw.Token, valueEnd int) jsonraw.Edit {
	i := key.Start - 1
	for i >= 0 && isSpace(raw[i]) {
		i--
	}
	if i >= 0 && raw[i] == ',' {
		return jsonraw.Edit{Start: i, End: valueEnd}
	}
	j := skipSpace(raw, valueEnd)
	if j < len(raw) && raw[j] == ',' {
		return jsonraw.Edit{Start: key.Start, End: skipSpace(raw, j+1)}
	}
	return jsonraw.Edit{Start: key.Start, End: valueEnd}
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func skipSpace(raw []byte, i int) int {
	for i < len(raw) && isSpace(raw[i]) {
		i++
	}
	return i
}

// BackupSuffix starts the name of a backup written next to a config.
const BackupSuffix = ".datashield-backup-"

// writeBackup copies the config's bytes as they were to <config>.datashield-backup-<time>.
func writeBackup(path string, raw []byte, now time.Time) (string, error) {
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm() & 0o600 // never wider than the owner's own access
		if mode == 0 {
			mode = 0o600
		}
	}
	name := path + BackupSuffix + now.UTC().Format("20060102T150405Z")
	for i := 2; ; i++ {
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			break
		}
		name = fmt.Sprintf("%s%s%s-%d", path, BackupSuffix, now.UTC().Format("20060102T150405Z"), i)
	}
	if err := os.WriteFile(name, raw, mode); err != nil {
		return "", fmt.Errorf("backup not written, config not changed: %w", err)
	}
	return name, nil
}

// writeInPlace replaces the file's contents atomically, keeping its mode. A config that is a
// symlink (dotfile managers) keeps being one: the file it points to is replaced.
func writeInPlace(path string, data []byte) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(real), "."+filepath.Base(real)+".datashield-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(fi.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), real)
}
