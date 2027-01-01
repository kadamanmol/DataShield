package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/fix"
	"datashield/agent/internal/jsonraw"
	"datashield/agent/internal/mcpinstall"
)

const fixUsage = `Usage:
  datashield-agent fix list [--json]
  datashield-agent fix narrow-folders --tool TOOL --server NAME --keep DIR [--keep DIR ...] [--project DIR] [--dry-run]
  datashield-agent fix remove-server --tool TOOL --server NAME [--project DIR] [--dry-run]
  datashield-agent fix wrap-server --tool TOOL --server NAME [--project DIR] [--dry-run]
  datashield-agent fix undo --backup PATH [--dry-run]

TOOL is claude-desktop, cursor or claude-code. Each fix changes only that tool's MCP config on
this computer, and only the named server's entry: a backup of the config is written next to it
first, and "fix undo --backup PATH" puts it back. --dry-run prints the entry before and after and
changes nothing.

  list            the fixes for this computer's AI tools, worked out from their configs (nothing
                  is sent)
  narrow-folders  give a filesystem-style server only the kept folders, each of which must exist
                  and be inside a folder it reaches now (never your home folder or the whole disk)
  remove-server   remove the server from the config
  wrap-server     run the server through the DataShield proxy (as "mcp install --server")
  undo            put a config back from a backup that install or fix wrote

--project picks a Claude Code project's local server when more than one server has the name;
--project user picks the user-level one.
`

// fixMain runs `datashield-agent fix ...` and returns the exit code.
func fixMain(args []string, stdout, stderr io.Writer) int {
	code, err := cmdFix(args, stdout, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, fixUsage)
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return code
}

func cmdFix(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stderr, fixUsage)
		return 2, nil
	}
	switch args[0] {
	case "list":
		return 0, cmdFixList(args[1:], stdout, stderr)
	case fix.ActionNarrow, fix.ActionRemove, fix.ActionWrap:
		return 0, cmdFixServer(args[0], args[1:], stdout, stderr)
	case "undo":
		return 0, cmdFixUndo(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, fixUsage)
		return 0, nil
	}
	fmt.Fprintf(stderr, "unknown fix command %q\n\n%s", args[0], fixUsage)
	return 2, nil
}

func cmdFixList(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("fix list", stderr)
	home := fs.String("home", "", "home folder to look in (default: yours)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	h, err := homeDir(*home)
	if err != nil {
		return err
	}
	var entries []mcpinstall.Entry
	for _, id := range discovery.ToolIDs() {
		es, err := mcpinstall.Entries(h, id)
		if errors.Is(err, mcpinstall.ErrNoConfig) {
			continue
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s left out: %v\n", toolNames[id], err)
			continue
		}
		entries = append(entries, es...)
	}
	list := fix.List(h, entries)
	if *asJSON {
		if list == nil {
			list = []fix.Suggestion{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Fixes []fix.Suggestion `json:"fixes"`
		}{list})
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "No fixes to suggest: no MCP server in Claude Desktop, Cursor or Claude Code reaches your whole home folder or can send data out.")
		return nil
	}
	fmt.Fprintln(stdout, "Fixes for this computer's AI tools, from their configs (secrets in reachable folders show after a scan, on the dashboard):")
	for _, s := range list {
		name := s.Server
		if s.Project != "" {
			name += " (project " + s.Project + ")"
		}
		fmt.Fprintf(stdout, "\n%s, server %q [%s]: %s\n  %s\n", toolNames[s.ToolID], name, strings.Join(s.RuleIDs, ", "), s.Reason, s.Command)
	}
	if hasAction(list, fix.ActionNarrow) {
		fmt.Fprintf(stdout, "\nReplace %s with a folder the server needs; repeat --keep for more than one.\n", fix.KeepPlaceholder)
	}
	return nil
}

func hasAction(list []fix.Suggestion, action string) bool {
	for _, s := range list {
		if s.Action == action {
			return true
		}
	}
	return false
}

// serverFlags are the flags every server fix takes.
type serverFlags struct {
	tool, server, project, home *string
	dryRun                      *bool
	projectSet                  bool
}

func addServerFlags(fs *flag.FlagSet) *serverFlags {
	return &serverFlags{
		tool:    fs.String("tool", "", "claude-desktop, cursor or claude-code"),
		server:  fs.String("server", "", "the MCP server's name in the tool's config"),
		project: fs.String("project", "", "Claude Code: the project whose local server to change (\"user\" for the user-level one)"),
		home:    fs.String("home", "", "home folder to look in (default: yours)"),
		dryRun:  fs.Bool("dry-run", false, "print the entry before and after; change nothing"),
	}
}

// options turns the flags into mcpinstall options for the one entry they name.
func (f *serverFlags) options(fs *flag.FlagSet) (mcpinstall.Options, error) {
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "project" {
			f.projectSet = true
		}
	})
	if *f.tool == "" || *f.server == "" {
		return mcpinstall.Options{}, errors.New("give --tool and --server")
	}
	if toolNames[*f.tool] == "" {
		return mcpinstall.Options{}, fmt.Errorf("unknown tool %q (known: %s)", *f.tool, strings.Join(discovery.ToolIDs(), ", "))
	}
	h, err := homeDir(*f.home)
	if err != nil {
		return mcpinstall.Options{}, err
	}
	opt := mcpinstall.Options{Home: h, ToolID: *f.tool, Server: *f.server, DryRun: *f.dryRun}
	if f.projectSet {
		opt.OnlyProject = true
		if p := strings.TrimSpace(*f.project); p != "user" {
			if p == "" {
				return opt, errors.New(`--project needs a project folder, or "user"`)
			}
			if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) { // ~\ on Windows
				p = filepath.Join(h, p[2:])
			}
			if opt.Project, err = filepath.Abs(p); err != nil {
				return opt, err
			}
		}
	}
	return opt, nil
}

func cmdFixServer(action string, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("fix "+action, stderr)
	f := addServerFlags(fs)
	var keeps stringList
	if action == fix.ActionNarrow {
		fs.Var(&keeps, "keep", "a folder the server keeps (repeatable); it must be inside a folder it reaches now")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fmt.Fprint(stderr, fixUsage)
		return errors.New("unexpected arguments: " + strings.Join(fs.Args(), " "))
	}
	opt, err := f.options(fs)
	if err != nil {
		fmt.Fprint(stderr, fixUsage)
		return err
	}
	if action == fix.ActionNarrow && len(keeps) == 0 {
		fmt.Fprint(stderr, fixUsage)
		return errors.New("narrow-folders needs at least one --keep folder")
	}
	e, err := mcpinstall.Select(opt)
	if err != nil {
		return err
	}
	opt.OnlyProject, opt.Project = true, e.Project
	name := toolNames[opt.ToolID]

	switch action {
	case fix.ActionWrap:
		return fixWrap(opt, e, stdout, stderr)
	case fix.ActionRemove:
		ed, err := mcpinstall.RemoveServer(opt)
		if err != nil {
			return err
		}
		if opt.DryRun {
			printDryRun(stdout, ed.Before, "")
			return nil
		}
		if rp, err := installedPath(); err == nil {
			s := installedServer{ToolID: opt.ToolID, Project: e.Project, Server: e.Server}
			if err := updateInstalled(rp, nil, []installedServer{s}); err != nil {
				fmt.Fprintf(stderr, "could not update the proxy install record (%v)\n", err)
			}
		}
		fmt.Fprintf(stdout, "Removed server %q%s from %s (backup: %s).\n", e.Server, inProject(e.Project), ed.ConfigPath, ed.Backup)
		printAfterChange(stdout, opt.ToolID, name, ed.Backup)
		return nil
	}

	// narrow-folders
	switch {
	case e.ProjectGone:
		return fmt.Errorf("server %q belongs to project %s, whose folder no longer exists: it never starts. Remove it with fix remove-server", e.Server, e.Project)
	case e.State == mcpinstall.StateRemote:
		return fmt.Errorf("server %q is a remote server (url): it reaches no folders on this computer, so there is nothing to narrow", e.Server)
	case e.State == mcpinstall.StateUnusable:
		return fmt.Errorf("server %q can't be read (%s), so DataShield won't change it; edit it by hand", e.Server, e.Reason)
	}
	var kept []string
	for _, k := range keeps {
		abs, err := fix.CheckKeep(opt.Home, k)
		if err != nil {
			return err
		}
		if !contains(kept, abs) {
			kept = append(kept, abs)
		}
	}
	plan, err := fix.Narrow(fix.Server{Home: opt.Home, Name: e.Server, Command: e.Command, Args: e.Args, Cwd: e.Project}, kept)
	if err != nil {
		return err
	}
	if equalStrings(plan.Args, e.Args) {
		fmt.Fprintf(stdout, "Nothing to change: server %q already reaches only %s.\n", e.Server, strings.Join(plan.After, ", "))
		return nil
	}
	ed, err := mcpinstall.SetArgs(opt, plan.Args)
	if err != nil {
		return err
	}
	if opt.DryRun {
		printDryRun(stdout, ed.Before, ed.After)
		return nil
	}
	fmt.Fprintf(stdout, "Narrowed server %q%s in %s (backup: %s).\n", e.Server, inProject(e.Project), ed.ConfigPath, ed.Backup)
	fmt.Fprintf(stdout, "Folders it reaches now: %s\n", strings.Join(plan.After, ", "))
	if len(plan.Removed) > 0 {
		fmt.Fprintf(stdout, "No longer reaches: %s\n", strings.Join(plan.Removed, ", "))
	}
	for _, n := range plan.Notes {
		fmt.Fprintln(stdout, n)
	}
	printAfterChange(stdout, opt.ToolID, name, ed.Backup)
	return nil
}

// fixWrap is `mcp install --server` for the one entry selected.
func fixWrap(opt mcpinstall.Options, e mcpinstall.Entry, stdout, stderr io.Writer) error {
	switch {
	case e.State == mcpinstall.StateWrapped:
		fmt.Fprintf(stdout, "Nothing to change: server %q already runs through the DataShield proxy.\n", e.Server)
		return nil
	case e.State == mcpinstall.StateRemote:
		return fmt.Errorf("server %q is a remote server (url): the proxy wraps local servers only", e.Server)
	case e.State == mcpinstall.StateUnusable:
		return fmt.Errorf("server %q can't be wrapped: %s", e.Server, e.Reason)
	case e.ProjectGone:
		return fmt.Errorf("server %q belongs to project %s, whose folder no longer exists: it never starts", e.Server, e.Project)
	}
	var err error
	if opt.AgentPath, err = agentPath(); err != nil {
		return err
	}
	res, err := mcpinstall.Install(opt)
	if err != nil {
		return err
	}
	var c *mcpinstall.Change
	for i := range res.Changes {
		if res.Changes[i].Action == mcpinstall.ActionWrapped {
			c = &res.Changes[i]
		}
	}
	if c == nil {
		reason := "not wrapped"
		if len(res.Changes) > 0 && res.Changes[0].Reason != "" {
			reason = res.Changes[0].Reason
		}
		return fmt.Errorf("server %q was not wrapped: %s", e.Server, reason)
	}
	if opt.DryRun {
		printDryRun(stdout, c.Before, c.After)
		return nil
	}
	if rp, err := installedPath(); err == nil {
		if err := recordInstall(rp, res, true); err != nil {
			fmt.Fprintf(stderr, "could not record the install (%v); status can't warn if %s undoes it\n", err, toolNames[opt.ToolID])
		}
	}
	fmt.Fprintf(stdout, "Wrapped server %q%s in %s (backup: %s): it now runs through the DataShield proxy.\n", e.Server, inProject(e.Project), c.ConfigPath, res.Backup)
	printAfterChange(stdout, opt.ToolID, toolNames[opt.ToolID], res.Backup)
	return nil
}

func cmdFixUndo(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("fix undo", stderr)
	backup := fs.String("backup", "", "a backup written next to an AI tool's config by install or fix")
	home := fs.String("home", "", "home folder to look in (default: yours)")
	dryRun := fs.Bool("dry-run", false, "say what would be restored; change nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *backup == "" {
		fmt.Fprint(stderr, fixUsage)
		return errors.New("give --backup PATH")
	}
	h, err := homeDir(*home)
	if err != nil {
		return err
	}
	toolID, _, err := mcpinstall.BackupTarget(h, *backup)
	if err != nil {
		return err
	}
	before := wrappedSet(h, toolID)
	res, err := mcpinstall.Restore(h, *backup, *dryRun, time.Now)
	if err != nil {
		return err
	}
	name := toolNames[toolID]
	if !res.Changed {
		fmt.Fprintf(stdout, "Nothing to change: %s already matches %s.\n", res.ConfigPath, res.Backup)
		return nil
	}
	if *dryRun {
		fmt.Fprintf(stdout, "Dry run: would put %s back as it is in %s. Nothing changed.\n", res.ConfigPath, res.Backup)
		return nil
	}
	after := wrappedSet(h, toolID)
	var add, drop []installedServer
	for k, s := range after {
		if _, ok := before[k]; !ok {
			add = append(add, s)
		}
	}
	for k, s := range before {
		if _, ok := after[k]; !ok {
			drop = append(drop, s)
		}
	}
	if rp, err := installedPath(); err == nil && (len(add) > 0 || len(drop) > 0) {
		if err := updateInstalled(rp, add, drop); err != nil {
			fmt.Fprintf(stderr, "could not update the proxy install record (%v)\n", err)
		}
	}
	fmt.Fprintf(stdout, "Put %s back from %s.\n", res.ConfigPath, res.Backup)
	fmt.Fprintf(stdout, "The config as it was before this undo is in %s.\n", res.Saved)
	if toolID == discovery.ToolClaudeCode {
		fmt.Fprintln(stdout, quitClaudeCode)
	}
	fmt.Fprintf(stdout, "Restart %s to use the change.\n", name)
	return nil
}

// wrappedSet lists a tool's servers that run through the proxy, by install-record key.
func wrappedSet(home, toolID string) map[string]installedServer {
	out := map[string]installedServer{}
	st, err := mcpinstall.Status(home, []string{toolID})
	if err != nil {
		return out
	}
	for _, s := range st {
		if s.State == mcpinstall.StateWrapped {
			is := installedServer{ToolID: s.ToolID, Project: s.Project, Server: s.Server}
			out[is.key()] = is
		}
	}
	return out
}

// updateInstalled adds and drops servers in the install record, so `mcp status` and `scan`
// don't warn about a wrapper that a fix took away on purpose.
func updateInstalled(path string, add, drop []installedServer) error {
	byKey := map[string]installedServer{}
	for _, s := range loadInstalled(path) {
		byKey[s.key()] = s
	}
	n := len(byKey)
	for _, s := range drop {
		delete(byKey, s.key())
	}
	for _, s := range add {
		byKey[s.key()] = s
	}
	if len(add) == 0 && len(byKey) == n {
		return nil
	}
	list := make([]installedServer, 0, len(byKey))
	for _, s := range byKey {
		list = append(list, s)
	}
	return saveInstalled(path, list)
}

const quitClaudeCode = "Quit every Claude Code session first: a running one can write its old settings back and undo this."

// printAfterChange ends every change: the undo command, Claude Code's warning, the restart line.
func printAfterChange(w io.Writer, toolID, name, backup string) {
	fmt.Fprintf(w, "Undo: datashield-agent fix undo --backup %s\n", mcpinstall.ShellQuote(backup))
	if toolID == discovery.ToolClaudeCode {
		fmt.Fprintln(w, quitClaudeCode)
	}
	fmt.Fprintf(w, "Restart %s to use the change.\n", name)
}

// printDryRun prints the entry before and after ("" after: removed). Values under "env" and
// "headers" are hidden: they are often keys and tokens.
func printDryRun(w io.Writer, before, after string) {
	fmt.Fprintln(w, "Dry run: nothing changed.")
	fmt.Fprintln(w, "Before:")
	fmt.Fprintln(w, indent(hideValues(before)))
	fmt.Fprintln(w, "After:")
	if after == "" {
		fmt.Fprintln(w, "  (removed)")
		return
	}
	fmt.Fprintln(w, indent(hideValues(after)))
}

// hideValues replaces every string value under an "env" or "headers" member of the entry.
func hideValues(entry string) string {
	raw := []byte(entry)
	var edits []jsonraw.Edit
	err := jsonraw.Walk(raw, func(t jsonraw.Token) {
		if t.IsKey || (t.Kind != jsonraw.String && t.Kind != jsonraw.Number) {
			return
		}
		for _, p := range t.Path {
			if p.Obj && (p.Key == "env" || p.Key == "headers") {
				edits = append(edits, jsonraw.Edit{Start: t.Start, End: t.End, New: []byte(`"(hidden)"`)})
				return
			}
		}
	})
	if err != nil {
		return "(entry not shown: it could not be read)"
	}
	return string(jsonraw.Splice(raw, edits))
}

// indent shifts an entry cut out of its file to two spaces: its later lines lose the file's own
// indentation (that of its closing brace).
func indent(s string) string {
	lines := strings.Split(s, "\n")
	last := lines[len(lines)-1]
	lead := last[:len(last)-len(strings.TrimLeft(last, " \t"))]
	for i := range lines {
		if i > 0 {
			lines[i] = strings.TrimPrefix(lines[i], lead)
		}
		lines[i] = "  " + lines[i]
	}
	return strings.Join(lines, "\n")
}

func inProject(p string) string {
	if p == "" {
		return ""
	}
	return " (project " + p + ")"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
