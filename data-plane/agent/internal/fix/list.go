package fix

import (
	"fmt"
	"path/filepath"
	"strings"

	"datashield/agent/internal/discovery"
	"datashield/agent/internal/mcpinstall"
)

// Fix actions (the `datashield-agent fix` subcommands).
const (
	ActionNarrow = "narrow-folders"
	ActionRemove = "remove-server"
	ActionWrap   = "wrap-server"
)

// Suggestion is one fix `fix list` offers for a server in a tool's user-level config.
type Suggestion struct {
	ToolID  string   `json:"tool_id"`
	Server  string   `json:"server"`
	Project string   `json:"project,omitempty"`
	Action  string   `json:"action"`
	RuleIDs []string `json:"rule_ids"`
	Reason  string   `json:"reason"`
	Command string   `json:"command"`
}

// KeepPlaceholder stands for the folder the user picks in a narrow-folders command.
const KeepPlaceholder = "<folder>"

// List works out, from the servers in the tools' configs alone (no scan, no server call), the
// fixes that apply on this computer: servers that reach the whole home folder or disk
// (AI-002: narrow them), and servers that can send data out (AI-004, AI-005: run them through
// the DataShield proxy, or remove them). Servers of deleted Claude Code projects never start
// and remote servers reach no folders here; both are left out.
func List(home string, entries []mcpinstall.Entry) []Suggestion {
	names := map[string]int{}
	for _, e := range entries {
		names[e.ToolID+"\x00"+e.Server]++
	}
	var out []Suggestion
	for _, e := range entries {
		if e.ProjectGone || (e.State != mcpinstall.StateWrapped && e.State != mcpinstall.StateNotWrapped) {
			continue
		}
		cwd := ""
		if e.Project != "" {
			cwd = e.Project
		}
		d := discovery.DescribeServer(home, e.Server, e.Command, e.Args, cwd)
		var folders []string
		var broad []string
		for _, r := range d.Reaches {
			if !folderHows[r.How] {
				continue
			}
			folders = appendUnique(folders, r.Path)
			if discovery.IsBroadReach(r.Path, home) {
				broad = appendUnique(broad, r.Path)
			}
		}
		base := "datashield-agent fix %s --tool " + e.ToolID + " --server " + mcpinstall.ShellQuote(e.Server)
		if names[e.ToolID+"\x00"+e.Server] > 1 {
			if e.Project == "" {
				base += " --project user"
			} else {
				base += " --project " + mcpinstall.ShellQuote(e.Project)
			}
		}
		add := func(action string, rules []string, reason string, extra string) {
			out = append(out, Suggestion{ToolID: e.ToolID, Server: e.Server, Project: e.Project, Action: action,
				RuleIDs: rules, Reason: reason, Command: fmt.Sprintf(base, action) + extra})
		}
		if len(broad) > 0 {
			what := "your whole home folder"
			if broad[0] == string(filepath.Separator) {
				what = "the whole disk"
			}
			add(ActionNarrow, []string{"AI-002"}, fmt.Sprintf("reaches %s (%s); keep only the folders it needs", what, strings.Join(broad, ", ")),
				" --keep "+KeepPlaceholder)
		}
		if !d.Egress {
			continue
		}
		if e.State == mcpinstall.StateNotWrapped {
			reason := "can send data off this computer; the DataShield proxy checks its tool calls for secrets"
			rules := []string{"AI-005"}
			if len(folders) > 0 {
				rules = []string{"AI-004", "AI-005"}
			}
			add(ActionWrap, rules, reason, "")
		}
		if len(folders) > 0 {
			add(ActionRemove, []string{"AI-004"}, fmt.Sprintf("can send data off this computer and reaches %d folder(s); remove it if you don't use it", len(folders)), "")
		}
	}
	return out
}
