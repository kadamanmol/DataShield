// Package discovery finds the AI tools installed on a computer (macOS, Windows or Linux) and the
// folders each one can reach.
//
// It reads only the tools' own configuration files (never any other file's contents) and checks
// whether folders exist. The report never holds env values, headers, command-line arguments or
// URL paths and queries from those files, because they often carry secrets.
//
// Tools covered (MVP): Claude Desktop, Cursor and Claude Code. Each tool is a Tool with one
// Server per MCP server in its configuration. A tool that can itself read and write a folder
// (Cursor in an open workspace, Claude Code in a project) gets one more Server named
// BuiltinServerName that holds those reaches.
package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Tool ids.
const (
	ToolClaudeDesktop = "claude-desktop"
	ToolCursor        = "cursor"
	ToolClaudeCode    = "claude-code"
)

// BuiltinServerName names the pseudo-server that stands for the AI tool itself (not an MCP server):
// the folders the tool's own agent can read and write. Its Command is empty and Egress is true,
// because the tool sends what it reads to a model.
const BuiltinServerName = "(built-in)"

// Ways a folder becomes reachable (Reach.How).
const (
	HowFilesystemArgs   = "mcp-filesystem-args"        // allowed directory of the official filesystem MCP server
	HowGitRepository    = "mcp-git-repository"         // --repository of the git MCP server
	HowDockerMount      = "docker-bind-mount"          // host folder bind-mounted into a container MCP server
	HowPathArg          = "mcp-path-arg"               // an existing folder passed as an argument to another MCP server
	HowClaudeCodeProj   = "claude-code-project"        // a folder Claude Code has been used in
	HowClaudeCodeAddDir = "claude-code-additional-dir" // permissions.additionalDirectories in a Claude Code settings file
	HowCursorWorkspace  = "cursor-workspace"           // a project folder opened in Cursor
)

// Env says where to look. Home is injectable for tests.
type Env struct {
	Home        string   // the user's home folder
	ProjectDirs []string // project folders to check for per-project configs (may hold ~ or $HOME)

	os *osLayer // tests only: another operating system's layout; nil is this computer's
}

// Report is everything discovery found.
type Report struct {
	Tools []Tool `json:"tools"`
	// Warnings lists config files or entries that were skipped (missing pieces, malformed JSON,
	// paths that could not be resolved) and reaches of the whole home folder or the whole disk.
	// Warnings never hold env values or arguments.
	Warnings []string `json:"warnings,omitempty"`
}

// Tool is one installed AI tool.
type Tool struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	ConfigPath string   `json:"config_path"`
	Servers    []Server `json:"servers"`
}

// Server is one MCP server (or the tool's built-in agent, see BuiltinServerName).
type Server struct {
	Name    string  `json:"name"`
	Command string  `json:"command"` // the program only (or scheme://host for a remote server); never args, env or URL paths
	Reaches []Reach `json:"reaches"`
	Egress  bool    `json:"egress"`
	// Wrapped: the server runs through the DataShield MCP proxy (`datashield-agent mcp run`).
	// Command, Reaches and Egress then describe the real server behind the proxy.
	Wrapped bool `json:"wrapped,omitempty"`
}

// Reach is one folder a server can read (and maybe write).
type Reach struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
	How   string `json:"how"`
}

// IsBroadReach reports whether path is the whole home folder or the whole disk (/, or on Windows
// the root of any drive such as C:\). Such reaches stay normal reaches; the rule engine decides
// how severe they are.
func IsBroadReach(path, home string) bool { return hostOS().isBroadReach(path, home) }

// IsDiskRoot reports whether path is the root of a disk on this computer: / or, on Windows, C:\
// (any drive) or a network share.
func IsDiskRoot(path string) bool { return hostOS().isRoot(path) }

func (o osLayer) isBroadReach(path, home string) bool {
	return o.isRoot(path) || (home != "" && o.samePath(o.clean(path), o.clean(home)))
}

// Discover finds the AI tools under env.Home. Missing tools are simply absent; missing or malformed
// files become warnings. It returns an error only when env itself is unusable.
func Discover(env Env) (Report, error) {
	if strings.TrimSpace(env.Home) == "" {
		return Report{}, errors.New("discovery: home folder is not set")
	}
	o := hostOS()
	if env.os != nil {
		o = *env.os
	}
	home, err := o.abs(env.Home)
	if err != nil {
		return Report{}, fmt.Errorf("discovery: home folder: %w", err)
	}
	d := newDiscoverer(o, home)

	// Project folders: the ones we were given, plus every project Claude Code knows about.
	for _, p := range env.ProjectDirs {
		abs, err := d.expand(p, pathCtx{})
		if err != nil {
			d.warnf("project folder %q skipped: %v", p, err)
			continue
		}
		d.addProject(abs)
	}

	cc := d.loadClaudeJSON() // adds Claude Code's projects to d.projects
	var tools []Tool
	if t, ok := d.claudeDesktop(); ok {
		tools = append(tools, t)
	}
	if t, ok := d.cursor(); ok {
		tools = append(tools, t)
	}
	if t, ok := d.claudeCode(cc); ok {
		tools = append(tools, t)
	}

	r := Report{Tools: tools}
	for _, t := range r.Tools {
		for _, s := range t.Servers {
			for _, re := range s.Reaches {
				if d.os.isBroadReach(re.Path, d.home) {
					what := "the whole home folder"
					if d.os.isRoot(re.Path) {
						what = "the whole disk"
					}
					d.warnf("%s server %q can reach %s (%s)", t.ID, s.Name, what, re.Path)
				}
			}
		}
	}
	r.Warnings = d.warnings
	return normalize(r), nil
}

// JSON returns the report's JSON form with lower_snake_case keys, sorted deterministically, with
// empty lists written as [] rather than null.
func (r Report) JSON() ([]byte, error) {
	return json.Marshal(normalize(r))
}

// normalize returns a sorted, deduplicated deep copy of r.
func normalize(r Report) Report {
	out := Report{Tools: make([]Tool, 0, len(r.Tools))}
	for _, t := range r.Tools {
		nt := t
		nt.Servers = normalizeServers(t.Servers)
		out.Tools = append(out.Tools, nt)
	}
	sort.SliceStable(out.Tools, func(i, j int) bool {
		if out.Tools[i].ID != out.Tools[j].ID {
			return out.Tools[i].ID < out.Tools[j].ID
		}
		return out.Tools[i].ConfigPath < out.Tools[j].ConfigPath
	})
	out.Warnings = uniqueSorted(r.Warnings)
	return out
}

func normalizeServers(in []Server) []Server {
	out := make([]Server, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		ns := s
		ns.Reaches = dedupeReaches(s.Reaches)
		key := serverKey(ns)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ns)
	}
	sort.SliceStable(out, func(i, j int) bool { return serverKey(out[i]) < serverKey(out[j]) })
	return out
}

// serverKey orders servers by name, then command, then everything else, so the order never
// depends on map iteration or file order.
func serverKey(s Server) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\x00%s\x00%t\x00%t", s.Name, s.Command, s.Egress, s.Wrapped)
	for _, r := range s.Reaches {
		fmt.Fprintf(&b, "\x00%s\x00%s\x00%t", r.Path, r.How, r.Write)
	}
	return b.String()
}

// dedupeReaches keeps one reach per (path, how); if any copy can write, the kept one can.
func dedupeReaches(in []Reach) []Reach {
	type key struct{ path, how string }
	idx := map[key]int{}
	out := make([]Reach, 0, len(in))
	for _, r := range in {
		r.Path = filepath.Clean(r.Path)
		k := key{r.Path, r.How}
		if i, ok := idx[k]; ok {
			out[i].Write = out[i].Write || r.Write
			continue
		}
		idx[k] = len(out)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].How < out[j].How
	})
	return out
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	m := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// discoverer carries state through one Discover call.
type discoverer struct {
	os          osLayer
	lay         layout
	home        string
	projects    []string // absolute, cleaned, unique, in the order found
	projectSeen map[string]bool
	warnings    []string
}

func newDiscoverer(o osLayer, home string) *discoverer {
	home = o.canon(home)
	return &discoverer{os: o, lay: o.layout(home), home: home}
}

func (d *discoverer) warnf(format string, args ...any) {
	d.warnings = append(d.warnings, fmt.Sprintf(format, args...))
}

func (d *discoverer) addProject(p string) {
	if d.projectSeen == nil {
		d.projectSeen = map[string]bool{}
	}
	if d.projectSeen[p] {
		return
	}
	d.projectSeen[p] = true
	d.projects = append(d.projects, p)
}

// DescribeServer describes one stdio MCP server from its command line, as discovery would if it
// found it in a config: the program, the folders it reaches and whether it can send data off the
// device. cwd resolves relative paths ("" refuses them). Warnings are dropped. The MCP proxy uses
// it to decide egress for the server it runs.
func DescribeServer(home, name, command string, args []string, cwd string) Server {
	d := newDiscoverer(hostOS(), home)
	s, ok := d.buildServerArgs(name, rawServer{Command: command}, args, serverSource{file: "(command line)", ctx: pathCtx{cwd: cwd}})
	if !ok {
		return Server{Name: name, Egress: true}
	}
	return s
}
