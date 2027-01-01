// Package mcpwrap builds and reads the command line that runs an MCP server through the
// DataShield proxy:
//
//	<agent> mcp run --tool <tool_id> --server <name> [--no-args] -- <command> [args...]
//
// Discovery uses it to see through a wrapped server, `mcp install` to write one and
// `mcp uninstall` to restore the original from these args alone.
package mcpwrap

import "strings"

// NoArgsFlag marks a server whose config had no "args" key, so uninstall removes it again.
const NoArgsFlag = "--no-args"

// Wrapped is a server entry that runs through the proxy.
type Wrapped struct {
	ToolID  string
	Server  string
	NoArgs  bool     // the original entry had no "args" key
	Command string   // the real server's command, as it was in the config
	Args    []string // the real server's args
}

// IsAgent reports whether a program path names the DataShield agent (any build of it:
// datashield-agent, datashield-agent-darwin-arm64, C:\...\datashield-agent.exe). Both / and \
// separate folders, so a Windows config reads the same on any computer.
func IsAgent(command string) bool {
	base := strings.ToLower(strings.TrimSpace(command))
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	return base == "datashield-agent" || strings.HasPrefix(base, "datashield-agent-")
}

// Parse reads a wrapper's command and args. ok is false when the entry is not a proxy wrapper
// or its args are incomplete (no "--" or no command after it).
func Parse(command string, args []string) (Wrapped, bool) {
	if !IsAgent(command) {
		return Wrapped{}, false
	}
	return ParseArgs(args)
}

// ParseArgs reads the args of `mcp run` (starting with "mcp", "run").
func ParseArgs(args []string) (Wrapped, bool) {
	if len(args) < 2 || args[0] != "mcp" || args[1] != "run" {
		return Wrapped{}, false
	}
	w, rest, ok := ParseRunFlags(args[2:])
	if !ok || len(rest) == 0 {
		return Wrapped{}, false
	}
	w.Command, w.Args = rest[0], rest[1:]
	return w, true
}

// ParseRunFlags reads `--tool X --server Y [--no-args] --` and returns what follows "--".
// Flags may also be written --tool=X. ok is false without "--" or with an unknown flag.
func ParseRunFlags(args []string) (w Wrapped, rest []string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return w, args[i+1:], w.ToolID != "" && w.Server != ""
		}
		name, val, hasVal := strings.Cut(a, "=")
		switch name {
		case "--tool", "-tool", "--server", "-server":
			if !hasVal {
				if i+1 >= len(args) {
					return w, nil, false
				}
				i++
				val = args[i]
			}
			if strings.HasSuffix(name, "tool") {
				w.ToolID = val
			} else {
				w.Server = val
			}
		case NoArgsFlag, "-no-args":
			w.NoArgs = true
		default:
			return w, nil, false
		}
	}
	return w, nil, false
}

// Args is the wrapper's args for w (after the agent's own path).
func Args(w Wrapped) []string {
	out := []string{"mcp", "run", "--tool", w.ToolID, "--server", w.Server}
	if w.NoArgs {
		out = append(out, NoArgsFlag)
	}
	out = append(out, "--", w.Command)
	return append(out, w.Args...)
}
