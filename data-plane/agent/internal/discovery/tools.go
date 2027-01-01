package discovery

import (
	"encoding/json"
	"sort"
)

// Config file locations per operating system: see layout.go.

// Claude Desktop: claude_desktop_config.json (macOS ~/Library/Application Support/Claude,
// Windows %APPDATA%\Claude, Linux ~/.config/Claude), key mcpServers.
//
// Gap (Windows): the Microsoft Store build may keep this file in a virtualized
// %LOCALAPPDATA%\Packages\<package>\LocalCache\Roaming\Claude folder; it is not read.
//
// Gap: desktop extensions (.mcpb, formerly .dxt) installed from inside the app are not read. Their
// manifest.json declares user_config entries of type "directory" (for example a filesystem
// extension's allowed_directories) that the app fills in and passes to the server as
// ${user_config.<key>} in args or env, so they can grant folder access. Where the app keeps
// installed extensions and the values users entered is not publicly documented (believed to be
// folders named "Claude Extensions" and "Claude Extensions Settings" next to this config), so
// discovery does not guess. Reading them needs: the extension's manifest (server command,
// user_config keys of type directory) and its saved settings (enabled flag and only those
// directory values; other user_config values may be API keys and must never be read out).
func (d *discoverer) claudeDesktop() (Tool, bool) {
	path := d.lay.claudeDesktopConfig
	obj, exists := d.readJSONObject(path)
	if !exists {
		return Tool{}, false
	}
	t := Tool{ID: ToolClaudeDesktop, Name: "Claude Desktop", ConfigPath: path}
	t.Servers = d.parseServers(obj["mcpServers"], serverSource{file: path})
	return t, true
}

// Cursor: ~/.cursor/mcp.json (global) and <folder>/.cursor/mcp.json for each folder Cursor has
// had open. Those folders are the ones Cursor recorded in its workspaceStorage (see
// cursor_workspaces.go), plus every known project with a .cursor folder (Cursor creates it in a
// folder it opens). Cursor's own agent reaches each of them. Cursor counts as installed when
// ~/.cursor or Cursor's application support folder exists, or any mcp.json is found.
func (d *discoverer) cursor() (Tool, bool) {
	globalPath := d.lay.cursorGlobalConfig
	t := Tool{ID: ToolCursor, Name: "Cursor"}
	found := false

	if obj, exists := d.readJSONObject(globalPath); exists {
		found = true
		t.ConfigPath = globalPath
		t.Servers = append(t.Servers, d.parseServers(obj["mcpServers"], serverSource{file: globalPath})...)
	}

	var folders []string
	for _, p := range d.projects {
		if d.os.isDir(d.os.join(p, cursorDirName)) {
			folders = append(folders, p)
		}
	}
	folders = append(folders, d.cursorOpenedFolders()...)

	builtin := Server{Name: BuiltinServerName, Egress: true}
	seen := map[string]bool{}
	for _, p := range folders {
		if seen[p] {
			continue
		}
		seen[p] = true
		builtin.Reaches = append(builtin.Reaches, Reach{Path: p, Write: true, How: HowCursorWorkspace})
		cfg := d.os.join(p, cursorDirName, mcpJSONName)
		if d.os.samePath(cfg, globalPath) {
			continue // the home folder opened as a workspace: its mcp.json is the global one
		}
		obj, exists := d.readJSONObject(cfg)
		if !exists {
			continue
		}
		found = true
		if t.ConfigPath == "" {
			t.ConfigPath = cfg
		}
		src := serverSource{file: cfg, ctx: pathCtx{workspace: p}}
		t.Servers = append(t.Servers, d.parseServers(obj["mcpServers"], src)...)
	}

	if !found {
		for _, dir := range []string{d.os.join(d.home, cursorDirName), d.lay.cursorUserDir} {
			if d.os.isDir(dir) {
				t.ConfigPath = dir
				found = true
				break
			}
		}
		if !found {
			return Tool{}, false
		}
	}
	if len(builtin.Reaches) > 0 {
		t.Servers = append(t.Servers, builtin)
	}
	return t, true
}

// claudeJSON is what discovery takes from ~/.claude.json, which Claude Code writes for itself.
// It also holds account details and history; only mcpServers and projects are decoded.
type claudeJSON struct {
	path     string
	exists   bool
	servers  json.RawMessage
	projects map[string]json.RawMessage // project path -> per-project state
}

// loadClaudeJSON reads ~/.claude.json and records Claude Code's projects as known projects, so the
// per-project files of every tool are looked for there too.
func (d *discoverer) loadClaudeJSON() claudeJSON {
	cj := claudeJSON{path: d.lay.claudeCodeState}
	obj, exists := d.readJSONObject(cj.path)
	cj.exists = exists
	if obj == nil {
		return cj
	}
	cj.servers = obj["mcpServers"]
	if raw, ok := obj["projects"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &cj.projects); err != nil {
			d.warnf("%s: projects is not an object, skipped", cj.path)
			cj.projects = nil
		}
	}
	keys := make([]string, 0, len(cj.projects))
	for k := range cj.projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, err := d.expand(k, pathCtx{})
		if err != nil {
			d.warnf("%s: project %s skipped: %v", cj.path, quote(k), err)
			delete(cj.projects, k)
			continue
		}
		if !d.os.isDir(p) {
			// Claude Code keeps entries for folders that were deleted or moved. Nothing there can
			// be reached any more, and their servers can't start: leave them out of the reach map.
			d.warnf("%s: project %s no longer exists, its MCP servers and folder left out", cj.path, quote(k))
			delete(cj.projects, k)
			continue
		}
		d.addProject(p)
	}
	return cj
}

// Claude Code:
//   - ~/.claude.json: top-level mcpServers (user scope); under "projects", each key is a folder
//     Claude Code has been used in (its own agent reads and writes there) with that project's
//     mcpServers (local scope);
//   - <project>/.mcp.json: mcpServers shared with the project (project scope);
//   - ~/.claude/settings.json and <project>/.claude/settings.json and settings.local.json:
//     permissions.additionalDirectories, more folders Claude Code may read and write.
//
// Project-scoped servers start in the project folder, so their relative paths resolve against it.
// Claude Code counts as installed when ~/.claude.json or ~/.claude/settings.json exists.
func (d *discoverer) claudeCode(cj claudeJSON) (Tool, bool) {
	t := Tool{ID: ToolClaudeCode, Name: "Claude Code"}
	builtin := Server{Name: BuiltinServerName, Egress: true}

	if cj.exists {
		t.ConfigPath = cj.path
		t.Servers = append(t.Servers, d.parseServers(cj.servers, serverSource{file: cj.path})...)
		keys := make([]string, 0, len(cj.projects))
		for k := range cj.projects {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p, _ := d.expand(k, pathCtx{}) // checked in loadClaudeJSON
			builtin.Reaches = append(builtin.Reaches, Reach{Path: p, Write: true, How: HowClaudeCodeProj})
			var proj struct {
				MCPServers json.RawMessage `json:"mcpServers"`
			}
			if err := json.Unmarshal(cj.projects[k], &proj); err != nil {
				d.warnf("%s: project %s is not an object, its MCP servers skipped", cj.path, quote(k))
				continue
			}
			src := serverSource{file: cj.path, ctx: pathCtx{cwd: p}}
			t.Servers = append(t.Servers, d.parseServers(proj.MCPServers, src)...)
		}
	}

	userSettings := d.lay.claudeCodeSettings
	if obj, exists := d.readJSONObject(userSettings); exists {
		if t.ConfigPath == "" {
			t.ConfigPath = userSettings
		}
		builtin.Reaches = append(builtin.Reaches, d.additionalDirs(obj, userSettings, pathCtx{})...)
	}
	if t.ConfigPath == "" {
		return Tool{}, false
	}

	for _, p := range d.projects {
		for _, name := range []string{settingsJSONName, "settings.local.json"} {
			f := d.os.join(p, claudeDirName, name)
			if obj, exists := d.readJSONObject(f); exists {
				builtin.Reaches = append(builtin.Reaches, d.additionalDirs(obj, f, pathCtx{cwd: p})...)
			}
		}
		f := d.os.join(p, ".mcp.json")
		if obj, exists := d.readJSONObject(f); exists {
			src := serverSource{file: f, ctx: pathCtx{cwd: p}}
			t.Servers = append(t.Servers, d.parseServers(obj["mcpServers"], src)...)
		}
	}

	if len(builtin.Reaches) > 0 {
		t.Servers = append(t.Servers, builtin)
	}
	return t, true
}

// additionalDirs reads permissions.additionalDirectories from a Claude Code settings file.
func (d *discoverer) additionalDirs(obj map[string]json.RawMessage, file string, pc pathCtx) []Reach {
	raw, ok := obj["permissions"]
	if !ok || string(raw) == "null" {
		return nil
	}
	var perms struct {
		AdditionalDirectories json.RawMessage `json:"additionalDirectories"`
	}
	if err := json.Unmarshal(raw, &perms); err != nil {
		d.warnf("%s: permissions is not an object, skipped", file)
		return nil
	}
	if len(perms.AdditionalDirectories) == 0 || string(perms.AdditionalDirectories) == "null" {
		return nil
	}
	var dirs []string
	if err := json.Unmarshal(perms.AdditionalDirectories, &dirs); err != nil {
		d.warnf("%s: permissions.additionalDirectories is not a list of strings, skipped", file)
		return nil
	}
	var out []Reach
	for _, dir := range dirs {
		p, err := d.expand(dir, pc)
		if err != nil {
			d.warnf("%s: additional directory %s skipped: %v", file, quote(dir), err)
			continue
		}
		out = append(out, Reach{Path: p, Write: true, How: HowClaudeCodeAddDir})
	}
	return out
}

// MCPConfigPath is the user-level MCP config file of a tool under home on this computer, the file
// `mcp install` rewrites: Claude Desktop's claude_desktop_config.json (in its per-OS folder, see
// layout.go), Cursor's ~/.cursor/mcp.json and Claude Code's ~/.claude.json. "" for an unknown tool
// id.
func MCPConfigPath(home, toolID string) string { return hostOS().mcpConfigPath(home, toolID) }

func (o osLayer) mcpConfigPath(home, toolID string) string {
	lay := o.layout(home)
	switch toolID {
	case ToolClaudeDesktop:
		return lay.claudeDesktopConfig
	case ToolCursor:
		return lay.cursorGlobalConfig
	case ToolClaudeCode:
		return lay.claudeCodeState
	}
	return ""
}

// ToolIDs lists the tools discovery knows, in a fixed order.
func ToolIDs() []string { return []string{ToolClaudeDesktop, ToolCursor, ToolClaudeCode} }
