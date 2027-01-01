package discovery

import "strings"

// layout is where the AI tools keep their files on one operating system, as absolute paths.
//
//	                      macOS                              Windows                 Linux
//	Claude Desktop config ~/Library/Application Support/     %APPDATA%\Claude\       ~/.config/Claude/
//	                      Claude/claude_desktop_config.json  claude_desktop_config.json (same name)
//	Cursor user folder    ~/Library/Application Support/     %APPDATA%\Cursor\User   ~/.config/Cursor/User
//	                      Cursor/User
//	Cursor MCP config     ~/.cursor/mcp.json on all three (%USERPROFILE%\.cursor\mcp.json)
//	Claude Code           ~/.claude.json and ~/.claude/settings.json on all three
//
// %APPDATA% and $XDG_CONFIG_HOME are read from the environment only when the home folder being
// looked at is the current user's own (%USERPROFILE% or $HOME): for any other home (a test
// fixture, `--home DIR`) the default place under that home is used, so a scan never mixes two
// homes.
type layout struct {
	claudeDesktopConfig string
	cursorUserDir       string // Cursor's VS Code style user folder (workspaceStorage lives here)
	cursorGlobalConfig  string
	claudeCodeState     string
	claudeCodeSettings  string
}

// Names shared by all operating systems, relative to the home folder or a project.
const (
	cursorDirName        = ".cursor"
	mcpJSONName          = "mcp.json"
	claudeCodeStateName  = ".claude.json"
	claudeDirName        = ".claude"
	settingsJSONName     = "settings.json"
	claudeDesktopCfgName = "claude_desktop_config.json"
)

func (o osLayer) layout(home string) layout {
	var appConfig string // the folder holding Claude's and Cursor's per-user folders
	switch o.goos {
	case "darwin":
		appConfig = o.join(home, "Library", "Application Support")
	case "windows":
		appConfig = o.appData(home)
	default: // Linux and other Unix systems follow the XDG base directory spec
		appConfig = o.xdgConfigHome(home)
	}
	return layout{
		claudeDesktopConfig: o.join(appConfig, "Claude", claudeDesktopCfgName),
		cursorUserDir:       o.join(appConfig, "Cursor", "User"),
		cursorGlobalConfig:  o.join(home, cursorDirName, mcpJSONName),
		claudeCodeState:     o.join(home, claudeCodeStateName),
		claudeCodeSettings:  o.join(home, claudeDirName, settingsJSONName),
	}
}

// ownHome reports whether home is the current user's home folder, as the environment names it.
func (o osLayer) ownHome(home string) bool {
	name := "HOME"
	if o.windows() {
		name = "USERPROFILE"
	}
	h := o.env(name)
	return h != "" && o.isAbs(h) && o.samePath(o.clean(h), o.clean(home))
}

// envDir reads a folder from the environment for the user's own home; "" otherwise.
func (o osLayer) envDir(home, name string) string {
	if !o.ownHome(home) {
		return ""
	}
	v := o.env(name)
	if v == "" || !o.isAbs(v) {
		return ""
	}
	return o.canon(v)
}

// appData is %APPDATA% (roaming application data), by default <home>\AppData\Roaming.
func (o osLayer) appData(home string) string {
	if v := o.envDir(home, "APPDATA"); v != "" {
		return v
	}
	return o.join(home, "AppData", "Roaming")
}

// localAppData is %LOCALAPPDATA%, by default <home>\AppData\Local.
func (o osLayer) localAppData(home string) string {
	if v := o.envDir(home, "LOCALAPPDATA"); v != "" {
		return v
	}
	return o.join(home, "AppData", "Local")
}

// xdgConfigHome is $XDG_CONFIG_HOME, by default ~/.config.
func (o osLayer) xdgConfigHome(home string) string {
	if v := o.envDir(home, "XDG_CONFIG_HOME"); v != "" {
		return v
	}
	return o.join(home, ".config")
}

// windowsEnvDir resolves the %NAME% variables a Windows config may use for a folder. ok is false
// for any other variable: it lives in the tool's environment, which the agent can't see.
func (o osLayer) windowsEnvDir(home, name string) (string, bool) {
	switch strings.ToUpper(name) {
	case "USERPROFILE", "HOME":
		return home, true
	case "APPDATA":
		return o.appData(home), true
	case "LOCALAPPDATA":
		return o.localAppData(home), true
	}
	return "", false
}
