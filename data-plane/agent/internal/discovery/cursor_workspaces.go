package discovery

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"strings"
)

// Cursor is built on VS Code and keeps VS Code's per-workspace storage: one folder per window
// ever opened, under <Cursor user folder>/workspaceStorage/<hash>/ (macOS ~/Library/Application
// Support/Cursor/User, Windows %APPDATA%\Cursor\User, Linux ~/.config/Cursor/User), each with a
// workspace.json that says what the window had open:
//
//	{"folder": "file:///Users/me/code/webapp"}                      a single folder (URI, percent-encoded)
//	{"folder": "file:///c%3A/Users/me/code/webapp"}                 the same on Windows
//	{"workspace": "file:///Users/me/team.code-workspace"}           a multi-root workspace file
//
// A .code-workspace file (JSON with comments) lists its folders as {"path": "..."} (absolute or
// relative to the file's own folder) or {"uri": "file:///..."}. Untitled multi-root workspaces
// live under <Cursor app folder>/Workspaces/<id>/workspace.json and are read the same way, through
// the "workspace" URI that points at them.
//
// Every folder found this way has been opened in Cursor, so Cursor's own agent can read and write
// it, and its <folder>/.cursor/mcp.json (if any) applies there.
//
// Other places Cursor (like VS Code) records opened folders, and why they are not read:
//   - User/globalStorage/state.vscdb, key history.recentlyOpenedPathsList: the "Open Recent"
//     list. It is SQLite, and the agent is standard library only. A folder in it normally also
//     has a workspaceStorage entry, so it would add little beyond recency.
//   - User/globalStorage/storage.json, keys windowsState (last active and open windows),
//     backupWorkspaces and profileAssociations.workspaces: plain JSON, but only the windows open
//     at last quit or with unsaved work, normally again a subset of workspaceStorage.
//   - Older VS Code builds kept the recent list as openedPathsList in storage.json. Not read.
//
// Gap: a workspaceStorage entry can outlive the folder's place in "Open Recent", so a folder
// opened once long ago may still count as reached while it exists. That is the safe direction for
// an exposure report. Folders that no longer exist are skipped quietly.
// cursorOpenedFolders returns the existing folders recorded in Cursor's workspaceStorage, in a
// stable order (storage folder name, then the order inside a workspace file).
func (d *discoverer) cursorOpenedFolders() []string {
	storage := d.os.join(d.lay.cursorUserDir, "workspaceStorage")
	entries, err := d.os.readDir(storage)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		d.warnf("%s: cannot read: %v", storage, errors.Unwrap(err))
		return nil
	}
	var out []string
	for _, e := range entries { // os.ReadDir sorts by name
		if !e.IsDir() {
			continue
		}
		file := d.os.join(storage, e.Name(), "workspace.json")
		obj, _ := d.readJSONObject(file)
		if obj == nil {
			continue // no file (an empty window), or a warning was already given
		}
		if uri, ok := d.uriField(obj, "folder", file); ok {
			if p, ok := d.fileURIPath(uri, file, "folder"); ok && d.os.isDir(p) {
				out = append(out, p)
			}
		}
		if uri, ok := d.uriField(obj, "workspace", file); ok {
			if p, ok := d.fileURIPath(uri, file, "workspace"); ok {
				out = append(out, d.codeWorkspaceFolders(p)...)
			}
		}
	}
	return out
}

// uriField reads obj[key] as a string. A missing or null key is not a warning.
func (d *discoverer) uriField(obj map[string]json.RawMessage, key, file string) (string, bool) {
	raw, ok := obj[key]
	if !ok || string(raw) == "null" {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		d.warnf("%s: %s is not a URI string, skipped", file, key)
		return "", false
	}
	return s, true
}

// fileURIPath turns a file:// URI into an absolute, cleaned local path. URIs with another scheme
// (vscode-remote://, vscode-vfs://, ...) are folders on another machine or in a virtual file
// system: they are skipped without a warning. The URI itself is never put in a warning, since a
// malformed one may hold anything.
func (d *discoverer) fileURIPath(raw, file, key string) (string, bool) {
	// Check the scheme first: remote URIs often hold escapes in the host part (ssh-remote%2Bhost)
	// that a strict parser rejects.
	if i := strings.Index(raw, ":"); i < 0 || !strings.EqualFold(raw[:i], "file") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		d.warnf("%s: %s is not a valid URI, skipped", file, key)
		return "", false
	}
	if u.Host != "" && u.Host != "localhost" {
		return "", false // a network share named by host; not a local folder
	}
	p := u.Path
	if d.os.winSyntax() {
		// file:///c:/Users/me -> c:/Users/me (the colon may have been written %3A)
		if len(p) >= 3 && p[0] == '/' && isLetter(p[1]) && p[2] == ':' {
			p = p[1:]
		}
	}
	if p == "" || !d.os.isAbs(p) {
		d.warnf("%s: %s is a file URI without an absolute path, skipped", file, key)
		return "", false
	}
	return d.os.canon(p), true
}

// codeWorkspaceFolders reads the folders of a .code-workspace file. A file that no longer exists
// is skipped quietly; folders that no longer exist too.
func (d *discoverer) codeWorkspaceFolders(file string) []string {
	obj, _ := d.readJSONCObject(file)
	if obj == nil {
		return nil
	}
	raw, ok := obj["folders"]
	if !ok || string(raw) == "null" {
		return nil
	}
	var folders []struct {
		Path *string `json:"path"`
		URI  *string `json:"uri"`
	}
	if err := json.Unmarshal(raw, &folders); err != nil {
		d.warnf("%s: folders is not a list of folder entries, skipped", file)
		return nil
	}
	base := d.os.dir(file)
	var out []string
	for _, f := range folders {
		var p string
		switch {
		case f.Path != nil:
			p = *f.Path
			if p == "" {
				continue
			}
			if !d.os.isAbs(p) {
				p = d.os.join(base, p)
			}
			p = d.os.canon(p)
		case f.URI != nil:
			var ok bool
			if p, ok = d.fileURIPath(*f.URI, file, "folders[].uri"); !ok {
				continue
			}
		default:
			continue
		}
		if d.os.isDir(p) {
			out = append(out, p)
		}
	}
	return out
}
