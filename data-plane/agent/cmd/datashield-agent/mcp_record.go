package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/mcpinstall"
)

// installedFile remembers which servers `mcp install` wrapped. An AI tool can later rewrite its
// own config and drop the wrapper (Claude Code rewrites ~/.claude.json while it runs), so
// `mcp status` and `scan` compare this list with the configs and say when an install was undone.
const installedFile = "mcp-installed.json"

type installedServer struct {
	ToolID  string `json:"tool_id"`
	Project string `json:"project,omitempty"`
	Server  string `json:"server"`
}

func (s installedServer) key() string { return s.ToolID + "\x00" + s.Project + "\x00" + s.Server }

func installedPath() (string, error) {
	p, err := config.DefaultPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), installedFile), nil
}

func loadInstalled(path string) []installedServer {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var list []installedServer
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	return list
}

func saveInstalled(path string, list []installedServer) error {
	sort.Slice(list, func(i, j int) bool { return list[i].key() < list[j].key() })
	if list == nil {
		list = []installedServer{}
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// recordInstall adds the servers an install wrapped and drops those an uninstall put back.
func recordInstall(path string, res mcpinstall.Result, install bool) error {
	byKey := map[string]installedServer{}
	for _, s := range loadInstalled(path) {
		byKey[s.key()] = s
	}
	for _, c := range res.Changes {
		s := installedServer{ToolID: c.ToolID, Project: c.Project, Server: c.Server}
		switch {
		case install && c.Action == mcpinstall.ActionWrapped:
			byKey[s.key()] = s
		case !install && c.Action == mcpinstall.ActionUnwrapped:
			delete(byKey, s.key())
		}
	}
	list := make([]installedServer, 0, len(byKey))
	for _, s := range byKey {
		list = append(list, s)
	}
	return saveInstalled(path, list)
}

// undoneInstalls returns the recorded servers that are in their tool's config but no longer
// wrapped. Records for servers that left the config, or whose project folder was deleted, are
// forgotten.
func undoneInstalls(home, path string) []installedServer {
	list := loadInstalled(path)
	if len(list) == 0 {
		return nil
	}
	st, err := mcpinstall.Status(home, discovery.ToolIDs())
	if err != nil {
		return nil
	}
	state := map[string]string{}
	for _, s := range st {
		state[installedServer{ToolID: s.ToolID, Project: s.Project, Server: s.Server}.key()] = s.State
	}
	var keep, undone []installedServer
	for _, s := range list {
		switch state[s.key()] {
		case mcpinstall.StateWrapped:
			keep = append(keep, s)
		case mcpinstall.StateNotWrapped:
			keep = append(keep, s)
			undone = append(undone, s)
		}
	}
	if len(keep) != len(list) {
		_ = saveInstalled(path, keep)
	}
	return undone
}

// printUndone warns about each install that an AI tool undid.
func printUndone(w io.Writer, undone []installedServer) {
	for _, s := range undone {
		tool := toolNames[s.ToolID]
		if tool == "" {
			tool = s.ToolID
		}
		fmt.Fprintf(w, "Warning: %s no longer runs %q through DataShield (it rewrote its settings). Quit %s, then run: datashield-agent mcp install --tool %s --server %s\n",
			tool, s.Server, tool, s.ToolID, s.Server)
	}
}
