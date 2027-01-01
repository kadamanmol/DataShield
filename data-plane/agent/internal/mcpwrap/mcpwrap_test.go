package mcpwrap

import (
	"reflect"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, w := range []Wrapped{
		{ToolID: "claude-desktop", Server: "fetch", Command: "uvx", Args: []string{"mcp-server-fetch"}},
		{ToolID: "cursor", Server: "odd -- name", NoArgs: true, Command: "npx -y pkg"},
		{ToolID: "claude-code", Server: "x", Command: "node", Args: []string{"--", "--tool", "a"}},
	} {
		got, ok := Parse("/Applications/DataShield/datashield-agent", Args(w))
		if !ok {
			t.Fatalf("%+v: not parsed", w)
		}
		if len(w.Args) == 0 {
			w.Args = []string{}
		}
		if len(got.Args) == 0 {
			got.Args = []string{}
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("got %+v, want %+v", got, w)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		cmd  string
		args []string
	}{
		{"npx", []string{"mcp", "run", "--tool", "a", "--server", "b", "--", "x"}},
		{"datashield-agent", []string{"scan"}},
		{"datashield-agent", []string{"mcp", "run", "--tool", "a", "--server", "b"}},
		{"datashield-agent", []string{"mcp", "run", "--tool", "a", "--server", "b", "--"}},
		{"datashield-agent", []string{"mcp", "run", "--server", "b", "--", "x"}},
		{"datashield-agent", []string{"mcp", "run", "--tool", "a", "--server", "b", "--what", "--", "x"}},
		{"datashield-agent", []string{"mcp", "run", "--tool"}},
	}
	for _, c := range cases {
		if _, ok := Parse(c.cmd, c.args); ok {
			t.Errorf("%s %v: parsed", c.cmd, c.args)
		}
	}
}

func TestIsAgent(t *testing.T) {
	for cmd, want := range map[string]bool{
		"/usr/local/bin/datashield-agent": true, "datashield-agent-darwin-arm64": true,
		"datashield-agentx": false, "node": false, "": false,
		`C:\Program Files\DataShield\datashield-agent.exe`: true, `C:/DS/DATASHIELD-AGENT.EXE`: true,
		"datashield-agent-windows-amd64.exe": true, `C:\tools\datashield-agent.exe.bak`: false, "node.exe": false,
	} {
		if IsAgent(cmd) != want {
			t.Errorf("%q", cmd)
		}
	}
}

func TestEqualsForm(t *testing.T) {
	w, ok := ParseArgs([]string{"mcp", "run", "--tool=cursor", "--server=a", "--", "x", "y"})
	if !ok || w.ToolID != "cursor" || w.Server != "a" || w.Command != "x" || !reflect.DeepEqual(w.Args, []string{"y"}) {
		t.Fatalf("%+v %v", w, ok)
	}
}
