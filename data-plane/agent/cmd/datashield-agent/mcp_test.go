package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/keystore"
	"datashield/agent/internal/upload/contracttest"
)

// The test binary stands in for an MCP server when DATASHIELD_FAKE_MCP is set: it answers each
// tools/call with its "text" argument.
func TestMain(m *testing.M) {
	if os.Getenv("DATASHIELD_FAKE_MCP") != "" {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Params struct {
					Arguments map[string]string `json:"arguments"`
				} `json:"params"`
			}
			if json.Unmarshal(in.Bytes(), &msg) != nil || len(msg.ID) == 0 {
				continue
			}
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{
				"content": []map[string]string{{"type": "text", "text": msg.Params.Arguments["text"]}}}})
			fmt.Println(string(b))
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// testAgent is an absolute agent path on every system; on Windows written with / so it reads
// the same inside a JSON config.
var testAgent = func() string {
	if runtime.GOOS == "windows" {
		return "C:/DataShield/datashield-agent.exe"
	}
	return "/opt/datashield/datashield-agent"
}()

func useAgentPath(t *testing.T) {
	old := agentPath
	agentPath = func() (string, error) { return testAgent, nil }
	t.Cleanup(func() { agentPath = old })
}

func TestMCPInstallStatusUninstall(t *testing.T) {
	isolate(t)
	useAgentPath(t)
	home, _ := fakeHome(t)
	cfg := discovery.MCPConfigPath(home, discovery.ToolClaudeDesktop)
	orig, _ := os.ReadFile(cfg)
	var out, errOut bytes.Buffer
	if code := realMain([]string{"mcp", "install", "--tool", "claude-desktop", "--all", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("install: %d %s", code, errOut.String())
	}
	for _, want := range []string{"wrapped", "filesystem", "backup: " + cfg + ".datashield-backup-", "Proxy mode: log", "Restart Claude Desktop"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("install output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := realMain([]string{"mcp", "status", "--home", home}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "filesystem") || !strings.Contains(out.String(), "wrapped") ||
		!strings.Contains(out.String(), "Mode: log") || !strings.Contains(out.String(), "Events waiting to be sent: 0") {
		t.Fatalf("status: %s %s", out.String(), errOut.String())
	}
	out.Reset()
	if code := realMain([]string{"discover", "--home", home}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"wrapped": true`) || !strings.Contains(out.String(), `"command": "npx"`) {
		t.Fatalf("discover through the wrapper: %s", out.String())
	}
	out.Reset()
	if code := realMain([]string{"mcp", "uninstall", "--tool", "claude-desktop", "--server", "filesystem", "--home", home}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "unwrapped") {
		t.Fatalf("uninstall: %d %s %s", code, out.String(), errOut.String())
	}
	if back, _ := os.ReadFile(cfg); !bytes.Equal(back, orig) {
		t.Fatalf("not restored:\n%s", back)
	}
}

func TestMCPUsageErrors(t *testing.T) {
	isolate(t)
	var out, errOut bytes.Buffer
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"mcp"}, 2},
		{[]string{"mcp", "bogus"}, 2},
		{[]string{"mcp", "run", "--tool", "cursor"}, 2},
		{[]string{"mcp", "install", "--tool", "cursor"}, 1},
		{[]string{"mcp", "install", "--tool", "cursor", "--server", "a", "--all"}, 1},
		{[]string{"mcp", "help"}, 0},
	} {
		if code := realMain(c.args, &out, &errOut); code != c.code {
			t.Errorf("%v: code %d, want %d", c.args, code, c.code)
		}
	}
}

// End to end: a tool call with a secret goes through `mcp run` in redact mode, the event is
// queued without the value, and the next scan uploads it.
func TestMCPRunQueuesEventsAndScanUploadsThem(t *testing.T) {
	mem := isolate(t)
	old := deviceKeys
	deviceKeys = func() keystore.Store { return mem }
	t.Cleanup(func() { deviceKeys = old })
	pub, key, _ := ed25519.GenerateKey(nil)
	_ = mem.Save(key)
	cs := &contracttest.Server{Pub: pub}
	srv := httptest.NewServer(cs.Handler())
	defer srv.Close()
	cfgPath, _ := config.DefaultPath()
	if err := config.Save(cfgPath, config.Config{ServerURL: srv.URL, DeviceID: "dev-1", CredentialID: "cred-1", OrganizationID: "org-1",
		MCPProxy: &config.MCPProxySettings{Mode: "redact"}}); err != nil {
		t.Fatal(err)
	}

	secret := "ghp" + "_" + "k3J9xQ2mZ7vL0pR5tY8wB1nC4dF6gH2jK9sA"
	t.Setenv("DATASHIELD_FAKE_MCP", "1")
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "echo", "arguments": map[string]any{"text": "key " + secret}}})
	oldIn := stdin
	stdin = bytes.NewReader(append(req, '\n'))
	t.Cleanup(func() { stdin = oldIn })
	var out, errOut bytes.Buffer
	if code := realMain([]string{"mcp", "run", "--tool", "claude-desktop", "--server", "echo", "--", os.Args[0]}, &out, &errOut); code != 0 {
		t.Fatalf("run: %d %s", code, errOut.String())
	}
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "key [REDACTED:github-token]") {
		t.Fatalf("server answer: %q", out.String())
	}
	queue, err := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "mcp-events.jsonl"))
	if err != nil || bytes.Contains(queue, []byte(secret)) || bytes.Contains(queue, []byte("key ")) || bytes.Count(queue, []byte("\n")) != 1 {
		t.Fatalf("queue %q %v", queue, err)
	}
	if fi, _ := os.Stat(filepath.Join(filepath.Dir(cfgPath), "mcp-events.jsonl")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("queue mode %v", fi.Mode())
	}

	home, _ := fakeHome(t)
	out.Reset()
	if code := realMain([]string{"scan", "--home", home}, &out, &errOut); code != 0 {
		t.Fatalf("scan: %d %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "MCP proxy events: 1 sent (1 new), 0 servers wrapped.") {
		t.Fatalf("scan output:\n%s", out.String())
	}
	statuses, bodies, ids, last := cs.MCPSnapshot()
	if len(statuses) != 1 || statuses[0] != 200 || len(ids) != 1 || last.Actions["redacted"] != 1 || bytes.Contains(bodies[0], []byte(secret)) {
		t.Fatalf("events upload: %v %d %+v", statuses, len(ids), last)
	}
	// Nothing queued and nothing wrapped: the next scan sends no events batch.
	out.Reset()
	if code := realMain([]string{"scan", "--home", home}, &out, &errOut); code != 0 || strings.Contains(out.String(), "MCP proxy events") {
		t.Fatalf("second scan: %s", out.String())
	}
	out.Reset()
	if code := realMain([]string{"mcp", "upload", "--home", home}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "0 sent") {
		t.Fatalf("mcp upload: %d %s %s", code, out.String(), errOut.String())
	}
}
