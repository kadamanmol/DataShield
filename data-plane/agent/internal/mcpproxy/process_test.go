//go:build unix

package mcpproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary stands in for an MCP server when DATASHIELD_FAKE_MCP is set.
func TestMain(m *testing.M) {
	if mode := os.Getenv("DATASHIELD_FAKE_MCP"); mode != "" {
		os.Exit(fakeServer(mode))
	}
	os.Exit(m.Run())
}

// fakeServer answers tools/call with the "text" argument as its result and other requests
// with an empty result; it echoes non-JSON lines. Modes change how it ends.
func fakeServer(mode string) int {
	fmt.Fprintln(os.Stderr, "fake server: started")
	if mode == "self-kill" {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Second)
	}
	if mode == "wait-signal" {
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGTERM)
		fmt.Println(`{"jsonrpc":"2.0","method":"notifications/ready"}`)
		<-sigs
		fmt.Fprintln(os.Stderr, "fake server: got SIGTERM")
		return 42
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	for in.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(in.Bytes(), &msg) != nil {
			fmt.Println(in.Text())
			continue
		}
		if len(msg.ID) == 0 {
			continue
		}
		var res any = map[string]any{}
		if msg.Method == "tools/call" {
			res = map[string]any{"content": []map[string]string{{"type": "text", "text": msg.Params.Arguments["text"]}}}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": res})
		fmt.Println(string(b))
	}
	if mode == "exit-3" {
		return 3
	}
	return 0
}

func fakeCommand(mode string) Command {
	return Command{Path: os.Args[0], Env: append(os.Environ(), "DATASHIELD_FAKE_MCP="+mode)}
}

func TestRunPassesThroughAndReturnsExitCode(t *testing.T) {
	f := newFakes(20)
	h := newHarness("redact", "high", true)
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		"hello, not json\n" +
		call(2, "echo", map[string]any{"text": "here is " + f.github})
	var out, errOut bytes.Buffer
	code, err := Run(h.p, fakeCommand("exit-3"), strings.NewReader(in), &out, &errOut)
	if err != nil || code != 3 {
		t.Fatalf("code %d, err %v", code, err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || lines[0] != `{"id":1,"jsonrpc":"2.0","result":{}}` || lines[1] != "hello, not json" {
		t.Fatalf("output %q", out.String())
	}
	if strings.Contains(out.String(), f.github) {
		t.Fatal("the secret reached the server or came back unredacted")
	}
	if !strings.Contains(errOut.String(), "fake server: started") {
		t.Fatalf("stderr not passed through: %q", errOut.String())
	}
	if len(h.events) != 1 || h.events[0].Direction != ToServer || h.events[0].Action != ActionRedacted {
		t.Fatalf("events %+v", h.events) // the echo came back already redacted
	}
}

func TestRunForwardsSignals(t *testing.T) {
	h := newHarness("log", "high", true)
	inR, inW := io.Pipe()
	defer inW.Close()
	outR, outW := io.Pipe()
	var errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		code, _ := Run(h.p, fakeCommand("wait-signal"), inR, outW, &errOut)
		_ = outW.Close()
		done <- code
	}()
	ready, err := bufio.NewReader(outR).ReadString('\n')
	if err != nil || !strings.Contains(ready, "notifications/ready") {
		t.Fatalf("server not ready: %q %v", ready, err)
	}
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 42 {
			t.Fatalf("exit code %d, want the child's 42", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM was not forwarded")
	}
}

func TestRunReportsSignalDeathAndStartFailure(t *testing.T) {
	h := newHarness("log", "high", true)
	code, err := Run(h.p, fakeCommand("self-kill"), strings.NewReader(""), io.Discard, io.Discard)
	if err != nil || code != 128+int(syscall.SIGKILL) {
		t.Fatalf("code %d err %v", code, err)
	}
	code, err = Run(h.p, Command{Path: "/nonexistent/mcp-server"}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || code != 127 {
		t.Fatalf("missing program: code %d err %v", code, err)
	}
}

func TestResolveCommandLine(t *testing.T) {
	c := Command{Path: "FOO=1 node server.js --flag", Args: []string{"x"}}.Resolve()
	if c.Path != "node" || strings.Join(c.Args, " ") != "server.js --flag x" || c.Env[len(c.Env)-1] != "FOO=1" {
		t.Fatalf("%+v", c)
	}
	if c := (Command{Path: "uvx", Args: []string{"a b"}}).Resolve(); c.Path != "uvx" || c.Args[0] != "a b" {
		t.Fatalf("%+v", c)
	}
}
