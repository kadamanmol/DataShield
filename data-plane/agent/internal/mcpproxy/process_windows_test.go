//go:build windows

package mcpproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for an MCP server when DATASHIELD_FAKE_MCP is set (process_test.go
// does the same on Unix).
func TestMain(m *testing.M) {
	switch os.Getenv("DATASHIELD_FAKE_MCP") {
	case "":
		os.Exit(m.Run())
	case "sleep": // a grandchild that would outlive the server
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	case "spawn": // starts a grandchild after the first line, reports its pid, then waits
		in := bufio.NewReader(os.Stdin)
		_, _ = in.ReadString('\n')
		c := exec.Command(os.Args[0]) // #nosec G204 -- the test binary itself
		c.Env = append(os.Environ(), "DATASHIELD_FAKE_MCP=sleep")
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf(`{"jsonrpc":"2.0","method":"notifications/ready","params":{"pid":%d}}`+"\n", c.Process.Pid)
		_, _ = io.Copy(io.Discard, in)
		os.Exit(0)
	case "exit-3":
		fmt.Fprintln(os.Stderr, "fake server: started")
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			var msg struct {
				ID json.RawMessage `json:"id"`
			}
			if json.Unmarshal(in.Bytes(), &msg) != nil || len(msg.ID) == 0 {
				fmt.Println(in.Text())
				continue
			}
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{}}`+"\n", msg.ID)
		}
		os.Exit(3)
	}
	os.Exit(2)
}

func fakeServer(mode string) Command {
	return Command{Path: os.Args[0], Env: append(os.Environ(), "DATASHIELD_FAKE_MCP="+mode)}
}

func TestRunOnWindowsPassesThroughAndReturnsExitCode(t *testing.T) {
	h := newHarness("log", "high", true)
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" + "hello, not json\n"
	var out, errOut bytes.Buffer
	code, err := Run(h.p, fakeServer("exit-3"), strings.NewReader(in), &out, &errOut)
	if err != nil || code != 3 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if !strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), "hello, not json") {
		t.Fatalf("output %q", out.String())
	}
	if !strings.Contains(errOut.String(), "fake server: started") {
		t.Fatalf("stderr not passed through: %q", errOut.String())
	}
	code, err = Run(h.p, Command{Path: `C:\nonexistent\mcp-server.exe`}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || code != 127 {
		t.Fatalf("missing program: code %d err %v", code, err)
	}
}

// An interrupt ends the server and the process it started (the job object), and Run returns.
func TestRunOnWindowsEndsTheProcessTree(t *testing.T) {
	var sigs chan<- os.Signal
	gotSigs := make(chan struct{})
	old := notifySignals
	notifySignals = func(c chan<- os.Signal) { sigs = c; close(gotSigs) }
	oldGrace := killGrace
	killGrace = 2 * time.Second
	t.Cleanup(func() { notifySignals, killGrace = old, oldGrace })

	h := newHarness("log", "high", true)
	inR, inW := io.Pipe()
	defer inW.Close()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		code, _ := Run(h.p, fakeServer("spawn"), inR, outW, io.Discard)
		_ = outW.Close()
		done <- code
	}()
	<-gotSigs
	if _, err := io.WriteString(inW, "start\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(outR).ReadString('\n')
	if err != nil {
		t.Fatalf("server not ready: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	var ready struct {
		Params struct {
			PID int `json:"pid"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(line), &ready); err != nil || ready.Params.PID == 0 {
		t.Fatalf("ready line %q: %v", line, err)
	}
	grandchild, err := os.FindProcess(ready.Params.PID)
	if err != nil {
		t.Fatal(err)
	}
	sigs <- os.Interrupt
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after an interrupt")
	}
	ended := make(chan struct{})
	go func() { _, _ = grandchild.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		_ = grandchild.Kill()
		t.Fatal("the server's child outlived it")
	}
}
