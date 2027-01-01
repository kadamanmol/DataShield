package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"

	"datashield/agent/internal/client"
	"datashield/agent/internal/config"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/mcpinstall"
	"datashield/agent/internal/mcpproxy"
	"datashield/agent/internal/mcpwrap"
)

const mcpUsage = `Usage:
  datashield-agent mcp install --tool TOOL (--server NAME | --all)
  datashield-agent mcp uninstall --tool TOOL (--server NAME | --all)
  datashield-agent mcp status [--tool TOOL] [--json]
  datashield-agent mcp upload
  datashield-agent mcp run --tool TOOL --server NAME -- COMMAND [ARGS...]

TOOL is claude-desktop, cursor or claude-code. install makes the tool start each chosen local
(stdio) MCP server through the DataShield proxy, which checks tool calls and their results for
secrets; restart the tool afterwards. The proxy logs, redacts or blocks by the "mcp_proxy"
section of the settings file (default: log). It never stores or sends what a tool call says:
only which rules matched, how often, and which server and tool. uninstall puts the servers
back. run is what the tool's config calls; you don't run it yourself.
`

// stdin is the proxy's input; replaceable in tests.
var stdin io.Reader = os.Stdin

// agentPath is the agent binary's absolute path, written into tool configs; replaceable in tests.
var agentPath = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return filepath.Abs(p)
}

func cmdMCP(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stderr, mcpUsage)
		return 2, nil
	}
	switch args[0] {
	case "run":
		return cmdMCPRun(args[1:], stdout, stderr), nil
	case "install":
		return 0, cmdMCPInstall(args[1:], stdout, stderr, true)
	case "uninstall":
		return 0, cmdMCPInstall(args[1:], stdout, stderr, false)
	case "status":
		return 0, cmdMCPStatus(args[1:], stdout, stderr)
	case "upload":
		return 0, cmdMCPUpload(ctx, args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, mcpUsage)
		return 0, nil
	}
	fmt.Fprintf(stderr, "unknown mcp command %q\n\n%s", args[0], mcpUsage)
	return 2, nil
}

// cmdMCPRun is the proxy. Whatever goes wrong on DataShield's side (settings, event queue), the
// server still runs: the proxy never stands between the user and their tool. Its messages go to
// stderr, which the AI tool keeps in its MCP log; they never quote a message.
func cmdMCPRun(args []string, stdout, stderr io.Writer) int {
	w, rest, ok := mcpwrap.ParseRunFlags(args)
	if !ok || len(rest) == 0 {
		fmt.Fprint(stderr, mcpUsage)
		return 2
	}
	policy := config.DefaultMCPProxySettings
	var dir string
	if path, err := config.DefaultPath(); err == nil {
		dir = filepath.Dir(path)
		if policy, err = config.LoadMCPProxySettings(path); err != nil {
			fmt.Fprintf(stderr, "datashield-agent: mcp_proxy settings ignored (%v); logging only\n", err)
		}
	}
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	server := discovery.DescribeServer(home, w.Server, rest[0], rest[1:], cwd)
	p := &mcpproxy.Proxy{ToolID: w.ToolID, ServerName: w.Server, Egress: server.Egress, Policy: policy}
	if dir != "" {
		q := &mcpproxy.Queue{Dir: dir}
		var once sync.Once
		p.Record = func(ev mcpproxy.Event) {
			if err := q.Append(ev); err != nil {
				once.Do(func() { fmt.Fprintf(stderr, "datashield-agent: could not record an MCP event: %v\n", err) })
			}
		}
	}
	code, err := mcpproxy.Run(p, mcpproxy.Command{Path: rest[0], Args: rest[1:]}, stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "datashield-agent: %v\n", err)
	}
	return code
}

var toolNames = map[string]string{
	discovery.ToolClaudeDesktop: "Claude Desktop",
	discovery.ToolCursor:        "Cursor",
	discovery.ToolClaudeCode:    "Claude Code",
}

func cmdMCPInstall(args []string, stdout, stderr io.Writer, install bool) error {
	name := "uninstall"
	if install {
		name = "install"
	}
	fs := newFlagSet("mcp "+name, stderr)
	tool := fs.String("tool", "", "claude-desktop, cursor or claude-code")
	server := fs.String("server", "", "the MCP server's name in the tool's config")
	all := fs.Bool("all", false, "every local MCP server of the tool")
	home := fs.String("home", "", "home folder to look in (default: yours)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *tool == "" || (*server == "") == !*all {
		fmt.Fprint(stderr, mcpUsage)
		return errors.New("give --tool and either --server or --all")
	}
	h, err := homeDir(*home)
	if err != nil {
		return err
	}
	opt := mcpinstall.Options{Home: h, ToolID: *tool, Server: *server, All: *all}
	var res mcpinstall.Result
	if install {
		if opt.AgentPath, err = agentPath(); err != nil {
			return err
		}
		res, err = mcpinstall.Install(opt)
	} else {
		res, err = mcpinstall.Uninstall(opt)
	}
	if err != nil {
		return err
	}
	if rp, err := installedPath(); err == nil {
		if err := recordInstall(rp, res, install); err != nil {
			fmt.Fprintf(stderr, "could not record the install (%v); status can't warn if %s undoes it\n", err, toolNames[*tool])
		}
	}
	changed := 0
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, c := range res.Changes {
		what := c.Server
		if c.Project != "" {
			what += " (project " + c.Project + ")"
		}
		line := c.Action + "\t" + what
		if c.Reason != "" {
			line += "\t" + c.Reason
		}
		fmt.Fprintln(tw, line)
		if c.Action != mcpinstall.ActionSkipped {
			changed++
		}
	}
	_ = tw.Flush()
	path := discovery.MCPConfigPath(h, *tool)
	if changed == 0 {
		fmt.Fprintf(stdout, "Nothing changed in %s.\n", path)
		return nil
	}
	fmt.Fprintf(stdout, "Changed %s (backup: %s).\n", path, res.Backup)
	if install {
		mode := config.DefaultMCPProxySettings.Mode
		if p, err := config.DefaultPath(); err == nil {
			if s, err := config.LoadMCPProxySettings(p); err == nil {
				mode = s.Mode
			}
		}
		fmt.Fprintf(stdout, "Proxy mode: %s (\"mcp_proxy\" in the settings file: log, redact or block).\n", mode)
	}
	if install && *tool == discovery.ToolClaudeCode {
		fmt.Fprintln(stdout, "Quit every Claude Code session first: a running one can write its old settings back and undo this.")
	}
	fmt.Fprintf(stdout, "Restart %s to use the change.\n", toolNames[*tool])
	return nil
}

func cmdMCPStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("mcp status", stderr)
	tool := fs.String("tool", "", "only this tool")
	home := fs.String("home", "", "home folder to look in (default: yours)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	h, err := homeDir(*home)
	if err != nil {
		return err
	}
	tools := discovery.ToolIDs()
	if *tool != "" {
		tools = []string{*tool}
	}
	st, err := mcpinstall.Status(h, tools)
	if err != nil {
		return err
	}
	policy, policyErr := config.DefaultMCPProxySettings, error(nil)
	pending := 0
	if p, err := config.DefaultPath(); err == nil {
		policy, policyErr = config.LoadMCPProxySettings(p)
		pending = (&mcpproxy.Queue{Dir: filepath.Dir(p)}).Pending()
	}
	if *asJSON {
		if st == nil {
			st = []mcpinstall.ServerStatus{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Mode             string                    `json:"mode"`
			BlockMinSeverity string                    `json:"block_min_severity"`
			QueuedEvents     int                       `json:"queued_events"`
			Servers          []mcpinstall.ServerStatus `json:"servers"`
		}{policy.Mode, policy.BlockMinSeverity, pending, st})
	}
	if len(st) == 0 {
		fmt.Fprintln(stdout, "No MCP servers found in Claude Desktop, Cursor or Claude Code configs.")
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "AI tool\tServer\tProxy")
		for _, s := range st {
			name := s.Server
			if s.Project != "" {
				name += " (project " + s.Project + ")"
			}
			state := s.State
			if s.Reason != "" {
				state += ": " + s.Reason
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", toolNames[s.ToolID], name, state)
		}
		_ = tw.Flush()
	}
	fmt.Fprintf(stdout, "Mode: %s", policy.Mode)
	if policy.Mode == config.MCPModeBlock {
		fmt.Fprintf(stdout, " (requests with a %s-or-worse secret to servers that can send data out)", policy.BlockMinSeverity)
	}
	fmt.Fprintln(stdout)
	if policyErr != nil {
		fmt.Fprintf(stdout, "Settings problem: %v; the proxy logs only.\n", policyErr)
	}
	fmt.Fprintf(stdout, "Events waiting to be sent: %d\n", pending)
	if rp, err := installedPath(); err == nil {
		printUndone(stdout, undoneInstalls(h, rp))
	}
	return nil
}

func cmdMCPUpload(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("mcp upload", stderr)
	env := envFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	e, err := env()
	if err != nil {
		return err
	}
	cfg, ks, err := load()
	if err != nil {
		return err
	}
	key, err := ks.Load()
	if err != nil {
		return fmt.Errorf("%w (enroll again to make a new key)", err)
	}
	report, err := discovery.Discover(e)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	s := mcpSender(cfg, key, log)
	res, err := s.Upload(ctx, mcpQueue(), wrappedServers(report))
	if errors.Is(err, client.ErrUnauthorized) {
		return errors.New("the server did not accept this device (revoked, or this computer's clock is off)")
	}
	if err != nil {
		return fmt.Errorf("%w; the events stay queued", err)
	}
	fmt.Fprintln(stdout, eventsLine(res, len(wrappedServers(report))))
	return nil
}

func mcpQueue() *mcpproxy.Queue {
	p, err := config.DefaultPath()
	if err != nil {
		return &mcpproxy.Queue{Dir: ""}
	}
	return &mcpproxy.Queue{Dir: filepath.Dir(p)}
}

func mcpSender(cfg config.Config, key ed25519.PrivateKey, log *slog.Logger) *mcpproxy.Sender {
	return &mcpproxy.Sender{
		Client: client.New(cfg.ServerURL), Key: key, CredentialID: cfg.CredentialID, DeviceID: cfg.DeviceID,
		Retry: cliRetry, Log: log,
	}
}

// wrappedServers lists the servers discovery found running through the proxy.
func wrappedServers(r discovery.Report) []mcpproxy.WrappedServer {
	var out []mcpproxy.WrappedServer
	for _, t := range r.Tools {
		for _, s := range t.Servers {
			if s.Wrapped {
				out = append(out, mcpproxy.WrappedServer{ToolID: t.ID, ServerName: s.Name})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ToolID+"\x00"+out[i].ServerName < out[j].ToolID+"\x00"+out[j].ServerName
	})
	return out
}

func eventsLine(res mcpproxy.UploadResult, wrapped int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP proxy events: %d sent (%d new), %d servers wrapped.", res.Sent, res.Accepted, wrapped)
	if res.Dropped > 0 {
		fmt.Fprintf(&b, " Left out %d the server cannot accept.", res.Dropped)
	}
	return b.String()
}

// afterScanUpload sends the proxy's events after a findings upload, when there is anything to
// say. Its line goes into the scan summary; a failure leaves the events queued.
func afterScanUpload(cfg config.Config, key ed25519.PrivateKey, log *slog.Logger) func(context.Context, discovery.Report) (string, error) {
	return func(ctx context.Context, report discovery.Report) (string, error) {
		q := mcpQueue()
		if q.Dir == "" {
			return "", nil
		}
		wrapped := wrappedServers(report)
		if !mcpproxy.ShouldUpload(q, wrapped) {
			return "", nil
		}
		res, err := mcpSender(cfg, key, log).Upload(ctx, q, wrapped)
		if err != nil {
			return fmt.Sprintf("MCP proxy events: not sent (%v); they stay queued for the next scan.", err), err
		}
		return eventsLine(res, len(wrapped)), nil
	}
}

func homeDir(h string) (string, error) {
	if h == "" {
		var err error
		if h, err = os.UserHomeDir(); err != nil {
			return "", err
		}
	}
	return filepath.Abs(h)
}
