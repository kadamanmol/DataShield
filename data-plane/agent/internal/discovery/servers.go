package discovery

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"datashield/agent/internal/mcpwrap"
)

// rawServer is the part of an MCP server entry discovery reads. The same shape is used by Claude
// Desktop, Cursor and Claude Code. "env", "envFile" and "headers" are deliberately absent so their
// values are never even decoded.
type rawServer struct {
	Command   string          `json:"command"`
	Args      json.RawMessage `json:"args"`
	Cwd       string          `json:"cwd"`
	URL       string          `json:"url"`
	ServerURL string          `json:"serverUrl"`
	Type      string          `json:"type"`
	Transport string          `json:"transport"`
}

// serverSource says where a block of mcpServers came from, for warnings and path resolution.
type serverSource struct {
	file string
	ctx  pathCtx // workspace and default cwd for the servers in this block
}

// parseServers reads an "mcpServers" object. A bad entry is skipped with a warning; the rest are
// kept.
func (d *discoverer) parseServers(raw json.RawMessage, src serverSource) []Server {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		d.warnf("%s: mcpServers is not an object, skipped", src.file)
		return nil
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []Server
	for _, name := range names {
		var rs rawServer
		if err := json.Unmarshal(entries[name], &rs); err != nil {
			d.warnf("%s: MCP server %q is not a valid entry, skipped", src.file, name)
			continue
		}
		if s, ok := d.buildServer(name, rs, src); ok {
			out = append(out, s)
		}
	}
	return out
}

// stringArgs keeps the string items of "args"; anything else is ignored.
func stringArgs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var items []any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Server kinds, recognised by package, program or image name (never by the user-chosen server
// name, which can be anything).
type serverKind int

const (
	kindUnknown    serverKind = iota
	kindFilesystem            // reads and writes its allowed directories; no network
	kindGit                   // local git operations on --repository; no network
	kindLocalOnly             // no network and no folder access worth reporting
)

// knownServers maps a normalised package, program or image name to its kind.
//
// Egress rule (Server.Egress): a server is assumed able to send data off the device unless it is
// one of the known local-only servers below. In particular:
//   - remote servers (a "url"/"serverUrl", or type/transport http, sse or streamable-http) -> true;
//   - fetch, puppeteer, playwright and other browser servers, github, gitlab, slack, search and
//     every other server not listed here -> true (unknown means true, the safe default);
//   - filesystem, git, sqlite, memory, sequential-thinking and time -> false: they only work on
//     the local disk or in memory;
//   - a container started with --network none (or --net=none) -> false whatever its image.
var knownServers = map[string]serverKind{
	"@modelcontextprotocol/server-filesystem": kindFilesystem,
	"mcp-server-filesystem":                   kindFilesystem,
	"mcp/filesystem":                          kindFilesystem,
	"mcp-server-git":                          kindGit,
	"mcp/git":                                 kindGit,
	"mcp-server-sqlite":                       kindLocalOnly,
	"mcp/sqlite":                              kindLocalOnly,
	"@modelcontextprotocol/server-memory":     kindLocalOnly,
	"mcp/memory":                              kindLocalOnly,
	"@modelcontextprotocol/server-sequential-thinking": kindLocalOnly,
	"mcp/sequentialthinking":                           kindLocalOnly,
	"mcp-server-time":                                  kindLocalOnly,
	"mcp/time":                                         kindLocalOnly,
}

// normalizeName strips versions and tags: "@scope/pkg@1.2" -> "@scope/pkg", "pkg@latest" -> "pkg",
// "pkg==0.6" -> "pkg", "docker.io/mcp/fs:latest" -> "mcp/fs".
func normalizeName(tok string) string {
	t := strings.ToLower(strings.TrimSpace(tok))
	for _, sep := range []string{"==", ">=", "<=", "~=", "!="} {
		if i := strings.Index(t, sep); i >= 0 {
			t = t[:i]
		}
	}
	if strings.HasPrefix(t, "@") {
		if i := strings.Index(t[1:], "@"); i >= 0 {
			t = t[:i+1]
		}
	} else if i := strings.Index(t, "@"); i > 0 {
		t = t[:i]
	}
	t = strings.TrimPrefix(t, "docker.io/")
	t = strings.TrimPrefix(t, "index.docker.io/")
	if i := strings.LastIndex(t, ":"); i >= 0 && !strings.Contains(t[i:], "/") {
		t = t[:i]
	}
	return t
}

// commandFields splits a "command" that may hold a whole command line. Leading VAR=value words
// (an env assignment written into the command) are dropped and never reported.
func commandFields(command string) []string { return hostOS().commandFields(command) }

func (o osLayer) commandFields(command string) []string {
	c := strings.TrimSpace(command)
	if c == "" {
		return nil
	}
	if fi, err := o.stat(c); err == nil && !fi.IsDir() {
		return []string{c} // a real program path, possibly with spaces in it
	}
	fields := strings.Fields(c)
	for len(fields) > 0 && strings.Contains(fields[0], "=") {
		fields = fields[1:]
	}
	return fields
}

// remoteCommand reduces a server URL to scheme://host: paths and queries can hold tokens.
func remoteCommand(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "remote"
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + portSuffix(u)
}

func portSuffix(u *url.URL) string {
	if p := u.Port(); p != "" {
		return ":" + p
	}
	return ""
}

func isRemoteType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "http", "sse", "streamable-http", "streamablehttp", "streamable_http", "ws", "websocket":
		return true
	}
	return false
}

func (d *discoverer) buildServer(name string, rs rawServer, src serverSource) (Server, bool) {
	return d.buildServerArgs(name, rs, stringArgs(rs.Args), src)
}

// buildServerArgs is buildServer with the args already read. A server wrapped by the
// DataShield proxy (`datashield-agent mcp run ... -- <command> [args...]`) is described by the
// real server behind it, with Wrapped set.
func (d *discoverer) buildServerArgs(name string, rs rawServer, argv []string, src serverSource) (Server, bool) {
	remoteURL := rs.URL
	if remoteURL == "" {
		remoteURL = rs.ServerURL
	}
	wrapped := false
	if w, ok := mcpwrap.Parse(rs.Command, argv); ok {
		rs.Command, argv, wrapped = w.Command, w.Args, true
	}
	fields := d.os.commandFields(rs.Command)
	if remoteURL != "" || (len(fields) == 0 && (isRemoteType(rs.Type) || isRemoteType(rs.Transport))) {
		return Server{Name: name, Command: remoteCommand(remoteURL), Egress: true}, true
	}
	if len(fields) == 0 {
		d.warnf("%s: MCP server %q has neither a command nor a url, skipped", src.file, name)
		return Server{}, false
	}

	s := Server{Name: name, Command: fields[0], Egress: true, Wrapped: wrapped}
	args := append(append([]string{}, fields[1:]...), argv...)

	pc := src.ctx
	if rs.Cwd != "" {
		cwd, err := d.expand(rs.Cwd, pathCtx{workspace: src.ctx.workspace, cwd: src.ctx.cwd})
		if err != nil {
			d.warnf("%s: MCP server %q: cwd %s ignored: %v", src.file, name, quote(rs.Cwd), err)
		} else {
			pc.cwd = cwd
		}
	}

	prog := d.progName(fields[0])
	if prog == "docker" || prog == "podman" {
		d.dockerServer(&s, args, pc, src)
		return s, true
	}

	kind, after := identify(prog, args)
	if kind != kindUnknown {
		s.Egress = false
	}
	switch kind {
	case kindFilesystem:
		dirs := 0
		for _, a := range args[after:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			dirs++
			p, err := d.expand(a, pc)
			if err != nil {
				d.warnf("%s: MCP server %q: allowed directory %s skipped: %v", src.file, name, quote(a), err)
				continue
			}
			s.Reaches = append(s.Reaches, Reach{Path: p, Write: true, How: HowFilesystemArgs})
		}
		if dirs == 0 {
			d.warnf("%s: MCP server %q is a filesystem server with no allowed directories in its args (it may get them from the client at run time)", src.file, name)
		}
	case kindGit:
		for i := after; i < len(args); i++ {
			var v string
			switch {
			case (args[i] == "--repository" || args[i] == "-r") && i+1 < len(args):
				v = args[i+1]
				i++
			case strings.HasPrefix(args[i], "--repository="):
				v = strings.TrimPrefix(args[i], "--repository=")
			default:
				continue
			}
			p, err := d.expand(v, pc)
			if err != nil {
				d.warnf("%s: MCP server %q: repository %s skipped: %v", src.file, name, quote(v), err)
				continue
			}
			s.Reaches = append(s.Reaches, Reach{Path: p, Write: true, How: HowGitRepository})
		}
	case kindUnknown:
		s.Reaches = append(s.Reaches, d.pathArgs(args, pc)...)
	}
	return s, true
}

// progName is a program's name in lower case, without its folder and, on Windows, without the
// .exe, .cmd, .bat or .ps1 that starts it (npx.cmd is npx).
func (d *discoverer) progName(command string) string {
	prog := strings.ToLower(d.os.base(command))
	if d.os.windows() {
		for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
			if strings.HasSuffix(prog, ext) && len(prog) > len(ext) {
				return strings.TrimSuffix(prog, ext)
			}
		}
	}
	return prog
}

// identify finds a known server among the program and its arguments. after is the index in args
// just past the package name (0 when the program itself is the server).
func identify(prog string, args []string) (serverKind, int) {
	if k, ok := knownServers[normalizeName(prog)]; ok {
		return k, 0
	}
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			// npx --package=@modelcontextprotocol/server-filesystem ...
			if _, v, ok := strings.Cut(a, "="); ok {
				if k, ok := knownServers[normalizeName(v)]; ok {
					return k, i + 1
				}
			}
			continue
		}
		if k, ok := knownServers[normalizeName(a)]; ok {
			return k, i + 1
		}
	}
	return kindUnknown, 0
}

// pathArgs is the fallback for servers discovery does not know: any argument (or --flag=value)
// that names an existing folder by an absolute, ~ or $HOME path is treated as a folder the server
// can read and write. Relative arguments are ignored silently: most are not paths. Nothing about
// the other arguments is reported.
func (d *discoverer) pathArgs(args []string, pc pathCtx) []Reach {
	var out []Reach
	for _, a := range args {
		v := a
		if strings.HasPrefix(v, "-") {
			_, after, ok := strings.Cut(v, "=")
			if !ok {
				continue
			}
			v = after
		}
		if !d.looksLikePath(v) {
			continue
		}
		p, err := d.expand(v, pathCtx{workspace: pc.workspace})
		if err != nil || !d.os.isDir(p) {
			continue
		}
		out = append(out, Reach{Path: p, Write: true, How: HowPathArg})
	}
	return out
}

func (d *discoverer) looksLikePath(v string) bool {
	if strings.HasPrefix(v, "/") || v == "~" || strings.HasPrefix(v, "~/") ||
		strings.HasPrefix(v, "$HOME") || strings.HasPrefix(v, "${HOME}") ||
		strings.HasPrefix(v, "${userHome}") || strings.HasPrefix(v, "${workspaceFolder}") {
		return true
	}
	if !d.os.windows() {
		return false
	}
	// C:\x, C:/x, ~\x, %USERPROFILE%\x (not \\server\share: a network folder)
	if winIsAbs(v) && !strings.HasPrefix(winVolume(v), `\\`) {
		return true
	}
	u := strings.ToUpper(v)
	return strings.HasPrefix(v, `~\`) || strings.HasPrefix(u, "%USERPROFILE%") ||
		strings.HasPrefix(u, "%APPDATA%") || strings.HasPrefix(u, "%LOCALAPPDATA%")
}

// dockerValueFlags are docker/podman run options that take a separate value.
var dockerValueFlags = map[string]bool{
	"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "--mount": true,
	"--name": true, "-w": true, "--workdir": true, "--network": true, "--net": true, "-p": true,
	"--publish": true, "-u": true, "--user": true, "--entrypoint": true, "-l": true, "--label": true,
	"--platform": true, "--add-host": true, "-h": true, "--hostname": true, "--cpus": true,
	"-m": true, "--memory": true, "--pull": true, "--security-opt": true, "--cap-add": true,
	"--cap-drop": true, "--device": true, "--tmpfs": true, "--log-driver": true,
}

// dockerServer handles `docker run ... image ...`: the folders it reaches are its bind mounts
// (writable unless read-only); paths after the image are inside the container and mean nothing on
// the host. Egress follows the image, except that --network none cuts it off.
func (d *discoverer) dockerServer(s *Server, args []string, pc pathCtx, src serverSource) {
	i := 0
	for i < len(args) && args[i] != "run" {
		i++
	}
	if i == len(args) {
		return // not `docker run`: nothing we can say beyond egress=true
	}
	noNetwork := false
	image := ""
	for i++; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			image = a
			break
		}
		flag, val, hasVal := strings.Cut(a, "=")
		if !hasVal && dockerValueFlags[flag] && i+1 < len(args) {
			val = args[i+1]
			i++
		}
		switch flag {
		case "-v", "--volume":
			d.dockerVolume(s, val, pc, src)
		case "--mount":
			d.dockerMount(s, val, pc, src)
		case "--network", "--net":
			noNetwork = val == "none"
		}
	}
	if k := knownServers[normalizeName(image)]; k != kindUnknown {
		s.Egress = false
	}
	if noNetwork {
		s.Egress = false
	}
}

// dockerVolume handles -v host:container[:options]. Named volumes (no / or ~) are skipped. On
// Windows the host folder may start with a drive letter (C:\data:/data).
func (d *discoverer) dockerVolume(s *Server, val string, pc pathCtx, src serverSource) {
	parts := strings.Split(val, ":")
	if d.os.windows() && len(parts) >= 3 && len(parts[0]) == 1 && isLetter(parts[0][0]) &&
		parts[1] != "" && isWinSep(parts[1][0]) {
		parts = append([]string{parts[0] + ":" + parts[1]}, parts[2:]...)
	}
	if len(parts) < 2 || !d.looksLikeHostPath(parts[0]) {
		return
	}
	write := true
	if len(parts) >= 3 {
		for _, o := range strings.Split(parts[2], ",") {
			if o == "ro" || o == "readonly" {
				write = false
			}
		}
	}
	d.addMount(s, parts[0], write, pc, src)
}

// dockerMount handles --mount type=bind,src=...,dst=...[,readonly].
func (d *discoverer) dockerMount(s *Server, val string, pc pathCtx, src serverSource) {
	var host, typ string
	write := true
	for _, kv := range strings.Split(val, ",") {
		k, v, _ := strings.Cut(kv, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "type":
			typ = v
		case "src", "source":
			host = v
		case "ro", "readonly":
			// Present means read-only; only an explicit false value keeps it writable. A bare
			// "readonly"/"ro" (v == "") therefore means read-only.
			write = v == "false" || v == "0"
		}
	}
	if typ != "" && typ != "bind" {
		return
	}
	if !d.looksLikeHostPath(host) {
		return
	}
	d.addMount(s, host, write, pc, src)
}

func (d *discoverer) looksLikeHostPath(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$") ||
		strings.HasPrefix(p, ".") {
		return true
	}
	return d.os.windows() && (winVolume(p) != "" || strings.HasPrefix(p, "%") || strings.HasPrefix(p, `\`))
}

func (d *discoverer) addMount(s *Server, host string, write bool, pc pathCtx, src serverSource) {
	if d.os.windows() {
		host = dockerWindowsPath(host)
	}
	p, err := d.expand(host, pc)
	if err != nil {
		d.warnf("%s: MCP server %q: mount %s skipped: %v", src.file, s.Name, quote(host), err)
		return
	}
	s.Reaches = append(s.Reaches, Reach{Path: p, Write: write, How: HowDockerMount})
}

// dockerWindowsPath turns the forms Docker Desktop accepts for a Windows folder, /c/Users/x and
// //c/Users/x, into C:\Users\x. Anything else is returned unchanged.
func dockerWindowsPath(p string) string {
	t := strings.TrimPrefix(p, "/")
	if len(t) >= 2 && t[0] == '/' {
		t = t[1:]
	} else if t == p {
		return p
	}
	if len(t) >= 1 && isLetter(t[0]) && (len(t) == 1 || t[1] == '/') {
		return strings.ToUpper(t[:1]) + `:\` + strings.ReplaceAll(strings.TrimPrefix(t[1:], "/"), "/", `\`)
	}
	return p
}
