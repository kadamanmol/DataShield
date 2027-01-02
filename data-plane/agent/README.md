# DataShield device agent

A small Go program that runs on a Mac (and on Windows and Linux, see "Windows and Linux"). It enrolls the device with the DataShield control plane,
sends a signed heartbeat every 5 minutes, and every 6 hours finds the AI tools on the device
(Claude Desktop, Cursor, Claude Code), scans the folders they can reach for secrets and uploads
what it found (M2 to M5).
Design: the "M2 design" section of the system design doc, and
`docs/product/features/ai-device-exposure.md`.

No third-party Go dependencies: only the standard library.

## Layout

| Path | What it does |
| --- | --- |
| `cmd/datashield-agent` | The command: `enroll`, `run`, `discover`, `scan`, `status`, `mcp`, `fix`, `service`, `version` |
| `internal/devicetoken` | Signs short-lived EdDSA device tokens (2 min lifetime; the server allows 5) |
| `internal/keystore` | Keeps the Ed25519 device key and the fingerprint key in the macOS login Keychain (`dev.datashield.agent`), Windows Credential Manager or the Linux Secret Service |
| `internal/config` | Settings file `agent.json` in `~/Library/Application Support/DataShield` (Windows `%APPDATA%\DataShield`, Linux `~/.config/DataShield`; no secrets, mode 0600) |
| `internal/client` | HTTP client for `/v1/devices/enroll`, `/v1/devices/heartbeat` and `/v1/devices/findings` |
| `internal/discovery` | Finds the AI tools and the folders their MCP servers (and built-in agents) reach |
| `internal/secrets` | Scans those folders for secrets; reports rule, path, line and a keyed fingerprint, never the value |
| `internal/ai` | Talks to the on-device model helper `datashield-ml` (AI checks, below) |
| `ml` | The helper itself, in Swift: Apple's on-device model through the Foundation Models framework |
| `internal/vision` | Talks to the photo text reader `datashield-vision` (photos, below) |
| `vision` | The photo text reader, in Swift: Apple's Vision framework |
| `internal/upload` | Builds the findings batch (contract `docs/contracts/device-findings-v1.md`) and sends it with retries |
| `internal/upload/contracttest` | Test helper: a strict stand-in for the findings and MCP events endpoints |
| `internal/mcpproxy` | The local MCP proxy (`mcp run`): checks tool calls for secrets, the event queue and its upload |
| `internal/mcpinstall` | `mcp install`/`uninstall`/`status`: rewrites AI tools' MCP configs in place |
| `internal/fix` | `fix`: plans narrowing a server's folders and lists the fixes for this computer |
| `internal/mcpwrap` | Builds and reads the `mcp run` command line (discovery sees through it) |
| `internal/jsonraw` | Walks JSON with byte offsets, for edits that keep every other byte |
| `internal/runner` | Enrollment, the heartbeat loop and the scan schedule |
| `internal/service` | `service install`/`uninstall`/`status`: the agent at login as a LaunchAgent (macOS), systemd user unit (Linux) or Scheduled Task (Windows) |
| `packaging/macos` | Per-user LaunchAgent template and `install.sh` (the installer package comes from `make pkg`) |
| `testdata/device_token_vector.json` | Token test vector shared with the backend test `test_device_token_contract.py` (a public RFC 8032 test key, never used for anything real) |

## How it behaves

- **Enroll:** makes a new key pair, sends only the public key with the one-time token, and saves
  the private key in the Keychain only after the server accepts it.
- **Run:** heartbeat now, then every 5 minutes. On network or server errors it waits 30 s, 1, 2,
  then 4 minutes (plus up to 10% jitter), then goes back to 5 minutes.
- **Scan:** at start and then every 6 hours (`"scan": {"interval_hours": N}` in the settings file
  changes it: at least 1, at most 720; counted from the start of the previous scan, and never two
  at once): find the AI tools, scan every folder they reach, upload one batch with
  `complete: true`, then send the MCP proxy's recorded events. Anything reported earlier and not found again is then marked resolved on the
  server. A reach of the whole disk is scanned as the home folder.
- **Upload errors:** network errors, 5xx and 429 are retried with the same batch (same
  `batch_id`, so a batch that did arrive is not stored twice) and a fresh device token for every
  try: waits of 30 s, 1, 2, 4, 8, 16 and 30 minutes (plus jitter; at least 60 s after a 429).
  If it still fails, the next scheduled scan makes a new batch. 413 (over 2 MiB) and 422 are not
  retried; the log names the fields the server rejected (it never echoes values).
- **Limits:** at most 200 tools, 5000 findings and 2 MiB per batch. If a scan finds more, the most
  severe findings are kept and the batch is sent with `complete: false`, so nothing stored earlier
  is wrongly marked resolved. Entries the server could never accept (a relative path, a bad rule
  id) are left out and counted.
- **Revoked:** one 401 gets a retry after 30 s (a clock jump or server restart). A second 401 in a
  row, from heartbeats or from an upload, stops the whole agent with a clean exit, so launchd does
  not restart it. Enroll again with a new token.

## Commands

```sh
datashield-agent discover            # JSON: AI tools, MCP servers, folders they reach. Sends nothing.
datashield-agent scan --dry-run      # discover + scan; counts by severity and tool. Sends nothing.
datashield-agent scan                # the same, then uploads one batch (needs enrollment)
datashield-agent scan --json         # counts and the server's answer as JSON
datashield-agent scan --dry-run --json   # also prints the batch it would send
```

`--home DIR` looks in another home folder (useful with the M6 fixture) and `--project DIR` adds a
project folder to check for per-project AI tool settings. The summary printed by `scan` holds
counts only: no secret values, fingerprints or paths.

## MCP proxy (AI tool calls)

`datashield-agent mcp install` makes an AI tool start its local (stdio) MCP servers through the
agent, which then sees every tool call and its result (wave 2 contract, track 3,
`docs/product/features/wave-2-contract.md`):

```sh
datashield-agent mcp status                              # servers in each tool's config, wrapped or not
datashield-agent mcp install --tool claude-desktop --all # or --server NAME; then restart the tool
datashield-agent mcp uninstall --tool claude-desktop --all
datashield-agent mcp upload                              # send queued events now (also after every scan)
```

- **Configs:** Claude Desktop's `claude_desktop_config.json`, Cursor's `~/.cursor/mcp.json`
  and Claude Code's `~/.claude.json` (user servers and each project's local servers). A
  server's `command` becomes the agent's absolute path and its args become
  `mcp run --tool T --server S -- <command> <args...>`; nothing else in the file changes, byte
  for byte, and a backup (`<config>.datashield-backup-<UTC time>`, owner-only) is written
  first. Remote (`url`) servers and servers already wrapped are skipped. `uninstall` takes the
  original command and args back out of the wrapper's own args, so later edits to the file
  stay. Project files shared through git (`.mcp.json`, a project's `.cursor/mcp.json`) are not
  rewritten: the agent's path on this Mac means nothing on a teammate's.
- **Discovery** sees through a wrapped server: it reports the real server's command, folders
  and egress, with `"wrapped": true`.
- **Deleted projects:** Claude Code keeps entries for project folders that were deleted or
  moved. Their servers can never start, so discovery leaves them (and the folder) out of the
  reach map with a warning, `mcp status` shows them as "project folder deleted", and `install`
  skips them.
- **Undone installs:** the agent remembers what `install` wrapped (`mcp-installed.json` next
  to the settings file). An AI tool can write its old settings back (a running Claude Code
  rewrites `~/.claude.json`), so `mcp status` and `scan` print a warning for each server that
  is no longer wrapped, with the command to wrap it again. Quit Claude Code before `install`.
- **What the proxy checks:** every JSON-RPC line passes through unchanged, except `tools/call`
  requests (the text of their `params`) and the `text` items of their results, which run
  through the same secret rules as the file scan. Lines over 16 MB pass unchecked (event
  `too_large`). It adds about 2.5 ms to a 62 KB tool call (`TestProxyAddsUnder5msPerMessage`,
  budget 5 ms).
- **Policy** (settings file, default `log`):

  ```json
  { "mcp_proxy": { "mode": "block", "block_min_severity": "high" } }
  ```

  `log` forwards unchanged and records an event; `redact` replaces each matched value with
  `[REDACTED:<rule_id>]` in both directions; `block` refuses a request that holds a secret at
  or above `block_min_severity` when the server can send data off the device (the tool gets
  JSON-RPC error `-32001` "Blocked by DataShield: GitHub token found in the request"); other
  hits in block mode, and all results, are forwarded and logged. Results are never blocked.
  An unreadable setting falls back to `log`, and the proxy says so on stderr (the tool's MCP
  log); a problem on DataShield's side never stops the server.
- **Events** hold the server, the tool name, the direction, what the proxy did and each rule
  with its count: never the value, the argument or the result text. They wait in
  `mcp-events.jsonl` next to the settings file (0600; rotated at 5 MB, one older file kept)
  and go to `POST /v1/devices/mcp-events` (device token, like findings) in batches of at most
  1,000, with the list of wrapped servers. After a scan, events are sent only when some are
  waiting or servers are wrapped (or were at the last upload); a failure leaves them queued
  and never fails the scan.
- **The child process:** stderr passes straight through, SIGINT/SIGTERM/SIGHUP/SIGQUIT are
  forwarded, and the proxy exits with the server's code (128 + the signal's number when a
  signal ended it; 127 when it could not start).

## Fix commands (AI tool configs)

`datashield-agent fix` makes the changes that the dashboard's fix panel suggests for AI tool
findings (wave 3 contract, F2, `docs/product/features/wave-3-contract.md`). You run them
yourself; each changes one server entry in one tool's user-level config (the same three files
as `mcp install`) and nothing else:

```sh
datashield-agent fix list [--json]      # fixes for this computer, from the tools' configs (nothing sent)
datashield-agent fix narrow-folders --tool cursor --server fs-home --keep ~/code/app [--keep DIR ...]
datashield-agent fix remove-server --tool claude-desktop --server fetch
datashield-agent fix wrap-server --tool claude-code --server github   # = mcp install --server
datashield-agent fix undo --backup <backup path printed by the fix>
```

- **Every action** takes `--dry-run` (prints the entry before and after, with `env` and
  `headers` values hidden, and changes nothing). A real change writes a backup next to the
  config first (`<config>.datashield-backup-<UTC time>`, owner-only), checks that the new file
  is valid JSON, leaves every byte outside the entry as it was, and prints what changed, the
  undo command and "Restart <tool> to use the change." Claude Code also gets the quit-first
  warning. `undo` accepts only a DataShield backup next to one of the three configs, and
  backs up the config it replaces, so an undo can be undone.
- **narrow-folders** works on the servers whose folders discovery recognises (the official
  filesystem server's folders, docker/podman `-v` and `--mount` bind mounts, folder arguments
  and `--flag=DIR` of other servers, the git server's `--repository`). Each folder argument is
  found by swapping it for a probe folder and asking discovery again, and the result is
  checked with discovery, so the fix and the scan agree. Folders with nothing kept inside are
  dropped; a kept folder inside a bind mount keeps its place in the container
  (`~:/projects` kept to `~/code/app` becomes `~/code/app:/projects/code/app`). A wrapped
  server is narrowed inside the wrapper. It refuses: remote servers, entries it can't read,
  servers of deleted Claude Code projects, `--keep` of the home folder or `/`, a folder that
  does not exist or is not inside one the server reaches now, folders written inside the
  `command`, and a git server left with other than one repository.
- **remove-server** removes the entry (with its comma); removing a wrapped server also drops it
  from `mcp-installed.json`, and `undo` puts both back, so `mcp status` does not warn about it.
- **Claude Code** can have a user-level server and project servers with the same name: then
  `--project DIR` picks a project's, `--project user` the user-level one.
- **fix list** works from the configs alone: servers reaching the whole home folder or disk
  (AI-002, narrow them) and servers that can send data out (AI-004/AI-005: wrap or remove
  them). Secrets found by a scan show on the dashboard, whose fix panel prints these commands.

## What is sent, and what is not

- **Never sent:** secret values, the lines they are on, file contents, MCP server arguments, env
  blocks, headers or URL paths from AI tool configs. The upload's types have no field that could
  carry them and the server rejects unknown fields.
- **Sent:** for each AI tool its id, name and config file path; for each MCP server its name, the
  program it runs (or `scheme://host` for a remote server) and whether it can send data off the
  device; **the real paths of the folders each server can reach**; and for each secret found
  **the real file path**, the line number, the rule id (for example `aws-secret-access-key`), the
  severity and a fingerprint.
- Paths are sent as they are on the Mac (for example `/Users/alex/code/api/.env`), so they show
  user names and project names. That is the individual-install design; a hashed-paths mode for
  company rollouts is planned (the server already keys rows by hashes).

## Folders a scan skips

Scans skip downloaded code (package caches, installed libraries, editor and browser
extensions, AI tools' plugin downloads, SDKs), `.git` and `__pycache__`; the full list is in [`internal/secrets/README.md`](internal/secrets/README.md).
The scan summary says how many folders of downloaded code it skipped, and `scan --json`
lists them under `skipped_dirs` (paths stay on the device; they are not uploaded). The
optional `scan` section of the settings file changes this:

```json
{
  "scan": {
    "skip_dirs": ["vendor", "Library/Containers/com.example.app"],
    "no_default_skips": false,
    "skip_documents": false,
    "skip_photos": false
  }
}
```

`skip_dirs` adds folders to skip; `no_default_skips: true` scans the default folders too;
`skip_documents: true` stops reading the text of PDF, Word and Excel files (their names are
still checked); `skip_photos: true` stops reading the text in photos and scanned PDFs.

## Photos and scanned PDFs

When `datashield-vision` is installed next to the agent (see [`vision/README.md`](vision/README.md)),
each scan reads the text in photos (JPG, PNG, HEIC, WebP, TIFF) and in the first 3 pages of
PDFs that have no text layer, with Apple's Vision framework on the Mac, and runs the card,
Aadhaar, PAN and passport rules on it. A card's face seldom says "card", so a number printed
in groups of four counts when an expiry date is on the same picture. A finding in a photo
shows as "photo" on the dashboard; in a scanned PDF, as its page.

The text stays in memory. `photo-cache.json` next to the settings file keeps each photo's
findings (never its text) by path, size and change time, so later scans read only new or
changed photos. A scan reads at most 2,000 new photos (and stops reading after 30 minutes);
the rest wait for the next scan, and the summary says how many. The Photos library
(`*.photoslibrary`) is skipped by default, and the summary counts the photos left unchecked
there. Photos over 25 MB or under 300 by 200 pixels are skipped.

## AI checks on the Mac

When `datashield-ml` is installed next to the agent and the Mac can run Apple's on-device
model (Apple silicon, macOS 26 or later, Apple Intelligence on), each scan adds two checks:

- **Confidential documents:** text files (`.txt`, `.md`, `.rtf`, `.csv`) and PDF, Word and
  Excel files outside code projects get one label from a fixed list (payroll, medical,
  personal data, legal, HR, financial, business or none) from their name and first 6,000
  characters. Only a high-confidence label becomes a finding (`confidential-payroll` and so
  on, `ai_note: "ai-label"`, whole file). At most 300 documents are asked per scan; answers
  are kept in `ai-cache.json` next to the settings file, so unchanged files aren't asked again.
- **Unclear passwords:** a medium finding of the broad password/secret rule is shown to the
  model with the value replaced by its shape (`<24 letters and digits>`) and every other
  secret-looking value hidden. An "example" or "test" answer lowers it to low with
  `ai_note: "likely-example"`. Keys in known formats, cards and IDs are never sent to it.

The model only adds findings or lowers them; the rules always run. Nothing leaves the Mac for
these checks, and if the helper is missing, fails or is slow (20 seconds a question, 10
minutes a scan), the scan carries on with its rules. The upload says whether the checks ran
(`ai_checks`), and the dashboard says so when they were off. To turn them off:

```json
{ "ai": false }
```

Build and install the helper on the Mac as [`ml/README.md`](ml/README.md) says. It is not
built in CI.

## Windows and Linux

The same agent builds for Windows and Linux (`make build-windows`, `make build-linux`: amd64 and
arm64 each, unsigned). What differs:

| | macOS | Windows | Linux |
| --- | --- | --- | --- |
| Claude Desktop config | `~/Library/Application Support/Claude/` | `%APPDATA%\Claude\` | `~/.config/Claude/` (`$XDG_CONFIG_HOME`) |
| Cursor | `~/.cursor/mcp.json`; workspaces in `~/Library/Application Support/Cursor/User` | `%USERPROFILE%\.cursor\mcp.json`; `%APPDATA%\Cursor\User` | `~/.cursor/mcp.json`; `~/.config/Cursor/User` |
| Claude Code | `~/.claude.json`, `~/.claude/settings.json` | the same under `%USERPROFILE%` | the same |
| Keys | login Keychain | Credential Manager, generic credentials `DataShield Agent/device-key` and `/fingerprint-key` (advapi32, no cgo) | Secret Service through `secret-tool` when installed and answering; otherwise `~/.config/DataShield/keys.json` (0600), with a one-time warning that a file is less protected |
| Default skips | `Library/Caches`, SDKs | `AppData\Local\Temp`, `.cache`, package caches, `AppData\Local\Programs` | `~/.cache`, Trash, snap and flatpak folders |
| Photos, AI checks | with the Swift helpers | off: "Photos: not read (macOS only)", "AI checks: off (macOS only)" | the same as Windows |

`%APPDATA%` and `$XDG_CONFIG_HOME` count only when the home folder scanned is the user's own;
`--home DIR` always uses the default places under DIR.

Windows paths in configs may use `\` or `/`, a drive letter (`C:\`, `c:/`), `~`,
`%USERPROFILE%`, `%APPDATA%` or `%LOCALAPPDATA%`; another `%VAR%` is left out with a warning.
Cursor's `file:///c%3A/...` URIs, `npx.cmd`/`.exe` programs and Docker `C:\x:/y` or `/c/x:/y`
mounts are understood. The root of any drive counts as the whole disk (scanned as the home
folder, like `/`).

The MCP proxy on Windows starts the server in its own process group inside a job object:
Ctrl-C, Ctrl-Break or closing the console sends the server Ctrl-Break, and its whole process
tree is ended if it is still running 5 seconds later; anything it leaves running ends when the
proxy exits or is killed. The event queue is locked with `LockFileEx` (flock on macOS and
Linux). `mcp install` recognises `datashield-agent.exe`.

The device reports `windows` or `linux` as its platform, with the release (`Windows 11 23H2
(build 22631)` from the registry, or `PRETTY_NAME` from `/etc/os-release`).

Tests: the Windows layout and path handling are tested on every system through a simulated
Windows (`internal/discovery/platform.go`), and for real in CI's `agent-windows` job, which also
round-trips the real Credential Manager (`DATASHIELD_CREDMAN_TEST=1`). The Linux Secret Service
test runs only with `DATASHIELD_SECRET_SERVICE_TEST=1`. `internal/runner/fixture_e2e_test.go`
builds the M6 fake home in the running system's layout (`build_fixture.py --layout`) and checks
a real discovery and scan against its `expected.json`.

## Fingerprint key

A fingerprint is `hex(HMAC-SHA256(key, rule_id + ":" + secret))`. The key is 32 random bytes made
on the first scan and kept in the login Keychain as a second item (service `dev.datashield.agent`,
account `fingerprint-key`; on Windows and Linux next to the device key, see above), never in the settings file and never sent. The same secret gets the
same fingerprint on this device across scans, so the server can tell a moved secret from a new
one; without the key nobody can test a guess against it or match it across devices. Deleting the
item makes every secret look new on the next scan. `scan --dry-run` uses the stored key if there
is one and otherwise a temporary key that it does not save.

## Try it on your Mac

```sh
cd data-plane/agent
make test
make build-macos    # dist/datashield-agent-darwin-arm64 (Apple silicon) and -amd64 (Intel)
./dist/datashield-agent-darwin-arm64 enroll --server http://localhost:8000 --token dsenr_...
./dist/datashield-agent-darwin-arm64 status
./dist/datashield-agent-darwin-arm64 scan --dry-run
./packaging/macos/install.sh ./dist/datashield-agent-darwin-arm64   # copy it and start it at login
./packaging/macos/install.sh --uninstall
```

The token can also come from `DATASHIELD_ENROLLMENT_TOKEN`, which keeps it out of shell history.
Plain `http://` is accepted only for localhost.

## Background service

`datashield-agent service install` starts `datashield-agent run` at login, as you, and starts it
now; `service uninstall` stops it and removes it (enrollment, keys, settings and logs stay);
`service status` shows whether it is installed and running and which binary it runs.
`service install --dry-run` prints the service file and the commands and changes nothing.

| System | What it makes | Logs |
| --- | --- | --- |
| macOS | LaunchAgent `~/Library/LaunchAgents/dev.datashield.agent.plist`, loaded with `launchctl bootstrap gui/<uid>` | `~/Library/Logs/DataShield/agent.log` |
| Linux | systemd user unit `~/.config/systemd/user/datashield-agent.service`, `systemctl --user enable --now` | `journalctl --user -u datashield-agent.service` |
| Windows | Scheduled Task "DataShield Agent" at logon, least privileges (`schtasks /Create /XML`) | not kept yet |

- It points at the running binary where it is (links followed) and copies nothing, so install
  the agent in a lasting place first. A binary in a temporary folder (a download folder under
  `/var/folders`, `/tmp`, `%TEMP%`, a `go run` build) is refused.
- It runs as you and is refused as root, with sudo, or as SYSTEM. It needs enrollment first,
  because an agent that is not enrolled stops at once.
- Like the LaunchAgent, the systemd unit and the task restart the agent after a crash, but not
  after a clean stop (a revoked device).
- Linux stops user services at logout unless lingering is on (`loginctl enable-linger`).
- Windows: the task runs the console program, so a console window may show at logon, and its
  output is not saved; not yet tried on a real Windows machine.

## Mac installer package

```sh
make pkg    # on a Mac: dist/DataShield-Agent-<version>.pkg
```

`make pkg` builds both architectures, joins them into one universal binary with `lipo`, adds the
Swift helpers `datashield-vision` and `datashield-ml` when they were built (it looks in `dist/`,
this folder, and each helper's `.build/apple/Products/Release` and `.build/release`; a plain
`swift build -c release` makes a helper for this Mac's architecture only, while `swift build -c
release --arch arm64 --arch x86_64` makes a universal one), and runs `pkgbuild`. The package
installs into `/Applications/DataShield Agent/` and runs no install scripts: it only places files.
Each user then runs, without sudo:

```sh
"/Applications/DataShield Agent/datashield-agent" enroll --server https://... --token dsenr_...
"/Applications/DataShield Agent/datashield-agent" service install
```

The package's version is `x.y.z` from a tag like `v1.2.3` (else `0.0.0`); the file name carries
the full `git describe`. CI builds it on the macOS runner and checks the payload, the install
folder and that it has no scripts.

## Signing

Builds and the package are unsigned for now, which is fine on your own Mac (`install.sh` clears
the download quarantine flag on its own copy; an unsigned package opens with right-click, Open,
or `sudo installer -pkg dist/DataShield-Agent-<version>.pkg -target /`). Before anyone else
installs the agent, it needs a paid Apple Developer membership and these steps, not done here:

1. Sign each binary with the Developer ID Application certificate and the hardened runtime:
   `codesign --force --options runtime --timestamp --sign "Developer ID Application: <Team>"
   dist/pkgroot/datashield-agent` (and each helper), before `pkgbuild`.
2. Sign the package with the Developer ID Installer certificate: add `--sign "Developer ID
   Installer: <Team>"` to `pkgbuild`, or run `productsign` on the finished package.
3. Notarize and staple: `xcrun notarytool submit dist/DataShield-Agent-<version>.pkg
   --keychain-profile <profile> --wait`, then `xcrun stapler staple` on the package.

## Known gaps

- Windows and Linux have no installer package yet, and their builds are unsigned. The background
  service works through `service install` (above), but has not been tried on a real Windows machine.
- On Windows, Claude Desktop installed from the Microsoft Store may keep its config in a
  virtualized `%LOCALAPPDATA%\Packages\...` folder, which is not read.
- On Windows a process the MCP server starts in the instant before it joins the proxy's job
  object is not ended with it.
- On Linux, a keyring that is locked when the agent runs (no one logged in) makes the keys
  unreadable until it is unlocked; the file fallback is used only when `secret-tool` fails.
- A `scan` started by hand while `run` is scanning is not blocked (the no-overlap guard is per
  process); both batches are valid, the later one wins.
- The AI checks' helper is built by hand on a Mac; the agent's tests use a stand-in for it.

## End-to-end tests

`internal/runner/e2e_test.go` runs against a real backend when these are set:
`DATASHIELD_E2E_URL`, `DATASHIELD_E2E_TOKEN` (a fresh enrollment token) and, for the scan test,
`DATASHIELD_E2E_HOME` (for example the `home` folder built by
`python3 synthetic-environment/device/build_fixture.py DIR`).
