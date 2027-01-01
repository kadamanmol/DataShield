# Wave 3 build contract: easy to run, fix-it workflows, Windows and Linux agents

Status: building (January 2027). Six agents build these parts at the same time, each on
its own branch from develop. This file fixes every interface between them; where it differs
from an earlier spec, it wins. Earlier contracts: [aws-scanner-v1.md](aws-scanner-v1.md),
[wave-2-contract.md](wave-2-contract.md).

| Part | Agent | Branch | Difficulty |
|---|---|---|---|
| R1 one-command local stack | stack | `claude/w3-stack` | low |
| R2 agent as a background service, Mac installer | service | `claude/w3-service` | medium |
| F1 fix-it backend | fix-backend | `claude/w3-fix-backend` | high |
| F2 fix commands in the agent | fix-agent | `claude/w3-fix-agent` | medium |
| F3 fix-it dashboard | fix-dashboard | `claude/w3-fix-dashboard` | medium |
| X1 Windows and Linux agent | crossplatform | `claude/w3-crossplatform` | high |

Migration number: **0008_remediations** (F1, down_revision "0007").

File ownership, to keep merges clean:
- `data-plane/agent/cmd/datashield-agent/main.go`: R2 adds the `service` command and X1 may
  change OS-specific lines; F2 adds the `fix` command in a new file `fix.go` and adds one
  `case "fix":` line to main.go. Nobody else edits main.go.
- `internal/discovery`: X1 only. `internal/mcpinstall`: F2 only (it reuses the byte-preserving
  editing for its config changes). `internal/keystore`: X1 only. New `internal/service`: R2
  only. New `internal/fix`: F2 only.
- `.github/workflows/ci.yml`: X1 adds the Linux and Windows agent jobs; R1 adds a
  `docker compose config` check; R2 adds a pkg-build check to the existing macOS job. Each
  edits only its own job or step.
- `Makefile` (root): R1 only. `data-plane/agent/Makefile`: R2 adds `pkg`; X1 adds
  `build-linux` and `build-windows`.
- Frontend: F3 only.

---

## Track R: easy to run

### R1 one-command local stack

- `docker-compose.yml` gains `frontend` (Next.js dev server on 127.0.0.1:3000, env
  `NEXT_PUBLIC_API_URL` / whatever the frontend's config already reads, pointing at the
  backend) and `cloud-worker` (same image as backend, `python -m app.cloud.worker`, AWS
  credentials only from the host's standard AWS files mounted read-only at
  `/root/.aws` when the host has them, and `AWS_PROFILE` passed through).
- A `seed` one-shot service or `make demo` target loads the synthetic demo login.
- Root `Makefile`: `make up` starts everything and waits until the backend health check and
  the dashboard answer, then prints the dashboard URL and demo login; `make down`, `make
  logs`, `make reset` (wipes the volume after a y/N question), `make doctor` (checks Docker,
  .env, ports 3000/8000/5432 free, and prints exactly what is missing).
- `.env.example` stays the single source; `make up` refuses to start without `.env` and
  prints the copy command.
- A `scripts/dev-check.sh` used by CI: `docker compose config -q` with the example env.
- Docs: README "Run it locally" becomes: copy .env, `make up`, open the URL. The Claude Doc's
  Mac steps are updated by the coordinator, not by the agent.

### R2 agent as a background service, and a Mac installer

- New `internal/service` with one interface and three build-tagged implementations:
  `Install(binary string, opts) error`, `Uninstall() error`, `Status() (State, error)`.
  - macOS: a LaunchAgent `dev.datashield.agent` in `~/Library/LaunchAgents` (reuse
    `packaging/macos/dev.datashield.agent.plist` as the template), runs
    `datashield-agent run`, logs to `~/Library/Logs/DataShield/agent.log`, `launchctl
    bootstrap/bootout gui/<uid>`.
  - Linux: a systemd user unit `datashield-agent.service` in `~/.config/systemd/user`,
    `systemctl --user enable --now`.
  - Windows: a per-user Scheduled Task "DataShield Agent" at logon via `schtasks.exe`.
  The service runs as the user, never as root/SYSTEM.
- `datashield-agent service install|uninstall|status`. `install` copies nothing; it points at
  the running binary's absolute path and refuses a path inside a temporary folder.
- `run` scans on a schedule as well as heartbeats: default every 6 hours plus once at
  start, `"scan": {"interval_hours": 6}` in agent.json (minimum 1), never two scans at once,
  and uploads MCP events after each scan (reuse the existing AfterUpload hook).
- macOS pkg: `make pkg` builds an unsigned `DataShield-Agent-<version>.pkg` with
  `pkgbuild` from the arm64 and amd64 binaries (a universal binary via `lipo`) plus the Swift
  helpers when present, installing to `/Applications/DataShield Agent/` and running no
  root scripts. A README section says how to sign and notarize later (needs an Apple
  Developer ID; not done here). CI's macOS job runs `make pkg` and checks the pkg exists.
- Tests: each implementation's file generation (plist, unit, task XML) is unit-tested with
  golden files; the command runners are injectable so tests never touch the real system.

---

## Track F: fix-it workflows

### What it is

Every open finding (device secrets, AI-001 to AI-006, AWS rules) gets a **fix**: plain steps,
and where DataShield can do it safely, a command the user runs themselves. The dashboard
tracks who is fixing what, and a fix is **verified** only when the next scan no longer
produces the finding. DataShield never changes a cloud account (the scanner is read-only)
and never edits a file holding a secret; agent fixes only change AI tool configs, with a
backup and an undo.

### Fix catalogue (F1 owns `backend/app/remediation/catalog_v1.json`)

One entry per rule ID: `rule_id`, `title`, `steps` (list of plain sentences),
`agent_fix` (optional: `{"command": "narrow-folders" | "remove-server" |
"wrap-server", "args_from": [...]}`), `cloud_fix` (optional: AWS CLI commands as text
templates, marked "run it yourself", e.g. `aws s3api put-public-access-block ...`), and
`verify` ("next_scan"). Coverage: every rule in ai_device_v1.json, cloud_aws_v1/v2.json
and the device secret rule IDs (a generic "move the secret out and rotate it" entry keyed
`secret:*`). A unit test fails if any rule in the rule files has no entry.

### F1 backend

- Migration 0008_remediations: table `remediations` (id, organization_id, finding_id FK
  with org, state 'open'|'in_progress'|'fixed_pending_verify'|'verified'|'dismissed',
  assignee_user_id nullable, note (max 2,000 chars, plain text), dismissed_reason
  ('accepted_risk'|'false_positive'|'other'|null), created_by, created_at, updated_at,
  verified_at), forced RLS like other tenant tables; one remediation per finding (unique).
- State rules: anyone who can read the org may view; owners/admins and the assignee may
  change state; `dismissed` needs a reason and also sets the finding's status to
  `suppressed`; reopening a dismissed one sets the finding back to `open`. When an ingest
  (device upload, cloud ingest, MCP events) resolves a finding whose remediation is
  `fixed_pending_verify` or `in_progress`, it becomes `verified` with verified_at; when a
  verified finding reopens, the remediation goes back to `open` and keeps its history.
  History: an append-only `remediation_events` table (who, when, from_state, to_state,
  note) for the timeline. Every change also writes the audit log.
- API under `/v1/organizations/{org_id}`:
  - `GET /findings/{finding_id}/fix` -> `{finding: {id, rule_id, title, severity, status,
    subject}, fix: {steps, agent_command (string or null, filled in for this finding),
    cloud_commands (list of strings, filled in), verify}, remediation: RemediationOut|null}`.
    The agent command is e.g. `datashield-agent fix narrow-folders --tool cursor --server
    fs-home --keep ~/code/app` (F2 defines the flags below).
  - `PUT /findings/{finding_id}/remediation` body `{state?, assignee_user_id?, note?,
    dismissed_reason?}` -> RemediationOut (creates on first call).
  - `GET /remediations?state=&assignee=me|<id>&source=device|cloud` -> list with the
    finding summary, for a "Fix queue" page; counts by state.
  - `GET /remediations/{id}/events` -> timeline.
  `RemediationOut`: `id, finding_id, state, assignee: {id, email}|null, note,
  dismissed_reason, created_at, updated_at, verified_at`.
- Device exposure and cloud inventory responses add `remediation_state` (or null) to each
  finding/risk row so pages can show a badge without an extra call.

### F2 fix commands in the agent (Go)

`datashield-agent fix <action> ...`, all local, all with a backup next to the changed config
and `fix undo --backup <path>`:
- `fix narrow-folders --tool T --server S --keep DIR [--keep DIR ...]`: for a filesystem-
  style server (the same kinds discovery recognises: official filesystem server args,
  docker bind mounts, path args), replace its folder arguments with only the kept folders,
  each of which must exist and be inside one of the current ones. Refuses servers it can't
  parse, remote servers, and `--keep` of the home folder or `/`.
- `fix remove-server --tool T --server S`: removes the server entry (byte-preserving
  removal in the JSON, valid JSON checked before writing).
- `fix wrap-server --tool T --server S`: same as `mcp install --server` (calls it).
- `fix list`: the fixes available for this Mac's current findings, computed locally from
  the last discovery (no server call).
- `--dry-run` on every action prints the before/after of the entry only.
- Each action prints what changed and "Restart <tool> to use the change." Claude Code gets
  the quit-first warning as in `mcp install`.
Tests: every action on each tool's config format, byte-exact elsewhere, backup and undo
round-trip, refusals.

### F3 fix-it dashboard

- A "Fix" button on every open finding/risk row (device page, cloud account page) opens a
  fix panel from `GET .../fix`: steps, the agent command with a copy button (device), the
  cloud commands with copy buttons and the note "DataShield never changes your AWS account;
  run these yourself" (cloud), state selector, assignee (org members list from the existing
  members endpoint), note, dismiss with reason, and the timeline.
- Rows show a remediation badge (In progress, Waiting for next scan, Verified, Dismissed).
- New org page "Fix queue" (`/orgs/[orgId]/fixes`): filters by state, assignee (Me), source;
  counts at the top; each row links to its finding.
- Tests for the panel, state changes, dismiss needs a reason, copy buttons, queue filters,
  and fallbacks when the API returns no fix.

---

## Track X: Windows and Linux agent (X1)

- `internal/discovery` config paths per OS (build tags or a small table):
  - Claude Desktop: macOS `~/Library/Application Support/Claude/claude_desktop_config.json`,
    Windows `%APPDATA%\Claude\claude_desktop_config.json`, Linux
    `~/.config/Claude/claude_desktop_config.json`.
  - Cursor: `~/.cursor/mcp.json` on all three (Windows `%USERPROFILE%\.cursor\mcp.json`);
    Cursor's workspace storage: macOS `~/Library/Application Support/Cursor/User/...`,
    Windows `%APPDATA%\Cursor\User\...`, Linux `~/.config/Cursor/User/...`.
  - Claude Code: `~/.claude.json` and `~/.claude/settings.json` on all three.
  Path handling uses filepath everywhere; Windows drive letters and `\` in configs work;
  broad-reach checks know `C:\` and `%USERPROFILE%`.
- Keystore: Windows Credential Manager through advapi32 (`CredWriteW`/`CredReadW`/
  `CredDeleteW`) with the standard library's syscall package (no cgo, no new modules);
  Linux: the Secret Service via the `secret-tool` command when present, else a 0600 file in
  the config folder with a one-time warning that it is less protected.
- Secret scanner skip lists per OS (Windows `AppData\Local\Temp`, `node_modules`,
  `.cache`, package caches; Linux `~/.cache`, `~/.local/share/Trash`, snap/flatpak app
  folders). Photos and the AI layer stay macOS-only: the scan lines say "Photos: not read
  (macOS only)" and "AI checks: off (macOS only)".
- MCP proxy on Windows: no Unix signals (forward Ctrl-Break / kill the child process tree on
  exit), file locking via LockFileEx, config paths above. `mcp install` works on all three.
- Builds: `make build-linux` (amd64, arm64) and `make build-windows` (amd64, arm64 .exe).
- CI: an `agent-linux` job (ubuntu-latest: lint, vet, test, build) and an `agent-windows`
  job (windows-latest: vet, test, build). Tests that need macOS stay tagged/skipped
  elsewhere.
- Fixtures: testdata discovery homes for Windows and Linux layouts; the fake-home scan
  fixture passes on Linux (and Windows in CI).

The backend needs no change for X1: devices already report `os`, and the dashboard shows
it. F3 shows Windows and Linux paths as they come.

---

## Quality bar for every part

Tests for every path named here, lint/format/typecheck/bandit as in CI, existing tests keep
passing, no secret values stored or printed, no change to a file holding a secret, every
config change backed up first with an undo.
