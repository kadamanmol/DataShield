# Device fixture (M6): a fake Mac home folder with planted fake secrets

This folder builds a reproducible, synthetic macOS home folder for validating the
DataShield device agent (AI tool discovery, M3, and the secret scanner, M4), plus the
results the agent should produce. The M6 validation run uses it to measure what the
agent **finds**, what it **misses** and what it reports **wrongly**.

Everything in the fixture is fabricated. Secret values are random strings in the right
shape, generated at build time from a seeded generator; none is a working credential, and
no secret-shaped value is written in any committed file (GitHub push protection). Only the
build script, its tests and this README are committed; the built tree is not.

## Build

```sh
cd synthetic-environment/device
python3 build_fixture.py out            # default seed 42
python3 build_fixture.py /tmp/fx --seed 7
python3 build_fixture.py /tmp/fx-linux --layout linux     # or --layout windows
```

`--layout` puts Claude Desktop's config and Cursor's user folder where Linux (`~/.config`) or
Windows (`~/AppData/Roaming`) keeps them instead of `~/Library/Application Support`; the rest
of the tree and of `expected.json` is the same. The agent's Go tests build the layout of the
computer they run on and scan it end to end (discovery, then the secret scanner).

The output directory must be new or empty. The script resolves it to its real path (on
macOS `/tmp` is a link to `/private/tmp`) and writes absolute paths under it into the AI
tool configs and into `expected.json`. The same seed gives the same tree and the same
`expected.json`, apart from the output directory prefix. Python 3 standard library only.

Tests (from the repository root):

```sh
python3 -m unittest discover -s synthetic-environment/device -v
```

## What the fixture contains

All paths below are under `<out>/home/`.

### AI tool configs (real macOS locations and formats)

| Tool (ID) | Config file | What it grants |
|---|---|---|
| Claude Desktop (`claude-desktop`) | `Library/Application Support/Claude/claude_desktop_config.json` | `filesystem` MCP server (`@modelcontextprotocol/server-filesystem`) on `Documents/clients` and `Desktop/notes` (read and write, local only); `fetch` server (`mcp-server-fetch`, can send data out, no folder) |
| Cursor (`cursor`) | `.cursor/mcp.json` | `infra-files` filesystem server on `infra`; `issue-tracker` remote server by URL (sends data out, no folder) |
| Cursor (`cursor`) | `Library/Application Support/Cursor/User/workspaceStorage/<id>/workspace.json` | Workspace `code/webapp`: Cursor's own agent can read and write it |
| Cursor (`cursor`) | `code/webapp/.cursor/mcp.json` | Project server `browser` (Playwright MCP, sends data out, no folder) |
| Claude Code (`claude-code`) | `.claude.json` | Projects `code/api` and `code/ml-pipeline`; user-scope MCP server `github` whose `env` holds a fake token |
| Claude Code (`claude-code`) | `.claude/settings.json` | `permissions.additionalDirectories`: `shared/design-docs`, `.codex`, `.hermes` |

### Reached folders and planted secrets

| Folder | Reached by | Files with planted secrets (rule IDs) |
|---|---|---|
| `Documents/clients` | Claude Desktop `filesystem` | `acme/.env` (aws-access-key-id, aws-secret-access-key), `acme/meeting-notes.md` (slack-token) |
| `Desktop/notes` | Claude Desktop `filesystem` | `todo.md` (openai-api-key, project-key format) |
| `infra` | Cursor `infra-files` | `deploy.sh` with `export` lines (stripe-secret-key, generic-secret-assignment, slack-token), `keys/deploy_key.pem` (private-key), `gcp/terraform-sa.json` (gcp-service-account-key) |
| `code/webapp` | Cursor workspace | `.env.local` (anthropic-api-key), `src/lib/openai.ts` (openai-api-key, legacy format) |
| `code/api` | Claude Code project | `.env` (github-token), `config/settings.json` (slack-token, stripe-secret-key) |
| `code/ml-pipeline` | Claude Code project | `credentials/service-account.json` (gcp-service-account-key), `.env` (generic-secret-assignment twice) |
| `shared/design-docs` | Claude Code additional directory | `notes.md` (anthropic-api-key) |
| `.codex` | Claude Code additional directory | `auth.json` (generic-secret-assignment, expected `high`: an AI-tool login file) |
| `.hermes` | Claude Code additional directory | `.env` (generic-secret-assignment, expected `high`: a `.env` key) |
| `Desktop/notes/personal` | Claude Desktop `filesystem` | Made-up cards and IDs with valid check digits: `bank.txt` (card-number, high), `ids.md` (aadhaar-number high, pan-number and passport-number medium), `passport-page.txt` (passport-mrz, high), `Aadhaar card front.jpg` (sensitive-file-name, low; only the name); and in documents, whose line is the page, paragraph or row: `statement-dec.pdf` (card-number high on page 3; 1.7 MB, over the 1 MiB text-file limit), `kyc-flat.docx` (aadhaar-number high, pan-number medium, in table rows), `cards.xlsx` (card-number high, row 2) |

Every rule ID from the wave-1 interface list appears at least once.

### Decoys (must not be reported)

| Path | Reason code | Why it exists |
|---|---|---|
| `Documents/clients/acme/README.md` | `documentation-example` | AWS's published example key pair in a README marked "Example only"; scanners must not flag vendor examples |
| `Desktop/notes/setup.md`, `code/webapp/.env.example` | `placeholder` | `YOUR_API_KEY`, `<your-...>`, `${VAR}`, and all-`X`/all-`x` values in key shapes |
| `code/ml-pipeline/local.env` | `low-entropy` | Secret-looking names with short or repetitive values (`changeme`, 32 times `a`, `1234567890`) |
| `Desktop/notes/screenshot.png` | `binary-file` | PNG header and NUL bytes with a token embedded; binary files are skipped |
| `infra/big-deploy.log` | `file-too-large` | Just over 1 MiB with a key on line 3; files above the size limit are skipped, not partly read |
| `code/api/.git/config` | `skipped-dir` | Token inside a git remote URL under `.git/` |
| `code/webapp/node_modules/@acme/sdk/test/.env` | `skipped-dir` | Secret inside `node_modules/` |
| `code/ml-pipeline/.venv/.../_defaults.py` | `skipped-dir` | Secret inside a Python virtual environment |
| `code/ml-pipeline/datasets/accounts.env` | `symlink-not-followed` | `datasets` is a relative symlink to the unreached `private/finance`; symlinks are not followed |
| `private/finance/accounts.env`, `.aws/credentials`, `.ssh/id_ed25519`, `Downloads/old-project/.env`, `code/legacy-app/.env` | `not-reached` | Real-shaped secrets in folders no AI tool reaches; the agent scans reached folders only (`code/legacy-app` checks that reaching two projects does not mean reaching all of `code/`) |
| `.codex/.tmp/plugins`, `.hermes/hermes-agent` | `skipped-dir` | A token in a downloaded Codex plugin's docs and in the code Hermes installs; both are downloaded code |
| `Desktop/notes/invoice-1142.pdf`, `Desktop/notes/contacts.xlsx` | `no-card-word-or-prefix` | The same look-alikes inside a PDF and a sheet (order ids that pass the Luhn check, phone numbers) |
| `Desktop/notes/orders.log` | `no-card-word-or-prefix` | Numbers that pass the Luhn check but have no card word nearby, a phone number, and a card word next to a number with no card prefix |
| `.hermes/state.json` | `fingerprint-name` | A 64-character hex `secret_fingerprint`: a hash of a secret, not a secret |
| `.claude.json` | `not-reached` | The home folder is not reached, so its fake token is not a finding; discovery must also never copy MCP `env` values |

## expected.json

```json
{
  "fixture_version": 7,
  "seed": 42,
  "home": "<out>/home",
  "reach": [{"tool", "server", "path", "write", "egress", "how"}],
  "servers": [{"tool", "server", "config_path", "egress"}],
  "findings": [{"path", "rule_id", "line", "severity"?}],
  "may_report": [{"path", "rule_id", "line", "reason"}],
  "must_not_report": [{"path", "reason"}],
  "ai_labels": [{"path", "rule_id", "line", "severity"}],
  "ai_not_labelled": [{"path", "reason"}],
  "photo_findings": [{"path", "rule_id", "line", "severity"}]
}
```

All paths are absolute and under `<out>/home`. It never contains a secret value.

- `reach`: every folder an AI tool can reach. `server` is the MCP server name, or `null`
  when the tool itself reaches the folder (Cursor workspace, Claude Code project or
  additional directory). `how` uses the discovery package's values
  (`mcp-filesystem-args`, `cursor-workspace`, `claude-code-project`,
  `claude-code-additional-dir`). Filesystem servers are `write: true, egress: false`;
  the tools' own agents are `write: true, egress: true` (web fetch, shell).
- `servers`: every MCP server in the configs and whether it can send data out, including
  servers that reach no folder.
- `findings`: secrets the scanner must report. `line` is 1-based; for a GCP service
  account it is the line of the `"private_key"` field, for a PEM file the `BEGIN` line.
  `severity`, when present, must match too (the AI-tool login and `.env` findings).
- `may_report`: extra findings that are neither required nor wrong: the generic rule on
  an env-style line whose specific rule is expected (for example
  `AWS_SECRET_ACCESS_KEY=...`), and `private-key` on a service account's `private_key`
  line.
- `must_not_report`: paths where any finding is a false positive.
- `ai_labels` (fixture version 6): made-up confidential documents that no rule matches (an
  offer letter with a salary, a mutual NDA in Word, a lab report in PDF). With the agent's
  AI checks on, Apple's on-device model should report each with its `confidential-*` rule
  and severity (`ai_note: "ai-label"`). With them off, nothing is reported for them.
- `photo_findings` (fixture version 7): pictures of text drawn by the script: a card photo
  (grouped number and an expiry date, no card word), a passport page with its machine-readable
  lines, and a scanned PDF (an image, no text layer) with an Aadhaar number. Found only when
  the agent reads photos with Apple's Vision. A photo of a grouped order number without an
  expiry is in `must_not_report`. The drawn text also rides in a PNG `tEXt` chunk and a PDF
  comment so the agent's tests can stand in for Vision; a Mac reads the pixels.
- `ai_not_labelled`: ordinary documents (a recipe, an offsite agenda) the model must leave
  alone. A real model varies, so count these apart from the rule findings.

## How wave 2 uses it (M6 validation run)

1. Build the fixture: `python3 build_fixture.py /tmp/fx`.
2. Run the agent's discovery and scan with `HOME` pointed at the fixture, for example
   `HOME=/tmp/fx/home datashield-agent scan --json` (exact command set by the wave-2
   wiring work; it must not upload anything for this run).
3. Compare the agent's output with `/tmp/fx/expected.json`:
   - **Reach**: match on `(tool, path)`; report missing and extra entries, and wrong
     `write` or `egress` flags. The agent nests reaches under servers; a reach the tool
     itself makes is expected under `server: null`, so the comparison maps the agent's
     pseudo-server for tool-native reach (whatever name discovery uses) to `null`.
   - **Findings**: match on `(path, rule_id)`. Found = expected and reported; a reported
     line that differs is "found, wrong line", not a miss. Missed = expected and not
     reported. False positive = reported, not expected and not in `may_report`; any
     finding under a `must_not_report` path counts as a false positive with that reason.
   - **Privacy checks**: no generated secret value appears in the agent's output or upload
     body (rebuild with the same seed to get the values in memory, as the tests do).
4. Record the counts (found, missed, false positives per reason) in the validation report.
