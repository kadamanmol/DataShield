# DataShield --- Feature: AI Device Exposure

**Version:** 1.0\
**Date:** 28 December 2026\
**Status:** MVP feature specification (device track, built first). See
[two-track architecture](../architecture-two-tracks.md).

## 1. Purpose

People give AI tools (desktop assistants, coding assistants, MCP servers)
access to folders on their laptops. Those folders often hold credentials
and confidential files. This feature answers: **which AI tools can reach
which sensitive files on this device?**

A granted folder means the AI *can* read every file in it, not that it has.
The MVP shows reach; seeing actual reads comes later with an MCP proxy.

## 2. MVP scope

**In**

- macOS only.
- AI tools: Claude Desktop, Cursor and Claude Code (they keep their MCP
  settings in files on disk; each tool's settings location must be verified).
  VS Code with AI extensions and Copilot come next.
- Secrets: API keys, passwords, tokens, private keys, `.env` files.
- Payment cards and ID documents in text, PDF, Word and Excel files (card, Aadhaar,
  PAN and passport numbers, passport pages), plus images named like ID documents.
- One organization, installed by the user, with a signed and notarized
  macOS installer.

**Later**

- Windows and Linux.
- Reading photos and scanned PDFs for cards and IDs (sensitive-files step 3 in the
  design doc); wider personal data and confidential-document classification.
- Blocking or redacting what AI reads (local MCP proxy).
- Seeing what AI actually read.
- Company-wide rollout through device management.

## 3. Components

| Component | Runs where | What it does | Builds on |
|---|---|---|---|
| Device agent | Laptop | One signed program: registers, runs scans, sends findings | New; written in Go (single signed binary) |
| AI tool discovery | Laptop | Finds installed AI tools and reads their MCP settings for allowed folders; a coding assistant reaches its open project | New |
| Reach map | Laptop | Lists each AI tool, the folders it can read or write, and whether its tools can send data out | New |
| Secret scanner | Laptop | Pattern and entropy rules on files in reached folders; skips large and binary files; rescans only changed files | New; may reuse an open-source rule set after a licence check |
| Findings uploader | Laptop to backend | Signed, batched, safe to resend. Sends tool, folder, file, secret type and a fingerprint, **never the secret** | New; follows the collector contract |
| Device registration API | Backend | One-time token from the dashboard, then a per-device credential; heartbeats | Existing auth, organizations, audit log |
| Tables | Backend | Devices plus the generic assets, accessors, access edges and findings tables, each with `organization_id` and forced RLS | Existing RLS checklist and test |
| "What your AI can reach" page | Dashboard | Per device: AI tools, reached folders, findings by severity | First frontend page after login and organization switching |

## 4. Build order

| Milestone | Outcome |
|---|---|
| M1 | Device registration API and dashboard login; new tables with RLS |
| M2 | macOS agent skeleton: registers with a one-time token, keeps its key in the Keychain, sends heartbeats. Built (`data-plane/agent`); builds are unsigned until there is an Apple Developer ID |
| M3 | AI tool discovery and reach map. Built and wired into the agent (`discover` command) |
| M4 | Secret scanner on reached folders (the core value). Built and wired into the agent (`scan` command) |
| M5 | Findings upload and the "What your AI can reach" page. Built |
| M6 | Validation on a test Mac with fake secrets planted in known folders: what is found and what is missed. Fixtures built (`synthetic-environment/device`); the fake-home run finds 30 of 30 with no false alarms. First real Mac run (Dec 30, 2026): 752 findings, nearly all false alarms in downloaded code, project tests and code names; the scanner now skips downloaded code, lowers known key formats in project tests and docs, and tightens the broad rule (726 to 3 medium or high on the public-code benchmark in `synthetic-environment/benchmark`). A rescan on the same Mac gave 72 findings; a second fix skips AI-tool plugin downloads, browser extensions and the code Hermes installs, and raises AI-tool login files and `.env` keys to high |

M1 and M2 can overlap once the registration API's shape is agreed. No
durations are set yet.

## 5. Detection rules (initial)

| Rule | Example |
|---|---|
| AI-001 | Secret reachable by an AI tool |
| AI-002 | AI tool can read the whole home folder |
| AI-003 | AI tool has write access to a folder holding secrets |
| AI-004 | AI tool that can send data out can reach a secret |
| DS-007 | Unapproved MCP server or tool connection detected (existing) |

Every rule needs tests, evidence requirements, severity logic and
remediation guidance, as in the blueprint.

AI-001 to AI-004 are built (Dec 29, 2026). The backend runs them after each upload
(`backend/app/rules/`, definitions in `ai_device_v1.json`) and stores them as risk findings in
the `findings` table. One risk per secret file (AI-001, AI-004) or per tool and folder (AI-002,
AI-003); AI-004 replaces AI-001 for the same file. Severity: AI-001 = the file's highest secret
severity; AI-002 medium, high when the tool can send data out; AI-003 medium, high when the folder
holds a high secret; AI-004 high. Only open medium and high findings count (Jan 1, 2027): low
ones (project test values, examples the on-device AI judged likely fake, file-name hints) raise no
risk and aren't listed as evidence. Cards, IDs and confidential documents count like secrets.
"Whole home folder"
means the home folder, `/Users` or `/`. Accepting (suppressing) a risk from the page is not built
yet. The device exposure API returns them as `risks`; the dashboard shows them first.

## 6. Privacy

- Secret values never leave the device; only a fingerprint does.
- Folder and file names can themselves be sensitive: support sending
  hashed paths, with real names shown only on the device.
- The agent asks for the user's consent before its first scan and lists
  what it collects.
- Scanning work laptops touches employee privacy; company rollout needs a
  clear policy.

## 7. Decisions (29 December 2026)

| Question | Decision | Main trade-off |
|---|---|---|
| Which AI tools first? | Claude Desktop, Cursor and Claude Code; VS Code and Copilot next | Fewer tools ship faster but miss some users at first |
| Agent language? | Go | One signed, notarized binary and later cross-compiling, at the cost of a second language beside the Python backend |
| Paths as they are, or hashed? | Real paths for individual installs; the asset id can hold a hash from day one | Real paths make findings actionable; hashing protects privacy for company rollout |
| Individual or company-wide rollout? | Individual installs first | Faster feedback; registration per organization leaves room for company rollout |
