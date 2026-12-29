# DataShield --- Two-Track Architecture

**Version:** 2.0\
**Date:** 28 December 2026\
**Status:** Current architecture direction. Supersedes the cloud-first
ordering in the [technical blueprint](technical-blueprint.md) where they
differ.

## 1. Direction

DataShield builds two tracks on one architecture:

1. **AI exposure on devices (first):** find which AI tools and MCP
   servers on a laptop can reach which folders, and which credentials and
   confidential files sit in those folders.
2. **Company data (next):** discover sensitive data in clouds and data
   stores (AWS S3 and IAM first, then SaaS and databases) and who or what
   can reach it, including AI agents with cloud roles.

The device track ships first. The company data track must plug in later
without a backend rewrite, so the core never assumes laptops or AWS.

## 2. Layers

``` text
 Collectors        Laptop agent (first) | Cloud scanner (next) | SaaS connectors (later)
                          \                   |                   /
 Contract          Collector contract: registration, own credential,
                   signed + versioned + idempotent events
                   Shared detection rules: versioned rule files, loaded by every collector
                                              |
 Core model        Assets | Accessors | Access edges | Findings
                   (on the existing API, PostgreSQL RLS and audit log)
                                              |
 Views             "What your AI can reach" | Cloud data exposure | Risk queue and reports
```

## 3. Shared concepts

| Concept | Device track (first) | Company data track (next) |
|---|---|---|
| Collector: what gathers facts | Laptop agent | Hosted cloud scanner using a read-only role; a customer-hosted data plane once file content is scanned |
| Source: where data lives | A device and its folders | An AWS account and its buckets; later Google Drive, SharePoint, databases |
| Asset: data with a stable id | Folder or file, keyed by device id and path (or a hash of the path) | Bucket or object, keyed by its ARN |
| Accessor: who or what can reach data | AI tools and MCP servers on the device | AI agents with cloud roles, people, service accounts |
| Access edge: accessor to asset | From AI tool settings: read or write, and whether the tool can send data out | From IAM evaluation: allowed, denied, or depends on a condition |
| Sensitivity finding | Secret found in a file, with type and fingerprint | Secret or personal data found in an object |
| Finding | "This AI tool can reach these secrets" | "This AI agent or role can reach this sensitive bucket" |

## 4. Design rules that keep both tracks open

1. **Generic tables.** One `assets` table with a source type, one
   `accessors` table, one `access_edges` table, one `findings` table.
   Device rows come first; cloud rows reuse the same tables.
2. **One collector contract.** Every collector registers with a one-time
   token, receives its own credential (rotatable, revocable), and sends the
   same signed, versioned, idempotent events. The control plane derives the
   tenant from the collector's registration, never from an event body.
3. **Shared detection rules.** Secret rules live as versioned data files
   loaded by every collector, so a key is detected the same way on a laptop
   and in a bucket. Collectors are written in Go (decided 29 Dec 2026) so they share one engine.
4. **Evidence and confidence on every access edge.** Each edge records
   where it came from (AI tool settings, observed IAM policy, full
   effective access) so the risk engine treats both tracks consistently.
5. **Views are filters on one model.** Device and cloud pages read the
   same exposure data; they are not separate products.

**Main risk:** device-only shortcuts in the MVP, such as using the raw file
path as the only asset id, or assuming every access edge comes from MCP
settings. Either forces a migration when cloud data arrives.

## 5. Fit of the existing architecture

| Part | Fit | Change for the device track |
|---|---|---|
| Control-plane API, user auth, organizations, roles (built) | Fits | None; it hosts device findings |
| Tenant isolation with RLS, audit log (built) | Fits | New tables follow the checklist in `docs/security-model.md` |
| Error handling, settings, CI (built) | Fits | CI also builds, signs and notarizes the macOS agent |
| Machine identity for collectors | Missing | Per-collector credential with rotation and revocation; 15-minute user tokens do not suit agents |
| Data plane | Needs redesign | Planned as a server container in the customer's cloud. A laptop agent runs as the user, goes offline, needs OS permission prompts and auto-updates across many machines |
| Scan scheduling | Needs redesign | Laptops are often offline: the agent schedules itself and watches for file changes instead of waiting for server jobs |
| Data model | Partly fits | Planned AI agent, MCP server and agent connection tables fit; ARN-keyed assets and cloud scan jobs move to the generic model above |
| Event contract | Fits | Reuse as specified in the cloud discovery spec |
| Classification | Needs redesign | Presidio and ML are heavy Python tools; the agent starts with pattern and entropy rules for secrets |
| Risk engine | Partly fits | New factors: secret sensitivity, which AI reaches it, read or write, whether that AI can send data out |
| Detection rules | Partly fits | DS-006 and DS-007 fit; add rules for secrets reachable by AI, whole-home-folder access, write access to sensitive folders |
| Workers and Redis | Fits | Lighter: ingestion and scoring only |
| Dashboard navigation | Needs redesign | Add Devices, AI tools and Exposure pages |
| Synthetic environment | Needs redesign | Fake home folders with planted secrets and fake AI tool settings |
| Customer-side AWS infrastructure | Not needed yet | Only control-plane hosting is needed for the device MVP |
| DLP and MCP gateway | Partly fits | Later; becomes a local MCP proxy that can log, redact or block |
| Privacy and consent | Missing | Clear consent, a list of what is collected, hashed paths as an option |

## 6. Limits of device scanning

Device scanning covers AI tools granted folders through settings on disk.
It does not see:

1. Files handed over by hand (a file picker in a desktop app, an upload to
   a browser chat).
2. Every folder a coding assistant opens; its reach changes with each
   project opened.
3. Cloud connectors linking an AI tool to Drive, Slack and similar; that
   data never sits on the laptop and belongs to the company data track.
4. What was actually read. Reach is not use; real reads need the later MCP
   proxy or macOS Endpoint Security, which requires an Apple entitlement.

The dashboard must state that it shows reach through AI tool settings, not
every possible path.

## 7. Decisions log

| Date | Decision |
|---|---|
| 28 Dec 2026 | Build both tracks; device agent first; architecture must support company data without a rewrite |
| 28 Dec 2026 | Device MVP: macOS first, secrets only (see [AI device exposure](features/ai-device-exposure.md)) |
| 28 Dec 2026 | Company data track: hosted read-only scanner for configuration metadata first; customer-hosted data plane when file content is scanned |
| 29 Dec 2026 | Device MVP: Claude Desktop, Cursor and Claude Code first; agent in Go; real paths for individual installs with hash-ready asset ids; individual installs before company rollout |
| 28 Dec 2026 | Company data access view targets full effective access (management-account role for organization rules, own policy engine, cross-account, role chains, KMS) |
