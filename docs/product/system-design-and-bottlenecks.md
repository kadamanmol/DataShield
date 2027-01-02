# DataShield system design and bottlenecks

Dec 28, 2026 · @Anmol

> Snapshot of the DataShield design doc, copied into the repo on Dec 29, 2026. The newest
> sections come first after the summary; older sections further down (the cloud-first plan, AWS
> access in depth, the original roadmap) record earlier decisions and are kept for context. Where they
> differ, the device-first sections, [the roadmap](../roadmap.md) and the code win.
>
> Status corrected on Jan 2, 2027: the "Built" column under "Components" and the notes marked
> "Update" say what exists now. The rest describes the plan as it was on the dates given.


## Summary

The design in the repo is sound, but five things decide whether it works: getting software into customer clouds, classifying data accurately at scale, working out real AWS access, enforcing policy inline, and the size of the scope.

1. **The customer-side agent (data plane):** every finding depends on software running inside the customer’s AWS account. Packaging it, proving its identity, and upgrading it safely is the hardest engineering part and none of it exists yet.
2. **Scanning and classifying at scale:** a single bucket can hold millions of objects. Listing and reading them costs the customer money and time, and AWS limits how fast you can call its APIs.
3. **Classification accuracy:** too many false alarms and security teams stop looking; missed data gives a false sense of safety. Both destroy trust in the product.
4. **Effective access in AWS:** an attached policy is not what someone can actually do. Real access depends on many policy layers, so a naive answer produces wrong findings.
5. **Scope versus team size:** the plan covers five products that are each a whole company elsewhere. Without cutting to one slice, nothing reaches a customer.

When this was written, only the control-plane foundation (login, organizations, tenant isolation, audit log) was built. **Update, Jan 2 2027:** the device agent, MCP proxy, dashboard, risk rules, fix workflows and hosted AWS scanner are built too. The customer-hosted data plane, cloud content scanning and wider DLP are not.

## Goal check: AI access to local files

The goal of finding confidential files and credentials that AI tools on people’s devices can reach was not covered by the plan or MVP at the time; the repo built cloud data security first and treated AI as a later add-on. **Update, Jan 2 2027:** most of this is now built for devices; blocking and redacting cover local MCP servers only.

| What the goal needs | In the repo on Dec 28, 2026 |
| --- | --- |
| Find AI tools on a device (desktop assistants, coding assistants, MCP servers) | Planned only as an inventory in phase 7, weeks 14 to 16 |
| See which folders and files each AI tool was given access to | Not planned |
| Scan those folders for passwords, keys, personal data and confidential documents | Classification is planned for cloud storage (S3), not local folders |
| Run on the laptop itself | The blueprint lists a full endpoint agent as an early non-goal |
| Show “this AI can reach these secrets” as a finding | Closest rules: AI agent can access data outside its scope, and unapproved MCP server |
| Block or redact what AI reads or sends | Planned as MCP middleware in phases 6 and 7 |

Access and use are different: a granted folder means the AI *can* read every file in it, not that it has. Discovery shows what is reachable; a gateway or log in the request path shows what was actually read or sent.

**How discovery would work on a device**

1. **Find AI tools and their settings:** installed assistants, their MCP server configuration, the folders each server is allowed to touch, and operating-system file permissions.
2. **Map reach:** which AI can read or write which folders, and which of its tools can send data out, such as web or email tools.
3. **Scan reachable folders on the device:** look for credentials (API keys, passwords, SSH keys, .env files), personal data and confidential documents. Content never leaves the device.
4. **Report findings:** for example, a coding assistant can read a project folder that holds cloud access keys in a .env file.
5. **Control use later:** an MCP gateway that logs, redacts or blocks reads of flagged files.

**What changes if this becomes the goal**

- The customer-side agent becomes the core of the MVP: local files can only be scanned locally. That reverses the hosted-scanner decision.
- Classification moves into the MVP. Secret detection is a good start, because keys and passwords have clear patterns and fewer false alarms than personal data.
- AWS effective access stops being the MVP centre. It stays useful for AI agents in the cloud whose IAM roles reach S3.
- New hard parts: one agent for macOS, Windows and Linux; operating-system permission prompts such as Full Disk Access on Mac; AI tools changing their settings formats often; and employee privacy when scanning company laptops.

**MVP focus decision, Dec 28 2026:** AI on devices. The MVP finds which AI tools and MCP servers on a device can reach which folders, and scans those folders on the device for credentials and confidential files. The local agent is the MVP core; the two cloud decisions further down are superseded or lower priority.

## Device-first MVP plan

The MVP is a macOS agent that finds AI tools, maps which folders they can reach, scans those folders for secrets on the device, and sends only finding metadata to the existing backend for one dashboard page.

**In the MVP**

- macOS only.
- AI tools that keep their settings in files on disk: desktop assistants such as Claude Desktop, coding assistants such as Cursor, VS Code with AI extensions and Claude Code. Where each keeps its settings has to be checked tool by tool.
- Secrets only: API keys, passwords, tokens, private keys and .env files.
- One organization, installed by the user, with a signed macOS installer.

**Left for later:** Windows and Linux, personal data and document classification, blocking or redacting what AI reads, seeing what AI actually read, and cloud scanning.

| Component | Runs where | What it does | Builds on |
| --- | --- | --- | --- |
| Device agent | Laptop | One signed program that registers, runs scans, and sends findings | New; Go suggested, because it ships as a single signed file |
| AI tool discovery | Laptop | Finds installed AI tools and reads their MCP settings for allowed folders; a coding assistant reaches its whole open project | New |
| Reach map | Laptop | Lists each AI tool, the folders it can read or write, and whether any of its tools can send data out | New |
| Secret scanner | Laptop | Pattern and entropy rules on files in reached folders; skips large and binary files; rescans only changed files | New; an open-source rule set such as gitleaks’ can be reused after a licence check |
| Findings uploader | Laptop to backend | Signed, batched, safe to resend. Sends tool, folder, file, secret type and a fingerprint, never the secret | New |
| Device registration API | Backend | One-time token from the dashboard, then a per-device credential; heartbeats | Existing auth, organizations and audit log |
| New tables | Backend | Devices, AI tools, access grants, secret findings, each with an organization id and forced row-level security | Existing RLS checklist and test |
| “What your AI can reach” page | Dashboard | Per device: AI tools, reached folders, findings by severity | Replaces the generic dashboard shell as the first frontend milestone |

Folder and file names can themselves be sensitive. The agent should ask the user’s consent before its first scan, and paths could be sent hashed with the real name shown only on the device.

### Build order

Each milestone ends with something you can run on your own Mac, and the secret scanner in M4 is where the product’s value appears.

![Six milestones take the device MVP from registration to a tested findings page](images/system-design/device-mvp-build-order.png)

*Diagram: Six milestones take the device MVP from registration to a tested findings page (Device MVP build order · 6 milestones, then later work)*

M1 · Device registration API and dashboard login · new device tables with row-level security; reuses auth, organizations, audit log\
M2 · macOS agent skeleton · signed installer, registers with a one-time token, sends heartbeats\
M3 · AI tool discovery and reach map · finds AI tools, reads MCP settings, lists folders each one can read or write\
M4 · Secret scanner on reached folders · the core value; runs on the device, sends fingerprints, never the secret\
M5 · Findings upload and the What your AI can reach page · signed batches, safe to resend; findings by device, tool, folder, severity\
M6 · Validation on a test Mac · fake secrets planted in known folders; check what is found and what is missed\
Later · Windows and Linux, documents and personal data, MCP gateway · then AI agents in the cloud, where the AWS access work returns

M1 and M2 can overlap once the registration API’s shape is agreed. No durations are set yet.

### What would change in the repo’s roadmap

None of this is in the repo yet; the roadmap file is unchanged.

- Phase 3 becomes device discovery and secret scanning, in place of S3 discovery.
- S3 and IAM discovery, and the full effective access work, move to a later “AI agents in the cloud” phase.
- The blueprint’s non-goal of an endpoint agent is lifted; the empty data-plane folder would hold the device agent.
- Phase 7’s AI agent inventory moves forward into the MVP; the MCP gateway for blocking and redacting stays later.
- Milestone 2’s dashboard shell narrows to the one “What your AI can reach” page plus login and organization switching.

### Open questions for the plan

- [x] Which AI tools go in the first release?

  Decided Dec 29 2026: Claude Desktop, Cursor and Claude Code; VS Code and Copilot next.
- [x] Go for the agent, or Python with a packager?

  Decided Dec 29 2026: Go, for one signed, notarized file and later cross-compiling.
- [x] Send folder and file paths as they are, or hashed?

  Decided Dec 29 2026: real paths for individual installs; the asset id can hold a hash from day one.
- [x] Individual install first, or company-wide rollout through device management?

  Decided Dec 29 2026: individual installs first; registration per organization leaves room for company rollout.

## Architecture fit check for AI on devices

The built backend fits the device use case, but most of the planned architecture was designed for cloud scanning and needs redesign. The foundation (API, tenant isolation, audit log, event contract) carries over; the data plane, data model, scan scheduling, classification, dashboard layout and test environment do not.

| Part of the architecture | Fit | What changes for devices |
| --- | --- | --- |
| Control-plane API, user auth, organizations, roles (built) | Fits | Nothing; it becomes the home for device findings |
| Tenant isolation with row-level security, audit log (built) | Fits | New device tables follow the same checklist and test |
| Error handling, settings, CI (built) | Fits | CI also builds, signs and notarizes the macOS agent |
| Machine identity for agents | Missing | Human 15-minute tokens don’t suit laptops; each device needs its own credential with rotation and revocation |
| Data plane | Needs redesign | Planned as a server container in the customer’s cloud using AWS roles. A laptop agent runs as the user, sleeps and goes offline, needs OS permission prompts, and must auto-update across many machines |
| Scan scheduling | Needs redesign | The plan has the control plane send scan jobs. Laptops are often offline, so the agent schedules itself and watches for file changes |
| Data model | Partly fits | The planned AI agent, MCP server and agent connection tables fit. Cloud accounts, ARN-keyed assets and cloud scan jobs don’t. Add devices, folder access grants, and findings keyed by device and path |
| Event contract | Fits | Signed, versioned, safe to resend, tenant taken from registration: reuse as is |
| Classification | Needs redesign | Presidio and ML are heavy Python tools. A small Go agent starts with pattern and entropy rules for secrets; documents and personal data come later |
| Risk engine | Partly fits | Same idea, new factors: how sensitive the secret is, which AI reaches it, read or write, and whether that AI can send data out |
| Detection rules | Partly fits | The two AI rules fit (AI reaching data outside scope, unapproved MCP server). Add: secret reachable by AI, AI with access to the whole home folder, AI with write access to a sensitive folder |
| Workers and Redis | Fits | Lighter: only ingesting and scoring findings, since scanning happens on the laptop |
| Dashboard navigation | Needs redesign | Built around cloud inventory and integrations. Needs Devices, AI tools and Exposure pages |
| Synthetic test environment | Needs redesign | Fake S3 buckets don’t apply. Needs fake home folders with planted secrets and fake AI tool settings |
| Customer-side AWS infrastructure | Not needed yet | Only the control plane’s own hosting is needed for the MVP |
| DLP and the MCP gateway | Partly fits | Still later; becomes a local MCP proxy on the laptop that can log, redact or block |
| Privacy and consent | Missing | Scanning work laptops touches employee privacy. Needs clear consent, what is collected, and hashed paths as an option |

Of 17 parts, 5 fit, 4 partly fit, 5 need redesign, 2 are missing and 1 isn’t needed yet.

### Device MVP architecture

The two built boxes carry straight over; everything blue is new work, and the grey boxes are the user’s own AI tools and files.

![Secrets stay on the laptop; only findings reach the control plane](images/system-design/device-mvp-architecture.png)

*Diagram: Secrets stay on the laptop; only findings reach the control plane (Device MVP architecture · built, new and outside parts)*

Green: built today. Blue: new for the MVP. Grey: not DataShield\
DataShield control plane (SaaS)\
Control-plane API · login, organizations, roles\
PostgreSQL and audit log · tenant isolation with RLS\
Device API and AI page · registration, findings, dashboard\
signed findings: tool, folder, secret type, fingerprint\
User's laptop (macOS)\
AI tool discovery · settings, MCP servers, folders\
Secret scanner · keys, passwords, .env files\
Findings uploader · signed, batched, no secrets\
reads settings\
scans on the laptop\
AI tools · assistants and MCP servers\
Granted folders · projects, documents, keys\
AI tools can read and write\
these folders; DataShield finds\
what is in reach

The earlier cloud diagram near the top still describes the original plan and the later AI-in-the-cloud phase.

### What device scanning cannot see

Scanning settings and folders on a laptop covers AI tools that are granted folders through settings on disk. Four ways AI reaches data fall outside it:

1. **Files handed over by hand:** a user picks a file in a desktop app or uploads one to an AI chat in the browser. No setting records it; only a browser extension or a local proxy would see it.
2. **Coding assistants’ open projects:** they read whatever folder is open. The agent can find recent projects, but the reach changes every time a new folder is opened.
3. **Cloud connectors:** an AI tool linked to Google Drive, Slack or similar reaches data that never sits on the laptop. Covering it means reading those connections in the SaaS apps, closer to the original cloud plan.
4. **What was actually read:** reach is not use. Seeing real reads needs the later MCP proxy, or macOS’s Endpoint Security interface, which needs a special entitlement from Apple.

The MVP should say plainly on the dashboard that it shows reach through AI tool settings, not every possible path.

## One architecture for both tracks

DataShield builds both tracks: AI exposure on devices first, then company data in clouds and data stores. One architecture carries both, as long as the core models “sensitive data, who or what can reach it, and why” with nothing device- or AWS-specific baked in.

**Direction agreed Dec 28 2026:** build both; the device agent comes first; the architecture must support company data scanning without a rewrite.

| Shared concept | Device track (first) | Company data track (next) |
| --- | --- | --- |
| Collector: what gathers facts | Laptop agent | Hosted cloud scanner using a read-only role; a customer-hosted data plane when file content is scanned |
| Source: where data lives | A device and its folders | An AWS account and its buckets; later Google Drive, SharePoint, databases |
| Asset: one piece of data with a stable id | Folder or file, keyed by device id and path (or a hash of the path) | Bucket or object, keyed by its ARN |
| Accessor: who or what can reach data | AI tools and MCP servers on the laptop | AI agents with cloud roles, people, service accounts |
| Access edge: accessor to asset | From AI tool settings: read or write, can it send data out | From IAM evaluation: allowed, denied, or depends |
| Sensitivity finding | Secret found in a file, with type and fingerprint | Secret or personal data found in an object |
| Finding | “This AI tool can reach these secrets” | “This AI agent or role can reach this sensitive bucket” |

**Design rules that keep both tracks open**

1. **Generic tables:** one assets table with a source type, one accessors table, one access-edges table and one findings table. Device rows come first, cloud rows later, with no new core tables.
2. **One collector contract:** the laptop agent and the cloud scanner register the same way, get their own credential, and send the same signed, versioned events. The control plane never trusts a tenant id inside an event.
3. **Shared detection rules:** secret rules live as versioned data files that both the agent and the cloud scanner load, so a key looks the same everywhere. Writing both scanners in Go lets them share one engine.
4. **Access edges carry their evidence and confidence:** an edge says whether it came from AI tool settings, observed IAM policy or full effective access, so the risk engine treats them consistently.
5. **Views filter one model:** the “What your AI can reach” page and a later cloud page are filters on the same exposure data, not separate products.

The main risk is shortcuts in the device MVP, such as using the raw file path as the only asset id or assuming every access edge comes from MCP settings. Either would force a migration when cloud data arrives.

![Both tracks feed one exposure model; only the collectors differ](images/system-design/two-tracks-one-architecture.png)

*Diagram: Both tracks feed one exposure model; only the collectors differ (Two tracks, one architecture · collectors, contract, core model, views)*

Blue: device track, built first. Solid grey: company data, next. Dashed: later\
Laptop agent · AI tools, folders, secrets\
Cloud scanner · read-only role, then data plane\
SaaS connectors · Google Drive, SharePoint\
Collector contract · registration, own credential, signed versioned events\
Shared detection rules · loaded by every collector\
Core exposure model, on the built API, RLS and audit log\
Assets · files, buckets\
Accessors · AI tools, roles\
Access edges · read, write, evidence\
Findings · scored, explained\
What your AI can reach · device findings, first\
Cloud data exposure · same model, cloud filter\
Risk queue and reports · one list across all sources

Everything blue is built in the device MVP, including the shared contract, rules and core model; the cloud track then adds a collector and a view, not a new backend.

## M1 design: device registration and the shared exposure tables

M1 lets an admin enroll a device, gives each device its own revocable credential, and creates the generic exposure tables that M3 to M5 fill. It adds one migration, two routers and a device login path to the existing backend, plus the first dashboard pages.

**In M1**

- Migration `0002` with seven tenant tables, all with forced row-level security.
- Admin endpoints to issue enrollment tokens and list or revoke devices.
- Agent endpoints to enroll and send heartbeats, with device authentication.
- Dashboard: login, organization switcher, and a Devices page with an “Add device” button.

**Not in M1:** scanning, findings upload (M5 defines the events endpoint), and the macOS agent itself (M2).

### New tables

Every table has `organization_id` with a foreign key and index, explicit minimal grants to the app role, RLS enabled and forced, and policies using `app_current_org()`, following the checklist in the security model. The existing CI test then checks them automatically.

| Table | Key columns | Purpose |
| --- | --- | --- |
| `device_enrollment_tokens` | token hash (SHA-256), created by, expires at, used at, used by device | One-time tokens an admin issues; the plain token is shown once and never stored |
| `devices` | name, platform, OS version, agent version, status (active or revoked), enrolled by, last seen | One row per enrolled laptop |
| `device_credentials` | device, public key (Ed25519), created at, revoked at | The device’s own key; the private half never leaves the laptop |
| `assets` | source kind (device now, cloud later), source id, asset type (folder or file now; bucket or object later), external key, display path (null when hashed), parent, state, first and last seen | Any piece of data, from any track |
| `accessors` | accessor type (AI tool or MCP server now; role or person later), source, name, product, version, external key | Anything that can reach data |
| `access_edges` | accessor, asset, permission (read, write), can send data out, evidence kind, evidence details, confidence | Who or what can reach which asset, and how we know |
| `findings` | rule id and version, severity, status, asset, accessor, details, dedup key, first and last seen | Scored problems; the details never hold a secret value |

**Stable identity.** `assets.external_key` is unique per organization. For a device file it is a SHA-256 of device id plus normalised path, so a hash-only mode later changes nothing in the key; `display_path` holds the real path for individual installs. Cloud assets will use their ARN. `accessors.external_key` works the same way.

**Lifecycle.** Assets follow the spec’s states: active, not observed, missing, retired. Nothing is deleted when one scan misses it.

### Device enrollment flow

The enrollment token is the only secret that ever travels, and it works once; after that the device proves itself with a key only it holds.

![A device enrolls once, then signs every call with its own key](images/system-design/device-enrollment-flow.png)

*Diagram: A device enrolls once, then signs every call with its own key (Device enrollment and login · 8 steps)*

Admin in the dashboard\
Agent on the laptop\
Control plane\
4\. Make an Ed25519 key pair · private key stays in the Keychain\
1\. Create enrollment token\
2\. Token, shown once; only its hash is stored\
3\. Paste token at install\
5\. Enroll: token and public key\
6\. Device id and credential id\
7\. Heartbeat, signed with the key\
repeats; checked against the public key\
8\. Revoke device: its next call is rejected

### API endpoints

| Endpoint | Who calls it | Minimum role or auth | What it does |
| --- | --- | --- | --- |
| `POST /v1/organizations/{org_id}/device-enrollment-tokens` | Admin in the dashboard | admin | Creates a one-time token, returns it once, stores only its hash; audited |
| `GET /v1/organizations/{org_id}/devices` | Dashboard | viewer | Lists devices with status and last seen |
| `POST /v1/organizations/{org_id}/devices/{device_id}/revoke` | Admin | admin | Revokes the device and its credentials at once; audited |
| `POST /v1/devices/enroll` | Agent, first run | enrollment token | Redeems the token, stores the device’s public key, returns the device id and credential id; audited |
| `POST /v1/devices/heartbeat` | Agent | device credential | Updates last seen and agent version |
| `POST /v1/devices/events` | Agent | device credential | Reserved; defined in M5 for findings upload |

Admin endpoints reuse `get_tenant` and `require_role` unchanged. Agent endpoints use a new `get_device` dependency.

### How devices authenticate

1. **Key pair on the laptop.** On first run the agent creates an Ed25519 key pair; the private key stays in the macOS Keychain (M2).
2. **Enroll once.** The agent sends the enrollment token and its public key. The server finds the token by its hash, checks it is unused and unexpired, then creates the device and credential in that token’s organization.
3. **Every later call.** The agent signs a short-lived token with its private key: credential id in the header, device id as subject, a device-only audience, issue and expiry times and a unique id. The server checks it against the stored public key, rejects revoked devices and credentials, then sets the organization context exactly as user requests do.

**Why public keys instead of a shared secret:** the server stores nothing that lets anyone act as the device, so a database leak does not leak device logins.

**The one tricky part: looking things up before the organization is known.** Enrollment and device login must find a token or credential before the server knows the tenant, but forced RLS hides every tenant row until the context is set. M1 adds two read-only lookup policies: one shows the single enrollment token whose hash matches a value the server sets for that request, the other shows the single credential whose id matches. The server reads that one row, clears the value, then sets the organization as usual. *Changed while building, Dec 29 2026:* the design first named two security-definer database functions; policies do the same job without needing a database role that bypasses RLS in production.

**Abuse limits.** `POST /v1/devices/enroll` accepts calls without a user login, so it needs request-rate limits (Redis is already in the stack) and identical error messages for a wrong, used or expired token.

### Audit events

`device.enrollment_token_created`, `device.enrolled` (no acting user; the device id goes in the details), `device.revoked`. None of them stores a token, key or path.

### Tests M1 adds

1. Enrollment works once; a second use, an expired token, or a token from another organization all fail the same way.
2. A device of one organization can never see or write another organization’s rows.
3. Device tokens with the wrong key, audience, expiry, a revoked credential, a revoked device, or no algorithm are rejected, matching the existing user-token tests.
4. Revoking a device stops its next call immediately.
5. The two lookup functions return nothing for a wrong hash or id, and only the listed fields for a right one.
6. Viewers cannot issue tokens or revoke devices; admins and owners can.
7. The existing forced-RLS check covers all seven new tables automatically.
8. Migration `0002` upgrades, downgrades and upgrades again on a clean database, as `0001` does.

### Open questions for M1

- [ ] How long should an enrollment token live? Proposed: one hour, single use.
- [ ] How long should a device’s signed token live? Proposed: five minutes, with clock-skew allowance.
- [ ] Should a device credential rotate on a schedule, or only on reinstall and revoke? Proposed: on reinstall and revoke for the MVP.
- [ ] Can analysts see the device list, or only admins? Proposed: viewers and up can see it; only admins change it.

## M2 design: the macOS agent skeleton

M2 is a small Go program that enrolls a Mac with a one-time token, keeps its private key in the macOS Keychain, starts at login and sends a signed heartbeat on a schedule. It scans nothing yet; M3 and M4 add discovery and scanning on top of this skeleton.

**Update, Jan 2 2027:** the dashboard pages that were still open from M1 (login, organization switcher, Devices page with “Add device”) are built, and so are discovery and scanning (M3, M4).

**In M2**

- Go module in `data-plane/agent`, one program called `datashield-agent`.
- Commands: `enroll` (server address and token), `run` (heartbeat loop), `status`, `version`.
- Device key in the Keychain; settings in the user’s Application Support folder.
- Starts at login through a per-user LaunchAgent; no administrator rights needed.
- A macOS installer package, unsigned until an Apple Developer ID is available.

**Not in M2:** AI tool discovery (M3), scanning (M4), findings upload (M5), automatic updates, Windows and Linux.

### Agent structure

| Package | Does | Notes |
| --- | --- | --- |
| `cmd/datashield-agent` | Command-line entry point | Prints plain messages; never prints a token or key |
| `internal/config` | Reads and writes settings: server address, device id, credential id, organization id | File permissions owner-only |
| `internal/keystore` | Creates the Ed25519 key, stores and loads it | Keychain on Macs; a file store only in test builds |
| `internal/devicetoken` | Signs short-lived device tokens | EdDSA, credential id in the header, 120-second lifetime, random token id |
| `internal/client` | Calls enroll and heartbeat over HTTPS | Requires HTTPS except for a local development server |
| `internal/runner` | The heartbeat loop with retry and back-off | Stops and explains when the device is revoked |

### Where the device key lives

The private key goes in the user’s login Keychain as a generic password readable only by the signed agent. Reaching the Keychain from Go needs Apple’s system libraries, so the agent is built on a macOS machine (GitHub’s macOS runners in CI). Settings hold no secret: the server address, device id and credential id only.

### Agent lifecycle

The agent has four states, and only a revoke or a lost key sends it back to enrollment.

![The agent enrolls once, then runs until it is revoked](images/system-design/agent-lifecycle.png)

*Diagram: The agent enrolls once, then runs until it is revoked (Agent lifecycle · 4 states)*

Installed · starts at every login\
Enrolled · key in the Keychain\
Running · heartbeat every 5 min\
Stopped · device was revoked\
one-time token\
error: wait, retry\
401 answer\
enroll again with a new token

### Heartbeat behaviour

- Every 5 minutes with a little random spread, so many Macs don’t call at the same second.
- Network or server errors: retry with growing waits, up to 30 minutes apart; nothing is lost because a heartbeat carries no data.
- A 401 answer: the device was revoked or its key no longer matches. The agent stops, logs it, and `status` tells the user to enroll again.
- Logs go to the user’s Logs folder and never contain the token, key or file paths.

### Packaging and signing

| Stage | What ships | What it needs |
| --- | --- | --- |
| Now (M2) | Unsigned universal build (Apple silicon and Intel) and an unsigned installer package for your own Mac | Nothing; macOS warns on first open, which you approve once in System Settings |
| Before anyone else installs it | Signed with a Developer ID, notarized by Apple, installer stapled | An Apple Developer Program membership (paid, yours to decide) and its certificates stored as CI secrets |

### CI

A new GitHub Actions job on a macOS runner: Go vet, Go tests, and a universal build uploaded as a build artifact. It runs beside the existing backend job.

### Tests M2 adds

1. Device tokens the agent signs are accepted by the M1 backend, checked by one shared test case that both the Go and Python tests read.
2. Tokens carry the right header, audience and a lifetime of 120 seconds or less.
3. Enrollment saves settings without any secret, and the key lands in the key store.
4. The heartbeat loop backs off on errors and stops cleanly on a 401.
5. Plain HTTP is refused except for a local development server.

### Open questions for M2

- [ ] Heartbeat every 5 minutes? Proposed: yes.
- [ ] Unsigned builds for your own Mac now, signing once you have an Apple Developer ID? Proposed: yes.
- [ ] Build the M1 dashboard pages before or after M2? Proposed: after M2, since the API docs page can issue tokens meanwhile.

## Parallel build plan

The rest of the device MVP splits into five pieces that each touch their own folders, so five agents can build them at the same time. Three more pieces have to wait, because they join the first five together.

### First wave: can run in parallel now

| Work item | Branch | Changes only these paths | Needs first |
| --- | --- | --- | --- |
| A. Dashboard: login, organization switcher, Devices page | `claude/dashboard-m1` | `frontend/`, plus a new frontend job in `ci.yml` | M1 API (on main) |
| B. M3 AI tool discovery and reach map (Claude Desktop, Cursor, Claude Code) | `claude/m3-discovery` | `data-plane/agent/internal/discovery/`, `data-plane/agent/testdata/discovery/` | M2 agent (on main) |
| C. M4 secret scanner and its rule file | `claude/m4-secret-scanner` | `data-plane/agent/internal/secrets/`, `data-plane/agent/testdata/secrets/` | Nothing |
| D. M5 findings upload API, with token replay protection | `claude/m5-findings-api` | New files in `backend/app/devices/`, migration `0003`, new backend tests, `docs/contracts/device-findings-v1.md`, one line in `backend/app/api/router.py` | M1 tables (on main) |
| E. M6 test fixtures: a fake home folder with planted fake secrets and the expected results | `claude/m6-fixtures` | `synthetic-environment/device/` | Nothing |

### Second wave: five pieces in parallel

The first wave is merged (Dec 29). The second wave also splits into pieces with their own folders, so it can run in parallel too. The page needs a read API that doesn’t exist yet, so that becomes its own piece, and its response shape is fixed before both sides start.

| Work item | Branch | Changes only these paths |
| --- | --- | --- |
| F1. Discovery fix: read Cursor’s list of opened projects | `claude/m3-cursor-projects` | `data-plane/agent/internal/discovery/` |
| F2. Scanner fix: the AWS key the early check missed, plus any similar misses | `claude/m4-scanner-fixes` | `data-plane/agent/internal/secrets/` |
| F3. Agent wiring: `discover` and `scan` commands, scan schedule, fingerprint key in the Keychain, findings uploader | `claude/m5-agent-wiring` | `data-plane/agent/cmd/`, `internal/runner/`, `internal/keystore/`, new `internal/upload/` |
| G1. Read API for the page: each device’s AI tools, reached folders and findings | `claude/m5-exposure-api` | New files in `backend/app/exposure/`, new backend tests, one line in `backend/app/api/router.py` |
| G2. “What your AI can reach” page, built against the fixed response shape | `claude/m5-reach-page` | `frontend/` |

### After the second wave

| Work item | Needs first |
| --- | --- |
| H. Validation run on the fake home folder: found, missed and false alarms | F1, F2 and F3 |
| End-to-end check: agent uploads, page shows it | All five |

### Rules that keep merges clean

1. Each agent changes only the paths in its row. No first-wave agent edits `README.md`, `docs/roadmap.md`, `docs/security-model.md` or `data-plane/agent/cmd/`. I update those once after each branch merges.
2. Only D adds a database migration, so migration numbers can’t clash.
3. Only A edits `ci.yml`. The existing backend and Go jobs already run the other branches’ tests.
4. The shapes that join the pieces are fixed up front. B returns each AI tool with the folders it can reach. C takes a list of folders and returns findings with a fingerprint, never the secret value. D’s contract file defines the upload format that F follows.
5. Each branch is rebased on main and merged on its own. Because no paths overlap, the merge order doesn’t matter.

Running five agents at once uses your Claude usage limits faster than building one piece at a time.

## Run DataShield on your Mac (M6 check)

These steps run the backend, the dashboard and the agent on your Mac, then check the agent first on the fake home folder and then on your real AI tools. Everything stays on your Mac: when you scan your real folders, their paths go only to your own local backend, and secret values are never sent anywhere.

Steps 2 to 7 were checked from a fresh start on Linux; the Homebrew installs and the Keychain were not, since they need a Mac.

### 1. Install the tools (once)

```sh
brew install postgresql@16 redis go node@22 python@3.12
brew services start postgresql@16
brew services start redis
export PATH="$(brew --prefix postgresql@16)/bin:$(brew --prefix node@22)/bin:$PATH"
```

The last line is needed in each new terminal window, because Homebrew doesn’t link these two versions by default.

### 2. Create the database

```sh
psql postgres -c "CREATE ROLE datashield LOGIN SUPERUSER PASSWORD 'datashield_dev';"
createdb -O datashield datashield
```

These are the development-only values from `.env.example`. Don’t reuse them anywhere real.

### 3. Start the backend (terminal 1)

```sh
git clone https://github.com/kadamanmol/DataShield.git datashield
cd datashield
cp .env.example .env
cd backend && python3.12 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]" && cd ..
make backend-dev
```

Leave it running. http://localhost:8000/v1/health should say the database is ok and row-level security is enforced.

### 4. Add the demo login (terminal 2)

```sh
cd datashield && source backend/.venv/bin/activate
PYTHONPATH=backend python synthetic-environment/scripts/seed.py
```

This creates a test organization marked Synthetic, with the login `owner@synthetic.example` and the password `synthetic-demo-password`.

### 5. Start the dashboard (terminal 2)

```sh
cd frontend && npm install && npm run dev
```

Open http://localhost:3000 and sign in with the demo login.

### 6. Build the agent (terminal 3)

```sh
cd datashield/data-plane/agent
go build -o datashield-agent ./cmd/datashield-agent
```

### 7. Check the agent on the fake home folder

This needs no login and sends nothing. It builds the fake home folder, scans it, and compares the result with the answer sheet.

```sh
python3 ../../synthetic-environment/device/build_fixture.py /tmp/ds-fixture
./datashield-agent scan --dry-run --json --home /tmp/ds-fixture/home > /tmp/ds-scan.json
cat > /tmp/ds-compare.py <<'EOF'
import json, sys
got = json.load(open(sys.argv[1]))["batch"]
exp = json.load(open(sys.argv[2]))
found = {(f["path"], f["rule_id"]) for f in got["findings"]}
want = {(f["path"], f["rule_id"]) for f in exp["findings"]}
ok = {(f["path"], f["rule_id"]) for f in exp.get("may_report", [])}
reached = {r["path"] for t in got["tools"] for s in t["servers"] for r in s["reaches"]}
print(f"Secrets found: {len(found & want)} of {len(want)}")
for p, r in sorted(want - found): print("  missed:", r, p)
for p, r in sorted(found - want - ok): print("  false alarm:", r, p)
print(f"Folders found: {len(reached & {r['path'] for r in exp['reach']})} of {len(exp['reach'])}")
EOF
python3 /tmp/ds-compare.py /tmp/ds-scan.json /tmp/ds-fixture/expected.json
```

It should print “Secrets found: 30 of 30” and “Folders found: 9 of 9” (the fake home gained made-up cards and IDs on Dec 30, and PDF, Word and Excel files holding them on Jan 1), with no misses or false alarms. Build the fake folder into a new path each time: the script refuses a folder that isn’t empty.

### 8. Enroll your Mac

In the dashboard, open **Devices**, press **Add device** and copy the enroll command. Run it in terminal 3 with `./` in front:

```sh
./datashield-agent enroll --server http://localhost:8000 --token <the token from the dashboard>
```

The device key goes into your login Keychain, under the name `dev.datashield.agent`.

### 9. Look first, then upload

```sh
./datashield-agent discover          # AI tools and folders found, as JSON; nothing sent
./datashield-agent scan --dry-run    # counts only; nothing sent
./datashield-agent scan              # uploads to your local backend
```

Then open **What your AI can reach** in the dashboard.

### 10. The M6 check

1. **Tools:** each of Claude Desktop, Cursor and Claude Code that you use is listed, and nothing you don’t use.
2. **Folders:** every folder you’ve given an AI tool, or opened in Cursor or Claude Code, is listed, and nothing you never gave it.
3. **Can send data out:** servers like fetch, github or a browser carry the badge, and the filesystem server doesn’t.
4. **A planted test secret:** make a fake key in one listed folder, scan, and check that it shows as an AWS access key ID. Then delete the file, scan again, and check that it moves to Resolved.

```sh
python3 -c "import secrets,string; print('AWS_ACCESS_KEY_ID=AKIA'+''.join(secrets.choice(string.ascii_uppercase+string.digits) for _ in range(16)))" > "<a listed folder>/ds-test.env"
./datashield-agent scan
```

5. **Real findings:** for each finding, open the file and check that the line really holds a secret. Note each miss and false alarm, with the tool and folder, so we can fix them.

### Clean up

Stop the backend and dashboard with Ctrl+C, then run `brew services stop postgresql@16 redis`. To remove the agent’s keys from your Keychain:

```sh
security delete-generic-password -s dev.datashield.agent -a device-key
security delete-generic-password -s dev.datashield.agent -a fingerprint-key
```

## How the system fits together

DataShield splits into a hosted control plane and an agent that runs inside each customer’s cloud, so sensitive files never leave the customer.

![Raw data stays with the customer; only metadata travels](images/system-design/system-architecture.png)

*Diagram: Raw data stays with the customer; only metadata travels (DataShield architecture · control plane, data plane, customer AWS)*

Green border: built when this was drawn (Dec 28, 2026)\
DataShield control plane (SaaS)\
Dashboard (Next.js) · inventory, findings, access view\
Control-plane API · auth and orgs built; scans next\
Workers and queue · Redis, scheduling, ingestion\
PostgreSQL with RLS · tenant-isolated store\
Risk engine · scores, findings, evidence\
Audit log · append-only record\
signed metadata events (outbound only)\
scan jobs and policies, pulled by agent\
Data plane, inside the customer's AWS account\
Discovery orchestrator · runs and checkpoints scans\
STS credential provider · short-lived read-only role\
Event forwarder · signs, batches, retries\
S3 and IAM scanners · settings, objects, policies\
Local classifier · regex, Presidio, later ML\
Policy runtime · DLP and AI decisions\
read-only API calls\
allow, redact, deny\
Customer AWS resources · S3, IAM, later RDS\
Enforcement points · MCP gateway, API proxy

The agent always calls out to the control plane, so customers open no inbound ports. **Update, Jan 2 2027:** the dashboard, scans, the risk engine and a hosted AWS scanner now exist in the control plane. Nothing in the customer's AWS account is built yet.

## Components and why each is needed

Each component exists because removing it either breaks the hybrid promise (raw data stays with the customer) or leaves a finding nobody can trust.

| Component | What it does | Why it is necessary | Built (Jan 2, 2027) |
| --- | --- | --- | --- |
| Dashboard (Next.js) | Inventory, findings, access views, reports | Security teams act on what they see; without it the data is only an API | Yes: devices, reach, risks, fixes, AI activity, cloud |
| Control-plane API (FastAPI) | Accounts, organizations, scans, findings, policies | The single place where customers manage everything and where rules run | Yes, for devices and AWS |
| Tenant isolation (Postgres RLS) | Keeps each customer’s rows apart in the database | One leak of another company’s sensitive-data map ends the business | Yes, tested |
| Database (PostgreSQL) | Stores inventory, findings, identities, policies, audit | Every module reads the shared asset records | Yes, for the parts built so far |
| Workers and queue (Redis, Celery) | Scheduling scans, processing events, scoring | Scans and scoring are too slow to run inside a web request | Partly: an AWS scan worker with its queue in PostgreSQL; no Celery |
| AWS integration (STS AssumeRole) | Short-lived, read-only access through a role the customer can revoke | Stored keys would be a breach waiting to happen; customers will not hand them over | Yes, tested on a simulated account only |
| Data-plane agent | Runs in the customer’s cloud: discovers, inspects, sends metadata out | Lets you scan without pulling raw data into your SaaS, which is the core selling point | No (the laptop agent is a separate program, and is built) |
| S3 and IAM scanners | Read bucket settings, objects, roles and policies | The raw facts every finding is built from | Settings and policies yes; object contents no |
| Classification (regex, Presidio, ML) | Labels data as personal, financial, secret and so on | Exposure only matters if you know what is exposed | On devices yes; cloud files no |
| Event pipeline | Signed, idempotent messages from agent to control plane | Stops forged results, double counting, and one tenant writing into another | For laptop agents yes; for a customer-hosted data plane no |
| Identity and access analysis | Maps who can reach which asset | Turns “sensitive bucket” into “these roles can read it” | For S3; policy conditions are not evaluated |
| Risk engine and findings | Scores and explains each problem with evidence | Prioritizes the queue so analysts fix the worst thing first | Yes: AI-001 to AI-006 and 19 AWS rules |
| DLP policy engine | Rules on how data may move, with actions like log, redact, deny | Discovery shows where data is; DLP controls where it goes | Only the local MCP proxy (log, redact, block) |
| AI agent and MCP security | Inventories agents and tools, decides on their data requests | New risk area: agents can read and send data faster than people | On devices yes; cloud AI agents no |
| Remediation with approvals | Proposes fixes, waits for sign-off, keeps rollback | Automatic changes to customer infrastructure without approval would be dangerous | Partly: guided fixes that people run themselves, checked by the next scan |
| Audit log | Append-only record of every change | Customers and auditors need to prove who did what | Yes |
| Synthetic environment and test AWS account | Fake data and a real isolated account for validation | You cannot test on customer data, and accuracy has to be measured somewhere | Fake Mac and simulated AWS account; no real test account yet |

The asset inventory is the spine: classification, identity, risk, DLP and AI security all attach to its records, so its identity rules (canonical ids, safe deletion) have to be right first.

## Technical bottlenecks

The biggest technical risks sit in the data plane and in the quality of what it reports, not in the control plane.

| Bottleneck | Why it is a bottleneck | What eases it |
| --- | --- | --- |
| Deploying and trusting the data plane | Nothing is discovered until customers run your software in their account. It needs a stable identity, signed messages, safe upgrades and outbound-only networking | One container plus a CloudFormation or Terraform template; mTLS or signed tokens per agent; versioned event schemas |
| Object scale in S3 | Object listing returns pages of up to 1,000 keys, so huge buckets take many calls. Each call costs the customer money and AWS throttles bursts | Metadata-only first scan, sampling, change detection by last-modified date, and S3 Inventory reports later |
| Content inspection cost | Classifying means downloading objects inside the customer’s account, which uses their compute and adds to their bill | Inspect only eligible file types, sample large buckets, skip unchanged objects |
| Classification accuracy | False positives cause alert fatigue; false negatives hide real exposure. Regex and Presidio are noisy on real documents | Store evidence and confidence, human review, measure precision and recall per label on a labelled test set |
| Effective AWS permissions | Real access combines identity policies, resource policies, trust, boundaries, organization rules, conditions and explicit denies. Attached policies alone mislead | Label first results as observed, not effective; add layers step by step; compare against AWS’s own policy tools |
| AWS API throttling across accounts | Rescanning every 6 hours across many accounts and regions multiplies calls | Bounded concurrency, backoff, per-account scheduling, checkpoints so a scan can resume |
| Event ingestion | Scans produce many events. Duplicates, retries and forged events must not corrupt inventory | Batch events, idempotent upserts on canonical ids, derive the tenant from the agent’s registration, never from the event body |
| One PostgreSQL for all tenants | Object-level rows can reach very large counts, and every query also runs row-level security checks | Keep object detail in the data plane and send aggregates, index and later partition by organization |
| Stale inventory | A missing asset may be deleted, or the scan may have lost permission. Deleting it too early hides real risk | The lifecycle in the spec: active, not observed, missing confirmation, retired |
| Risk score calibration | The weights are guesses. A misleading score sends analysts to the wrong problem | Version the model, show factor evidence, treat unknown as unknown, calibrate on labelled scenarios |
| Inline enforcement for DLP and AI | Passive logs cannot block anything. A blocking proxy or MCP gateway adds latency, and if it fails, customer traffic can break | Monitor-only mode first, fail-open versus fail-closed as an explicit setting, start with one enforcement point |
| Securing DataShield itself | The control plane holds a map of each customer’s sensitive data and access. That makes it a prime target | Close the known gaps: refresh tokens, rate limiting, SSO for enterprise logins, locked dependencies, external audit storage |

The first five rows are on the critical path for the S3 discovery slice. The rest bite later as more customers and modules arrive.

## Customer-side agent in depth

Most of the agent’s problems apply to any customer-hosted scanner on any platform; only the install method, the credentials and the access rules change per cloud.

| Problem | AWS-only or general | What changes on other platforms |
| --- | --- | --- |
| Install with almost no effort | General problem, cloud-specific mechanics | AWS: CloudFormation and ECS Fargate. Azure: Bicep or ARM template and Container Apps. GCP: Terraform and Cloud Run. On-premises: Docker or a Helm chart |
| Agent identity and registration | General | The same one-time token, then a per-agent credential, everywhere |
| Outbound-only, signed, batched events | General | The same everywhere; some customers also force traffic through their own proxy |
| Upgrades and old versions in the field | General | The same everywhere |
| Health and remote troubleshooting | General | The same everywhere |
| The agent as a security risk | General | Signed images and least privilege matter on every platform |
| Short-lived cloud credentials | Cloud-specific | AWS: STS AssumeRole with an external ID. Azure: managed identity or service principal. GCP: service account impersonation or workload identity federation |
| Working out real access | Cloud-specific, hard on all of them | AWS IAM, Azure RBAC and GCP IAM each have their own model, so each needs its own analysis |
| API rate limits and scan cost | General problem, cloud-specific limits | Every provider throttles and bills API calls, at different rates |

The MVP shortcut also works beyond AWS: each cloud lets a SaaS hold a read-only identity in the customer’s account. The control plane can scan configuration metadata (settings and access policies) itself, and the agent can arrive with content classification, when real files would otherwise leave the customer.

**MVP decision, Dec 28 2026:** the hosted scanner comes first. The control plane assumes the customer’s read-only role and collects configuration metadata only. The customer-side agent is built when content classification starts. Superseded later the same day by the device focus, where the local agent is the MVP core.

## Real AWS access in depth

AWS allows a request only if some policy allows it and no policy denies it, across several layers of policy. A role’s attached policy is just one of them.

| Policy layer | What it does to access | Visible to a read-only scanner in the account? |
| --- | --- | --- |
| Identity policies (managed and inline, on users, groups, roles) | Grant what the identity may do | Yes |
| Resource policies (S3 bucket policy, KMS key policy) | Grant or deny, and can let other accounts in | Yes |
| Permissions boundaries | Cap what an identity can ever get | Yes |
| Organization rules (SCPs and resource control policies) | Cap a whole account from above | Usually not: they live in the management account |
| Session policies | Narrow a role while it is being used | No: they exist only at request time |
| Conditions (IP, VPC endpoint, MFA, tags, time) | Make access depend on the request | Yes, but the answer becomes “it depends” |
| Block Public Access and object ACLs | ACLs can add grants; Block Public Access can override public ones | Yes |
| KMS key access | Reading an encrypted object also needs decrypt rights on its key | Yes, if the key is in the same account |

Three more things make it hard: wildcards and NotAction or NotResource rules, roles that can assume other roles (so access chains), and sheer size, since principals times buckets times actions grows fast.

**Three levels of answer for the access view**

1. **Attached policies only:** list who has a policy that mentions the bucket. Fast to build, but it will show people who are actually blocked and miss bucket-policy grants.
2. **Evaluated access for key actions (suggested for the MVP):** combine identity policies, bucket policies, boundaries and explicit denies for a short list of actions grouped as read, write and admin. Each answer is allowed, denied, or depends on a condition, and the view says plainly that organization rules and session policies are not included.
3. **Full effective access:** add organization rules, role chains and KMS. This needs a read-only role in the management account and a proper policy engine, so it belongs to phase 5.

AWS’s own IAM Access Analyzer and policy simulator, and open-source tools such as PMapper, can check results and save work, but each has limits on cost, rate or coverage that need testing before relying on them.

**MVP decision, Dec 28 2026:** the access view targets full effective access. Now lower priority under the device focus; it applies to AI agents in the cloud.

**What full effective access needs**

1. **A second read-only role in the management account:** organization rules (SCPs and resource control policies) can only be read there. When a customer won’t grant it, the view marks those answers unknown rather than allowed.
2. **A policy evaluation engine:** DataShield’s own code that applies AWS’s decision order: explicit deny first, then organization rules, resource policies, identity policies and boundaries. It has to handle wildcards, NotAction, NotPrincipal and conditions.
3. **Cross-account rules:** when the caller and the bucket are in different accounts, both sides must allow the request.
4. **A role-chain graph:** an edge wherever one identity can assume another, checking both the trust policy and the caller’s permission. Reachability across that graph gives indirect access.
5. **KMS:** reading an encrypted object also needs decrypt rights through the key policy or a grant.
6. **Precomputed results:** store principal, resource, action group and answer in the identity permissions table, and recompute only what a changed policy touches.
7. **A test corpus:** hundreds of small policy cases with known answers, checked against AWS’s own policy simulator on the test account, before any customer sees a result.

Session policies still can’t be known ahead of time, so even full effective access says “before session limits”.

Suggested build order inside the MVP: same-account evaluation, then organization rules, then cross-account and role chains, then KMS. Each layer ships with its tests.

## Product and business bottlenecks

The product risks are about focus and trust more than code.

1. **Scope:** DSPM, DLP, identity security, AI agent security and risk operations are each sold by separate companies. Building all five with a small team spreads every one too thin to sell.
2. **AWS already offers part of it:** Amazon Macie classifies sensitive data in S3, and IAM Access Analyzer flags external access. An S3-only product has to explain why it beats the free or native option, likely by joining data, access and AI risk in one view.
3. **Established competitors:** Cyera, Wiz, BigID, Varonis and Microsoft Purview already sell data security. A clear niche helps, such as AI agent and MCP access to sensitive data, which is newer ground.
4. **Customer trust before the first sale:** buyers must grant read access to their cloud and run your agent. They usually expect SOC 2, penetration tests, SSO and a security review first, which takes months.
5. **Onboarding friction:** each customer has to deploy the agent and create an IAM role. Every extra step loses trial users, so the setup has to be close to one click.
6. **No real data to tune on:** synthetic data shows the pipeline works, but not that classification is accurate on messy real files. A design partner or two would close that gap.
7. **Cost on the customer’s bill:** scanning runs in their account. If a first scan surprises them with API and compute charges, they will switch it off.

## Roadmap against the components

**Update, Jan 2 2027:** this is the original cloud-first plan and its states are from Dec 28, 2026. See [the roadmap](../roadmap.md) for the current state.

Phases 1 and most of 2 were done; phase 3 is the first one that touches customer clouds, and most of the bottlenecks above start there.

![Phase 3, the AWS discovery slice, is where the hard parts begin](images/system-design/roadmap.png)

*Diagram: Phase 3, the AWS discovery slice, is where the hard parts begin (Roadmap · 8 phases over about 20 weeks, planning estimate for a focused team)*

Week 1 · 1. Foundation · repo, Docker Compose, CI · Done\
Weeks 2 to 3 · 2. Core platform · auth, organizations, tenant isolation, dashboard shell · Backend done, dashboard next\
Weeks 4 to 6 · 3. DSPM discovery · AWS role, data-plane agent, S3 scanner, classification · Biggest risk\
Weeks 7 to 8 · 4. Risk and findings · detection rules, scores, findings report · Not started\
Weeks 9 to 10 · 5. Identity security · IAM inventory, access view · Not started\
Weeks 11 to 13 · 6. DLP · policy engine, events, first enforcement point · Not started\
Weeks 14 to 16 · 7. AI and MCP security · agent and tool inventory, runtime decisions · Not started\
Weeks 17 to 20 · 8. Hardening · remediation approvals, reports, end-to-end validation · Not started

The access view and findings report chosen for the MVP sit in phases 4 and 5, but both depend on phase 3’s agent and scanners. The repo’s roadmap file itself is unchanged.

## Open questions to discuss

- [ ] How is the data-plane agent packaged and authenticated: container in the customer’s account, CloudFormation stack, or a hosted scanner for a first demo? Answered Dec 29 2026: the device track uses a signed macOS agent the user installs, enrolled with a one-time token (built in M1 and merged); the cloud track starts with a hosted read-only scanner.
- [ ] For the MVP, is classification regex plus Presidio only, with ML deferred?
- [ ] How far should the access view go: attached policies only, or a first pass at effective access?
- [ ] Which niche leads the pitch: S3 data exposure, or AI agent and MCP access to sensitive data?
- [ ] Is there a design partner with a real AWS account to validate against?
